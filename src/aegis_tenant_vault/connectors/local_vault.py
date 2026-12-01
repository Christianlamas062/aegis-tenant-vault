"""SQLite WAL encrypted local vault with random per-tenant KEK, HKDF DEK, and crypto-shredding."""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Iterator

from aegis_tenant_vault.connectors.base import (
    ConnectorError,
    ConnectorSecretNotFoundError,
    TenantKeyDestroyedError,
)
from aegis_tenant_vault.crypto import (
    decrypt_secret,
    derive_secret_dek,
    encrypt_secret,
    generate_tenant_kek,
    unwrap_tenant_kek,
    wrap_tenant_kek,
)
from aegis_tenant_vault.models import validate_strict_identifier

DEFAULT_LOCAL_VAULT_PATH = Path("data/local_vault.enc.db")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class LocalEncryptedVaultConnector:
    """Multi-tenant AES-256-GCM encrypted SQLite WAL vault supporting real crypto-shredding."""

    def __init__(
        self,
        db_path: str | Path = DEFAULT_LOCAL_VAULT_PATH,
        *,
        master_kek: bytes,
    ) -> None:
        if len(master_kek) != 32:
            raise ValueError("master_kek must be exactly 32 bytes")
        self.db_path = Path(db_path)
        self._master_kek = master_kek
        self._lock = threading.RLock()
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level="DEFERRED")
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute("PRAGMA foreign_keys = ON;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS tenant_keys (
                    tenant_id TEXT NOT NULL,
                    key_version INTEGER NOT NULL,
                    wrapped_kek BLOB,
                    wrap_nonce BLOB,
                    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'DESTROYED')),
                    created_at TEXT NOT NULL,
                    destroyed_at TEXT,
                    PRIMARY KEY (tenant_id, key_version)
                );

                CREATE TABLE IF NOT EXISTS encrypted_secrets (
                    tenant_id TEXT NOT NULL,
                    secret_name TEXT NOT NULL,
                    key_version INTEGER NOT NULL,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL,
                    metadata_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, secret_name)
                );
                """
            )

    def _get_or_create_active_kek(
        self, conn: sqlite3.Connection, tenant_id: str
    ) -> tuple[int, bytes]:
        destroyed = conn.execute(
            "SELECT 1 FROM tenant_keys WHERE tenant_id = ? AND status = 'DESTROYED' LIMIT 1",
            (tenant_id,),
        ).fetchone()
        active = conn.execute(
            """
            SELECT key_version, wrapped_kek, wrap_nonce
            FROM tenant_keys
            WHERE tenant_id = ? AND status = 'ACTIVE'
            ORDER BY key_version DESC LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        if active is not None:
            key_ver = int(active["key_version"])
            wrapped = bytes(active["wrapped_kek"])
            nonce = bytes(active["wrap_nonce"])
            return key_ver, unwrap_tenant_kek(
                self._master_kek, nonce, wrapped, tenant_id, key_ver
            )

        if destroyed is not None:
            raise TenantKeyDestroyedError(
                f"Tenant {tenant_id!r} encryption key was crypto-shredded (DESTROYED)"
            )

        key_ver = 1
        tenant_kek = generate_tenant_kek()
        wrap_nonce, wrapped_kek = wrap_tenant_kek(self._master_kek, tenant_kek, tenant_id, key_ver)
        conn.execute(
            """
            INSERT INTO tenant_keys (
                tenant_id, key_version, wrapped_kek, wrap_nonce, status, created_at, destroyed_at
            ) VALUES (?, ?, ?, ?, 'ACTIVE', ?, NULL)
            """,
            (tenant_id, key_ver, wrapped_kek, wrap_nonce, _now_iso()),
        )
        return key_ver, tenant_kek

    def _load_kek_for_version(
        self, conn: sqlite3.Connection, tenant_id: str, key_version: int
    ) -> bytes:
        row = conn.execute(
            """
            SELECT status, wrapped_kek, wrap_nonce
            FROM tenant_keys
            WHERE tenant_id = ? AND key_version = ?
            """,
            (tenant_id, key_version),
        ).fetchone()
        if row is None:
            raise ConnectorError(
                f"Missing tenant key version v{key_version} for {tenant_id!r}"
            )
        if str(row["status"]) == "DESTROYED" or row["wrapped_kek"] is None or row["wrap_nonce"] is None:
            raise TenantKeyDestroyedError(
                f"Tenant {tenant_id!r} key v{key_version} has been crypto-shredded (DESTROYED)"
            )
        return unwrap_tenant_kek(
            self._master_kek,
            bytes(row["wrap_nonce"]),
            bytes(row["wrapped_kek"]),
            tenant_id,
            key_version,
        )

    def put_secret(
        self,
        tenant_id: str,
        secret_name: str,
        secret_value: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Encrypt and persist secret under tenant's isolated random KEK + HKDF DEK."""
        validate_strict_identifier(tenant_id, "tenant_id")
        validate_strict_identifier(secret_name, "secret_name")
        now = _now_iso()

        with self._lock, self._connect() as conn:
            key_version, tenant_kek = self._get_or_create_active_kek(conn, tenant_id)
            dek = derive_secret_dek(tenant_kek, tenant_id, secret_name, key_version)
            aad = f"sec:{tenant_id}:{secret_name}:v{key_version}".encode("utf-8")
            nonce, ciphertext = encrypt_secret(dek, secret_value, aad)
            conn.execute(
                """
                INSERT INTO encrypted_secrets (
                    tenant_id, secret_name, key_version, nonce, ciphertext, metadata_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (tenant_id, secret_name) DO UPDATE SET
                    key_version = excluded.key_version,
                    nonce = excluded.nonce,
                    ciphertext = excluded.ciphertext,
                    metadata_json = excluded.metadata_json,
                    updated_at = excluded.updated_at
                """,
                (
                    tenant_id,
                    secret_name,
                    key_version,
                    nonce,
                    ciphertext,
                    json.dumps(metadata or {}, sort_keys=True),
                    now,
                ),
            )
        return {
            "tenant_id": tenant_id,
            "secret_name": secret_name,
            "key_version": key_version,
            "updated_at": now,
        }

    def get_secret(self, tenant_id: str, secret_name: str) -> str:
        """Unwrap tenant KEK, derive DEK, and decrypt AES-256-GCM secret payload."""
        validate_strict_identifier(tenant_id, "tenant_id")
        validate_strict_identifier(secret_name, "secret_name")

        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT key_version, nonce, ciphertext
                FROM encrypted_secrets
                WHERE tenant_id = ? AND secret_name = ?
                """,
                (tenant_id, secret_name),
            ).fetchone()
            if row is None:
                # Check if tenant key was crypto-shredded first to surface accurate tombstone error
                shred_check = conn.execute(
                    "SELECT 1 FROM tenant_keys WHERE tenant_id = ? AND status = 'DESTROYED' LIMIT 1",
                    (tenant_id,),
                ).fetchone()
                if shred_check is not None:
                    raise TenantKeyDestroyedError(
                        f"Tenant {tenant_id!r} encryption keys were crypto-shredded"
                    )
                raise ConnectorSecretNotFoundError(
                    f"Secret {secret_name!r} not found for tenant {tenant_id!r}"
                )

            key_version = int(row["key_version"])
            tenant_kek = self._load_kek_for_version(conn, tenant_id, key_version)
            dek = derive_secret_dek(tenant_kek, tenant_id, secret_name, key_version)
            aad = f"sec:{tenant_id}:{secret_name}:v{key_version}".encode("utf-8")
            return decrypt_secret(dek, bytes(row["nonce"]), bytes(row["ciphertext"]), aad)

    def delete_secret(self, tenant_id: str, secret_name: str) -> bool:
        """Delete encrypted secret blob from SQLite."""
        validate_strict_identifier(tenant_id, "tenant_id")
        validate_strict_identifier(secret_name, "secret_name")
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM encrypted_secrets WHERE tenant_id = ? AND secret_name = ?",
                (tenant_id, secret_name),
            )
            return cur.rowcount > 0

    def destroy_tenant_keys(self, tenant_id: str) -> list[int]:
        """Atomically overwrite KEK/nonce blobs with zeroes then NULL them (`crypto-shredding`)."""
        validate_strict_identifier(tenant_id, "tenant_id")
        now = _now_iso()
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT key_version, COALESCE(length(wrapped_kek), 48) AS wlen FROM tenant_keys WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchall()
            versions = sorted(int(r["key_version"]) for r in rows)
            if not versions:
                return []

            # Pass 1: Overwrite wrapped KEK & nonce bytes with zeroes before unlinking blobs
            conn.execute(
                """
                UPDATE tenant_keys
                SET wrapped_kek = zeroblob(MAX(COALESCE(length(wrapped_kek), 48), 48)),
                    wrap_nonce = zeroblob(12)
                WHERE tenant_id = ?
                """,
                (tenant_id,),
            )
            # Pass 2: Destroy key material references and mark status DESTROYED
            conn.execute(
                """
                UPDATE tenant_keys
                SET wrapped_kek = NULL,
                    wrap_nonce = NULL,
                    status = 'DESTROYED',
                    destroyed_at = ?
                WHERE tenant_id = ?
                """,
                (now, tenant_id),
            )
        return versions

    def health_check(self) -> dict[str, Any]:
        """Return WAL mode and counts of active vs destroyed tenant keys."""
        with self._lock, self._connect() as conn:
            mode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
            active_keys = int(
                conn.execute(
                    "SELECT COUNT(*) FROM tenant_keys WHERE status = 'ACTIVE'"
                ).fetchone()[0]
            )
            destroyed_keys = int(
                conn.execute(
                    "SELECT COUNT(*) FROM tenant_keys WHERE status = 'DESTROYED'"
                ).fetchone()[0]
            )
            secrets_cnt = int(
                conn.execute("SELECT COUNT(*) FROM encrypted_secrets").fetchone()[0]
            )
        return {
            "backend": "local",
            "journal_mode": mode,
            "active_keys": active_keys,
            "destroyed_keys": destroyed_keys,
            "encrypted_secrets": secrets_cnt,
        }
