"""Thread-safe SQLite WAL ledger for seed-only tenants, JTI anti-replay, Biba ratchet & atomic leases."""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Iterator

from aegis_tenant_vault.models import (
    AuditReceipt,
    SecretLeaseRecord,
    TelemetryEventRecord,
    TenantConfig,
)
from aegis_tenant_vault.tenant_guard import CrossTenantAccessError, TenantSuspendedError

DEFAULT_LEDGER_DB_PATH = Path("data/tenant_vault_ledger.db")


def utc_now_iso() -> str:
    """Return canonical ISO-8601 UTC timestamp."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class LedgerError(Exception):
    """Base error raised by `VaultLedger`."""


class TokenReplayError(LedgerError):
    """Raised when a signed Ed25519 token `jti` is replayed."""


class LeaseNotFoundError(LedgerError):
    """Raised when target `lease_id` or tenant record does not exist."""


class LeaseExpiredError(LedgerError):
    """Raised when `secret_leases.expires_at` has passed."""


class LeaseExhaustedError(LedgerError):
    """Raised when `use_count >= max_uses` for target lease."""


class LeaseRevokedError(LedgerError):
    """Raised when target lease was previously revoked by kill-switch."""


class VaultLedger:
    """SQLite WAL state engine enforcing seed-only tenants, monotonic Biba ratchet & TOCTOU-safe leases."""

    def __init__(self, db_path: str | Path = DEFAULT_LEDGER_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.RLock()
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute("PRAGMA foreign_keys = ON;")
            if immediate:
                conn.execute("BEGIN IMMEDIATE;")
            else:
                conn.execute("BEGIN;")
            yield conn
            if conn.in_transaction:
                conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
        try:
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS tenants (
                    tenant_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
                    backend TEXT NOT NULL CHECK (backend IN ('local', 'hashicorp', 'aws')),
                    key_version INTEGER NOT NULL DEFAULT 1,
                    vault_namespace TEXT,
                    config_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS used_token_jtis (
                    jti TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    seen_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_used_jtis_exp
                    ON used_token_jtis (expires_at);

                CREATE TABLE IF NOT EXISTS trace_taint_watermarks (
                    trace_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    min_biba_integrity TEXT NOT NULL CHECK (min_biba_integrity IN ('LOW', 'HIGH')),
                    trust_level TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS secret_leases (
                    lease_id TEXT PRIMARY KEY,
                    trace_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    secret_ref TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    biba_integrity TEXT NOT NULL CHECK (biba_integrity IN ('HIGH', 'LOW')),
                    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'EXHAUSTED', 'EXPIRED', 'REVOKED')),
                    use_count INTEGER NOT NULL DEFAULT 0,
                    max_uses INTEGER NOT NULL DEFAULT 1,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    revoked_at TEXT,
                    FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_leases_trace
                    ON secret_leases (trace_id, created_at);
                CREATE INDEX IF NOT EXISTS idx_leases_tenant_status
                    ON secret_leases (tenant_id, status);

                CREATE TABLE IF NOT EXISTS telemetry_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    trace_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    component TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    tokens_used INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_telemetry_trace
                    ON telemetry_events (trace_id, event_id);
                """
            )
        finally:
            conn.close()

    def get_journal_mode(self) -> str:
        """Return active SQLite journal mode (`wal`)."""
        with self._lock, self._connect() as conn:
            row = conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]).lower() if row is not None else "unknown"

    def checkpoint_wal(self) -> None:
        """Flush WAL frames cleanly to the main database file."""
        with self._lock:
            conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
            try:
                conn.execute("PRAGMA busy_timeout = 5000;")
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            finally:
                conn.close()

    def seed_tenants_from_policy(self, configs: list[TenantConfig]) -> int:
        """Seed only nonexistent tenants (`INSERT OR IGNORE`); restarts never reactivate SUSPENDED."""
        now = utc_now_iso()
        inserted = 0
        with self._lock, self._connect(immediate=True) as conn:
            for cfg in configs:
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO tenants (
                        tenant_id, status, backend, key_version, vault_namespace, config_json, updated_at
                    ) VALUES (?, ?, ?, 1, ?, ?, ?)
                    """,
                    (
                        cfg.tenant_id,
                        cfg.status,
                        cfg.backend,
                        cfg.vault_namespace,
                        cfg.model_dump_json(),
                        now,
                    ),
                )
                inserted += int(cur.rowcount > 0)
        return inserted

    def get_tenant(self, tenant_id: str) -> TenantConfig:
        """Fetch live `TenantConfig` merging persisted status with stored policy JSON."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM tenants WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            if row is None:
                raise LeaseNotFoundError(f"Unknown tenant_id: {tenant_id!r}")
            raw_cfg = json.loads(str(row["config_json"]))
            raw_cfg["status"] = str(row["status"])
            return TenantConfig.model_validate(raw_cfg)

    def register_jti_once(
        self,
        jti: str,
        tenant_id: str,
        expires_at: int,
        *,
        now_ts: int,
    ) -> None:
        """Record signed token `jti` once inside an immediate transaction; reject any replay."""
        now_iso = utc_now_iso()
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute("DELETE FROM used_token_jtis WHERE expires_at <= ?", (int(now_ts),))
            existing = conn.execute(
                "SELECT 1 FROM used_token_jtis WHERE jti = ?",
                (jti,),
            ).fetchone()
            if existing is not None:
                raise TokenReplayError(f"Replay detected for token jti={jti!r}")
            conn.execute(
                """
                INSERT INTO used_token_jtis (jti, tenant_id, expires_at, seen_at)
                VALUES (?, ?, ?, ?)
                """,
                (jti, tenant_id, int(expires_at), now_iso),
            )

    def mark_trace_tainted(
        self,
        trace_id: str,
        tenant_id: str,
        *,
        trust_level: str,
        reason: str,
    ) -> dict[str, Any]:
        """Permanently latch `trace_id` Biba watermark to `LOW` (monotonic downgrade only)."""
        now = utc_now_iso()
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO trace_taint_watermarks (
                    trace_id, tenant_id, min_biba_integrity, trust_level, reason, updated_at
                ) VALUES (?, ?, 'LOW', ?, ?, ?)
                ON CONFLICT (trace_id) DO UPDATE SET
                    min_biba_integrity = 'LOW',
                    trust_level = excluded.trust_level,
                    reason = excluded.reason,
                    updated_at = excluded.updated_at
                """,
                (trace_id, tenant_id, trust_level, reason, now),
            )
            row = conn.execute(
                "SELECT * FROM trace_taint_watermarks WHERE trace_id = ?",
                (trace_id,),
            ).fetchone()
            assert row is not None
            return dict(row)

    def is_trace_tainted(self, trace_id: str) -> bool:
        """Return True iff `trace_id` has ever been downgraded to `LOW` integrity."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT min_biba_integrity FROM trace_taint_watermarks WHERE trace_id = ?",
                (trace_id,),
            ).fetchone()
            return row is not None and str(row["min_biba_integrity"]) == "LOW"

    def get_trace_watermark(self, trace_id: str) -> dict[str, Any] | None:
        """Return persisted Biba watermark row for `trace_id`, if any."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM trace_taint_watermarks WHERE trace_id = ?",
                (trace_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def create_lease(self, lease: SecretLeaseRecord) -> None:
        """Persist a metadata-only secret lease record (never stores plaintext secrets)."""
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO secret_leases (
                    lease_id, trace_id, tenant_id, secret_ref, actor_id,
                    biba_integrity, status, use_count, max_uses,
                    expires_at, created_at, revoked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    lease.lease_id,
                    lease.trace_id,
                    lease.tenant_id,
                    lease.secret_ref,
                    lease.actor_id,
                    lease.biba_integrity,
                    lease.status,
                    lease.use_count,
                    lease.max_uses,
                    lease.expires_at,
                    lease.created_at,
                    lease.revoked_at,
                ),
            )

    def atomic_consume_lease(
        self,
        lease_id: str,
        tenant_id: str,
        trace_id: str,
        *,
        now_iso: str | None = None,
    ) -> SecretLeaseRecord:
        """Atomically increment lease `use_count` without TOCTOU race conditions."""
        ts = now_iso or utc_now_iso()
        with self._connect(immediate=True) as conn:
            cur = conn.execute(
                """
                UPDATE secret_leases
                SET use_count = use_count + 1,
                    status = CASE WHEN use_count + 1 >= max_uses THEN 'EXHAUSTED' ELSE 'ACTIVE' END
                WHERE lease_id = ?
                  AND tenant_id = ?
                  AND trace_id = ?
                  AND status = 'ACTIVE'
                  AND use_count < max_uses
                  AND expires_at > ?
                  AND EXISTS (SELECT 1 FROM tenants WHERE tenant_id = ? AND status = 'ACTIVE')
                """,
                (lease_id, tenant_id, trace_id, ts, tenant_id),
            )
            if cur.rowcount == 1:
                updated = conn.execute(
                    "SELECT * FROM secret_leases WHERE lease_id = ?",
                    (lease_id,),
                ).fetchone()
                assert updated is not None
                return self._row_to_lease(updated)

            row = conn.execute(
                "SELECT * FROM secret_leases WHERE lease_id = ?",
                (lease_id,),
            ).fetchone()
            if row is None:
                raise LeaseNotFoundError(f"Unknown lease_id: {lease_id!r}")
            if str(row["tenant_id"]) != tenant_id:
                raise CrossTenantAccessError(
                    "CROSS_TENANT_LEASE_CONSUME",
                    f"Executor tenant {tenant_id!r} does not own lease {lease_id!r}",
                )
            if str(row["trace_id"]) != trace_id:
                raise LeaseNotFoundError(
                    f"Lease {lease_id!r} trace mismatch for {trace_id!r}"
                )

            tenant_row = conn.execute(
                "SELECT status FROM tenants WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            if tenant_row is None or str(tenant_row["status"]) != "ACTIVE":
                t_status = str(tenant_row["status"]) if tenant_row else "MISSING"
                raise TenantSuspendedError(
                    "TENANT_NOT_ACTIVE",
                    f"Tenant {tenant_id!r} status is {t_status}",
                )

            l_status = str(row["status"])
            if l_status == "REVOKED":
                raise LeaseRevokedError(f"Lease {lease_id!r} has been revoked")
            if l_status == "EXHAUSTED" or int(row["use_count"]) >= int(row["max_uses"]):
                raise LeaseExhaustedError(f"LEASE_EXHAUSTED: Lease {lease_id!r} has no remaining uses")
            if l_status == "EXPIRED" or str(row["expires_at"]) <= ts:
                conn.execute(
                    "UPDATE secret_leases SET status = 'EXPIRED' WHERE lease_id = ? AND status = 'ACTIVE'",
                    (lease_id,),
                )
                conn.execute("COMMIT;")
                raise LeaseExpiredError(f"Lease {lease_id!r} has expired")
            raise LeaseNotFoundError(f"Lease {lease_id!r} is unavailable (status={l_status})")

    def atomic_suspend_tenant(
        self,
        tenant_id: str,
        *,
        reason: str,
        revoked_at: str | None = None,
    ) -> tuple[int, TenantConfig]:
        """Atomically mark tenant SUSPENDED and revoke all ACTIVE leases for `tenant_id`."""
        ts = revoked_at or utc_now_iso()
        with self._lock, self._connect(immediate=True) as conn:
            t_row = conn.execute(
                "SELECT * FROM tenants WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            if t_row is None:
                raise LeaseNotFoundError(f"Unknown tenant_id: {tenant_id!r}")
            conn.execute(
                "UPDATE tenants SET status = 'SUSPENDED', updated_at = ? WHERE tenant_id = ?",
                (ts, tenant_id),
            )
            cur = conn.execute(
                """
                UPDATE secret_leases
                SET status = 'REVOKED', revoked_at = ?
                WHERE tenant_id = ? AND status = 'ACTIVE'
                """,
                (ts, tenant_id),
            )
            raw_cfg = json.loads(str(t_row["config_json"]))
            raw_cfg["status"] = "SUSPENDED"
            return int(cur.rowcount), TenantConfig.model_validate(raw_cfg)

    def record_telemetry_event(
        self,
        *,
        trace_id: str,
        tenant_id: str,
        stage: str,
        latency_ms: float,
        status: str,
        tokens_used: int = 0,
        metadata: dict[str, Any] | None = None,
    ) -> int:
        """Append Control-Plane compatible row to `telemetry_events` (`component='aegis-tenant-vault'`)."""
        now = utc_now_iso()
        with self._lock, self._connect(immediate=True) as conn:
            cur = conn.execute(
                """
                INSERT INTO telemetry_events (
                    trace_id, tenant_id, component, stage, latency_ms,
                    tokens_used, status, metadata_json, created_at
                ) VALUES (?, ?, 'aegis-tenant-vault', ?, ?, ?, ?, ?, ?)
                """,
                (
                    trace_id,
                    tenant_id,
                    stage,
                    round(float(latency_ms), 3),
                    int(tokens_used),
                    status,
                    json.dumps(metadata or {}, sort_keys=True),
                    now,
                ),
            )
            return int(cur.lastrowid or 0)

    def get_audit_receipt(self, trace_id: str) -> AuditReceipt | None:
        """Return telemetry events, leases, and Biba watermark for `trace_id` (zero secrets)."""
        with self._lock, self._connect() as conn:
            t_rows = conn.execute(
                "SELECT * FROM telemetry_events WHERE trace_id = ? ORDER BY event_id ASC",
                (trace_id,),
            ).fetchall()
            l_rows = conn.execute(
                "SELECT * FROM secret_leases WHERE trace_id = ? ORDER BY created_at ASC",
                (trace_id,),
            ).fetchall()
            w_row = conn.execute(
                "SELECT * FROM trace_taint_watermarks WHERE trace_id = ?",
                (trace_id,),
            ).fetchone()

            if not t_rows and not l_rows and w_row is None:
                return None

            events = [
                TelemetryEventRecord(
                    event_id=int(r["event_id"]),
                    trace_id=str(r["trace_id"]),
                    tenant_id=str(r["tenant_id"]),
                    component=str(r["component"]),
                    stage=str(r["stage"]),
                    latency_ms=float(r["latency_ms"]),
                    tokens_used=int(r["tokens_used"]),
                    status=str(r["status"]),
                    metadata=json.loads(str(r["metadata_json"] or "{}")),
                    created_at=str(r["created_at"]),
                )
                for r in t_rows
            ]
            leases = [self._row_to_lease(r) for r in l_rows]
            watermark = dict(w_row) if w_row is not None else None
            return AuditReceipt(
                trace_id=trace_id,
                watermark=watermark,
                leases=leases,
                telemetry_events=events,
            )

    def get_health_summary(self) -> dict[str, Any]:
        """Return SQLite WAL status and tenant/lease counts."""
        tenant_counts = {"ACTIVE": 0, "SUSPENDED": 0, "REVOKED": 0}
        lease_counts = {"ACTIVE": 0, "EXHAUSTED": 0, "EXPIRED": 0, "REVOKED": 0}
        with self._lock, self._connect() as conn:
            mode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
            for r in conn.execute("SELECT status, COUNT(*) AS cnt FROM tenants GROUP BY status"):
                tenant_counts[str(r["status"])] = int(r["cnt"])
            for r in conn.execute("SELECT status, COUNT(*) AS cnt FROM secret_leases GROUP BY status"):
                lease_counts[str(r["status"])] = int(r["cnt"])
            watermarks = int(
                conn.execute("SELECT COUNT(*) FROM trace_taint_watermarks").fetchone()[0]
            )
        return {
            "journal_mode": mode,
            "tenants": tenant_counts,
            "leases": lease_counts,
            "tainted_traces": watermarks,
        }

    @staticmethod
    def _row_to_lease(row: sqlite3.Row) -> SecretLeaseRecord:
        return SecretLeaseRecord(
            lease_id=str(row["lease_id"]),
            trace_id=str(row["trace_id"]),
            tenant_id=str(row["tenant_id"]),
            secret_ref=str(row["secret_ref"]),
            actor_id=str(row["actor_id"]),
            biba_integrity=str(row["biba_integrity"]),  # type: ignore[arg-type]
            status=str(row["status"]),  # type: ignore[arg-type]
            use_count=int(row["use_count"]),
            max_uses=int(row["max_uses"]),
            expires_at=str(row["expires_at"]),
            created_at=str(row["created_at"]),
            revoked_at=str(row["revoked_at"]) if row["revoked_at"] is not None else None,
        )
