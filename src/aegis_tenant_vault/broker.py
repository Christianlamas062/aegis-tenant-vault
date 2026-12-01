"""Core Zero-Trust SecretBroker orchestrating Ed25519 auth, Biba ratchet, leases & crypto-shredding."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import secrets
import time
from typing import Any
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from aegis_tenant_vault.connectors.base import ConnectorError, VaultConnectorPort
from aegis_tenant_vault.crypto import (
    CryptoError,
    sign_manifest,
    verify_context_token,
    verify_executor_token,
    verify_manifest,
)
from aegis_tenant_vault.ledger import LedgerError, VaultLedger, utc_now_iso
from aegis_tenant_vault.models import (
    CheckoutResponse,
    SecretLeaseRecord,
    SecretRef,
    TenantConfig,
    TenantRevocationReceipt,
    validate_strict_identifier,
)
from aegis_tenant_vault.redactor import SecretRedactor
from aegis_tenant_vault.tenant_guard import (
    BibaRatchetViolationError,
    TenantGuardError,
    assert_tenant_access,
    scoped_tenant_context,
)


class SecretBroker:
    """Zero-Trust Multi-Tenant Secret Broker enforcing host-side redemption boundaries."""

    def __init__(
        self,
        *,
        ledger: VaultLedger,
        connectors: dict[str, VaultConnectorPort],
        context_public_key: Ed25519PublicKey,
        executor_public_key: Ed25519PublicKey,
        redactor: SecretRedactor | None = None,
        signing_secret: bytes | None = None,
        tenant_connectors: dict[str, VaultConnectorPort] | None = None,
        context_max_ttl_sec: int = 60,
        executor_max_ttl_sec: int = 30,
    ) -> None:
        self.ledger = ledger
        self.connectors = dict(connectors)
        self.tenant_connectors = dict(tenant_connectors or {})
        self.context_public_key = context_public_key
        self.executor_public_key = executor_public_key
        self.redactor = redactor or SecretRedactor()
        self._signing_secret = signing_secret or secrets.token_bytes(32)
        self.context_max_ttl_sec = int(context_max_ttl_sec)
        self.executor_max_ttl_sec = int(executor_max_ttl_sec)

    def _resolve_connector(self, tenant_cfg: TenantConfig) -> VaultConnectorPort:
        if tenant_cfg.tenant_id in self.tenant_connectors:
            return self.tenant_connectors[tenant_cfg.tenant_id]
        conn = self.connectors.get(tenant_cfg.backend)
        if conn is None:
            raise ConnectorError(
                f"No connector registered for backend {tenant_cfg.backend!r}"
            )
        return conn

    def put_secret(
        self,
        *,
        tenant_id: str,
        secret_name: str,
        secret_value: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Store or rotate a secret inside `tenant_id`'s backend without logging secret plaintext."""
        validate_strict_identifier(tenant_id, "tenant_id")
        validate_strict_identifier(secret_name, "secret_name")
        tenant_cfg = self.ledger.get_tenant(tenant_id)
        connector = self._resolve_connector(tenant_cfg)
        result = connector.put_secret(tenant_id, secret_name, secret_value, metadata=metadata)
        self.ledger.record_telemetry_event(
            trace_id=f"admin-{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            stage="admin_put_secret",
            latency_ms=0.0,
            status="STORED",
            metadata={"secret_name": secret_name, "backend": tenant_cfg.backend},
        )
        return result

    def taint_trace(
        self,
        *,
        trace_id: str,
        tenant_id: str,
        trust_level: str = "UNTRUSTED_WEB",
        reason: str = "rag_web_ingest",
    ) -> dict[str, Any]:
        """Permanently latch `trace_id` to `LOW` Biba integrity in SQLite WAL."""
        validate_strict_identifier(tenant_id, "tenant_id")
        watermark = self.ledger.mark_trace_tainted(
            trace_id, tenant_id, trust_level=trust_level, reason=reason
        )
        self.ledger.record_telemetry_event(
            trace_id=trace_id,
            tenant_id=tenant_id,
            stage="biba_ratchet_taint",
            latency_ms=0.0,
            status="TAINTED_LOW",
            metadata={"trust_level": trust_level, "reason": reason},
        )
        return watermark

    def checkout_secret(
        self,
        *,
        context_token: str,
        secret_ref: str,
        purpose: str,
        now_ts: int | None = None,
    ) -> CheckoutResponse:
        """Authenticate Ed25519 context, enforce isolation & Biba ratchet, and issue opaque lease."""
        start = time.perf_counter()
        eff_now = int(time.time()) if now_ts is None else int(now_ts)
        ctx = verify_context_token(
            context_token,
            self.context_public_key,
            max_ttl_sec=self.context_max_ttl_sec,
            now_ts=now_ts,
        )

        # Anti-replay check for context token jti
        try:
            self.ledger.register_jti_once(ctx.jti, ctx.tenant_id, ctx.exp, now_ts=eff_now)
        except LedgerError as exc:
            self.ledger.record_telemetry_event(
                trace_id=ctx.trace_id,
                tenant_id=ctx.tenant_id,
                stage="checkout_secret",
                latency_ms=(time.perf_counter() - start) * 1000.0,
                status="BLOCKED_TOKEN_REPLAY",
                metadata={"secret_ref": secret_ref, "jti": ctx.jti},
            )
            raise exc

        # Capture prior watermark BEFORE latching an untrusted/LOW token permanently
        was_already_tainted = self.ledger.is_trace_tainted(ctx.trace_id)
        if ctx.biba_integrity != "HIGH" or ctx.trust_level != "TRUSTED_INTERNAL":
            self.ledger.mark_trace_tainted(
                ctx.trace_id,
                ctx.tenant_id,
                trust_level=ctx.trust_level,
                reason="untrusted_context_token",
            )

        with scoped_tenant_context(ctx):
            try:
                ref = SecretRef.parse(secret_ref)
                tenant_cfg = self.ledger.get_tenant(ctx.tenant_id)
                assert_tenant_access(
                    ctx,
                    ref,
                    tenant_cfg,
                    trace_is_tainted=was_already_tainted,
                )
                connector = self._resolve_connector(tenant_cfg)
                # Verify secret exists & is decryptable/ABAC-valid without persisting or returning plaintext
                _ = connector.get_secret(ref.tenant_id, ref.secret_name)
            except (ValueError, TenantGuardError, LedgerError, ConnectorError) as exc:
                self.ledger.record_telemetry_event(
                    trace_id=ctx.trace_id,
                    tenant_id=ctx.tenant_id,
                    stage="checkout_secret",
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    status=getattr(exc, "code", type(exc).__name__),
                    metadata={"secret_ref": secret_ref, "purpose": purpose},
                )
                raise

            lease_id = f"lse-{uuid.uuid4().hex[:20]}"
            created_at = utc_now_iso()
            expires_at = (
                datetime.fromtimestamp(eff_now, tz=timezone.utc)
                + timedelta(seconds=tenant_cfg.default_lease_ttl_sec)
            ).isoformat(timespec="milliseconds")

            lease = SecretLeaseRecord(
                lease_id=lease_id,
                trace_id=ctx.trace_id,
                tenant_id=tenant_cfg.tenant_id,
                secret_ref=ref.uri,
                actor_id=ctx.actor_id,
                biba_integrity=ctx.biba_integrity,
                status="ACTIVE",
                use_count=0,
                max_uses=tenant_cfg.max_lease_uses,
                expires_at=expires_at,
                created_at=created_at,
                revoked_at=None,
            )
            self.ledger.create_lease(lease)
            self.ledger.record_telemetry_event(
                trace_id=ctx.trace_id,
                tenant_id=tenant_cfg.tenant_id,
                stage="checkout_secret",
                latency_ms=(time.perf_counter() - start) * 1000.0,
                status="LEASE_ISSUED",
                metadata={
                    "lease_id": lease_id,
                    "secret_ref": ref.uri,
                    "backend": tenant_cfg.backend,
                    "purpose": purpose,
                },
            )
            return CheckoutResponse(
                ok=True,
                lease_id=lease_id,
                tenant_id=tenant_cfg.tenant_id,
                trace_id=ctx.trace_id,
                secret_ref=ref.uri,
                max_uses=tenant_cfg.max_lease_uses,
                expires_at=expires_at,
                biba_integrity=ctx.biba_integrity,
                backend=tenant_cfg.backend,
            )

    def consume_lease_host_side(
        self,
        *,
        executor_token: str,
        lease_id: str,
        now_ts: int | None = None,
    ) -> tuple[str, SecretLeaseRecord]:
        """Host-side boundary ONLY: authenticate executor Ed25519, atomically consume lease, return secret."""
        start = time.perf_counter()
        eff_now = int(time.time()) if now_ts is None else int(now_ts)
        assertion = verify_executor_token(
            executor_token,
            self.executor_public_key,
            max_ttl_sec=self.executor_max_ttl_sec,
            now_ts=now_ts,
        )
        if assertion.lease_id != lease_id:
            raise CryptoError(
                f"Executor token lease_id {assertion.lease_id!r} does not match requested {lease_id!r}"
            )

        self.ledger.register_jti_once(
            assertion.jti, assertion.tenant_id, assertion.exp, now_ts=eff_now
        )

        tenant_cfg = self.ledger.get_tenant(assertion.tenant_id)
        if tenant_cfg.require_high_biba and self.ledger.is_trace_tainted(assertion.trace_id):
            self.ledger.record_telemetry_event(
                trace_id=assertion.trace_id,
                tenant_id=assertion.tenant_id,
                stage="host_consume_lease",
                latency_ms=(time.perf_counter() - start) * 1000.0,
                status="BLOCKED_BIBA_RATCHET_REPLAY",
                metadata={"lease_id": lease_id, "executor_id": assertion.executor_id},
            )
            raise BibaRatchetViolationError(
                "BLOCKED_BIBA_RATCHET_REPLAY",
                f"Trace {assertion.trace_id!r} became tainted before host lease consumption",
            )

        now_iso = datetime.fromtimestamp(eff_now, tz=timezone.utc).isoformat(timespec="milliseconds")
        lease = self.ledger.atomic_consume_lease(
            lease_id,
            assertion.tenant_id,
            assertion.trace_id,
            now_iso=now_iso,
        )
        ref = SecretRef.parse(lease.secret_ref)
        connector = self._resolve_connector(tenant_cfg)
        secret_value = connector.get_secret(ref.tenant_id, ref.secret_name)
        self.redactor.register(
            assertion.trace_id,
            secret_value,
            tenant_id=assertion.tenant_id,
        )
        self.ledger.record_telemetry_event(
            trace_id=assertion.trace_id,
            tenant_id=assertion.tenant_id,
            stage="host_consume_lease",
            latency_ms=(time.perf_counter() - start) * 1000.0,
            status="CONSUMED",
            metadata={
                "lease_id": lease_id,
                "executor_id": assertion.executor_id,
                "secret_ref": lease.secret_ref,
                "use_count": lease.use_count,
                "lease_status": lease.status,
            },
        )
        return secret_value, lease

    def suspend_tenant(
        self,
        tenant_id: str,
        *,
        reason: str = "security_incident",
        crypto_shred: bool = False,
        trace_id: str | None = None,
    ) -> TenantRevocationReceipt:
        """Atomically suspend tenant, revoke active leases, clear RAM, and optionally shred KEK."""
        validate_strict_identifier(tenant_id, "tenant_id")
        resolved_trace = (trace_id or "").strip() or f"trc-{uuid.uuid4().hex[:16]}"
        revoked_at = utc_now_iso()

        revoked_leases, tenant_cfg = self.ledger.atomic_suspend_tenant(
            tenant_id, reason=reason, revoked_at=revoked_at
        )
        self.redactor.clear_tenant(tenant_id)

        destroyed_versions: list[int] = []
        shredded = False
        if crypto_shred:
            connector = self._resolve_connector(tenant_cfg)
            destroy_fn = getattr(connector, "destroy_tenant_keys", None)
            if callable(destroy_fn):
                destroyed_versions = list(destroy_fn(tenant_id))
                shredded = True

        self.ledger.record_telemetry_event(
            trace_id=resolved_trace,
            tenant_id=tenant_id,
            stage="tenant_kill_switch",
            latency_ms=0.0,
            status="SUSPENDED",
            metadata={
                "reason": reason,
                "revoked_leases_count": revoked_leases,
                "crypto_shredded": shredded,
                "destroyed_key_versions": destroyed_versions,
            },
        )

        receipt_id = f"trv-{uuid.uuid4().hex[:20]}"
        unsigned_payload: dict[str, Any] = {
            "receipt_id": receipt_id,
            "trace_id": resolved_trace,
            "tenant_id": tenant_id,
            "status": "SUSPENDED",
            "reason": reason,
            "revoked_leases_count": revoked_leases,
            "crypto_shredded": shredded,
            "destroyed_key_versions": destroyed_versions,
            "timestamp": revoked_at,
        }
        signature = sign_manifest(unsigned_payload, self._signing_secret)
        return TenantRevocationReceipt(
            receipt_id=receipt_id,
            trace_id=resolved_trace,
            tenant_id=tenant_id,
            status="SUSPENDED",
            reason=reason,
            revoked_leases_count=revoked_leases,
            crypto_shredded=shredded,
            destroyed_key_versions=destroyed_versions,
            timestamp=revoked_at,
            signature=signature,
        )

    def verify_revocation_receipt(self, receipt: TenantRevocationReceipt) -> bool:
        """Verify HMAC-SHA256 signature on a `TenantRevocationReceipt`."""
        payload: dict[str, Any] = {
            "receipt_id": receipt.receipt_id,
            "trace_id": receipt.trace_id,
            "tenant_id": receipt.tenant_id,
            "status": receipt.status,
            "reason": receipt.reason,
            "revoked_leases_count": receipt.revoked_leases_count,
            "crypto_shredded": receipt.crypto_shredded,
            "destroyed_key_versions": receipt.destroyed_key_versions,
            "timestamp": receipt.timestamp,
        }
        return verify_manifest(payload, receipt.signature, self._signing_secret)
