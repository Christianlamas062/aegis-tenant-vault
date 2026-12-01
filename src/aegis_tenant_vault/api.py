"""FastAPI Zero-Trust Secret Vault Broker API enforcing Ed25519 headers and host boundaries."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request, status
import uvicorn

from aegis_tenant_vault.broker import SecretBroker
from aegis_tenant_vault.connectors.base import (
    ConnectorABACViolationError,
    ConnectorAuthError,
    ConnectorError,
    ConnectorSecretNotFoundError,
    TenantKeyDestroyedError,
)
from aegis_tenant_vault.connectors.local_vault import LocalEncryptedVaultConnector
from aegis_tenant_vault.crypto import (
    CryptoError,
    InvalidS2SSignatureError,
    generate_ed25519_keypair,
    load_master_kek,
    verify_s2s_headers,
)
from aegis_tenant_vault.env_loader import load_ed25519_public_key_pem, resolve_vault_paths
from aegis_tenant_vault.ledger import (
    LeaseExhaustedError,
    LeaseExpiredError,
    LeaseNotFoundError,
    LeaseRevokedError,
    TokenReplayError,
    VaultLedger,
)
from aegis_tenant_vault.models import (
    AuditReceipt,
    CheckoutRequest,
    CheckoutResponse,
    ConsumeLeaseRequest,
    PutSecretRequest,
    ScrubRequest,
    SuspendTenantRequest,
    TaintTraceRequest,
    TenantRevocationReceipt,
)
from aegis_tenant_vault.policy import load_tenants_policy
from aegis_tenant_vault.tenant_guard import (
    InvalidIdentifierError,
    TenantGuardError,
)


def _raise_mapped_http_error(exc: Exception, *, broker: SecretBroker, trace_id: str | None = None) -> None:
    msg = str(exc)
    if trace_id:
        msg, _ = broker.redactor.scrub(trace_id, msg)

    if isinstance(exc, (CryptoError, TokenReplayError, ConnectorAuthError)):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=msg) from None
    if isinstance(exc, (TenantGuardError, ConnectorABACViolationError)):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=msg) from None
    if isinstance(exc, (LeaseNotFoundError, ConnectorSecretNotFoundError)):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=msg) from None
    if isinstance(exc, (LeaseExhaustedError, LeaseRevokedError)):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=msg) from None
    if isinstance(exc, (LeaseExpiredError, TenantKeyDestroyedError)):
        raise HTTPException(status_code=status.HTTP_410_GONE, detail=msg) from None
    if isinstance(exc, (ValueError, InvalidIdentifierError)):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=msg) from None
    if isinstance(exc, ConnectorError):
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=msg) from None
    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="Internal vault broker failure; request denied fail-closed",
    ) from None


def create_default_broker(*, allow_ephemeral_dev_keys: bool = False) -> SecretBroker:
    """Create fail-closed production broker enforcing `AEGIS_MASTER_KEK` unless dev flag enabled."""
    master_kek = load_master_kek(allow_ephemeral_dev_keys=allow_ephemeral_dev_keys)
    policy_path, ledger_db_path, vault_db_path, keys_dir = resolve_vault_paths()
    ledger = VaultLedger(ledger_db_path)
    ledger.seed_tenants_from_policy(load_tenants_policy(policy_path))
    local_conn = LocalEncryptedVaultConnector(db_path=vault_db_path, master_kek=master_kek)

    ctx_pub_raw = (os.getenv("AEGIS_CONTEXT_PUBLIC_KEY_PATH") or "").strip()
    exec_pub_raw = (os.getenv("AEGIS_EXECUTOR_PUBLIC_KEY_PATH") or "").strip()
    ctx_pub_path = Path(ctx_pub_raw) if ctx_pub_raw else (keys_dir / "firewall_context_public.pem")
    exec_pub_path = Path(exec_pub_raw) if exec_pub_raw else (keys_dir / "host_executor_public.pem")

    ctx_pub = (
        load_ed25519_public_key_pem(ctx_pub_path)
        if ctx_pub_path.is_file()
        else generate_ed25519_keypair()[1]
    )
    exec_pub = (
        load_ed25519_public_key_pem(exec_pub_path)
        if exec_pub_path.is_file()
        else generate_ed25519_keypair()[1]
    )
    return SecretBroker(
        ledger=ledger,
        connectors={"local": local_conn},
        context_public_key=ctx_pub,
        executor_public_key=exec_pub,
    )


def create_app(
    broker: SecretBroker | None = None,
    *,
    s2s_signing_secret: str | None = None,
) -> FastAPI:
    """Create FastAPI application exposing checkout, host-side consume, redactor & audit routes."""
    active_broker = broker or create_default_broker(allow_ephemeral_dev_keys=False)
    resolved_s2s_secret = (
        s2s_signing_secret
        if s2s_signing_secret is not None
        else (os.getenv("AEGIS_S2S_SIGNING_SECRET") or "").strip() or None
    )

    app = FastAPI(
        title="Aegis Tenant Vault — Zero-Trust Multi-Tenant Secret Broker",
        version="0.1.0",
    )

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "ok": True,
            "service": "aegis-tenant-vault",
            **active_broker.ledger.get_health_summary(),
        }

    @app.post("/v1/tenants/{tenant_id}/secrets")
    def put_secret_endpoint(tenant_id: str, body: PutSecretRequest) -> dict[str, Any]:
        try:
            res = active_broker.put_secret(
                tenant_id=tenant_id,
                secret_name=body.secret_name,
                secret_value=body.secret_value,
                metadata=body.metadata,
            )
            return {"ok": True, **res}
        except Exception as exc:
            _raise_mapped_http_error(exc, broker=active_broker)

    @app.post("/v1/traces/{trace_id}/taint")
    async def taint_trace_endpoint(trace_id: str, request: Request) -> dict[str, Any]:
        raw_body = await request.body()
        if resolved_s2s_secret:
            try:
                verify_s2s_headers(
                    request.headers,
                    "POST",
                    f"/v1/traces/{trace_id}/taint",
                    raw_body,
                    resolved_s2s_secret,
                )
            except InvalidS2SSignatureError as exc:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)
                ) from None
        try:
            body = TaintTraceRequest.model_validate_json(raw_body)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
            ) from None
        try:
            wm = active_broker.taint_trace(
                trace_id=trace_id,
                tenant_id=body.tenant_id,
                trust_level=body.trust_level,
                reason=body.reason,
            )
            return {"ok": True, "watermark": wm}
        except Exception as exc:
            _raise_mapped_http_error(exc, broker=active_broker, trace_id=trace_id)

    @app.post("/v1/secrets/checkout", response_model=CheckoutResponse)
    def checkout_endpoint(
        body: CheckoutRequest,
        x_aegis_context_token: str | None = Header(default=None, alias="X-Aegis-Context-Token"),
    ) -> CheckoutResponse:
        if not x_aegis_context_token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing X-Aegis-Context-Token header",
            )
        try:
            return active_broker.checkout_secret(
                context_token=x_aegis_context_token,
                secret_ref=body.secret_ref,
                purpose=body.purpose,
            )
        except Exception as exc:
            _raise_mapped_http_error(exc, broker=active_broker)

    @app.post("/v1/host/leases/consume")
    def host_consume_endpoint(
        body: ConsumeLeaseRequest,
        x_aegis_executor_token: str | None = Header(default=None, alias="X-Aegis-Executor-Token"),
    ) -> dict[str, Any]:
        if not x_aegis_executor_token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing X-Aegis-Executor-Token header",
            )
        try:
            secret_value, lease = active_broker.consume_lease_host_side(
                executor_token=x_aegis_executor_token,
                lease_id=body.lease_id,
            )
            return {
                "ok": True,
                "secret_value": secret_value,
                "lease": lease.model_dump(mode="json"),
            }
        except Exception as exc:
            _raise_mapped_http_error(exc, broker=active_broker)

    @app.post("/v1/secrets/scrub")
    def scrub_endpoint(body: ScrubRequest) -> dict[str, Any]:
        scrubbed, redactions = active_broker.redactor.scrub(body.trace_id, body.text)
        return {"ok": True, "scrubbed_text": scrubbed, "redactions": redactions}

    @app.post("/v1/tenants/{tenant_id}/suspend", response_model=TenantRevocationReceipt)
    def suspend_tenant_endpoint(
        tenant_id: str,
        body: SuspendTenantRequest,
    ) -> TenantRevocationReceipt:
        try:
            return active_broker.suspend_tenant(
                tenant_id,
                reason=body.reason,
                crypto_shred=body.crypto_shred,
                trace_id=body.trace_id,
            )
        except Exception as exc:
            _raise_mapped_http_error(exc, broker=active_broker, trace_id=body.trace_id)

    @app.get("/v1/audit/{trace_id}", response_model=AuditReceipt)
    def audit_trace_endpoint(trace_id: str) -> AuditReceipt:
        receipt = active_broker.ledger.get_audit_receipt(trace_id)
        if receipt is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No telemetry or lease records found for trace_id={trace_id!r}",
            )
        return receipt

    return app


def build_arg_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser for the Secret Vault Broker API."""
    parser = argparse.ArgumentParser(
        prog="aegis-tenant-vault-api",
        description="Zero-Trust Multi-Tenant Secret Vault Broker API",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8090, help="Bind port (default: 8090)")
    return parser


def main(argv: list[str] | None = None) -> None:
    """CLI entrypoint starting uvicorn fail-closed."""
    args = build_arg_parser().parse_args(argv)
    uvicorn.run(create_app(), host=args.host, port=args.port)


if __name__ == "__main__":
    main()
