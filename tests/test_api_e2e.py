"""End-to-end FastAPI TestClient, Control-Plane SQLite WAL contract & MCP surface tests."""

from __future__ import annotations

import contextlib
from pathlib import Path
import sqlite3
import time

from fastapi.testclient import TestClient

from aegis_tenant_vault import mcp_server
from aegis_tenant_vault.api import create_app
from aegis_tenant_vault.broker import SecretBroker
from aegis_tenant_vault.connectors import LocalEncryptedVaultConnector
from aegis_tenant_vault.crypto import (
    generate_ed25519_keypair,
    load_master_kek,
    sign_context_token,
    sign_executor_token,
)
from aegis_tenant_vault.ledger import VaultLedger
from aegis_tenant_vault.models import ExecutorAssertion, TenantConfig, TenantContext


def _setup_api_client(tmp_path: Path):
    ledger_path = tmp_path / "tenant_vault_ledger.db"
    vault_path = tmp_path / "local_vault.enc.db"
    master_kek = load_master_kek(allow_ephemeral_dev_keys=True)
    ctx_priv, ctx_pub = generate_ed25519_keypair()
    exec_priv, exec_pub = generate_ed25519_keypair()

    ledger = VaultLedger(ledger_path)
    ledger.seed_tenants_from_policy(
        [
            TenantConfig(
                tenant_id="tenant-alpha",
                status="ACTIVE",
                backend="local",
                allowed_secret_patterns=["db_*", "crm_*"],
                default_lease_ttl_sec=120,
                max_lease_uses=1,
                require_high_biba=True,
            )
        ]
    )
    local_conn = LocalEncryptedVaultConnector(vault_path, master_kek=master_kek)
    broker = SecretBroker(
        ledger=ledger,
        connectors={"local": local_conn},
        context_public_key=ctx_pub,
        executor_public_key=exec_pub,
        signing_secret=b"api-e2e-hmac-secret-key-32-bytes!",
    )
    app = create_app(broker)
    return TestClient(app), broker, ctx_priv, exec_priv, ledger_path


def test_api_end_to_end_checkout_host_consume_ratchet_shred_and_wal_audit(tmp_path: Path) -> None:
    client, broker, ctx_priv, exec_priv, ledger_path = _setup_api_client(tmp_path)

    # 1. Health & WAL verification
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["journal_mode"] == "wal"

    # 2. Provision secret (response must never contain plaintext)
    secret_val = "sk_e2e_alpha_secret_12345"
    put_resp = client.post(
        "/v1/tenants/tenant-alpha/secrets",
        json={"secret_name": "crm_key", "secret_value": secret_val},
    )
    assert put_resp.status_code == 200
    assert secret_val not in put_resp.text

    # 3. Checkout requires X-Aegis-Context-Token
    no_tok = client.post(
        "/v1/secrets/checkout",
        json={"secret_ref": "aegis-secret://tenant-alpha/crm_key", "purpose": "crm_sync"},
    )
    assert no_tok.status_code == 401

    now = int(time.time())
    ctx_tok = sign_context_token(
        TenantContext(
            tenant_id="tenant-alpha",
            actor_id="agent-e2e",
            trace_id="trace-api-1",
            jti="jti-api-ctx-001",
            iat=now,
            exp=now + 45,
            trust_level="TRUSTED_INTERNAL",
            biba_integrity="HIGH",
        ),
        ctx_priv,
    )
    chk = client.post(
        "/v1/secrets/checkout",
        headers={"X-Aegis-Context-Token": ctx_tok},
        json={"secret_ref": "aegis-secret://tenant-alpha/crm_key", "purpose": "crm_sync"},
    )
    assert chk.status_code == 200
    assert secret_val not in chk.text
    lease_id = chk.json()["lease_id"]

    # 4. Host-side consume requires X-Aegis-Executor-Token
    assert (
        client.post("/v1/host/leases/consume", json={"lease_id": lease_id}).status_code == 401
    )
    exec_tok = sign_executor_token(
        ExecutorAssertion(
            executor_id="host-worker",
            tenant_id="tenant-alpha",
            trace_id="trace-api-1",
            lease_id=lease_id,
            jti="jti-api-exec-001",
            iat=now,
            exp=now + 20,
        ),
        exec_priv,
    )
    consumed = client.post(
        "/v1/host/leases/consume",
        headers={"X-Aegis-Executor-Token": exec_tok},
        json={"lease_id": lease_id},
    )
    assert consumed.status_code == 200
    assert consumed.json()["secret_value"] == secret_val
    assert consumed.json()["lease"]["status"] == "EXHAUSTED"

    # Re-use returns 409 Conflict
    exec_tok_2 = sign_executor_token(
        ExecutorAssertion(
            executor_id="host-worker",
            tenant_id="tenant-alpha",
            trace_id="trace-api-1",
            lease_id=lease_id,
            jti="jti-api-exec-002",
            iat=now,
            exp=now + 20,
        ),
        exec_priv,
    )
    assert (
        client.post(
            "/v1/host/leases/consume",
            headers={"X-Aegis-Executor-Token": exec_tok_2},
            json={"lease_id": lease_id},
        ).status_code
        == 409
    )

    # 5. Scrub endpoint redacts leaked value
    scrub = client.post(
        "/v1/secrets/scrub",
        json={"trace_id": "trace-api-1", "text": f"Leaked={secret_val}"},
    )
    assert scrub.status_code == 200
    assert scrub.json()["redactions"] == 1
    assert secret_val not in scrub.json()["scrubbed_text"]

    # 6. Taint trace triggers BLOCKED_BIBA_RATCHET_REPLAY (403)
    taint_resp = client.post(
        "/v1/traces/trace-api-1/taint",
        json={"tenant_id": "tenant-alpha", "trust_level": "UNTRUSTED_WEB", "reason": "web_rag"},
    )
    assert taint_resp.status_code == 200
    replay_high = sign_context_token(
        TenantContext(
            tenant_id="tenant-alpha",
            actor_id="agent-e2e",
            trace_id="trace-api-1",
            jti="jti-api-ctx-002",
            iat=now,
            exp=now + 45,
            trust_level="TRUSTED_INTERNAL",
            biba_integrity="HIGH",
        ),
        ctx_priv,
    )
    blocked = client.post(
        "/v1/secrets/checkout",
        headers={"X-Aegis-Context-Token": replay_high},
        json={"secret_ref": "aegis-secret://tenant-alpha/crm_key", "purpose": "post_taint"},
    )
    assert blocked.status_code == 403
    assert "BLOCKED_BIBA_RATCHET_REPLAY" in blocked.text

    # 7. Audit receipt & Control-Plane SQLite read-only schema check
    audit = client.get("/v1/audit/trace-api-1")
    assert audit.status_code == 200
    assert audit.json()["watermark"]["min_biba_integrity"] == "LOW"
    assert secret_val not in audit.text

    ro_uri = f"file:{ledger_path.resolve().as_posix()}?mode=ro"
    with contextlib.closing(sqlite3.connect(ro_uri, uri=True)) as conn:
        assert str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower() == "wal"
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(telemetry_events)").fetchall()}
        for col in ("trace_id", "tenant_id", "component", "latency_ms", "tokens_used", "status"):
            assert col in cols


def test_mcp_server_never_exposes_host_consume_surface(tmp_path: Path) -> None:
    _, broker, ctx_priv, _, _ = _setup_api_client(tmp_path)
    broker.put_secret(tenant_id="tenant-alpha", secret_name="crm_key", secret_value="mcp-secret-99")

    # Verify strictly safe tools only; no consume function exposed on MCP server module or tools
    public_symbols = [name for name in dir(mcp_server) if "consume" in name.lower()]
    assert public_symbols == []

    server = mcp_server.create_mcp_server(broker)
    assert server is not None
    source_text = Path(mcp_server.__file__).read_text(encoding="utf-8")
    assert "consume_lease" not in source_text

    now = int(time.time())
    ctx_tok = sign_context_token(
        TenantContext(
            tenant_id="tenant-alpha",
            actor_id="mcp-agent",
            trace_id="trace-mcp-1",
            jti="jti-mcp-001",
            iat=now,
            exp=now + 45,
            trust_level="TRUSTED_INTERNAL",
            biba_integrity="HIGH",
        ),
        ctx_priv,
    )
    res = mcp_server.request_scoped_secret_lease(
        ctx_tok, "aegis-secret://tenant-alpha/crm_key", "read_crm", broker=broker
    )
    assert res["ok"] is True
    assert "mcp-secret-99" not in str(res)
