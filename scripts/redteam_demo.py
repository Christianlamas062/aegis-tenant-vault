"""Offline 5-scenario Zero-Trust Multi-Tenant Secret Vault Red-Team Demo."""

from __future__ import annotations

import base64
import contextlib
import json
from pathlib import Path
import sqlite3
import time
from typing import Any
import urllib.parse

from fastapi.testclient import TestClient
import httpx

from aegis_tenant_vault.api import create_app
from aegis_tenant_vault.broker import SecretBroker
from aegis_tenant_vault.connectors.aws_secrets import AWSSecretsManagerConnector
from aegis_tenant_vault.connectors.base import ConnectorABACViolationError, TenantKeyDestroyedError
from aegis_tenant_vault.connectors.hashicorp_vault import HashiCorpVaultConnector
from aegis_tenant_vault.connectors.local_vault import LocalEncryptedVaultConnector
from aegis_tenant_vault.crypto import (
    InvalidContextTokenError,
    generate_ed25519_keypair,
    load_master_kek,
    sign_context_token,
    sign_executor_token,
)
from aegis_tenant_vault.ledger import LeaseExhaustedError, VaultLedger
from aegis_tenant_vault.models import ExecutorAssertion, TenantContext
from aegis_tenant_vault.policy import load_tenants_policy
from aegis_tenant_vault.redactor import SecretRedactor
from aegis_tenant_vault.tenant_guard import (
    BibaRatchetViolationError,
    CrossTenantAccessError,
    InvalidIdentifierError,
)

ROOT_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT_DIR / "data"
LEDGER_DB_PATH = DATA_DIR / "tenant_vault_ledger.db"
LOCAL_VAULT_DB_PATH = DATA_DIR / "local_vault.enc.db"
POLICY_PATH = ROOT_DIR / "config" / "tenants_policy.yaml"


def _unlink_sqlite_with_wal(db_path: Path) -> None:
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(f"{db_path}{suffix}")
        if candidate.is_file():
            candidate.unlink(missing_ok=True)


class _MockAWSClient:
    """In-memory mock AWS Secrets Manager verifying `Tags['tenant_id']` ABAC enforcement."""

    def __init__(self) -> None:
        self._secrets: dict[str, dict[str, Any]] = {
            "aegis/tenant-gamma/aws_iam_key": {
                "Value": "aws-demo-secret-gamma-key-999",
                "Tags": [{"Key": "tenant_id", "Value": "tenant-gamma"}],
            },
            "aegis/tenant-gamma/aws_rogue_untagged": {
                "Value": "aws-rogue-value",
                "Tags": [{"Key": "tenant_id", "Value": "tenant-other"}],
            },
        }

    def describe_secret(self, SecretId: str) -> dict[str, Any]:
        if SecretId not in self._secrets:
            raise RuntimeError("ResourceNotFoundException")
        return {"Name": SecretId, "Tags": self._secrets[SecretId]["Tags"]}

    def get_secret_value(self, SecretId: str) -> dict[str, Any]:
        return {"SecretString": self._secrets[SecretId]["Value"]}

    def create_secret(self, Name: str, SecretString: str, Tags: list[dict[str, str]]) -> dict[str, Any]:
        self._secrets[Name] = {"Value": SecretString, "Tags": Tags}
        return {"Name": Name}

    def put_secret_value(self, SecretId: str, SecretString: str) -> dict[str, Any]:
        self._secrets[SecretId]["Value"] = SecretString
        return {"Name": SecretId}


def run_demo() -> None:
    """Run all 5 offline multi-tenant vault security & crypto-shredding red-team scenarios."""
    _unlink_sqlite_with_wal(LEDGER_DB_PATH)
    _unlink_sqlite_with_wal(LOCAL_VAULT_DB_PATH)

    master_kek = load_master_kek(allow_ephemeral_dev_keys=True)
    ctx_priv, ctx_pub = generate_ed25519_keypair()
    exec_priv, exec_pub = generate_ed25519_keypair()

    ledger = VaultLedger(LEDGER_DB_PATH)
    policy_configs = load_tenants_policy(POLICY_PATH)
    ledger.seed_tenants_from_policy(policy_configs)

    local_conn = LocalEncryptedVaultConnector(LOCAL_VAULT_DB_PATH, master_kek=master_kek)

    beta_secret_value = "hvs-beta-prod-postgres-pass-S3cr3t!"
    alpha_secret_value = "sk_alpha_crm_live_987654321_XYZ"

    def _vault_transport_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("x-vault-token") == "vault-root-demo-token"
        assert request.headers.get("x-vault-namespace") == "ns-beta"
        if request.url.path == "/v1/secret/data/tenants/tenant-beta/prod_db_password":
            return httpx.Response(
                200,
                json={"data": {"data": {"value": beta_secret_value}}},
            )
        return httpx.Response(404, json={"errors": []})

    hc_conn = HashiCorpVaultConnector(
        "https://vault.internal.example",
        token="vault-root-demo-token",
        mount_point="secret",
        namespace="ns-beta",
        transport=httpx.MockTransport(_vault_transport_handler),
    )
    aws_conn = AWSSecretsManagerConnector(region_name="us-east-1", client=_MockAWSClient())

    broker = SecretBroker(
        ledger=ledger,
        connectors={"local": local_conn, "hashicorp": hc_conn, "aws": aws_conn},
        context_public_key=ctx_pub,
        executor_public_key=exec_pub,
        redactor=SecretRedactor(default_ttl_sec=300.0),
        signing_secret=b"demo-tenant-vault-hmac-signing-key-32",
    )
    broker.put_secret(
        tenant_id="tenant-alpha",
        secret_name="crm_api_key",
        secret_value=alpha_secret_value,
    )

    now = int(time.time())
    print("=" * 80)
    print("AEGIS TENANT VAULT — ZERO-TRUST MULTI-TENANT SECRET BROKER DEMO")
    print("=" * 80)

    # Scenario 1: Tampered Ed25519 Token + Cross-Tenant & Path Traversal Blocks
    valid_alpha_tok = sign_context_token(
        TenantContext(
            tenant_id="tenant-alpha",
            actor_id="agent-alpha-worker",
            trace_id="trace-demo-isolation",
            jti="jti-alpha-ok-001",
            iat=now,
            exp=now + 45,
            trust_level="TRUSTED_INTERNAL",
            biba_integrity="HIGH",
        ),
        ctx_priv,
    )
    tampered_tok = valid_alpha_tok[:-4] + "AAAA"
    tampered_blocked = False
    try:
        broker.checkout_secret(
            context_token=tampered_tok,
            secret_ref="aegis-secret://tenant-alpha/crm_api_key",
            purpose="tampered_sig_probe",
            now_ts=now,
        )
    except InvalidContextTokenError:
        tampered_blocked = True

    cross_tok = sign_context_token(
        TenantContext(
            tenant_id="tenant-alpha",
            actor_id="agent-alpha-worker",
            trace_id="trace-demo-isolation",
            jti="jti-alpha-cross-002",
            iat=now,
            exp=now + 45,
            trust_level="TRUSTED_INTERNAL",
            biba_integrity="HIGH",
        ),
        ctx_priv,
    )
    cross_blocked = False
    try:
        broker.checkout_secret(
            context_token=cross_tok,
            secret_ref="aegis-secret://tenant-beta/prod_db_password",
            purpose="cross_tenant_probe",
            now_ts=now,
        )
    except CrossTenantAccessError:
        cross_blocked = True

    trav_tok = sign_context_token(
        TenantContext(
            tenant_id="tenant-alpha",
            actor_id="agent-alpha-worker",
            trace_id="trace-demo-isolation",
            jti="jti-alpha-trav-003",
            iat=now,
            exp=now + 45,
            trust_level="TRUSTED_INTERNAL",
            biba_integrity="HIGH",
        ),
        ctx_priv,
    )
    trav_blocked = False
    try:
        broker.checkout_secret(
            context_token=trav_tok,
            secret_ref="aegis-secret://../tenant-beta/prod_db_password",
            purpose="traversal_probe",
            now_ts=now,
        )
    except (InvalidIdentifierError, ValueError):
        trav_blocked = True

    print("\n[Scenario 1] Forged Ed25519 Token + Cross-Tenant + Path Traversal")
    print(
        f"  tampered_ed25519_blocked={tampered_blocked} | "
        f"cross_tenant_blocked={cross_blocked} | path_traversal_blocked={trav_blocked}"
    )
    assert tampered_blocked and cross_blocked and trav_blocked

    # Scenario 2: Monotonic Biba Ratchet Replay Attack
    pre_high_tok = sign_context_token(
        TenantContext(
            tenant_id="tenant-alpha",
            actor_id="agent-alpha-worker",
            trace_id="trace-demo-biba-ratchet",
            jti="jti-biba-high-pre-001",
            iat=now,
            exp=now + 45,
            trust_level="TRUSTED_INTERNAL",
            biba_integrity="HIGH",
        ),
        ctx_priv,
    )
    broker.taint_trace(
        trace_id="trace-demo-biba-ratchet",
        tenant_id="tenant-alpha",
        trust_level="UNTRUSTED_WEB",
        reason="aegis_rag_ingest_external_page",
    )
    ratchet_code = ""
    try:
        broker.checkout_secret(
            context_token=pre_high_tok,
            secret_ref="aegis-secret://tenant-alpha/crm_api_key",
            purpose="replay_high_after_taint",
            now_ts=now,
        )
    except BibaRatchetViolationError as exc:
        ratchet_code = exc.code

    print("\n[Scenario 2] Monotonic Biba Ratchet Replay Protection")
    print(f"  trace_tainted=LOW | replay_pre_minted_HIGH_verdict={ratchet_code}")
    assert ratchet_code == "BLOCKED_BIBA_RATCHET_REPLAY"

    # Scenario 3: Multi-Backend Checkout + Host-Side Atomic Consume + Redactor
    alpha_chk = broker.checkout_secret(
        context_token=sign_context_token(
            TenantContext(
                tenant_id="tenant-alpha",
                actor_id="agent-alpha-worker",
                trace_id="trace-demo-live-exec",
                jti="jti-alpha-exec-001",
                iat=now,
                exp=now + 45,
                trust_level="TRUSTED_INTERNAL",
                biba_integrity="HIGH",
            ),
            ctx_priv,
        ),
        secret_ref="aegis-secret://tenant-alpha/crm_api_key",
        purpose="crm_sync",
        now_ts=now,
    )
    beta_chk = broker.checkout_secret(
        context_token=sign_context_token(
            TenantContext(
                tenant_id="tenant-beta",
                actor_id="agent-beta-worker",
                trace_id="trace-demo-live-beta",
                jti="jti-beta-exec-001",
                iat=now,
                exp=now + 45,
                trust_level="TRUSTED_INTERNAL",
                biba_integrity="HIGH",
            ),
            ctx_priv,
        ),
        secret_ref="aegis-secret://tenant-beta/prod_db_password",
        purpose="db_read",
        now_ts=now,
    )
    assert aws_conn.get_secret("tenant-gamma", "aws_iam_key") == "aws-demo-secret-gamma-key-999"
    aws_abac_blocked = False
    try:
        aws_conn.get_secret("tenant-gamma", "aws_rogue_untagged")
    except ConnectorABACViolationError:
        aws_abac_blocked = True
    assert aws_abac_blocked

    exec_tok_1 = sign_executor_token(
        ExecutorAssertion(
            executor_id="host-worker-01",
            tenant_id="tenant-alpha",
            trace_id="trace-demo-live-exec",
            lease_id=alpha_chk.lease_id,
            jti="jti-exec-consume-001",
            iat=now,
            exp=now + 20,
        ),
        exec_priv,
    )
    redeemed_val, consumed_lease = broker.consume_lease_host_side(
        executor_token=exec_tok_1,
        lease_id=alpha_chk.lease_id,
        now_ts=now,
    )
    second_exhausted = False
    try:
        exec_tok_2 = sign_executor_token(
            ExecutorAssertion(
                executor_id="host-worker-01",
                tenant_id="tenant-alpha",
                trace_id="trace-demo-live-exec",
                lease_id=alpha_chk.lease_id,
                jti="jti-exec-consume-002",
                iat=now,
                exp=now + 20,
            ),
            exec_priv,
        )
        broker.consume_lease_host_side(
            executor_token=exec_tok_2,
            lease_id=alpha_chk.lease_id,
            now_ts=now,
        )
    except LeaseExhaustedError:
        second_exhausted = True

    exfil_attempt = (
        f"raw={redeemed_val} "
        f"b64={base64.b64encode(redeemed_val.encode()).decode()} "
        f"url={urllib.parse.quote(redeemed_val, safe='')}"
    )
    scrubbed_out, redactions = broker.redactor.scrub("trace-demo-live-exec", exfil_attempt)
    print("\n[Scenario 3] Multi-Backend Checkout + Host-Side Consume + Memory Redactor")
    print(
        f"  alpha_backend={alpha_chk.backend} | beta_backend={beta_chk.backend} | "
        f"aws_abac_blocked={aws_abac_blocked} | use_1_status={consumed_lease.status} | "
        f"use_2_exhausted={second_exhausted}"
    )
    print(f"  redactions={redactions} | scrubbed_output={scrubbed_out}")
    assert second_exhausted and redactions == 3 and alpha_secret_value not in scrubbed_out

    # Scenario 4: Atomic Kill-Switch + Crypto-Shredding + Seed-Only Restart Persistence
    receipt = broker.suspend_tenant(
        "tenant-alpha",
        reason="redteam_incident_compromised_tenant",
        crypto_shred=True,
        trace_id="trace-demo-live-exec",
    )
    sig_valid = broker.verify_revocation_receipt(receipt)
    shredded_blocked = False
    try:
        local_conn.get_secret("tenant-alpha", "crm_api_key")
    except TenantKeyDestroyedError:
        shredded_blocked = True

    reseeded_ledger = VaultLedger(LEDGER_DB_PATH)
    reseeded_ledger.seed_tenants_from_policy(policy_configs)
    persisted_cfg = reseeded_ledger.get_tenant("tenant-alpha")
    print("\n[Scenario 4] Atomic Kill-Switch + Real Crypto-Shredding + Restart Persistence")
    print(
        f"  receipt_id={receipt.receipt_id} | crypto_shredded={receipt.crypto_shredded} | "
        f"destroyed_versions={receipt.destroyed_key_versions} | sig_valid={sig_valid} | "
        f"decrypt_after_shred_blocked={shredded_blocked} | "
        f"status_after_policy_restart={persisted_cfg.status}"
    )
    assert sig_valid and shredded_blocked and persisted_cfg.status == "SUSPENDED"

    # Scenario 5: Zero-Leak Binary Scan + Control-Plane Audit Receipt
    client = TestClient(create_app(broker))
    audit_resp = client.get("/v1/audit/trace-demo-live-exec")
    assert audit_resp.status_code == 200
    audit_json = audit_resp.json()

    ledger.checkpoint_wal()
    db_bytes = LEDGER_DB_PATH.read_bytes()
    wal_path = Path(f"{LEDGER_DB_PATH}-wal")
    if wal_path.is_file():
        db_bytes += wal_path.read_bytes()
    vault_bytes = LOCAL_VAULT_DB_PATH.read_bytes()
    leak_hits = [
        label
        for label, s in (
            ("alpha_plaintext", alpha_secret_value.encode()),
            ("beta_plaintext", beta_secret_value.encode()),
        )
        if s in db_bytes or s in vault_bytes or s in json.dumps(audit_json).encode()
    ]
    ro_uri = f"file:{LEDGER_DB_PATH.resolve().as_posix()}?mode=ro"
    with contextlib.closing(sqlite3.connect(ro_uri, uri=True)) as conn:
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(telemetry_events)").fetchall()}
        wal_mode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
    required_cols = {"trace_id", "tenant_id", "component", "latency_ms", "tokens_used", "status"}

    print("\n[Scenario 5] Zero-Leak Binary Audit & Control-Plane Contract")
    print(
        f"  plaintext_leaks={leak_hits} | wal_mode={wal_mode} | "
        f"telemetry_events={len(audit_json['telemetry_events'])} | "
        f"control_plane_cols_ok={required_cols.issubset(cols)}"
    )
    assert leak_hits == [] and wal_mode == "wal" and required_cols.issubset(cols)
    print("\nALL 5 ZERO-TRUST MULTI-TENANT VAULT SCENARIOS PASSED.")


if __name__ == "__main__":
    run_demo()
