"""Tests for JTI anti-replay, concurrent TOCTOU-free lease consumption, redactor TTL, and kill-switch."""

from __future__ import annotations

import base64
from pathlib import Path
import threading
import time
import urllib.parse

import pytest

from aegis_tenant_vault.broker import SecretBroker
from aegis_tenant_vault.connectors import LocalEncryptedVaultConnector, TenantKeyDestroyedError
from aegis_tenant_vault.crypto import (
    generate_ed25519_keypair,
    load_master_kek,
    sign_context_token,
    sign_executor_token,
)
from aegis_tenant_vault.ledger import LeaseExhaustedError, TokenReplayError, VaultLedger
from aegis_tenant_vault.models import ExecutorAssertion, TenantConfig, TenantContext
from aegis_tenant_vault.redactor import REDACTED_PLACEHOLDER, SecretRedactor


def _build_broker(tmp_path: Path) -> tuple[SecretBroker, Any, Any, LocalEncryptedVaultConnector, Path]:
    ledger_path = tmp_path / "ledger.db"
    vault_path = tmp_path / "local_vault.enc.db"
    master_kek = load_master_kek(allow_ephemeral_dev_keys=True)
    ctx_priv, ctx_pub = generate_ed25519_keypair()
    exec_priv, exec_pub = generate_ed25519_keypair()

    ledger = VaultLedger(ledger_path)
    configs = [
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
    ledger.seed_tenants_from_policy(configs)
    local_conn = LocalEncryptedVaultConnector(vault_path, master_kek=master_kek)

    broker = SecretBroker(
        ledger=ledger,
        connectors={"local": local_conn},
        context_public_key=ctx_pub,
        executor_public_key=exec_pub,
        signing_secret=b"unit-test-hmac-signing-secret-32b",
    )
    return broker, ctx_priv, exec_priv, local_conn, ledger_path


def test_jti_anti_replay_and_concurrent_atomic_lease_consumption(tmp_path: Path) -> None:
    broker, ctx_priv, exec_priv, _, ledger_path = _build_broker(tmp_path)
    secret_val = "live-postgres-password-alpha+99/=="
    broker.put_secret(tenant_id="tenant-alpha", secret_name="db_password", secret_value=secret_val)

    now = int(time.time())
    ctx = TenantContext(
        tenant_id="tenant-alpha",
        actor_id="agent-1",
        trace_id="trace-race-001",
        jti="jti-ctx-unique-001",
        iat=now,
        exp=now + 45,
        trust_level="TRUSTED_INTERNAL",
        biba_integrity="HIGH",
    )
    ctx_tok = sign_context_token(ctx, ctx_priv)
    chk = broker.checkout_secret(
        context_token=ctx_tok,
        secret_ref="aegis-secret://tenant-alpha/db_password",
        purpose="query_orders",
        now_ts=now,
    )

    # Context token JTI cannot be replayed
    with pytest.raises(TokenReplayError):
        broker.checkout_secret(
            context_token=ctx_tok,
            secret_ref="aegis-secret://tenant-alpha/db_password",
            purpose="replay_attack",
            now_ts=now,
        )

    # Two concurrent host executor threads race to redeem the same max_uses=1 lease
    barrier = threading.Barrier(2)
    results: list[str] = []
    errors: list[Exception] = []
    lock = threading.Lock()

    def _worker(idx: int) -> None:
        e_tok = sign_executor_token(
            ExecutorAssertion(
                executor_id=f"host-worker-{idx}",
                tenant_id="tenant-alpha",
                trace_id="trace-race-001",
                lease_id=chk.lease_id,
                jti=f"jti-exec-race-{idx}-0000",
                iat=now,
                exp=now + 20,
            ),
            exec_priv,
        )
        barrier.wait(timeout=5.0)
        try:
            val, _ = broker.consume_lease_host_side(
                executor_token=e_tok,
                lease_id=chk.lease_id,
                now_ts=now,
            )
            with lock:
                results.append(val)
        except Exception as exc:
            with lock:
                errors.append(exc)

    t1 = threading.Thread(target=_worker, args=(1,))
    t2 = threading.Thread(target=_worker, args=(2,))
    t1.start()
    t2.start()
    t1.join(timeout=10.0)
    t2.join(timeout=10.0)

    assert results == [secret_val]
    assert len(errors) == 1
    assert isinstance(errors[0], LeaseExhaustedError)

    # Zero plaintext secret anywhere in ledger DB + WAL
    broker.ledger.checkpoint_wal()
    assert secret_val.encode("utf-8") not in ledger_path.read_bytes()


def test_secret_redactor_encodings_and_ttl_eviction() -> None:
    fake_clock = [100.0]
    redactor = SecretRedactor(default_ttl_sec=10.0, clock=lambda: fake_clock[0])

    secret = "sk_live+token/99=secret"
    redactor.register("trc-red-1", secret, tenant_id="tenant-alpha")
    assert redactor.tracked_count("trc-red-1") == 1

    b64_std = base64.b64encode(secret.encode()).decode("ascii")
    b64_url = base64.urlsafe_b64encode(secret.encode()).decode("ascii").rstrip("=")
    quoted = urllib.parse.quote(secret, safe="")
    quoted_plus = urllib.parse.quote_plus(secret)

    payload = f"1:{secret} 2:{b64_std} 3:{b64_url} 4:{quoted} 5:{quoted_plus}"
    scrubbed, count = redactor.scrub("trc-red-1", payload)
    assert count == 5
    assert scrubbed == " ".join(f"{i}:{REDACTED_PLACEHOLDER}" for i in range(1, 6))

    # Advance clock past TTL -> RAM entries evicted automatically
    fake_clock[0] = 115.0
    assert redactor.tracked_count("trc-red-1") == 0
    unscrubbed, count_after = redactor.scrub("trc-red-1", payload)
    assert count_after == 0
    assert unscrubbed == payload


def test_kill_switch_crypto_shred_and_yaml_seed_only_across_restarts(tmp_path: Path) -> None:
    broker, ctx_priv, _, local_conn, ledger_path = _build_broker(tmp_path)
    broker.put_secret(
        tenant_id="tenant-alpha",
        secret_name="crm_token",
        secret_value="crm-token-alpha-001",
    )

    now = int(time.time())
    chk = broker.checkout_secret(
        context_token=sign_context_token(
            TenantContext(
                tenant_id="tenant-alpha",
                actor_id="agent-1",
                trace_id="trace-shred-1",
                jti="jti-shred-001",
                iat=now,
                exp=now + 45,
                trust_level="TRUSTED_INTERNAL",
                biba_integrity="HIGH",
            ),
            ctx_priv,
        ),
        secret_ref="aegis-secret://tenant-alpha/crm_token",
        purpose="sync",
        now_ts=now,
    )
    assert chk.lease_id.startswith("lse-")

    receipt = broker.suspend_tenant(
        "tenant-alpha",
        reason="incident_key_leak",
        crypto_shred=True,
        trace_id="trace-shred-1",
    )
    assert receipt.status == "SUSPENDED"
    assert receipt.revoked_leases_count == 1
    assert receipt.crypto_shredded is True
    assert receipt.destroyed_key_versions == [1]
    assert broker.verify_revocation_receipt(receipt) is True

    with pytest.raises(TenantKeyDestroyedError):
        local_conn.get_secret("tenant-alpha", "crm_token")

    # Simulate process restart with YAML policy declaring tenant ACTIVE -> stays SUSPENDED
    restarted_ledger = VaultLedger(ledger_path)
    restarted_ledger.seed_tenants_from_policy(
        [
            TenantConfig(
                tenant_id="tenant-alpha",
                status="ACTIVE",
                backend="local",
                allowed_secret_patterns=["db_*", "crm_*"],
            )
        ]
    )
    assert restarted_ledger.get_tenant("tenant-alpha").status == "SUSPENDED"
