"""Tests for Ed25519 tokens, fail-closed AEGIS_MASTER_KEK, HKDF/AES-GCM isolation & KEK shredding."""

from __future__ import annotations

import base64
import os
import time

from cryptography.exceptions import InvalidTag
import pytest

from aegis_tenant_vault.crypto import (
    InvalidContextTokenError,
    InvalidExecutorTokenError,
    StartupConfigError,
    decrypt_secret,
    derive_secret_dek,
    encrypt_secret,
    generate_ed25519_keypair,
    generate_tenant_kek,
    load_master_kek,
    sign_context_token,
    sign_executor_token,
    sign_manifest,
    unwrap_tenant_kek,
    verify_context_token,
    verify_executor_token,
    verify_manifest,
    wrap_tenant_kek,
)
from aegis_tenant_vault.models import ExecutorAssertion, TenantContext


def test_ed25519_context_and_executor_token_verification_and_rejections() -> None:
    priv, pub = generate_ed25519_keypair()
    _, other_pub = generate_ed25519_keypair()
    now = int(time.time())

    ctx = TenantContext(
        tenant_id="tenant-alpha",
        actor_id="agent-1",
        trace_id="trace-100",
        jti="jti-ctx-123456",
        iat=now,
        exp=now + 45,
        trust_level="TRUSTED_INTERNAL",
        biba_integrity="HIGH",
        scopes=["checkout"],
    )
    tok = sign_context_token(ctx, priv)
    parsed = verify_context_token(tok, pub, max_ttl_sec=60, now_ts=now + 10)
    assert parsed == ctx

    # Tampered signature / wrong public key / malformed payload
    with pytest.raises(InvalidContextTokenError):
        verify_context_token(tok[:-3] + "xyz", pub, now_ts=now)
    with pytest.raises(InvalidContextTokenError):
        verify_context_token(tok, other_pub, now_ts=now)
    with pytest.raises(InvalidContextTokenError):
        verify_context_token("not-a-valid-token", pub, now_ts=now)

    # Expired token rejected
    with pytest.raises(InvalidContextTokenError):
        verify_context_token(tok, pub, now_ts=now + 45)

    # Excessive TTL > 60s rejected
    long_ctx = ctx.model_copy(update={"exp": now + 120, "jti": "jti-long-123456"})
    long_tok = sign_context_token(long_ctx, priv)
    with pytest.raises(InvalidContextTokenError):
        verify_context_token(long_tok, pub, max_ttl_sec=60, now_ts=now)

    # Executor assertion verification and max_ttl=30s check
    e_priv, e_pub = generate_ed25519_keypair()
    assertion = ExecutorAssertion(
        executor_id="host-exec-1",
        tenant_id="tenant-alpha",
        trace_id="trace-100",
        lease_id="lse-1234567890",
        jti="jti-exec-123456",
        iat=now,
        exp=now + 20,
    )
    e_tok = sign_executor_token(assertion, e_priv)
    assert verify_executor_token(e_tok, e_pub, max_ttl_sec=30, now_ts=now + 5) == assertion

    long_exec = sign_executor_token(assertion.model_copy(update={"exp": now + 90}), e_priv)
    with pytest.raises(InvalidExecutorTokenError):
        verify_executor_token(long_exec, e_pub, max_ttl_sec=30, now_ts=now)


def test_master_kek_fail_closed_and_tenant_aes_gcm_isolation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AEGIS_MASTER_KEK", raising=False)
    with pytest.raises(StartupConfigError):
        load_master_kek(allow_ephemeral_dev_keys=False)

    ephemeral = load_master_kek(allow_ephemeral_dev_keys=True)
    assert len(ephemeral) == 32

    monkeypatch.setenv("AEGIS_MASTER_KEK", "00" * 32)
    with pytest.raises(StartupConfigError):
        load_master_kek(allow_ephemeral_dev_keys=False)

    good_b64 = base64.b64encode(os.urandom(32)).decode("ascii")
    monkeypatch.setenv("AEGIS_MASTER_KEK", good_b64)
    master = load_master_kek(allow_ephemeral_dev_keys=False)
    assert len(master) == 32

    # Wrap tenant KEK and encrypt secret with strict tenant AAD
    alpha_kek = generate_tenant_kek()
    beta_kek = generate_tenant_kek()
    w_nonce, w_blob = wrap_tenant_kek(master, alpha_kek, "tenant-alpha", 1)
    assert unwrap_tenant_kek(master, w_nonce, w_blob, "tenant-alpha", 1) == alpha_kek

    # Wrong tenant AAD fails AES-GCM authentication
    with pytest.raises(InvalidTag):
        unwrap_tenant_kek(master, w_nonce, w_blob, "tenant-beta", 1)

    dek_a = derive_secret_dek(alpha_kek, "tenant-alpha", "db_pass", 1)
    dek_b = derive_secret_dek(beta_kek, "tenant-beta", "db_pass", 1)
    aad_a = b"sec:tenant-alpha:db_pass:v1"
    aad_b = b"sec:tenant-beta:db_pass:v1"
    nonce, ct = encrypt_secret(dek_a, "super-secret-value", aad_a)

    assert decrypt_secret(dek_a, nonce, ct, aad_a) == "super-secret-value"
    with pytest.raises(InvalidTag):
        decrypt_secret(dek_b, nonce, ct, aad_b)
    with pytest.raises(InvalidTag):
        decrypt_secret(dek_a, nonce, ct, aad_b)

    # Manifest HMAC signing and tamper rejection
    manifest = {"tenant_id": "tenant-alpha", "status": "SUSPENDED", "count": 2}
    sig = sign_manifest(manifest, b"hmac-secret-32-bytes")
    assert verify_manifest(manifest, sig, b"hmac-secret-32-bytes") is True
    assert verify_manifest({**manifest, "count": 99}, sig, b"hmac-secret-32-bytes") is False
