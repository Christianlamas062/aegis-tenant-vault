"""Tests for path traversal, prefix collision, ContextVar isolation, and Biba ratchet."""

from __future__ import annotations

import time

import pytest

from aegis_tenant_vault.models import SecretRef, TenantConfig, TenantContext
from aegis_tenant_vault.tenant_guard import (
    BibaIntegrityViolationError,
    BibaRatchetViolationError,
    CrossTenantAccessError,
    SecretScopeDeniedError,
    TenantSuspendedError,
    assert_tenant_access,
    current_tenant_context,
    scoped_tenant_context,
)


def _cfg(tenant_id: str = "acme", *, status: str = "ACTIVE") -> TenantConfig:
    return TenantConfig(
        tenant_id=tenant_id,
        status=status,  # type: ignore[arg-type]
        backend="local",
        allowed_secret_patterns=["db_*", "crm_*"],
        require_high_biba=True,
    )


def _ctx(
    tenant_id: str = "acme",
    *,
    trace_id: str = "trc-1",
    trust_level: str = "TRUSTED_INTERNAL",
    biba_integrity: str = "HIGH",
) -> TenantContext:
    now = int(time.time())
    return TenantContext(
        tenant_id=tenant_id,
        actor_id="agent-ops",
        trace_id=trace_id,
        jti="jti-guard-test-001",
        iat=now,
        exp=now + 45,
        trust_level=trust_level,  # type: ignore[arg-type]
        biba_integrity=biba_integrity,  # type: ignore[arg-type]
    )


@pytest.mark.parametrize(
    "bad_ref",
    [
        "aegis-secret://../tenant-beta/db_pass",
        "aegis-secret://acme/../../secret",
        "aegis-secret://acme%2fother/db_pass",
        "aegis-secret://acme\\other/db_pass",
        "aegis-secret://acme/db_pass?extra=1",
        "aegis-secret://acme/db_pass#frag",
        "https://acme/db_pass",
    ],
)
def test_secret_ref_blocks_traversal_encoding_and_bad_schemes(bad_ref: str) -> None:
    with pytest.raises(ValueError):
        SecretRef.parse(bad_ref)


def test_tenant_guard_blocks_prefix_collision_biba_and_scopes() -> None:
    # Prefix collision: "acme" vs "acme-corp" must strictly fail
    ctx_acme = _ctx("acme")
    ref_acme_corp = SecretRef.parse("aegis-secret://acme-corp/db_pass")
    with pytest.raises(CrossTenantAccessError):
        assert_tenant_access(
            ctx_acme, ref_acme_corp, _cfg("acme"), trace_is_tainted=False
        )

    # Suspended tenant denied
    ref_acme = SecretRef.parse("aegis-secret://acme/db_pass")
    with pytest.raises(TenantSuspendedError):
        assert_tenant_access(
            ctx_acme, ref_acme, _cfg("acme", status="SUSPENDED"), trace_is_tainted=False
        )

    # Untrusted LOW Biba blocked
    ctx_low = _ctx("acme", trust_level="UNTRUSTED_WEB", biba_integrity="LOW")
    with pytest.raises(BibaIntegrityViolationError) as exc_low:
        assert_tenant_access(ctx_low, ref_acme, _cfg("acme"), trace_is_tainted=False)
    assert exc_low.value.code == "BLOCKED_BIBA_TAINT"

    # Monotonic Biba ratchet rejects HIGH token when trace_is_tainted=True
    with pytest.raises(BibaRatchetViolationError) as exc_ratchet:
        assert_tenant_access(ctx_acme, ref_acme, _cfg("acme"), trace_is_tainted=True)
    assert exc_ratchet.value.code == "BLOCKED_BIBA_RATCHET_REPLAY"

    # Disallowed secret pattern denied
    ref_other_secret = SecretRef.parse("aegis-secret://acme/ssh_root_key")
    with pytest.raises(SecretScopeDeniedError):
        assert_tenant_access(ctx_acme, ref_other_secret, _cfg("acme"), trace_is_tainted=False)


def test_scoped_tenant_context_restores_previous_context_on_exception() -> None:
    assert current_tenant_context.get() is None
    outer = _ctx("acme", trace_id="trc-outer")
    inner = _ctx("acme-corp", trace_id="trc-inner")

    with scoped_tenant_context(outer):
        assert current_tenant_context.get() == outer
        with pytest.raises(RuntimeError):
            with scoped_tenant_context(inner):
                assert current_tenant_context.get() == inner
                raise RuntimeError("boom")
        assert current_tenant_context.get() == outer

    assert current_tenant_context.get() is None
