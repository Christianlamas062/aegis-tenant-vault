"""Strict tenant isolation, anti-traversal validation, ContextVar scoping & Biba ratchet guard."""

from __future__ import annotations

import contextlib
from contextvars import ContextVar
from fnmatch import fnmatchcase
from typing import Iterator

from aegis_tenant_vault.models import (
    SecretRef,
    TenantConfig,
    TenantContext,
    validate_strict_identifier,
)

current_tenant_context: ContextVar[TenantContext | None] = ContextVar(
    "current_tenant_context", default=None
)


class TenantGuardError(Exception):
    """Base isolation or Biba integrity violation."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


class InvalidIdentifierError(TenantGuardError):
    """Raised on traversal, unsafe encoding, or malformed tenant/secret identifiers."""


class TenantSuspendedError(TenantGuardError):
    """Raised when attempting access against a SUSPENDED or REVOKED tenant."""


class CrossTenantAccessError(TenantGuardError):
    """Raised when `TenantContext.tenant_id` mismatches the requested `SecretRef.tenant_id`."""


class BibaRatchetViolationError(TenantGuardError):
    """Raised when a trace previously degraded to LOW attempts to replay a HIGH token."""


class BibaIntegrityViolationError(TenantGuardError):
    """Raised when an untrusted/LOW context requests privileged secrets."""


class SecretScopeDeniedError(TenantGuardError):
    """Raised when secret name is outside the tenant's `allowed_secret_patterns`."""


def validate_identifier(value: str, field_name: str = "identifier") -> str:
    """Validate identifier strictly and convert formatting issues to `InvalidIdentifierError`."""
    try:
        return validate_strict_identifier(value, field_name)
    except ValueError as exc:
        raise InvalidIdentifierError("INVALID_IDENTIFIER", str(exc)) from exc


@contextlib.contextmanager
def scoped_tenant_context(ctx: TenantContext) -> Iterator[TenantContext]:
    """Bind `TenantContext` cleanly inside `contextvars` and restore previous value in `finally`."""
    token = current_tenant_context.set(ctx)
    try:
        yield ctx
    finally:
        current_tenant_context.reset(token)


def assert_tenant_access(
    ctx: TenantContext,
    ref: SecretRef,
    tenant_cfg: TenantConfig,
    *,
    trace_is_tainted: bool,
) -> None:
    """Enforce tenant status, strict equality isolation, monotonic Biba ratchet & pattern allowlist."""
    validate_identifier(ctx.tenant_id, "ctx.tenant_id")
    validate_identifier(ref.tenant_id, "ref.tenant_id")
    validate_identifier(ref.secret_name, "ref.secret_name")

    if tenant_cfg.status != "ACTIVE":
        raise TenantSuspendedError(
            "TENANT_NOT_ACTIVE",
            f"Tenant {tenant_cfg.tenant_id!r} status is {tenant_cfg.status}",
        )

    if ctx.tenant_id != ref.tenant_id or ctx.tenant_id != tenant_cfg.tenant_id:
        raise CrossTenantAccessError(
            "CROSS_TENANT_ACCESS_DENIED",
            f"Token tenant {ctx.tenant_id!r} cannot access target tenant {ref.tenant_id!r}",
        )

    if tenant_cfg.require_high_biba:
        if trace_is_tainted:
            raise BibaRatchetViolationError(
                "BLOCKED_BIBA_RATCHET_REPLAY",
                f"Trace {ctx.trace_id!r} is permanently downgraded to LOW; HIGH privilege replay denied",
            )
        if ctx.biba_integrity != "HIGH" or ctx.trust_level != "TRUSTED_INTERNAL":
            raise BibaIntegrityViolationError(
                "BLOCKED_BIBA_TAINT",
                f"Untrusted context ({ctx.trust_level}/{ctx.biba_integrity}) cannot checkout secrets",
            )

    if not tenant_cfg.allowed_secret_patterns or not any(
        fnmatchcase(ref.secret_name, pat) for pat in tenant_cfg.allowed_secret_patterns
    ):
        raise SecretScopeDeniedError(
            "SECRET_SCOPE_DENIED",
            f"Secret {ref.secret_name!r} is not matched by allowed_secret_patterns for {tenant_cfg.tenant_id!r}",
        )
