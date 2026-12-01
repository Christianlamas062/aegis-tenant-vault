"""Strict Pydantic v2 contracts for `aegis-tenant-vault` (never holds plaintext secrets in ledger/audit models)."""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

IDENTIFIER_PATTERN = r"^[a-z0-9][a-z0-9_-]{1,62}$"
IDENTIFIER_RE = re.compile(IDENTIFIER_PATTERN)


def validate_strict_identifier(value: str, field_name: str = "identifier") -> str:
    """Validate tenant or secret identifier against strict anti-traversal regex."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if "\x00" in value or ".." in value or "/" in value or "\\" in value or "%" in value:
        raise ValueError(f"Unsafe characters in {field_name}: {value!r}")
    if not IDENTIFIER_RE.fullmatch(value):
        raise ValueError(
            f"{field_name} {value!r} must match strict pattern {IDENTIFIER_PATTERN}"
        )
    return value


class SecretRef(BaseModel):
    """Parsed `aegis-secret://<tenant_id>/<secret_name>` reference."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    secret_name: str

    @field_validator("tenant_id")
    @classmethod
    def _val_tenant(cls, v: str) -> str:
        return validate_strict_identifier(v, "tenant_id")

    @field_validator("secret_name")
    @classmethod
    def _val_secret(cls, v: str) -> str:
        return validate_strict_identifier(v, "secret_name")

    @property
    def uri(self) -> str:
        return f"aegis-secret://{self.tenant_id}/{self.secret_name}"

    @classmethod
    def parse(cls, raw: str) -> SecretRef:
        """Strictly parse `aegis-secret://<tenant_id>/<secret_name>`, rejecting traversal and encoding."""
        if not isinstance(raw, str):
            raise ValueError("secret_ref must be a string")
        cleaned = raw.strip()
        prefix = "aegis-secret://"
        if not cleaned.startswith(prefix):
            raise ValueError("secret_ref must start with 'aegis-secret://'")
        remainder = cleaned[len(prefix) :]
        if any(bad in remainder for bad in ("?", "#", "@", "\\", "%", "\x00", "..")) or any(
            ch.isspace() for ch in remainder
        ):
            raise ValueError(f"Unsafe syntax inside secret_ref: {raw!r}")
        parts = remainder.split("/")
        if len(parts) != 2:
            raise ValueError(
                "secret_ref must have exact format aegis-secret://<tenant_id>/<secret_name>"
            )
        return cls(tenant_id=parts[0], secret_name=parts[1])


class TenantContext(BaseModel):
    """Cryptographically authenticated Ed25519 context claims (never self-asserted)."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    actor_id: str = Field(..., min_length=1, max_length=128)
    trace_id: str = Field(..., min_length=1, max_length=128)
    jti: str = Field(..., min_length=8, max_length=128)
    iat: int = Field(..., ge=0)
    exp: int = Field(..., gt=0)
    trust_level: Literal["TRUSTED_INTERNAL", "UNTRUSTED_WEB", "UNTRUSTED_EMAIL"]
    biba_integrity: Literal["HIGH", "LOW"]
    scopes: list[str] = Field(default_factory=list)

    @field_validator("tenant_id")
    @classmethod
    def _check_tenant(cls, v: str) -> str:
        return validate_strict_identifier(v, "tenant_id")

    @model_validator(mode="after")
    def _check_times(self) -> TenantContext:
        if self.exp <= self.iat:
            raise ValueError("Token exp must be strictly greater than iat")
        return self


class ExecutorAssertion(BaseModel):
    """Host-side executor Ed25519 assertion required exclusively at `consume_lease`."""

    model_config = ConfigDict(extra="forbid")

    executor_id: str = Field(..., min_length=1, max_length=128)
    tenant_id: str
    trace_id: str = Field(..., min_length=1, max_length=128)
    lease_id: str = Field(..., min_length=8, max_length=128)
    jti: str = Field(..., min_length=8, max_length=128)
    iat: int = Field(..., ge=0)
    exp: int = Field(..., gt=0)

    @field_validator("tenant_id")
    @classmethod
    def _check_tenant(cls, v: str) -> str:
        return validate_strict_identifier(v, "tenant_id")

    @model_validator(mode="after")
    def _check_times(self) -> ExecutorAssertion:
        if self.exp <= self.iat:
            raise ValueError("Executor assertion exp must be strictly greater than iat")
        return self


class TenantConfig(BaseModel):
    """Declarative tenant isolation, backend routing, and Biba policy record."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    status: Literal["ACTIVE", "SUSPENDED", "REVOKED"] = "ACTIVE"
    backend: Literal["local", "hashicorp", "aws"]
    vault_namespace: str | None = None
    mount_point: str = Field(default="secret", min_length=1, max_length=64)
    aws_region: str | None = None
    allowed_secret_patterns: list[str] = Field(default_factory=list)
    default_lease_ttl_sec: int = Field(default=120, ge=5, le=3600)
    max_lease_uses: int = Field(default=1, ge=1, le=100)
    require_high_biba: bool = True

    @field_validator("tenant_id")
    @classmethod
    def _check_tenant(cls, v: str) -> str:
        return validate_strict_identifier(v, "tenant_id")


class SecretLeaseRecord(BaseModel):
    """Metadata-only SQLite WAL lease record (zero secret material ever stored)."""

    model_config = ConfigDict(extra="forbid")

    lease_id: str
    trace_id: str
    tenant_id: str
    secret_ref: str
    actor_id: str
    biba_integrity: Literal["HIGH", "LOW"]
    status: Literal["ACTIVE", "EXHAUSTED", "EXPIRED", "REVOKED"]
    use_count: int = Field(..., ge=0)
    max_uses: int = Field(..., ge=1)
    expires_at: str
    created_at: str
    revoked_at: str | None = None


class CheckoutRequest(BaseModel):
    """Request to obtain an opaque bounded lease handle for a secret reference."""

    model_config = ConfigDict(extra="forbid")

    secret_ref: str = Field(..., min_length=1, max_length=256)
    purpose: str = Field(..., min_length=1, max_length=256)


class CheckoutResponse(BaseModel):
    """Opaque checkout lease returned to agents/orchestrators (zero plaintext secrets)."""

    model_config = ConfigDict(extra="forbid")

    ok: bool = True
    lease_id: str
    tenant_id: str
    trace_id: str
    secret_ref: str
    max_uses: int
    expires_at: str
    biba_integrity: Literal["HIGH", "LOW"]
    backend: Literal["local", "hashicorp", "aws"]


class ConsumeLeaseRequest(BaseModel):
    """Host-side request consuming an opaque lease handle."""

    model_config = ConfigDict(extra="forbid")

    lease_id: str = Field(..., min_length=8, max_length=128)


class PutSecretRequest(BaseModel):
    """Administrative provisioning payload to store a secret in a tenant's backend."""

    model_config = ConfigDict(extra="forbid")

    secret_name: str
    secret_value: str = Field(..., min_length=1, max_length=65536)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("secret_name")
    @classmethod
    def _check_name(cls, v: str) -> str:
        return validate_strict_identifier(v, "secret_name")


class TaintTraceRequest(BaseModel):
    """Webhook payload lowering a `trace_id` permanently via the monotonic Biba ratchet."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    trust_level: Literal["UNTRUSTED_WEB", "UNTRUSTED_EMAIL"] = "UNTRUSTED_WEB"
    reason: str = Field(default="untrusted_external_input", min_length=1, max_length=256)

    @field_validator("tenant_id")
    @classmethod
    def _check_tenant(cls, v: str) -> str:
        return validate_strict_identifier(v, "tenant_id")


class ScrubRequest(BaseModel):
    """Payload to redact raw, Base64, and URL-encoded secret leaks from agent outputs."""

    model_config = ConfigDict(extra="forbid")

    trace_id: str = Field(..., min_length=1, max_length=128)
    text: str


class SuspendTenantRequest(BaseModel):
    """Kill-switch payload suspending a tenant and optionally shredding its local KEK."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="security_incident", min_length=1, max_length=256)
    crypto_shred: bool = False
    trace_id: str | None = Field(default=None, min_length=1, max_length=128)


class TenantRevocationReceipt(BaseModel):
    """HMAC-SHA256 signed receipt proving atomic suspension, lease revocation & KEK destruction."""

    model_config = ConfigDict(extra="forbid")

    receipt_id: str
    trace_id: str
    tenant_id: str
    status: Literal["SUSPENDED", "REVOKED"]
    reason: str
    revoked_leases_count: int = Field(..., ge=0)
    crypto_shredded: bool
    destroyed_key_versions: list[int] = Field(default_factory=list)
    timestamp: str
    signature_alg: Literal["HMAC-SHA256"] = "HMAC-SHA256"
    signature: str


class TelemetryEventRecord(BaseModel):
    """Control-Plane compatible telemetry row stored in `telemetry_events`."""

    model_config = ConfigDict(extra="forbid")

    event_id: int
    trace_id: str
    tenant_id: str
    component: str
    stage: str
    latency_ms: float
    tokens_used: int
    status: str
    metadata: dict[str, Any]
    created_at: str


class AuditReceipt(BaseModel):
    """Complete auditable trace view (leases, taint watermark, and telemetry — zero secrets)."""

    model_config = ConfigDict(extra="forbid")

    trace_id: str
    watermark: dict[str, Any] | None = None
    leases: list[SecretLeaseRecord] = Field(default_factory=list)
    telemetry_events: list[TelemetryEventRecord] = Field(default_factory=list)
