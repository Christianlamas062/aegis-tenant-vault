"""Public exports for `aegis-tenant-vault` Zero-Trust Multi-Tenant Secret Vault Broker."""

from __future__ import annotations

from typing import Any

from aegis_tenant_vault.broker import SecretBroker
from aegis_tenant_vault.connectors import (
    AWSSecretsManagerConnector,
    ConnectorABACViolationError,
    ConnectorAuthError,
    ConnectorError,
    ConnectorSecretNotFoundError,
    HashiCorpVaultConnector,
    LocalEncryptedVaultConnector,
    TenantKeyDestroyedError,
    VaultConnectorPort,
)
from aegis_tenant_vault.crypto import (
    CryptoError,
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
    ExecutorAssertion,
    PutSecretRequest,
    ScrubRequest,
    SecretLeaseRecord,
    SecretRef,
    SuspendTenantRequest,
    TaintTraceRequest,
    TelemetryEventRecord,
    TenantConfig,
    TenantContext,
    TenantRevocationReceipt,
)
from aegis_tenant_vault.policy import load_tenants_policy
from aegis_tenant_vault.redactor import REDACTED_PLACEHOLDER, SecretRedactor
from aegis_tenant_vault.tenant_guard import (
    BibaIntegrityViolationError,
    BibaRatchetViolationError,
    CrossTenantAccessError,
    InvalidIdentifierError,
    SecretScopeDeniedError,
    TenantGuardError,
    TenantSuspendedError,
    assert_tenant_access,
    current_tenant_context,
    scoped_tenant_context,
)

__all__ = [
    "AWSSecretsManagerConnector",
    "AuditReceipt",
    "BibaIntegrityViolationError",
    "BibaRatchetViolationError",
    "CheckoutRequest",
    "CheckoutResponse",
    "ConnectorABACViolationError",
    "ConnectorAuthError",
    "ConnectorError",
    "ConnectorSecretNotFoundError",
    "ConsumeLeaseRequest",
    "CrossTenantAccessError",
    "CryptoError",
    "ExecutorAssertion",
    "HashiCorpVaultConnector",
    "InvalidContextTokenError",
    "InvalidExecutorTokenError",
    "InvalidIdentifierError",
    "LeaseExhaustedError",
    "LeaseExpiredError",
    "LeaseNotFoundError",
    "LeaseRevokedError",
    "LocalEncryptedVaultConnector",
    "PutSecretRequest",
    "REDACTED_PLACEHOLDER",
    "ScrubRequest",
    "SecretBroker",
    "SecretLeaseRecord",
    "SecretRedactor",
    "SecretRef",
    "SecretScopeDeniedError",
    "StartupConfigError",
    "SuspendTenantRequest",
    "TaintTraceRequest",
    "TelemetryEventRecord",
    "TenantConfig",
    "TenantContext",
    "TenantGuardError",
    "TenantKeyDestroyedError",
    "TenantRevocationReceipt",
    "TenantSuspendedError",
    "TokenReplayError",
    "VaultConnectorPort",
    "VaultLedger",
    "assert_tenant_access",
    "create_app",
    "create_mcp_server",
    "current_tenant_context",
    "decrypt_secret",
    "derive_secret_dek",
    "encrypt_secret",
    "generate_ed25519_keypair",
    "generate_tenant_kek",
    "load_master_kek",
    "load_tenants_policy",
    "scoped_tenant_context",
    "sign_context_token",
    "sign_executor_token",
    "sign_manifest",
    "unwrap_tenant_kek",
    "verify_context_token",
    "verify_executor_token",
    "verify_manifest",
    "wrap_tenant_kek",
]


def __getattr__(name: str) -> Any:
    """Lazy-export servers to avoid `python -m` runpy import side effects."""
    if name == "create_app":
        from aegis_tenant_vault.api import create_app

        return create_app
    if name == "create_mcp_server":
        from aegis_tenant_vault.mcp_server import create_mcp_server

        return create_mcp_server
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
