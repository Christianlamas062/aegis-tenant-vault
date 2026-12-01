"""Secret backend connector interfaces and concrete adapters."""

from aegis_tenant_vault.connectors.aws_secrets import AWSSecretsManagerConnector
from aegis_tenant_vault.connectors.base import (
    ConnectorABACViolationError,
    ConnectorAuthError,
    ConnectorError,
    ConnectorSecretNotFoundError,
    TenantKeyDestroyedError,
    VaultConnectorPort,
)
from aegis_tenant_vault.connectors.hashicorp_vault import HashiCorpVaultConnector
from aegis_tenant_vault.connectors.local_vault import LocalEncryptedVaultConnector

__all__ = [
    "AWSSecretsManagerConnector",
    "ConnectorABACViolationError",
    "ConnectorAuthError",
    "ConnectorError",
    "ConnectorSecretNotFoundError",
    "HashiCorpVaultConnector",
    "LocalEncryptedVaultConnector",
    "TenantKeyDestroyedError",
    "VaultConnectorPort",
]
