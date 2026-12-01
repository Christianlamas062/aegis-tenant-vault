"""Decoupled `VaultConnectorPort` Protocol and typed backend security errors."""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable


class ConnectorError(Exception):
    """Base error raised by vault connectors (sanitized, zero secret values)."""


class ConnectorSecretNotFoundError(ConnectorError):
    """Raised when target tenant secret does not exist in backend."""


class ConnectorAuthError(ConnectorError):
    """Raised when backend authentication or token permissions fail."""


class ConnectorABACViolationError(ConnectorError):
    """Raised when backend ABAC tags or namespace ownership checks fail."""


class TenantKeyDestroyedError(ConnectorError):
    """Raised when a tenant's KEK was physically crypto-shredded (`DESTROYED`)."""


@runtime_checkable
class VaultConnectorPort(Protocol):
    """Hexagonal backend contract decoupling `SecretBroker` from vendor SDK specifics."""

    def put_secret(
        self,
        tenant_id: str,
        secret_name: str,
        secret_value: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Store or rotate a secret inside `tenant_id`'s isolated namespace."""
        ...

    def get_secret(self, tenant_id: str, secret_name: str) -> str:
        """Retrieve plaintext secret for `tenant_id` (host-side broker usage only)."""
        ...

    def delete_secret(self, tenant_id: str, secret_name: str) -> bool:
        """Delete target secret from backend; return True if deleted."""
        ...

    def health_check(self) -> dict[str, Any]:
        """Return sanitized backend availability status."""
        ...
