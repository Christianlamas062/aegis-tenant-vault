"""Pure `httpx` HashiCorp Vault KV v2 connector enforcing `X-Vault-Token` & `X-Vault-Namespace`."""

from __future__ import annotations

from typing import Any

import httpx

from aegis_tenant_vault.connectors.base import (
    ConnectorAuthError,
    ConnectorError,
    ConnectorSecretNotFoundError,
)
from aegis_tenant_vault.models import validate_strict_identifier


class HashiCorpVaultConnector:
    """Tenant-namespaced HashiCorp Vault KV v2 client using injectable `httpx.BaseTransport`."""

    def __init__(
        self,
        base_url: str,
        *,
        token: str,
        mount_point: str = "secret",
        namespace: str | None = None,
        transport: httpx.BaseTransport | None = None,
        timeout_sec: float = 5.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._token = token
        self.mount_point = mount_point.strip("/")
        self.namespace = namespace.strip() if namespace and namespace.strip() else None
        self._transport = transport
        self._timeout = timeout_sec

    def _headers(self) -> dict[str, str]:
        hdrs = {"X-Vault-Token": self._token}
        if self.namespace:
            hdrs["X-Vault-Namespace"] = self.namespace
        return hdrs

    def _data_url(self, tenant_id: str, secret_name: str) -> str:
        validate_strict_identifier(tenant_id, "tenant_id")
        validate_strict_identifier(secret_name, "secret_name")
        return f"{self.base_url}/v1/{self.mount_point}/data/tenants/{tenant_id}/{secret_name}"

    def _metadata_url(self, tenant_id: str, secret_name: str) -> str:
        validate_strict_identifier(tenant_id, "tenant_id")
        validate_strict_identifier(secret_name, "secret_name")
        return f"{self.base_url}/v1/{self.mount_point}/metadata/tenants/{tenant_id}/{secret_name}"

    def put_secret(
        self,
        tenant_id: str,
        secret_name: str,
        secret_value: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Write secret under `/v1/{mount}/data/tenants/{tenant_id}/{secret_name}`."""
        url = self._data_url(tenant_id, secret_name)
        body = {"data": {"value": secret_value, "metadata": metadata or {}}}
        with httpx.Client(
            transport=self._transport, timeout=self._timeout, follow_redirects=False
        ) as client:
            resp = client.post(url, headers=self._headers(), json=body)
        if resp.status_code in (401, 403):
            raise ConnectorAuthError("HashiCorp Vault rejected token or namespace permissions")
        if resp.status_code not in (200, 204):
            raise ConnectorError(f"HashiCorp Vault put_secret failed with HTTP {resp.status_code}")
        return {"tenant_id": tenant_id, "secret_name": secret_name, "backend": "hashicorp"}

    def get_secret(self, tenant_id: str, secret_name: str) -> str:
        """Read KV v2 secret validating `data.data.value` within tenant namespace."""
        url = self._data_url(tenant_id, secret_name)
        with httpx.Client(
            transport=self._transport, timeout=self._timeout, follow_redirects=False
        ) as client:
            resp = client.get(url, headers=self._headers())
        if resp.status_code in (401, 403):
            raise ConnectorAuthError("HashiCorp Vault authentication/ACL denied")
        if resp.status_code == 404:
            raise ConnectorSecretNotFoundError(
                f"Vault secret not found for {tenant_id}/{secret_name}"
            )
        if resp.status_code != 200:
            raise ConnectorError(f"HashiCorp Vault get_secret failed with HTTP {resp.status_code}")
        payload = resp.json()
        try:
            value = payload["data"]["data"]["value"]
        except (TypeError, KeyError) as exc:
            raise ConnectorError("Malformed KV v2 response missing data.data.value") from exc
        if not isinstance(value, str) or not value:
            raise ConnectorError("HashiCorp Vault returned empty secret value")
        return value

    def delete_secret(self, tenant_id: str, secret_name: str) -> bool:
        """Delete KV v2 secret metadata/versions for tenant secret."""
        url = self._metadata_url(tenant_id, secret_name)
        with httpx.Client(
            transport=self._transport, timeout=self._timeout, follow_redirects=False
        ) as client:
            resp = client.delete(url, headers=self._headers())
        if resp.status_code in (401, 403):
            raise ConnectorAuthError("HashiCorp Vault delete denied")
        return resp.status_code in (200, 204)

    def health_check(self) -> dict[str, Any]:
        """Check Vault sys/health without exposing credentials."""
        url = f"{self.base_url}/v1/sys/health"
        with httpx.Client(
            transport=self._transport, timeout=self._timeout, follow_redirects=False
        ) as client:
            resp = client.get(url, headers=self._headers())
        return {"backend": "hashicorp", "status_code": resp.status_code, "namespace": self.namespace}
