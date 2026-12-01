"""AWS Secrets Manager connector enforcing strict `aegis/{tenant_id}/{secret_name}` prefix & ABAC tags."""

from __future__ import annotations

from typing import Any

from aegis_tenant_vault.connectors.base import (
    ConnectorABACViolationError,
    ConnectorError,
    ConnectorSecretNotFoundError,
)
from aegis_tenant_vault.models import validate_strict_identifier


class AWSSecretsManagerConnector:
    """Zero-Trust AWS Secrets Manager adapter verifying `Tags['tenant_id'] == tenant_id` before read."""

    def __init__(
        self,
        *,
        region_name: str = "us-east-1",
        client: Any | None = None,
    ) -> None:
        self.region_name = region_name
        self._client = client

    def _get_client(self) -> Any:
        if self._client is None:
            import boto3  # Lazy deferred import per engineering specification

            self._client = boto3.client("secretsmanager", region_name=self.region_name)
        return self._client

    @staticmethod
    def _secret_id(tenant_id: str, secret_name: str) -> str:
        validate_strict_identifier(tenant_id, "tenant_id")
        validate_strict_identifier(secret_name, "secret_name")
        return f"aegis/{tenant_id}/{secret_name}"

    def _assert_abac_tenant_tag(self, client: Any, secret_id: str, tenant_id: str) -> None:
        try:
            desc = client.describe_secret(SecretId=secret_id)
        except Exception as exc:
            err_name = type(exc).__name__
            if "ResourceNotFound" in err_name or "NotFound" in str(exc):
                raise ConnectorSecretNotFoundError(
                    f"AWS secret not found: {secret_id}"
                ) from exc
            raise ConnectorError(f"AWS describe_secret failed for {secret_id}") from exc

        tags_list = desc.get("Tags") or []
        tag_map = {
            str(entry["Key"]): str(entry["Value"])
            for entry in tags_list
            if isinstance(entry, dict) and "Key" in entry and "Value" in entry
        }
        tagged_tenant = tag_map.get("tenant_id")
        if tagged_tenant != tenant_id:
            raise ConnectorABACViolationError(
                f"ABAC tag violation on {secret_id}: expected Tags['tenant_id']={tenant_id!r}, got {tagged_tenant!r}"
            )

    def put_secret(
        self,
        tenant_id: str,
        secret_name: str,
        secret_value: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Create or update `aegis/{tenant_id}/{secret_name}` tagged with `tenant_id`."""
        secret_id = self._secret_id(tenant_id, secret_name)
        client = self._get_client()
        try:
            client.describe_secret(SecretId=secret_id)
            exists = True
        except Exception:
            exists = False

        if exists:
            self._assert_abac_tenant_tag(client, secret_id, tenant_id)
            client.put_secret_value(SecretId=secret_id, SecretString=secret_value)
        else:
            client.create_secret(
                Name=secret_id,
                SecretString=secret_value,
                Tags=[{"Key": "tenant_id", "Value": tenant_id}],
            )
        return {"tenant_id": tenant_id, "secret_name": secret_name, "backend": "aws"}

    def get_secret(self, tenant_id: str, secret_name: str) -> str:
        """Verify ABAC `tenant_id` tag via `describe_secret` before reading `SecretString`."""
        secret_id = self._secret_id(tenant_id, secret_name)
        client = self._get_client()
        self._assert_abac_tenant_tag(client, secret_id, tenant_id)

        resp = client.get_secret_value(SecretId=secret_id)
        val = resp.get("SecretString")
        if not isinstance(val, str) or not val:
            raise ConnectorError(f"AWS secret {secret_id} contains no SecretString")
        return val

    def delete_secret(self, tenant_id: str, secret_name: str) -> bool:
        """Verify ABAC ownership and delete secret in AWS Secrets Manager."""
        secret_id = self._secret_id(tenant_id, secret_name)
        client = self._get_client()
        self._assert_abac_tenant_tag(client, secret_id, tenant_id)
        client.delete_secret(SecretId=secret_id, ForceDeleteWithoutRecovery=True)
        return True

    def health_check(self) -> dict[str, Any]:
        """Return region availability status."""
        return {"backend": "aws", "region": self.region_name, "client_ready": True}
