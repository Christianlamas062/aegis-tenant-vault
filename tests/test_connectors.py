"""Tests for LocalEncryptedVaultConnector (crypto-shredding), HashiCorp KV v2 & AWS ABAC."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import httpx
import pytest

from aegis_tenant_vault.connectors import (
    AWSSecretsManagerConnector,
    ConnectorABACViolationError,
    ConnectorAuthError,
    ConnectorSecretNotFoundError,
    HashiCorpVaultConnector,
    LocalEncryptedVaultConnector,
    TenantKeyDestroyedError,
    VaultConnectorPort,
)


def test_local_encrypted_vault_isolates_tenants_and_physically_crypto_shreds(tmp_path: Path) -> None:
    db_path = tmp_path / "local_vault.enc.db"
    master_kek = os.urandom(32)
    conn = LocalEncryptedVaultConnector(db_path, master_kek=master_kek)
    assert isinstance(conn, VaultConnectorPort)

    secret_plain = "super-sensitive-local-secret-9911"
    conn.put_secret("tenant-alpha", "db_pass", secret_plain, metadata={"env": "prod"})
    conn.put_secret("tenant-beta", "db_pass", "beta-different-secret-7722")

    assert conn.get_secret("tenant-alpha", "db_pass") == secret_plain
    assert conn.get_secret("tenant-beta", "db_pass") == "beta-different-secret-7722"

    # Zero plaintext on disk inside local_vault.enc.db
    raw_disk = db_path.read_bytes()
    assert secret_plain.encode("utf-8") not in raw_disk

    # Physical crypto-shredding destroys tenant-alpha KEK while leaving tenant-beta untouched
    versions = conn.destroy_tenant_keys("tenant-alpha")
    assert versions == [1]

    with pytest.raises(TenantKeyDestroyedError):
        conn.get_secret("tenant-alpha", "db_pass")
    assert conn.get_secret("tenant-beta", "db_pass") == "beta-different-secret-7722"


def test_hashicorp_vault_connector_enforces_namespace_and_token() -> None:
    captured: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(
            {
                "method": request.method,
                "path": request.url.path,
                "token": request.headers.get("x-vault-token", ""),
                "ns": request.headers.get("x-vault-namespace", ""),
            }
        )
        if request.headers.get("x-vault-namespace") != "ns-beta":
            return httpx.Response(403, json={"errors": ["namespace forbidden"]})
        if request.url.path == "/v1/secret/data/tenants/tenant-beta/prod_key":
            return httpx.Response(200, json={"data": {"data": {"value": "hvs-secret-value"}}})
        return httpx.Response(404, json={"errors": []})

    hc = HashiCorpVaultConnector(
        "https://vault.example.internal",
        token="hvs-token-123",
        mount_point="secret",
        namespace="ns-beta",
        transport=httpx.MockTransport(handler),
    )
    assert hc.get_secret("tenant-beta", "prod_key") == "hvs-secret-value"
    assert captured[0]["path"] == "/v1/secret/data/tenants/tenant-beta/prod_key"
    assert captured[0]["token"] == "hvs-token-123"
    assert captured[0]["ns"] == "ns-beta"

    with pytest.raises(ConnectorSecretNotFoundError):
        hc.get_secret("tenant-beta", "missing_key")

    hc_bad_ns = HashiCorpVaultConnector(
        "https://vault.example.internal",
        token="hvs-token-123",
        namespace="wrong-ns",
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(ConnectorAuthError):
        hc_bad_ns.get_secret("tenant-beta", "prod_key")


def test_aws_secrets_connector_enforces_prefix_and_abac_tenant_tag() -> None:
    class FakeAWS:
        def __init__(self) -> None:
            self.items: dict[str, dict[str, Any]] = {
                "aegis/tenant-gamma/aws_ok": {
                    "Value": "aws-secret-gamma-1",
                    "Tags": [{"Key": "tenant_id", "Value": "tenant-gamma"}],
                },
                "aegis/tenant-gamma/aws_wrong_tag": {
                    "Value": "stolen-secret",
                    "Tags": [{"Key": "tenant_id", "Value": "tenant-other"}],
                },
                "aegis/tenant-gamma/aws_no_tag": {
                    "Value": "untagged-secret",
                    "Tags": [],
                },
            }

        def describe_secret(self, SecretId: str) -> dict[str, Any]:
            if SecretId not in self.items:
                raise RuntimeError("ResourceNotFoundException")
            return {"Name": SecretId, "Tags": self.items[SecretId]["Tags"]}

        def get_secret_value(self, SecretId: str) -> dict[str, Any]:
            return {"SecretString": self.items[SecretId]["Value"]}

        def create_secret(
            self, Name: str, SecretString: str, Tags: list[dict[str, str]]
        ) -> dict[str, Any]:
            self.items[Name] = {"Value": SecretString, "Tags": Tags}
            return {"Name": Name}

        def put_secret_value(self, SecretId: str, SecretString: str) -> dict[str, Any]:
            self.items[SecretId]["Value"] = SecretString
            return {"Name": SecretId}

        def delete_secret(self, SecretId: str, ForceDeleteWithoutRecovery: bool = True) -> dict[str, Any]:
            self.items.pop(SecretId, None)
            return {"Name": SecretId}

    aws = AWSSecretsManagerConnector(region_name="us-east-1", client=FakeAWS())
    assert aws.get_secret("tenant-gamma", "aws_ok") == "aws-secret-gamma-1"

    with pytest.raises(ConnectorABACViolationError):
        aws.get_secret("tenant-gamma", "aws_wrong_tag")
    with pytest.raises(ConnectorABACViolationError):
        aws.get_secret("tenant-gamma", "aws_no_tag")
