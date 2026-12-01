"""Safe local CLI to seed AES-256-GCM encrypted secrets into `tenant-local-dev` without echoing secrets."""

from __future__ import annotations

import argparse
from fnmatch import fnmatch
import getpass
import json
import os
import sys

from aegis_tenant_vault.connectors.local_vault import LocalEncryptedVaultConnector
from aegis_tenant_vault.crypto import load_master_kek
from aegis_tenant_vault.env_loader import load_local_env, resolve_vault_paths
from aegis_tenant_vault.ledger import VaultLedger
from aegis_tenant_vault.models import validate_strict_identifier
from aegis_tenant_vault.policy import load_tenants_policy

_SMOKE_PLACEHOLDER_VALUE = "aegis-local-dev-smoke-placeholder-v1"


def build_arg_parser() -> argparse.ArgumentParser:
    """Build CLI parser with mutually exclusive secret input modes (never CLI literal secret)."""
    parser = argparse.ArgumentParser(
        prog="seed_local_dev_secret",
        description="Seed an encrypted secret for an active local tenant in aegis-tenant-vault.",
    )
    parser.add_argument(
        "--tenant",
        default="tenant-local-dev",
        help="Target active tenant_id (default: tenant-local-dev)",
    )
    parser.add_argument(
        "--name",
        default="dev_smoke_key",
        help="Secret name matching allowed_secret_patterns (default: dev_smoke_key)",
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--from-env",
        dest="from_env",
        default=None,
        help="Environment variable name holding the secret value",
    )
    source.add_argument(
        "--smoke-placeholder",
        action="store_true",
        help="Seed non-sensitive local smoke test placeholder value",
    )
    return parser


def _resolve_secret_value(args: argparse.Namespace) -> tuple[str, str]:
    if args.smoke_placeholder:
        return _SMOKE_PLACEHOLDER_VALUE, "smoke_placeholder"
    if args.from_env:
        env_name = str(args.from_env).strip()
        val = (os.getenv(env_name) or "").strip()
        if not val:
            raise ValueError(f"Environment variable {env_name!r} is unset or empty")
        return val, f"env:{env_name}"
    entered = getpass.getpass(
        f"Enter secret value for aegis-secret://{args.tenant}/{args.name}: "
    ).strip()
    if not entered:
        raise ValueError("Empty secret input rejected")
    return entered, "interactive_getpass"


def main(argv: list[str] | None = None) -> int:
    """Load `.env`, seed policy via INSERT OR IGNORE, validate active tenant/ABAC, and store encrypted secret."""
    args = build_arg_parser().parse_args(argv)
    tenant_id = validate_strict_identifier(str(args.tenant).strip(), "tenant_id")
    secret_name = validate_strict_identifier(str(args.name).strip(), "secret_name")

    load_local_env()
    policy_path, ledger_db_path, vault_db_path, _ = resolve_vault_paths()
    master_kek = load_master_kek(allow_ephemeral_dev_keys=False)

    ledger = VaultLedger(ledger_db_path)
    ledger.seed_tenants_from_policy(load_tenants_policy(policy_path))

    tenant_cfg = ledger.get_tenant(tenant_id)
    if tenant_cfg is None:
        raise KeyError(f"Unknown tenant_id {tenant_id!r} in policy/ledger")
    if tenant_cfg.status != "ACTIVE":
        raise PermissionError(
            f"Refusing secret seed for non-ACTIVE tenant {tenant_id!r} (status={tenant_cfg.status})"
        )
    if tenant_cfg.backend != "local":
        raise ValueError(
            f"Tenant {tenant_id!r} uses backend={tenant_cfg.backend!r}; expected 'local'"
        )
    if tenant_cfg.allowed_secret_patterns and not any(
        fnmatch(secret_name, pat) for pat in tenant_cfg.allowed_secret_patterns
    ):
        raise PermissionError(
            f"Secret name {secret_name!r} violates allowed_secret_patterns for {tenant_id!r}"
        )

    secret_value, source_tag = _resolve_secret_value(args)
    connector = LocalEncryptedVaultConnector(db_path=vault_db_path, master_kek=master_kek)
    receipt = connector.put_secret(
        tenant_id,
        secret_name,
        secret_value,
        metadata={"seeded_via": "seed_local_dev_secret", "source": source_tag},
    )

    out = {
        "ok": True,
        "tenant_id": tenant_id,
        "secret_ref": f"aegis-secret://{tenant_id}/{secret_name}",
        "key_version": int(receipt["key_version"]),
        "stored": True,
    }
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(
            json.dumps({"ok": False, "error_type": type(exc).__name__, "message": str(exc)}),
            file=sys.stderr,
        )
        raise SystemExit(1)
