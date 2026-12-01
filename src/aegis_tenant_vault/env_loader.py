"""Local credential & Ed25519 key auto-loader for `aegis-tenant-vault` MCP/CLI processes."""

from __future__ import annotations

import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PACKAGE_ROOT = Path(__file__).resolve().parents[2]
PROJECTS_ROOT = PACKAGE_ROOT.parent
DEFAULT_ENV_PATH = PROJECTS_ROOT / "aegis-control-plane" / ".env"
DEFAULT_KEYS_DIR = PROJECTS_ROOT / ".aegis-keys"


def load_local_env(dotenv_path: Path | None = None) -> dict[str, str]:
    """Populate missing env vars from `aegis-control-plane/.env` without overwriting existing ones."""
    explicit_env_file = (os.getenv("AEGIS_ENV_FILE") or "").strip()
    if dotenv_path is None and os.getenv("PYTEST_CURRENT_TEST") and not explicit_env_file:
        return {}

    target = dotenv_path or (Path(explicit_env_file) if explicit_env_file else DEFAULT_ENV_PATH)
    if not target.is_file():
        return {}

    loaded: dict[str, str] = {}
    for raw_line in target.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
            val = val[1:-1]
        if key:
            os.environ.setdefault(key, val)
            loaded[key] = os.environ[key]
    return loaded


def resolve_vault_paths() -> tuple[Path, Path, Path, Path]:
    """Resolve `(policy_path, ledger_db_path, vault_db_path, keys_dir)` independently of CWD."""
    policy_raw = (os.getenv("AEGIS_VAULT_POLICY_PATH") or "").strip()
    ledger_raw = (os.getenv("AEGIS_VAULT_LEDGER_PATH") or "").strip()
    secrets_raw = (os.getenv("AEGIS_VAULT_SECRETS_DB_PATH") or "").strip()
    keys_raw = (os.getenv("AEGIS_KEYS_DIR") or "").strip()

    policy_path = Path(policy_raw) if policy_raw else (PACKAGE_ROOT / "config" / "tenants_policy.yaml")
    ledger_db_path = Path(ledger_raw) if ledger_raw else (PACKAGE_ROOT / "data" / "tenant_vault_ledger.db")
    vault_db_path = Path(secrets_raw) if secrets_raw else (PACKAGE_ROOT / "data" / "local_vault.enc.db")
    keys_dir = Path(keys_raw) if keys_raw else DEFAULT_KEYS_DIR
    return policy_path, ledger_db_path, vault_db_path, keys_dir


def load_ed25519_public_key_pem(path: Path) -> Ed25519PublicKey:
    """Load and validate an Ed25519 public key PEM file."""
    loaded = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(loaded, Ed25519PublicKey):
        raise TypeError(f"Expected Ed25519 public key PEM at {path}")
    return loaded
