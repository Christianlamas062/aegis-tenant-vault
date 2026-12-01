"""Declarative `tenants_policy.yaml` loader and strict validator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from aegis_tenant_vault.models import TenantConfig

DEFAULT_TENANTS_POLICY_PATH = Path(__file__).resolve().parents[2] / "config" / "tenants_policy.yaml"


def load_tenants_policy(path: str | Path | None = None) -> list[TenantConfig]:
    """Load and validate tenant seed definitions from YAML (for `INSERT OR IGNORE` seeding)."""
    target = Path(path) if path is not None else DEFAULT_TENANTS_POLICY_PATH
    if not target.is_file():
        raise FileNotFoundError(f"Tenants policy file not found: {target}")
    raw_data: Any = yaml.safe_load(target.read_text(encoding="utf-8"))
    if raw_data is None:
        return []
    if not isinstance(raw_data, dict) or not isinstance(raw_data.get("tenants"), list):
        raise ValueError(f"Expected top-level 'tenants' list in policy file: {target}")

    configs: list[TenantConfig] = []
    seen_ids: set[str] = set()
    for entry in raw_data["tenants"]:
        cfg = TenantConfig.model_validate(entry)
        if cfg.tenant_id in seen_ids:
            raise ValueError(f"Duplicate tenant_id in policy YAML: {cfg.tenant_id!r}")
        seen_ids.add(cfg.tenant_id)
        configs.append(cfg)
    return configs
