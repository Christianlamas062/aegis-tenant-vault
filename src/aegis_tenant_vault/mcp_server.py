"""Agent-safe MCP server exposing ONLY lease checkout, redaction, Biba taint & health."""

from __future__ import annotations

import argparse
import logging
import os
from pathlib import Path
import sys
from typing import Any

from mcp.server.mcpserver import MCPServer

from aegis_tenant_vault.broker import SecretBroker
from aegis_tenant_vault.connectors.local_vault import LocalEncryptedVaultConnector
from aegis_tenant_vault.crypto import generate_ed25519_keypair, load_master_kek
from aegis_tenant_vault.env_loader import (
    load_ed25519_public_key_pem,
    load_local_env,
    resolve_vault_paths,
)
from aegis_tenant_vault.ledger import VaultLedger
from aegis_tenant_vault.policy import load_tenants_policy


def _build_default_broker() -> SecretBroker:
    """Build SecretBroker loading local `.env` secrets, WAL DBs, and Ed25519 public keys."""
    load_local_env()
    policy_path, ledger_db_path, vault_db_path, keys_dir = resolve_vault_paths()
    master_kek = load_master_kek(allow_ephemeral_dev_keys=False)

    ledger = VaultLedger(ledger_db_path)
    ledger.seed_tenants_from_policy(load_tenants_policy(policy_path))
    local_conn = LocalEncryptedVaultConnector(db_path=vault_db_path, master_kek=master_kek)

    ctx_pub_raw = (os.getenv("AEGIS_CONTEXT_PUBLIC_KEY_PATH") or "").strip()
    exec_pub_raw = (os.getenv("AEGIS_EXECUTOR_PUBLIC_KEY_PATH") or "").strip()
    ctx_pub_path = Path(ctx_pub_raw) if ctx_pub_raw else (keys_dir / "firewall_context_public.pem")
    exec_pub_path = Path(exec_pub_raw) if exec_pub_raw else (keys_dir / "host_executor_public.pem")

    ctx_pub = (
        load_ed25519_public_key_pem(ctx_pub_path)
        if ctx_pub_path.is_file()
        else generate_ed25519_keypair()[1]
    )
    exec_pub = (
        load_ed25519_public_key_pem(exec_pub_path)
        if exec_pub_path.is_file()
        else generate_ed25519_keypair()[1]
    )

    return SecretBroker(
        ledger=ledger,
        connectors={"local": local_conn},
        context_public_key=ctx_pub,
        executor_public_key=exec_pub,
    )


def get_tenant_vault_health(*, broker: SecretBroker) -> dict[str, Any]:
    """Return SQLite WAL status and active/suspended tenant & lease counters."""
    return {"ok": True, "service": "aegis-tenant-vault", **broker.ledger.get_health_summary()}


def request_scoped_secret_lease(
    context_token: str,
    secret_ref: str,
    purpose: str,
    *,
    broker: SecretBroker,
) -> dict[str, Any]:
    """Checkout an opaque time-bounded lease handle using a signed Ed25519 context token."""
    try:
        res = broker.checkout_secret(
            context_token=context_token,
            secret_ref=secret_ref,
            purpose=purpose,
        )
        return res.model_dump(mode="json")
    except Exception as exc:
        return {
            "ok": False,
            "error_type": type(exc).__name__,
            "message": str(exc)[:240],
        }


def scrub_agent_output(
    trace_id: str,
    text: str,
    *,
    broker: SecretBroker,
) -> dict[str, Any]:
    """Scrub plaintext, Base64, and URL-encoded secret leaks from agent output."""
    scrubbed, redactions = broker.redactor.scrub(trace_id, text)
    return {"ok": True, "scrubbed_text": scrubbed, "redactions": redactions}


def taint_current_trace(
    trace_id: str,
    tenant_id: str,
    trust_level: str = "UNTRUSTED_WEB",
    reason: str = "untrusted_rag_or_mcp_input",
    *,
    broker: SecretBroker,
) -> dict[str, Any]:
    """Permanently downgrade `trace_id` to LOW integrity in the monotonic Biba ratchet."""
    try:
        wm = broker.taint_trace(
            trace_id=trace_id,
            tenant_id=tenant_id,
            trust_level=trust_level,
            reason=reason,
        )
        return {"ok": True, "watermark": wm}
    except Exception as exc:
        return {
            "ok": False,
            "error_type": type(exc).__name__,
            "message": str(exc)[:240],
        }


def create_mcp_server(broker: SecretBroker | None = None) -> MCPServer:
    """Create `aegis-tenant-vault` MCPServer exposing only the 4 safe agent tools."""
    mcp = MCPServer("aegis-tenant-vault")
    holder: list[SecretBroker | None] = [broker]

    def _get_broker() -> SecretBroker:
        if holder[0] is None:
            holder[0] = _build_default_broker()
        return holder[0]

    @mcp.tool(name="get_tenant_vault_health")
    def tool_get_tenant_vault_health() -> dict[str, Any]:
        """Inspect vault ledger WAL status and tenant/lease counters."""
        return get_tenant_vault_health(broker=_get_broker())

    @mcp.tool(name="request_scoped_secret_lease")
    def tool_request_scoped_secret_lease(
        context_token: str,
        secret_ref: str,
        purpose: str,
    ) -> dict[str, Any]:
        """Request an opaque secret lease handle via signed Ed25519 context token (never returns secret)."""
        return request_scoped_secret_lease(
            context_token,
            secret_ref,
            purpose,
            broker=_get_broker(),
        )

    @mcp.tool(name="scrub_agent_output")
    def tool_scrub_agent_output(trace_id: str, text: str) -> dict[str, Any]:
        """Redact any leaked secrets (plaintext, Base64, URL-encoded) from text."""
        return scrub_agent_output(trace_id, text, broker=_get_broker())

    @mcp.tool(name="taint_current_trace")
    def tool_taint_current_trace(
        trace_id: str,
        tenant_id: str,
        trust_level: str = "UNTRUSTED_WEB",
        reason: str = "untrusted_rag_or_mcp_input",
    ) -> dict[str, Any]:
        """Downgrade `trace_id` permanently to LOW via monotonic Biba ratchet."""
        return taint_current_trace(
            trace_id,
            tenant_id,
            trust_level=trust_level,
            reason=reason,
            broker=_get_broker(),
        )

    return mcp


def build_arg_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser for the `aegis-tenant-vault` MCP server."""
    parser = argparse.ArgumentParser(
        prog="aegis-tenant-vault-mcp",
        description="Zero-Trust Multi-Tenant Secret Vault MCP Server (agent-safe surface)",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "streamable-http"],
        default="stdio",
        help="MCP transport mode (default: stdio)",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    """CLI entrypoint launching MCPServer."""
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, force=True)
    args = build_arg_parser().parse_args(argv)
    mcp = create_mcp_server()
    mcp.run(transport=args.transport)


if __name__ == "__main__":
    main()
