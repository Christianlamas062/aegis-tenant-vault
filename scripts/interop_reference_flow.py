"""Deterministic offline 6-step Aegis <-> BoundaryAttest reference runner.

Executes three offline scenarios using synthetic Ed25519 test keypairs and strict
RFC 8785 (JCS) canonicalization (zero real secrets, zero network calls, zero runtime
coupling to BoundaryAttest):
  1. happy_path
  2. negative_role_swap
  3. negative_biba_or_digest_mismatch
"""

from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import sys
from typing import Any

_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from aegis_tenant_vault.jcs_interop import (  # noqa: E402
    BibaPolicyViolationError,
    ROLE_DOWNSTREAM,
    ROLE_HOST,
    ReceiptVerificationError,
    SignerRoleMismatchError,
    build_cross_runtime_fixture,
    deterministic_test_keypairs,
    sha256_jcs_digest,
    sign_jcs_envelope,
    trusted_test_keys_map,
    verify_causal_handoff,
    verify_jcs_envelope,
)

UNRESOLVED_OUT_OF_SCOPE: list[str] = [
    "Semantic or business-logic truth of external MCP tool responses (beyond integrity and scrubbing).",
    "Out-of-band PKI identity binding proving which legal entity or cluster owns a public key.",
    "Remote host OS, hypervisor, or kernel integrity of either Python host or TypeScript worker.",
    "Post-response retention, side-channel leakage, or downstream forwarding inside third-party APIs.",
]


def _capture_expected_rejection(
    fn: Any,
    expected_exc: type[Exception],
) -> dict[str, str]:
    try:
        fn()
    except expected_exc as exc:
        return {
            "outcome": "REJECTED_AS_EXPECTED",
            "error_type": type(exc).__name__,
            "reason": str(exc),
        }
    raise AssertionError(f"Expected {expected_exc.__name__} was not raised")


def run_happy_path() -> dict[str, Any]:
    """Execute the complete 6-step cross-runtime causal handoff happy path."""
    fixture = build_cross_runtime_fixture()
    trusted_keys = trusted_test_keys_map()
    req = fixture["outbound_request"]
    ds_receipt = fixture["downstream_receipt"]
    host_bundle = fixture["host_forensic_bundle"]

    # Synthetic opaque lease handle only; zero raw secret material ever enters context or output.
    lease_handle = {
        "lease_id": "lease-ref-20261130-001",
        "lease_ref": "aegis-secret://tenant-local-dev/billing_api_key",
        "single_use": True,
        "ttl_sec": 60,
    }

    verified = verify_causal_handoff(
        req,
        ds_receipt,
        host_bundle,
        trusted_role_keys=trusted_keys,
    )

    steps = [
        {
            "step": 1,
            "actor": "Aegis Host Authority",
            "action": "Approve clean trace and emit outbound_request + single-use opaque lease.",
            "evidence": {
                "attempt_id": req["attempt_id"],
                "trace_id": req["trace_id"],
                "biba_integrity": req["biba_integrity"],
                "lease_id": lease_handle["lease_id"],
                "lease_ref": lease_handle["lease_ref"],
                "request_digest": verified["request_digest"],
            },
        },
        {
            "step": 2,
            "actor": "HostSecretExecutor",
            "action": "Redeem single-use lease host-side and dispatch exact attempt to external MCP.",
            "evidence": {
                "attempt_id": req["attempt_id"],
                "target_host": req["target_host"],
                "request_digest": verified["request_digest"],
            },
        },
        {
            "step": 3,
            "actor": "External MCP / Downstream Executor",
            "action": "Execute call and emit Ed25519-signed downstream_receipt bound to request_digest.",
            "evidence": {
                "signer_role": ds_receipt["payload"]["signer_role"],
                "signer_kid": ds_receipt["payload"]["signer_kid"],
                "verdict": ds_receipt["payload"]["verdict"],
                "downstream_receipt_digest": verified["downstream_receipt_digest"],
            },
        },
        {
            "step": 4,
            "actor": "Aegis Host Vault Broker",
            "action": "Scrub response, verify clean Biba watermark, and seal host_forensic_bundle.",
            "evidence": {
                "signer_role": host_bundle["payload"]["signer_role"],
                "redactions": ds_receipt["payload"]["redactions"],
                "biba_watermarked_low": host_bundle["payload"]["biba_watermarked_low"],
                "final_status": host_bundle["payload"]["final_status"],
                "downstream_receipt_digest": host_bundle["payload"]["downstream_receipt_digest"],
                "host_forensic_bundle_digest": verified["host_forensic_bundle_digest"],
            },
        },
        {
            "step": 5,
            "actor": "BoundaryAttest Cross-Boundary Verifier",
            "action": "Verify RFC 8785 JCS digests, independent role Ed25519 signatures, and causal chain.",
            "evidence": {
                "canon": "RFC8785-JCS",
                "alg": "Ed25519",
                "verified_digests": verified,
            },
        },
        {
            "step": 6,
            "actor": "Verifier Output Split",
            "action": "Emit strict boundary separating actor-proved claims vs. unresolved/out-of-scope items.",
            "evidence": {
                "status": "VERIFIED",
            },
        },
    ]

    return {
        "scenario": "happy_path",
        "status": "VERIFIED",
        "steps": steps,
        "digests": verified,
        "proved": {
            "aegis_host_authority": (
                "Host authorized clean trace (biba_integrity=HIGH), issued single-use opaque lease "
                f"{lease_handle['lease_id']}, verified clean Biba watermark (false), and sealed "
                "host_forensic_bundle under host_vault_broker key."
            ),
            "downstream_mcp_executor": (
                "Downstream worker signed downstream_receipt under independent downstream_mcp_executor "
                "key bound to exact attempt_id, trace_id, tenant_id, and request_digest."
            ),
            "cross_boundary_verifier": (
                "Verified byte-exact RFC 8785 JCS canonicalization, independent role-bound Ed25519 "
                "signatures, monotonic timestamps (issued <= executed <= sealed), and causal link "
                "host_forensic_bundle -> downstream_receipt -> outbound_request."
            ),
        },
        "unresolved": list(UNRESOLVED_OUT_OF_SCOPE),
    }


def run_negative_role_swap() -> dict[str, Any]:
    """Demonstrate deterministic rejection when host_vault_broker impersonates downstream_mcp_executor."""
    fixture = build_cross_runtime_fixture()
    host_priv, _ = deterministic_test_keypairs()
    trusted_keys = trusted_test_keys_map()

    forged_downstream = sign_jcs_envelope(
        {
            "schema_version": "aegis.handoff.downstream_receipt.v1",
            "attempt_id": fixture["outbound_request"]["attempt_id"],
            "trace_id": fixture["outbound_request"]["trace_id"],
            "tenant_id": fixture["outbound_request"]["tenant_id"],
            "request_digest": fixture["request_digest"],
            "verdict": "SPOOFED_BY_HOST",
            "executed_at_unix": 1796085001,
        },
        private_key=host_priv,
        signer_role=ROLE_DOWNSTREAM,
        signer_kid="spoofed-host-as-downstream",
    )

    spoofed_role_check = _capture_expected_rejection(
        lambda: verify_jcs_envelope(
            forged_downstream,
            expected_role=ROLE_DOWNSTREAM,
            trusted_role_keys=trusted_keys,
        ),
        SignerRoleMismatchError,
    )
    cross_role_bundle_check = _capture_expected_rejection(
        lambda: verify_jcs_envelope(
            fixture["host_forensic_bundle"],
            expected_role=ROLE_DOWNSTREAM,
            trusted_role_keys=trusted_keys,
        ),
        SignerRoleMismatchError,
    )

    return {
        "scenario": "negative_role_swap",
        "status": "REJECTED_AS_EXPECTED",
        "checks": {
            "host_key_claiming_downstream_role": spoofed_role_check,
            "valid_host_bundle_submitted_as_downstream": cross_role_bundle_check,
        },
        "proved": {
            "cross_boundary_verifier": (
                "Both role-swap vectors fail deterministically with SignerRoleMismatchError: "
                "host_vault_broker key cannot forge or substitute for downstream_mcp_executor."
            ),
        },
        "unresolved": list(UNRESOLVED_OUT_OF_SCOPE),
    }


def run_negative_biba_or_digest_mismatch() -> dict[str, Any]:
    """Demonstrate deterministic rejection on causal digest tampering or LOW Biba taint."""
    fixture = build_cross_runtime_fixture()
    host_priv, downstream_priv = deterministic_test_keypairs()
    trusted_keys = trusted_test_keys_map()
    req = fixture["outbound_request"]
    ds_receipt = fixture["downstream_receipt"]

    # Case 1: Re-signed host bundle pointing to wrong downstream_receipt_digest
    bad_digest_payload = copy.deepcopy(fixture["host_forensic_bundle"]["payload"])
    bad_digest_payload["downstream_receipt_digest"] = "sha256:" + ("0" * 64)
    mismatched_bundle = sign_jcs_envelope(
        bad_digest_payload,
        private_key=host_priv,
        signer_role=ROLE_HOST,
        signer_kid="host-ed25519-test-v1",
    )
    digest_mismatch_check = _capture_expected_rejection(
        lambda: verify_causal_handoff(
            req,
            ds_receipt,
            mismatched_bundle,
            trusted_role_keys=trusted_keys,
        ),
        ReceiptVerificationError,
    )

    # Case 2: Host bundle marks biba_watermarked_low=True while claiming COMMIT_VERIFIED
    tainted_bundle_payload = copy.deepcopy(fixture["host_forensic_bundle"]["payload"])
    tainted_bundle_payload["biba_watermarked_low"] = True
    tainted_bundle = sign_jcs_envelope(
        tainted_bundle_payload,
        private_key=host_priv,
        signer_role=ROLE_HOST,
        signer_kid="host-ed25519-test-v1",
    )
    biba_watermark_check = _capture_expected_rejection(
        lambda: verify_causal_handoff(
            req,
            ds_receipt,
            tainted_bundle,
            trusted_role_keys=trusted_keys,
        ),
        BibaPolicyViolationError,
    )

    # Case 3: Outbound request carries biba_integrity=LOW across full re-signed chain
    low_req = copy.deepcopy(req)
    low_req["biba_integrity"] = "LOW"
    low_req_digest = sha256_jcs_digest(low_req)
    low_ds_payload = copy.deepcopy(ds_receipt["payload"])
    low_ds_payload["request_digest"] = low_req_digest
    low_ds = sign_jcs_envelope(
        low_ds_payload,
        private_key=downstream_priv,
        signer_role=ROLE_DOWNSTREAM,
        signer_kid="downstream-ed25519-test-v1",
    )
    low_host_payload = copy.deepcopy(fixture["host_forensic_bundle"]["payload"])
    low_host_payload["request_digest"] = low_req_digest
    low_host_payload["downstream_receipt_digest"] = sha256_jcs_digest(low_ds)
    low_host = sign_jcs_envelope(
        low_host_payload,
        private_key=host_priv,
        signer_role=ROLE_HOST,
        signer_kid="host-ed25519-test-v1",
    )
    biba_low_trace_check = _capture_expected_rejection(
        lambda: verify_causal_handoff(
            low_req,
            low_ds,
            low_host,
            trusted_role_keys=trusted_keys,
        ),
        BibaPolicyViolationError,
    )

    return {
        "scenario": "negative_biba_or_digest_mismatch",
        "status": "REJECTED_AS_EXPECTED",
        "checks": {
            "downstream_receipt_digest_mismatch": digest_mismatch_check,
            "biba_watermarked_low_commit_verified": biba_watermark_check,
            "outbound_trace_biba_low_commit_verified": biba_low_trace_check,
        },
        "proved": {
            "cross_boundary_verifier": (
                "Broken downstream_receipt_digest linkage fails with ReceiptVerificationError, and "
                "COMMIT_VERIFIED on a LOW/watermarked Biba trace fails with BibaPolicyViolationError."
            ),
        },
        "unresolved": list(UNRESOLVED_OUT_OF_SCOPE),
    }


def run_all_scenarios() -> dict[str, Any]:
    """Run all three deterministic reference scenarios and return structured output."""
    return {
        "spec": "Aegis <-> BoundaryAttest Reference Flow (RFC8785-JCS + Ed25519, Offline Synthetic Keys)",
        "scenarios": {
            "happy_path": run_happy_path(),
            "negative_role_swap": run_negative_role_swap(),
            "negative_biba_or_digest_mismatch": run_negative_biba_or_digest_mismatch(),
        },
    }


def _format_text_report(results: dict[str, Any]) -> str:
    lines: list[str] = [f"=== {results['spec']} ==="]
    for name, data in results["scenarios"].items():
        lines.append(f"\n[{name}] status={data['status']}")
        if "steps" in data:
            for item in data["steps"]:
                lines.append(f"  Step {item['step']} ({item['actor']}): {item['action']}")
        if "checks" in data:
            for check_name, check in data["checks"].items():
                lines.append(
                    f"  - {check_name}: {check['outcome']} ({check['error_type']}: {check['reason']})"
                )
        lines.append("  Proved:")
        for actor, desc in data["proved"].items():
            lines.append(f"    * {actor}: {desc}")
        lines.append("  Unresolved / Out-of-Scope:")
        for item in data["unresolved"]:
            lines.append(f"    * {item}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run offline Aegis <-> BoundaryAttest RFC 8785 + Ed25519 reference scenarios."
    )
    parser.add_argument(
        "--scenario",
        choices=[
            "all",
            "happy_path",
            "negative_role_swap",
            "negative_biba_or_digest_mismatch",
        ],
        default="all",
        help="Scenario to run (default: all).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print deterministic JSON output.",
    )
    args = parser.parse_args(argv)

    runners = {
        "happy_path": run_happy_path,
        "negative_role_swap": run_negative_role_swap,
        "negative_biba_or_digest_mismatch": run_negative_biba_or_digest_mismatch,
    }
    if args.scenario == "all":
        payload = run_all_scenarios()
    else:
        payload = {
            "spec": "Aegis <-> BoundaryAttest Reference Flow (RFC8785-JCS + Ed25519, Offline Synthetic Keys)",
            "scenarios": {args.scenario: runners[args.scenario]()},
        }

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(_format_text_report(payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
