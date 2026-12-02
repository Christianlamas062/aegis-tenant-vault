"""Offline RFC 8785 (JCS) + Ed25519 cross-runtime causal handoff interoperability tests.

Reciprocal TypeScript verifier harness in BoundaryAttest:
https://github.com/cullenmeyers/BoundaryAttest/tree/main/examples/aegis-native-interop-v0.1 (PR #22)
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys
from typing import Any

import pytest

from aegis_tenant_vault.jcs_interop import (
    ROLE_DOWNSTREAM,
    ROLE_HOST,
    BibaPolicyViolationError,
    JcsCanonicalizationError,
    ReceiptVerificationError,
    SignerRoleMismatchError,
    build_cross_runtime_fixture,
    canonicalize_jcs,
    deterministic_test_keypairs as _deterministic_test_keypairs,
    sha256_jcs_digest,
    sign_jcs_envelope,
    trusted_test_keys_map as _trusted_keys_map,
    verify_causal_handoff,
    verify_jcs_envelope,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNNER_SCRIPT = REPO_ROOT / "scripts" / "interop_reference_flow.py"


def test_canonicalize_jcs_utf16_key_ordering_and_whitespace() -> None:
    # Supplementary plane U+1F600 ("😀" -> UTF-16BE D8 3D DE 00) sorts BEFORE BMP U+E000 (UTF-16BE E0 00)
    # even though codepoint 0x1F600 > 0xE000 in UTF-8/codepoint sorting.
    payload = {
        "\ue000": 2,
        "😀": 1,
        "b": [True, False, None, {"z": 0, "a": "café"}],
        "a": "ok",
    }
    canon = canonicalize_jcs(payload).decode("utf-8")
    expected = '{"a":"ok","b":[true,false,null,{"a":"café","z":0}],"😀":1,"\ue000":2}'
    assert canon == expected
    assert ": " not in canon
    assert ", " not in canon


@pytest.mark.parametrize(
    "bad_value",
    [
        {"ratio": 1.5},
        {"whole_float": 1.0},
        {"nan": float("nan")},
        {"inf": float("inf")},
        {"ninf": float("-inf")},
        {"unsafe_int": 2**53},
        {"unsafe_neg": -(2**53)},
        {"bad_surrogate": "\ud800"},
    ],
)
def test_canonicalize_jcs_rejects_floats_nan_infinity_and_unsafe_values(
    bad_value: dict[str, Any],
) -> None:
    with pytest.raises(JcsCanonicalizationError):
        canonicalize_jcs(bad_value)


def test_causal_handoff_positive_verification_and_digest_linkage() -> None:
    fixture = build_cross_runtime_fixture()
    trusted_keys = _trusted_keys_map()

    verified = verify_causal_handoff(
        fixture["outbound_request"],
        fixture["downstream_receipt"],
        fixture["host_forensic_bundle"],
        trusted_role_keys=trusted_keys,
    )
    assert verified["attempt_id"] == fixture["outbound_request"]["attempt_id"]
    assert verified["request_digest"] == fixture["request_digest"]
    assert verified["downstream_receipt_digest"] == fixture["downstream_receipt_digest"]
    assert verified["host_forensic_bundle_digest"] == fixture["host_forensic_bundle_digest"]

    # Tampering request breaks request_digest linkage deterministically
    tampered_req = copy.deepcopy(fixture["outbound_request"])
    tampered_req["tool_name"] = "unauthorized_shell"
    with pytest.raises(ReceiptVerificationError, match="request_digest mismatch"):
        verify_causal_handoff(
            tampered_req,
            fixture["downstream_receipt"],
            fixture["host_forensic_bundle"],
            trusted_role_keys=trusted_keys,
        )

    # Tampering downstream_receipt breaks downstream_receipt_digest binding on host bundle
    tampered_ds = copy.deepcopy(fixture["downstream_receipt"])
    tampered_ds["payload"]["http_status"] = 500
    with pytest.raises(ReceiptVerificationError):
        verify_causal_handoff(
            fixture["outbound_request"],
            tampered_ds,
            fixture["host_forensic_bundle"],
            trusted_role_keys=trusted_keys,
        )


def test_role_swap_attack_fails_deterministically_with_signer_role_mismatch() -> None:
    fixture = build_cross_runtime_fixture()
    host_priv, downstream_priv = _deterministic_test_keypairs()
    trusted_keys = _trusted_keys_map()

    # 1. Valid host-signed bundle presented where downstream role is expected -> SignerRoleMismatchError
    with pytest.raises(SignerRoleMismatchError):
        verify_jcs_envelope(
            fixture["host_forensic_bundle"],
            expected_role=ROLE_DOWNSTREAM,
            trusted_role_keys=trusted_keys,
        )

    # 2. Valid downstream-signed receipt presented where host role is expected -> SignerRoleMismatchError
    with pytest.raises(SignerRoleMismatchError):
        verify_jcs_envelope(
            fixture["downstream_receipt"],
            expected_role=ROLE_HOST,
            trusted_role_keys=trusted_keys,
        )

    # 3. Spoofed signer_role=ROLE_DOWNSTREAM signed with host key -> SignerRoleMismatchError
    forged_downstream = sign_jcs_envelope(
        {"attempt_id": "att-swap-1", "request_digest": fixture["request_digest"]},
        private_key=host_priv,
        signer_role=ROLE_DOWNSTREAM,
        signer_kid="spoofed-host-as-downstream",
    )
    with pytest.raises(SignerRoleMismatchError):
        verify_jcs_envelope(
            forged_downstream,
            expected_role=ROLE_DOWNSTREAM,
            trusted_role_keys=trusted_keys,
        )

    # 4. Spoofed signer_role=ROLE_HOST signed with downstream key -> SignerRoleMismatchError
    forged_host = sign_jcs_envelope(
        {"attempt_id": "att-swap-2", "request_digest": fixture["request_digest"]},
        private_key=downstream_priv,
        signer_role=ROLE_HOST,
        signer_kid="spoofed-downstream-as-host",
    )
    with pytest.raises(SignerRoleMismatchError):
        verify_jcs_envelope(
            forged_host,
            expected_role=ROLE_HOST,
            trusted_role_keys=trusted_keys,
        )


def test_biba_taint_and_causal_timestamp_violations_fail_deterministically() -> None:
    fixture = build_cross_runtime_fixture()
    host_priv, downstream_priv = _deterministic_test_keypairs()
    trusted_keys = _trusted_keys_map()
    req = fixture["outbound_request"]
    ds_receipt = fixture["downstream_receipt"]

    # 1. Host bundle watermarked LOW claiming COMMIT_VERIFIED -> BibaPolicyViolationError
    tainted_host_payload = copy.deepcopy(fixture["host_forensic_bundle"]["payload"])
    tainted_host_payload["biba_watermarked_low"] = True
    tainted_host = sign_jcs_envelope(
        tainted_host_payload,
        private_key=host_priv,
        signer_role=ROLE_HOST,
        signer_kid="host-ed25519-test-v1",
    )
    with pytest.raises(BibaPolicyViolationError):
        verify_causal_handoff(
            req,
            ds_receipt,
            tainted_host,
            trusted_role_keys=trusted_keys,
        )

    # 2. Outbound request with biba_integrity=LOW claiming COMMIT_VERIFIED -> BibaPolicyViolationError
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
    with pytest.raises(BibaPolicyViolationError):
        verify_causal_handoff(
            low_req,
            low_ds,
            low_host,
            trusted_role_keys=trusted_keys,
        )

    # 3. Out-of-order causal timestamps (sealed_at_unix < executed_at_unix) -> ReceiptVerificationError
    backwards_host_payload = copy.deepcopy(fixture["host_forensic_bundle"]["payload"])
    backwards_host_payload["sealed_at_unix"] = req["issued_at_unix"] - 10
    backwards_host = sign_jcs_envelope(
        backwards_host_payload,
        private_key=host_priv,
        signer_role=ROLE_HOST,
        signer_kid="host-ed25519-test-v1",
    )
    with pytest.raises(ReceiptVerificationError, match="timestamp"):
        verify_causal_handoff(
            req,
            ds_receipt,
            backwards_host,
            trusted_role_keys=trusted_keys,
        )


def test_interop_reference_flow_script_executes_all_three_scenarios() -> None:
    json_proc = subprocess.run(
        [sys.executable, str(RUNNER_SCRIPT), "--json"],
        cwd=str(REPO_ROOT),
        check=True,
        capture_output=True,
        text=True,
    )
    data = json.loads(json_proc.stdout)
    scenarios = data["scenarios"]
    assert set(scenarios.keys()) == {
        "happy_path",
        "negative_role_swap",
        "negative_biba_or_digest_mismatch",
    }

    happy = scenarios["happy_path"]
    assert happy["status"] == "VERIFIED"
    assert [s["step"] for s in happy["steps"]] == [1, 2, 3, 4, 5, 6]
    assert len(happy["cryptographically_verified_facts"]) >= 5
    assert set(happy["signed_actor_claims"].keys()) == {
        "downstream_mcp_executor",
        "host_vault_broker",
    }
    assert len(happy["unresolved_out_of_scope"]) >= 4

    role_swap = scenarios["negative_role_swap"]
    assert role_swap["status"] == "REJECTED_AS_EXPECTED"
    assert (
        role_swap["checks"]["host_key_claiming_downstream_role"]["error_type"]
        == "SignerRoleMismatchError"
    )
    assert (
        role_swap["checks"]["valid_host_bundle_submitted_as_downstream"]["error_type"]
        == "SignerRoleMismatchError"
    )

    biba_digest = scenarios["negative_biba_or_digest_mismatch"]
    assert biba_digest["status"] == "REJECTED_AS_EXPECTED"
    assert (
        biba_digest["checks"]["downstream_receipt_digest_mismatch"]["error_type"]
        == "ReceiptVerificationError"
    )
    assert (
        biba_digest["checks"]["biba_watermarked_low_commit_verified"]["error_type"]
        == "BibaPolicyViolationError"
    )
    assert (
        biba_digest["checks"]["outbound_trace_biba_low_commit_verified"]["error_type"]
        == "BibaPolicyViolationError"
    )

    text_proc = subprocess.run(
        [sys.executable, str(RUNNER_SCRIPT)],
        cwd=str(REPO_ROOT),
        check=True,
        capture_output=True,
        text=True,
    )
    assert "[happy_path] status=VERIFIED" in text_proc.stdout
    assert "[negative_role_swap] status=REJECTED_AS_EXPECTED" in text_proc.stdout
    assert "[negative_biba_or_digest_mismatch] status=REJECTED_AS_EXPECTED" in text_proc.stdout
    assert "Cryptographically Verified Facts:" in text_proc.stdout
    assert "Signed Actor Claims (Trust-Assumption Dependent):" in text_proc.stdout
    assert "Unresolved / Out of Scope:" in text_proc.stdout
