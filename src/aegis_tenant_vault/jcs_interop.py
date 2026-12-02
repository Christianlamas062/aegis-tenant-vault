"""Offline RFC 8785 (JCS) + Ed25519 cross-runtime causal handoff primitives.

Zero real secrets, zero network calls, and zero external BoundaryAttest runtime dependencies.
Reciprocal TypeScript verifier harness in BoundaryAttest:
https://github.com/cullenmeyers/BoundaryAttest/tree/main/examples/aegis-native-interop-v0.1 (PR #22)
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ROLE_HOST = "host_vault_broker"
ROLE_DOWNSTREAM = "downstream_mcp_executor"

_MAX_SAFE_INT = (2**53) - 1


class JcsCanonicalizationError(ValueError):
    """Raised when input cannot be canonically serialized under strict RFC 8785 profile."""


class ReceiptVerificationError(ValueError):
    """Raised when digest, schema, causal ordering, or signature verification fails."""


class SignerRoleMismatchError(ReceiptVerificationError):
    """Raised on role-swap attacks or signer role/key mismatches."""


class BibaPolicyViolationError(ReceiptVerificationError):
    """Raised when a trace with LOW/watermarked Biba integrity claims COMMIT_VERIFIED."""


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _encode_jcs_str(value: str) -> str:
    for ch in value:
        if 0xD800 <= ord(ch) <= 0xDFFF:
            raise JcsCanonicalizationError("Lone UTF-16 surrogates are invalid in RFC 8785")
    return json.dumps(value, ensure_ascii=False)


def _canonicalize_node(node: Any) -> str:
    if node is None:
        return "null"
    if isinstance(node, bool):
        return "true" if node else "false"
    if isinstance(node, float):
        raise JcsCanonicalizationError(
            f"Floats, NaN, and Infinity are forbidden for deterministic cross-runtime JCS: {node!r}"
        )
    if isinstance(node, int):
        if abs(node) > _MAX_SAFE_INT:
            raise JcsCanonicalizationError(
                f"Integer {node} exceeds IEEE-754 safe range +/-{_MAX_SAFE_INT}"
            )
        return str(node)
    if isinstance(node, str):
        return _encode_jcs_str(node)
    if isinstance(node, (list, tuple)):
        return "[" + ",".join(_canonicalize_node(item) for item in node) + "]"
    if isinstance(node, dict):
        for k in node:
            if not isinstance(k, str):
                raise JcsCanonicalizationError(
                    f"JCS object keys must be strings, got {type(k).__name__}"
                )
        sorted_items = sorted(node.items(), key=lambda item: item[0].encode("utf-16-be"))
        encoded_pairs = [
            f"{_encode_jcs_str(k)}:{_canonicalize_node(v)}" for k, v in sorted_items
        ]
        return "{" + ",".join(encoded_pairs) + "}"
    raise JcsCanonicalizationError(f"Unsupported JCS type: {type(node).__name__}")


def canonicalize_jcs(obj: Any) -> bytes:
    """Serialize `obj` deterministically according to RFC 8785 (JCS) with UTF-16 key ordering."""
    return _canonicalize_node(obj).encode("utf-8")


def sha256_jcs_digest(obj: Any) -> str:
    """Return `sha256:<hex>` digest over RFC 8785 canonical bytes."""
    return "sha256:" + hashlib.sha256(canonicalize_jcs(obj)).hexdigest()


def deterministic_test_keypairs() -> tuple[Ed25519PrivateKey, Ed25519PrivateKey]:
    """Return deterministic synthetic Ed25519 test keypairs (host, downstream)."""
    host_seed = hashlib.sha256(b"aegis-jcs-fixture-host-ed25519-v1").digest()
    downstream_seed = hashlib.sha256(b"aegis-jcs-fixture-downstream-ed25519-v1").digest()
    return (
        Ed25519PrivateKey.from_private_bytes(host_seed),
        Ed25519PrivateKey.from_private_bytes(downstream_seed),
    )


def trusted_test_keys_map() -> dict[str, Ed25519PublicKey]:
    """Return role -> Ed25519PublicKey mapping for deterministic synthetic test keys."""
    host_priv, downstream_priv = deterministic_test_keypairs()
    return {
        ROLE_HOST: host_priv.public_key(),
        ROLE_DOWNSTREAM: downstream_priv.public_key(),
    }


def sign_jcs_envelope(
    payload: dict[str, Any],
    *,
    private_key: Ed25519PrivateKey,
    signer_role: str,
    signer_kid: str,
) -> dict[str, Any]:
    """Sign canonical RFC 8785 payload with Ed25519 bound explicitly to `signer_role`."""
    signed_payload = dict(payload)
    signed_payload["signer_role"] = signer_role
    signed_payload["signer_kid"] = signer_kid
    canonical_bytes = canonicalize_jcs(signed_payload)
    sig_bytes = private_key.sign(canonical_bytes)
    return {
        "alg": "Ed25519",
        "canon": "RFC8785-JCS",
        "payload": signed_payload,
        "payload_digest": "sha256:" + hashlib.sha256(canonical_bytes).hexdigest(),
        "signature_b64url": _b64url_encode(sig_bytes),
    }


def verify_jcs_envelope(
    envelope: dict[str, Any],
    *,
    expected_role: str,
    trusted_role_keys: dict[str, Ed25519PublicKey],
) -> dict[str, Any]:
    """Verify RFC 8785 digest, expected `signer_role`, and Ed25519 signature against role key."""
    if envelope.get("alg") != "Ed25519" or envelope.get("canon") != "RFC8785-JCS":
        raise ReceiptVerificationError("Unsupported envelope alg/canon header")
    payload = envelope.get("payload")
    if not isinstance(payload, dict):
        raise ReceiptVerificationError("Envelope payload must be a JSON object")

    canonical_bytes = canonicalize_jcs(payload)
    computed_digest = "sha256:" + hashlib.sha256(canonical_bytes).hexdigest()
    if envelope.get("payload_digest") != computed_digest:
        raise ReceiptVerificationError("Envelope payload_digest mismatch against canonical JCS")

    claimed_role = payload.get("signer_role")
    if claimed_role != expected_role:
        raise SignerRoleMismatchError(
            f"Expected signer_role={expected_role!r}, got {claimed_role!r}"
        )

    expected_pub = trusted_role_keys.get(expected_role)
    if expected_pub is None:
        raise ReceiptVerificationError(f"No trusted public key for role={expected_role!r}")

    sig_b64 = envelope.get("signature_b64url")
    if not isinstance(sig_b64, str) or not sig_b64:
        raise ReceiptVerificationError("Missing signature_b64url")
    try:
        sig_bytes = _b64url_decode(sig_b64)
    except Exception as exc:
        raise ReceiptVerificationError(f"Invalid base64url signature: {exc}") from exc

    try:
        expected_pub.verify(sig_bytes, canonical_bytes)
    except InvalidSignature as exc:
        for other_role, other_pub in trusted_role_keys.items():
            if other_role == expected_role:
                continue
            try:
                other_pub.verify(sig_bytes, canonical_bytes)
            except InvalidSignature:
                continue
            raise SignerRoleMismatchError(
                f"Signature verified under role {other_role!r}, expected {expected_role!r}"
            ) from exc
        raise ReceiptVerificationError("Invalid Ed25519 signature") from exc

    return payload


def verify_causal_handoff(
    outbound_request: dict[str, Any],
    downstream_receipt: dict[str, Any],
    host_forensic_bundle: dict[str, Any],
    *,
    trusted_role_keys: dict[str, Ed25519PublicKey],
) -> dict[str, str]:
    """Verify full causal chain, timestamps, and Biba policy across host and downstream."""
    expected_req_digest = sha256_jcs_digest(outbound_request)
    ds_payload = verify_jcs_envelope(
        downstream_receipt,
        expected_role=ROLE_DOWNSTREAM,
        trusted_role_keys=trusted_role_keys,
    )
    expected_ds_digest = sha256_jcs_digest(downstream_receipt)
    host_payload = verify_jcs_envelope(
        host_forensic_bundle,
        expected_role=ROLE_HOST,
        trusted_role_keys=trusted_role_keys,
    )

    attempt_id = str(outbound_request["attempt_id"])
    trace_id = str(outbound_request["trace_id"])
    tenant_id = str(outbound_request["tenant_id"])

    if ds_payload.get("attempt_id") != attempt_id or host_payload.get("attempt_id") != attempt_id:
        raise ReceiptVerificationError("attempt_id mismatch across causal handoff chain")
    if ds_payload.get("trace_id") != trace_id or host_payload.get("trace_id") != trace_id:
        raise ReceiptVerificationError("trace_id mismatch across causal handoff chain")
    if ds_payload.get("tenant_id") != tenant_id or host_payload.get("tenant_id") != tenant_id:
        raise ReceiptVerificationError("tenant_id mismatch across causal handoff chain")
    if ds_payload.get("request_digest") != expected_req_digest:
        raise ReceiptVerificationError("downstream_receipt request_digest mismatch")
    if host_payload.get("request_digest") != expected_req_digest:
        raise ReceiptVerificationError("host_forensic_bundle request_digest mismatch")
    if host_payload.get("downstream_receipt_digest") != expected_ds_digest:
        raise ReceiptVerificationError("host_forensic_bundle downstream_receipt_digest mismatch")

    issued_at = outbound_request.get("issued_at_unix")
    executed_at = ds_payload.get("executed_at_unix")
    sealed_at = host_payload.get("sealed_at_unix")
    if not (
        isinstance(issued_at, int)
        and isinstance(executed_at, int)
        and isinstance(sealed_at, int)
        and issued_at <= executed_at <= sealed_at
    ):
        raise ReceiptVerificationError(
            "Causal timestamp invariant violated: expected issued_at_unix <= executed_at_unix <= sealed_at_unix"
        )

    if host_payload.get("final_status") == "COMMIT_VERIFIED" and (
        host_payload.get("biba_watermarked_low") is True
        or outbound_request.get("biba_integrity") != "HIGH"
    ):
        raise BibaPolicyViolationError(
            "Biba policy violation: COMMIT_VERIFIED forbidden when biba_watermarked_low=True or biba_integrity!=HIGH"
        )

    return {
        "attempt_id": attempt_id,
        "request_digest": expected_req_digest,
        "downstream_receipt_digest": expected_ds_digest,
        "host_forensic_bundle_digest": sha256_jcs_digest(host_forensic_bundle),
    }


def build_cross_runtime_fixture() -> dict[str, Any]:
    """Build deterministic, secret-free RFC 8785 + Ed25519 cross-runtime test vector."""
    host_priv, downstream_priv = deterministic_test_keypairs()
    host_pub_raw = host_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    downstream_pub_raw = downstream_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    outbound_request = {
        "schema_version": "aegis.handoff.request.v1",
        "attempt_id": "att-jcs-20261130-001",
        "trace_id": "trace-jcs-interop-001",
        "tenant_id": "tenant-local-dev",
        "actor_id": "walkthrough-agent",
        "action": "mcp_tool_call",
        "tool_name": "billing_invoice_export",
        "target_host": "api.acme-vendor.example",
        "biba_integrity": "HIGH",
        "issued_at_unix": 1796085000,
    }
    request_digest = sha256_jcs_digest(outbound_request)

    downstream_receipt = sign_jcs_envelope(
        {
            "schema_version": "aegis.handoff.downstream_receipt.v1",
            "attempt_id": outbound_request["attempt_id"],
            "trace_id": outbound_request["trace_id"],
            "tenant_id": outbound_request["tenant_id"],
            "request_digest": request_digest,
            "executor_runtime": "node-ts-mcp-worker",
            "verdict": "EXECUTED_WITH_SCRUB",
            "http_status": 200,
            "redactions": 0,
            "executed_at_unix": 1796085001,
        },
        private_key=downstream_priv,
        signer_role=ROLE_DOWNSTREAM,
        signer_kid="downstream-ed25519-test-v1",
    )
    downstream_receipt_digest = sha256_jcs_digest(downstream_receipt)

    host_forensic_bundle = sign_jcs_envelope(
        {
            "schema_version": "aegis.handoff.host_forensic_bundle.v1",
            "attempt_id": outbound_request["attempt_id"],
            "trace_id": outbound_request["trace_id"],
            "tenant_id": outbound_request["tenant_id"],
            "request_digest": request_digest,
            "downstream_receipt_digest": downstream_receipt_digest,
            "host_runtime": "python-aegis-host-broker",
            "biba_watermarked_low": False,
            "final_status": "COMMIT_VERIFIED",
            "sealed_at_unix": 1796085002,
        },
        private_key=host_priv,
        signer_role=ROLE_HOST,
        signer_kid="host-ed25519-test-v1",
    )
    host_forensic_bundle_digest = sha256_jcs_digest(host_forensic_bundle)

    return {
        "spec": {
            "canonicalization": "RFC8785-JCS",
            "digest": "SHA-256 (prefixed sha256:<hex> over RFC 8785 UTF-8 bytes)",
            "signature": "Ed25519 over canonical RFC 8785 UTF-8 bytes of envelope.payload",
            "floats_permitted": False,
        },
        "public_keys": {
            ROLE_HOST: {
                "kid": "host-ed25519-test-v1",
                "raw_b64url": _b64url_encode(host_pub_raw),
                "raw_hex": host_pub_raw.hex(),
            },
            ROLE_DOWNSTREAM: {
                "kid": "downstream-ed25519-test-v1",
                "raw_b64url": _b64url_encode(downstream_pub_raw),
                "raw_hex": downstream_pub_raw.hex(),
            },
        },
        "outbound_request": outbound_request,
        "request_digest": request_digest,
        "downstream_receipt": downstream_receipt,
        "downstream_receipt_digest": downstream_receipt_digest,
        "host_forensic_bundle": host_forensic_bundle,
        "host_forensic_bundle_digest": host_forensic_bundle_digest,
    }
