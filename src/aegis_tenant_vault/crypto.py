"""Ed25519 token signing/verification, AES-256-GCM envelope encryption, HKDF, and HMAC receipts."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import time
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from aegis_tenant_vault.models import ExecutorAssertion, TenantContext


class CryptoError(Exception):
    """Base error for cryptographic failures in `aegis-tenant-vault`."""


class StartupConfigError(CryptoError):
    """Fail-closed startup error raised when `AEGIS_MASTER_KEK` is missing or weak."""


class InvalidContextTokenError(CryptoError):
    """Raised when `X-Aegis-Context-Token` signature, claims, TTL, or expiry are invalid."""


class InvalidExecutorTokenError(CryptoError):
    """Raised when `X-Aegis-Executor-Token` signature, claims, TTL, or expiry are invalid."""


class InvalidS2SSignatureError(CryptoError):
    """Raised when S2S HMAC-SHA256 webhook headers are missing, expired, or invalid."""


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def generate_ed25519_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate a fresh Ed25519 private/public keypair."""
    priv = Ed25519PrivateKey.generate()
    return priv, priv.public_key()


def _sign_ed25519_model(payload: dict[str, Any], private_key: Ed25519PrivateKey) -> str:
    encoded_payload = _b64url_encode(_canonical_json_bytes(payload))
    sig = private_key.sign(encoded_payload.encode("ascii"))
    return f"{encoded_payload}.{_b64url_encode(sig)}"


def _verify_ed25519_token(
    token: str,
    public_key: Ed25519PublicKey,
    *,
    max_ttl_sec: int,
    now_ts: int | None,
    exc_cls: type[CryptoError],
) -> dict[str, Any]:
    if not token or not isinstance(token, str):
        raise exc_cls("Missing signed token")
    parts = token.strip().split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise exc_cls("Malformed token format; expected <payload>.<signature>")

    payload_b64, sig_b64 = parts
    try:
        sig_bytes = _b64url_decode(sig_b64)
        payload_bytes = _b64url_decode(payload_b64)
    except (ValueError, binascii.Error) as exc:
        raise exc_cls("Invalid base64url encoding in token") from exc

    if len(sig_bytes) != 64:
        raise exc_cls("Invalid Ed25519 signature length")

    try:
        public_key.verify(sig_bytes, payload_b64.encode("ascii"))
    except InvalidSignature as exc:
        raise exc_cls("Invalid Ed25519 signature") from exc

    try:
        raw_obj = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise exc_cls("Malformed JSON payload in token") from exc

    if not isinstance(raw_obj, dict):
        raise exc_cls("Token payload must be a JSON object")

    current_ts = int(time.time()) if now_ts is None else int(now_ts)
    try:
        iat = int(raw_obj["iat"])
        exp = int(raw_obj["exp"])
    except (KeyError, TypeError, ValueError) as exc:
        raise exc_cls("Token missing valid iat/exp timestamps") from exc

    if exp <= iat:
        raise exc_cls("Token exp must exceed iat")
    if (exp - iat) > max_ttl_sec:
        raise exc_cls(f"Token TTL {exp - iat}s exceeds maximum allowed {max_ttl_sec}s")
    if current_ts >= exp:
        raise exc_cls("Signed token has expired")
    if iat > current_ts + 30:
        raise exc_cls("Token issued-at timestamp is too far in the future")

    return raw_obj


def sign_context_token(ctx: TenantContext, private_key: Ed25519PrivateKey) -> str:
    """Sign a `TenantContext` payload using Ed25519 (`<b64url_json>.<b64url_sig>`)."""
    return _sign_ed25519_model(ctx.model_dump(mode="json"), private_key)


def verify_context_token(
    token: str,
    public_key: Ed25519PublicKey,
    *,
    max_ttl_sec: int = 60,
    now_ts: int | None = None,
) -> TenantContext:
    """Verify Ed25519 signature, TTL <= `max_ttl_sec`, and expiry of `X-Aegis-Context-Token`."""
    raw = _verify_ed25519_token(
        token,
        public_key,
        max_ttl_sec=max_ttl_sec,
        now_ts=now_ts,
        exc_cls=InvalidContextTokenError,
    )
    try:
        return TenantContext.model_validate(raw)
    except Exception as exc:
        raise InvalidContextTokenError(f"Invalid TenantContext claims: {exc}") from exc


def sign_executor_token(assertion: ExecutorAssertion, private_key: Ed25519PrivateKey) -> str:
    """Sign a host-side `ExecutorAssertion` using the executor's Ed25519 private key."""
    return _sign_ed25519_model(assertion.model_dump(mode="json"), private_key)


def verify_executor_token(
    token: str,
    public_key: Ed25519PublicKey,
    *,
    max_ttl_sec: int = 30,
    now_ts: int | None = None,
) -> ExecutorAssertion:
    """Verify host-side `X-Aegis-Executor-Token` signature, short TTL, and expiry."""
    raw = _verify_ed25519_token(
        token,
        public_key,
        max_ttl_sec=max_ttl_sec,
        now_ts=now_ts,
        exc_cls=InvalidExecutorTokenError,
    )
    try:
        return ExecutorAssertion.model_validate(raw)
    except Exception as exc:
        raise InvalidExecutorTokenError(f"Invalid ExecutorAssertion claims: {exc}") from exc


def load_master_kek(
    env_var: str = "AEGIS_MASTER_KEK",
    *,
    allow_ephemeral_dev_keys: bool = False,
) -> bytes:
    """Load 32-byte master KEK from env (hex or base64); fail closed unless explicit dev mode."""
    raw = (os.getenv(env_var) or "").strip()
    if not raw:
        if allow_ephemeral_dev_keys:
            return os.urandom(32)
        raise StartupConfigError(
            f"Missing {env_var}: fail-closed startup refuses unconfigured master KEK"
        )

    decoded: bytes | None = None
    if len(raw) == 64:
        try:
            decoded = bytes.fromhex(raw)
        except ValueError:
            decoded = None
    if decoded is None:
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                padded = raw + "=" * (-len(raw) % 4)
                candidate = decoder(padded.encode("ascii"))
                if len(candidate) == 32:
                    decoded = candidate
                    break
            except Exception:
                continue

    if decoded is None or len(decoded) != 32:
        raise StartupConfigError(
            f"{env_var} must decode to exactly 32 bytes (64 hex chars or 32-byte base64)"
        )
    if len(set(decoded)) < 8:
        raise StartupConfigError(f"{env_var} has insufficient entropy (weak key rejected)")
    return decoded


def generate_tenant_kek() -> bytes:
    """Generate a fresh 32-byte random per-tenant KEK."""
    return os.urandom(32)


def wrap_tenant_kek(
    master_kek: bytes,
    tenant_kek: bytes,
    tenant_id: str,
    key_version: int,
) -> tuple[bytes, bytes]:
    """Wrap a tenant's 32-byte KEK under `master_kek` using AES-256-GCM with versioned AAD."""
    nonce = os.urandom(12)
    aad = f"kek:{tenant_id}:v{key_version}".encode("utf-8")
    wrapped = AESGCM(master_kek).encrypt(nonce, tenant_kek, aad)
    return nonce, wrapped


def unwrap_tenant_kek(
    master_kek: bytes,
    wrap_nonce: bytes,
    wrapped_kek: bytes,
    tenant_id: str,
    key_version: int,
) -> bytes:
    """Unwrap a tenant's 32-byte KEK verifying strict tenant/version AAD."""
    aad = f"kek:{tenant_id}:v{key_version}".encode("utf-8")
    return AESGCM(master_kek).decrypt(wrap_nonce, wrapped_kek, aad)


def derive_secret_dek(
    tenant_kek: bytes,
    tenant_id: str,
    secret_name: str,
    key_version: int,
) -> bytes:
    """Derive per-secret 32-byte DEK via HKDF-SHA256 bound to tenant, secret name, and version."""
    info = f"aegis-secret-dek:{tenant_id}:{secret_name}:v{key_version}".encode("utf-8")
    salt = f"aegis-salt:{tenant_id}:v{key_version}".encode("utf-8")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=info,
    )
    return hkdf.derive(tenant_kek)


def encrypt_secret(dek: bytes, plaintext: str, aad: bytes) -> tuple[bytes, bytes]:
    """Encrypt plaintext secret using AES-256-GCM bound to AAD."""
    nonce = os.urandom(12)
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return nonce, ciphertext


def decrypt_secret(dek: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> str:
    """Decrypt AES-256-GCM secret payload; raises `cryptography.exceptions.InvalidTag` on tamper."""
    raw = AESGCM(dek).decrypt(nonce, ciphertext, aad)
    return raw.decode("utf-8")


def sign_manifest(payload: dict[str, Any], signing_secret: bytes) -> str:
    """Sign a canonical JSON manifest dictionary using HMAC-SHA256."""
    return hmac.new(signing_secret, _canonical_json_bytes(payload), hashlib.sha256).hexdigest()


def verify_manifest(payload: dict[str, Any], signature: str, signing_secret: bytes) -> bool:
    """Verify HMAC-SHA256 signature on canonical manifest dictionary in constant time."""
    expected = sign_manifest(payload, signing_secret)
    return hmac.compare_digest(expected, signature)


def _s2s_digest(
    node_id: str,
    ts_str: str,
    method: str,
    path: str,
    body_bytes: bytes,
    secret: str,
) -> str:
    body_sha = hashlib.sha256(body_bytes).hexdigest()
    canonical = f"{node_id}:{ts_str}:{method.upper()}:{path}:{body_sha}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


def build_s2s_headers(
    node_id: str,
    method: str,
    path: str,
    body_bytes: bytes,
    secret: str,
    *,
    now_ts: int | None = None,
) -> dict[str, str]:
    """Build signed S2S HMAC-SHA256 headers matching Control Plane protocol."""
    ts_str = str(int(time.time()) if now_ts is None else int(now_ts))
    sig = _s2s_digest(node_id, ts_str, method, path, body_bytes, secret)
    return {
        "X-Aegis-Node-Id": node_id,
        "X-Aegis-Timestamp": ts_str,
        "X-Aegis-Signature": sig,
    }


def verify_s2s_headers(
    headers: Mapping[str, str],
    method: str,
    path: str,
    body_bytes: bytes,
    secret: str,
    *,
    max_skew_sec: int = 60,
    now_ts: int | None = None,
) -> str:
    """Verify S2S HMAC-SHA256 webhook signature within 60s anti-replay skew window."""
    lowered = {k.lower(): v for k, v in headers.items()}
    node_id = (lowered.get("x-aegis-node-id") or "").strip()
    ts_str = (lowered.get("x-aegis-timestamp") or "").strip()
    sig = (lowered.get("x-aegis-signature") or "").strip()
    if not node_id or not ts_str or not sig:
        raise InvalidS2SSignatureError("Missing X-Aegis-* S2S signature headers")
    try:
        ts_val = int(ts_str)
    except ValueError as exc:
        raise InvalidS2SSignatureError("Invalid X-Aegis-Timestamp header") from exc

    cur_ts = int(time.time()) if now_ts is None else int(now_ts)
    if abs(cur_ts - ts_val) > max_skew_sec:
        raise InvalidS2SSignatureError(f"S2S timestamp skew exceeds {max_skew_sec}s")

    expected = _s2s_digest(node_id, ts_str, method, path, body_bytes, secret)
    if not hmac.compare_digest(expected.encode("utf-8"), sig.encode("utf-8")):
        raise InvalidS2SSignatureError("Invalid S2S HMAC-SHA256 signature")
    return node_id
