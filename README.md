# Aegis Tenant Vault (`aegis-tenant-vault`)

**Zero-Trust Multi-Tenant Isolation & Corporate Secret Vault Broker** built with Python 3.11+, FastAPI, Pydantic v2, `cryptography` (Ed25519, AES-256-GCM, HKDF-SHA256, HMAC-SHA256), and SQLite WAL.

---

## Core Security Invariants

1. **Cryptographically Authenticated Context (`X-Aegis-Context-Token`):**
   - Never accepts self-asserted `tenant_id` or `biba_integrity`. Every checkout requires an Ed25519-signed token (`exp - iat <= 60s`) with unique `jti` anti-replay persisted in SQLite WAL (`used_token_jtis`).
2. **Monotonic Biba Ratchet (`trace_taint_watermarks`):**
   - Once a `trace_id` touches `UNTRUSTED_WEB` / `UNTRUSTED_EMAIL` (`LOW` integrity), it is permanently downgraded in SQLite WAL. Any replay of an earlier `HIGH` token on the same `trace_id` is denied with `BLOCKED_BIBA_RATCHET_REPLAY`.
3. **Strict Host-Side Consumption Boundary (`consume_lease`):**
   - Agents receive only opaque `lease_id` handles via MCP/API. Only host-side executors holding an independent Ed25519 key (`X-Aegis-Executor-Token`) can redeem a lease via a single atomic SQLite `UPDATE` (`BEGIN IMMEDIATE`), eliminating TOCTOU double-reads.
4. **Per-Tenant Random KEK + Real Crypto-Shredding:**
   - Each tenant uses a random 32-byte KEK wrapped under `AEGIS_MASTER_KEK` (AES-256-GCM) plus HKDF-SHA256 per-secret DEKs. `suspend_tenant(..., crypto_shred=True)` physically zeroes and destroys wrapped KEKs (`DESTROYED`), making ciphertext unrecoverable forever.
5. **RAM Redactor & Fail-Closed Seed-Only Policy:**
   - `SecretRedactor` tracks redeemed values per `trace_id` with monotonic TTL eviction and censors plaintext, Base64, urlsafe Base64, and URL-encoded leaks (`[REDACTED:AEGIS_SECRET]`).
   - `tenants_policy.yaml` uses `INSERT OR IGNORE`, so restarts never reactivate `SUSPENDED` tenants.

---

## Quickstart & Verification

```bash
pip install -e .

# Run full offline test suite
pytest -v

# Execute 5-scenario Red-Team & Crypto-Shredding Demo
python scripts/redteam_demo.py

# Launch FastAPI Broker (requires AEGIS_MASTER_KEK in environment)
aegis-tenant-vault-api --host 127.0.0.1 --port 8090
```

### FastAPI Endpoints
- `GET /health` — SQLite WAL status + tenant/lease/watermark counters
- `POST /v1/tenants/{tenant_id}/secrets` — Encrypted/namespaced provisioning (never echoes secret)
- `POST /v1/traces/{trace_id}/taint` — Biba ratchet downgrade webhook for `aegis-rag-ingest` / `aegis-action-firewall`
- `POST /v1/secrets/checkout` — Requires `X-Aegis-Context-Token`; issues opaque `lease_id`
- `POST /v1/host/leases/consume` — Host-side only; requires `X-Aegis-Executor-Token`
- `POST /v1/secrets/scrub` — Redacts plaintext/Base64/URL-encoded leaks
- `POST /v1/tenants/{tenant_id}/suspend` — Atomic kill-switch + optional `crypto_shred=True` + HMAC-SHA256 receipt
- `GET /v1/audit/{trace_id}` — Telemetry + leases + Biba watermark audit receipt (zero plaintext secrets)
