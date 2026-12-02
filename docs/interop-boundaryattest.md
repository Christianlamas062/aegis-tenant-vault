# Aegis ↔ BoundaryAttest Cross-Runtime Interoperability Reference

This document specifies the **zero-coupling reference architecture** for cryptographic causal handoffs between **Aegis** (Python host-side authority and secret broker) and **BoundaryAttest** (TypeScript cross-boundary receipt verifier).

---

## 1. Boundary, Non-Coupling & Independent Reciprocal Verification

This integration is strictly a **wire-format and verification reference contract**. Neither system depends on or invokes the other at runtime:

- **Aegis owns host-side execution authority:**
  - Issues and enforces single-use opaque secret leases (`aegis-secret://...`) — raw credentials never enter LLM context windows.
  - Enforces the monotonic **Biba integrity ratchet** (`trace_taint_watermarks`: `HIGH` cannot revert once downgraded to `LOW`).
  - Executes host-side dispatch via `HostSecretExecutor`, performs RAM-backed response scrubbing (`SecretRedactor`), and seals `host_forensic_bundle`.
- **BoundaryAttest owns external cross-boundary verification and portable attestation:**
  - Reference TypeScript harness: [`cullenmeyers/BoundaryAttest — examples/aegis-native-interop-v0.1`](https://github.com/cullenmeyers/BoundaryAttest/tree/main/examples/aegis-native-interop-v0.1) ([PR #22](https://github.com/cullenmeyers/BoundaryAttest/pull/22), [PR #23](https://github.com/cullenmeyers/BoundaryAttest/pull/23)).
  - Reference Python implementation and offline runner in this repository: [`src/aegis_tenant_vault/jcs_interop.py`](../src/aegis_tenant_vault/jcs_interop.py) and [`scripts/interop_reference_flow.py`](../scripts/interop_reference_flow.py).
- **Independent Reciprocal Verification (Zero Runtime Coupling):**
  - Aegis's Python verifier (`aegis_tenant_vault.jcs_interop`) and BoundaryAttest's TypeScript harness (`examples/aegis-native-interop-v0.1`, PR #22 + PR #23) **independently verify the exact same native vector and role/binding invariants without calling each other at runtime** and without translating Aegis envelopes or sharing vault databases/secrets.

> [!NOTE]
> **Cross-Runtime Parity Note:** `BoundaryAttest` ([PR #23](https://github.com/cullenmeyers/BoundaryAttest/pull/23)) verifies the Aegis-native adapter-layer invariants `issued_at <= executed_at <= sealed_at` and `COMMIT_VERIFIED` requiring `biba_watermarked_low: false` directly over the native envelope. The additional outbound check (`outbound_request.biba_integrity == "LOW"` blocking `COMMIT_VERIFIED`) is intentionally maintained as an Aegis-side host policy invariant.

---

## 2. Six-Step Cross-Boundary Sequence

```mermaid
sequenceDiagram
    autonumber
    participant AegisAuth as "Aegis Host Authority"
    participant HostExec as "HostSecretExecutor"
    participant Downstream as "External MCP / Downstream Executor"
    participant Vault as "Aegis Host Vault Broker"
    participant Verifiers as "Independent Verifiers (Aegis Python + BoundaryAttest TS)"
    participant Report as "3-Tier Verification Output"

    Note over AegisAuth,HostExec: "Step 1 — Native Host Authority"
    AegisAuth->>HostExec: "Approve clean trace + issue outbound_request and Ed25519 single-use lease"

    Note over HostExec,Downstream: "Step 2 — Cross-Boundary Dispatch"
    HostExec->>Downstream: "Redeem lease host-side & dispatch exact attempt_id / request_digest"

    Note over Downstream,Vault: "Step 3 — Downstream Actor Claim"
    Downstream-->>Vault: "Return response + Ed25519 downstream_receipt (role: downstream_mcp_executor)"

    Note over Vault,Verifiers: "Step 4 — Response Scrub & Host Forensic Seal"
    Vault->>Vault: "Scrub response, verify Biba clean (biba_watermarked_low: false), seal host_forensic_bundle"
    Vault->>Verifiers: "Present identical native envelopes (outbound_request, downstream_receipt, host_forensic_bundle)"

    Note over Verifiers: "Step 5 — Reciprocal Verification (No Runtime Calls Between Python & TS)"
    Verifiers->>Verifiers: "Aegis Python & BoundaryAttest TS independently verify RFC 8785 JCS digests, role keys & invariants"

    Note over Verifiers,Report: "Step 6 — Three-Tier Verification Classification"
    Verifiers-->>Report: "Emit Cryptographically Verified Facts, Signed Actor Claims & Unresolved / Out of Scope"
```

---

## 3. Canonical Wire Contract & Invariants

1. **Deterministic RFC 8785 (JCS) Canonicalization (`canonicalize_jcs`):**
   - Keys sorted lexicographically by **UTF-16BE code units** (matching JavaScript/TypeScript string ordering even for non-BMP Unicode).
   - Zero whitespace around `,` and `:`.
   - Explicit rejection of `float`, `NaN`, `Infinity`, lone UTF-16 surrogates, and integers outside IEEE-754 safe range ($\pm(2^{53}-1)$).
2. **Chained SHA-256 Digests (`sha256:<hex>`):**
   - `downstream_receipt.payload.request_digest == sha256_jcs_digest(outbound_request)`
   - `host_forensic_bundle.payload.request_digest == sha256_jcs_digest(outbound_request)`
   - `host_forensic_bundle.payload.downstream_receipt_digest == sha256_jcs_digest(downstream_receipt)`
   - Matching `attempt_id` (`request_id`), `trace_id`, and `tenant_id` across the full chain.
3. **Role-Bound Ed25519 Separation:**
   - `host_vault_broker` and `downstream_mcp_executor` hold **independent Ed25519 keypairs**.
   - Every signed envelope binds `signer_role` and `signer_kid` inside the canonicalized signed payload. Any cross-role reuse or spoofing triggers `SignerRoleMismatchError`.
4. **Causal Timestamp & Biba Integrity Invariants:**
   - Monotonic execution clock ordering: `issued_at_unix <= executed_at_unix <= sealed_at_unix` (verified on both Aegis Python and BoundaryAttest PR #23).
   - `final_status == "COMMIT_VERIFIED"` requires `biba_watermarked_low == false` (verified on both Aegis Python and BoundaryAttest PR #23), and Aegis additionally blocks `COMMIT_VERIFIED` when `outbound_request.biba_integrity != "HIGH"` (`BibaPolicyViolationError`).

---

## 4. Three-Tier Verification Model

Every verification report separates cryptographic evidence from actor trust assumptions and external unknowns:

| Tier | Category | What It Covers | What Remains Bounded |
| :---: | :--- | :--- | :--- |
| **1** | **Cryptographically Verified Facts** | Canonical **RFC 8785 (JCS)** byte representation; SHA-256 digests (`request_digest`, `downstream_receipt_digest`, `host_forensic_bundle_digest`); causal binding across `attempt_id`/`request_id`, `trace_id`, and `tenant_id`; valid Ed25519 signatures under independently expected role keys (`host_vault_broker` vs `downstream_mcp_executor`); monotonic timestamps (`issued_at <= executed_at <= sealed_at`); and Biba invariant consistency over the signed payload (`biba_watermarked_low: false` for `COMMIT_VERIFIED`). | Holds deterministically over the exact signed payloads; does not inspect un-signed runtime state. |
| **2** | **Signed Actor Claims (Trust-Assumption Dependent)** | **Downstream receipt:** proves the expected `downstream_mcp_executor` key signed a specific claim bound to that `attempt_id`/`request_digest`. **Host bundle:** proves `host_vault_broker` signed the reported response-scrubbing count and Biba integrity status. | Does **not** independently prove that the external service's business logic ran faithfully or honestly; objective runtime truth in the host bundle still depends on the trust assumption in the host broker. |
| **3** | **Unresolved / Out of Scope** | Internal semantic correctness of the external MCP server or third-party API; side channels, secondary retention, or exfiltration outside the monitored boundary; out-of-band PKI trust proving which legal organization owns a public key; and physical, OS, hypervisor, or root compromise of the host. | Explicitly excluded from portable cryptographic attestation and must be addressed by runtime isolation, TEEs, PKI governance, and vendor audits. |

---

## 5. Scenarios Covered (`scripts/interop_reference_flow.py`)

| Scenario | Trigger / Fault Injected | Expected Outcome |
| :--- | :--- | :--- |
| **`happy_path`** | Clean trace (`biba_integrity="HIGH"`), single-use opaque lease, valid `downstream_mcp_executor` receipt, clean scrub, sealed `host_forensic_bundle` referencing exact `downstream_receipt_digest`. | `VERIFIED` — all 6 steps pass; emits digests + explicit 3-tier split (`cryptographically_verified_facts`, `signed_actor_claims`, `unresolved_out_of_scope`). |
| **`negative_role_swap`** | (1) `host_vault_broker` signs a payload claiming `signer_role="downstream_mcp_executor"`; (2) valid `host_forensic_bundle` presented where `downstream_mcp_executor` is expected. | `REJECTED_AS_EXPECTED` — fails deterministically with `SignerRoleMismatchError`. |
| **`negative_biba_or_digest_mismatch`** | (1) Re-signed `host_forensic_bundle` with mismatched `downstream_receipt_digest`; (2) `biba_watermarked_low=True` with `COMMIT_VERIFIED`; (3) full chain re-signed with `biba_integrity="LOW"` claiming `COMMIT_VERIFIED`. | `REJECTED_AS_EXPECTED` — fails deterministically with `ReceiptVerificationError` (digest mismatch) and `BibaPolicyViolationError` (Biba policy violation). |

---

## 6. Offline Verification Commands

All commands run 100% offline with deterministic synthetic test keys and zero real secrets:

```bash
# Run all 3 reference scenarios (3-tier text summary)
python scripts/interop_reference_flow.py

# Run a single scenario as canonical JSON
python scripts/interop_reference_flow.py --scenario happy_path --json

# Run the full offline RFC 8785 + Ed25519 interoperability test suite
pytest -v tests/test_cross_runtime_handoff_jcs.py
```
