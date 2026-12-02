# Aegis ↔ BoundaryAttest Cross-Runtime Interoperability Reference

This document specifies the **zero-coupling reference architecture** for cryptographic causal handoffs between **Aegis** (Python host-side authority and secret broker) and **BoundaryAttest** (TypeScript cross-boundary receipt verifier).

---

## 1. Boundary & Non-Coupling Contract

This integration is strictly a **wire-format and verification reference contract**. Neither system depends on the other at runtime:

- **Aegis owns host-side execution authority:**
  - Issues and enforces single-use opaque secret leases (`aegis-secret://...`) — raw credentials never enter LLM context windows.
  - Enforces the monotonic **Biba integrity ratchet** (`trace_taint_watermarks`: `HIGH` cannot revert once downgraded to `LOW`).
  - Executes host-side dispatch via `HostSecretExecutor`, performs RAM-backed response scrubbing (`SecretRedactor`), and seals `host_forensic_bundle`.
- **BoundaryAttest owns external cross-boundary verification and portable attestation:**
  - Independently verifies native Aegis envelopes using canonical **RFC 8785 (JCS)** + **Ed25519** role-bound keys without translating Aegis payloads or requiring access to Aegis secrets, vault databases, or internal control planes.
  - Reference TypeScript verifier: [`cullenmeyers/BoundaryAttest — examples/aegis-native-interop-v0.1`](https://github.com/cullenmeyers/BoundaryAttest/tree/main/examples/aegis-native-interop-v0.1) ([PR #22](https://github.com/cullenmeyers/BoundaryAttest/pull/22), [PR #23](https://github.com/cullenmeyers/BoundaryAttest/pull/23) — verifies Aegis-native adapter-layer invariants: `issued_at <= executed_at <= sealed_at` and `COMMIT_VERIFIED` requiring `biba_watermarked_low: false`).
  - Reference Python implementation and offline runner in this repository: [`src/aegis_tenant_vault/jcs_interop.py`](../src/aegis_tenant_vault/jcs_interop.py) and [`scripts/interop_reference_flow.py`](../scripts/interop_reference_flow.py).

---

## 2. Six-Step Cross-Boundary Sequence

```mermaid
sequenceDiagram
    autonumber
    participant AegisAuth as "Aegis Host Authority"
    participant HostExec as "HostSecretExecutor"
    participant Downstream as "External MCP / Downstream Executor"
    participant Vault as "Aegis Host Vault Broker"
    participant Verifier as "BoundaryAttest Verifier"
    participant Report as "Proved vs Unresolved Output"

    Note over AegisAuth,HostExec: "Step 1 — Native Host Authority"
    AegisAuth->>HostExec: "Approve clean trace + issue outbound_request and Ed25519 single-use lease"

    Note over HostExec,Downstream: "Step 2 — Cross-Boundary Dispatch"
    HostExec->>Downstream: "Redeem lease host-side & dispatch exact attempt_id / request_digest"

    Note over Downstream,Vault: "Step 3 — Downstream Actor Claim"
    Downstream-->>Vault: "Return response + Ed25519 downstream_receipt (role: downstream_mcp_executor)"

    Note over Vault,Verifier: "Step 4 — Response Scrub & Host Forensic Seal"
    Vault->>Vault: "Scrub response, verify Biba clean (biba_watermarked_low: false), seal host_forensic_bundle"
    Vault->>Verifier: "Present outbound_request, downstream_receipt, host_forensic_bundle (linked by downstream_receipt_digest)"

    Note over Verifier: "Step 5 — Independent Cross-Runtime Verification"
    Verifier->>Verifier: "Verify RFC 8785 JCS SHA-256 digests, role-bound Ed25519 keys, timestamps & Biba policy"

    Note over Verifier,Report: "Step 6 — Explicit Proof Boundary"
    Verifier-->>Report: "Emit verified actor claims separated from unresolved / out-of-scope assumptions"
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
   - Matching `attempt_id`, `trace_id`, and `tenant_id` across the full chain.
3. **Role-Bound Ed25519 Separation:**
   - `host_vault_broker` and `downstream_mcp_executor` hold **independent Ed25519 keypairs**.
   - Every signed envelope binds `signer_role` and `signer_kid` inside the canonicalized signed payload. Any cross-role reuse or spoofing triggers `SignerRoleMismatchError`.
4. **Causal Timestamp & Biba Integrity Invariants:**
   - Monotonic execution clock ordering: `issued_at_unix <= executed_at_unix <= sealed_at_unix`.
   - `final_status == "COMMIT_VERIFIED"` is **forbidden** whenever `biba_watermarked_low == true` or `outbound_request.biba_integrity != "HIGH"` (`BibaPolicyViolationError`).

---

## 4. Scenarios Covered (`scripts/interop_reference_flow.py`)

| Scenario | Trigger / Fault Injected | Expected Outcome |
| :--- | :--- | :--- |
| **`happy_path`** | Clean trace (`biba_integrity="HIGH"`), single-use opaque lease, valid `downstream_mcp_executor` receipt, clean scrub, sealed `host_forensic_bundle` referencing exact `downstream_receipt_digest`. | `VERIFIED` — all 6 steps pass; emits digests + explicit `proved` vs `unresolved` split. |
| **`negative_role_swap`** | (1) `host_vault_broker` signs a payload claiming `signer_role="downstream_mcp_executor"`; (2) valid `host_forensic_bundle` presented where `downstream_mcp_executor` is expected. | `REJECTED_AS_EXPECTED` — fails deterministically with `SignerRoleMismatchError`. |
| **`negative_biba_or_digest_mismatch`** | (1) Re-signed `host_forensic_bundle` with mismatched `downstream_receipt_digest`; (2) `biba_watermarked_low=True` with `COMMIT_VERIFIED`; (3) full chain re-signed with `biba_integrity="LOW"` claiming `COMMIT_VERIFIED`. | `REJECTED_AS_EXPECTED` — fails deterministically with `ReceiptVerificationError` (digest mismatch) and `BibaPolicyViolationError` (Biba policy violation). |

---

## 5. Proved vs. Unresolved (Out-of-Scope) Boundary

| Claim / Property | Classification | Actor / Owner | Mechanism or Boundary Reason |
| :--- | :---: | :--- | :--- |
| Host approved trace & issued single-use opaque lease (`aegis-secret://`) | **Proved** | Aegis Host Authority | Short-lived Ed25519 context token + atomic SQLite WAL lease + `outbound_request` digest. |
| Downstream executor acknowledged dispatching exact `attempt_id` & `request_digest` | **Proved** | External MCP / Downstream Executor | Ed25519 signature under independent `downstream_mcp_executor` key over RFC 8785 payload. |
| Host scrubbed response & recorded non-tainted Biba state at seal time | **Proved** | Aegis Host Vault Broker | `host_forensic_bundle` Ed25519 signature referencing `downstream_receipt_digest` + `biba_watermarked_low=false`. |
| Byte-exact cross-runtime digest linkage, role isolation & causal ordering | **Proved** | BoundaryAttest / Verifier | Deterministic RFC 8785 JCS verification + `SignerRoleMismatchError` / `BibaPolicyViolationError` checks. |
| Semantic / business-logic correctness of third-party API response | **Unresolved / Out-of-Scope** | External Vendor Logic | Cryptographic receipts prove *what bytes were signed by whom*, not factual truth. |
| Out-of-band key-to-organization PKI trust ("does key X legally belong to org Y?") | **Unresolved / Out-of-Scope** | External PKI / Registry | Verifier checks signatures against caller-supplied expected role public keys. |
| Host OS, hypervisor, or kernel integrity against root compromise | **Unresolved / Out-of-Scope** | Runtime Platform / TEE | Envelope signing assumes uncompromised host memory/OS key isolation. |
| Post-response retention or secondary forwarding inside third-party APIs | **Unresolved / Out-of-Scope** | External Service Boundary | Outside Aegis host scrubbing and downstream receipt visibility. |

---

## 6. Offline Verification Commands

All commands run 100% offline with deterministic synthetic test keys and zero real secrets:

```bash
# Run all 3 reference scenarios (text summary)
python scripts/interop_reference_flow.py

# Run a single scenario as canonical JSON
python scripts/interop_reference_flow.py --scenario happy_path --json

# Run the full offline RFC 8785 + Ed25519 interoperability test suite
pytest -v tests/test_cross_runtime_handoff_jcs.py
```
