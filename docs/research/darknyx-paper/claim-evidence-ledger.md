# Darknyx paper claim-evidence ledger

This is the author-side review contract for the manuscript. It is not a paper
section and must not be represented as an independent audit. Before submission,
every row needs a named human owner and evidence from the frozen artifact.

| ID | Manuscript claim | Enforcement / assumption | Required evidence | Current status |
|---|---|---|---|---|
| C-01 | An applied pair conserves each mint. | `VALID_MATCH_BATCH`, Groth16 soundness, exact slot application. | Negative witnesses for amount, mint, fee, owner, and inactive-slot changes; on-chain rejection tests; frozen circuit review. | Implemented; independent circuit review open. |
| C-02 | User and fee outputs have role-correct owners and deterministic inners. | Circuit equality constraints and governed fee configuration. | Arbitrary-inner and wrong-owner negative witnesses; Rust/TS/Circom parity. | Implemented. |
| C-03 | Settle, withdraw, and merge share one consume-once namespace. | Tag-keyed `ConsumedNoteEntry` initialized by every path. | Pairwise race/order tests across all three paths; seed parity for every builder. | Implemented. |
| C-04 | A leaf commitment is not reused as its public consume handle. | `U = Poseidon3(29, C, inner)` and private `inner`. | Circuit/public-signal inspection; trace showing commitment-only equality no longer links first consumption; auxiliary leakage inventory. | Implemented; narrow claim only. |
| C-05 | One verified batch can be applied per pair without cross-pair fee liability. | Canonical slot leaves, read-only marker, per-slot fees and conservation. | One-pair rejection beside successful siblings; marker/slot mutation negatives; account-write inventory. | Implemented. |
| C-06 | Partial-fill successor collateral is append-and-lock atomic. | Transaction D reconstructs and appends `C'` and creates the lock at proof-bound `U'`. | Two-batch CVM scenario; rollback test when successor lock cannot be created; no pre-confirm book advance. | Implemented and live-tested. |
| C-07 | Private input is sent only on a socket authenticated to the attested boot. | Quote-bound TLS SPKI, boot pin, signer-set/config agreement. | Replacement-certificate mutation test; boot-rotation drill; live quote and socket evidence. | Programmatic path implemented; browser/GPU excluded. |
| C-08 | Ambiguous submissions do not advance the live book irreversibly. | Durable journal, chain classification, confirmed-state book update. | Local stage-fault tests plus live interruptions after lock, marker, and partial D. | One live interruption point complete; expanded campaign open. |
| C-09 | Price fairness is not proof-enforced. | Attested matcher policy only. | Circuit statement inspection and malicious-TEE capability review. | Accepted trust boundary. |
| C-10 | Chain recovery detects an incorrect recovered amount but cannot restore missing ciphertext. | Deterministic inners, AEAD records, commitment recomputation; TEE honesty for record availability. | Recovery known-answer tests, corrupted-record negatives, seed-plus-chain reconstruction. | Implemented; correctness remains TEE-trusted. |

## Quantitative claim rules

1. Circuit counts come from `snarkjs r1cs info` against the frozen artifacts.
2. Artifact sizes come from the manifest generator, not prose or copied shell output.
3. Transaction bytes come from the production serializer with maximum-shape,
   distinct accounts.
4. Compute units come from the current LiteSVM/Surfpool sentinels and are
   corroborated on the target cluster when the feature is active.
5. Every latency or throughput number links to raw versioned JSON and records
   sample count, warm-up, host, image digest, commit, offered load, and failures.
6. Historical numbers without raw traces stay labelled historical and
   directional; they are never merged into the submission dataset.

## Sign-off

- Protocol/circuit owner: pending
- Vault owner: pending
- TEE/transport owner: pending
- SDK/daemon owner: pending
- Independent circuit auditor: pending
- Artifact reproducibility reviewer: pending
