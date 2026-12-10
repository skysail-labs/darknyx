# Darknyx paper submission campaign

This is the measurement contract for replacing the manuscript's historical
observations. It supplements, and does not override,
`docs/benchmarks/settlement-throughput-methodology.md` and
`docs/settlement-recovery-drill.md`.

## 1. Freeze manifest

Before spending on a CVM, record one manifest containing:

- source commit and dirty-tree assertion;
- program id, deployed program hash, cluster feature set, and slot;
- circuit source, R1CS, zkey, and verifier hashes;
- CVM image tag and digest, compose hash, app id, TDX tier, and CPU metadata;
- prover backend, settlement concurrency, shard count, market config digest;
- RPC provider/tier with credentials removed;
- loadgen commit, workload seed, order mix, offered rate, and warm-up rule.

Any change to a field above starts a new campaign. Do not merge results across
manifests.

## 2. Deterministic artifact costs

Generate one machine-readable artifact report with:

- R1CS constraints, public inputs/outputs, zkey/WASM/native-generator sizes;
- proof and verification success for every client circuit and N=16 match;
- maximum-shape serialized bytes for A, B, D, marker close, deposit, merge, and
  withdrawal;
- worst-case compute units for each corresponding instruction;
- account count, writable-account set, and transaction-version dependency.

The manuscript tables must be generated from this report.

## 3. End-to-end settlement matrix

Use the existing 16 persistent bids + 144 crossing asks fixture, K=4, one
warm-up batch, and at least eight measured batches per run.

| Condition | Independent runs | Purpose |
|---|---:|---|
| C1, 15 orders/s, partial-fill continuation | 5 | Primary result |
| C1, 5 orders/s | 3 | Low-load occupancy/latency |
| C1, 10 orders/s | 3 | Offered-load curve |
| C2, 15 orders/s | 3 | CPU contention / overlap control |
| C1, fresh collateral per fill | 3 | Cost of repeated A and client proofs |

For every run publish confirmed matches/s, occupancy, queue wait, submit-to-
terminal latency, post-offer drain, witness/prove/verify/D/total stages,
rebroadcasts, rejected and ambiguous outcomes, offered versus achieved rate,
and shard co-inclusion. Preserve raw batch rows; report p50/p95/p99 and
bootstrap confidence intervals without treating batches from different
manifests as interchangeable samples.

## 4. Client and matcher measurements

- Run the current SDK/daemon proof path cold and warm using the existing
  deterministic corpus: 300 `VALID_INPUT` samples, 100 for each other circuit,
  and a ten-minute `VALID_INPUT` soak.
- Measure proof start to accepted order, authenticated lifecycle update,
  confirmation, and finalization separately.
- Measure seed-plus-chain recovery at 10, 100, and 1,000 locally held notes,
  including one stream sequence gap and one process restart.
- Benchmark production `PreparedMatchTick::new` + `next_page` at 100, 1,000,
  and 10,000 orders with low, medium, and high distinct-price cardinality.
- Exclude the deferred browser client from headline UX claims. Browser numbers
  may appear only as separately scoped appendix evidence.

## 5. Transport and failure recovery

- Collect 30 cold RA-TLS establishments and 100 requests over reused verified
  transports. Record quote fetch, verification, TLS, auth, and first-request
  phases separately.
- Prove a substituted certificate receives zero private request bytes.
- Restart the CVM, then measure detection, pause, re-attestation, stream
  replacement, reconciliation, and explicit fresh-order success.
- Run live interruption once after input locks, once after marker creation, and
  once after at least one D. Confirm the interruption from chain state, never
  from harness failure alone.
- For each stage, run deterministic local fault injection repeatedly and assert
  journal classification, no double application, lock recovery, and an empty
  journal after reconciliation.

## 6. Artifact layout and submission gate

Archive sanitized raw JSON, generated Markdown, plots, the freeze manifest,
command transcript, schema versions, and a `REPRODUCE.md`. Never archive order
openings, note amounts, credentials, RPC URLs, keypairs, or CVM env files.

The paper is submission-ready only when:

1. all primary conditions completed under one manifest;
2. all expected matches reached terminal outcomes;
3. no unexplained rejection or permanent ambiguity remains;
4. every manuscript number is generated from the archive;
5. the claim-evidence ledger has protocol-owner sign-off;
6. the independent circuit audit and production setup status are described
   exactly, without implying completion.
