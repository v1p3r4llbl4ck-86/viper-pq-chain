# Architecture Decision Records

## Status Guide

- Accepted: current baseline unless replaced
- Proposed: preferred direction, still open to change
- Deferred: intentionally postponed
- Rejected: considered and not pursued

## ADR-001 - Position PQ Chain As Post-Quantum Trust Infrastructure

**Date**: 2026-04-09  
**Status**: Accepted

### Context

The project needs a reason to exist beyond being another speculative L1. The strongest common thread across the foundation and research documents is long-term trust, not generic chain competition.

### Decision

PQ Chain will position itself as post-quantum trust infrastructure focused on long-term value, identity, and attestations.

### Consequences

- creates a clear thesis and a defensible category
- avoids competing head-on with generic L1 ecosystems too early
- narrows product scope in a way that supports higher assurance
- reduces room for vague or hype-driven roadmap expansion

## ADR-002 - Start With Digital Vault And Attestations As The First Wedge

**Date**: 2026-04-09  
**Status**: Accepted

### Context

A full smart-contract ecosystem would expand scope before the trust layer is stable. The research material suggests that lower-throughput, high-value workflows are a better first fit for PQ cost structures.

### Decision

Phase 1 will prioritize digital vault accounts, attestation anchoring, identity-linked proofs, and policy-driven key management.

### Consequences

- lowers initial TPS pressure
- aligns better with the trust-first thesis
- makes fee levels easier to justify
- postpones broader programmability and related ecosystem expectations

## ADR-003 - Make Crypto Agility A Protocol Requirement

**Date**: 2026-04-09  
**Status**: Accepted

### Context

Post-quantum standards are improving, and signature trade-offs vary significantly across size, performance, and implementation maturity. A single hard-coded algorithm path would make the chain brittle.

### Decision

Accounts and transactions must be algorithm-aware from day one. The protocol will include explicit `alg_id`, `key_version`, and an algorithm lifecycle model.

### Consequences

- supports key rotation and controlled migration
- makes deprecation and recovery flows possible without resetting account space
- adds design complexity to accounts, fees, and transaction validation

## ADR-004 - Use Deterministic CBOR For Signed Transaction Encoding

**Date**: 2026-04-09  
**Status**: Accepted

### Context

Signed payloads must be canonical byte-for-byte across implementations. The research material explicitly rejects non-canonical serialization approaches for this role.

### Decision

PQ Chain will treat deterministic CBOR as the baseline encoding for signed transaction envelopes and related canonical payloads.

### Consequences

- reduces ambiguity in signing and verification
- makes cross-implementation conformance easier to test
- requires strict parser behavior and strong negative testing

## ADR-005 - Price Bytes And Signature Verification Explicitly

**Date**: 2026-04-09  
**Status**: Accepted

### Context

PQ signatures increase bandwidth, storage, and verification costs. A fee model that only prices execution would create avoidable DoS surfaces.

### Decision

The baseline fee model will include byte cost, signature verification cost, and execution cost as separate concerns.

### Consequences

- aligns network economics with actual resource consumption
- protects the mempool and block space from underpriced large signatures
- requires benchmark-informed fee classes and governance updates over time

## ADR-006 - Use ML-DSA As The Default Signature Baseline And Reserve SLH-DSA For Special Flows

**Date**: 2026-04-09  
**Status**: Accepted

### Context

The research points to ML-DSA as the most practical default for a general-purpose PQ signature baseline today, while SLH-DSA is better suited as a conservative fallback because of its signature size.

### Decision

Use ML-DSA as the baseline transaction signature family. Reserve SLH-DSA for special-purpose operations such as recovery or emergency migration. Continue monitoring FN-DSA for future targeted use where smaller signatures materially matter.

### Consequences

- gives the project a realistic baseline with current standards support
- avoids putting very large signatures on the common path
- keeps the door open for future optimization through crypto agility
- still requires careful policy around which algorithms are allowed for which operations

## ADR-007 - Keep Consensus PQ-Aware And Start With A Constrained Validator Set

**Date**: 2026-04-09  
**Status**: Proposed

### Context

In BFT-style consensus, commit material scales with the number of validators and the size of each signature. The research shows that this can quickly dominate block overhead.

### Decision

The current direction is a PoS BFT model with an intentionally constrained initial validator set. A Tendermint or CometBFT-like approach is preferred for the first implementation phase, with HotStuff-like evolution evaluated later.

### Consequences

- improves time-to-first-prototype
- keeps PQ commit overhead manageable in early phases
- accepts stronger limits on validator-set size at the start
- leaves room for future rework if consensus priorities change

## ADR-008 - Delay Generic Smart Contracts Until The Trust Layer Is Stable

**Date**: 2026-04-09  
**Status**: Accepted

### Context

Generic programmability would multiply complexity across execution, tooling, security review, and ecosystem expectations before the chain's core trust model is proven.

### Decision

Phase 1 will not target a generic smart-contract VM. The protocol will focus on a narrow set of built-in operations aligned with vault, attestation, governance, and key-management use cases.

### Consequences

- reduces scope and audit burden
- strengthens the project's differentiation
- may reduce short-term developer excitement
- leaves open a future expansion path if the trust layer succeeds

## ADR-010 - Use ML-KEM For P2P Transport Key Agreement

**Date**: 2026-04-09  
**Status**: Accepted

### Context

P2P connections using classical key agreement (e.g. ECDH) are vulnerable to harvest-now-decrypt-later attacks. An adversary can record encrypted peer traffic today and decrypt it once a cryptographically relevant quantum computer is available. This is particularly relevant for a chain designed to hold long-lived assets and attestations.

### Decision

PQ Chain will use ML-KEM-768 (FIPS 203, NIST Level 3) for P2P transport key agreement. Node identity keys must also avoid classical signature schemes.

### Consequences

- protects peer traffic against harvest-now-decrypt-later from the first deployment
- adds implementation dependency on ML-KEM in the networking layer, not only in transaction signing
- aligns the P2P layer with the same post-quantum-native posture as the transaction and consensus layers
- ML-KEM-768 is a finalized NIST standard with mature open-source implementations (mlkem-native, liboqs)

## ADR-011 - Four-Step Algorithm Deprecation Process

**Date**: 2026-04-09  
**Status**: Accepted

### Context

Crypto agility requires a safe, predictable path for deprecating algorithms without breaking existing accounts or creating panic migrations. A sudden ban would strand users; no process at all would leave dangerous algorithms active indefinitely.

### Decision

Algorithm deprecation follows four steps, each requiring explicit governance action:

1. **Announcement** — governance signals intent to deprecate; ecosystem is put on notice with a timeline.
2. **Dual-accept** — transactions signed with the targeted algorithm are still accepted, but nodes may flag them. Ecosystem migration begins.
3. **Discouraged** — the algorithm's `min_fee` in the Algorithm Registry is raised to penalize use. New accounts should not register this algorithm. Existing users are incentivized to rotate.
4. **Banned** — after a grace period, the algorithm's `lifecycle_status` is set to `banned`. Transactions signed with this algorithm are rejected at mempool admission.

At no step is account space reset. Key rotation flows allow users to migrate to a new algorithm within the same account.

### Consequences

- gives users a predictable and auditable migration path
- requires governance to define and enforce timelines at each step
- the `min_fee` mechanism creates economic pressure to migrate without hard enforcement
- banned algorithm rejection must be tested in a crypto agility drill before mainnet

## ADR-012 - Phase 1 Scope Is Strictly Vault And Attestations, No Native RWA Tokenization

**Date**: 2026-04-09  
**Status**: Accepted

### Context

The Digital Vault + Attestations wedge is already the accepted Phase 1 direction. The question was whether to extend Phase 1 to include full real-world asset (RWA) tokenization primitives — issuance, transfer restrictions, redemption, corporate actions, on-chain compliance engines. Doing so would expand execution scope, API surface, compliance burden, and governance complexity before the trust layer is stable.

### Decision

Phase 1 does not include native RWA tokenization. The scope is:

- vault accounts
- attestation anchoring and notarization
- identity-linked proofs and signing policies
- auditable key rotation and recovery flows
- asset-proof anchoring: proof of ownership, proof of custody, asset metadata anchoring against off-chain records

Explicitly excluded from Phase 1:

- RWA issuance primitives
- on-chain transfer restrictions
- redemption and corporate action flows
- on-chain compliance engine

### Consequences

- keeps execution scope narrow and auditable
- avoids premature API and governance complexity
- asset-proof anchoring covers the most compelling institutional use cases without triggering full RWA scope
- prepares the ground for RWA in a future phase without making it a Phase 1 commitment

## ADR-013 - Initial Validator Set: 24 For Prototype, 32 For Testnet, 50 As Stress Ceiling

**Date**: 2026-04-09  
**Status**: Superseded by ADR-066 (hard caps replaced by the permissionless-eligibility transition; kept as the historical record)

### Context

BFT commit proof size scales with validator count and signature size. With ML-DSA-65 (3,309 B/sig), a 50-validator set produces ~110 KB of commit material per block. This is manageable but pushes the prototype toward measuring consensus overhead rather than the application protocol. A smaller initial set allows cleaner measurement of the core flows.

### Decision

| Phase | Validator count | Quorum (2/3+1) | ML-DSA-65 commit | FN-DSA commit |
|-------|----------------|----------------|-----------------|---------------|
| Prototype / devnet v1 | 24 | ~17 | ~56 KB | ~11 KB |
| Controlled testnet | 32 | ~22 | ~71 KB | ~14 KB |
| Stress target / documented ceiling | 50 | ~34 | ~110 KB | ~22 KB |

The architecture must support growth to 32 and then 50 without requiring a protocol redesign.

### Consequences

- prototype commit overhead remains below 60 KB with ML-DSA-65, well within a 1s block budget
- gives a measurable progression path without committing to a large validator set before benchmarks exist
- 24 is large enough to avoid appearing centralized while keeping PQ commit costs clearly bounded
- 50 as stress ceiling aligns with ADR-007 (constrained validator set) and leaves room for future rework if consensus priorities change

## ADR-014 - Operator API Remains Internal At First Public Testnet

**Date**: 2026-04-09  
**Status**: Accepted

### Context

The API surface splits into three families: public read API, transaction submission API, and operator API (health, metrics, maintenance, snapshot controls). The first public testnet is a pre-hardening environment. Exposing an immature operator API early would increase attack surface, create premature support burden, and risk freezing an unstable contract.

### Decision

At the first public testnet (Phase 3), only the following are publicly exposed:

- read API (network, blocks, accounts, attestations, validators)
- transaction submission API

The operator API (health checks, metrics, maintenance, snapshot controls) remains internal to node operators only, protected by strong operator authentication.

Exception: a minimal public network status endpoint — chain status, current height, sync state, network id — is exposed as part of the read API, not as part of the operator API.

### Consequences

- reduces attack surface during the pre-hardening testnet phase
- avoids premature stabilization of the operator API contract before it is mature
- operators get full internal tooling; public users get status visibility through the read API
- operator API exposure can be revisited as a Phase 4 decision once the surface is hardened

## ADR-015 — withdrawn from the public record

Token-economics reserve. This decision is kept in the private repository; nothing in it is in force on a public network (its coins are test coins with no value, and the validator set is operator-run).

## ADR-016 - Linux-First Direct Process Runtime; No Container Or Orchestration Layer In Scope

**Date**: 2026-04-10  
**Status**: Accepted

### Context

As the prototype moves toward an operable node, an infrastructure runtime model must be chosen. The options considered were: (a) Linux process managed by systemd, (b) Docker container, (c) Kubernetes workload. Consensus-critical software with validator key material, stateful disk, and deterministic replay has different failure-domain requirements from a stateless web service.

### Decision

The reference deployment model for PQ Chain is a native Linux process managed by `systemd`, running on a Linux VM or bare-metal host. Docker and Kubernetes are explicitly out of scope for the current phase. The path is: single-node Linux VM → local multi-node VM devnet → controlled VM devnet. Automation is shell scripts first, Ansible for repeatable multi-VM provisioning. Full details and topology diagrams are in [`deployment_architecture.md`](ARCHITECTURE.md).

### Consequences

- keeps failure domains simple and explicit during protocol iteration
- storage layout, process lifecycle, and key handling are visible to operators without abstraction layers
- validator key material does not cross container runtime boundaries
- debug and restart cycles are faster on a direct process
- adds friction for developers who prefer Docker-based local setups; this is an accepted trade-off
- Ansible automation applies to the direct process runtime and does not introduce a parallel runtime model

## ADR-017 - Relax vault_create valid_from_height Rejection Guard (Prototype Path)

**Date**: 2026-04-10  
**Status**: Accepted (prototype path; revisit before testnet)

### Context

`apply_vault_create` originally rejected a transaction if `valid_from_height < store.block_height()`. This was intended to prevent stale activation heights from silently producing Pending keys (which violate invariant I-1: at least one Active key must exist). In practice, the check created an unsolvable timing race: because `store.block_height()` equals H at the time `assemble_block` runs for height H+1, and because Phase 2 ML-DSA signing takes 100–500 ms in debug mode (with no lock held), a `vault_create` tx with `valid_from_height=H` is valid when injected but rejected when the producer has already advanced to H+1.

### Decision

Remove the `valid_from_height < store.block_height()` rejection. The remaining semantics are:
- if `valid_from_height ≤ store.block_height()` at apply time → key status is `Active` (I-1 satisfied)
- if `valid_from_height > store.block_height()` at apply time → key status is `Pending` → `check_invariants()` returns I-1 violation → `ApplyError::PayloadDecode` → tx rejected
- callers should use `valid_from_height = 0` for an immediately-active genesis key on any block

### Consequences

- eliminates the timing race in the producer loop; `valid_from_height=0` is always valid
- a past `valid_from_height` is treated as equivalent to height 0; there is no semantic difference between "activate at genesis" and "activate at some past height"
- the constraint that a vault key activates at a specific future block is weakened; this is acceptable for the prototype path where vault creation is the only key-creation path
- before testnet, evaluate whether the `valid_from_height` field provides enough value to keep, or whether the field should be dropped in favour of a simpler "activate immediately / activate at next boundary" model

## ADR-018 - Declare Phase 2 Exit: Prototype Node And Controlled Devnet Complete

**Date**: 2026-04-10  
**Status**: Accepted

### Context

Prototype Stabilization Review #2 (TASK-040) was conducted after TASK-038 (product-wedge tx tests on devnet) and TASK-039 (Criterion benchmarks for sig verify/sign, block throughput, and state_root scaling). The purpose of this review is to evaluate whether the Phase 2 exit criteria defined in ROADMAP.md are met and to formally record any known deferred scope before opening the Phase 3 backlog.

### Phase 2 Exit Criteria — Assessment

| Criterion | Status | Evidence |
|-----------|--------|---------|
| Deterministic transaction handling across independent runs | **MET** | scenario_runner.rs: state_root equality after restart, replay determinism across N nodes, tip_hash agreement after follower restart; product_workflows.rs: vault+attestation state_root determinism after follower restart and disk replay |
| Basic vault and attestation flows demonstrated | **MET** | product_workflows.rs: vault_create in mempool→block→follower; attestation_create with correct nonce sequencing; both payloads survive follower shutdown, restart, and disk replay; 3 tests, 0 failures |
| Fee and signature-cost assumptions measured, not just estimated | **PARTIALLY MET** | sig_verify bench: ML-DSA-44 (163 µs), ML-DSA-65 (233 µs), ML-DSA-87 (390 µs); V-B relative ratios confirmed; commit sign (1.37 ms); block throughput and state_root scaling measured; Ubuntu VM re-run required before fixing concrete token fee parameters |

### Known Deferred Scope (not bugs — recorded for Phase 3 opening backlog)

These items are explicitly not regressions. They were never in scope for Phase 2 and are documented here so the Phase 3 backlog is not written from scratch.

| Gap | Severity | Phase 3 priority |
|-----|----------|-----------------|
| StubVerifier in mempool admission (`pqcd::node`, `pqcd::devnet`, `pqcd::main`) — commit path uses real ML-DSA, but tx validation does not | High — required before testnet | First Phase 3 item |
| FeeParams::default() everywhere — all fee coefficients are 0; fee enforcement is structurally complete but economically inert | High — required before testnet | After Ubuntu VM benchmark numbers |
| Payload size cap (1 MB, SPEC-TX-001 §5.9) not enforced in code | Medium — DoS surface | Early Phase 3 |
| No `/v1/txs/submit` endpoint — tx submission happens only via internal `inject_tx` path; API.md specifies it as a target | High — required for testnet clients | Phase 3 |
| State root is O(accounts) — computed over full account set on every block; at 500 accounts: 555 µs/block | Medium — becomes bottleneck above ~10K accounts | Phase 3 before testnet |
| No fuzz targets — TESTING.md lists fuzzing but no fuzz harnesses exist | Medium | Phase 3 |
| P2P transport unauthenticated — static HTTP block polling, no ML-KEM session, no peer identity | High — required before public testnet | Phase 3 |
| Ubuntu VM re-run for concrete fee token parameters — V-B ratios confirmed; absolute token values blocked on Linux numbers | Low (structure is in place) | Phase 3 before testnet |

Status update after the Phase 3 opening slices:

- live runtime no longer hardcodes `FeeParams::default()` in bootstrap, replay, mempool admission, or devnet block assembly
- runnable configs now carry an interim non-zero fee baseline
- the remaining fee-model gap is the Ubuntu VM re-benchmark that will replace those provisional values before public-testnet use

### Additional Findings

- **134 tests, 0 failures** across all crates as of 2026-04-10.
- **ADR-017** records the `valid_from_height` relaxation in `apply_vault_create` — spec deviation accepted for the prototype path; revisit before testnet.
- `allowed_tx_types` policy is enforced in the validation pipeline step 8 (key_lookup with permission_bit). Tested in pipeline.rs.
- `chain_id` validation is wired end-to-end: `StateStore` carries the genesis chain_id; the validation pipeline checks it at step 2; production and devnet configs use real hex chain_ids from genesis config files.
- Out-of-gas semantics: fee settled, payload reverted — confirmed tested.

### Decision

**Phase 2 exit criteria are met.** The prototype node and controlled devnet deliver:

- a deterministic single-node and multi-node execution path
- real ML-DSA-65 commit signatures with BFT quorum validation
- vault + attestation + key-management + governance execution slices end to end
- disk persistence, checkpoint-aware bootstrap, and replay recovery
- the first measured PQ signature verification and block throughput baselines
- a running 3-node local devnet with product-wedge tx flows and follower restart coverage

The three deferred "High" items (StubVerifier in mempool, FeeParams zeroed, no tx submission API) are the Phase 3 critical path opening items and MUST be resolved before any public testnet exposure.

### Consequences

- Phase 3 opens with a prioritized backlog anchored on the three "High" deferred items above
- all Phase 2 milestones (single-node alpha, foundation closed, product-wedge coverage, benchmark baseline) are declared complete
- the Phase 2 codebase is the starting point for Phase 3 hardening, not a throwaway prototype

## ADR-019 — withdrawn from the public record

Token-economics reserve. This decision is kept in the private repository; nothing in it is in force on a public network (its coins are test coins with no value, and the validator set is operator-run).

## ADR-020 - Phase 3 `consensus_key_rotate` Implementation: Record-Only With Static Validator Config Gap

**Date**: 2026-04-11
**Status**: Accepted

### Context

SPEC-OPS-001 §7.4 specifies `consensus_key_rotate` as a validator-only operation that:
1. Verifies the sender is the operator of an active or candidate validator.
2. Validates the new consensus key (algorithm, size, rotation window).
3. Updates the validator's consensus key in state at `rotation_start_height`.

Phase 3 has no on-chain validator registry. Validators are identified by static `proposer_address_hex` in node configuration files read at startup. There is no `ValidatorSet` type in state, and no mechanism to distinguish validator accounts from regular accounts at the state layer.

Additionally, Phase 3 nodes read their consensus signing key from configuration. Even if an on-chain rotation record were present, nodes would not act on it without a restart and config update.

### Decision

Phase 3 `apply_consensus_key_rotate` implements the following subset of SPEC-OPS-001 §7.4:

**Enforced:**
- Payload structure validation (CBOR fields 1–3 all required).
- Algorithm restriction: SLH-DSA (`0x0020`) and ML-KEM (`0x0100`) are rejected with `AlgorithmNotAllowedForConsensus`.
- Public key size: `new_consensus_pk_bytes.len()` must match the registry `pk_size` for `new_consensus_alg_id`.
- Rotation window: `rotation_start_height ≥ store.block_height() + ROTATION_WINDOW` (Phase 3 baseline: 100 blocks). Violations return `InvalidRotationHeight`.
- State write: a `ConsensusKeyRotation { operator, new_alg_id, new_pk_bytes, rotation_start_height, recorded_at_height }` record is stored under the operator address. A second rotation by the same operator overwrites the first (only the most recent pending rotation is stored).
- Record included in incremental state root under domain `"PQC-CONSENSUS-ROTATE-LEAF-V1"` — deterministic and replay-safe.

**Deferred (Phase 4):**
- Validator-set membership check: `sender` MUST be a registered validator operator. Not enforced in Phase 3 because there is no on-chain validator registry. Any account can submit `consensus_key_rotate` in Phase 3.
- Key activation: the node's actual consensus signing key does NOT change as a result of this operation. The record is stored for audit and future Phase 4 activation.
- `CONSENSUS_KEY_CONFLICT` check (new key already in use by another validator): not enforceable without a validator registry.

### Consequences

- `consensus_key_rotate` transactions are accepted and recorded on-chain in Phase 3, providing an audit trail and a migration path to Phase 4.
- The validator-set membership gap is a known deviation from SPEC-OPS-001 §7.4, accepted for the prototype path (same category as the `valid_from_height` relaxation in ADR-017).
- Phase 4 resolution: implement `ValidatorSet` in `StateStore` (TASK-054-D Phase 4 follow-on, ADR-007 validator lifecycle); re-enable the membership check; add key activation logic to `advance_height`.
- `ROTATION_WINDOW = 100` blocks (≈10 minutes at 6 s/block) is defined in `crates/pqc-state/src/apply/consensus_rotate.rs` and is the Phase 3 baseline. A governance-tunable parameter is Phase 4 scope.

## ADR-021 - Declare Phase 3 Exit: Public Testnet Prototype Complete

**Date**: 2026-04-11  
**Status**: Accepted

### Context

Phase 3 objective was to expose the design to realistic operator and user workflows. The five exit criteria were:

1. Stable finality under expected validator churn
2. Key rotation and algorithm lifecycle flows exercised successfully
3. Storage growth and performance metrics collected on realistic workloads
4. ADR-019 provisional fee-distribution rule replaced by the full proposer/pool split
5. Fault injection scenarios demonstrated at validation layer

TASK-057 (load generator) and TASK-058 (cross-algorithm key-rotation drill) complete the final deliverable closures on criteria 2 and 3. All five criteria are now evaluated below.

### Criterion-by-Criterion Evaluation

**Criterion 1 — Stable finality under expected validator churn: NOT MET in prototype.**

The Phase 3 prototype uses a static validator set configured at startup. There is no on-chain validator registration, bonding, jailing, or unbonding mechanism. The BFT quorum and commit-signature logic assumes a fixed validator set throughout the node's lifetime. Dynamic churn requires the on-chain staking lifecycle deferred to Phase 4 (ADR-007, HotStuff track). This gap is accepted; it is a scope boundary, not a regression. No test infrastructure for validator churn exists and none is planned for Phase 3.

**Criterion 2 — Key rotation and algorithm lifecycle flows exercised successfully: MET.**

- TASK-055 (2026-04-11): algorithm lifecycle deprecation drill — full 4-step governance lifecycle (Active→Discouraged→Deprecated→Banned) for ML-DSA-44 on a live single-node devnet. All 4 lifecycle stages produce correct tx admission and rejection behavior.
- TASK-058 (2026-04-11): cross-algorithm key-rotation drill — `key_rotate_ml_dsa65_to_fn_dsa_padded512` and `key_rotate_ml_dsa65_to_slh_dsa128s` both pass. State lifecycle is verified end to end: old key revoked, new key active with correct alg_id and allowed_tx_types, signing with revoked key rejected at admission. Scope boundary: post-rotation signing with FN-DSA/SLH-DSA is deferred to Phase 4 (requires multi-algorithm verifier backend; MlDsaVerifier only in prototype). This is an implementation gap, not a protocol gap.

**Criterion 3 — Storage growth and performance metrics collected on realistic workloads: PARTIALLY MET.**

- TASK-057 (2026-04-11): load generator infrastructure (`load_test_smoke`) in place. Multi-sender design (N independent senders, nonce=0) correctly measures concurrent admission throughput. Calibrated FeeParams active. CI baseline on Windows debug: 38.6 effective TPS (100/100 txs admitted, 44.8 injection TPS, 11 blocks produced, 9.1 txs/block avg). SPEC-TEST-001 §3.3 target (≥100 TPS) and §4.5 target (≥200 TPS) require reference hardware in release build (`LOAD_TX_COUNT=10000 cargo test --release`).
- Storage growth analysis (block size growth vs. state size growth over N blocks at realistic tx rates) is not yet measured. This remains an open item for Phase 4.
- Accepted as partially met: the infrastructure exists and produces reproducible metrics; the reference-hardware measurement is the outstanding item.

**Criterion 4 — ADR-019 provisional fee-distribution rule replaced by the full proposer/pool split: MET.**

TASK-049 (2026-04-11): `distribute_block_fees` implements the proposer/pool split (`FeeDistributionParams.proposer_share_bps`), wired in both block assembly and replay. ADR-019 revised.

**Criterion 5 — Fault injection scenarios demonstrated at validation layer: MET.**

TASK-056 (2026-04-11): two integration tests: simulated partition recovery (late-joining follower syncs from genesis and converges to identical state_root) and Byzantine equivocation (commit signature over wrong block hash rejected with INVALID_COMMIT_SIGNATURE). Phase 3 gaps (Byzantine majority liveness, fork choice, dynamic churn, network-level chaos) documented in `specs/fault-injection-report.md` as Phase 4 requirements.

### Decision

Phase 3 is declared closed as of 2026-04-11.

Two criteria are fully met, two are fully met, and one (storage growth / realistic-workload TPS) is partially met with infrastructure in place. Criterion 1 (validator churn) is explicitly out of scope for the prototype and is the primary Phase 4 opening item. No prototype-blocking gaps remain.

The Phase 4 backlog opens with:
- On-chain validator staking lifecycle (ADR-007 HotStuff track)
- Reference-hardware load test run and storage growth analysis
- Multi-algorithm verifier backend (FN-DSA, SLH-DSA) for post-rotation signing
- Byzantine majority and fork-choice fault injection (documented in `specs/fault-injection-report.md`)
- Cryptographic audit scope definition

### Consequences

- Phase 3 exit is recorded with a clear deferred-gap inventory.
- Phase 4 opens immediately. No transition gate is required beyond this ADR.
- The 207-test suite (0 failures) is the baseline for the Phase 4 opening.
- ROADMAP.md Phase 3 exit criteria updated with MET/PARTIALLY MET/NOT MET status.

## ADR-022 — withdrawn from the public record

Token-economics reserve. This decision is kept in the private repository; nothing in it is in force on a public network (its coins are test coins with no value, and the validator set is operator-run).

## ADR-023 - Declare Phase 4 Exit: Hardening and Audit Readiness Complete

**Date**: 2026-04-12  
**Status**: Accepted

### Context

Phase 4 — Hardening and Audit Readiness — opened on 2026-04-12 following the Phase 3 exit declaration in ADR-021. The objective was to prepare the protocol for external review and production planning by addressing cryptographic audit scope, threat modeling, performance tuning, and security hardening.

Nine tasks were executed (TASK-060 through TASK-068). This ADR records the formal criterion-by-criterion exit evaluation.

### Exit Criteria Evaluation

| Criterion | Status | Notes |
|-----------|--------|-------|
| Critical findings addressed or accepted explicitly | **MET** | All HIGH and MEDIUM security findings fixed (TASK-067: `kem_encapsulate` panic on peer-supplied data → `Result`; session_id KDF derivation); 4 LOW/INFO findings deferred with documented rationale |
| Remaining risks documented with mitigation owners | **MET** | `specs/threat-model.md` (24 surfaces, 4 accepted risks); `specs/security-scan-001.md` (deferred items explicitly enumerated); `specs/audit-scope.md` (6 pre-audit gaps) |
| Launch decision can be made on evidence instead of narrative | **MET** | `specs/launch-readiness.md` provides criterion-by-criterion status; performance baseline measured and documented in TESTING.md; Phase 5 gaps are explicit |

### Phase 4 Work Summary

**TASK-060** (audit scope): `specs/audit-scope.md` produced. 7 primary-scope modules identified, 4 secondary-scope modules, 6 pre-audit gaps (GAP-01 through GAP-06), 7 audit questions for external auditor.

**TASK-061** (threat model): `specs/threat-model.md` produced. 24 threat surfaces evaluated across 7 attack categories. 13 confirmed mitigated, 4 partial, 5 gap, 4 accepted risk. Phase 4 closure checklist produced.

**TASK-062** (reference-hardware load test): 10,000 txs on Ubuntu Linux 6.8.0-107-generic (VM, release build). 81.6 effective TPS. §3.3 target NOT MET pre-optimization; bottleneck documented (state clone during mutex hold). Opened TASK-066.

**TASK-063** (multi-algorithm verifier): `PqVerifier` added to `pqc-crypto` dispatching ML-DSA-44/65/87 and SLH-DSA-SHA2-128s. FN-DSA deferred to FIPS 206 finalization (GAP-01 partially resolved).

**TASK-064** (on-chain validator staking): `ValidatorRecord` + `ValidatorStatus` in `pqc-types`; `ValidatorRegister/Exit/Unjail` MsgTypes; on-chain registry in `StateStore`; `CommitQuorumPolicy::from_state_store()` factory; genesis validators seeded from config; unbonding bond return per-block. GAP-04 partially resolved.

**TASK-065** (Byzantine majority + fork-choice fault injection): `byzantine_majority_liveness_halt` (>f withholding → INSUFFICIENT_COMMIT_QUORUM) and `split_brain_fork_chain_rejected` (phantom fork rejected via PARENT_HASH_MISMATCH; documents first-come-first-served fork choice). `specs/fault-injection-report.md` updated with 4 tested scenarios.

**TASK-066** (performance tuning): `KeyEntry.pk_bytes: Vec<u8>` → `Arc<[u8]>`. `StateStore::clone()` is now O(N × atomic refcount) instead of O(N × pk_size). Load test result: 81.6 → 129.4 effective TPS (+59%). §3.3 target (≥100 TPS) MET. §4.5 (≥200 TPS) NOT MET; next bottleneck documented.

**TASK-067** (security scan): `specs/security-scan-001.md` produced. HIGH finding fixed: `kem_encapsulate` panicked on peer-supplied mathematically-invalid KEM key; fixed to return `Result<..., CryptoError::KemInvalidKey>`. MEDIUM finding fixed: P2P `session_id` derived from raw shared-secret bytes; fixed to use `SHAKE-256(ss || "session-id")`. Constant-time status documented for `ml-dsa` and `ml-kem`.

**TASK-068** (launch readiness): `specs/launch-readiness.md` produced (this decision). Phase 4 declared complete.

### Deferred to Phase 5

The following items are accepted Phase 5 risks; they are explicitly acknowledged, not forgotten:

1. External cryptographic audit engagement (audit scope is ready; firm not yet contracted)
2. FN-DSA production support (blocked on FIPS 206 finalization)
3. `zeroize` feature for ml-kem/ml-dsa (secret material zeroing on drop)
4. Height-indexed quorum replay (per-block quorum snapshots for validator-churn replay determinism)
5. `consensus_key_rotate` activation into `ValidatorRecord` (GAP-05)
6. 200 TPS performance target — next bottleneck is HashMap structure clone per block tick (~6 ms/10K accounts)
8. ~~Genesis block specification~~ — resolved by ADR-025 (Phase 5)
9. 7-day staging testnet dress rehearsal (procedure documented; execution is Phase 6 prerequisite)

### Consequences

- Phase 4 declared complete as of 2026-04-12.
- Phase 5 — Mainnet Economics and Genesis Preparation — is now open.
- **221 tests, 0 failures** as of Phase 4 exit.
- `specs/launch-readiness.md` is the authoritative Phase 4 exit artifact.
- ROADMAP.md Phase 4 exit criteria updated; README.md current-status updated.

## ADR-024 — superseded by ADR-089

Token economics of the early design (fixed supply, allocation at genesis, staking amounts). Superseded on 2026-12-10 by ADR-089, which says why the token was dropped. Its text was in the first public commits of this repository and is left in the history on purpose; nothing in it is in force on any network.

## ADR-025 — withdrawn from the public record

Token-economics reserve (genesis allocation). This decision is kept in the private repository; nothing in it is in force on a public network (its coins are test coins with no value, and the validator set is operator-run).

## ADR-026 — withdrawn from the public record

Token-economics reserve. This decision is kept in the private repository; nothing in it is in force on a public network (its coins are test coins with no value, and the validator set is operator-run).

## ADR-027 - Adopt Tendermint-like BFT Consensus with PQ Signatures

**Date**: 2026-04-13  
**Status**: Accepted

### Context

ADR-007 established the consensus direction: PoS BFT, Tendermint-like first, HotStuff-like later. Phases 1–5 used a static single-producer prototype to validate the cryptographic stack, fee model, and execution layer without the complexity of a real consensus protocol. Phase 5 is now closed (ADR-026), 221 tests pass, and the protocol is stable. The time is right to specify and implement round-based BFT consensus.

The static producer is a known structural gap: a single point of failure, no liveness guarantee under proposer failure, no evidence of Byzantine fault tolerance beyond the existing commit-signature quorum check. Phase 6 (mainnet launch) cannot proceed with a static producer.

### Decision

Adopt a Tendermint-like three-phase BFT consensus protocol (Prevote → Precommit → Commit) with the following characteristics:

1. **Proposer rotation**: round-robin weighted by bonded stake; deterministic and reproducible by all nodes from shared state.
2. **Three-phase voting**: NewRound → Prevote → Precommit → Decide, with independent local timers per step.
3. **Locking rules**: a validator that precommits a block is locked on it; cannot precommit a different block at the same height without an unlock polka.
4. **View change**: on timeout without commit, increment round and retry with the next proposer; no explicit view-change message required.
5. **PQ signatures**: all vote messages (Proposal, Prevote, Precommit) are signed with the validator's registered consensus key (ML-DSA-65 or FN-DSA-padded-512); SLH-DSA is prohibited for consensus keys.
6. **Commit material**: the quorum of Precommit signatures is stored in the block body; the block header contains only `commit_hash = SHAKE-256("VIPER-COMMIT-V1" || sorted_precommits, 32)`.

The normative specification is `specs/consensus.md` (SPEC-CONSENSUS-001).

### Consequences

**Positive**:
- The chain survives proposer failure (view change selects the next proposer automatically).
- Proposer rotation distributes block production across all active validators.
- Equivocation is detectable and produces on-chain slashing evidence.
- Safety and liveness properties are inherited from the Tendermint protocol with known Byzantine fault tolerance bounds (`f < n/3`).
- The existing `CommitQuorumPolicy` and `CommitSig` data model are reused without wire-format changes.

**Negative / trade-offs**:
- Three-phase voting adds prevote messages (ephemeral, not stored) to the consensus traffic. For 24 validators with ML-DSA-65, total in-flight traffic per height is ~3.7 MB — acceptable for Phase 1 datacenter validators.
- The prevote + precommit round adds latency compared to the static producer path. Minimum block time under the default timeouts is ~5s (round 0, good network). This is acceptable for Phase 1 vault and attestation workflows.
- A P2P messaging layer for real-time vote propagation is required (currently HTTP-polled; SPEC-P2P-001 defines the requirements).
- HotStuff-like linear communication complexity remains a later optimization; the Tendermint all-to-all vote broadcast is `O(n²)` and becomes a bottleneck above ~50 validators.

### Migration Path

The static `producer_loop` is retained for single-node testing (see SPEC-CONSENSUS-001 §13). The BFT consensus engine is implemented incrementally over TASK-083 through TASK-085.

### Supersedes

This ADR supersedes the "Proposed" status of ADR-007, which is now Accepted with this implementation decision. ADR-007's validator set targets and PQ overhead tables remain authoritative.

### Consequences

- Phase 5 declared complete as of 2026-04-12 (document deliverables MET; operational items deferred to Phase 6).
- Phase 6 — Mainnet Launch and Stabilization — prerequisites: dress rehearsal execution, genesis ceremony, KYC/KYB collection.
- **221 tests, 0 failures** as of Phase 5 exit (no code changes in Phase 5).
- `specs/genesis-spec.md`, `docs/validator-onboarding.md`, `docs/dress-rehearsal-procedure.md` are the authoritative Phase 5 exit artifacts.

## ADR-028 - Bound ChainStore In-Memory Window Using Trusted Checkpoints

**Date**: 2026-04-14  
**Status**: Accepted

### Context

`DiskChainStore` loads every committed block from genesis into a `HashMap<BlockHash, StoredBlock>` at startup (`open_internal`). On the devnet producer at height ~90,000 (approximately 12 hours of 500 ms blocks with one ML-DSA-65 validator signature per block), this consumed ~7.5 GB RSS — the entire RAM of the 7.8 GB VPS — triggering continuous OOM restarts. The `ChainStore` design comment explicitly called it "for the single-node prototype," indicating this was a known future gap.

### Decision

1. **Periodic checkpoint writes**: both `producer_loop` and `consensus_loop` in `pqcd::devnet` write a trusted checkpoint (`DiskChainStore::write_trusted_checkpoint`) every `CHECKPOINT_INTERVAL` (10,000) blocks. The checkpoint serializes the full application `StateStore` to disk alongside chain metadata (height, tip hash, state root).

2. **Checkpoint-bounded open**: `DiskChainStore::open_internal` now reads the checkpoint file on startup (reusing `read_snapshot_base_if_present`). If a checkpoint exists at height H, only blocks H+1 through tip are loaded into the in-memory `ChainStore`. Pre-checkpoint blocks remain on disk and are still scanned for file presence and hash-index integrity, but are not retained in `by_hash`.

3. **Disk fallback for P2P block export**: `DiskChainStore::export_block_bytes` first checks the in-memory chain; if the requested block is below the checkpoint window it falls back to reading the CBOR block file directly from disk without retaining it in memory.

### Consequences

**Positive**:
- In-memory RSS is bounded to approximately `CHECKPOINT_INTERVAL × block_size` (~60 MB at 10,000 blocks × 6 KB/block) rather than growing without limit.
- Startup time is reduced: scanning pre-checkpoint blocks for file presence is I/O-light (no full deserialization into memory).
- Followers and API callers can still access historical blocks — they are served from disk on demand.
- The first checkpoint is written at block 10,000 (~1.4 hours at 500 ms/block); subsequent startups before that height still replay all blocks, but the OOM risk is low at that scale.

**Negative / trade-offs**:
- Startup still reads all pre-checkpoint block file headers to validate inventory; on very deep chains this is I/O-bound but not memory-bound.
- The checkpoint write is synchronous and holds the state lock for the duration. At CHECKPOINT_INTERVAL = 10,000, the write occurs roughly every 83 minutes (500 ms blocks); the lock hold time is bounded by `StateStore` serialization speed (measured under 100 ms for devnet scale).
- P2P block export for historical blocks now incurs a disk read per request; this is acceptable for devnet follower sync rates.

### Deviation from prior approach

The previous `open_internal` loaded all blocks unconditionally. The checkpoint-bounded path is only activated once at least one checkpoint has been written; before that, the full replay path remains active (unchanged behavior for fresh nodes or nodes with fewer than 10,000 blocks).

### Amendment (2026-04-14)

The initial implementation of ADR-028 had a critical omission: `StateSnapshotRecord` did not serialize validator state (`validator_leaf_hashes`), while `state_root()` includes it. This caused `load_valid_checkpoint` to always compute a mismatched state root and fall back to `recover_tip` — which failed with `HEIGHT_GAP` because only tail blocks were in memory.

**Fix**: `StateSnapshotRecord` now includes `#[serde(default)] validators: Vec<ValidatorSnapshotRecord>` (backward-compatible with old checkpoints via serde default). `state_into_record` serializes all validator records; `record_into_state` deserializes and calls `state.insert_validator()` for each. `load_valid_checkpoint` now emits structured `tracing::warn!` at every failure point. `recover_tip_with_checkpoint` now returns `StorageError::PartialChainCannotFullReplay` (with the data directory path) when the checkpoint is present but invalid and the chain is loaded in tail-only mode, rather than silently emitting a confusing `HEIGHT_GAP` from the full-replay path.

Old checkpoints (written before this fix) will still fail the state_root check and require a chain data wipe. The `deploy/ansible/playbooks/reset-chain.yml` playbook and `make reset-chain` target automate this recovery.

## ADR-029 - Multi-Step Governance (GovernanceVote + Quorum + Tally)

**Date**: 2026-04-15
**Status**: Accepted

**Updated**: 2026-04-15 — TASK-100 complete; original Deferred status superseded.

### Context

`GovernanceProposal` (`MsgType = 0x0300`) was previously implemented as a single-signer, immediate-execution model: any account with the `GOVERNANCE` permission bit submitted a proposal and it was applied atomically in the same block. There was no voting period, no quorum requirement, and no `GovernanceVote` handler.

This was an intentional Phase 3 shortcut to unblock the algorithm lifecycle deprecation drill (TASK-055).

### Decision

TASK-100 implemented the full multi-step governance flow:

1. **Propose** — `GovernanceProposal` creates a `PendingProposal` in `Voting` state with `voting_deadline = current_height + GOVERNANCE_VOTING_PERIOD (5 blocks, devnet)`. Proposal types: `RegistryUpdate (0x01)`, `BurnRateUpdate (0x02)`, `FeeParamUpdate (0x03)`.
2. **Vote** — `GovernanceVote` (`MsgType = 0x0301`) records an active validator's yes/no vote. One vote per validator per proposal; only `ValidatorStatus::Active` accounts may vote.
3. **Tally** — `process_governance_tallies` is called once per block after the tx loop. Proposals with `voting_deadline < current_height` are tallied. Quorum: `quorum_required(n) = (2n+2)/3` (ceiling of 2/3). If quorum met and yes > no: execute effect. If quorum met and no ≥ yes: `Rejected`. If quorum not met: `Expired`.
4. **Timelock** — `GOVERNANCE_TIMELOCK = 0` (immediate execution, Phase 4). Non-zero timelock deferred to a future upgrade.

### Resolved open questions

- Quorum threshold: absolute validator count, ceiling of 2/3 (`(2n+2)/3`).
- Voting period: height-based (deterministic), `GOVERNANCE_VOTING_PERIOD = 5` blocks for devnet.
- Emergency fast-path: not implemented; requires a future ADR.

### Consequences

- `GovernanceVote` transactions are now fully handled at the state layer.
- Parameter changes (burn rate activation, fee param tuning) are now possible via governance without a code deploy.
- The governance account seed no longer needs to be treated as a cold key in the same way; governance power is distributed across the active validator set.
- Audit scope: `pqc-state::apply::governance` and `pqc-types::governance`.

## ADR-030 - Versioned State Format with Fail-Fast Boot Check

**Date**: 2026-04-15
**Status**: Accepted — implemented in TASK-101 (2026-04-16)

### Context

During Phase 2–4 development, every change to the state layout (PQC-STATE-ROOT-V2, AIMD fee market leaf, proposal leaves, validator `tombstoned` field) has required a full chain wipe (`make reset-chain`) because old checkpoints and new binaries are silently incompatible: the binary deserializes old bytes, computes a different state root, and diverges at the first block. Today this fails as `StateRootMismatch { height: N }`, several blocks *after* the actual format break, making the root cause hard to find.

This is acceptable on devnet. On a public testnet — and certainly on mainnet — silent divergence is unacceptable: it looks like a consensus bug, wastes operator time, and erodes trust.

### Decision

Introduce a `STATE_FORMAT_VERSION: u16` constant compiled into the binary and persisted inside every `StateSnapshotRecord` and `ChainCheckpoint`. On boot, the node compares the on-disk version to the compiled version:

- `disk_version == compiled_version` → normal boot.
- `disk_version < compiled_version` → abort with `STATE_FORMAT_UPGRADE_REQUIRED` pointing to the migration procedure (ADR-031).
- `disk_version > compiled_version` → abort with `BINARY_TOO_OLD` instructing the operator to upgrade.

Bump the version on any change that affects: leaf hash domain strings, leaf sort order, checkpoint serde schema, account/validator/proposal struct layout. Do **not** bump for purely runtime changes (API, metrics, logs).

### Consequences

- Any format break fails instantly and deterministically with a clear error, instead of diverging 50 blocks later.
- Forces every PR that touches state layout to make the version bump an explicit, reviewable decision — the ADR-process equivalent of a consensus rule change.
- Pairs with ADR-031: version mismatch is detected here, migration is performed there.
- Audit scope: `pqc-consensus::storage`, `pqc-state::store`.

## ADR-031 - Coordinated State Migration via UpgradeHandler and Migration Height

**Date**: 2026-04-15
**Status**: Accepted — implemented in TASK-102 (2026-04-16)

### Context

ADR-030 provides fail-fast detection of format changes, but not the solution: operators still cannot upgrade without `make reset-chain`. The industry-standard pattern is a **hard fork coordinated at a pre-committed block height**:

- Ethereum: named hard forks (London, Shanghai, Dencun) activate at a specific block.
- Cosmos SDK: `UpgradeHandler` trait + on-chain `MsgSoftwareUpgrade` proposal sets the height.
- CometBFT: app-level upgrade at `height == upgrade_height`, all nodes run the new binary.

Viper now has the prerequisite: multi-step governance (ADR-029, TASK-100). A `SoftwareUpgrade` proposal type can vote an upgrade through, set `activate_at_height`, and the state layer runs the migration when that height is reached.

### Decision

1. Add an `UpgradeHandler` trait in `pqc-state`:
   ```rust
   trait UpgradeHandler {
       fn name(&self) -> &'static str;       // e.g. "v1-to-v2-aimd"
       fn from_version(&self) -> u16;        // STATE_FORMAT_VERSION before
       fn to_version(&self) -> u16;          // STATE_FORMAT_VERSION after
       fn migrate(&self, store: &mut StateStore) -> Result<(), ApplyError>;
   }
   ```
2. A registry `upgrade_handlers: Vec<Box<dyn UpgradeHandler>>` compiled into every binary. On boot, if `disk_version < compiled_version`, the node finds the chain of handlers connecting the two and runs them sequentially, atomically, before resuming block production.
3. Extend `GovernanceProposalType` with `SoftwareUpgrade { activate_at_height: u64, expected_version: u16 }`. When a proposal of this type passes tally, `pending_upgrades` records the (height, version) pair. At `activate_at_height`, the state layer verifies the compiled binary reports `expected_version` and refuses to proceed otherwise — preventing nodes that forgot to upgrade from contributing to consensus.
4. The `v1→v2→v3` migration chain is re-runnable and deterministic: any node replaying from genesis applies the migrations in order, so fresh syncs and in-place upgrades converge to the same state root.

### Consequences

- Upgrades no longer require `make reset-chain`. Operators run `make deploy` to install the new binary before `activate_at_height`; the chain migrates itself.
- Adds a non-trivial invariant: every format bump **must** ship with a handler. Enforce via a compile-time check that there is an unbroken handler chain from any historical version to the current one.
- Governance gains real teeth: it can coordinate a mainnet upgrade without out-of-band operator coordination.
- Audit scope: `pqc-state::upgrade`, governance tally logic.
- Not required before Phase 5 exit but is a blocker for public testnet (Phase 6) per ROADMAP exit criteria refinement.

## ADR-032 - Migrate DiskChainStore to RocksDB with Column Families

**Date**: 2026-04-15
**Status**: Accepted — implemented in TASK-103 + TASK-104 (2026-04-16)

### Context

The current `DiskChainStore` (ADR-028, TASK-089) is a custom checkpoint-bounded store: tail blocks in memory, older blocks on disk as length-prefixed CBOR files, a single snapshot file for state. It works for devnet and the prototype public testnet, but has structural limitations that will bite before mainnet:

- **No ordered range queries**: cannot efficiently answer "blocks N..M" without opening N files.
- **Single checkpoint file**: state snapshot is a whole-file rewrite; no incremental commit or column-level compaction.
- **No historical state access**: `get_account(addr, at_height=N)` is impossible without full replay; explorers, SDKs, and reorg-safe APIs need this.
- **No pruning primitive**: cannot drop column ranges atomically; pruning today means "delete files and hope".
- **No state sync primitive**: ADR-028 snapshot sync ships a monolithic file; modern chains stream chunks of a trie.

All of these are solved by the de facto standard: **RocksDB with column families**. Used by Ethereum (geth, reth), Solana, Cosmos SDK (iavl/memiavl), CometBFT, Polkadot.

### Decision

Replace `DiskChainStore` with a RocksDB-backed implementation using column families:

| Column family       | Key                     | Value                           |
|--------------------|-------------------------|---------------------------------|
| `blocks`           | `block_height: u64 BE`  | CBOR-encoded `Block`            |
| `block_metadata`   | `block_height: u64 BE`  | `StoredBlockMetadata` (hash, bytes_used, tx_count) |
| `block_by_hash`    | `block_hash: [u8; 32]`  | `block_height: u64 BE`          |
| `state_accounts`   | `address: [u8; 32]`     | CBOR-encoded `Account`          |
| `state_validators` | `address: [u8; 32]`     | CBOR-encoded `ValidatorRecord`  |
| `state_proposals`  | `proposal_id: TxHash`   | CBOR-encoded `PendingProposal`  |
| `state_registry`   | `alg_id: u16 BE`        | CBOR-encoded `AlgorithmEntry`   |
| `state_leaf_hashes`| domain + entity_key     | `[u8; 32]`                      |
| `tx_receipts`      | `tx_hash: [u8; 32]`     | CBOR-encoded `TxReceipt`        |
| `checkpoints`      | `checkpoint_height: u64 BE` | `ChainCheckpoint`           |

Adopt Merkle-Patricia trie for the state column families later (Phase 6+), gated behind its own ADR. Step 1 is just the RocksDB migration itself.

### Consequences

- Gains: atomic batched writes (WriteBatch), native range iterators, per-CF compaction, pruning via `delete_range`, and a much simpler state sync (copy CF range).
- Costs: adds a C++ dependency (`rust-rocksdb`); cross-compilation to Windows is more involved; binary size grows ~8 MB.
- Migration path: write a one-shot tool `pqcd migrate-store --from legacy --to rocksdb` that reads the old disk store and writes a RocksDB snapshot. Tied to a specific `STATE_FORMAT_VERSION` bump via ADR-030/031.
- Not blocking Phase 5 (economics) or a closed public testnet. **Is blocking mainnet**: a custom store is not what auditors want to see on a chain that holds real value.
- Audit scope (large): entire storage layer.

## ADR-033 - CLI Wallet with Pluggable Signing Backends

**Date**: 2026-04-16
**Status**: Accepted

**Updated**: 2026-04-17 — TASK-105 complete; `pqcd wallet` implemented with local-rust backend, Argon2id keystore, BIP39 mnemonic, SPEC-ADDRESS-001 domain-separated addresses, Bech32m encoding.

### Context

Viper PQ Chain has transaction builders in the Python and TypeScript SDKs and a full validation/apply pipeline in the node, but no key management, no keystore format, and no signing CLI. Users cannot create wallets, sign transactions, or interact with the chain without writing custom code against the `pqc-crypto` crate directly.

ML-DSA is now standardized (FIPS 204), with implementations in OpenSSL 3.5+, AWS KMS, Luna HSM, and several Rust crates (`ml-dsa`, `fips204`). The `pqc-crypto` crate already wraps `ml-dsa` for keygen and signing from a 32-byte seed. Existing post-quantum chain projects (QRL, IOTA) and classical chains (Cosmos SDK `keys`, Ethereum `geth account`) demonstrate viable CLI wallet patterns that can be adapted for non-ECDSA algorithms.

Additionally, the current address derivation in devnet uses `SHAKE-256(pk_bytes)` without algorithm domain separation, which is a latent collision risk when multiple signature algorithms are supported. A canonical address spec is needed before wallet tooling can be built on a stable foundation.

### Decision

1. **SPEC-ADDRESS-001** defines canonical address derivation with `sig_alg_id` domain separation (`SHAKE-256(sig_alg_id_be16 || pk_bytes, 32)`) and Bech32m display format (`vpr1...` mainnet, `vpt1...` testnet/devnet). This is a breaking change from the current devnet derivation and requires a chain reset.

2. **SPEC-WALLET-001** defines the wallet keystore format and key lifecycle:
   - Mnemonic derivation: BIP39 mnemonic → PBKDF2-HMAC-SHA512 → HKDF-SHAKE256 → 32-byte ML-DSA seed.
   - Keystore encryption: Argon2id (64 MiB, 3 iterations) + XChaCha20-Poly1305. Only the 32-byte seed is encrypted; the keypair is re-derived on unlock.
   - Direct seed import for programmatic use.
   - CLI interface via `pqcd wallet` subcommands: `create`, `import-mnemonic`, `import-seed`, `address`, `public-key`, `sign`, `send`, `export-seed`.

3. The signing backend is **pluggable** via a `WalletSigner` trait. The default backend (`local-rust`) uses existing `pqc_crypto::ml_dsa_sign_with_seed`. Future backends (OpenSSL 3.5+, AWS KMS, PKCS#11 HSM) can be added without changing the wallet CLI or keystore format.

4. Seed material is zeroized from memory after every use (`zeroize` crate). Passphrases are read interactively, never from command-line arguments.

5. Browser wallet, HD derivation paths (BIP-44 style), and multi-account management are out of scope for this ADR. Each will require its own ADR when pursued.

### Consequences

- Users can create wallets, send the reserve unit, and interact with the chain from the CLI without writing custom code.
- SDKs gain a real signing path: build unsigned transaction → `pqcd wallet sign` → submit signed transaction to node.
- The address derivation change breaks backward compatibility with existing devnet state — a chain reset is required. This is acceptable at the current stage (pre-mainnet).
- Mnemonic recovery is possible: the same 12 or 24 words (plus optional passphrase) produce the same address on any machine.
- New external crate dependencies: `argon2` (password hashing), `bech32` (address encoding), `bip39` (mnemonic generation), `zeroize` (memory cleanup). All are well-audited, small, and widely used in the Rust ecosystem.
- Audit scope: `pqcd::wallet` module, `pqc-crypto` address derivation helpers, keystore encryption/decryption, signing flow.

## ADR-034 - P2P Layer: Static Peers Sufficient Through Phase 6, Gossip Required for Phase 8

**Date**: 2026-04-16
**Status**: Accepted

### Context

SPEC-P2P-001 defines the requirements for the P2P layer (broadcast, reliability, authentication, confidentiality, ordering). The current implementation uses static HTTP peer polling with ML-KEM-768 authenticated sessions (TASK-045). This works for a controlled 3-node devnet and a known-operator Phase 6 mainnet launch, but cannot scale to an open validator set.

### Decision

Accept the current static-peer HTTP model as sufficient for devnet and Phase 6 mainnet (known validator set, coordinated launch). Defer gossip protocol implementation (libp2p or custom) to Phase 8 (Public Testnet and Audit). The ML-KEM session infrastructure will be reused as the transport security layer under any gossip protocol. Tracked as TASK-112.

### Consequences

- Phase 6 mainnet is launchable with static peer configs and known validators.
- Phase 8 must implement real P2P before opening to external validators.
- SPEC-P2P-001 remains the requirements document; no spec changes needed.

## ADR-035 - Dynamic Validator Set Deferred to Phase 8

**Date**: 2026-04-16
**Status**: Accepted

### Context

On-chain validator staking lifecycle is implemented: `ValidatorRegister`, `ValidatorExit`, `ValidatorUnjail` (TASK-049, TASK-054). Equivocation slashing with tombstoning is implemented (TASK-097). However, the consensus engine reads the active validator set from `config.devnet.validators` at startup. Adding or removing a validator requires a config change and node restart. For a public testnet, validators must be able to join and leave via on-chain transactions without operator intervention.

### Decision

Accept the static validator set as sufficient for Phase 6 (known validator set, coordinated launch). Defer dynamic validator set changes (consensus engine reads from `StateStore::validators_in_order()` instead of config; epoch-boundary transitions) to Phase 8. The on-chain staking primitives are already in place; what remains is wiring the consensus engine to the state layer for set changes. Tracked as TASK-113.

### Consequences

- Phase 6 validators coordinate out-of-band for set changes.
- Phase 8 must wire `engine.rs` to read validators from state, not config.
- No protocol spec changes needed — SPEC-CONSENSUS-001 already assumes a state-derived validator set.

## ADR-036 - FN-DSA (FALCON) Signing Deferred to FIPS 206 Finalization

**Date**: 2026-04-16
**Status**: Deferred

### Context

FN-DSA (FALCON) is registered in the Algorithm Registry as Active (AlgId 0x0501 FN-DSA-padded-512, 0x0502 FN-DSA-padded-1024). The `PqVerifier` dispatches FN-DSA but returns `NotASigningAlgorithm` (GAP-01 in specs/audit-scope.md). Key rotation drills pass at the state level (`key_rotate_ml_dsa65_to_fn_dsa_padded512`), but FN-DSA signatures cannot be produced. FIPS 206 is not yet finalized by NIST as of 2026-04-16.

### Decision

Keep FN-DSA in the registry as Active (future-proofing). Do NOT implement FN-DSA signing until FIPS 206 is finalized. When published: add `fn_dsa_sign_with_seed` and `fn_dsa_verify` to `pqc-crypto`, wire into `PqVerifier`, run the full key-rotation + signing drill. Tracked as TASK-114.

### Consequences

- Users cannot sign transactions with FN-DSA keys until FIPS 206 ships.
- No security risk: FN-DSA keys can be registered/rotated at state level but cannot produce valid signatures.
- Mainnet (Phase 6) does not require FN-DSA; ML-DSA-65 is the mandatory consensus algorithm.

## ADR-037 — withdrawn from the public record

Private CI infrastructure. This decision is kept in the private repository; nothing in it is in force on a public network (its coins are test coins with no value, and the validator set is operator-run).

## ADR-038 — withdrawn from the public record

Token-economics reserve. This decision is kept in the private repository; nothing in it is in force on a public network (its coins are test coins with no value, and the validator set is operator-run).

## ADR-039 - ProposalStatus::ExecutionFailed — New Governance Execution Failure State

**Date**: 2026-04-17
**Status**: Accepted

### Context

`tally_one` in `pqc-state::apply::governance` always set `ProposalStatus::Executed` after a proposal passed tally, even when `execute_registry_update` silently skipped the effect (e.g., unknown `alg_id`, invalid lifecycle transition). This meant on-chain state showed `Executed` for proposals whose effects were never applied, making it impossible for observers to detect the no-op.

### Decision

1. Add `ProposalStatus::ExecutionFailed` to the `ProposalStatus` enum in `pqc-types`. Serialized as integer `4` in all storage and leaf-hash contexts (extending the existing 0–3 range).
2. Change `execute_registry_update` to return `bool` (`true` = effect applied, `false` = skipped).
3. `tally_one` sets `Executed` if `true`, `ExecutionFailed` if `false`.
4. Update all three serialization sites: `pqc-state::store::compute_proposal_leaf_hash`, `pqc-consensus::storage` serializer, `pqc-consensus::storage` deserializer.

The `ExecutionFailed` state is terminal and observable via `GET /v1/governance/receipts/{proposal_id}` and the proposal leaf hash (which commits to the status byte).

### Consequences

- Governance observers can now detect and alert on proposals that passed voting but failed execution.
- State root reflects the true execution outcome for every proposal.
- Serialized as `4`; old binaries that encounter a checkpoint with a `4`-status proposal return `InvalidPersistedValue` and refuse to start — same upgrade path as any other state format change.
- This does not require a `STATE_FORMAT_VERSION` bump because the value only appears in checkpoints written after this binary is deployed; old checkpoints have no `ExecutionFailed` proposals. However, operators should be aware that a rollback to an older binary after this value appears on disk would fail the version check.
- Audit finding F-027 resolved.

---

## ADR-040 — withdrawn from the public record

Private deployment history. This decision is kept in the private repository; nothing in it is in force on a public network (its coins are test coins with no value, and the validator set is operator-run).

## ADR-041 - P2P Layer Phase 8 — libp2p + QUIC + X25519MLKEM768

**Status**: Accepted
**Date**: 2026-04-21  
**Deciders**: Alberto Galassi
**Supersedes**: ADR-034

### Context

The SSH reverse tunnel currently in use (systemd service `pqchain-tunnel-follower1.service`) is a temporary workaround introduced in Phase 6. Phase 8 requires a real P2P layer: multi-client interoperability, a negotiable hybrid post-quantum handshake, and throughput sufficient for PQ signatures of 2–16 KB (10–600× larger than classical). SSH reverse tunnels do not scale to independent validators and do not support dynamic discovery.

### Decision

Adopt **rust-libp2p vendored** (internal fork pinned, imported at sub-crate level: `libp2p-core`, `libp2p-noise`, `libp2p-quic`, `libp2p-gossipsub`, `libp2p-kad`) — not the omnibus crate, to avoid 0.x semver churn. Transport: QUIC primary + TCP/TLS 1.3 fallback. Handshake: TLS 1.3 with X25519MLKEM768 as default (codepoint 0x11EC, draft-ietf-tls-ecdhe-mlkem-04 February 2026; already in production on Chrome, Firefox 132+, rustls, OpenSSL 3.5). GossipSub v1.2 for consensus messages (IDONTWANT is critical to suppress duplicates of large PQ payloads). Three separate networks: private validator (port 26656), trusted VFN (26666), public (26676). Sentry architecture for validators behind NAT/VPN. Layered discovery: signed bootstrap → ENR-over-DNS (DNSSEC) → discv5 + Kademlia DHT → on-chain validator registry. Anti-eclipse: bind node ID to validator pubkey on-chain, max N peers per ASN (/24 diversity), ≥3 persistent out-of-band connections (Cosmos sentry pattern).

### Consequences

- Removes SSH reverse tunnel and the `pqchain-tunnel-follower1.service` systemd unit.
- Introduces a dependency on rust-libp2p with a mandatory internal fork.
- ~1.2 KB overhead on the QUIC ClientHello (MTU must be tested).
- The 59k KEM session failure WARNs currently logged are resolved structurally.

### Addendum (2026-04-22) — hybrid KEM deferral to M1b

Phase 8 M1 (P2P cutover, `docs/phase-8-m1-plan.md`) ships libp2p 0.55 with **classical X25519** TLS 1.3 as the default named group. The X25519MLKEM768 hybrid PQ group (codepoint `0x11EC`) is **pre-wired behind the `hybrid-kem-tls` Cargo feature flag and the `P2pConfig::hybrid_kem_enabled` runtime flag, but off by default**. Activation is deferred to M1b, conditional on:

1. `rustls-post-quantum` reaching a stable release with production guidance for server-side 0x11EC support.
2. rust-libp2p 0.56+ exposing the required rustls hooks for custom named groups at the `libp2p-tls` layer.

Rationale: M1's exit criterion is "libp2p/QUIC live, HTTP peer endpoints removed, SSH tunnel gone" (devnet transport modernisation). Locking the timeline to an upstream hybrid-KEM stabilisation risks slipping a 2-week milestone by months. The feature flag preserves ADR-041's architectural commitment — the hybrid default is the destination, not optional — and the M1b task (separate from the M1 tracker) is the trigger.

Phase 8 **exit criterion** as stated in ROADMAP.md remains "libp2p/QUIC" transport; PQ-hybrid at TLS layer is necessary for mainnet cutover but is not on the M1 critical path.

---

## ADR-042 - Dynamic Validator Set On-Chain

**Status**: Accepted
**Date**: 2026-04-21  
**Deciders**: Alberto Galassi
**Supersedes**: ADR-035

### Context

The current validator set is static (3 nodes hardcoded in config). Phase 8 requires independent validators to be able to join and leave without node restarts. The design must handle weak-subjectivity security, slashing, and committee sizes compatible with non-aggregable PQ signatures.

### Decision

Epoch length: 1 hour, adjustable via governance with a floor of 15 minutes (≥4× finality time). Activation churn: `max(4, active/256)` per epoch; exit churn: `max(4, active/32)` per epoch; maximum 25% turnover per epoch. Unbonding: 21 days, extendable only upward via governance. Two-level slashing: (1) hardcoded core offences — equivocation 5%, double-sign 5%, persistent downtime 0.01% + jail; (2) pluggable verifier registry `evidence_type_id → verifier_contract` with a 30-day timelock and 66% supermajority for new verifier registration. Ethereum-style correlation penalty: multiplier 3, window 36 days, cap 100% at ≥33.4% simultaneously slashed. Proposer selection: RANDAO + hash-based VDF v1 (classical EC-based VRFs are PQ-broken by Shor). Committee: 64 validators at genesis → 256 in year 2 → 1024 in year 5 when STARK aggregation matures. Validator eligibility: whitelist in Phase 8 → hybrid Phase 9–10 → permissionless within 18 months post-mainnet, controlled by a single governed parameter `eligibility_mode`. Soft-cap on voting power: `min(effective_stake, 2× median_stake)`.

### Consequences

- The chain requires a new genesis (chain reset).
- Introduces the validator-set module with the `ValidatorTransaction::Reconfig` pattern.
- Prerequisite for the Phase 8 milestone: 5 external validators × 7 days.

---

## ADR-043 - SLH-DSA-SHAKE-192s as Second PQ Algorithm

**Status**: Accepted
**Date**: 2026-04-21  
**Deciders**: Alberto Galassi
**Supersedes**: ADR-036

### Context

ADR-036 indicated FN-DSA (Falcon) as the second algorithm, deferred to FIPS 206 finalization. As of April 2026: FIPS 206 is in draft (submitted for internal approval August 2025, IPD preview September 2025, final expected late 2026/early 2027). The more important concern is that FN-DSA is lattice-based (NTRU/FFT) — the same mathematical family as ML-DSA-65 (MLWE/MSIS). This provides no cryptographic diversity: a breakthrough on structured lattices would break both algorithms simultaneously.

### Decision

Adopt **SLH-DSA-SHAKE-192s** (FIPS 205, final August 2024) as the second algorithm. Parameters: signature 16,224 B, pk 48 B, Category 3 ~AES-192, "s" variant (slow-sign, small-sig) because validators verify far more often than they sign. Usage: consensus-layer fallback paired with primary ML-DSA-65. Via AA: SLH-DSA-SHAKE-128s (7,856 B) for low-value accounts. Archival/notary root overlay: SLH-DSA-SHAKE-256s (29,792 B, Cat 5). FN-DSA (once FIPS 206 is final and the fixed-point variant standardized) is re-evaluated Q4 2027 as an optional third bandwidth-optimized algorithm. SLH-DSA has 45+ years of study (Lamport 1979, Merkle 1989, XMSS 2011) with no algebraic structure exploitable by Shor-like algorithms. The history of SIKE (broken in one hour July 2022) and Rainbow (broken in a weekend 2022) justifies family diversity.

### Consequences

- Storage per validator signature increases (16 KB vs 3.3 KB for ML-DSA-65); acceptable because it is used as a fallback/secondary, not on the hot path for every transaction.
- SLH-DSA verification is CPU-heavy (~951 verify/s vs ~55k ML-DSA): restrict to infrequent events (checkpoints, key rotation, archival overlay).
- FN-DSA is not on the immediate implementation roadmap.

---

## ADR-044 - Crypto Agility — TLV Envelope and On-Chain Verifier Registry

**Status**: Accepted
**Date**: 2026-04-21  
**Deciders**: Alberto Galassi

### Context

Currently ML-DSA-65 is the only supported algorithm and there is no explicit `algo_id` in the wire format. This creates lock-in: adding a second algorithm would require changes to the transaction format, breaking backward compatibility. A chain targeting 20+ years must be able to add verifiers for algorithms not yet invented without a hard fork.

### Decision

Introduce a **multicodec-prefixed TLV envelope** for all signatures and public keys:

```
signature_envelope := <version:u8><algo_id:varint><sig_len:varint><signature_bytes>[<aux_len:varint><aux>]
public_key_envelope := <version:u8><algo_id:varint><pk_len:varint><pk_bytes>
```

`algo_id` is dual-registered: multicodec upstream (github.com/multiformats/multicodec) for off-chain tooling interop + on-chain registry for verifier dispatch. Register codepoints for ML-DSA-44/65/87, SLH-DSA-SHAKE-128s/192s/256s, FN-DSA-512/1024. The `aux` field carries algorithm-specific context. On-chain verifier registry: map `algo_id → verifier_address` with a `deprecated:bool` field; historical entries are never removable, deprecation only blocks new signatures. Stable precompiles at fixed addresses: `verify_ml_dsa`, `verify_slh_dsa`, `poseidon2_hash`, `stark_verify`. Parallel hybrid pattern (not IETF composite): wrapper codepoint `HYBRID_PARALLEL` with two nested envelopes — preferable to composite (single OID) which would require key re-issuance on every update.

### Consequences

- The transaction wire format changes — a chain reset (new genesis) is required.
- All signatures increase by ~3 bytes (TLV header).
- Prerequisite for ADR-043 (SLH-DSA), multi-algo accounts, and the archival strategy in ADR-045.

---

## ADR-045 - Archival Overlay — SLH-DSA-SHAKE-256s + RFC 3161 Timestamping

**Status**: Accepted
**Date**: 2026-04-21 (placeholder); fleshed out 2026-04-23
**Deciders**: Alberto Galassi
**Depends on**: ADR-043 (SLH-DSA-SHAKE-192s), ADR-044 (TLV envelope + verifier registry), ADR-042 (dynamic validator set), ADR-030 (versioned state-root folding)
**Implemented by**: SPEC-ARCHIVAL-001 (`specs/archival-overlay.md`), `docs/phase-8-m4-plan.md`, TASK-160..165

### Context

Viper PQ Chain commits to a **20-year verifiability horizon** for every notary receipt and attestation it issues (WHITEPAPER.md §2; `docs/phase-8-spec.md` §1). The horizon is longer than the current confidence interval on either (a) the asymptotic hardness of structured-lattice problems or (b) the operational lifetime of any single timestamp authority. A chain that signs block commits *only* with ML-DSA-65 does not meet the horizon: ML-DSA-65 is lattice-based (MLWE/MSIS), the same mathematical family as FN-DSA. A single cryptanalytic advance against structured lattices in year N+10 — e.g. an improved BKW variant, or a sub-exponential LLL refinement — would simultaneously invalidate every signature the chain has ever issued. ADR-006 and ADR-043 already commit the project to **cryptographic family diversity** (lattice primary, hash-based secondary), but that diversity has to reach the long-term archival layer, not just the live consensus layer.

The Phase 8 audit-readiness review (`docs/phase-8-audit-readiness.md` §6) explicitly flagged the missing archival layer as a gap against the stated 20-year horizon. Three design options were considered.

**(A) On-chain hash-based signature over each epoch + external RFC 3161 timestamping + RFC 4998 renewal.** Strongest long-term assurance: SLH-DSA is stateless hash-based (Lamport 1979 → Merkle 1989 → SPHINCS+ 2017 → FIPS 205 2024), 45+ years of cryptanalytic exposure, no algebraic structure exploitable by Shor-class algorithms. External TSAs add a temporal anchor outside the chain's own trust boundary, which is what ETSI TS 119 511 / 512 and BSI TR-03125 require for qualified preservation. RFC 4998 ERS renewal extends validity past the life of any individual TSA certificate.

**(B) Bitcoin OP_RETURN or Ethereum L1 as the sole external anchor.** Proof-of-publication with a 14-year track record on Bitcoin, cheap (~$0.50/tx). Weakness: provides temporal ordering only, no integrity attestation from the chain's own signing set; leans on a foreign L1's survival and that L1's hash-function strength; embeds a hard external-chain dependency at the protocol level, which the project did not want.

**(C) Status quo (no archival layer).** Rely on a future fork to add hash-based signatures once lattice confidence weakens. Weakness: leaves pre-fork history permanently vulnerable — a receipt issued in 2026 is not retroactively coverable by a 2035 upgrade, so year-N+20 auditability cannot be promised today.

### Decision

Adopt **Option A**, fully specified in SPEC-ARCHIVAL-001:

1. At each epoch boundary (ADR-042 `EpochInfo::is_epoch_boundary(h)`, ~1 h on mainnet), every honest node deterministically computes `epoch_root = SHAKE-256("VIPER-ARCHIVAL-V1" || epoch_number || first_height || last_height || concat(block_hashes))`. The computation is consensus-critical: byte-stable across nodes, folded into the state root under `VIPER-ARCHIVAL-*-V1` domain tags.

2. A governance-controlled subset of the Active validator set — `archival_signer_set` — co-signs `epoch_root` under **SLH-DSA-SHAKE-256s** (FIPS 205 Cat 5, pk 64 B, sig 29 792 B). Default signer set: all Active validators at epoch 0. Default threshold: `ceil(2n/3)`-of-n, mirroring the SPEC-CONSENSUS-001 §6 BFT commit quorum so the archival claim is never weaker than the consensus claim it backs. Both are governance-mutable under SPEC-GOV-001 §5 (66% supermajority, 30-day timelock).

3. The result is bundled as an `ArchivalRecord` transaction (new `MsgType::ArchivalRecordSubmit = 0x0700`) and applied to `StateStore.archival_records`. A companion `ArchivalRecordAddAnchor = 0x0701` attaches RFC 3161 `TimeStampToken` bytes from ≥ 2 EU-qualified timestamp authorities (eIDAS-qualified, ETSI TS 119 511 conformant; initial list Aruba QTSA, InfoCert TSA, Namirial TSA, TrustPro Cloud TSA — operationally independent per TS 119 511 §6.2). A third `ArchivalRecordRenew = 0x0702` extends the validity horizon per RFC 4998 ERS every ≤ 5 years (ETSI TS 119 512 §6 "preservation-with-TST-renewal", BSI TR-03125 Modul M.3 alignment).

4. The TSA interaction is **out-of-consensus**: the chain records the `TimeStampToken` bytes verbatim but does not verify them cryptographically on apply (X.509 chain-walking against the EU Trust List is deferred to the external auditor at proof time, per ETSI TS 119 512 §7.2 "preservation-with-external-verification"). A dedicated sidecar binary (`viper-archival-sidecar`, M4.5) runs alongside each signing node, subscribes to epoch-boundary events, POSTs `TimeStampReq` per RFC 3161 §2, and submits `ArchivalRecordAddAnchor` on grant.

5. External verification protocol (SPEC-ARCHIVAL-001 §7): a year-N+20 auditor reconstructs the integrity claim by (a) recomputing `epoch_root`; (b) verifying the SLH-DSA signature set against the snapshotted `archival_keys` — purely hash-based, stands even if every ML-DSA-65 signature in history is forgeable; (c) verifying the TSA counter-signs against a historic EU Trust List snapshot from `TSTInfo.genTime`; (d) following the RFC 4998 ERS chain forward to the current horizon.

Option B (Bitcoin-only) is retained as a deferred, governance-addable supplementary anchor (SPEC-ARCHIVAL-001 §6.4) but is not in the mandatory set. Option C is rejected: pre-archival receipts would never be retroactively coverable.

### Consequences

- Introduces a consensus-critical state column `archival_records: BTreeMap<u64, ArchivalRecord>` plus five supporting columns (`archival_signer_set`, `archival_threshold_m_of_n`, `archival_keys`, `archival_tsa_endpoints`, `archival_renewal_period_blocks`). All fold into the state root under distinct `VIPER-ARCHIVAL-*-V1` domain tags; snapshot-sync byte-stability (the `snapshot_full_replay_equivalence` pin) is preserved because the columns start empty and only grow.
- Each Active signer carries a **second long-lived private key** (archival SLH-DSA-SHAKE-256s pk/sk) alongside the consensus key. Cold-storage custody is recommended — the signer is out-of-consensus-hot-path, so the archival key can live on an air-gapped device and be brought online at the once-per-hour epoch cadence. Documented in `docs/validator-onboarding.md` (extended in TASK-163).
- Per-epoch storage cost: `|archival_signer_set| × 29 792 B` signatures + TSA token bytes (~1–5 KB per TST). At `|signer_set| = 24` and 2 TSAs, ~730 KB per epoch, ~6.4 GB/year of archive growth. Acceptable for an L1 with a 20-year horizon — full archive nodes carry it, pruned nodes keep only recent records plus the latest ERS.
- Operational cost: ≥ 2 TSA anchors × ~8 760 epochs/year × €0.10–0.50 per TST → **~€1 750–€8 760/year**. Budgeted at the conservative ~€5 256/year figure (4 TSAs × €0.15 avg × 8 760), documented in `docs/phase-8-m4-plan.md` §5.
- New workspace crate (`viper-archival-sidecar`), new Ansible role (`deploy/ansible/roles/viper-archival-sidecar/`), new dev dependency (`rasn`, pure-Rust ASN.1, for RFC 3161 DER encoding).
- Archival enablement is itself behind a governance parameter (`archival_enabled`, default `true` after M4 merges). Emergency disable via SPEC-GOV-001 §7.4 ⅘-supermajority is available for a TSA-compromise scenario — past records remain valid, new epochs simply do not archive. This is the clean rollback path.
- Phase 9 product-layer work: the SDKs (TS + Python) gain a reference verifier implementing SPEC-ARCHIVAL-001 §7; the block explorer gains an "archival proof" export button. Explicitly out of M4 scope.
- Audit surface: the crypto-audit engagement (TASK-115) scope is extended to include the archival overlay — SLH-DSA-SHAKE-256s backend, `archival_*` apply-path modules, ERS renewal tooling, and the §7 verification-protocol implementation.

### References

- FIPS 205 — Stateless Hash-Based Digital Signature Standard (August 2024)
- NIST SP 800-208 — Recommendation for Stateful Hash-Based Signature Schemes (context for the stateless choice)
- RFC 3161 — Internet X.509 PKI Time-Stamp Protocol
- RFC 4998 — Evidence Record Syntax (ERS)
- RFC 5816 — ESSCertIDv2 update for RFC 3161
- ETSI TS 119 511 — Preservation service policy/security requirements
- ETSI TS 119 512 — Preservation service protocols
- BSI TR-03125 (TR-ESOR) — Beweiswerterhaltung kryptographisch signierter Dokumente
- SPEC-ARCHIVAL-001 (`specs/archival-overlay.md`) — implementation spec
- `docs/phase-8-m4-plan.md` — M4 phased implementation plan (M4.1–M4.7, TASK-160..165)

---

## ADR-009 - Keep The Repository In Foundation Mode Until The Whitepaper Skeleton And Core Specs Exist

**Date**: 2026-04-09  
**Status**: Accepted

### Context

The repository currently contains research and placeholders, but no implementation. Starting code without a stable narrative and technical baseline would create churn.

### Decision

The immediate priority is to complete the whitepaper skeleton, core protocol specs, roadmap, and decision log before implementation begins.

### Consequences

- improves alignment before engineering work starts
- reduces the risk of building against an unstable thesis
- delays visible code output in exchange for clearer foundations

---

## ADR-046 - Restrict Consensus Keys To NIST Category ≥ 3 (Disallow ML-DSA-44)

**Status**: Accepted
**Date**: 2026-04-22  
**Deciders**: Alberto Galassi
**Refines**: ADR-006, ADR-043

### Context

The algorithm registry (`crates/pqc-crypto/src/alg.rs`, `registry.rs`) currently admits four signing algorithms for validator consensus keys via `AlgId::allowed_for_consensus()`: ML-DSA-44, ML-DSA-65, ML-DSA-87, and SLH-DSA-SHAKE-192s. ML-DSA-44 is NIST Category 2 (pk 1,312 B / sig ~2,420 B). The Phase 8 crypto-audit readiness review (`docs/phase-8-audit-readiness.md` §4, gap C7; `KNOWN-ISSUES.md` R-03) flagged this as marginal for an L1 with a 20+ year archival horizon. The Phase 8 audit plan (`docs/phase-8-audit-plan.md` §3.2 item 8) records the parameter-sets guidance: ML-DSA-65 (Cat 3) is the general-use recommendation of NCSC/BSI; ML-DSA-87 (Cat 5) is the archival high-assurance choice; ML-DSA-44 is reserved for low-security scenarios where space is critical. No validator on devnet-2 uses ML-DSA-44 today (R-03), so there is no deployed dependency to break.

Three options were considered. (A) Tighten `allowed_for_consensus()` to require ≥ Cat 3; keep ML-DSA-44 in the registry for non-consensus use. (B) Keep ML-DSA-44 permitted and document the justification; let operators self-select 65. (C) Expose the floor as an on-chain governance parameter `min_consensus_sig_category` defaulting to 3.

### Decision

Adopt **Option A**. `AlgId::allowed_for_consensus()` is restricted to `{MlDsa65, MlDsa87, SlhDsaShake192s}` — a one-line guard change. ML-DSA-44 **stays in the registry** and remains valid for non-consensus use (AA-style low-value attestations, client-side algorithmic options, future experimentation). The post-audit path to re-admit ML-DSA-44 — if a real use case emerges — is an on-chain governance parameter (Option C reduced to a future extension), not a code change.

Rationale, in one paragraph. A 20-year L1 archival horizon is longer than the current confidence interval on lattice hardness estimates; the bandwidth savings of Cat 2 (~33% on pk, ~27% on sig vs ML-DSA-65) are not material at validator-set sizes relevant to Phase 8 (≤64 active per ADR-042). Audits score the floor, not the ceiling: shipping with the tighter floor removes a standing finding and aligns with NCSC/BSI general-use guidance. Option B (documented allowance) would carry the finding through audit unchanged and is rejected on that basis alone. Option C (governance knob) is the right long-term shape but adds a state-machine parameter and a governance proposal before audit; deferring it keeps Phase 8 scope tight and preserves the option.

### Consequences

- Runtime change is a one-line edit to `allowed_for_consensus()` plus a test update.
- ML-DSA-44 remains registered, callable, and enumerable — only the consensus gate rejects it.
- `ValidatorRegister` transactions carrying `consensus_alg_id = 0x0001` are rejected at the CBOR-payload validation step with a clear error; no devnet-2 validator is affected.
- Mildly API-breaking for any future operator who had planned to use ML-DSA-44 as a validator key; no such operator exists today.
- Post-audit, if the constraint needs to be softened, it is a one-line change or a governance-parameter addition — not a cryptographic re-design.

### Supplement (2026-05-06) — TASK-223 closes the consensus-key rotation full path

ADR-020 explicitly framed `consensus_key_rotate` as **Phase 3 record-only**: the apply path (`apply_consensus_key_rotate`) admits the tx and stores a `ConsensusKeyRotation` record on chain, but the validator-record `consensus_alg_id + consensus_pk` is **not** mutated when `rotation_start_height` is reached. Phase 3 nodes continued to read their consensus signing key from static node configuration. This was the documented Phase 4+ gap (GAP-05 in ADR-020 §6).

TASK-223 closes the gap with no ADR-046 invariant change:

- New per-block hook `StateStore::activate_pending_consensus_key_rotations(current_height)` walks the pending rotation map and, for every record with `rotation_start_height <= current_height` matching a registered validator, atomically swaps the operator's `consensus_alg_id + consensus_pk` and removes the rotation record from state.
- Called once per block in BOTH `engine.rs::assemble_block` (live) and `recovery.rs::replay_blocks_from_state` (replay) — under P-COMPAT-001 §2(d) the two paths must mirror each other or replay diverges from live.
- `AlgId::allowed_for_consensus()` (this ADR's invariant) is enforced at the `apply_consensus_key_rotate` admission step (already in place since ADR-020) — the activation hook does not need to re-check because the invariant was checked when the rotation record was admitted.
- Slashing semantics during the rotation window: activation is atomic at `rotation_start_height`. A `CommitSig` for block N is verified against `ValidatorRecord.consensus_pk` AS IT STOOD at block N — old key for blocks `< rotation_start_height`, new key for blocks `>= rotation_start_height`. Equivocation evidence with the OLD key for a block before activation MUST be admitted before the activation height (otherwise the chain can no longer verify the old-key signature). The unbonding period (ADR-050) upper-bounds the evidence window; operators are expected to keep `rotation_start_height >= current + ROTATION_WINDOW (100)`, which is enforced at apply time.
- Cold-sync replay test invariant: TASK-223 is *additive* (no change to existing leaf encodings). The existing `cold_sync_replay.rs` pin (TASK-198) is unchanged. A separate replay-parity test `crates/pqc-consensus/tests/consensus_key_rotation_replay.rs` exercises the rotation+activation path and asserts byte-identical state-roots between the live and replay paths across 4 blocks (rotation pending → activation → post-activation).
- New CLI `pqcd wallet rotate-consensus-key <current-keystore> --new-keystore <path> --node <url> [--rotation-start-height <h>]` submits the rotation tx signed with the operator's current keystore. Default `rotation_start_height = current_tip + 200` so the operator has 1 epoch of buffer to align the keystore swap.

This unblocks ADR-065 §D2 Step 1 (3 → 64 validators) by closing the dynamic-keystore gap that ADR-020 / TASK-113 Step 6 explicitly flagged as Phase 4+.

---

## ADR-047 - Mainnet ValidatorPeerId Binding: On-Chain Field In ValidatorRegister

**Status**: Accepted
**Date**: 2026-04-22  
**Deciders**: Alberto Galassi
**Refines**: ADR-041, ADR-042

### Context

Phase 8 binds validators to libp2p PeerIds with a config-time allow-list: `libp2p.bootstrap_peers` in the node JSON plus `libp2p.validator_peer_ids` in `pqcd/src/node.rs`, enforced in `crates/pqcd/src/p2p.rs` (`is_tx_admitted`, `route_event`). `crates/pqc-p2p/src/peer.rs` already exposes a `ValidatorPeerId` struct for the logical binding. `KNOWN-ISSUES.md` D-03 tracks this as deferred-to-M2 with an on-chain registry as the mainnet target; `docs/phase-8-m2-plan.md` §6 ("Out-of-scope M2b (PeerId registry) — pre-work") confirms the same direction. The threat modelled (`specs/threat-model.md` §3.3.3) is eclipse/Sybil on the validator peer list: under a config-only binding, an attacker with write access to the node configuration can re-point a validator PeerId to their own peer and receive validator gossip, degrading into misrouted Transaction/Vote messages.

Three options were considered. (A) Add a `peer_id: [u8; 38]` field (libp2p PeerId encoded as multihash) to `ValidatorRegister`; make the binding immutable once registered; add a separate `ValidatorRotatePeerId` tx for controlled rotation. (B) Off-chain signed record ("ENR-over-DNS" style) with a Merkle-root checkpoint anchored on-chain — lighter on-chain footprint but more plumbing and an extra trust layer. (C) Keep the config allow-list for mainnet, harden config change control via multi-sig + on-chain policy — not actually better than A because it leaves the binding off the state root.

### Decision

Adopt **Option A**. The on-chain `ValidatorRegister` payload gains a single new field for the libp2p PeerId (multihash-encoded, 38 bytes for identity-hashed PeerIds, variable for others — stored as `bstr` rather than fixed-length to allow future hash upgrades). A companion `ValidatorRotatePeerId` transaction performs controlled rotation under the validator's own consensus key, with a short timelock (one epoch) to bound the re-routing window. The state store gains a `peer_id_bindings: HashMap<Address, PeerId>` column family (or equivalent under the RocksDB backend from ADR-032); the consensus state root commits to it.

Wire-format sketch — extending `ValidatorRegisterPayload` CBOR map (`crates/pqc-types/src/validator.rs`):

```
1: node_id           (tstr)
2: consensus_alg_id  (u16)
3: consensus_pk      (bstr — TLV envelope per ADR-044)
4: self_bond         (bstr, 16-byte big-endian u128 per ADR-038)
5: peer_id           (bstr — libp2p PeerId multihash)    ← NEW
```

Migration plan. Devnet-2 keeps the config allow-list (no migration cost). Testnet-public enables on-chain binding at an agreed epoch boundary: existing validators submit `ValidatorRotatePeerId` during a migration window, after which the config allow-list is removed from the enforcement path and the in-memory set is rebuilt from state at node boot. Mainnet never ships without on-chain binding: it is a hard prerequisite in the mainnet exit-criteria list, tracked against the existing M2b marker in `docs/phase-8-m2-plan.md`.

### Consequences

- `ValidatorRegister` CBOR layout changes — requires the TLV-envelope + registry reset already scheduled around ADR-044 (not an extra chain reset).
- New transaction type `ValidatorRotatePeerId` (opcode allocated in the `0x04xx` validator-lifecycle range, adjacent to `ValidatorRegister = 0x0400`).
- Slashing becomes possible for a validator whose gossip source PeerId disagrees with its on-chain binding (misbinding detection is stateless and cheap).
- The config fields `libp2p.bootstrap_peers` and `libp2p.validator_peer_ids` remain for bootstrap discovery and devnet-2 compatibility; they are no longer the source of truth once a node runs against a chain whose state carries the bindings.
- Compromise of a single node's configuration no longer enables peer impersonation; to re-point a validator PeerId an attacker must obtain the validator's consensus signing key or execute a governance-admitted rotation.

---

## ADR-048 — withdrawn from the public record

Token-economics reserve. This decision is kept in the private repository; nothing in it is in force on a public network (its coins are test coins with no value, and the validator set is operator-run).

## ADR-049 - AddAlgorithm Governance Proposal (Runtime Registry Extension)

**Status**: Accepted
**Date**: 2026-04-22
**Deciders**: Alberto Galassi
**Refines**: ADR-044, SPEC-ACCOUNT-001 §7, SPEC-GOV-001
**Closes**: KNOWN-ISSUES D-05

### Context

ADR-044 landed the TLV envelope and on-chain Verifier Registry (`StateStore::alg_registry`) with governance-mutable lifecycle transitions (`Active → Discouraged → Deprecated → Banned`). What it did *not* ship was a way to *add* a new signature algorithm to the registry after genesis. That gap is KNOWN-ISSUES D-05: Phase 8's registry is static, populated at `StateStore::new()` from `phase1_registry()`, which means the chain has a hard-fork dependency on every future PQ algorithm. NIST is expected to finalize FIPS 206 (FN-DSA) in 2026 and other candidate families (HAWK, SQIsign, CROSS) may follow; the 20-year archival horizon of ADR-045 means at least 2–3 major algorithm generations will land during the chain's life. Requiring a chain reset for each one is operationally inadmissible.

Three shape options were considered. (A) **Governance proposal type** — a new `ProposalEffect::AddAlgorithm` that carries full `AlgEntry` metadata, validated at apply and inserted into the on-chain registry. (B) **Genesis-only + hard fork** — the status quo; rejected because every PQ algorithm becomes a coordinated chain upgrade. (C) **Allow the existing `RegistryUpdate` to cover AddAlgorithm** — rejected because `RegistryUpdate` operates on an `alg_id` that already exists in the registry, overloading the same variant for create-and-update is semantically fragile and audit-hostile (a single typo could silently mutate the wrong entry).

### Decision

Adopt **Option A**, a new `GovernanceProposalType::AddAlgorithm = 0x05` carrying `ProposalEffect::AddAlgorithm(AddAlgorithmProposal)`. The proposal body is:

```
AddAlgorithmProposal {
    alg_id: u16,                    // CBOR key 2
    spec_ref: String,               // CBOR key 11
    pk_size: u32,                   // CBOR key 12
    sig_size: u32,                  // CBOR key 13
    sig_class: Option<u8>,          // CBOR key 14   (0=None, 1=Reduced, 2=Standard, 3=Premium)
    initial_lifecycle: Lifecycle,   // CBOR key 15   (0=Active, 1=Discouraged)
    benchmark_verify_per_sec: u32,  // CBOR key 16
    min_fee: u64,                   // CBOR key 4    (reused from RegistryUpdate)
}
```

Validation at apply-time (tally path inside `apply/governance.rs::execute_add_algorithm`):

- `alg_id` not already registered → `AlgorithmAlreadyRegistered`
- `alg_id` not in reserved range `0x0000..=0x000F` → `ReservedAlgIdRange` (checked both at CBOR decode for fast rejection and at tally for defense in depth)
- `pk_size > 0`, `sig_size > 0`, both `< 256 KB` → `InvalidSize`
- `initial_lifecycle ∈ {Active, Discouraged}` → `InvalidInitialLifecycle` (registering a freshly-deprecated or banned algorithm is rejected as a nonsense transition)
- `alg_id` decodable via `AlgId::from_u16` (i.e. known to the compiled binary)

The `spec_ref` field type on `AlgEntry` is switched from `&'static str` to `std::borrow::Cow<'static, str>` so the same struct can carry either a genesis-baseline literal (zero alloc) or a governance-added owned `String`. `AlgEntry::new_governance(...)` is the public constructor for the owned path.

**Two-phase rollout**. `PqVerifier` dispatches by matching on a fixed list of `AlgId` variants — the compiled binary cannot *verify* signatures for an alg_id it has never heard of. A successful `AddAlgorithm` proposal therefore *reserves the slot and lands the metadata*; the algorithm becomes usable only after a coordinated `SoftwareUpgrade` (ADR-031) that bumps the binary to a version with the new match arm. Until then, a proposal for an alg_id outside `AlgId::from_u16`'s domain tallys to `ProposalStatus::ExecutionFailed` with the registry unchanged. This is intentional: it lets governance schedule algorithm adoption independently of the binary upgrade (e.g. vote to accept FN-DSA in month N, ship binary upgrade in month N+1).

### Consequences

- `ProposalEffect` gains a variant — non-exhaustive match in `pqc-consensus/src/storage.rs` extended additively; the legacy `PendingProposalRecord` snapshot schema does not carry the full payload (spec_ref is variable-length). Snapshot restore of an in-flight `AddAlgorithm` proposal is deferred to a follow-up that bumps `STATE_FORMAT_VERSION`. Today the proposal is only durable across a restart if it has already tallied (the `GovernanceReceipt` is byte-stable).
- `AlgEntry.spec_ref` is now `Cow<'static, str>`. Downstream `.to_string()` / `.to_owned()` calls on `spec_ref` continue to compile; `PartialEq` on string-like types is preserved. This is the minimum-surface change that satisfies both genesis and governance-added code paths.
- `state_root()` does NOT gain a new leaf column from D-05 alone: governance-added entries flow through the existing `alg_leaf_hashes` map (same leaf domain `PQC-ALG-LEAF-V1` as the genesis entries). That keeps D-05 orthogonal to D-01 / ADR-050 which adds a separate slashing-registry leaf column.
- `add_algorithm_proposal_rejects_duplicate_alg_id`, `add_algorithm_proposal_rejects_reserved_range`, `add_algorithm_proposal_rejects_oversized_sig`, and `add_algorithm_proposal_active_after_timelock` pin the four validation branches.

### References

- ADR-044 (TLV envelope + on-chain verifier registry)
- ADR-045 (20-year archival overlay — frames the "2-3 algorithm generations" horizon)
- SPEC-GOV-001 §5 (governance proposal lifecycle)
- SPEC-ACCOUNT-001 §7 (Algorithm Registry field definitions)
- KNOWN-ISSUES D-05 (closed by this ADR)

---

## ADR-050 - Pluggable Slashing-Verifier Registry (ADR-042 §16)

**Status**: Accepted
**Date**: 2026-04-22
**Deciders**: Alberto Galassi
**Refines**: ADR-024, ADR-042 §16, ADR-048, SPEC-SLASH-001
**Closes**: KNOWN-ISSUES D-01

### Context

ADR-042 §16 envisioned a pluggable slashing-verifier registry so future slashable offenses (data-withholding, DA bias, long-range attacks, downtime) could be added without a hard fork. What Phase 8 actually ships is a single hardcoded handler: `apply_submit_equivocation_evidence` with a `SLASH_FRACTION_BPS = 500` constant (SPEC-SLASH-001 §10, ADR-024). That matches ADR-042's "hardcoded offense parameters for Phase 8" clause, but it means the chain cannot evolve its slashing surface through governance — every new evidence type is a coordinated binary upgrade, and even tuning the equivocation fraction is source-level.

ADR-048 (correlation penalty, D-02) already proved the shape: a small consensus-critical column on `StateStore`, folded into `state_root()` under a stable leaf domain, updated atomically with the apply path. The pluggable registry generalizes that same pattern to a per-offense metadata table.

Three shape options were considered. (A) **On-chain registry keyed by `u8` evidence-type discriminant**, with core types `0x01..=0x0F` code-governed and governance-extensible in `0x10..=0xFF`. (B) **Registry keyed by arbitrary strings** — nicer DX but adds state-root length variability and makes on-chain dispatch slower for zero benefit. (C) **Pure code configuration** — the status quo; rejected because it denies governance any steering over the slashing surface.

### Decision

Adopt **Option A**. A new column on `StateStore`:

```
pub slashing_registry: HashMap<u8, SlashingVerifierEntry>

SlashingVerifierEntry {
    evidence_type: u8,
    spec_ref: String,
    slash_fraction_bps: u16,      // 500 = 5%
    jail_duration_blocks: u64,
    tombstone: bool,
    lifecycle: Lifecycle,
}
```

At genesis the registry is seeded with a single entry `0x01` (equivocation, 500 bps, `tombstone = true`, `lifecycle = Active`) whose spec_ref is `"SPEC-SLASH-001 §10 (equivocation, ADR-024)"`. Governance can add new evidence types via `ProposalEffect::AddSlashingVerifier(SlashingVerifierProposal)` carried by `GovernanceProposalType::AddSlashingVerifier = 0x06`. Reserved range: `0x00` (invalid sentinel) and `0x01..=0x0F` (core types, code-governed, cannot be overridden by governance). Governance-added types occupy `0x10..=0xFF`.

The registry is folded into `state_root()` under leaf domain `VIPER-SLASHING-REGISTRY-V1` — one 32-byte leaf per entry, sorted by `evidence_type` ascending. The per-entry serialization encodes `evidence_type || len-prefixed spec_ref || slash_fraction_bps || jail_duration_blocks || tombstone_byte || lifecycle_byte`. Any change to this encoding is a new ADR + `STATE_FORMAT_VERSION` bump.

Validation at apply-time for an `AddSlashingVerifier` proposal:

- `evidence_type != 0x00` and `evidence_type > 0x0F` → `ReservedSlashingEvidenceType`
- `evidence_type` not already registered → `DuplicateSlashingVerifier`
- `slash_fraction_bps ≤ 10_000` (100%) → `InvalidSlashingFraction`
- `lifecycle ∈ {Active, Discouraged}` → `InvalidInitialLifecycle`

**Two-phase rollout** (same shape as ADR-049). Governance can *register* a new evidence type and its metadata, but the actual evidence-handler *dispatch* lives in code (`apply_tx` matches on `MsgType::SubmitEquivocationEvidence` and calls the hardcoded handler). A new evidence type needs both a successful `AddSlashingVerifier` proposal (for metadata) and a coordinated `SoftwareUpgrade` (ADR-031) that adds the dispatch arm and the handler body.

**Governance-tunable equivocation fraction**. `StateStore::effective_slash_fraction_bps(evidence_type)` reads from the registry with `DEFAULT_EQUIVOCATION_SLASH_FRACTION_BPS = 500` as the fallback for pre-registry checkpoints. The hardcoded `SLASH_FRACTION_BPS` constant inside `apply/slashing.rs` is preserved verbatim for this commit so the D-02 byte-stable test `single_equivocation_applies_base_5pct_no_correlation` continues to produce the identical state root. Phase 2 wiring swaps the constant for `store.effective_slash_fraction_bps(SLASHING_EVIDENCE_TYPE_EQUIVOCATION)` — byte-stable on the genesis-seed path, governance-tunable thereafter.

### Consequences

- Fresh consensus-critical state column on `StateStore` (`slashing_registry: HashMap<u8, SlashingVerifierEntry>` + leaf-hash map) with leaf domain `VIPER-SLASHING-REGISTRY-V1` folded into `state_root()`. New chains seed `0x01` at genesis; cargo test -p pqcd --test snapshot_sync stays green because both sides of the roundtrip seed identically.
- `ProposalEffect` gains a variant. Same caveat as ADR-049: the legacy `PendingProposalRecord` snapshot schema cannot carry the full payload; snapshot durability of an in-flight `AddSlashingVerifier` proposal is deferred to a follow-up.
- The ledger from ADR-048 (`recent_slashes: VecDeque<RecentSlashEntry>`) is orthogonal: it tracks the *correlation* history across all slashable offenses, independent of the registry's per-type metadata. The two columns cooperate (the equivocation entry's `slash_fraction_bps` drives the base, the ledger drives the multiplier) without coupling.
- `add_slashing_verifier_proposal_rejects_duplicate_type`, `add_slashing_verifier_proposal_lands_after_timelock`, and `equivocation_applies_registry_driven_slash_fraction` pin the three validation / apply / read-side branches.
- Future governance can tune individual `slash_fraction_bps` values by landing a follow-up ADR that extends `ProposalEffect::RegistryUpdate` shape (or a dedicated `SlashingRegistryUpdate`) — deliberately deferred; ADR-050 covers insertion only.

### References

- ADR-042 §16 (pluggable registry vision)
- ADR-024 (equivocation slash constants — 500 bps baseline)
- ADR-048 (correlation penalty ledger — shape precedent)
- SPEC-SLASH-001 (protocol spec body)
- KNOWN-ISSUES D-01 (closed by this ADR)

---

## ADR-051 - M2b: CommitSig Unification per SPEC-CONSENSUS-001 §10.4 — Retire Legacy `PQC-COMMIT-V1` Preimage

**Status**: Accepted (2026-04-23, post-audit revision)
**Date**: 2026-04-23
**Deciders**: Alberto Galassi
**Refines**: ADR-007 (BFT consensus), SPEC-CONSENSUS-001 §8.4 / §10.3 / §10.4
**Closes**: KNOWN-ISSUES D-06 (production path); the M2b multi-node BFT code blocker that TASK-113 Step 6 currently flags as "Phase 9+"

### Context

The Phase 8 BFT-prototype `BlockRecord` carries `commit_signatures: Vec<CommitSig>`, each signed over the legacy preimage `"PQC-COMMIT-V1" || height_be64 || block_hash` (`crates/pqc-consensus/src/commit.rs:139`). Separately, TASK-136 landed a full `SignedVote` gossip path whose Precommit signatures are built over the `SPEC-CONSENSUS-001 §8.4` preimage `SHAKE-256("VIPER-VOTE-V1" || height_be64 || round_be32 || step_u8 || block_hash)` (`crates/pqc-consensus/src/round.rs:44`). **Note**: §8.4's `pol_round_i32_be` field is present only in the Proposal preimage, not in the Prevote/Precommit preimages — the vote preimage carries `step_u8` (1=Prevote, 2=Precommit) but no pol_round. An earlier revision of this ADR stated "round = 0, pol_round = -1 defaults" — the `pol_round = -1` default is vestigial and is dropped in the §Decision section below.

Both preimages are currently in production. The 3c4a5f4 commit's receiver-side buffer (`pending_precommits`) holds `SignedVote` objects, but the producer path still writes `Vec<CommitSig>` with the legacy preimage into each committed block. This means a multi-node BFT finalizer cannot simply drain the precommit gossip buffer into `block.commit_signatures` — the preimages are incompatible and SPEC-CONSENSUS-001 §8.4 explicitly forbids intermixing:

> "These preimages differ from the existing commit preimage in `pqc-consensus::commit`; the two formats MUST NOT be intermixed." (consensus.md:363)

The spec then commits to the target data model in §10.3 and §10.4:

> "The commit material for height `h` consists of the set of `Precommit` messages whose signatures establish the quorum. This material… is included verbatim in `block_body.commit_sigs`." (consensus.md:406)
> "This spec extends the same data model: `CommitSig` is a Precommit message with a valid signature. The `CommitQuorumPolicy::verify` call covers the commit condition in §10.1 without modification." (consensus.md:413)

So the target architecture is not "add a parallel gossip channel" or "extend SignedVote with a second signature" — it is "retire the legacy `PQC-COMMIT-V1` preimage, and make `CommitSig` structurally a `Precommit` `SignedVote`". Every precommit a validator emits on the `/viper/<chain>/consensus-vote/1.0.0` gossip topic is, modulo encoding wrapper, the signature that will land in the next committed block's `commit_sigs`.

Three shape options were considered for bringing the code in line with the spec:

- **(A) Unify to the Precommit preimage and reset devnet-2.** Retire `PQC-COMMIT-V1` entirely. Re-key `CommitSig` verification against the §8.4 preimage (with `round = 0` during the single-round prototype slice; `pol_round` is not present in the vote preimage). Reset devnet-2's chain from genesis — existing blocks become unverifiable by the new binary, and no migration is attempted. Spec-aligned, code-minimal (~200–300 lines of deltas across `pqc-consensus::commit`, `pqc-consensus::engine`, and the devnet producer/consensus loops).
- **(B) Activation-height hybrid decoder.** Keep `PQC-COMMIT-V1` verification for blocks at heights below a cut-over height `H*`, use the §8.4 preimage for blocks above. Implement a dual decoder in `CommitQuorumPolicy::verify` driven by the block's own height. No devnet-2 reset. ~1 000 lines + two verified code paths + test matrices (legacy blocks, new blocks, cut-over edges). The legacy preimage lives in the replay code path forever.
- **(C) Parallel third preimage — the `CommitSig` gossip topic proposed in today's scratchwork.** Add a fresh gossip topic that carries raw `CommitSig` payloads over `PQC-COMMIT-V1` for today, keep it in lockstep with `SignedVote` via double signing. Rejected: it introduces a third preimage where the spec forbids a second, doubles gossip bandwidth on the commit path, and still has to be torn down the day §10.4 actually ships.

Devnet-2 today runs **3 genesis validators only** with `chain_id = "viper-devnet-2"` (`deploy/ansible/group_vars/all/defaults.yml` — `viper_chain_id_hex = 76697065722d6465766e65742d32`, hex of `viper-devnet-2`). The prior `viper-mainnet-1` genesis referenced in TASKS.md TASK-107..110 was superseded by the ADR-042 cutover (new genesis with TLV envelope + epoch model, 2026-04-22); the current chain is NOT the one TASK-110's external notary validation ran against. External validator cohort recruitment (Phase 8 exit criterion, `ROADMAP.md` M4 row) has not started; there is no operator stake, no external onboarding, no third-party whose data is pinned to the current tail. The ADR-042 precedent (viper-devnet-1 → viper-devnet-2 genesis reset) establishes that this network is operated as an iterating devnet — another reset at ADR-051 cutover is precedent-consistent.

### Decision

Adopt **Option A**: retire `PQC-COMMIT-V1`, make `CommitSig` a thin wrapper around a Precommit `SignedVote`, reset devnet-2 from genesis on cut-over.

Concrete scope for the M2b implementation commit:

1. **Delete** `commit_preimage` (`pqc-consensus::commit:139`) and its call sites in the producer/consensus loops.
2. **Change** `CommitQuorumPolicy::verify` to rebuild the §8.4 Precommit preimage `SHAKE-256("VIPER-VOTE-V1" || height_be64 || round_be32 || step_u8 || block_hash)` with `step = VoteStep::Precommit (2)` and `round = 0` during the single-round prototype slice. **Add a `round: u32` parameter** to `CommitQuorumPolicy::verify` so the verifier is not coupled to a consensus-layer-owned struct field — the round context flows in explicitly. This is the honest reading of SPEC-CONSENSUS-001 §10.4's "`CommitQuorumPolicy::verify` call covers the commit condition in §10.1 without modification": the interface gains a `round` argument, but the SET-LEVEL semantics (accept a vector of Precommit sigs, verify each, enforce threshold) are unchanged. The spec also notes §10.1 allows "Precommits from different rounds MAY be combined if they all reference the same `block_hash(B)`", so at M2c the verifier will accept a heterogeneous `Vec<(round, SignedVote)>` instead of a single `round` argument.
3. **Repurpose** `CommitSig` as a `#[repr(transparent)]` newtype around `pqc_types::SignedVote` where `msg_type == MSG_TYPE_PRECOMMIT` is a type invariant (check on construction). The block's `commit_signatures: Vec<CommitSig>` field retains its name for wire-format continuity at the `BlockRecord` CBOR level — the CBOR keys and order are unchanged; only the bytes of each signature shift from `PQC-COMMIT-V1` to `VIPER-VOTE-V1` semantics. Producer and verifier build the SAME bytes (verifier rebuilds from the SignedVote fields, producer constructs from the ML-DSA signer's view — same formula, same output).
4. **Drain** `pending_precommits[(height, block_hash)]` directly into `block.commit_signatures` in the producer loop when `distributed_signing = true`, without any re-signing step.
5. **Producer signs own precommit only.** `snapshot_block_signers` already filters by keystore (audit confirmed, commit `3c4a5f4`); a node with only its own `commit_seed` emits exactly one `SignedVote` (its own) and relies on gossip for the rest of the quorum.
6. **Followers auto-sign on proposal.** Upon receiving a gossiped block below threshold, a validator node signs its own Precommit for the block's hash and broadcasts it on the vote topic. Blocks at threshold are imported normally.
7. **`phase-8-m2-pre` tag on the current `develop` tip** as the rollback anchor.
8. **Devnet-2 chain reset**: the Ansible `cutover-libp2p.yml` sibling playbook `cutover-commitsig.yml` wipes `/var/lib/pqchain/data`, rebuilds genesis with the same 3 validators + chain_id `viper-devnet-3` (new chain id — versioning the genesis reset explicitly so `viper-devnet-2` references continue to pin the prior genesis), and restarts all three nodes. Block heights restart at 0. The notary service account's existing vault persists in the genesis config (so the TASK-110 external-validation path is preserved — it will replay against the new height 0).
9. **No backward compatibility**. The new binary does not verify any block signed with `PQC-COMMIT-V1`. A node pointed at the old devnet-2 data directory will refuse to start past its first block verification.
10. **Feature-flag gate for N+1 deployment safety.** The M2b code lands BEHIND the existing `DevnetConfig::distributed_signing` flag (default `false`). When the flag is `false`, the producer keeps the legacy self-signing-for-all-keystore-seeds behaviour exactly as today — same preimage, same block bytes. When `true`, the producer signs with own seed only, emits Precommit gossip, drains `pending_precommits`, and builds the §8.4 preimage. **Between N+1 merge and N+2 devnet-2 reset, the flag stays `false` on the live deployment** — the new binary is safe to roll because nothing about the signed block bytes changes until the flag is flipped. At the N+2 cutover, new-genesis config ships with the flag `true`; the chain produces its first block in the new format and the binary rejects the old format (no replay concern, new chain starts at height 0).

### Consequences

- **200–300 lines** of code delta total (versus ~800 for the hybrid option and ~1 000 + permanent two-preimage support for Option B). The wire-format-breaking-change-but-same-wire-format nuance means no new CBOR keys, no `BlockRecord` version bump.
- **`CommitQuorumPolicy::verify` gains a `round: u32` parameter.** The single-round prototype slice pins it to `0`; the multi-round finalizer (L1/L2 of TASK-153's Quint model) extends the policy to accept `Vec<(round, SignedVote)>` on re-proposals (§10.1 "Precommits from different rounds MAY be combined"). Future-proofed against §9.3 locking rules.
- **Snapshot-sync semantics are preserved.** A node that bootstraps via snapshot trusts the snapshot state root, not individual historical block signatures. No snapshot format version bump is required. A node that replays FROM GENESIS across the cutover boundary is not supported (devnet-2 reset → new chain starts at height 0 → no replay across cutover exists).
- **External validators can now participate** without the LocalProposer keystore blocker of TASK-113 Step 6: each operator runs pqcd with their own `commit_seed` in their own keystore; the producer never needs external operators' seeds because each operator gossips their own precommits.
- **Block header `commit_hash` field** (spec §10.3: "`commit_hash = SHAKE-256(sorted_precommit_cbor)`") is deferred to a follow-up ADR. For M2b, the full commit_sigs vector rides in the block body and the block header remains as today. Lightweight-client verification via commit_hash is a separate spec-extension.
- **Historical block-explorer browsing** loses the current devnet-2 block tail. Devnet-2 externally serves notary receipts — the notary service's attestation_ids issued before the reset become unverifiable via `GET /api/verify/{id}`. Mitigation: before executing the cut-over, snapshot the notary account's attestations to a static JSON file at `reports/viper-devnet-2-pre-commitsig-reset/attestations.json` so external users who hold an old receipt have an offline verification path.
- **Chain-id versioning**: the new genesis carries `chain_id = "viper-devnet-3"` (distinct from prior `viper-devnet-2` which itself superseded `viper-devnet-1` at ADR-042). This makes the reset legible in logs + SDK config + explorer metadata without ambiguity.
- **TASK-113 Step 6 → `[x]`**. The LocalProposer harness keystore blocker is dissolved; the `#[ignore]`d `rapid_fire_multi_operator_validator_registrations_converge` test (`65d9db1`) is reactivated under the new architecture.
- **TASK-116 (dress rehearsal)** gains a dependency: the rehearsal must be re-executed against the reset devnet with the new commit protocol. Operator drill procedures in `docs/dress-rehearsal-procedure.md` are updated to include the external-validator onboarding path.

### Implementation Plan

Phased over two sessions:

**Session N+1** (next): implement items 1–6 + pins. Integration tests use in-process multi-node harness only — no devnet-2 change. Dry-run on a fresh 3-node `cargo test` devnet.

**Session N+2**: operator playbook (`cutover-commitsig.yml`), attestation-snapshot export, devnet-2 reset on a coordinated maintenance window, external validator onboarding doc (`docs/validator-onboarding.md`), open the cohort intake.

### Rollback

`phase-8-m2-pre` git tag + `pqcd` binary checksum of the current `develop` HEAD are pinned before session N+1 starts. If M2b implementation surfaces an unrecoverable issue, revert the merge on `develop`, re-deploy the tagged binary, restore data from the snapshot taken before cut-over. Devnet-2 rolls back cleanly because the data directory was snapshot-copied (not destroyed until the M2b binary has produced ≥1 000 blocks on the new history).

### Post-audit revisions (2026-04-23)

Initial draft (commit `261db85`) had six imprecisions flagged by a full-spec-read audit of `specs/consensus.md`. Corrected inline above:

1. **"Without modification" language** (§10.4 citation): clarified that `CommitQuorumPolicy::verify` gains a `round: u32` parameter — the SET-LEVEL semantics stay unchanged (verify a vector of precommit sigs), but the interface surface widens. The spec's "without modification" refers to the commit-condition semantics (§10.1), not to the function signature.
2. **`pol_round` in Precommit preimage**: initial draft specified `pol_round = -1` as a Decision-item-2 default. §8.4 does NOT include `pol_round` in Prevote/Precommit preimages — only in Proposal preimages. Default removed; Precommit preimage formula explicitly spelled out.
3. **Chain-identity**: initial draft incorrectly referenced `viper-mainnet-1` as the current chain. Actual current chain is `viper-devnet-2` (`deploy/ansible/group_vars/all/defaults.yml`). Prior `viper-mainnet-1` genesis was superseded by ADR-042 cutover on 2026-04-22; no production mainnet is affected by this reset. Precedent established by ADR-042 (viper-devnet-1 → viper-devnet-2) applies here (viper-devnet-2 → viper-devnet-3).
4. **Signer/verifier encoding symmetry**: clarified that producer and verifier build the SAME bytes from the §8.4 formula — "rebuild from height + round + step + block_hash" describes the reconstruction both sides do, no asymmetry.
5. **Snapshot-sync semantics**: explicitly noted that snapshot bootstrap trusts the state root, not per-block signatures, so no snapshot format bump is required. Genesis-replay across cutover is not supported (new chain = height 0, no prior blocks to replay).
6. **N+1/N+2 timeline**: clarified that M2b lands BEHIND the `distributed_signing` flag (default `false`). Between N+1 merge and N+2 cutover the flag stays `false` on the live chain — the new binary is safe to roll. N+2 cutover flips the flag to `true` in the new genesis config. No window of binary-vs-chain mismatch.

### References

- SPEC-CONSENSUS-001 §8.4 (vote preimage definition, §363 "MUST NOT be intermixed" clause)
- SPEC-CONSENSUS-001 §10.3 (commit material storage in `block_body.commit_sigs`)
- SPEC-CONSENSUS-001 §10.4 (CommitSig == Precommit message — target data model)
- ADR-007 (BFT consensus baseline)
- ADR-042 (prior genesis reset precedent: viper-devnet-1 → viper-devnet-2)
- TASK-113 Step 6 (blocker closed by this ADR)
- KNOWN-ISSUES D-06 (production-path closure)
- Commit `3c4a5f4` (M2b sig-gossip receiver + `pending_precommits` buffer — infrastructure baseline)

## ADR-052 - Forward-Compatible State Evolution (No Chain Resets Post-`viper-pq-1`)

**Status**: Accepted 2026-04-24
**Supersedes**: implicit "cutover = reset" posture of ADR-042 and ADR-051 going forward (for `chain_id` ≠ `viper-pq-1` the older posture remains factual history).

### Context

Viper's trust thesis is long-term post-quantum verifiability — attestations notarized on this chain are expected to remain cryptographically verifiable for 10–20 years. That promise is incompatible with a testnet-attitude operating model where each breaking change is handled by spinning up a new `chain_id` and discarding the previous one. ADR-042 (`viper-devnet-1` → `viper-devnet-2`, new genesis with TLV envelope + epoch model) and ADR-051 (`viper-devnet-2` → "devnet-3", new genesis with M2b CommitSig unification + `distributed_signing = true`) both took that path, legitimately, because the chain at each step had no third-party stake pinned to its tail. The precedent is fine as history but must not become a pattern.

The 2026-04-24 rolling-upgrade incident on `viper-devnet-2` surfaced the failure mode concretely. A binary built for the post-ADR-045 state_root topology (archival overlay subtree) was deployed via `ansible copy` + `systemctl restart` onto live `viper-devnet-2` hosts. The new binary read the old checkpoints, recomputed state_root under the new Merkle layout, detected the mismatch at heights 1000/2000/3000/4000, and fell through to `full_replay from genesis`. Producer halted block production during replay. Recovery required manual rollback on all three hosts within ~3 minutes. See KNOWN-ISSUES.md R-09 for the post-mortem and TASK-189 for the follow-up.

The incident is a designed consequence (archival state hashes into the root, so a binary aware of archival computes a different root than a binary unaware of it), not a regression. Under the testnet-attitude model the answer is "don't deploy that binary to the old chain — reset instead." Under the mainnet-discipline model that answer is unavailable: the chain must survive. The precedent being corrected by this ADR is therefore not the individual reset events but the *pattern* of treating reset as the primary tool for breaking-change evolution.

From `viper-pq-1` onwards the project treats the chain as a long-lived artefact that must survive every future breaking change.

### Decision

**Policy P-COMPAT-001 — Forward-Compatible State Evolution.** From the launch of `viper-pq-1` onwards:

1. **No chain reset is permitted.** A chain reset is the deletion of on-disk chain state + republication of genesis with the same or a different `chain_id`. Exceptions are restricted to safety-critical events (catastrophic cryptographic compromise, e.g. an irreparable practical attack on ML-DSA-65 or SHAKE-256, or a discovered consensus-safety flaw that cannot be patched in-place) and must be authorised by explicit on-chain governance (`GovernanceProposalType` with its own dedicated effect variant and a long voting window). The absence of such authorisation renders any reset action a policy violation.

2. **Every breaking change to consensus-relevant state carries a forward-compatible upgrade path.** "Consensus-relevant state" includes: the `BlockHeader` CBOR layout, the `state_root` Merkle topology, the canonical encoding of any state that contributes a leaf to `state_root`, the `CommitSig` / vote preimage format, and the transaction-envelope schema. A breaking change to any of these must land with: (a) a dedicated ADR documenting rationale, alternatives considered, and rollback strategy; (b) an activation height embedded in the binary or an on-chain activation-height registry entry; (c) dual-path decoder/hasher support — the binary must retain the pre-activation path in full fidelity and dispatch on the activation height during replay or block-import; (d) a cold-sync integration test that replays from genesis across the activation boundary and asserts byte-identical `state_root` continuity at every height; (e) a coordinated rollout playbook for operator binary swaps (followers first, producer last, signal checks between).

3. **Binary refuses to start on chain_id mismatch.** The node binary records at build time (or at first-successful-boot) the `chain_id_hex` it is targeting. On every subsequent start, before opening any chain store, it reads the persisted `chain_id` from the store's metadata and compares to the targeted value. On mismatch the binary exits with a non-zero code and a log line that cites this ADR, the expected `chain_id`, the observed `chain_id`, and the recovery guidance ("you are trying to run a binary for network X against a data directory for network Y — move the data directory aside or download the correct binary"). This removes the failure mode of the 2026-04-24 incident at the meta level without needing to first observe a state_root mismatch.

4. **State_root-level divergence detection is a second-line defence.** In addition to (3), on first block import after boot the binary also compares the stored `state_root` at a recent checkpoint against its own recomputation of that checkpoint. A divergence at that depth is fatal — it indicates a binary that believes itself targeting `chain_id X` but computes a different `state_root` than the rest of the network. The binary exits rather than silently falling through to `full_replay`. Exact implementation — which checkpoint, how often, treatment for fresh data directories — tracked as TASK-189 deliverable (d).

5. **Crypto-agility is handled on-chain, never by reset.** Rotation of the active signature algorithm, addition of a new algorithm to the registry, lifecycle transitions (Active → Discouraged → Deprecated → Banned), and eventual deprecation of legacy algorithms are governed by the `ProposalEffect::AddAlgorithm` path (ADR-049), the `alg_registry` lifecycle (ADR-044), and coordinated `SoftwareUpgrade` records (ADR-031). A reset as a response to a cryptographic evolution is a policy violation.

6. **Reserved evolution capacity in genesis.** The `viper-pq-1` genesis block is authored with explicit forward-compatibility slots: reserved CBOR keys in `BlockHeader`, an embedded `state_format_version: u32` (initial value 1), an empty activation-height registry that governance can populate, and an algorithm registry pre-populated with slots for algorithms not yet active but anticipated (e.g. ML-DSA-87 as a disaster-recovery fallback, a post-ML-DSA FN-DSA entry once FIPS 206 finalises). The cost of authoring these at genesis is trivial; the cost of adding them later under this policy is significant because every such addition triggers the dual-path + cold-sync test apparatus.

7. **Dual-path code budget — every dual-path decoder ships with a scheduled deprecation epoch.** Rule 2(c) mandates dual-path decoder/hasher support for breaking changes to consensus-relevant state. Without an accompanying deprecation schedule the codebase accumulates legacy decode paths indefinitely — Ethereum's `body-is-legacy-RLP-or-typed-transaction` dispatch currently carries eight branches because no branch was ever retired. Every ADR that introduces a dual-path decoder MUST specify: (a) an explicit `legacy_path_deprecation_epoch` (or activation height) at which the legacy branch is removed from the binary, (b) a deprecation window of at minimum the network's unbonding period so that any producer carrying legacy state has time to migrate, and (c) a follow-up TASK filed against the deprecation epoch that physically deletes the legacy branch from the codebase. The deprecation epoch MAY be extended via governance but MAY NOT be indefinite (the absence of a scheduled removal is itself a policy violation). On binary deprecation-epoch rollover the dual-path code is deleted and the binary retains only the post-activation path. This clause is tracked under ADR-053 §T2.5 and enforced in AGENTS.md §Compliance.

### Consequences

**For the `viper-pq-1` launch work**:
- The launch playbook produces the last operator-executed reset of Viper's history. The playbook remains substantively the same as the one drafted for TASK-168 (wipe chain data, publish new genesis, restart from height 0 with `distributed_signing = true`), but its framing changes: it is the launch of a chain meant to last, not another iteration of the testnet pattern.
- The launch binary (currently `phase-8-devnet-3-rc1` tag) is re-tagged as the first `viper-pq-1` release (suggested naming: `viper-pq-1-v0.1.0`), and the RUNBOOK §22 release registry is updated accordingly. The rc1 tag remains in git history as historical reference; the new tag points to the same commit plus whatever genesis adjustments are required to land rule (6) above.
- The `viper-pq-1` genesis block must be authored after this ADR is drafted and must include every forward-compatibility slot listed in (6). Once the genesis block is published the contents of that block are immutable.
- The chain_id hard-fail check (rule 3) is wired in before the `viper-pq-1` launch. Tracked as part of the launch work (replaces some scope of TASK-189).
- The cold-sync test harness required by rule 2(d) becomes a standing CI invariant from `viper-pq-1` onwards — every PR that touches consensus-relevant state must land a cold-sync test proving replay equivalence across any activation boundary it introduces, and the green-across-genesis invariant is an always-on CI guard.

**For operator experience**:
- Releases from `viper-pq-1` onwards are tagged `<chain_id>-<semver>` (e.g. `viper-pq-1-v0.2.0`). Each new release either lands no consensus-relevant change (patch/minor per semver semantics) or lands a breaking change bundled with activation height + dual-path decoder + cold-sync test. No binary is ever "just a swap" without passing this checklist.
- The rollout pattern becomes: operators download the new binary, verify its SHA-256 per RUNBOOK §22, restart pqcd on their node. If the new binary includes an activation height the pre-activation behaviour remains identical and the switch is transparent at that height. If the operator is behind (binary older than current activation) the binary refuses to start with a clear upgrade directive rather than silently diverging.
- The `viper-pq-1` chain is the permanent development chain even after a public-facing mainnet launches on a later `chain_id`. Rehearsal of breaking changes happens here first, under the same discipline.

**Historical records preserved**: ADR-042 and ADR-051, and TASK-168's "devnet-3 cutover" framing, remain valid as history of the period during which the chain was still a testnet-attitude artefact. This ADR supersedes only the *pattern*, not the specific prior events.

**Tracked follow-ups**:
- **P-COMPAT-001 §(3)** chain_id pre-flight: landed by the `viper-pq-1` launch work. Simple first version (string compare against stored metadata) lands now; richer variants (refuse-to-start on activation-height staleness, warn on state_format_version mismatch) follow as those infrastructures land.
- **P-COMPAT-001 §(4)** state_root pre-flight: TASK-189 deliverable (d).
- **P-COMPAT-001 §(6)** forward-compatibility slots in `viper-pq-1` genesis: tracked as part of the launch work.
- **Standing CI cold-sync invariant** for rule 2(d): TASK-190 (to be filed as part of the launch work).
- **Renaming the cutover playbook** from `cutover-devnet-3.yml` to something like `launch-viper-pq-1.yml` to reflect the semantics change: part of launch work.

### Related

- KNOWN-ISSUES.md R-09 (the rc1 state_root mismatch incident that forced this ADR)
- TASK-189 (state_root incompat post-mortem and the §(4) infrastructure)
- ADR-031 (SoftwareUpgrade — mechanism for coordinated version rollout on-chain)
- ADR-042 (past cutover — superseded pattern, retained as history)
- ADR-044 (TLV envelope + verifier registry — the upgrade-path primitive already in use for algorithm additions)
- ADR-049 (AddAlgorithm governance — on-chain crypto-agility, the forbidden-by-reset alternative)
- ADR-051 (past cutover for distributed signing — superseded pattern)
- AGENTS.md §Repository Status (operational summary of this policy for agents and contributors)
- `reports/audits/internal-audit-2026-04-23.md` (internal audit that preceded the rc1 incident)

## ADR-053 - `viper-pq-1` Genesis Architecture

**Status**: Accepted 2026-04-24
**Depends on**: ADR-052 (P-COMPAT-001 — forward-compatible state evolution forbids post-launch resets); external L1 design-mistakes research of 2026-04-24 (20 recommendations across 8 dimensions).
**Governs**: the genesis block, initial spec surface, and breaking-change budget of `chain_id = viper-pq-1`.

### Context

ADR-052 committed the project to mainnet discipline from `viper-pq-1` onwards: no post-launch resets, every breaking change travels with an activation path. That policy forces every breaking design decision into genesis authorship — anything not in the genesis block is either evolvable under P-COMPAT-001 or impossible to add without a safety-critical reset. The 2026-04-24 research ("Audit dei design mistakes nei principali L1") surveyed ten years of Ethereum / Bitcoin / Solana / Cosmos / Polkadot / Aptos / Sui post-mortems and produced twenty recommendations ranked by cost-of-late-correction. The most expensive mistakes in those chains are ones that could have been avoided by a handful of decisions at genesis: type-prefixed envelopes (EIP-2718), binary Merkle state trees (EIP-6800 → EIP-7864), forward-compatible block header slots (EIP-3675 orphan fields, BIP431 v3-retrofit), tagged hashing (CVE-2012-2459), crypto-agility as a first-class protocol feature (Polkadot MultiSignature vs the Ethereum secp256k1 lock-in), and smart-account-by-default (the nine-year EIP-86 → EIP-7702 saga).

Viper's thesis ("post-quantum trust infrastructure with long-term verifiability") gives most of those recommendations a particularly strong fit — an attestation notarized in 2026 must remain cryptographically verifiable in 2046, which imposes requirements (crypto-agility, light clients, tagged domain separation, stateless-verifier readiness) that more general-purpose L1s can defer but Viper cannot. A smaller subset of recommendations is actively misaligned with the thesis (state expiry, which would make 2046 verification of 2026 attestations unsafe) and is explicitly rejected here.

This ADR records the decisions that become immutable at genesis, the decisions that become costly post-launch under P-COMPAT-001, and the decisions that are deferred with their forward-compatibility accommodation. It is not the launch plan — implementation work is tracked as TASK-190..199 below. It is the north star the launch plan aims at.

### Decision

The genesis block of `viper-pq-1` ships with the following architectural commitments. Items are grouped by tier based on cost-of-late-correction (P-COMPAT-001 lens): Tier 1 is impossible to change post-launch under any reasonable upgrade path, Tier 2 requires an upgrade ADR + dual-path decoder + cold-sync test, Tier 3 is architectural and decidable now without reset.

#### Tier 1 — immutable at genesis

**T1.1 `BlockHeader` with explicit version slot and extension root.**
The header carries, as its first field, `header_version: u16` (initial value `1`). It carries an `extension_root: [u8; 32]` that commits to a key→value map of extension fields; initial value is the Merkle root of the empty map, reserving the slot for future commitment addition (execution payload root analogs, beacon payload roots, MEV builder bids) without layout change. Timestamps are `uint64` nanoseconds (no Bitcoin 2106 problem, no Ethereum uint32 budget). CBOR keys are allocated with gaps (e.g. reserved keys in the 0x20..=0x2f range) so future mandatory fields do not require re-numbering. The principle: **add fields via the extension_root map, renumber keys never**.

**T1.2 `ForkDigest`-scoped signing domains.**
Every signing-domain string in the protocol (currently `"VIPER-VOTE-V1"`, `"VIPER-PROPOSAL-V1"`, `"PQC-TX-V1"`, `"ARCHIVAL_SIG_DOMAIN"`, etc.) is replaced with a `ForkDigest = SHAKE-256("VIPER-FORK-V1" || fork_version_u32_be || genesis_validators_root, 4)[..4]` prefix. Signing preimages become `ForkDigest || legacy_domain_tag || body`. This is the Ethereum beacon-chain lesson: without genesis-scoped domain separation a signed vote on `viper-pq-1` can be replayed on any future or parallel chain that shares the legacy domain tags. Cost at genesis: a 4-byte prefix and a tiny helper. Cost of adding later: every signature in the chain's lifetime becomes ambiguous until the activation height.

**T1.3 Tagged-hash address derivation with `chain_id` domain.**
The current derivation is `SHAKE-256(alg_id_be16 || pk_bytes, 32)` (TASK-177). The `viper-pq-1` derivation is `SHAKE-256("VIPER-ADDR-V1" || chain_id_bytes || alg_id_be16 || pk_bytes, 32)`. Adding `chain_id` to the preimage means a public key that generates address `A` on `viper-pq-1` generates a different address on any future chain — cross-chain replay of signed messages becomes impossible at the address layer, not just at the signing-domain layer. Lesson: Bitcoin's CVE-2012-2459 and the keccak-vs-SHA3 ambiguity are both consequences of missing domain separation. Cost at genesis: 8 extra bytes in the preimage. Cost post-launch: every existing address is retroactively non-portable across hosts of the domain.

**T1.4 Hash-function registry (even with one entry).**
An on-chain `hash_registry: HashMap<u8, HashEntry>` is seeded at genesis with entry `0x01 = SHAKE-256` (NIST FIPS 202). The protocol dispatches on the hash id stored in each header/signing-domain rather than hard-coding `SHAKE-256` in the call sites. Governance can add (not replace) future hash functions via `ProposalEffect::AddHash` (new governance proposal type, symmetric to `AddAlgorithm` in ADR-049). This is the Ethereum keccak-vs-SHA3 lesson: a single unnamed hash function pins the chain forever. Cost at genesis: ~50 LOC of dispatch + one spec entry. Cost post-launch: every hash-using site in the codebase needs a coordinated version bump that the current codebase is not structured to accommodate.

**T1.5 Stake-weighted validator churn limit.**
The current churn limit is `max(4, active/256)` (TASK-113 count-based). `viper-pq-1` uses a stake-weighted limit: per epoch, the total stake entering or exiting cannot exceed `max(active_stake_frac_min_bps, active_stake_frac_target_bps × active_stake) / DENOM` bips of total active stake. Bips are registry-defined so governance can tune. Lesson: Ethereum EIP-7514 (count-cap) had to be rewritten as EIP-7251 stake-weighted; doing the rewrite retroactively required reshaping the slashing formula from `1/32` to `1/4096`. Cost at genesis: a single formula change + test. Cost post-launch: two EIPs + slashing re-derivation.

#### Tier 2 — landable pre-launch, evolvable under P-COMPAT-001

**T2.1 Fee market — multi-dimensional, exponential base-fee update, reserve floor.**
SPEC-FEE-002 is revised to price four dimensions separately: compute gas, storage growth (bytes × epoch lifetime), witness size (forward-compat for stateless clients), and per-account contention. Each dimension has its own base fee updated per block via the EIP-4844 formula `base_fee_{n+1} = MIN * e^((used − target) / UPDATE_FRACTION)`, with a reserve-price floor that cannot be set to zero by governance. Lesson: EIP-1559's additive update rule is provably suboptimal; EIP-4844 replaced it; EIP-7918 added the floor after the 2024 $78M revenue-miss. Tracked as TASK-201.

**T2.2 Storage fund — upfront, perpetual, refundable on deletion.**
State growth is priced via an upfront storage fund contribution sized to `bytes × perpetual_cost_per_byte`; the fund is stake-delegated to the active validator set, whose storage rewards come from its yield. Deletion of a state entry returns a fraction of the contribution to the originator (storage rebate). Lesson: Sui storage fund aligns long-term storage with validator economics without rent's complexity and without Ethereum's "state lives forever, someone pays for the free-rider externality" problem. Strongly aligned with Viper's notary thesis (user pays once per attestation, chain carries it forever). Tracked as TASK-202.

**T2.3 Timestamp-based activation for upgrades.**
ADR-031 `SoftwareUpgrade` activation switches from `height` to `timestamp` (uint64 ns). Block times are variable under network load; timestamp is unambiguous. Lesson: Ethereum's post-Merge switch from height to timestamp was motivated by exactly this. Small ADR + one-line change in `apply_upgrade`. Tracked as TASK-203.

**T2.4 BIP340-style double-tagged hashing.**
Every tagged hash uses the BIP340 pattern `H(H(tag) || H(tag) || data)` rather than the simpler `H(tag || data)`. Cost is one additional hash block per tagged operation; benefit is immunity to the CVE-2012-2459 class of attacks (leaf-vs-internal collision in Merkle trees, domain-tag collision in signatures). Lesson: Bitcoin tagged-hash after CVE-2012-2459 is the canonical defense. Tracked as TASK-204.

**T2.5 Dual-path code budget clause in P-COMPAT-001.**
Policy amendment: every breaking change that lands a dual-path decoder must specify (in its ADR) a scheduled deprecation epoch after which the legacy path is removed. Without this clause the codebase accumulates decoder paths indefinitely (Ethereum's current `body-is-legacy-RLP-or-typed-transaction` dispatch has eight branches). Tracked as TASK-205.

#### Tier 3 — architectural decisions (accept/defer/reject)

**T3.1 ✅ Stateless-client-ready state tree.**
State is committed under a **binary Merkle tree** (branching factor 2), not the hex/nibble 16-ary tree of Ethereum. Leaves are keyed canonically and hashed with tagged `"VIPER-STATE-LEAF-V1"`. Witness generation and the `extension_root` slot are designed together so that future witness-in-block commitment does not require header layout change. Full stateless-client protocol is deferred (witness generation at every block is a significant implementation cost and Viper's MVP notary use case does not force it today), but the **state tree topology** is chosen at genesis and is Tier-1-immutable in practice — it cannot be changed without state-migration effort on the order of Ethereum's Verkle → Binary Tree abandonment. Tracked under T3.6 launch implementation work.

**T3.2 ❌ State expiry REJECTED.**
Viper's thesis ("a 2026 attestation verifies in 2046") is incompatible with state entries that expire. No resurrection-via-proof mechanism removes the trust-degradation problem that the attestation's witness chain now depends on a third party providing the resurrection proof. The pre-mainnet-scale alternative is TASK-188 (cold-storage rotation for chain-data history, not state). State entries for accounts / validators / fee_market / alg_registry / hash_registry / attestations / proof_anchors / archival records remain alive indefinitely. The economic pressure that Ethereum's state-expiry research tries to solve is handled in `viper-pq-1` by Tier-2 T2.2 (storage fund) — users pay upfront for perpetual storage.

**T3.3 ✅ Storage fund (Sui-style).**
See Tier-2 T2.2. Listed here as a Tier-3 decision because its rationale is architectural (reject state expiry, align economics with thesis), not fee-model engineering.

**T3.4 🟡 ePBS-ready header fields, implementation DEFERRED.**
Enshrined proposer-builder separation (EIP-7732 analog) is not implemented at launch. Block header reserves one extension_root entry key `"exec_payload_root"` and one key `"builder_bid_commitment"` as optional; both are absent from v1 blocks. When a future proposal lands ePBS under P-COMPAT-001, the activation height switches them to mandatory and dispatches the block-validity rule through a dual-path decoder. Cost at genesis: two reserved keys and one paragraph in SPEC-CONSENSUS-001. Cost of adding later without reservation: a block-header layout-breaking change on the magnitude of Ethereum post-Merge.

**T3.5 ✅ Unified smart-account model with default EOA-equivalent template.**
Every account at genesis is a "smart account" in the protocol sense — storage for `verifier_template_id: u16` plus `auth_data: Vec<u8>`. The default template (id `0x01`) is `"sig.verify(msg, embedded_pk)"` — semantically identical to an Ethereum EOA. Governance can add new templates via `ProposalEffect::AddAuthTemplate` (new governance proposal type). Users can migrate their own account in-place to another template via a signed tx (no address change, no resource migration). This collapses the nine-year Ethereum EIP-86 → EIP-7702 saga into a genesis decision. Cost: a small auth-template dispatch in the tx-validation path and in the wallet keystore format. Tracked as TASK-206.

**T3.6 ✅ Light-client protocol as first-class feature — SPEC-LIGHT-CLIENT-001.**
A 2046 verifier of a 2026 attestation MUST be able to verify without full-sync of 20 years of chain. The light client protocol: the signed validator set of each epoch is a **sync committee** (conservative initial size 16), which signs a compact header attestation; header attestations are collected off-chain and distributed via a dedicated p2p topic; a light verifier downloads headers + sync-committee attestations and can verify inclusion proofs of any attestation via the binary Merkle tree state_root. Sync committee members are slashable for signing invalid headers (unlike Ethereum Altair, which has no slashing for sync committee — a documented Altair flaw). Implementation at launch is the spec + the sync-committee consensus rule; the light verifier SDK is post-launch. Current PQ signature sizes (ML-DSA-65, 3.3 KB per signature × 16 committee = ~53 KB per header attestation) are acceptable for periodic verification but too heavy for per-block attestation — this is an accepted consequence of PQ signing and is not a reason to defer the protocol. Tracked as TASK-207.

#### Tier 4 — deferred with documented rationale (not at genesis)

**T4.1 PQ signature aggregation.** ML-DSA and SLH-DSA do not aggregate. Future aggregate schemes (LaBRADOR, variants of SQISign) are 2-3 years from standardization. Light-client committee size is capped conservatively to keep per-attestation bandwidth acceptable until aggregation matures. When a suitable scheme is standardized, it is added to the algorithm registry via ADR-049 and the light-client protocol is upgraded via P-COMPAT-001.

**T4.2 2D transaction nonces.** A `(channel_id, seq)` nonce enables parallel transaction submission from a single account. Monotonic nonce is kept for launch simplicity; 2D is a minor future evolution covered by P-COMPAT-001.

**T4.3 Pull-based withdrawals.** Not applicable at launch — `viper-pq-1` does not yet have protocol-level staking rewards / withdrawals (MVP notary use case). When staking economics land they land with pull-based withdrawals by default.

### Consequences

**For the launch plan.** ADR-053 reshapes what "launch viper-pq-1" means from "rename chain_id and publish genesis" into "ship a genesis block with 5 Tier-1 breaking design decisions + 5 Tier-2 infrastructure revisions + 5 Tier-3 architectural commitments". Estimated additional engineering budget: 2-4 weeks of focused work before launch is reasonable. Tasks are filed as TASK-190..207 with explicit dependency ordering.

**For the first launch release.** The tag `phase-8-devnet-3-rc1` (commit `3718960`, binary SHA `bbb4a820…`) is superseded — it lacked every Tier-1 and Tier-2 item in this ADR. The new first release is tagged `viper-pq-1-v0.1.0` on the launch commit (TBD). The rc1 tag stays in git history as a reference point for the 2026-04-24 incident post-mortem.

**For existing code.** Several existing modules become first-version under the registry pattern rather than hard-coded constants: `AlgId` / `HashId` registries grow parallel governance proposal types; signing-domain strings become `ForkDigest`-prefixed; address derivation changes one line; `BlockHeader` gains two fields. Most of this is bounded, bench-testable, and has backward-compatibility escape hatches via P-COMPAT-001 for any followup. None of it is speculative — every single change is motivated by a published post-mortem of a live L1.

**For the notary use case (Viper's MVP).** Transparent — users and the notary service interact via the HTTP API which changes only at the JSON schema level (address format stays 32 bytes hex). Validators see a slightly larger block header (under 1 KB larger) and must upgrade to the new launch binary before `viper-pq-1` first block.

**Superseded / obsoleted.**
- `phase-8-devnet-3-rc1` release intent (the binary does not implement Tier 1/2 items; it is not the launch binary).
- The implicit "cutover is reset" framing of TASK-168 (replaced by TASK-208 launch playbook).

### Related

- ADR-049 (AddAlgorithm governance proposal — the upgrade-path primitive that T1.4 mirrors for hashes and T3.5 mirrors for auth templates)
- ADR-031 (SoftwareUpgrade — the activation primitive that T2.3 switches to timestamp)
- ADR-041 (libp2p transport — no change, unaffected by this ADR)
- ADR-045 (archival overlay — unchanged, complements T3.6 light client with long-term TSA-anchored evidence)
- ADR-052 (P-COMPAT-001 — enforcement mechanism for the Tier 2 commitments in this ADR)
- External L1 design-mistakes research (2026-04-24) — source of the 20 recommendations this ADR disposes of
- `reports/audits/internal-audit-2026-04-23.md` (internal audit preceding the rc1 incident)

---

## ADR-054 - BFT-Correct Block Reception Pipeline (post-2026-04-25 follower divergence incident)

**Status**: Accepted 2026-04-25
**Depends on**: SPEC-CONSENSUS-001 §7 (Tendermint-like state machine), §10 (commit signatures), §10.4 (CommitPreimageMode); ADR-007 (BFT direction); ADR-027 (Tendermint adoption); ADR-051 (distributed precommit signing); ADR-024 / SPEC-SLASH-001 (equivocation evidence + slashing).
**Governs**: every code path that ingests a block from a peer (gossip Next, block-fetch response, snapshot-tail import) and the storage primitives that persist canonical chain state.

### Context

On 2026-04-25 follower-1 (`viper-pq-1` mainnet) entered an infinite replay-fail loop after fast-syncing from genesis. Forensics showed F1 had persisted a non-canonical variant of block 7321 (timestamp `1777136734`, hash `a88e51a7…`) whose body was byte-identical to the canonical variant produced by the rest of the network (timestamp `1777136736`, hash `4372d2c4…`) — same `prev_hash`, same `state_root`, same `tx_root`, same proposer, only the timestamp differed. When block 7322 arrived with `prev_hash = 4372d2c4…` (the canonical 7321), F1 rejected it with `ParentHashMismatch` and aborted every block-fetch batch — recovery required a snapshot import from F2.

The class of bug is two distinct gaps in `crates/pqcd/src/devnet.rs::import_remote_block`:

1. **Soft persistence of unfinalized blocks.** The fast-sync path persisted a block whose `commit_signatures` did not (or did not provably) meet the 2f+1 BFT quorum threshold of SPEC-CONSENSUS-001 §10. The legacy gossip Next path has the PROPOSAL/FINAL discrimination from ADR-051 (`handle_non_proposer_proposal_if_applicable`) but the `block-fetch/1.0.0` response handler (TASK-135 step 13) and the snapshot-tail importer call straight into `import_remote_block` with no equivalent guard.
2. **No recovery on parent-hash mismatch.** When a child block H+1 arrives whose `prev_hash` does not match the local tip(H), the importer returns the error and breaks the import loop. There is no second-chance flow to detect divergence, fetch the canonical variant of H, swap, and retry.

This ADR is the minimal-surface, BFT-correct fix. It is **not** a fork-choice rule in the GHOST/longest-chain sense — Tendermint-style BFT has finality by construction (a committed block is irreversible, §4 "Commit"). It is a strict-finality enforcement layer plus a sibling-resolution flow for the specific race the incident exposed (proposer re-emits the same block body with a new timestamp because the first emission did not collect quorum in time, and a follower's local copy ends up state-equivalent but not canonical).

### Decision

The block reception pipeline is refactored into four explicit stages with strict invariants. The same pipeline serves every ingest source — gossip Next, block-fetch response, snapshot-tail import.

#### Stage 1 — structural validation
Identical to today: decode the block envelope, verify metadata internal consistency (heights match, body counts match, block_hash recomputes), verify tx-root and state-root commitments at the leaf level. This stage is byte-deterministic and side-effect-free.

#### Stage 2 — strict finality gate
**Invariant**: no block is ever persisted unless it carries a verifiable 2f+1 commit-signature quorum against the active validator set as observed at the parent block's state. The gate is `validate_block_commit_quorum` against the policy reconstructed from `StateStore::active_validators()` *before* the block's apply (mirroring the live producer path, ADR-051 / TASK-113). Failure modes are explicit:
- `MissingCommitSignatures` / `InsufficientQuorum` → reject as `BlockReceptionError::Unfinalized`. Emit a `peer_served_unfinalized_block_total` metric tagged with the source peer ID.
- `InvalidSignature` / `UnauthorizedSigner` / `DuplicateSigner` → reject as `BlockReceptionError::MalformedQuorum`. Same metric, separate label.

The gate runs **before** the store touches RocksDB. It is impossible for a block without quorum to enter the canonical chain through any wired ingest path. The genesis block is the single explicit exception (no parent, no quorum required) and is constructed locally, never received.

#### Stage 3 — tip-linkage classifier
Given a finalized block B at height H and the local tip at height L with hash T:

| Class                     | Condition                                                  | Resolution                                         |
|---------------------------|------------------------------------------------------------|----------------------------------------------------|
| `LinkAtTip`               | `H == L+1 && B.prev_hash == T`                             | Append (Stage 4 normal path).                      |
| `Duplicate`               | A block with `B.block_hash` already exists locally          | Idempotent ok — return success without re-applying.|
| `SiblingAtTip { local }`  | `H == L && B.block_hash != T`                              | Sibling resolution (below).                        |
| `OrphanFutureChild`       | `H > L+1`, OR `H == L+1 && B.prev_hash != T`               | Buffer in `BlockTreeCache`, fetch missing parent.  |
| `BelowFinalized`          | `H ≤ L` and not duplicate                                  | Reject (no reorg below tip permitted).             |

The classifier is a pure function over `(B, ChainStore::tip())`; no I/O. Its output drives Stage 4 dispatch.

#### Stage 4 — resolution dispatch

**`LinkAtTip`** → existing `append_stored_block` flow, unchanged.

**`SiblingAtTip { local }`** → BFT-aware swap:
- (a) Both `B` and `local` carry valid 2f+1 quorum (Stage 2 already verified `B`; the local block's quorum was verified at its own ingest time, asserted as a stored invariant).
- (b) If `B.prev_hash == local.prev_hash && B.state_root == local.state_root && B.tx_root == local.tx_root`: the variants are *state-equivalent* (timestamp / signature-mix variation only). Atomic swap via `RocksDbChainStore::replace_canonical_at_height(B, prev=local)`: WriteBatch removes the old `(hash_index, blocks)` entries, writes the new ones, archives `local` to a new `siblings` CF, updates the in-memory `ChainStore` tip. State is unchanged — no rollback needed. Counter `canonical_sibling_swap_total` incremented, structured log emitted.
- (c) If `B.state_root != local.state_root` (or `tx_root`, or `prev_hash`): two quorum-signed blocks at the same height have *different state-effects*. By Tendermint safety this is a 2f+1 double-sign — slashable. Build `EquivocationEvidence` pairs from the overlap of signers in `B.commit_signatures` and `local.commit_signatures`, submit via `apply_submit_equivocation_evidence` to the slashing-evidence pool, halt block reception on this height pending operator review (`fail_loud` mode), counter `equivocation_evidence_submitted_total` incremented.

**`OrphanFutureChild`** → buffer + fetch:
- Insert `B` into `BlockTreeCache` keyed by `B.block_hash`, indexed by `prev_hash` for parent lookup. Cache is bounded by TTL (default 60s) and total entries (default 1024); LRU eviction.
- Dispatch a `BlockFetchByHashRequest { hash: B.prev_hash }` (new request-response protocol, see below) to the source peer — and on no-response after 2s, broadcast to one other peer per attempt up to 3 attempts. Counter `orphan_parent_fetch_dispatched_total` per attempt.
- On parent arrival (any ingest source — the parent comes back through Stage 1–4 like any other block): walk the cache for descendants whose `prev_hash` matches the new parent's hash; re-classify each (now `LinkAtTip` or `SiblingAtTip`) and dispatch. Bounded recursion since each step extends the chain by one and the cache is finite.
- The **original 7321/7322 incident** is this branch: F1's local 7321 is a state-equivalent sibling, the canonical 7321 lives on F2; when 7322 arrives with `prev_hash = canonical_7321`, it classifies as `OrphanFutureChild`, F1 fetches `canonical_7321` by hash, the response classifies as `SiblingAtTip` (state-equivalent), atomic swap, then 7322 re-classifies as `LinkAtTip` and applies normally.

**`Duplicate`** → return success without re-applying. Idempotency is required because gossip + block-fetch overlap during catch-up is not pathological.

**`BelowFinalized`** → reject with `BlockReceptionError::BelowTip { local: L, got: H }`. Stage 3 ensures no path here mutates state.

#### Storage layer extensions

- New CF `siblings` (key: hash `[u8; 32]` || height `u64 BE`, value: full `StoredBlockRecord`). Holds replaced variants for forensic audit. Pruned alongside `compact_to_checkpoint` (anything below the latest checkpoint is dropped — finalization makes siblings unreachable).
- New API `RocksDbChainStore::replace_canonical_at_height(canonical, prev_local)` — single atomic `WriteBatch`:
  1. Remove `hash_index[prev_local.block_hash]`.
  2. Move `prev_local` → `siblings` CF.
  3. Write `canonical` to `blocks[height]`, `hash_index[canonical.block_hash]`, `tx_index[*]`.
  4. Update `meta.tip_height` (unchanged value, but the batch atomicity makes the swap visible).
  5. Update in-memory `ChainStore` via `replace_tip_block`.
  Pre-condition guards (`prev_hash + state_root + tx_root` equality) are checked before the batch — divergence returns `StorageError::SiblingStateDivergence` to the caller, which is the trigger for the equivocation-evidence path.
- New API `ChainStore::replace_tip_block(stored)` — pure-memory companion with the same pre-condition guards.

#### P2P wire extension

New libp2p request-response protocol `/viper/<chain>/block-fetch-by-hash/1.0.0`:

```
BlockFetchByHashRequest { hash: [u8; 32] }
BlockFetchByHashResponse { block: Option<StoredBlockBytes> }
```

Responder reads `hash_index` CF; if absent, falls back to `siblings` CF; returns `None` if neither has it. This is needed because the existing `block-fetch/1.0.0` is height-ranged — under sibling-divergence two peers can return different blocks for the same height. By-hash fetch lets the receiver request a *specific* variant by its hash.

#### On-startup integrity audit

`RocksDbChainStore::open` invokes `verify_chain_quorum_invariants` on the post-checkpoint tail. For each block above the trusted checkpoint, the audit reconstructs the validator set as it was at the parent block, builds the `CommitQuorumPolicy`, and asserts `validate_block_commit_quorum` succeeds. Failure refuses startup with a structured error suggesting `pqcd snapshot-import` recovery from a healthy peer. Pre-checkpoint blocks are not audited (the checkpoint is itself a trusted root, written under the same finality discipline).

This audit closes the bug class where a non-quorum block was silently persisted on disk by a buggy older binary or a corrupted ingest path: even if Stage 2 were bypassed by some future regression, an operator could not start the node again without surfacing the corruption.

### Consequences

**Behavior change for operators.** Followers that catch up via fast-sync now have a real recovery story for the 7321/7322 class of incidents — manual `snapshot-import` is the disaster-recovery escape hatch, no longer the primary path. The startup integrity audit makes "node started, but DB is corrupted" impossible to miss.

**Behavior change for slashing.** Validators that double-sign in a way that produces state-divergent blocks at the same height now have their evidence emitted automatically by any follower that observes both blocks. SPEC-SLASH-001 §10 already defines the 500-bps slashing fraction; this ADR closes the detection gap.

**Behavior change for proposers.** No change. The proposer-side state machine of SPEC-CONSENSUS-001 §7 is unaffected.

**Test surface.** Every new code path lands with unit tests in its own module + at least one integration test in `pqcd/tests/`. The flagship test reproduces the 7321/7322 incident: a 3-node simulated devnet where the proposer is forced to re-emit a block with a different timestamp; one follower captures variant A, the other captures variant B; the divergent follower receives variant B + child via fast-sync and recovers via `OrphanFutureChild` → `SiblingAtTip` → swap.

**P-COMPAT-001 lens.** This ADR is non-breaking on chain state and signing rules — no signing preimage changes, no state-root format changes, no on-chain governance proposal changes. It is breaking on the binary's behavior at ingest, on the wire (new optional request-response protocol), and on the storage layout (new CF + new meta keys for the audit cursor). Per P-COMPAT-001 §2, the changes are additive in shape; the new CF is created on first open of an existing DB, and the new wire protocol is opt-in (peers that don't speak it fall back to height-ranged block-fetch, which is the existing path). No activation-height coordination is required.

**Out of scope (future ADRs).** This ADR explicitly does *not* introduce:
- a fork-choice rule for chains with state-divergent quorums (Tendermint safety means this should never happen; if it does, the chain is halted by design pending operator intervention — full reorg/state-rollback is a Phase 5 question if BFT safety is ever provably broken);
- byzantine recovery beyond 2f+1 (the chain's safety properties depend on at most f Byzantine validators by SPEC-CONSENSUS-001 §16; outside that bound, automated recovery is impossible by FLP-style impossibility);
- light-client-side reception (the SPEC-LIGHT-CLIENT-001 sync-committee verifier has its own ingest discipline, see ADR-053 §T3.6).

### Tasks

Implementation is staged across nine tasks (TASK-207..215), targeted under the new "Tier 4 — BFT block reception hardening (post-launch incident response)" section in TASKS.md. Order: storage primitives (TASK-207, TASK-208) → in-memory orphan cache (TASK-209) → P2P by-hash protocol (TASK-210) → reception pipeline refactor (TASK-211) → orphan resolution loop (TASK-212) → equivocation emission (TASK-213) → startup audit (TASK-214) → integration tests (TASK-215).

### Related

- SPEC-CONSENSUS-001 §7 (round state machine), §10 (commit signatures), §10.4 (`CommitPreimageMode`)
- SPEC-SLASH-001 §10 (equivocation slashing fraction, ADR-024 / ADR-048 correlation penalty)
- ADR-051 (distributed precommit signing — defines the FINAL/PROPOSAL discrimination this ADR generalizes to all ingest paths)
- ADR-052 (P-COMPAT-001 — non-breaking-change envelope this ADR fits inside)
- ADR-053 (`viper-pq-1` genesis architecture — this ADR is post-launch hardening, not genesis)
- 2026-04-25 follower-1 incident root-cause analysis (preserved in operator session log)


---

## ADR-055 — withdrawn from the public record

Business planning. This decision is kept in the private repository; nothing in it is in force on a public network (its coins are test coins with no value, and the validator set is operator-run).

## ADR-056 - Chart Deploy Ceremony Tooling (`pqcd ceremony` Subcommand)

**Status**: Accepted 2026-05-05
**Depends on**: ADR-053 §T1.3 (chain-id binding via `derive_address(chain_id, alg_id, pk_bytes)`); ADR-053 §T2.4 (canonical address derivation); existing `pqc_crypto::ml_dsa_public_key_from_seed` + `pqc_crypto::address::derive_address` runtime crypto path; existing Helm chart skeleton under `charts/pqchain/`.
**Governs**: the operator workflow that produces the per-cluster Helm `values.yaml` JSON and the per-role Kubernetes Secret manifests required to start a fresh `viper-pq-1`-style cluster.

### Context

The Helm chart shipped with ADR-053 was structurally complete (templates, role splits, init-containers, services, NetworkPolicies) but every fresh deploy still required manual ceremony work: generate N validator seeds, derive each ML-DSA public key, derive each canonical address against the target chain-id, hand-write the resulting `node.json` per role, hand-write a Secret manifest per node embedding the seed, and assemble a Helm values JSON. This is exactly the kind of toil the chart was supposed to eliminate, and worse — every step uses primitives that already live inside `pqcd` (`pqc_crypto::ml_dsa_public_key_from_seed`, `pqc_crypto::address::derive_address`), so re-implementing them in shell or in a side script risks subtle divergence from the binary's runtime crypto path (in particular, the chain-id-bound address derivation in ADR-053 §T1.3).

The decision to be made: where does the ceremony logic live, and what does it emit?

### Decision

#### D1. Ceremony lives inside `pqcd` as a subcommand

The chart deploy ceremony is a new `pqcd` subcommand: `pqcd ceremony [--chain-id S] [--validators N] [--block-time-ms M] [--output FILE] [--deploy-token user:pass@registry]`. It is wired through `crates/pqcd/src/main.rs` (entry: `cmd_ceremony`) and implemented in `crates/pqcd/src/ceremony.rs` (`generate_ceremony_values` at line 428, `derive_validator_entry` at line 152, `build_secrets_manifest` at line 369).

The single binary that runs the chain at runtime is also the binary that performs the ceremony. There is no second Python / shell / Go tool to keep in sync.

#### D2. Reuse runtime crypto, not a re-implementation

`derive_validator_entry` calls `pqc_crypto::ml_dsa_public_key_from_seed(alg_id, seed)` (ceremony.rs line 158) and `pqc_crypto::address::derive_address(chain_id_bytes, alg_id, &pk_bytes)` (line 160) — the same two functions the runtime calls when it loads `node.json` at boot. Any ADR-053 §T1.3 chain-id binding change automatically propagates to the ceremony output without a second code edit.

#### D3. Single emit: Helm values JSON + Kubernetes Secret manifests

`generate_ceremony_values` returns a single JSON document with two top-level keys:

- `values` — the full `values.yaml`-shaped JSON that `helm install -f` accepts directly (chain-id, block-time, per-role node.json blocks, image refs, deploy-token, NetworkPolicy toggles).
- `secrets` — an array of Kubernetes Secret manifests, one per node, each embedding that node's seed under a stable key name. The operator pipes the array through `kubectl apply -f -` (or splits per-secret if a separate kubeseal pass is required).

One subcommand invocation, one file, no manual gluing.

#### D4. Defaults that produce a working cluster

`--validators` defaults to a value that aligns with the chart's default validator-set size; `--block-time-ms` defaults to the production-grade value already documented under ADR-053; `--chain-id` is required (no implicit default — a typo here cannot be silently masked because addresses bind to it). `--deploy-token` is optional and only injected when the chart's image registry requires authentication.

### Alternatives considered

- **Standalone shell / Python script in `scripts/`.** Rejected: would re-implement `ml_dsa_public_key_from_seed` and `derive_address`, creating two crypto paths to keep aligned with ADR-053 §T1.3. Every future address-derivation change would need two edits.
- **Embed the ceremony directly in a Helm post-install hook.** Rejected: post-install hooks run inside the cluster, but the ceremony needs to *produce* the values that drive the install — it must run on the operator's workstation before `helm install`. A Helm hook is too late.
- **A separate `pqc-ceremony` binary in the workspace.** Rejected: would duplicate the dependency tree of `pqcd` (pqc-crypto, address derivation, config schema). Subcommand is strictly cheaper.
- **Emit two files (`values.yaml` + a directory of Secret manifests) instead of one combined JSON.** Rejected: increases coordination cost on the operator side (two paths to track, two `kubectl`/`helm` invocations, easy to drift). Single JSON keeps the artefact atomic.

### Consequences

**For operators.** A fresh-cluster deploy collapses from "run the ceremony notebook, copy-paste outputs into `values.yaml`, hand-craft Secrets" to `pqcd ceremony --chain-id <id> --validators N > deploy.json && jq '.values' deploy.json > values.yaml && jq '.secrets[]' deploy.json | kubectl apply -f - && helm install pqchain charts/pqchain -f values.yaml`. The chart goes from "structurally complete but operationally incomplete" to "deploy-ready in one command".

**For chain-id binding.** ADR-053 §T1.3 is now enforced end-to-end: the same `derive_address` function feeds both the genesis ceremony and the runtime startup path. A test in `ceremony.rs` (`ceremony_values_have_expected_top_level_keys` at line 696) locks the emitted shape.

**For future work.** Any new Secret material the chart starts to consume (TLS certs, per-service signer seeds, ADR-055 service-account seeds) lands as additional fields in `generate_ceremony_values`; there is now a single canonical place to extend.

**For ADR-053 P-COMPAT-001 lens.** Non-engaged: no chain change, no consensus change, no on-disk format change. Pure tooling.

### Tracking task

- TASK-233 — `pqcd ceremony` subcommand emitting Helm values JSON + Kubernetes Secret manifests (commits `9d810a6`, `451dd53`, `213c34c`).

### Related

- ADR-053 §T1.3 / §T2.4 (chain-id-bound address derivation — same crypto path the ceremony reuses)
- `crates/pqcd/src/ceremony.rs` (implementation)
- `crates/pqcd/src/main.rs:121` (`cmd_ceremony` dispatch)
- `charts/pqchain/` (chart consumed by the emitted `values` JSON)


---

## ADR-057 - Follower Disk Reclamation Via On-Disk Prune (`pqcd snapshot-prune`)

**Status**: Accepted 2026-05-05
**Depends on**: ADR-054 (BFT block reception pipeline — defines the `siblings` CF that this ADR's prune path also reclaims); ADR-053 §T3 (checkpoint discipline — the prune cutoff is constrained to remain *above* a retained checkpoint so node restart still works); KNOWN-ISSUES R-10 (empty-block consensus chatter at 500 ms block-time accumulating ~4 GB/day).
**Governs**: the on-disk retention policy of follower nodes (full nodes that are not validators and not archive nodes) and the operator-facing tooling that enforces it.

### Context

`viper-pq-1` runs at a 500 ms block-time. Even when the chain is empty (no transactions), the consensus envelope of a block — header, commit signatures from the active validator set, the per-validator BLS-style signature blob, the encoded validator-set fingerprint — is on the order of a few KB. KNOWN-ISSUES R-10 quantifies the steady-state accumulation at roughly 4 GB/day (~1.5 TB/year). On a 200 GB NVMe a follower runs out of disk in roughly 50 days — well below the operational lifetime an operator expects from a node host.

Validators must keep full history (no information loss for slashing windows); archive nodes by definition keep full history (that is their product contract); but **followers** — full nodes that serve RPC and gossip but make no commits — have no consensus-correctness reason to retain blocks below a comfortably-old cutoff. The chain's safety properties depend on the validator set; followers are caches.

The decision to be made: how does a follower discard old blocks safely without breaking startup, fast-sync, RPC consistency, or the BFT-correctness invariants from ADR-054.

### Decision

#### D1. Per-role retention policy

- **Validators**: keep full history. No prune. (Slashing-evidence windows can reach back arbitrarily; never throw the receipts away on a node that signs commits.)
- **Archive nodes**: keep full history. (Product contract.)
- **Followers**: prune below `tip - keep_tail_blocks` on a weekly cadence. Default `keep_tail_blocks` is sized to comfortably cover the longest expected slashing-evidence lookback plus operator headroom; tunable per-deploy.

#### D2. The prune is RocksDB `delete_range` over five CFs

`RocksDbChainStore::prune_blocks_below(cutoff_height)` (`crates/pqc-consensus/src/storage_rocksdb.rs` line 715) issues `delete_range` against:

- `CF_BLOCKS` (line 752) — height-keyed, BE-ordered, so a single range delete covers everything below the cutoff.
- `CF_HASH_INDEX` (line 765) — keyed by block hash; iterated and per-key deleted because there is no height ordering on the keys.
- `CF_TX_INDEX` (line 776) — same shape as `CF_HASH_INDEX`, same per-key iteration.
- `CF_SIBLINGS` (line 789) — the ADR-054 sibling-archive CF; composite key `block_hash[32] || height_be[8]` so the height suffix is iterated.
- `CF_CHECKPOINTS` (line 804) — retains the **most recent** entry only, so the node can still bootstrap from disk on next start. Older trusted-checkpoint records are dropped.

State-store column families (account, validator-set, fee, governance, ADR-055 evidence-stream sidecar) are **not** touched. State is the latest-frontier projection of the chain; reclaiming state would re-introduce a sync requirement.

#### D3. Pre-flight refusals

Before any range delete is issued, `prune_blocks_below` refuses three classes of unsafe input:

- `cutoff_height == 0` — would be a no-op and likely an operator typo. Refused.
- `cutoff_height > tip` — would be requesting a prune past the chain tip; refused as a guard against off-by-one in operator scripts.
- No checkpoint at or after the cutoff — refused, because pruning out the bootstrap checkpoint would leave the node unable to restart from disk. The pre-flight iterates `CF_CHECKPOINTS` from the end (line 731) and confirms a survivor exists at `height >= cutoff` before proceeding.

These guards make the subcommand safe to run from a systemd timer (`pqcd-prune.timer`) without an interactive operator.

#### D4. Operator-facing surface: subcommand + Ansible timer

- `pqcd snapshot-prune <node-config.json> [--keep-tail-blocks N] [--force]` — subcommand (entry `cmd_snapshot_prune` in `crates/pqcd/src/main.rs:353`, library wrapper `snapshot_prune` re-exported from the runtime crate).
- Ansible role ships a `pqcd-prune.timer` + `pqcd-prune.service` pair on follower hosts only. Validator and archive roles do not get the timer.
- Default cadence: weekly. Empirically, weekly is the largest cadence that keeps a 200 GB follower comfortably under the disk-fill threshold for the chosen `keep_tail_blocks` default.

### Alternatives considered

- **TTL on RocksDB CFs.** Rejected: TTL is wall-clock-driven, not block-height-driven. A follower that pauses for a week then resumes would TTL-delete everything older than a week regardless of how many blocks that actually corresponds to, and the slashing-evidence lookback is defined in *blocks*, not seconds.
- **Discard at write time (write-side compaction with a height filter).** Rejected: every write path would need to know the prune policy, and worst of all the WAL would still hold the data until the next compaction. The CF-level `delete_range` on a periodic schedule is operationally simpler and explicit.
- **A standalone `pqc-prune` binary.** Rejected for the same reason as ADR-056's standalone binary: re-implements the storage-layer's CF schema and column-family handles. Putting the prune entry in `pqc-consensus`'s storage module keeps it co-located with the schema.
- **Prune validators too, with a deeper `keep_tail_blocks`.** Rejected for now: validators carry slashing liability and their disk is already provisioned for full history. Reducing that on the off-chance of disk pressure would trade a non-issue against a real correctness risk.
- **Empty-block suppression at consensus.** Considered but out of scope for this ADR; that is a chain-rule change with P-COMPAT-001 implications. Disk-side reclamation is the pragmatic, non-breaking lever and is what this ADR exercises.

### Consequences

**For operators.** Followers now have a maintenance story that runs unattended: weekly `pqcd-prune.timer` keeps disk usage flat at roughly the size of `keep_tail_blocks` × per-block overhead, indefinitely. A 200 GB NVMe goes from "fills up in 50 days" to "stable forever".

**For RPC consumers.** RPC against a follower returns 404 for blocks below the prune cutoff. Clients that need full history must hit an archive node (the role exists for exactly this reason). The role split is now operationally meaningful, not just a label.

**For ADR-054 compatibility.** The `CF_SIBLINGS` reclamation in step D2 is what keeps the ADR-054 swap path's archive cost bounded — without it, sibling-archive grows monotonically. ADR-054's startup integrity audit is unaffected because it only validates the post-checkpoint tail, and the most recent checkpoint is always retained (D2 / D3).

**For fast-sync semantics.** Fast-sync from a pruned follower will refuse to serve blocks below the prune cutoff. The block-fetch protocol surfaces this as a missing-block response; the requester falls back to another peer. Same operational shape as a peer that is simply slower; no new error class.

**For P-COMPAT-001 lens.** Non-engaged. No chain rules, no signing preimages, no state-root format change, no on-disk format change beyond *fewer entries* in the same CF schema.

### Tracking tasks

- TASK-187 — design + storage primitive (`prune_blocks_below`).
- TASK-187a — operator wiring (`pqcd snapshot-prune` subcommand + Ansible `pqcd-prune.timer` + role gating to followers only). Commits `25f4bf1`, `7720700`.

### Related

- ADR-053 §T3 (checkpoint discipline — the survival-of-most-recent-checkpoint guard)
- ADR-054 (`CF_SIBLINGS` introduced; this ADR keeps it bounded)
- KNOWN-ISSUES R-10 (the empty-block accumulation problem this ADR addresses)
- `crates/pqc-consensus/src/storage_rocksdb.rs:715` (`prune_blocks_below`)
- `crates/pqcd/src/main.rs:353` (`cmd_snapshot_prune` dispatch)


---

## ADR-058 - Cold-Storage Rotation: Export-Only Path With Stub Manifest Schema (`pqcd cold-storage-export`)

**Status**: Accepted 2026-05-05
**Depends on**: ADR-045 (archival overlay — defines the durability tier this ADR feeds); SPEC-ARCHIVAL-001 §6 (batch convention of 10k blocks); ADR-057 (follower prune — orthogonal; followers don't run export, archive nodes do).
**Governs**: the export half of the cold-storage rotation pipeline — how an archive node packages historical blocks for upload to S3 / cold-storage backends. **Restore, signing, S3 push, TSA anchoring, and ADR-045 RFC-3161 binding are explicitly deferred** (see §Out of scope).

### Context

`viper-pq-1` is positioned for multi-year operation. Even with ADR-057 follower prune, the network as a whole must retain full history somewhere — the archive-node role's product contract and ADR-045's archival overlay both depend on it. A live archive node holds full history on a hot RocksDB; that storage is expensive (NVMe-class) and grows monotonically. The rotation strategy is: archive nodes export blocks older than a cutoff to an off-host cold-storage backend (S3 / Glacier / equivalent) and the operator can prune the on-host copy once the cold copy is verified.

This ADR records the **export half** of that pipeline — the half that produces the cold-storage artefacts. The complementary halves (signing the manifest, restoring from cold, pushing to S3, anchoring batches with an RFC-3161 TSA per ADR-045) are deferred to TASK-188b.

The decision to be made: artefact format, batch granularity, compression level, and manifest schema — chosen now even though the consumer-side (restore/verify) lands later, because the export shape is what locks in compatibility.

### Decision

#### D1. One subcommand, one export run, one manifest

`pqcd cold-storage-export <node-config.json> --cutoff-height N --output-dir DIR [--batch-size 10000]` (entry `cmd_cold_storage_export` in `crates/pqcd/src/main.rs:421`, implementation `export_cold_storage` in `crates/pqcd/src/cold_storage.rs:162`). One invocation produces one manifest plus N batch files in `DIR`.

#### D2. Batch size: 10 000 blocks per file

Matches SPEC-ARCHIVAL-001 §6's batch convention. Empirically chosen because:

- Smaller batches inflate per-batch metadata overhead (filename, manifest entry, S3 object header, TSA anchor cost when ADR-045 binding lands).
- Larger batches make partial-restore more painful and increase the blast radius of a single corrupted batch.

10k is the SPEC value; this ADR adopts it without divergence.

#### D3. Compression: zstd level 19

`zstd::encode_all(raw.as_slice(), 19)` (`crates/pqcd/src/cold_storage.rs:134`). Level 19 is zstd's "high compression" tier — slow on the encode side (acceptable: this is offline, batch work) and very fast on the decode side. Empirically achieves a 50-60% reduction on Viper block CBOR — measured in the test path of `cold_storage.rs` which round-trips a deterministic batch through encode/decode.

#### D4. Manifest schema: `viper-cold-storage-v1`

`MANIFEST_SCHEMA_VERSION = "viper-cold-storage-v1"` (`crates/pqcd/src/cold_storage.rs:92`). The manifest is a JSON document at the root of the output dir listing every batch by `file_name` (`blocks-<low_height_hex>-<high_height_hex>.zst`), `low_height`, `high_height`, the SHA-256 of the *uncompressed* CBOR concatenation, and the SHA-256 of the *compressed* artefact. Future versions append to this schema; the version field is checked by the consumer.

The manifest is **unsigned at this stage** — the signing pass (TASK-188b) will wrap this same JSON with a PQ signature envelope without changing its structure.

#### D5. No S3 push from the binary

`pqcd cold-storage-export` writes to a local directory only. Upload to the cold-storage backend is delegated to the operator via `aws s3 sync <output-dir> s3://<bucket>/<prefix>/` (or the backend-specific equivalent). This keeps the binary narrow, removes a dependency on the AWS SDK from `pqcd`, and lets the operator pick *any* cold-storage backend (S3, Backblaze B2, GCS, MinIO, plain WebDAV) without recompiling.

### Alternatives considered

- **Direct S3 push from `pqcd`.** Rejected: would pull the AWS SDK into the binary, would tie us to S3 specifically, and would intermix the chain logic with cloud-vendor credentials. The "emit then `aws s3 sync`" split keeps each tool to its strength.
- **Larger batches (100k blocks).** Rejected: at 10k, batch files are sized in the small-MB-to-tens-of-MB range after zstd-19, comfortable for partial restore and for individual TSA anchoring later. 100k inflates the unit blast radius without proportional metadata savings.
- **Smaller batches (1k blocks).** Rejected: 10× the manifest entries and 10× the eventual TSA anchors per unit of chain history.
- **gzip / xz instead of zstd.** Rejected: zstd-19 dominates both on decode speed (cold-storage *will* be read back occasionally and quickly matters) and is roughly comparable to xz on archival-tier ratios. gzip is simply worse on ratio.
- **Sign + push + anchor in one subcommand.** Considered, rejected: each stage has a different operational profile (export is CPU-bound and fast; sign is HSM-gated; push is network-bound and credential-gated; TSA anchor is external-API-bound). Forcing them into one command makes failure modes harder to reason about and forces all three sets of credentials into the same execution context. They are explicitly split into their own tasks.

### Consequences

**For operators.** A working export pipeline today: rotate weekly, `pqcd cold-storage-export ... --cutoff-height N --output-dir /var/lib/pqchain/cold-export`, then `aws s3 sync /var/lib/pqchain/cold-export s3://...`. The on-host store can be pruned (or compacted) past the exported cutoff with the existing storage tools.

**For the v1 manifest schema.** Locks in *now*. The TASK-188b signing pass adds an outer envelope; restore tooling parses `viper-cold-storage-v1` payloads and treats unsigned-vs-signed as a schema-version check. There is no upgrade pain for batches exported under this ADR — the signed schema is a strict superset.

**For ADR-045 binding.** Deferred to TASK-188b. The export artefacts are anchor-ready (the manifest carries the per-batch SHA-256) but the TSA call is not made by this ADR's code path. When TASK-188b lands, it consumes the same manifest and adds an `rfc3161_token` field per batch.

**For recovery semantics.** Restore is **out of scope for this ADR**. An operator who needs to restore today does so manually: `aws s3 cp` the batch, `zstd -d` it, and feed the CBOR back into a node via existing snapshot-import primitives. TASK-188b ships the wired-up restore path.

**For P-COMPAT-001 lens.** Non-engaged. Off-chain artefacts; no consensus or signing-preimage involvement.

### Out of scope (deferred to TASK-188b)

- Signing the manifest with a PQ signature envelope.
- S3 / cold-storage backend push from the binary.
- RFC-3161 TSA anchoring per ADR-045.
- Automated restore subcommand.
- Verification subcommand that round-trips a manifest end-to-end against an on-host RocksDB.

### Tracking task

- TASK-188 — export half (this ADR). Commit `b6d6e80`.
- TASK-188b — signing + S3 push + TSA anchor + restore (deferred).

### Related

- ADR-045 (archival overlay + RFC-3161 — the durability tier this pipeline feeds; binding deferred to TASK-188b)
- SPEC-ARCHIVAL-001 §6 (batch convention of 10k blocks)
- ADR-057 (orthogonal — follower prune is the on-disk reclamation; this ADR is the off-host rotation)
- `crates/pqcd/src/cold_storage.rs:162` (`export_cold_storage`)
- `crates/pqcd/src/cold_storage.rs:92` (`MANIFEST_SCHEMA_VERSION = "viper-cold-storage-v1"`)
- `crates/pqcd/src/main.rs:421` (`cmd_cold_storage_export` dispatch)
- ADR-060 (the v2 schema bump that closes the deferred half)


---

## ADR-060 - Cold-Storage Rotation v2: SLH-DSA Manifest Signing, RFC-3161 Anchoring, Restore, S3 Push, Monthly Timer

**Status**: Accepted 2026-05-06
**Depends on**: ADR-058 (export-only path — defines the batch + manifest shape this ADR signs); ADR-045 (archival overlay + RFC-3161 — the TSA anchoring pattern this ADR re-uses for off-chain manifests); ADR-052 (P-COMPAT-001 §7 — schema-bump rule for `schema_version` discriminator).
**Governs**: the closure of the four deferred halves in ADR-058 §"Out of scope" — manifest signing, TSA anchoring, restore subcommand, and S3 push — plus the Ansible monthly timer that ties them into a scheduled rotation.

### Context

ADR-058 landed the export-only path and explicitly listed four deferred items. After 30 days of operating that path the gaps that motivated the deferral are now actionable:

- Manifests written today are unsigned. An operator who downloads a `viper-cold-storage-v1` archive from S3 can verify file integrity against `sha256` in the manifest, but the manifest itself is only as trustworthy as the bucket policy. There is no operator-level attestation that the bundle came from a specific validator at a specific time.
- Restore is manual (`aws s3 cp` + `zstd -d` + per-block `pqcd snapshot-import`). A fresh follower bootstrapping from cold storage walks 30 days of blocks one HTTP `GET` at a time. The operator workflow is unergonomic and error-prone.
- The Ansible side has no scheduled hook for the rotation — operators run the export by hand on a calendar tick they maintain themselves.
- AWS SDK is intentionally absent from pqcd, so even when the operator is on EKS with IRSA they cannot hit S3 from within the binary.

This ADR closes all four gaps in one schema bump (`viper-cold-storage-v1` → `viper-cold-storage-v2`) and one feature-gated dependency addition.

### Decision

#### D1. Schema bump v1 → v2 with two new optional fields

Two `Option`-typed fields land on `ColdStorageManifest`:

- `signature: Option<ManifestSignature>` — SLH-DSA-SHAKE-256s sig over canonical manifest bytes.
- `tsa_token: Option<String>` — base64-encoded RFC 3161 `TimeStampResp` DER.

Both use `skip_serializing_if = "Option::is_none"` so a v2 manifest with neither field set serialises to bytes that differ from v1 only in the `schema_version` string. Restore code accepts both versions; the importer refuses to replay an unsigned v1 archive without explicit `--insecure-no-verify`.

#### D2. Canonical signing preimage = "stripped manifest" + domain prefix

The signing preimage is `MANIFEST_SIGNING_DOMAIN || serde_json::to_vec_pretty(stripped_manifest)`, where `stripped_manifest` has both `signature` and `tsa_token` set to `None`. `MANIFEST_SIGNING_DOMAIN = b"VIPER-COLD-STORAGE-MANIFEST-V1"`. The struct field order is fixed by the Rust declaration so the bytes are byte-deterministic across runs of the same crate version. Pin tests assert this invariant in CI.

The same canonical bytes also feed the TSA imprint: `sha256(MANIFEST_TSA_DOMAIN || canonical_bytes)`. `MANIFEST_TSA_DOMAIN = b"VIPER-COLD-STORAGE-TSA-V1"` (distinct from `MANIFEST_SIGNING_DOMAIN` so a manifest signature can never be replayed as a TSA imprint or vice-versa).

#### D3. SLH-DSA-SHAKE-256s, key reuse, public-key recovery

Signing reuses `pqc_crypto::slh_dsa_shake_256s_sign` and the operator's `archival_sk` slot in the keystore — the same key the validator already operates for the in-band archival overlay. The 64-byte public key is recovered from `sk[64..128]` (FIPS 205 §10.3 layout — pk is contiguous in the secret-key encoding) and embedded in the manifest's `signer_pk_hex` for verification convenience; restore code re-derives + checks this against the embedded sig.

Why SLH-DSA over ML-DSA at this layer: cold-storage manifests are off-chain artefacts that may be validated decades after writing. SLH-DSA's hash-based foundation is more conservative for that horizon than the lattice-based ML-DSA which the on-chain consensus layer uses for throughput reasons.

#### D4. Restore via `cold-storage-import` with three orthogonal gates

`pqcd cold-storage-import <node-config.json> <input-dir> [--insecure-no-verify] [--require-tsa]`. Three orthogonal verifications:

1. **Manifest signature** — verified by default; bail without `--insecure-no-verify` on an unsigned manifest.
2. **TSA token presence** — only checked when `--require-tsa` is set; the chain does NOT verify the TST DER cryptographically (matches SPEC-ARCHIVAL-001 §6.1's "TST verification is the auditor's job"). The token is forwarded opaquely.
3. **Per-batch integrity** — SHA-256 of each `.zst` file matches the manifest entry; height ladder is contiguous and starts at `batch.low_height`; last block's hash matches `batch.anchor_block_hash`.

Replay uses `RocksDbChainStore::append_stored_block(stored, None)` — the manifest signature attests authenticity at bundle level so per-block quorum policy is intentionally `None` (matches the P2P-sync semantics for trusted-source incoming blocks).

Pre-flight: live tip < manifest.low_height. Restore is a fresh-follower workflow; importing into a populated store would corrupt the canonical chain and so refuses.

#### D5. S3 push as Cargo feature `s3-upload`

The new `--upload-to s3://<bucket>/<prefix>/` flag is gated behind `cargo build -p pqcd --features s3-upload`. Default-off so the standard build still drops the AWS SDK (~30 transitive crates, ~30 s extra compile). Builds without the feature error out with a message pointing the operator at `aws s3 sync` as the externally-driven alternative.

The SDK reads `AWS_ROLE_ARN` + `AWS_WEB_IDENTITY_TOKEN_FILE` env vars via IRSA on EKS, so chart-side ServiceAccount wiring needs no in-process credential plumbing. `aws-config = { features = ["behavior-version-latest"] }` pins the SDK behaviour version so a future SDK release does not silently change auth or retry semantics.

#### D6. Monthly Ansible timer gated by `viper_cold_rotate_enabled`

Three new Ansible templates under `deploy/ansible/roles/configure/templates/`: `pqcd-cold-rotate.{sh,service,timer}.j2`. The timer fires `OnCalendar=*-*-01 02:00:00 UTC` (1st of month, `RandomizedDelaySec=30min`, `Persistent=true`). The wrapper script resolves the live tip via `pqcd status` to compute `cutoff = tip - viper_cold_rotate_keep_tail_blocks` (default 1209600 ≈ 7 days at 500 ms), then dispatches `pqcd cold-storage-export` with the configured `--sign-with-operator`, `--anchor-tsa`, `--upload-to` flags.

Default `viper_cold_rotate_enabled = false` — opt-in per host, mirroring the prune-role pattern from ADR-057.

#### D7. The TSA DER encoder lives in a shared `pqc-tsa` crate

**Original decision (2026-05-06 morning, pre-extraction):** The minimal RFC 3161 `TimeStampReq` DER builder was copied from `viper-archival-sidecar/src/rfc3161.rs` into `crates/pqcd/src/cold_storage.rs::rfc3161` (~80 LOC). The sidecar crate already depended on pqcd, so importing back would create a cycle. A future cleanup was deferred — extract to a shared `pqc-tsa` crate when a third consumer appears — to avoid inflating TASK-188b's scope.

**Cleanup landed (same-day, 2026-05-06):** Once TASK-188b shipped, the third use site was already the cold-storage manifest anchoring. The cycle-avoidance argument no longer applied (a leaf crate with no internal deps is the right home for the encoder). New workspace member `crates/pqc-tsa/` houses the encoder; both consumers (`pqcd::cold_storage` and `viper-archival-sidecar::rfc3161`) import from there. No on-chain or wire-format implication — byte-identical DER output, refactor-only. See the CHANGELOG entry "TASK-188b follow-up — pqc-tsa shared crate extraction" for the move.

### Alternatives considered

- **Sign with ML-DSA-65** instead of SLH-DSA-SHAKE-256s. Rejected: lattice schemes are less conservative for multi-decade off-chain artefacts. SLH-DSA-SHAKE-256s key reuse for cold-storage matches the validator's existing archival-overlay key, so there is no new key-management cost.
- **Inline RocksDB-internal zstd / blake3 / SHA3-256** instead of SHA-256 for batch integrity. Rejected: SHA-256 is the digest baked into the RFC 3161 imprint we send to the TSA, so reusing it for batch integrity costs nothing and avoids a second hash function in the audit trail.
- **Sidecar-style bundle: `manifest.json` + `manifest.sig`** in two files. Rejected: violates ADR-058 D4's "one manifest" rule. Carrying the signature inline keeps the operator-visible artefact count constant across schema bumps.
- **Add aws-sdk-s3 as default dep**. Rejected: ~30 transitive crates and ~30 s extra compile per CI run. The feature gate is the right cost/benefit tradeoff; production deployments that want in-band upload re-build with the feature.
- **Restore via `pqcd snapshot-import --from-cold <manifest>`** (sub-flag on the existing snapshot-import). Considered, rejected: cold-storage import is operationally distinct (multi-file → many appends; takes minutes-to-hours; refuses on a populated store), so a separate subcommand surface keeps the failure modes obvious.
- **TSA DER parsing on the import path**. Rejected: SPEC-ARCHIVAL-001 §6.1 says TST verification is an auditor's job, not the chain's. The token is forwarded opaquely and the manifest signature alone gates the import.
- **Hourly / daily Ansible timer**. Rejected: the rotation requires stopping pqcd briefly, and 30 days at 500 ms (~5.2M blocks at ~3.3 KB ≈ 17 GB raw → ~8.5 GB zstd-19) is the natural cadence to amortise the stop-and-restart cost.

### Consequences

**For operators.** Three new things they can do that they could not do at ADR-058's landing: produce a signed + anchored manifest with one CLI invocation; restore a fresh follower from cold storage with one CLI invocation; schedule the whole rotation as a monthly systemd timer with three Ansible variables. The pre-existing v1 manifests still parse and replay (with `--insecure-no-verify`) so existing cold archives are not stranded.

**For the schema.** v2 is a strict additive superset of v1. A v1 reader sees a v2 manifest and parses successfully (the unknown-field tolerance of `serde_json` covers `signature` + `tsa_token`); a v2 reader sees both formats. No P-COMPAT-001 §7 dual-path window is needed — there is no consensus involvement.

**For the keystore.** No change. The `archival_sk` slot is the same one the in-band archival overlay uses; an operator who runs an archival validator already has the key. An operator who wants to rotate without signing simply omits `--sign-with-operator`.

**For the build matrix.** One new feature flag (`s3-upload`). The default CI build does not pull AWS SDK; the chart's release-image build adds `--features s3-upload` if the operator wants in-band S3 push. Both build paths are exercised in CI by separate jobs.

**For the audit trail.** Manifest signing + TSA anchoring give an external auditor a 2-of-2 path: the validator key proves origin, the TSA token proves not-after-time. Either failure (key compromise OR TSA collusion) leaves the other half of the attestation intact.

**For P-COMPAT-001 lens.** Non-engaged. Off-chain artefacts; no consensus or signing-preimage involvement; no STATE_FORMAT_VERSION bump.

### Tracking task

- TASK-188b — this ADR. Commit will be appended on land.

### Related

- ADR-045 (archival overlay + RFC-3161 — the in-band TSA pattern this ADR mirrors out-of-band)
- ADR-052 (`schema_version` bump rule)
- ADR-057 (Ansible role pattern for the monthly timer)
- ADR-058 (the export half this ADR completes)
- SPEC-COLD-STORAGE-001 v2 (manifest schema spec)
- `crates/pqcd/src/cold_storage.rs::sign_manifest_in_place`
- `crates/pqcd/src/cold_storage.rs::verify_manifest_signature`
- `crates/pqcd/src/cold_storage.rs::anchor_manifest_with_tsa`
- `crates/pqcd/src/cold_storage.rs::import_cold_storage`
- `crates/pqcd/src/cold_storage.rs::upload_to_s3`
- `crates/pqc-consensus/src/storage_rocksdb.rs::decode_block_bytes_from_reader`
- `deploy/ansible/roles/configure/templates/pqcd-cold-rotate.sh.j2`


---

## ADR-059 - libp2p Cold-Start Retry With Bounded Backoff

**Status**: Accepted 2026-05-06
**Depends on**: TASK-148 (periodic redial loop, 15 s cadence); ADR-053 §T4 (libp2p snapshot-fetch / genesis-replay fallback); the libp2p Swarm + TLS handshake timing characteristics observed in the 2026-05-05 kind smoke.
**Governs**: the cold-start sequence of a sentry / full node when it joins an existing `viper-pq-1` cluster and needs to fetch a snapshot from a bootstrap peer over libp2p before falling back to genesis replay.

### Context

In the 2026-05-05 kind smoke, sentries and follower full nodes joined the cluster and stayed at height 0 indefinitely. Forensics showed the cold-start path issued exactly one libp2p snapshot-fetch request, fired roughly 1 s after the local Swarm started — and that request raced the bootstrap peer's libp2p TLS handshake. The handshake had not yet completed; the request errored or timed out; the cold-start fallback then dropped to genesis replay, which on a non-empty chain means "stay at height 0 because there is nothing to replay locally beyond genesis". The node never made a second attempt.

The bug is structural, not a network glitch: the single-shot fire-and-fallback path had no allowance for the variability of libp2p TLS handshake completion, even though a parallel periodic-redial loop (TASK-148, 15 s cadence) was already racing to bring the connection up.

The decision to be made: how does the cold-start path reliably wait for the connection to come up without ever stalling indefinitely, and how does it stay BFT-safe (never silently desync, always preserve the genesis-replay fallback as a last resort).

### Decision

#### D1. Retry up to 6 attempts with bounded backoff

`cold_start_from_libp2p_snapshot` (`crates/pqcd/src/devnet.rs:3270`) is rewritten to retry the libp2p snapshot-fetch request up to 6 times. The three timing constants are:

- `INITIAL_HANDSHAKE_GRACE: Duration = Duration::from_secs(5)` (`devnet.rs:3323`) — sleep before *any* attempt, to let the bootstrap peer's TLS handshake complete on a healthy network.
- `RETRY_BACKOFF: Duration = Duration::from_secs(8)` (`devnet.rs:3324`) — wait between attempts (after the initial grace), constant rather than exponential to bound the worst-case time-to-fallback.
- `PER_ATTEMPT_RESPONSE_TIMEOUT: Duration = Duration::from_secs(8)` (`devnet.rs:3325`) — per-attempt deadline for the response stream, so a stuck attempt cannot block the loop.

Worst-case time before the genesis-replay fallback fires: `5 s (initial grace) + 6 × 8 s (per-attempt timeout) + 5 × 8 s (inter-attempt backoff) = 5 + 48 + 40 + ε ≈ 101 s`. Best-case (first attempt succeeds): ~5-10 s.

#### D2. Behaviour on each terminal path is preserved

- **Success** (any attempt returns a snapshot): apply the snapshot, exit cold-start with the resulting tip height. Same downstream wiring as before.
- **Empty response** (peer answers definitively "I have no snapshot newer than genesis"): treat as success of the *fetch*, with an empty payload — drop to genesis replay immediately, no further retries (retrying would not produce a different answer).
- **Final timeout** (all 6 attempts exhausted): emit a structured warning, fall back to genesis replay. The node is now in the same state it would have been in before this ADR — the fallback is preserved.

#### D3. Coexists with the TASK-148 redial loop, doesn't replace it

TASK-148's periodic redial loop runs in parallel at 15 s cadence and is responsible for *establishing* the connection. This ADR's retries-with-backoff loop is responsible for *using* the connection once it exists. By attempt 2 (~13 s of wall time) the redial loop has typically had one redial pass and the connection is up; the per-attempt timeout (8 s) is sized to allow one full redial cycle to land if the first attempt happened to race.

This ADR does **not** add a second redial mechanism — there is exactly one (TASK-148). The cold-start retries reuse it.

### Alternatives considered

- **Single-shot with a longer initial grace (e.g. 30 s).** Rejected: hard-coded grace makes the cold-start unconditionally slow on healthy networks (typical handshake is 2-5 s) and still fails on unhealthy ones (one bad redial cycle and the request is gone). Retry with a short grace + bounded backoff is strictly better on both axes.
- **Exponential backoff (1, 2, 4, 8, 16, 32 s).** Rejected: worst-case is dominated by the *last* sleep, not the sum, so exponential makes the tail much longer (~63 s of inter-attempt sleep alone, vs. 40 s constant) for no reliability gain on this workload — the bottleneck is the libp2p TLS handshake, which has bounded latency.
- **Block forever on the connection.** Rejected: removes the genesis-replay fallback, which is the safety net for the case where the bootstrap peer is genuinely unreachable. A node that cannot snapshot-fetch *and* cannot replay genesis is operationally worse than a node that replays genesis and ends up at height 0 with a clear log line.
- **Tie attempts to libp2p connection events.** Considered, rejected for now: would couple the cold-start path to libp2p event-stream plumbing it does not currently consume. Time-based backoff is strictly simpler, has no library-version surface, and the redial loop already does the connection-management work. If future telemetry shows a sub-100 s tail still costs us in real deployments, an event-driven variant is a follow-up.
- **Increase TASK-148 redial cadence below 15 s.** Rejected: redial cadence affects the entire cluster's connection-discipline, not just cold-start. Tuning a cluster-wide knob to fix a one-shot path is the wrong shape.

### Consequences

**For cold-start reliability.** The 2026-05-05 smoke failure mode is closed: a sentry / full node joining a healthy cluster will reliably catch up on the first or second attempt (~5-15 s wall time). On a degraded cluster it tries for ~100 s before falling back to genesis replay — still bounded, still safe.

**For operator UX.** A new node joins, logs a structured "libp2p cold-start attempt N/6" line per attempt, and either reaches sync or surfaces a clear failure log with the timing breakdown. No more silent height-0 stalls.

**For BFT safety.** No change. Cold-start was never on the consensus path; this ADR only changes how a *fresh* node decides where to start replay from. ADR-054's reception pipeline still gates everything that gets persisted.

**For test surface.** The retry loop is unit-testable by mocking the libp2p snapshot-fetch trait (success-on-attempt-N, always-timeout, empty-response). Integration coverage in the kind smoke is the canary that surfaced the original bug.

**For P-COMPAT-001 lens.** Non-engaged. Local startup behaviour, no chain change.

### Tracking task

- TASK-234 — cold-start retry-with-backoff. Commit `1504d10`.

### Related

- TASK-148 (periodic redial loop, 15 s cadence — the parallel mechanism this ADR cooperates with)
- ADR-053 §T4 (libp2p snapshot-fetch / genesis-replay fallback path this ADR strengthens)
- ADR-054 (BFT block reception — orthogonal; reception correctness is untouched)
- `crates/pqcd/src/devnet.rs:3270` (`cold_start_from_libp2p_snapshot` rewrite)
- 2026-05-05 kind smoke failure log (operator session log)


---

## ADR-061 - STARK Signature Aggregation for ML-DSA / SLH-DSA *(reserved)*

**Status**: Reserved 2026-05-06; trigger conditions not yet met.
**Authority:** `docs/long-horizon-roadmap.md` §1.
**Y-band:** Y4-Y6 (2030-2032), gated on Ethereum Lean STARK aggregator maturity + production-ready Rust binding handling at least one of ML-DSA-65 / SLH-DSA-SHAKE-192s / SLH-DSA-SHAKE-256s.

### Reservation rationale

Lattice + hash-based PQ signatures dominate Viper's per-block bandwidth at scale (3.3 KB ML-DSA-65 × 3 sigs × 172 800 blocks/day ≈ 1.7 GB/day at zero traffic; 64-validator scale = 36 GB/day). STARK aggregation collapses N independent verifications into one O(log N)-sized proof. Reserving this slot now so the closure ADR has a stable identifier when the trigger fires; closure target for KNOWN-ISSUES R-10.

When the trigger fires, this ADR is promoted to `accepted` status with full context / decision / alternatives / consequences sections, and the Y-band table in `docs/long-horizon-roadmap.md` §1 is updated to "**closed** (commit `<hash>`, YYYY-MM-DD)".

### Related

- `docs/long-horizon-roadmap.md` §1 — full direction + trigger conditions + selection criteria
- TASK-228 — scale-up plan that gates on this ADR's closure for the Phase 11+ band


---

## ADR-062 - PQ-VRF Migration *(reserved)*

**Status**: Reserved 2026-05-06; trigger conditions not yet met.
**Authority:** `docs/long-horizon-roadmap.md` §2.
**Y-band:** Y3-Y5 (2029-2031), gated on IETF/NIST PQ-VRF standardisation + ≥1 audited Rust impl + ≤2 KB pk size + ≤5 % round-budget verify cost.

### Reservation rationale

ADR-053 §T1.4 fixes genesis randomness as `RANDAO + ML-DSA-65 signature commit-reveal`. A real PQ-VRF (single-round, publicly verifiable, no commit-reveal latency) is the right primitive but no audited PQ-VRF is standardised as of 2026-05. Reserving the closure ADR ID for stable cross-reference; the new spec slot SPEC-VRF-001 is reserved alongside.

### Related

- ADR-053 §T1.4 (current RANDAO+sig placeholder)
- `docs/long-horizon-roadmap.md` §2 — full direction
- SPEC-VRF-001 (reserved)


---

## ADR-063 - NIST On-Ramp 3rd Algorithm *(reserved)*

**Status**: Reserved 2026-05-06; trigger conditions not yet met.
**Authority:** `docs/long-horizon-roadmap.md` §3.
**Y-band:** Y3-Y4 (2029-2030), gated on NIST on-ramp Round-2 finalised standard + production-ready Rust binding + benchmarks within per-tx budget.

### Reservation rationale

Adds a 3rd algorithm (foundational diversity beyond ML-DSA + SLH-DSA — preferred non-lattice / non-hash). Watch-list: MAYO (multivariate), CROSS (code-based), FAEST (symmetric), SQIsign (isogeny — not pre-final per Castryck-Decru lessons). AlgId range `0x0011..0x0017` is reserved at the registry level alongside this ADR slot.

### Related

- ADR-043 / ADR-044 (existing 2-algorithm Algorithm Registry + TLV envelope)
- `docs/long-horizon-roadmap.md` §3 — selection criteria table
- TASK-226 / ADR-067 — separate FN-DSA slot (FIPS track, not on-ramp)


---

## ADR-064 — withdrawn from the public record

Token-economics reserve. This decision is kept in the private repository; nothing in it is in force on a public network (its coins are test coins with no value, and the validator set is operator-run).

## ADR-065 — withdrawn from the public record

Token-economics reserve (validator-set economics). This decision is kept in the private repository; nothing in it is in force on a public network (its coins are test coins with no value, and the validator set is operator-run).

## ADR-066 — withdrawn from the public record

Token-economics reserve. This decision is kept in the private repository; nothing in it is in force on a public network (its coins are test coins with no value, and the validator set is operator-run).

## ADR-067 - FN-DSA Evaluation Post-FIPS-206-Final + AlgId 0x0010 Reservation

**Status**: Accepted 2026-05-06 (reservation + criteria); spike + benchmark deferred to Q4 2027 (FIPS 206 finalisation gate).
**Depends on:** ADR-043 (second PQ algorithm landing — SLH-DSA-SHAKE-192s), ADR-044 (TLV envelope + Algorithm Registry — the wiring FN-DSA rides), ADR-053 §T1.5 (genesis algorithm registry), ADR-063 (NIST on-ramp 3rd algorithm — separate track; this ADR is the FIPS-track parallel).
**Governs:** the reservation of AlgId `0x0010` for FN-DSA-padded-512 ahead of FIPS 206 finalisation, the inclusion criteria for promoting `0x0010` to `Active` lifecycle once the spike + benchmark complete in Q4 2027, and the explicit pre-final adoption exclusion driven by the deterministic-FP cross-CPU portability risk.

### Context

Viper Chain currently carries two PQ signature algorithms in the on-chain Algorithm Registry: ML-DSA-65 (genesis default, AlgId `0x0001`) per ADR-043 and SLH-DSA-SHAKE-192s (Phase 8 M3 closure, AlgId `0x0021`) per ADR-043 + commit `c4e3c73`. Both are large by traditional-cryptography standards: ML-DSA-65 sigs are ~3.3 KB, SLH-DSA-SHAKE-192s sigs are ~16 KB. The signature footprint is a load-bearing constraint at scale (KNOWN-ISSUES R-10) and TASK-228 §3 (committee 1024+) gates on STARK aggregation maturity precisely because the per-block sig footprint is otherwise unsustainable.

FN-DSA-padded-512 (the FIPS 206 candidate, derived from Falcon) is bandwidth-optimised relative to ML-DSA: signatures are ~666 B and public keys are ~897 B at the FIPS L1 security level. Roughly 5× smaller than ML-DSA-65 sigs, 3-5× smaller than ML-DSA-65 public keys. For high-frequency transaction classes (token transfers, retail-class ops) this is a meaningful per-tx storage win.

But FN-DSA carries a Falcon-inherited risk class: Falcon signing relies on FFT operations that depend on exact floating-point arithmetic (specifically, Tonelli-Shanks-style operations in the signing inner loop). Cross-CPU-architecture FP determinism is *not* portable — x86, ARM, and RISC-V differ in subnormal handling, rounding mode default, and FMA fusion. A signature produced on one architecture and verified on another can fail to verify even when the implementations are textbook-correct, because the signing trajectory diverges at the FP level.

For a chain with heterogeneous validator hardware (the cohort under TASK-185 already mixes x86 and ARM operators), this means pre-FIPS adoption could ship signatures that some validators reject as malformed — a chain-halt class bug. FIPS 206 finalisation is expected to pin the determinism contract (likely mandating IEEE-754 strict mode + specific FP intrinsic sequences); pre-final, the contract is not stable.

### Decision

#### D1. Reserve AlgId 0x0010 *now* via governance proposal

The Algorithm Registry's `0x0010..0x001F` range is reserved for FN-DSA family additions per ADR-053 §T1.5 (genesis algorithm-registry seed). This ADR commits to a specific governance proposal:

```text
ProposalEffect::ReserveAlgId {
  alg_id: 0x0010,
  alg_name: "FN-DSA-padded-512",
  initial_lifecycle: Reserved,
  spec_ref: "FIPS 206 (draft)",
  output_size_bytes: 666,
  pk_size_bytes: 897,
}
```

Reserving in `Reserved` lifecycle (not `Active`, not `Discouraged`) means:
- Validators cannot register a `consensus_alg_id = 0x0010` key (mempool admission rejects).
- Transactions cannot include `sig_alg_id = 0x0010` envelopes (the TLV envelope decoder rejects unknown lifecycles per ADR-044).
- The slot is owned by the chain's governance — any future un-reserved use of `0x0010` would conflict and is rejected at registry-merge time.

Reserving now is low-cost: one governance proposal, no code change, no schema bump (ADR-053 §T1.5 already pre-allocated the range). The benefit is locking the slot identifier so all forward references (SDK, CLI, audit reports) use the same number when FN-DSA promotes to `Active` in Q4 2027.

#### D2. Pre-final adoption is excluded by policy

This ADR commits Viper Chain to *not* promote `0x0010` from `Reserved` to any active lifecycle until FIPS 206 finalisation. Specifically:

- `Reserved` → `Active` only after a NIST-final FIPS 206 publication;
- `Reserved` → `Discouraged` is permitted (e.g. if NIST withdraws FN-DSA from the standard track);
- `Reserved` → `Banned` is permitted (e.g. if a pre-final cryptanalytic break makes the algorithm unsafe);
- `Reserved` → `Active` skipping the post-FIPS-final gate is **explicitly forbidden** by this ADR.

The exclusion is a chain-level policy commitment, not a cryptographic invariant. Governance can in principle override an ADR; this ADR is the formal record that doing so before FIPS 206 finalisation contradicts the project's audit-readiness discipline.

#### D3. Inclusion criteria for the post-FIPS-final spike + benchmark

When FIPS 206 finalises (current NIST timeline projects Q4 2026 → Q4 2027 — the spike fires when the standard publishes, not on a fixed date), the spike must demonstrate the following before `0x0010` promotes to `Active`:

| Criterion | Threshold | Rationale |
|-----------|-----------|-----------|
| FIPS 206 final standard published | hard gate | the deterministic-FP contract must be pinned upstream |
| ≥ 1 audited Rust implementation | hard gate | matches ADR-043 / ADR-044 expectation for any Active-lifecycle algorithm |
| Sigverify cost ≤ 2× ML-DSA-65 verify on reference HW | soft gate | exceeding this means the per-tx fee class would need a separate `sigverify_fee_v_X` parameter, which is a P-COMPAT-001 §2(c) parameter-update — feasible but adds scope |
| Cross-CPU-arch interop verified | hard gate | sign on x86, verify on ARM, sign on ARM, verify on x86 — both directions must succeed on a 1k-vector test corpus. If any vector fails, the determinism contract is not strict enough and FN-DSA stays Reserved |
| Public key size ≤ 1.5 KB | soft gate | validator-record budget — current ML-DSA-65 pk at 1.95 KB sets the precedent ceiling; FN-DSA at 0.9 KB is well inside |
| Signature size ≤ 1 KB | soft gate | bandwidth-optimisation commitment — exceeding 1 KB defeats the purpose of selecting FN-DSA over ML-DSA |

Soft gates can be missed with documented justification + governance vote; hard gates are non-negotiable.

#### D4. The deterministic-FP risk in detail

Falcon (and by inheritance FN-DSA-padded-512 at the inner-loop level) signs by sampling discrete-Gaussian-distributed lattice vectors, which involves exact-arithmetic FFT-style computations over `F_q` for `q = 12289`. The reference implementation uses 64-bit floating-point as the high-precision arithmetic vehicle, with explicit rounding mode + subnormal handling.

The portability risk surfaces in three places:

1. **Subnormal handling.** x86 and ARM differ on flush-to-zero for subnormals. A signing operation that produces a subnormal intermediate may take a different rounding path between architectures, yielding a different signature for the same key + message.
2. **FMA fusion.** `a * b + c` may compile to a fused `vfmadd` on x86-AVX2 / ARM NEON or to discrete `mul + add` on RISC-V. The two paths differ in the last-bit precision, which cascades through the FFT.
3. **Default rounding mode.** Some embedded ARM cores default to round-to-nearest-even but have alternate modes that switch the cascade behaviour — a chain-halt vector if a validator misconfigures its CPU.

The **mitigation** baked into FIPS 206 (per current draft) is mandating IEEE-754 strict mode + specific FP intrinsic sequences. The spike under D3 must verify the mitigation is sufficient on x86 + ARM + RISC-V (the three architectures the cohort plausibly mixes); failure to verify across all three is grounds for keeping FN-DSA in `Reserved` indefinitely.

The **alternative cryptographic mitigation** (post-FIPS-final) is the recently-explored "exact-integer" Falcon variants that replace FFT with NTT — these eliminate the FP path entirely. If the FIPS 206 standard mandates the integer variant, the cross-arch risk evaporates; if it leaves the FP path as the reference, the spike's cross-arch test is the gate.

#### D5. The Q4 2027 spike is operator-paced, not calendar-paced

The "Q4 2027" target is a NIST-timeline placeholder, not a Viper commitment. The spike fires when:
- FIPS 206 publishes (standard available + reviewed by ≥ 1 external auditor outside NIST), AND
- An audited Rust implementation exists (the project monitors `pq-rust` ecosystem + the `fn-dsa-rs` crate-name reservation).

If NIST slips the FIPS 206 publication to Q1 2028, the spike slips with it. ADR-067's reservation under D1 is the Y1 commitment; the Y4-Y6 promotion is upstream-paced. `docs/phase-9-followup-plan.md` (TASK-226 detail) tracks the trigger conditions.

### Alternatives considered

- **Reserve AlgId 0x0010 only when FN-DSA finalises.** Rejected. Reserving now costs one governance proposal; reserving later means every forward reference (SDK, CLI, RUNBOOK) uses a placeholder name until the slot lands, creating doc drift.
- **Pre-final adoption with operator-side opt-in flag.** Rejected. The FP determinism risk is not opt-in-able; one validator on an under-spec'd CPU can fork the chain regardless of every other operator's flag.
- **Skip FN-DSA entirely; rely on ADR-063 NIST on-ramp 3rd algorithm.** Considered. The on-ramp candidates (MAYO / CROSS / FAEST / SQIsign) are tracked separately under ADR-063 — they are *foundational diversity* (non-lattice / non-hash), where FN-DSA is *bandwidth-optimisation* (lattice family). The two slots cover orthogonal needs; both are kept.
- **Adopt the Falcon-1024 variant directly (not FN-DSA-padded-512).** Rejected. Falcon-1024 has the same FP determinism risk + is unstandardised. FN-DSA-padded-512 is the FIPS-tracked descendant; adoption gates on the FIPS publication.
- **Use exact-integer Falcon (NTT-based) directly.** Considered, premature. The integer variant is research-stage as of 2026-05; FIPS 206 may or may not standardise it. Wait for the standard to pin the choice.

### Consequences

**For the Algorithm Registry.** AlgId `0x0010` becomes non-assignable until FIPS 206 finalises. The genesis algorithm-registry seed (ADR-053 §T1.5) is unchanged; this ADR is the operational commitment that the slot stays Reserved through Q4 2027 minimum.

**For SDK + CLI doc references.** All forward references to FN-DSA in user-facing material can use the canonical AlgId number `0x0010` from this ADR forward. Audit reports that mention FN-DSA cite this ADR.

**For the spike workstream.** TASK-226 detail in `docs/phase-9-followup-plan.md` is the operator-side artifact; the spike fires when triggers met and produces `reports/fn-dsa-spike-<UTC>.md` plus the governance promotion proposal.

**For cross-CPU-arch operators.** Cohort guidance under `docs/validator-onboarding.md` will (post-spike) include the cross-arch test vectors — every operator runs them at deployment time before joining the active set. Failure to pass = stay on ML-DSA-65 / SLH-DSA-SHAKE-192s, do not register an FN-DSA key.

**For ADR-063 (NIST on-ramp).** Orthogonal — that slot covers foundational diversity (non-lattice). FN-DSA addition does not satisfy ADR-063's selection criteria (still lattice family); the two ADRs live in parallel.

**For P-COMPAT-001 lens.** Non-engaged at reservation time (governance-mutable parameter, no schema bump). Engaged at promotion time — adding FN-DSA verify dispatch is a schema-touching change to `pqc-crypto::verify`; activation height + dual-path decoder + cold-sync replay test required at promotion.

### Tracking task

- TASK-226 — this ADR + the deferred Q4 2027 spike. Commit will be appended on land.
- ADR-063 — parallel NIST on-ramp track (separate workstream, foundational diversity)
- ADR-053 §T1.5 — genesis algorithm-registry seed (the schema this ADR rides on)

### Related

- ADR-043 (second PQ algorithm — the wiring precedent FN-DSA inherits)
- ADR-044 (TLV envelope + Algorithm Registry — the on-chain governance vehicle)
- ADR-053 §T1.5 (genesis algorithm-registry seed including the `0x0010..0x001F` reservation range)
- ADR-063 (NIST on-ramp 3rd algorithm — orthogonal track)
- KNOWN-ISSUES R-10 (PQ signature footprint cost — FN-DSA's bandwidth-optimisation contributes to mitigation)
- `docs/long-horizon-roadmap.md` §3 (NIST on-ramp context — this ADR is the FIPS-track sibling)
- `docs/phase-9-followup-plan.md` (TASK-226 detail + trigger conditions for the deferred spike)
- `crates/pqc-crypto/src/alg.rs` (`AlgId` enum where `0x0010` is reserved)


---


## ADR-068 - The Verification Path Must Not Link The Node Core (pqc-light-client, pqc-keystore)

**Status**: Accepted 2026-08-24.
**Depends on:** ADR-053 (`SPEC-LIGHT-CLIENT-001` sync-committee scaffolding), SPEC-WALLET-001 (keystore format).
**Governs:** which crates an external verifier or an operator-side tool may depend on, and the rule that keeps that set free of consensus/state/p2p/node code.

### Context

The public-release preparation (2026-08-24) classifies the workspace into a permissively licensed *verification path* (`pqc-crypto`, `pqc-types`, `pqc-tx`, `pqc-tsa`, specs, SDKs) and a source-available *node core* (`pqc-consensus`, `pqc-state`, `pqc-mempool`, `pqc-p2p`, `pqc-hsm`, `pqcd`). The promise behind the verification path is the one the project sells: a 2046 verifier of a 2026 attestation must be buildable without the node. Two facts in the tree contradicted it:

1. The light client (`SPEC-LIGHT-CLIENT-001`: sync-committee selection, compact headers, attestation encode/decode) was a module *inside* `pqc-consensus`. Anyone wanting the verifier had to depend on the whole BFT engine — and inherit its licence.
2. `viper-archival-sidecar` needed exactly one type from the node, `pqcd::wallet::Keystore` (3 call sites), and paid for it by linking `pqcd` in full, including the `token_economics` feature forward.

`cargo metadata` confirmed the rest of the path was already clean: `pqc-crypto` has no internal dependency, `pqc-types` depends on `pqc-crypto`, `pqc-tx` on both.

### Decision

- **D1.** The light client becomes its own crate, `crates/pqc-light-client`, depending on `pqc-crypto` only. `pqc-consensus` re-exports it (`pub use pqc_light_client as light_client;`) so every existing `pqc_consensus::light_client::…` path keeps resolving; `pqcd` and `pqc-p2p` are unchanged.
- **D2.** The wallet keystore becomes `crates/pqc-keystore`, depending on `pqc-crypto`, `pqc-types`, `pqc-tx`. `pqcd` re-exports it as `pqcd::wallet`; `viper-archival-sidecar` depends on `pqc-keystore` directly and no longer on `pqcd`. The sidecar's `token_economics` feature no longer forwards to `pqcd`.
- **D3. Boundary rule.** No crate in the set {`pqc-crypto`, `pqc-types`, `pqc-tx`, `pqc-tsa`, `pqc-light-client`, `pqc-keystore`} may depend, directly or transitively, on {`pqc-consensus`, `pqc-state`, `pqc-mempool`, `pqc-p2p`, `pqc-hsm`, `pqcd`, `viper-archival-sidecar`, `viper-notary`}. A licence-boundary check over `cargo metadata` enforces this in CI (public-release Phase 7); until then the rule is this ADR.

### Consequences

- Verified 2026-08-24: `cargo check --workspace --all-targets` clean; `cargo test -p pqc-light-client` 11/11, `cargo test -p pqc-keystore` 7/7; internal dependency sets exactly as stated in D1/D2.
- Operator-facing behaviour: none. No `NodeConfig` field, endpoint, env var or systemd unit changed → no Ansible/chart update needed.
- Wire/state: none. Encodings and hashing domains are untouched (module moved, code unchanged).
- Alternatives rejected: (a) relaxing the licence of `pqc-consensus` to cover the verifier — wrong direction, it would give away the consensus engine to fix a packaging defect; (b) duplicating `Keystore` inside the sidecar — two copies of an audited crypto path.

## ADR-069 - Node Roles Live In The Binary (validator / sentry / full / rpc / archive / bootnode)
**Status**: Accepted 2026-08-24.
**Depends on:** ADR-041 (libp2p network roles), TASK-233 (`pqcd ceremony`), ADR-068 (public-release crate boundary).
**Governs:** the `devnet.role` vocabulary of `node.json`, what each role is allowed and required to do, and how the Helm chart and the ceremony map onto it.

### Context
The Helm chart has modelled six roles since 0.2.0 (`validator`, `sentry`, `full`, `rpc`, `archive`, `bootnode`): one StatefulSet each, with its own network policy, storage and service profile. The binary knew three (`single_node`, `producer`, `follower`), so the ceremony translated by hand — `validator → producer`, `sentry → follower`, `full → follower` — and the chart's `VIPER_ROLE` environment variable was never read. The binary could not tell a sentry from an archive node: the snapshot-prune guard protected only validators, an archive node was "a follower with a sidecar", the API exposure defaults were the same for a validator and an RPC node, and `configs/` still described a devnet vocabulary the chart does not use. On the `viper-lab-1` deployment this showed up as three followers stuck at height 0: their bootstrap multiaddr was baked into `node.json` by a ceremony run under another release name, and nothing in the binary or the chart could notice.

### Decision
1. `devnet.role` becomes `NodeRole` with the chart's vocabulary plus `single_node`: `validator`, `sentry`, `full`, `rpc`, `archive`, `bootnode`, `single_node`. `producer` and `follower` remain accepted as serde aliases of `validator` and `full` so every existing `node.json` still loads; the ceremony, the examples and the docs emit only the new names.
2. Behaviour is derived from predicates on the enum, not from `matches!` at call sites:
   - `is_validator()` — `validator`, `single_node`: runs the consensus loop, needs signing material and a static validator set (unless `single_node`).
   - `keeps_full_history()` — `validator`, `single_node`, `archive`: `snapshot-prune` refuses without `--force`. Archive nodes are now protected by the binary, not only by an Ansible variable.
   - `p2p_role()` — `validator`/`single_node` → libp2p `Validator` (listens on `validator_listen`); `sentry` → `ValidatorFullnode` (`vfn_listen`); `full`, `rpc`, `archive`, `bootnode` → `PublicFullnode` (`public_listen`).
   - `serves_public_tx_submission()` default — false for `validator`, `bootnode`, `single_node`; true otherwise. A validator configured with `api.public_tx_submission = true`, or a bootnode with a wildcard API bind, is reported by the startup config lint.
3. `VIPER_NODE_ID` overrides `node_id` when `devnet-serve` loads its config. The chart sets it from the pod name (downward API), so two replicas of the same role no longer share one libp2p/KEM identity. `node_id` is not a consensus identity (validators are identified by address); it only seeds the transport identities and the logs.
4. The ceremony emits one `node.json` per chart role (six), with the role-correct libp2p listen field and bootstrap topology: sentries dial the validator; full, rpc, archive and bootnode dial the sentries. It records `_release_name` and `_namespace` in the values file, and the chart refuses to render when they differ from `.Release.Name` / `.Release.Namespace` — the exact mistake behind the `viper-lab-1` cold-start.
5. `configs/roles/<role>.json` are the reference examples for each role; `configs/single-node.json` stays the local quick-start.

### Consequences
- One vocabulary end to end: `node.json`, `pqcd ceremony`, the chart, the docs. The chart's `VIPER_ROLE` becomes informational.
- Old configs keep working (aliases); the alias names are deprecated and will be removed at the first public minor release after `viper-testnet-2` genesis.
- Rendering `node.json` inside the chart from structured values (so the release name is never baked in) is the natural next step and is tracked as TASK-242; this ADR only makes the mismatch impossible to miss.
- The validator on `viper-lab-1` is OOM-killed periodically (1 GiB limit, RSS growing with height): unrelated to roles, tracked as TASK-241.
- The Ansible path (`viper_role` in inventories, `when: viper_role == 'producer'` in playbooks) still speaks the old vocabulary; its `node.json` keeps loading through the aliases. Moving it to the new names is TASK-243, together with the scripts and docs that describe the local devnet as producer/followers (Phase 6 rewrite).

## ADR-070 - Three Licences, Chosen By What A File Is For
**Status**: Accepted 2026-08-24.
**Depends on:** ADR-068 (verification path does not link the node core), the private release plan (the approved PP / PB / PRIV classification).
**Governs:** which licence applies to which path, the Business Source License parameters, and how the mapping is kept true.

### Context
The repository had no LICENSE file; `[workspace.package].license = "Apache-2.0"` was the only statement, and it covered the node, the notary product and the vendored libp2p patches alike. The public release splits the tree by purpose: what an external party needs to *verify* the chain must be usable without asking (Apache-2.0); the node that *produces* the chain is the part with commercial value and gets a source-available licence that converts to open source on a schedule (BUSL-1.1); the specifications are prose meant to be quoted and reused (CC BY 4.0); the notary product stays private. Vendored code keeps the licence it came with.

### Decision
1. **Apache-2.0**: `pqc-crypto`, `pqc-types`, `pqc-tx`, `pqc-tsa`, `pqc-light-client`, `pqc-keystore`, `sdk/*`, `tests/acvp`. The boundary is ADR-068's: nothing here may depend on a BUSL crate.
2. **BUSL-1.1**: `pqc-consensus`, `pqc-state`, `pqc-mempool`, `pqc-p2p`, `pqc-hsm`, `pqcd`, `viper-archival-sidecar`, `fuzz/`, `charts/`, `deploy/`, `docker/`, `scripts/`, build files. Parameters: Licensor Alberto Galassi; Additional Use Grant = production use to operate nodes of a Viper PQ Chain network whose genesis the Licensor publishes, and to build interoperating software — not to offer the work as a hosted/managed service, not to run another network; Change Date = four years from each version's first public release (2030-09-30 for the first); Change License = Apache-2.0.
3. **CC BY 4.0**: `specs/`, `docs/`, `WHITEPAPER.md` and the root documents.
4. **Proprietary** (`LicenseRef-Proprietary`): `notary/`, private repository only.
5. **Vendored** (`vendor/`): upstream licences reproduced next to the code (MIT for the libp2p patches, Apache-2.0 OR MIT for slh-dsa), attributed in `NOTICE`; the sources are not touched.
6. Mechanics: every Rust source outside `vendor/` starts with `// SPDX-License-Identifier: <id>`; every crate declares `license` in `Cargo.toml`; `REUSE.toml` covers files without a header; `LICENSES/` holds the verbatim texts (BUSL with its parameters filled in); `LICENSE.md` is the human map. `scripts/check-licenses.sh` fails when any of these drift and joins the CI gate in Phase 7.

### Consequences
- The verification path is unencumbered: wallets, explorers and auditors can depend on it under Apache-2.0 without touching BUSL code.
- BUSL-1.1 is not an OSI licence; the repository must not describe the node as "open source" until the Change Date. The Additional Use Grant is what lets anyone run a validator, sentry or full node in production today.
- The BUSL parameters are a business decision recorded here; changing them for a later version is a new ADR, and cannot retroactively change versions already released.
- Contributions follow the licence of the file they touch (CONTRIBUTING.md, Phase 6).

## ADR-071 - One Private Repository, One Exported Public Repository, CI On GitHub
**Status**: Accepted 2026-08-24.
**Depends on:** ADR-068, ADR-069, ADR-070; the private release plan for the classification.
**Governs:** how the public repository is produced from the private one, what must never cross, and where the continuous integration and the release artefacts live.

### Context
The private repository holds everything: the chain, the notary product, the deployment topology with its hosts, the reports, the business material and four months of history whose commit trailers and vendored `node_modules` are not fit for publication. The public repository must be clean on day one, must never leak a host or a credential, and must run its own CI without depending on the private infrastructure.

### Decision
1. **The private repository stays canonical.** The public repository `v1p3r4llbl4ck-86/viper-pq-chain` is an *export*, not a fork: `release/export-public.sh` takes `HEAD`, removes every path in `release/EXCLUDE.txt` (notary, internal docs and plans, reports, host-specific playbooks and scripts, the release tooling itself, the GitLab CI), drops the notary from the workspace, writes a public CHANGELOG (first public release plus the release-preparation section) and a public TASKS (open items), regenerates the lockfile, and creates a fresh repository with a single commit authored by Alberto Galassi.
2. **The export refuses to produce a tree that carries** a real IP address, one of the author's host names, the private repository's URLs or names, a private path, or any attribution to development tooling (`release/verify-public.py`), and it re-runs the licence and link guards, `cargo metadata`, `helm lint` and gitleaks on the exported tree. A failure is fixed at the source, never in the export.
3. **CI on GitHub Actions**, on GitHub-hosted runners (free for a public repository): fmt, clippy `-D warnings`, licence and link guards, `cargo deny`, the full test suite with all features and one test thread, `pqc-hsm` against SoftHSM, chart lint plus the render guard. Revised 2026-11-16: GitHub-hosted runners only, fixed in the workflows; no self-hosted runner is reachable from the public repository.
4. **Releases are tags.** `vX.Y.Z` builds the public-chain binaries (`--no-default-features --features hybrid-kem-tls`: no token economics, hybrid post-quantum TLS on) for Linux x86_64, pushes `pqcd` and `viper-archival-sidecar` images to `ghcr.io` signed with cosign (keyless), attaches a CycloneDX SBOM and checksums, and opens the GitHub Release.
5. The chart ships with the notary **off**; the genesis artefact of `viper-testnet-2` is published under `genesis/` at the ceremony.

### Consequences
- Public history is linear and starts at the first public release; later changes are exported on top of the public `main`, never force-pushed.
- Anything the verifier flags is a real leak candidate; the exclusion list grows, the source is corrected, the export is re-run.
- The GitLab pipeline keeps serving the private repository; the two CIs run the same gates (`make ci`).

## ADR-072 - Operator Services Are Funded At Genesis; Fees Stay On A Tokenless Network

**Date:** 2026-08-25 · **Status:** Accepted · **Closes:** TASK-249

### Context

`viper-testnet-1` was retired on its first day: the notary's service account could not
exist. Every transaction settles its fee from the sender's balance (`pqc-tx` validation step
14, `pqc-state::settle_sender`) even when the `token_economics` feature is off, while after
genesis nothing can fund an account — `TokenTransfer` is compiled out of the release binaries
and `vault_create` opens accounts with a zero balance. The only funded accounts are those in
`genesis_accounts`, which the ceremony filled with validators alone.

Two ways out were on the table: change the protocol (a fee-free lane, or fee settlement
skipped, when token economics are off), or fund operator services at genesis.

### Decision

1. **Fees stay as they are.** Charging every sender from a balance is the anti-spam floor
   of the network and part of the consensus rules; removing it for the "tokenless" case would
   change state-transition semantics for every node and re-open the flood surface with no
   replacement. The tokenless posture means *no public token* (no transfers, no market), not
   *no fees*.
2. **Operator services are genesis accounts.** `pqcd ceremony --service-account <label>:<pk>`
   (repeatable) funds them at height 0 with `--genesis-balance` and the key rights
   VAULT | ATTESTATION | KEY_MGMT — never GOVERNANCE. `viper-testnet-2` was born with the
   notary and an operator account; the values file records label → address under
   `_service_accounts`, and the notary takes its address through `NOTARY_ADDRESS_HEX`.
3. **Adding a service later means a new network.** Until a funded creation path exists, an
   operator who needs another funded account after genesis re-runs the ceremony. The operator
   account created on `viper-testnet-2` is the reserve for that case: it can open vaults
   (`vault_create`) for future services, which then need no balance only if their transactions
   are fee-exempt — which today none are.

### Consequences

- `docs/operators/GENESIS.md` tells operators to pass `--service-account` at the ceremony.
- A fee-free lane (or a funded `vault_create`) stays an open protocol question; if it is ever
  wanted it gets its own ADR and a hard fork, not a patch.
- The public networks keep the fee parameters of genesis; `base_fee` is not a knob to reach
  zero.

## ADR-073 - The Public Test Network Runs With Test Coins; A Keyless Account Can Be Claimed

**Date:** 2026-11-28 · **Status:** Accepted · **Supersedes in part:** ADR-072 (for the public test network)

### Context

`viper-testnet-1` to `-4` ran tokenless: the release binaries were built with
`--no-default-features`, so transfers, the storage fund and economic slashing were compiled
out and the only funded accounts were those written at genesis (ADR-072). That kept the
network honest about what it was, and it also meant that nobody outside the operator could
exercise the transaction path: no way to obtain a balance, so no way to sign anything that
pays a fee. A test network whose protocols cannot be tested by its users tests little.

Switching the feature on exposed a second problem. A `token_transfer` to an address that is
not in state creates it implicitly with an empty KeySet; the code comment says "cannot sign
until key_add or vault_create". `key_add` needs a signature the account cannot produce, and
`vault_create` rejected any address already in state (`AccountExists`). Coins sent to someone
who had not yet opened an account were stranded for good.

### Decision

1. **The public test network is built with the default feature set** (`token_economics` on):
   `RELEASE_FEATURES = --features hybrid-kem-tls`. `viper-testnet-5` (release v0.3.0) is the
   first such network. Its coins are **test coins**: no value, not for sale, handed out free
   by a faucet, wiped at every reset. The feature set stays consensus-relevant: every node of
   one network must be built with the same one, and the release image is the release binary.
   The tokenless build remains a supported build for private or research deployments.
2. **A faucet is part of the node binary** (`pqcd faucet-serve`): one genesis-funded service
   account (`pqcd ceremony --service-account <label>:<pk>[:<balance>]`) opens the caller's
   account and sends it a fixed amount, one request per address and per client address per
   cooldown, served one at a time (an account has one nonce).
3. **`vault_create` claims a pristine keyless account.** When the address derived from
   `(chain_id, alg_id, pk)` already exists with no keys, nonce 0, no policy, the EOA template
   and no auth data, the key is installed on it and the balance is kept. Anything else at that
   address still fails with `AccountExists`.

### Why the claim is safe

The address commits to the public key: only the key an address was derived from can ever be
installed there, whoever pays for the transaction. The claim adds no power `vault_create` did
not already have — any funded account could always open the account of any public key it knew,
choosing the key's permissions; that remains true and is a property to revisit before any
network that carries value (see Consequences).

### Consequences

- State transition change: a network must not mix nodes from before and after v0.3.0. It lands
  with a new chain id, like every consensus-relevant change so far.
- `vault_create` still lets a third party choose `allowed_tx_types` for a key that is not
  theirs. On a test network this is a nuisance at worst; a self-signed proof of possession in
  the payload would close it and is the open item of this ADR.
- The faucet's limits are per address and per client address, in memory. They bound
  generosity, not abuse by someone with many addresses: the coins are worthless by design and
  the faucet account is large.
- Public wording changes from "no token" to "test coins, no value": README, WHITEPAPER §13,
  the onboarding guide, the join script and the release notes say so in the same words.

---

## ADR-074 - Long-Lived Attestations Carry Two Post-Quantum Signatures And A 384-Bit Fingerprint

**Date:** 2026-11-29 · **Status:** Accepted · **Closes when shipped:** KNOWN-ISSUES R-18, R-19, R-20

### Context

Every signed object on the chain carries one ML-DSA signature. NIST (FIPS 204), CNSA 2.0 and
ETSI TS 119 312 V2.1.1 accept that. BSI TR-02102-1 (2026-01) and ANSSI recommend ML-DSA only
together with a second signature, because the scheme is young: if a flaw is found, the second
signature keeps the evidence standing. Both make one exception, hash-based signatures
(SLH-DSA, XMSS, LMS), which may stand alone.

Three gaps were confirmed on the code on 2026-11-29:

1. no second signature anywhere (R-19);
2. ML-DSA signing uses the deterministic variant of FIPS 204, not the hedged one (R-18);
3. `attestation_create` fixes `content_hash` at 32 bytes and the RFC 3161 encoder spoke
   SHA-256 only (R-20), while ETSI asks for at least 192-bit classical security, i.e. a
   384-bit digest, for evidence meant to hold for more than twenty years.

The objects this matters for are the ones offered as long-lived evidence: notarized documents,
`viper-ricordi-1` records, provenance records. A vote or a block is checked within seconds and
the chain's history is already covered in the long run by SLH-DSA-signed checkpoints (the
archival overlay, ADR-045).

### Decision

1. **A new transaction type, `attestation_create_lt` (`0x0103`), is the long-lived profile.**
   It records what `attestation_create` records, with two differences:
   - the fingerprint is 48 or 64 bytes and names its algorithm (`fingerprint_alg`: SHA3-384,
     SHA-384, SHA3-512, SHA-512). The chain does not see the document and checks the length
     only, as it always has;
   - the payload carries a **co-signature**: an SLH-DSA signature (SHAKE-192s or SHAKE-256s,
     the set ADR-045 already admits for archival) by a key of the **same account**, over a
     domain-separated preimage that binds the fork, the sender, the nonce and every other
     payload field.
   The envelope signature must be ML-DSA-65 or ML-DSA-87 (Category 3 or higher; ML-DSA-44 is
   refused for this type). The transaction is valid only if **both** signatures verify. The
   record stores both, so a verifier decades later needs nothing but the record and the two
   public keys.
2. **The pair is lattice plus hash, with no classical algorithm.** Both schemes are already in
   the algorithm registry and in the binary; nothing that NIST IR 8547 deprecates after 2030
   enters a long-lived record. A composite profile with a classical signature (the hybrid of
   ETSI TS 119 312 §6.4.1) can be added later under its own `alg_id` if a trust service
   provider needs it in that form.
3. **The envelope does not change.** The second signature travels inside the payload, so every
   existing transaction and every existing record keeps its encoding. `attestation_create`
   stays as it is, for records that do not need the long-lived profile.
4. **The fee charges both verifications**: the envelope's signature class as today, plus the
   Premium class for the SLH-DSA co-signature.
5. **`pqc-tsa` builds RFC 3161 requests for SHA-384 and SHA-512 imprints.** SHA-2, not SHA-3,
   on that path: time-stamping authorities accept SHA-2 imprints everywhere.
6. **Hedged ML-DSA everywhere.** Wallet, service and consensus signing all use the hedged
   variant; verification is unchanged. The first draft of this ADR kept consensus signing
   deterministic until a test showed that two different signatures over the same vote are
   never mistaken for equivocation. Reading the code settled it before the test did: a
   block's hash does not cover its commit signatures, inbound votes are collected per
   (height, block hash, validator), and equivocation is defined as two different block
   hashes at one height. The multi-node, restart and fault-injection suites run on hedged
   signatures.

### Consequences

- `attestation_create_lt` is a state-transition addition. A node older than the release that
  ships it rejects the first block that contains one. There is no per-type activation height
  in the protocol, so a running network takes it by upgrading every node before the first such
  transaction is sent, or with a new chain id.
- A long-lived attestation is large and deliberately expensive: an SLH-DSA-SHAKE-192s
  signature is 16,224 bytes and its verification is priced about sixty times an ML-DSA one.
  That is acceptable on a record written once and read for decades, and it is the reason the
  profile is not the default.
- An account that wants the profile needs a second key (SLH-DSA) in its KeySet, added with
  `key_add`; the wallet has to learn to hold and use it.
- An evaluator looking for the word "hybrid" in the post-quantum-plus-classical sense will not
  find it. The public wording is "two post-quantum signatures of different families, no
  classical algorithm".
- Not addressed here: the Ed25519 GossipSub envelope (R-14), the single validator, the missing
  external audit, and legal value under eIDAS, which no cryptographic change provides — that
  needs a qualified trust service provider.

---

## ADR-075 - Rules Change At A Block Height; The Network Is Not Reset

**Date:** 2026-12-01 · **Status:** Accepted · Ships with the genesis of `viper-testnet-7`

### Context

Every incompatible change so far was shipped as a new network: a new chain id, a new genesis,
every balance and every attestation gone. Six test networks in three months. A chain whose
purpose is to keep records for decades cannot work that way, and the earlier text that promised
"activation by fork digest" (P-COMPAT-001) was never implemented: nothing in the code could
switch rules at a height.

### Decision

1. **A rules version per height.** A network has an upgrade schedule (`pqc_types::upgrade`):
   version 1 from block 0, then each later version from its activation height. Versions are
   consecutive and heights strictly increasing.
2. **The block says which rules it was built under.** `header_version`, already part of the
   header and of the block hash, is the rules version. Assembly stamps the version the schedule
   gives for that height; block import and proposal voting refuse any other. Votes are over block
   hashes, so a validator cannot sign a block of the wrong version without the hash showing it.
3. **The schedule of a public network is compiled in** (`BUILTIN_SCHEDULES`, keyed by chain id)
   and cannot be changed from configuration. `devnet.upgrades` exists for private and test
   networks. `UPGRADES.md` is the human-readable registry; a test fails when it and the compiled
   schedule differ, so no release can carry an upgrade that is not written there.
4. **A node that does not know a scheduled version stops.** It refuses the first block of the
   version it cannot apply, keeps its state at the last block it understood, and tells the
   operator to install a newer build. It neither follows nor forks off silently.
5. **The fork digest does not change at an upgrade.** It identifies the chain (chain id and
   genesis), and it is the signing domain of every transaction: changing it at a boundary would
   invalidate transactions signed before it and split the peer-to-peer network at the handshake
   instead of at the block. The rules version carries the "which rules" information instead.
   This supersedes the P-COMPAT-001 wording.

### Evidence

- `crates/pqcd/tests/upgrade_boundary.rs`: a producer crosses a boundary, a late joiner replays
  the chain through it, a node without the schedule stops at it.
- `scripts/upgrade-rehearsal.py`, run on 2026-12-01 with two separately built binaries on a
  private network: validator upgraded first, the node left on the old binary stopped at
  boundary − 1 with the error above, was upgraded in place and caught up, a third node synced
  from an empty disk across the boundary; the three state roots were equal.

### Consequences

- An upgrade is a release that (a) contains the new rules behind `rules_version >= N`, (b) adds
  a line to `BUILTIN_SCHEDULES` and to `UPGRADES.md` with an activation height far enough ahead
  for operators to install it. Validators that have not upgraded by that height stop; with fewer
  than a quorum upgraded, the chain halts at the boundary until they do. There is no on-chain
  vote: who decides an upgrade is, today, the author of the release.
- Code that changes behaviour must branch on the rules version of the block being built or
  replayed, and the old branch must stay forever: a node syncing from genesis replays old blocks
  under old rules. The state crate does not see the rules version yet; the first real upgrade
  has to thread it through `apply_*` and the recovery replay.
- The first schedule entry that is not a test has not been written. Until one activates on a
  running network, "the network is never reset" is a mechanism that has been rehearsed, not a
  track record.
- Changes that are not consensus rules do not need this: the idle heartbeat
  (`devnet.idle_block_interval_ms`) and document batches (`specs/document-batch.md`) are node
  policy and client convention respectively.

## ADR-076 - Rules Version 2: Block Time In Nanoseconds, Strictly Increasing

**Date:** 2026-12-01 · **Status:** Accepted · Activates on `viper-testnet-7` at block 2 400 (release v0.8.0; first scheduled at block 12 000 by v0.6.0 and brought forward before the network reached it)

### Context

ADR-053 §T1.1 and the header documentation say `BlockHeader.timestamp` is Unix nanoseconds and
that monotone increase is enforced. The code did neither: proposers wrote Unix seconds and no
node compared a timestamp with anything. Consequences: a proposer could date a block anywhere;
`activate_at_timestamp_ns` in governance compares nanoseconds with a seconds value and would
never fire; two blocks produced in the same second carry the same timestamp. It is also the
first candidate for a real rule change on a network that is not reset (ADR-075): small, checkable,
and it has to be the same on every node from the same block.

### Decision

1. **Rules version 2** (`pqc_types::upgrade`): a header's `timestamp` is Unix nanoseconds
   (not below 2020-01-01, so the unit can be checked) and strictly greater than its parent's.
   Version 1 headers keep whatever they carry; nothing is re-validated below the boundary.
2. **Proposer**: the clock in nanoseconds, pushed one past the parent if the clock is behind it.
   A proposer whose clock stepped back still builds a valid block.
3. **Import and vote**: a block that breaks the rule of its height is not imported and gets no
   precommit. From version 2 a validator also withholds its precommit from a proposal dated more
   than 10 s ahead of its own clock; that is the validator's caution, not a validity rule, so a
   block the others finalise is imported all the same and replay stays deterministic.
4. **Read API**: `timestamp` stays Unix seconds on every block (the unit clients have always
   received); `timestamp_ns` is added, as a string.
5. **Schedule**: `viper-testnet-7` switches at block 12 000, registered in `UPGRADES.md` and
   compiled into `BUILTIN_SCHEDULES` in the same commit. A node on a release before v0.6.0
   follows the chain to block 11 999 and stops with "install a newer pqcd".
   *Amended 2026-12-02 (v0.8.0):* the height is 2 400. The network was at block 1 500, a week
   from 12 000 at its idle pace, and rules version 3 was ready to be tried on it with several
   validators; every node known to the operator could be upgraded within hours. A node left on
   v0.6.x or v0.7.x expects version 2 at block 12 000: it refuses block 2 400 and stops there.
   Moving a scheduled height is possible only while no block has been built at either height.

### Consequences

- The first block of version 2 follows a parent dated in seconds; any nanosecond value is
  greater, so the boundary needs no special case.
- No upper bound on a timestamp is a validity rule: one that depended on the validator's clock
  could not be replayed. A proposer can still date a block in the future; it cannot date it in
  the past of the chain, and with more than one validator it needs the others' precommits.
- The test-only rules version moves to 3 (`test-rules-v3`).
- Tested: `upgrade_boundary` (seconds below the boundary, nanoseconds strictly increasing from
  it, late node replays across it, node without the schedule stops) and
  `scripts/upgrade-rehearsal.py` with the v0.5.1 release binary as the old node.

## ADR-077 - Rules Version 3: Agreement In Two Voting Phases, With Rounds

**Date:** 2026-12-02 · **Status:** Accepted · Activates on `viper-testnet-7` at block 2 500 (release v0.8.0)

### Context

With more than one validator signing with its own key (`distributed_signing`, ADR-051) the
chain was finalised in one phase: the proposer of the height gossiped its block, the others
signed a precommit for it on sight, the proposer collected the signatures and wrote the block.
Three things were missing.

- **No round.** The round was always 0. When a proposal did not gather a quorum the same
  proposer built another block at the same height, and the validators that had signed the
  first one signed the second too. Honest validators signing two blocks at one height is what
  a Byzantine proposer needs to finalise both; with one validator it does not matter, with
  four it is the difference between a network that tolerates a faulty validator and one that
  does not.
- **No liveness without the proposer.** A validator that was down when its turn came stopped
  the chain until it came back.
- **Nobody checked `BlockHeader.proposer`**, and a block's commit signatures could be
  precommits of different rounds (SPEC-CONSENSUS-001 §10.1 allowed it), which proves nothing:
  a third of the validators in round 0 and another third in round 1 are not a quorum of
  either.

### Decision

1. **The algorithm** is Tendermint's (Buchman, Kwon, Milosevic 2018, Algorithm 1): per height,
   rounds of propose → prevote → precommit; a validator that precommits a block is locked on
   it and prevotes nothing else until it sees a quorum of prevotes for another block in a
   later round; a block is decided by a quorum (`2n/3 + 1`) of precommits of one round. It is
   a pure state machine, `pqc_consensus::bft`, tested on its own under hostile message
   schedules. The node gives it a clock, a key and a network (`pqcd::devnet::bft_driver`).
2. **Messages.** Prevote and precommit are the `SignedVote` that already existed, now with
   their real round. A proposal is a new message, `SignedProposal` (`MessageType::Proposal`,
   `0x06`, on the consensus-vote topic): the block without commit signatures, its round, the
   round in which the proposer saw a quorum of prevotes for it if it proposes it again, and
   the proposer's signature over `proposal_preimage`.
3. **Voting for a block.** Before it prevotes a proposal a validator checks the proposer's
   turn and signature, the rules version and timestamp of the header, that the block extends
   its tip, and it **executes** the transactions: the block must produce the state root it
   claims. A proposal that fails gets a nil prevote.
4. **The proposer** of round `r` at height `h` is validator `(h + r) mod n` of the active set
   sorted by address — the rotation of before, extended to rounds.
5. **Timers** (SPEC-CONSENSUS-001 §14): propose 3 s, prevote 1 s, precommit 1 s, each plus
   0.5 s per round already spent on the height.
6. **Rules version 3** — what every node checks on a block, validator or not:
   - its commit signatures are precommits (§8.4 vote preimage) **all of the same round**;
   - `BlockHeader.proposer` is the proposer of that round or of an earlier round of the
     height (a block locked in an early round can be decided in a later one, proposed again by
     another validator; it keeps its builder's address).
   From version 3 commit signatures are precommits on every network, whatever
   `distributed_signing` says; a block on the block topic is final or it is not relayed.
7. **Activation.** Below the activation height the loops of the earlier rules build the
   chain; from it the two-phase loop does, and those stand down. A network with one validator
   keeps its pace: the validator proposes, prevotes, precommits and decides in one pass.
8. **Never signing twice.** Before a proposal or a vote is signed, `(height, round, step,
   block)` and the current lock are written to `bft-signed.json` in the data directory and
   synced; the locked block is kept beside it. A validator restarted in the middle of a
   height re-enters one round above the last it signed in, still locked. A record that does
   not parse stops the validator from voting at all: it is repaired by hand, not guessed.
9. **Pace.** A height starts `block_time_ms` after the tip was seen, and on an idle network
   only when the tip is `idle_block_interval_ms` old, unless a proposal or a vote for the
   height has already arrived. The heartbeat is still not a rule of the chain.
10. **Saying it again.** Gossip carries a message once, to whoever is connected then. A
    validator that joins a height late (restarted, or just caught up) has not seen the votes
    the others cast before it arrived, and without them it cannot reach the step where the
    others would see the quorum it completes: on the lab network two validators and one that
    came back sat at the same tip without ever deciding. So a validator whose height has not
    moved for 5 s publishes again its proposal and its votes of the current round — the same
    statements, signed afresh — and a node relays a vote it has already relayed when it comes
    back after 2 s. Nothing new is signed, so the signing record is not involved.
11. **Catching up on a chain that has stopped.** A node learns it is behind from a block
    ahead of its tip; a chain waiting for that very node produces none. A vote for a height
    more than two past the tip now makes the node ask the relaying peer for the blocks after
    its tip (unverified, rate-limited, moves nothing by itself), and stale-tip recovery asks
    for a batch instead of one block per threshold.
12. **One key per node.** From version 3 a node votes as one validator. A node holding the
    keys of several active validators logs an error and votes with the first.

### Consequences

- Four validators finalise with three: one can be down, or lie, and the chain goes on and
  stays one chain. Three validators still need all three (`2n/3 + 1` of 3 is 3).
- A height whose round-0 proposer is down costs the propose timeout: about 3.5 s more.
- Every validator that decides gossips the final block, each with the precommits it saw:
  several frames per height for the same block hash. Acceptable for the validator counts in
  sight; to be revisited with tens of validators.
- A node on a release before this one cannot decode `MessageType::Proposal`. It stops at the
  activation height anyway (ADR-075); the proposal message is only sent from that height.
- A node that imports a block also drops from its mempool the transactions the block settles
  (it did so only when it had built the block itself).
- Open: a validator can still sign proposals for many rounds of a height it is the proposer
  of in none; receivers keep one proposal per round and listen 64 rounds ahead of their own.
  Evidence of double signing in the new messages is not yet turned into a slashing
  transaction.
- The test-only rules version moves to 4 (`test-rules-v4`).
- Tested: `pqc_consensus::bft` (agreement under 400 random hostile schedules, lock, unlock,
  silent proposer, restart with a lock), `bft_driver` (signing record, pace), and
  `product_workflows`: four validators agree in two phases; one of four stops, the chain
  goes on in later rounds, the validator comes back; two of four stop, the chain stops,
  one comes back behind and the three restart it; idle heartbeat and wake-up under
  version 3. Run on four hosts (`viper-lab-1`, private): the same, with real latency.

---

## ADR-078 - Rules Version 4: Admission Of Validators

**Date:** 2026-12-03 · **Status:** Accepted · Activates on `viper-testnet-7` at block 4 000 (release v0.9.0)

### Context

On 2026-12-03 `viper-testnet-7` took three validators through `ValidatorRegister`. Each was
`Active` in the block after the one that carried its registration — blocks 2 513, 2 679, 2 689 —
and consensus counted it from there. The documents said otherwise: a registered validator is a
`Candidate`, and candidates are activated at epoch boundaries under a churn limit (SPEC-VAL-001,
ADR-042, ADR-053 §T1.5). Reading the code:

1. `apply_validator_register` gave status `Active` whenever the active set had fewer than 24
   members, and `Candidate` only beyond that. No network ever had 24 validators, so the candidate
   queue never held anybody.
2. The only requirement on the bond was `self_bond > 0`. SPEC-VAL-001 §6.1 says a minimum
   self-bond MUST exist and leaves its value open (TBD-VAL-01).
3. The activation of candidates ran in the proposer's engine only. Replay — the path by which every
   other node executes a block — did not mirror it. With a candidate in the queue, the proposer and
   the followers would have computed different states at the next epoch boundary. It never showed
   for the reason in point 1.

Taken together, on a network with a faucet: anybody could register a validator with a bond of 1
and have it counted in the quorum one block later. Voting power is one per validator. A validator
that registers and never votes still raises the quorum, so two such registrations on a network of
four (quorum 3 of 4 becomes 5 of 6, with 4 voting) stop it, at the cost of two faucet requests.
Nobody did.

### Decision

Rules version 4 changes the state transition of `ValidatorRegister` and adds one step to block
execution.

1. **A floor on the bond.** `self_bond` MUST be at least `VALIDATOR_MIN_SELF_BOND` =
   1 000 000 000 000  units, or the transaction fails with `VALIDATOR_BOND_TOO_LOW` and takes
   nothing but its fee. On a test network the number is not an economic statement: it is far above
   what the faucet gives (10 000 000 per request, one request a day per address and per network
   address), so a validator can be registered only by an account that the holder of the coins has
   funded on purpose. Admission stays the operator's decision, as the onboarding guide says; now
   the chain enforces it.
2. **Always a candidate first.** A registration creates the validator with status `Candidate`,
   whatever the size of the active set.
3. **Activation at fixed heights, by a rule replay applies too.** After a block at a height that is
   a multiple of `VALIDATOR_ACTIVATION_PERIOD_BLOCKS` = 60 is executed, candidates become active in
   registration order under the stake-weighted churn limit of ADR-053 §T1.5, with its progress
   guarantee (the first candidate in line always passes). `StateStore::activate_candidates_if_due`
   is called by the engine and by replay with the same height; the rules version it acts under is
   the one in the block's header. With the bonds of today's validators the limit lets one candidate
   in per activation height.
4. **What does not change.** Validators active before the boundary stay active with the bonds they
   have; version 4 does not look back. Voting power stays one per validator. The engine's old
   epoch-boundary call is kept for blocks up to version 3, where it did nothing observable, so that
   those blocks replay as they were built.

### Consequences

- A new validator has up to 60 blocks between registration and its first vote, during which its
  operator can check that the node follows the chain and holds the key.
- A validator that is active and silent is still not removed: there is no liveness penalty. With
  the floor, such a validator can only be one the operator funded.
- `min_stake` of SPEC-VAL-001 has a value on this network; governance of the parameter stays open.
- `scripts/validators-join-rehearsal.py` registers with the minimum bond, funded from the faucet
  account, and waits for the activation height.

### Tests

- `pqc-state`: version 4 refuses a bond below the floor and takes nothing; a registration is a
  candidate; nothing is activated between activation heights or under version 3; one candidate per
  activation height.
- `scripts/validators-join-rehearsal.py` under version 4: three operators register, each becomes
  active at an activation height on the validator, the sentry, the full node and the joined nodes
  alike, and the state roots match.

## ADR-079 - Node Identities On ML-DSA-65

**Date:** 2026-12-04 · **Status:** Accepted · No consensus rule changes; each network moves node by node

### Context

Since v0.5.0 everything a node says about the chain — blocks, votes, transactions, attestations —
is signed with a post-quantum key, and the key exchange between nodes is X25519MLKEM768. Two
elliptic-curve signatures were left in the handshake itself: the libp2p identity (Ed25519), from
which the PeerId is derived, and the key of the certificate that carries it (ECDSA P-256, new at
every start). Whoever breaks either can pass for that node when a connection is made. It does not
forge a block or a vote; it can sit between two nodes, read what they exchange and choose what
reaches them.

This was filed as a residue with a deadline after 2030 (R-14). On 2026-12-02 the NSA asked the
operators of national security systems to move to post-quantum cryptography at once, citing
discoveries disclosed by AI companies, and listed elliptic curves other than P-384 and P-521 and
EdDSA among what to look for; on 2026-12-03 Chrome announced that it stops trusting certification
authorities with P-256 keys on 2027-03-15. Nobody has published an attack. The residue is small and
we are able to remove it, so it goes now.

### Decision

1. **A node can have an ML-DSA-65 identity.** `libp2p.identity` in `node.json`:
   - `ed25519` (default): as until now; accepts peers with either identity;
   - `ml-dsa-65`: ML-DSA-65 identity and certificate key; accepts peers with either identity;
   - `ml-dsa-65-only`: the same, and only peers that have it too; no key exchange but the hybrid.
2. **The certificate follows the identity.** A certificate that carries an ML-DSA-65 identity on any
   other key is refused: a classical certificate key would be a way around the identity.
3. **The seed comes from the secret salt the node already has**, under a domain of its own:
   `SHA3-256("viper-libp2p-node-ml-dsa-65:" || node_id || "-salt-" || salt)`. A node with no salt in
   its configuration (`devnet.libp2p_seed_salt_hex`) makes one at the first start with an ML-DSA-65
   identity, keeps it in `<data_dir>/libp2p-identity.salt` (owner-only) and reuses it: its PeerId
   does not change across restarts. A salt file that cannot be read stops the node.
4. **libp2p has no such key type.** `vendor/libp2p-identity` and `vendor/libp2p-tls` add it (V-08).
   The key type number in the protobuf, `0x1211`, is ours: other libp2p software does not know it.

### Moving a network

The PeerId is derived from the key, so it changes. Nodes older than v0.10.0 cannot connect to a node
that has changed identity.

1. Every node runs v0.10.0 or later, still on `ed25519`.
2. Every bootstrap list gets, next to each address, the same address with the ML-DSA-65 PeerId of
   that node (`pqcd peer-id --node-config <node.json>` prints both; so does the log at startup). Of
   the two entries one fails, harmlessly, at each retry.
3. One node at a time goes to `ml-dsa-65`, and the next one follows when it is back at the tip.
4. When no node is left on `ed25519`, the old entries go and the nodes move to `ml-dsa-65-only`.

Until step 4 a node still accepts an Ed25519 peer, so the weakness is closed only then.

`viper-testnet-7` went through the four steps on 2026-12-07 (v0.10.0, all five nodes of the operator); the seed `boot1` is now `QmVYcGh2ynnpyUAAdzpbVQaCGAXah9CtwpvSfS9fN3o6tn`, and `genesis/viper-testnet-7/full.json` ships `ml-dsa-65-only`.

### Consequences

- A handshake carries about 14 kB more in each direction; it happens once per connection.
- The PeerId is a SHA-256 of the public key (`Qm…`) instead of containing it (`12D3Koo…`).
- Two vendored crates to carry over at every libp2p update.

### Tests

`crates/pqc-p2p/tests/ml_dsa_identity.rs`: which pairs of identities connect and which do not, over
TCP/TLS and over QUIC; no elliptic-curve key in the certificate; a tampered certificate is refused;
`ml-dsa-65-only` offers one key exchange.

## ADR-080 - Evidence Anyone Can Verify Offline

**Date:** 2026-12-08 · **Status:** Accepted · No consensus rule changes; additive (a route, a crate, an index next to the chain data)

### Context

An attestation was checked by asking a node: `GET /v1/attestations/{id}`, `pqcd batch verify --node`.
The answer is that node's word. The chain does hold everything needed to do without it — the
transaction, the block, the validators' signatures on the block, the state root the block commits
to — but two things were missing. A signer's public key is only in the state, and nothing proved a
record against a state root. And the validators of a block are those of its parent state: to know
who had to sign block `H` one must know every change of the validator set since genesis, which no
node kept.

The format and the verification algorithm are in `specs/evidence.md`. This record is about the
choices.

### Decision

1. **One witness form: a run of consecutive leaves of the state tree.** The state root is a binary
   tree over an ordered list of leaves (category, key). A proof of one record is a run of one leaf;
   a proof of *all* records of a category is the run of that category plus one neighbour on each
   side. The verifier requires (category, key) to increase strictly along the run, which also
   closes the duplicated-last-node ambiguity of this tree (CVE-2012-2459 class). `state_root()` and
   the witness generator read the leaves from one enumerator, so they cannot drift; two golden
   roots computed before the refactor pin it. `leaf_count` in a witness is not authenticated and
   nothing rests on it.
2. **The validator-set history is an index of JSON files, not a RocksDB column family**
   (`<data_dir>/evidence-index/`). The node opens RocksDB with the list of column families it
   knows; a binary that does not know one refuses the database. A new column family would have
   made 0.11 a release one cannot step back from. A directory is ignored by an older binary. The
   index holds, for every block that changes the active set, all validator records and their
   witness; headers and signatures are read from the chain store when a file is built, so a block
   replaced at the tip needs no repair. It is written on every path that advances the state (own
   blocks, imported blocks, start-up) and refuses to continue past a block it did not see: a gap is
   recorded and never heals by itself.
3. **`pqcd evidence reindex <node.json>`** rebuilds the index of a stopped node by replaying its
   stored blocks from genesis, checking each state root against the stored header. A node that
   upgrades with more than 1 000 blocks (past its first checkpoint) needs it once; below that the
   node catches up by itself at start. A node without the blocks from height 1 (bootstrapped from
   a snapshot, or pruned) cannot reindex: it serves evidence only after syncing again from genesis
   with an empty data directory and no snapshot source. Until then it answers 503 on the route and
   everything else works.
4. **The state block `T` is the tip.** The three witnesses come from one locked state and are
   checked against the tip's state root before the answer leaves; if state, store and index
   disagree the node answers 500 and serves nothing. The status in a file is as of `T`.
5. **Below `header_version` 3 either commit preimage is accepted.** Which of the two a node signed
   (legacy commit, or precommit) was a setting of the node, not something a block records. Both
   bind the validator to the same height and block hash. From version 3 the rule is on chain and
   only precommits count. The verifier decides on `header_version`, which is part of the block
   hash, not on the schedule the file states.
6. **Keys are judged at the block of the transaction, reported at `T`.** A signature needs exactly
   one key of the account with the named version and algorithm, valid from a height not above `H`,
   allowed to sign attestations. A key revoked by `T` does not fail the file — the block was
   decided while it was good — and is reported as revoked. Possible because a key's fields other
   than its status never change and keys are never removed.
7. **The verifier is its own crate** (`viper-evidence`, Apache-2.0) with no storage, state or
   network code, and re-implements every hash it checks; tests in the node crates compare each one
   with the node's.
8. **The route shares the per-IP limit of `POST /v1/txs`.** Building a file walks the state three
   times under the state lock. No new setting.
9. **`pqcd api-serve` does not have the route.** It reads a store and has no index.

### What it does not prove

- The root of trust is the genesis validator set and the ML-DSA signatures that finalize blocks.
  A file states its own genesis: the reader must know the real one (a network the verifier has
  compiled in, or `--genesis`). Without either the verifier still runs and says, loudly, that the
  anchor was compared with nothing.
- A quorum of the keys of a *past* validator set can sign another history from that point on
  (long-range forgery), and a file built on it verifies. Anchoring the chain outside itself comes
  later.
- `viper-testnet-7` is run by one operator: a quorum there is one party.
- The status is as of block `T`. A revocation after `T` is not in the file.

### Consequences

- An attestation outlives the nodes: file, genesis and `specs/evidence.md` are enough.
- The evidence shows the attester's account leaf (balance, nonce, public keys), also where
  `api.expose_token_state` is off. Acceptable on a public test network; a deployment that hides
  token state must decide before exposing the route.
  *Closed in v0.16.0 (ADR-085 §9): the route answers 403 on a node that hides token state.*
- One more thing on disk to keep level with the chain. It is derived data: deleting it (node
  stopped) costs a reindex.
- Cost of a request and of a reindex grows with the state; not measured on a large state yet. If
  it matters the three witnesses can come from one pass.
- A new public network or a new upgrade must be added to `viper_evidence::networks` as well as to
  `BUILTIN_SCHEDULES`; a test fails otherwise.

### Tests

`crates/viper-evidence/src/tests.rs`; `crates/pqc-state/src/store/witness.rs`,
`crates/pqc-state/tests/evidence_cross.rs`, `crates/pqc-consensus/src/evidence_cross_tests.rs`;
`crates/pqcd/src/evidence/` (index, start-up levelling); `crates/pqcd/tests/evidence_api.rs`
(two validator-set changes, HTTP, command line, gap and reindex) and
`crates/pqcd/tests/evidence_devnet.rs` (four independent validators under rules version 4, one
joining at block 60, a long-term attestation of a document batch, every section of the real file
damaged in turn, reindex).

---

## ADR-081 - Block Windows Are Anchored Outside The Chain (OpenTimestamps, RFC 3161)

**Date:** 2026-12-08 · **Status:** Accepted · No consensus rule changes; additive and off by default (a task in the node, a directory next to the chain data, an optional section of the evidence file)

### Context

ADR-080 left one limit in writing: a quorum of the keys of a *past* validator set can sign another
history, and an evidence file built on it verifies. Nothing inside a chain can close this, because
everything inside it is signed with those keys. What closes it is a witness outside: a proof that
a block hash existed at a time when the keys were still good. Two kinds exist today, with
different weaknesses, and neither needs an account, a contract or a payment:

- **OpenTimestamps**: public calendars gather digests into one Bitcoin transaction per block. The
  proof is hashes up to the Merkle root of a Bitcoin block. No signature; it rests on Bitcoin's
  proof of work and on SHA-256. It takes hours to complete.
- **RFC 3161 time-stamping authorities**: a signed statement "this digest, at this time". At once,
  but one party's word and a classical signature.

The format and the verification algorithm are in `specs/evidence.md` ("External anchors"). This
record is about the choices.

### Decision

1. **Windows, not blocks.** The node commits one digest per window of `window_blocks` consecutive
   blocks (default 600: about a hundred minutes with a block every ten seconds, about six
   requests per service per day at that pace, and never more than one per window however fast
   the chain goes). Window `k` is heights `kW+1 ..= (k+1)W` and is anchored once its last block
   exists. The digest covers a binary tree over the block hashes of the window, each bound to its
   height, and the fork digest and bounds of the window. Evidence for block `H` carries the path
   from `H` to the root. The verifier never learns `W` from a setting: the bounds are in the file
   and in the digest, so an operator can change `W` and old anchors stay valid.
2. **SHA-256 for this tree, not SHAKE.** The chain hashes with SHAKE256. Both outside services
   are SHA-2 all the way down (a Bitcoin Merkle root; a `messageImprint`), so the anchor is
   never stronger than SHA-256, and a second hash family in the path would add an assumption
   without adding strength. What the tree needs is second-preimage resistance, which a 256-bit
   hash keeps at 128 bits against Grover's search. The odd node of a level is promoted, not
   paired with itself, and the leaf and node hashes have different tags: the two classic
   ambiguities of Merkle trees are out by construction.
3. **Both kinds, independently.** A window is anchored when at least one service answered; the
   others are retried for a day. The verifier reports each on its own and never adds them up
   into a score.
4. **The OpenTimestamps format is implemented here**, about 500 lines in `viper-evidence`
   (`ots.rs`): parse, replay, merge, write. The existing Rust crates are unmaintained or pull a
   Bitcoin library; the format is small and frozen. Proofs are stored as standard detached
   `.ots` files, so the reference client reads them. SHA-1 and Keccak operations are refused:
   the calendars do not need them for Bitcoin and a proof through SHA-1 is not evidence.
   RIPEMD-160 is accepted (one new dependency, `ripemd`) because real proofs from the public
   calendars' history use it.
5. **Verification never touches the network.** For OpenTimestamps the verifier replays the proof
   and prints the Bitcoin block height and the Merkle root that block must have. The reader
   compares, or hands over the 80-byte header: then Merkle root and proof of work are checked,
   and the report says in so many words that the header's place in the Bitcoin chain is not.
   Carrying Bitcoin headers or checkpoints in the verifier was rejected: it would be a second
   trust anchor that ages.
6. **The time-stamp token is read by hand** (`pqc-tsa`, feature `verify`): a strict DER reader
   and the dozen structures of CMS `SignedData` that a token uses. The RustCrypto `cms` crate
   exists only as a release candidate; `x509-cert`, `rsa`, `p256`, `p384`, `sha2` and `sha1`
   (for the old `signingCertificate` attribute only) are stable, pass `cargo deny`, and do the
   certificates and the signatures. RSA PKCS#1 v1.5 from 2048 bits and ECDSA P-256/P-384 are
   verified; RSASSA-PSS is refused by name. A token is self-certifying unless the reader gives
   a certificate to trust (`--tsa-cert`); the report prints the SHA-256 of the signer's
   certificate either way. `viper-evidence` takes all of this behind its default feature `tsa`;
   without it the crate verifies everything else and counts time-stamps as unchecked.
7. **Defaults.** Calendars: the four public ones (`a.pool.opentimestamps.org`,
   `b.pool.opentimestamps.org`, `a.pool.eternitywall.com`, `ots.btc.catallaxy.com`).
   Authorities: `https://freetsa.org/tsr` and `http://timestamp.digicert.com`. The second was
   added because FreeTSA answered every request with a rejection ("Error during serial number
   generation") on the day this was written: one free authority is not a default one can rest
   on. Plain HTTP is acceptable there: the token is signed, and what is sent is a digest.
8. **The anchoring task cannot hurt the node.** It is off unless `anchors.enabled`. It is a
   separate task that takes the state lock only to copy block hashes; every request has a
   timeout (20 s), no redirect is followed, a failed service rests with a growing pause (up to
   an hour), and a failure is a log line and `pqchain_anchor_failures_total{kind}`. Nothing in
   consensus, block building or the API waits on it. Results are JSON files, one per window,
   in `<data_dir>/anchors/`, written whole (temporary file, then rename); an older binary
   ignores the directory. A token is verified against the digest before it is stored, and a
   calendar's answer must parse as a proof of that digest.
9. **An upgrade asks only known hosts.** A pending proof names the calendar to ask later, and
   that name comes from a calendar's answer. The node follows it only if it is one of the
   configured calendars, or `https` on a host under `ots_upgrade_hosts` (the public calendars'
   domains). Otherwise a calendar could point the node at any address of the operator's network.
10. **`viper-evidence-v1` stays.** `anchors` is an optional field; a 0.11 verifier ignores it
    (unknown fields are ignored by rule) and still verifies the rest. Five checks are added
    (39–43). A reader who passes a header or a certificate and gets a file without the matching
    anchor gets a failure, not a silent pass.
11. **By hand.** `pqcd anchor run <node.json>` (node stopped: it opens the chain store),
    `pqcd anchor upgrade` and `pqcd anchor status` (files only: beside a running node too).

### What it does not prove

- A pending OpenTimestamps proof is a calendar's promise. Offline it cannot be told from a
  proof that will never complete.
- A complete proof ends in a Merkle root. Until somebody compares it with the Bitcoin block, it
  is a claim. A proof with altered operations replays to another root, and only that
  comparison shows it.
- A time-stamp is the authority's word, under a classical signature and a certificate that
  expires. No revocation is checked. It is the short-term witness; Bitcoin is the long-term one.
- Neither says the history is the network's. They say *this block existed by then*. A forger
  who had the old keys **and** anchored the forgery at the time is not excluded — but then the
  keys were not old.
- The state block `T` of a file is in an open window: its anchors do not exist yet. Only block
  `H` is anchored.
- Anchors exist from the first window a node anchored. Windows before `start_height`, or that
  nobody anchored, have none, and cannot get one with an earlier date.

### Consequences

- The node makes outbound HTTPS requests when the operator turns this on: a new kind of traffic
  for a validator. It belongs on a full node, not on a validator, and the network policy must
  allow those hosts.
- What leaves the node is a digest of public block hashes: nothing private.
- Each node anchors for itself; two nodes of the same network produce different, equally valid
  anchors of the same digest. Evidence from either verifies.
- New dependencies in the verifier: `ripemd` always; `x509-cert`, `rsa`, `p256`, `p384`, `sha1`
  with the `tsa` feature.
- The free services have no service level. The design assumes any one of them is down.

### Tests

`crates/viper-evidence/src/tests/anchors.rs` (the published vector; real proofs from the
OpenTimestamps client examples, one checked against the header of Bitcoin block 358391; real
calendar answers for the vector digest; every tamper with its reason), `crates/pqc-tsa/src/token.rs`
(a real token of DigiCert's public authority over the vector digest, a real rejection from
FreeTSA, a toy authority for the rest), `crates/pqcd/src/anchors/tests.rs` (calendar and
authority on the loopback: anchoring, upgrade, failures and pauses, the host rule),
`crates/pqcd/tests/anchors_e2e.rs` (a node with anchoring on, evidence over HTTP and from the
command line, `/v1/status`, metrics, `pqcd anchor`).

---

## ADR-082 - Post-Quantum Renewal Of Existing Archives (`viper-renewal-v1`)

**Date:** 2026-12-08 · **Status:** Accepted · No consensus rule changes, no new transaction type; a command and two file formats around what 0.5–0.12 already anchor and verify

### Context

Batches (v0.5.0), offline evidence (ADR-080) and external anchors (ADR-081) answer "this document
existed, and here is a proof that needs no node". The archives that need this most are not
piles of plain documents. They are PDFs signed with PAdES, `.p7m` envelopes, detached `.p7s`
signatures, XAdES invoices, RFC 3161 time-stamp tokens: documents whose legal weight sits in an
RSA or ECDSA signature. A quantum computer that breaks those algorithms, or just the passing of
certificates and algorithm catalogues, turns each of them into bytes anyone could have produced
the day before.

The remedy is old and standard: before the algorithm falls, bind the signed object to a time
with something stronger. RFC 4998 (ERS) calls it renewal; ETSI TS 119 511/512 and BSI TR-03125
build preservation services on it, with a fresh time-stamp from an authority whose own
signature is, today, classical again. The chain already has the stronger thing: an attestation
signed with ML-DSA and co-signed with SLH-DSA, a block finalized by ML-DSA validators, an
evidence file anyone verifies offline.

What was missing is the step in front: a tool that takes a folder, sees what protects each
file, and produces a package an archivist can keep and a third party can check in twenty years.
The format and the algorithms are in `specs/renewal.md`. This record is about the choices.

### Decision

1. **Bytes, not signatures.** The leaf of an object is the SHA3-384 of the file exactly as
   stored. An embedded signature, its certificates, an embedded time-stamp are bytes of the
   file and are covered with it. Nothing is extracted or normalised: any transformation would
   be one more thing a verifier of 2046 has to reproduce exactly. A detached signature or token
   is a file, so it is an object with its own leaf, and the manifest says which object it is
   about.
2. **No new transaction and no new on-chain type.** A renewal is one `attestation_create_lt`
   over a batch root, the same bytes `pqcd wallet attest-lt --batch` sends. The chain cannot
   tell a renewal from any other batch and does not need to. `renew anchor` calls the same code
   (the submission was split out of the `attest-lt` command, `attest_lt_submit`) and the same
   evidence fetch and verifier.
3. **The manifest is an index, never an authority.** It is not in the batch it describes and
   nothing proves it in its own generation. So `renew verify` reads from it only where the
   files are: fingerprints are recomputed, the chain is reached through the evidence file, and
   the classical protection is detected again in the bytes just proven. The sentence a verifier
   prints ("including its RSA signature by ... dated ...") comes from those bytes, not from
   what a scan wrote years before. The manifest becomes proven when the package is renewed and
   it turns into an object of the next one.
4. **Describe, do not validate.** For every signature the scan records the algorithm, whether
   Shor's algorithm breaks its family, the certificate the file carries, the time the signer
   claims, and one of three outcomes of checking the signature against that carried
   certificate: `verified`, `failed`, `not-checked` with the reason. There is no fourth state
   and no default. What the code cannot verify (SHA-1 digests, RSASSA-PSS, EdDSA, XML
   signatures, a detached signature whose document is missing) is `not-checked`, by name.
   Validating a signature in the legal sense needs trust lists and revocation data and is the
   job of a validation service; a tool that printed "valid" on the strength of the certificate
   inside the file would be worse than one that prints nothing. A renewal preserves what is
   there, including a broken signature, and says so.
5. **CMS is read in `pqc-tsa`**, in a new `cms` module beside the time-stamp verifier, not with
   a new dependency. It reuses the DER reader, the certificate handling and the RSA/ECDSA
   verification of the `verify` feature. The reader gained a BER mode (indefinite lengths,
   constructed octet strings) used only there: envelopes written by streaming signers are BER,
   while the token verifier keeps refusing anything but DER. No dependency was added to the
   workspace.
6. **No PDF parser and no XML parser.** A PDF signature is found from `/ByteRange` and the hex
   string in the hole it leaves: enough to hash the signed bytes and read the CMS. An XML
   signature is found by scanning for the `Signature` element. Both can miss a signature (an
   object stream, an encrypted PDF), and a miss costs nothing that matters: the file is renewed
   bytes and all either way, and only the description is poorer. A parser would be a large
   dependency reading hostile input for the sake of a label.
7. **Files stay where they are.** An archive may be terabytes; the package references the
   documents by path relative to a root and records the root as a hint. `--copy` makes a
   self-contained package for small sets, `--root` at verification says where the documents
   are now. The files of earlier generations, which are small and which nothing else keeps,
   are always copied into the package.
8. **Anchoring is resumable by a state file, not by guessing.** The attestation id is written to
   `anchor-state.json` the moment the node accepts the transaction, before waiting for the
   block. A run that dies or times out is continued by the next run; a second transaction is
   sent only on `--resubmit`. One evidence request serves the whole package (the evidence of an
   attestation is the same for all its documents; only the batch proof inside differs), and a
   later run replaces the files when the node has external anchors to add.
9. **A package can be renewed, and the earlier evidence is checked first.** `renew scan
   <package>` makes generation `n+1` whose objects are the documents again plus the manifest,
   the batch file and every evidence file of generation `n` (and the files of all generations
   before it). It refuses if generation `n` does not verify on that day. The verifier follows
   the generations back and states the time of the oldest one it can still verify.
10. **One sentence, with the block time.** The statement gives the time of the attestation's
    block and the two algorithms of the attestation. External anchors are printed beside it
    with their own time and source, never merged in: one is the chain's statement, the other
    somebody else's.

### How this relates to the archival overlay (ADR-045)

`crates/viper-archival-sidecar/src/renew.rs` also says "RFC 4998 renewal", about something
else. ADR-045 protects **the chain's own history**: each epoch gets an `ArchivalRecord` signed
with SLH-DSA and anchored with RFC 3161 tokens from qualified authorities, and
`ArchivalRecordRenew` re-stamps a record before the horizon of its oldest token, on chain, as a
consensus transaction, driven by a sidecar. Its direction is chain → classical authorities (a
post-quantum record that also wants a legally recognised classical time).

ADR-082 runs the other way: **users' classical documents → the chain**. It is a client-side
tool, adds no state and no transaction, and its renewal chain lives in package files, not in
chain state. The two share the idea (re-anchor before the old protection expires, and include
the previous evidence in what is re-anchored) and one building block: the RFC 3161 code of
`pqc-tsa`, which the sidecar uses to *request* tokens and the scan uses to *read* them. Nothing
of `renew.rs` (the `VIPER-ARCHIVAL-ERS-V1` preimage, the bundle hash) is reused or duplicated:
those are definitions of a consensus transaction. The external anchors of ADR-081 are where the
two meet in practice: an evidence file in a package carries the time-stamps and OpenTimestamps
proofs of its block window.

An RFC 4998 `EvidenceRecord` in ASN.1 is not produced. The package is the same construction
(hash tree, time evidence, chained renewals) in the formats this project already has and
verifies; an ERS export would need an ASN.1 commitment and a time-stamp token where there is a
chain signature. It can be added as an export without changing what is anchored.

### What this does not establish

In `specs/renewal.md` ("What a renewal does not give") and `KNOWN-ISSUES.md` R-22. In short:
not the validity of the classical signature (keep the certificates and revocation data in the
archive: they are renewed with it), not a time earlier than the anchoring, not more than the
chain itself gives (ADR-080 trust limits, the long-range limit that ADR-081 bounds).

### Consequences

- `pqc-tsa` is no longer "RFC 3161 only": it reads any CMS `SignedData`. Its token verifier is
  unchanged and still strict.
- `pqcd wallet attest-lt` behaves as before; its body moved into `attest_lt_submit`.
- A package holds names, certificate subjects and signing times of the archive. It is as
  private as the archive.
- Renewal has to be done by someone, before the algorithms of the current generation are
  withdrawn. The chain does not do it and does not remind.
- Per-file verification repeats the validator-signature checks of the same evidence for every
  document. Correct and simple; slow on very large packages (R-22).

### Tests

`crates/pqc-tsa/src/cms.rs` (an RSA envelope made with OpenSSL in DER and in BER, a SHA-1
signature that must stay `not-checked`, ECDSA attached and detached, a real DigiCert token read
as CMS, one byte changed), `crates/pqcd/src/cli/renew/tests.rs` (an archive with a signed PDF,
an RSA envelope, a detached signature, a time-stamp, an OpenTimestamps proof, a XAdES file and
duplicates; manifest round trip; hostile paths; changed and missing files; the statement),
`crates/pqcd/tests/renew_e2e.rs` (scan, anchor, verify with the binary against a node; one byte
of the signed PDF; a swapped evidence file; a second and a third generation). On the public
testnet: `viper-testnet-7`, see the changelog entry of 0.13.0.

## ADR-083 - Exports To Standard Formats: Evidence Record, Verifiable Credential, SCITT Statement

**Date:** 2026-12-08 · **Status:** Accepted · No consensus rule changes, no new transaction type; a crate (`viper-export`), a module (`pqc_tsa::ers`) and a command (`pqcd export`)

### Context

An evidence file (ADR-080) is verifiable by anyone who has this project's verifier. An archive,
a notary or an auditor has systems that read other things. Three formats cover most of them:
the evidence record of long-term archiving (RFC 4998, used by the preservation profiles of ETSI
and by BSI TR-03125), the verifiable credential of the W3C, and the signed statement of the IETF
SCITT working group. The question for each is the same: how much of it can this chain produce
honestly, and what do we do with the part it cannot.

The texts this decision was taken against, read on 2026-12-08:

- RFC 4998, *Evidence Record Syntax (ERS)*, August 2007, with its errata (7411, reported, bears
  on renewal, which is not implemented); RFC 9169 changes nothing on the wire; RFC 3161.
- W3C *Verifiable Credentials Data Model v2.0*, Recommendation, 15 May 2025; W3C *Securing
  Verifiable Credentials using JOSE and COSE*, Recommendation, 15 May 2025.
- RFC 9052 (COSE), RFC 9679 (COSE Key Thumbprint), RFC 7638 and RFC 9278 (JWK Thumbprint and its
  URI), RFC 6920 (Named Information).
- RFC 9964, *ML-DSA for JOSE and COSE* (the former `draft-ietf-cose-dilithium`).
- RFC 9943, *An Architecture for Trustworthy and Transparent Digital Supply Chains* (the former
  `draft-ietf-scitt-architecture`); RFC 9942, *COSE Receipts* (the former
  `draft-ietf-cose-merkle-tree-proofs`); RFC 9995, *COSE Hash Envelope* (the former
  `draft-ietf-cose-hash-envelope`).
- W3C *Quantum-Resistant Cryptosuites v1.0*, editor's draft of the Credentials Community Group
  work item, experimental.

### Decision

1. **Two rules for every export.** It never replaces the evidence file: it carries it or covers
   it, and our verification of an export ends with the verification of that file. And it claims
   only the conformance its bytes have: where a format has a part the chain cannot produce, the
   part is absent and the documents say so. The table at the top of `specs/exports.md` is the
   statement of conformance.

2. **Evidence record: a new RFC 3161 time-stamp at export, over an RFC 4998 hash tree whose data
   objects are the document and its evidence file.** The alternative was to reuse the RFC 3161
   time-stamp a window of blocks already has (ADR-081) and write the path from the document to
   it as the reduced hash tree. It cannot be done. RFC 4998 (sections 4.2 and 4.3) defines one
   computation: one hash algorithm for the whole `ArchiveTimeStamp`, the object's hash in the
   first list, each list replaced by the hash of its values sorted in binary ascending order and
   concatenated. The path from a document to a window time-stamp uses three hash functions
   (SHA3-384 for the batch, SHAKE-256 for transaction and block, SHA-256 for the window), puts
   an ASCII domain tag in front of every node, keeps left and right in position instead of
   sorting, and passes through values that are not hashes of hashes (a CBOR transaction, a block
   header, the bounds of a window). No sequence of `PartialHashtree` evaluates to it; the table
   is in the specification. A record that pointed at the window token would be a DER file no
   RFC 4998 verifier accepts, with the name of the standard on it.
   So the record is a plain, conforming one, and it is honest about what it is: the time is the
   time of the export and the signature is the authority's classical one. The post-quantum proof
   and the earlier time are in the evidence file, which the record covers as the second object of
   a **data object group** (RFC 4998 section 4.2, step 2). The evidence is not put in an
   `Attribute` of the record: that needs an object identifier we do not own, and an attribute is
   outside what the time-stamp covers.
   A package is exported with one request to the authority: a tree over the groups of all its
   documents, one record per document with the same token. Only the root, 32 bytes, leaves the
   machine. The default authority is DigiCert's public one; `--tsa` names another.

3. **A first list of one hash is never written and never accepted.** RFC 4998 does not say
   unambiguously whether a lone first value is hashed again (its example passes such a value up
   unchanged, its algorithm reads as hashing it). A group of two has no such case. Renewed records (more
   than one `ArchiveTimeStamp`) decode and are refused by name: we do not check renewal.

4. **Verifiable credential: secured with COSE, media type `application/vc+cose`, signed with the
   attester's ML-DSA key.** The securing mechanism is a W3C Recommendation and the algorithm an
   RFC with registered numbers, so nothing in the envelope is ours. COSE rather than JOSE: the
   payload holds a 200 kB evidence file and a 3.3 kB signature, and base64url over all of it is
   a third more bytes for no gain; and the SCITT statement is COSE as well, so one signing path
   serves both.
   **No Data Integrity proof.** The only ML-DSA cryptosuites that exist (`mldsa*-rdfc-2024`,
   `mldsa*-jcs-2024`) are in an experimental community draft, not a W3C standard; they need a
   verification method that resolves (a DID or a served key document), which we do not have; and
   the multicodec of an ML-DSA public key is still a draft entry. Writing such a proof today
   would be inventing or front-running a suite, which is what this decision is meant to avoid.
   The vocabulary of the subject is ours and is declared so: an inline `@vocab`, nothing fetched.

5. **The issuer is the key, by thumbprint.** `issuer` and the CWT `iss` are the JWK Thumbprint
   URI (RFC 9278) of the attester's key, `kid` its COSE Key Thumbprint (RFC 9679, with the key
   shape of RFC 9964). The verifier does not resolve anything: it takes the key from the
   evidence, where the chain proves it signed the attestation, and requires the thumbprints to
   match. A `did:key` was not used for the same multicodec reason; no other DID method exists for
   this chain. Who is behind a key stays outside, as for the evidence file.

6. **Claims are recomputed, not believed.** A credential says many things about the chain
   (block, hash, status, anchors). The verifier builds the whole credential again from the
   evidence inside it and requires equality, member for member. What stays the issuer's word is
   small and listed: that the SHA-256 and the on-chain fingerprint are of the same bytes (until
   the verifier has the document) and the file name. For the statement, the protected header is
   rebuilt and compared byte for byte.

7. **The wallet key signs, with the same ML-DSA operation as transactions.** A separate export
   key would need a way for the chain to say it speaks for the account, which does not exist.
   The two kinds of message cannot be confused: a transaction preimage begins with the fork
   digest and the tag `PQC-TX-V1`, a COSE `Sig_structure` with a CBOR array header and the text
   `Signature1`. The wallet is checked against the attester's key before it signs; a revoked key
   and a revoked attestation are not exported.

8. **SCITT: a signed statement, and no receipt.** The statement is a `COSE_Sign1` with the CWT
   claims RFC 9943 requires and the hash-envelope parameters of RFC 9995 (payload: the SHA-256
   of the document; SHA3-384 has no COSE algorithm number, so the on-chain fingerprint goes in a
   protected private-use parameter). A Receipt (RFC 9942) is a `COSE_Sign1` by a transparency
   service over the root of a registered verifiable data structure with an inclusion proof for
   it. The chain has none of the three: no single key speaks for it (finality is a quorum of
   validator signatures over a non-COSE message), its path from document to block is not an
   RFC 9162 tree, and the registry of verifiable data structures has one entry and no private-use
   range, so there is not even an honest number to label ours with. We therefore emit no
   `receipts` parameter at all and refuse to verify a file that has one. The evidence file rides
   in a private-use **unprotected** parameter (integers below -65536, RFC 9052): removable, as
   RFC 9943 wants before registration, and replaceable by a fresher evidence file without
   touching the signature. The statement can be registered with any transparency service that
   accepts ML-DSA; that service's receipt is then a real one.

9. **Where the code lives.** RFC 4998 is in `pqc-tsa` beside the time-stamp verifier it needs
   (feature `verify`); the three exports and their verification in a new Apache-2.0 crate,
   `viper-export`, on the verification path, with a `Signer` trait so it never sees a keystore;
   the command, the wallet and the HTTP request in `pqcd`. CBOR is written and read through
   `ciborium`, already in the workspace, with a deterministic encoder on top and a reader that
   refuses anything else. No dependency was added.

### Interoperability, as checked

- **Evidence record:** validated with Bouncy Castle 1.87 (`org.bouncycastle.tsp.ers`,
  `bcpkix-jdk18on`), an independent implementation. On a record exported from the public testnet
  package (four documents, DigiCert time-stamp): the library parses it and re-encodes it to the
  same bytes, verifies the token signature, computes the same root, accepts the group
  {document, evidence file} and the document alone, refuses another file ("object hash not
  found"), and refuses the record with one byte of a sibling hash changed ("timestamp hash does
  not match root"). The program is `crates/viper-export/tests/interop/ErsCheck.java`. It is not
  run in CI (no JVM there). `openssl asn1parse` reads the structure.
- **COSE with ML-DSA:** the ML-DSA-65 example of RFC 9964 appendix A (key thumbprint and
  `COSE_Sign1`) verifies with our code, in the tests. No third-party verifier of
  `application/vc+cose` or of SCITT statements that supports ML-DSA was run: **interoperability
  of those two exports with other software was not checked**, only conformance to the texts.

### Consequences

- An archive that speaks RFC 4998 can ingest a record and its two files with no knowledge of the
  chain; whoever knows the chain gets the post-quantum proof from the evidence file the record
  protects.
- The record's time-stamp is classical and dated at export. It adds a second, independent
  witness; it does not move the proof earlier and does not survive a break of RSA or ECDSA.
- A credential is about 270 kB because it embeds the evidence; a statement about 205 kB, or
  about 3.6 kB without it.
- Revocation after export is not visible in an export; see `KNOWN-ISSUES.md` R-23.
- When a standard cryptosuite for ML-DSA, a private-use or registered data structure for
  receipts, or a DID method for this chain exists, each can be added beside what is here without
  changing it.

## ADR-084 - A QR On Printed Documents Points At The Attestation Of The Digital Original

**Date:** 2026-12-08 · **Status:** Accepted · No consensus rule changes, no new transaction type; a module (`pqcd::print`), a command (`pqcd print`) and one route of the public API (`GET /v/{attestation_id}`)

### Context

The chain attests bytes. A sheet of paper has none: scan it and the file is a new one, with
another hash. Yet most paper that matters today (contracts, certificates, medical reports) is
printed from a file, and the file is what was attested. People who receive the sheet have a
phone, not a node.

The question was what can honestly be put on the sheet. A signature cannot: one ML-DSA-65
signature is 3 309 bytes and the largest QR symbol holds 2 953, before the block, the validator
set and the path that make a signature mean something (an evidence file is about 200 kB). So the
sheet can only carry a **reference**, and the proof stays where it is, in the evidence file
(ADR-080).

### Decision

1. **The QR carries one URL**: `<base>/v/<attestation id>?d=<document digest>[&a=<alg>][&p=<path>]`
   (`specs/print-qr.md`). The digest is the fingerprint the chain already uses (the one of a
   long-lived attestation, ADR-074, or of a batch proof), in base64url: 64 characters for 48
   bytes instead of 96 in hex. The attestation id stays in hex, as in every other address of
   the API. The plain reference is 170 characters: a version 9 symbol at level M, 53 modules,
   0.41 mm a module at 25 mm.

2. **For a batch the path rides in the QR.** A node does not store batch proofs
   (`specs/document-batch.md`: "the proof must be kept"), so `GET /v1/evidence/{id}` of a batch
   attestation cannot say whether a document is in it, and a digest alone "picks" nothing. The
   alternatives were to make the reader produce the proof file (they have a sheet of paper) or
   to make nodes store proofs (a new duty and a new store for something that is not consensus).
   The path costs 49 bytes a step: a document of a batch of four makes a version 13 symbol, of a
   batch of a thousand a version 23 one printed at 35 mm. Stated in the specification; whoever
   needs a small symbol attests the document alone or in a small batch.

3. **One host per network, no network parameter.** The reference of `viper-testnet-7` starts
   with `https://pqchain.agwswebconsulting.it`; a mainnet gets another host. The table is
   compiled in (`KNOWN_BASE_URLS`); `--base-url` serves the networks a build does not know. The
   host is not what makes the network unambiguous to a verifier, though: the evidence names its
   `chain_id` and is verified against that genesis, and `pqcd print check` refuses evidence of
   another network than the one of a known host.

4. **Only attestations with a named hash function can be printed.** A plain
   `attestation_create` carries a 32-byte `content_hash` and does not say what computed it: a
   reader could not compare a file with it. `print stamp` and `print qr` refuse it, by name.

5. **The stamp is an incremental update, and the stamper refuses the wrong file.** `pqcd print
   stamp` verifies the evidence in full, hashes the PDF, and writes nothing unless the PDF is
   the attested document. The stamp is appended (ISO 32000-1, 7.5.6): the first `len(original)`
   bytes of the output are the original, so the stamped file contains its attested original and
   a signature inside it still covers what it covered. Rewriting the file would have produced a
   PDF with no relation, byte-wise, to what was attested. The symbol is drawn as filled
   rectangles in one path, never as an image: it prints at the resolution of the printer.
   Page content is wrapped in `q`/`Q` and otherwise untouched; resources are copied to the
   page, with one more entry. Rotation, crop box, an offset media box and the user unit are
   honoured so that "bottom right" is the bottom right the reader sees.

6. **`pqcd print check` is the verification; the page is a convenience.** The command reads the
   reference, gets the evidence (from the node of the reference, another API, or a file),
   verifies it offline with `viper-evidence` exactly as `pqcd evidence verify` does, with the
   path of the QR as the batch proof, and compares a file. It trusts no node.

7. **The page is served by the node, self-contained, under a hash-only policy.**
   `GET /v/{attestation_id}` returns one HTML document with its style and script inside, and
   `Content-Security-Policy: default-src 'none'; script-src 'sha256-…'; style-src 'sha256-…';
   connect-src 'self'; …`: no `unsafe-inline`, no external resource, no cookie, no request to
   another origin. Serving it from the node keeps "the page of the network" and "the API of the
   network" one origin and one deployment; a separate site would need CORS on the API and a
   second thing to keep honest.

8. **The page does not verify signatures, and says so.** It compares hashes in the browser:
   the digest of the reference with the fingerprint of the attestation (folding the batch path
   with SHA3-384), and the digest of a file the reader chooses with the digest of the
   reference. The file is hashed locally and never uploaded. Block, time, attester, signature
   count and anchors are shown as the node states them. An in-browser ML-DSA and SLH-DSA
   verifier with the state witnesses was not written: it would be a second implementation of
   the verifier, in JavaScript, served by the very party it is meant to check; a reader who
   does not trust the node must not trust its script either. The page gives them the evidence
   file and the command.

9. **SHA-3 in the page is ours, and tested against FIPS 202.** Browsers have no SHA-3 in Web
   Crypto. The page carries a Keccak-f[1600] of about a hundred lines; the same file runs under
   Node in `tools/print-qr/test-verify-js.mjs` against the published values and against Node's
   SHA-3 for every length around the block boundaries. SHA-384 and SHA-512 use Web Crypto.

### Dependencies

`qrcodegen` 1.8 (MIT, no dependency) for the symbol; `lopdf` 0.48 (MIT) without its default
features to read a PDF and write the update; `rqrr` 0.11 (MIT or Apache-2.0) in the tests only,
to read the symbols back with a decoder that shares no code with the encoder. PNG output is
written by hand (stored deflate blocks, 1 bit a pixel): no image library. `cargo deny check`
passes with the licences already allowed.

### What was checked

- Unit and integration tests: `specs/print-qr.md`, "Tests".
- On `viper-testnet-7`, 2026-12-08: the PDF of the renewal package of 0.13.0 (attestation
  `8cd2a5631032bd74199926bb66d431a77bc8e05ad35ee36281261889c98014e3`, a batch of four, a PDF
  carrying an RSA signature) stamped; the stamped page rendered to an image with MuPDF and the
  symbol read with ZXing, two programs that share nothing with this code; the address read
  given to `pqcd print check` against the public API, with the original (OK) and with a copy
  with one byte changed (FAIL). Recorded in the changelog.
- The page against the evidence of that attestation from the public API, in a browser, with
  the policy enforced.

### Consequences

- A printed sheet can lead a person with a phone to the attestation of its digital original,
  and to a comparison of a digital copy, with no software installed.
- **It does not authenticate paper.** A photocopy carries the same QR; a QR can be printed on
  another text. What is proven is about the digital original; the sheet is only the pointer.
  `KNOWN-ISSUES.md` R-24.
- The green result of the page is the word of the node behind the address in the QR. A QR that
  points at another host leads to another page: the host is part of what the reader checks.
- The public route `/v/` must be reachable where the API is: an ingress that routes by path
  prefix needs `/v/` beside `/v1/`.
- The stamped file is not the attested file; its prefix is. PDF/A conformance of the stamped
  file is not preserved.

## ADR-085 - Lists In The Read API Come From A File Index Beside The Chain Store

**Date:** 2026-12-09 · **Status:** Accepted · No consensus rule changes, no new transaction type; a module (`pqcd::list_index`), a command (`pqcd lists reindex`) and four routes of the public API

### Context

`API.md` specified four routes no node served (`KNOWN-ISSUES.md` D-07): `GET /v1/txs`,
`GET /v1/attestations`, `GET /v1/anchors/{id}`, `GET /v1/governance/parameters`. The last two
read the state and needed only a handler. The two lists could not be answered from what a node
keeps: the chain store maps a transaction hash to its block and a height to its block, so "the
latest transactions" means walking the chain backwards through blocks that are almost all empty,
and "the transactions of this sender" means walking all of it.

### Decision

1. **A list index of its own, as files**: `<data_dir>/list-index/` holds `txs.log` (one 80-byte
   record per transaction, in the order the chain commits them: height, position in the block,
   message type, hash, sender), `attestations.log` (the same record, again, for the transactions
   that create an attestation, so that listing attestations does not scan every transfer) and
   `meta.json` (heights covered, records in each log). It is **not** a column family of the
   chain store, for the reason the evidence index (ADR-080) is not: RocksDB refuses to open a
   database that holds a column family the opening binary does not name, so a new one would make
   a downgrade to 0.15.x impossible. The previous binary ignores the directory; the blocks it
   commits meanwhile are read from the chain store at the next start of a binary that knows the
   index.

2. **The index holds no state.** A record names a transaction. Whether an attestation is active
   or revoked, its subject and its type are read from the state when a list is served, so a
   revocation changes no file and the index is built from the stored blocks alone: no block is
   executed to build it. That makes the rebuild cheap (`pqcd lists reindex` reads the blocks; the
   evidence reindex replays them) and lets a node without the first blocks have an index from
   its first stored block (`first_height`, reported in every answer).

3. **Cursor, not offset.** Records are fixed-size and in ascending height: a height is found by
   bisection, and a cursor is a record number. Since the log only grows, a cursor stays valid
   while blocks arrive and pages neither repeat nor skip. `offset` is refused (400) instead of
   being accepted with a meaning that moves with every block. `limit` is at most 100.

4. **A request reads a bounded number of records** (20,000 for transactions, 5,000 for
   attestations, each of which may cost a state lookup), under the state lock, and shares the
   per-IP limit of `POST /v1/txs`. A filter is applied to the records as they are read, so a
   filter that matches little is answered over several requests: a page can be short or empty
   and still carry `next_cursor`. A per-sender index would give full pages at the price of a
   second structure to keep consistent; it can be added beside the logs if a use needs it.

5. **503 until the index is level with the chain.** A node that starts this version on existing
   chain data more than 50,000 blocks long does not build the index at start-up (it would delay
   the start by the time it takes to read every block): the lists answer 503
   `LIST_INDEX_UNAVAILABLE` naming `pqcd lists reindex <node.json>`, run with the node stopped.
   Shorter gaps (a crash between a block and its records, blocks committed by an older binary, a
   new node) are closed at start-up. A block the index did not expect marks it incomplete, for
   good, until the rebuild: an index with a hole is never served. Nothing here can stop a node
   from starting or from committing blocks.

6. **Crashes.** Records are appended first and the metadata written after; both are synced at
   the heights a checkpoint is written at. At open, records beyond the metadata are dropped; a
   log shorter than its metadata (data that never reached the disk) steps the index back to the
   last height whole in every log, and the start-up reads the missing blocks again.

7. **`GET /v1/governance/parameters` says what governance governs here.** The example in the
   specification listed fee prices and staking limits; on this chain those are node
   configuration and constants. The route returns the rules version, the block gas limit and the
   burn rate, the algorithm, hash and slashing registries and the pending upgrades.
   `last_changed_by` covers registry entries only, the one kind of change that leaves a receipt.

8. **`GET /v1/anchors/{id}`** is the handler of `GET /v1/proofs/{anchor_id}` under the name the
   specification gave it.

9. **Privacy switch.** No list carries a balance, a fee or an account nonce. The two fee
   parameters of the governance route are left out when `api.expose_token_state` is off. The
   open point of ADR-080 is closed the same way: `GET /v1/evidence/{id}` answers **403
   `TOKEN_STATE_HIDDEN`** on a node that hides token state, because an evidence file proves the
   attester's keys with the whole account leaf (balance and nonce included) and a leaf cannot be
   cut without breaking the proof. Such a node serves no evidence over HTTP; the page of a
   printed QR (`GET /v/{id}`) on it reports that the evidence cannot be fetched. On
   `viper-testnet-7` the public full node exposes token state and is unaffected; validators and
   bootnodes (flag off in their role configs) stop serving evidence.

### Consequences

- One more derived directory to keep level with the chain; deleting it (node stopped) costs a
  reindex, or nothing on a chain shorter than 50,000 blocks.
- About 80 bytes of disk per transaction, 160 for one that creates an attestation.
- An existing node needs one `pqcd lists reindex` after the upgrade, or its lists answer 503.
  Everything else on it works as before.
- `status` of `GET /v1/txs` has one value. The mempool is not listed.
- A reader of a filtered list must follow `next_cursor` to its end; the SDKs have iterators that
  do (`iter_transactions`, `iterTransactions`).

### Tests

`crates/pqcd/src/list_index/tests.rs` (record encoding, paging without repeats at several page
sizes, height filter, scan budget, reopen, gap, start above height 1, torn write, lost tail,
unreadable metadata); `crates/pqcd/tests/list_api.rs` (an in-process node with real signatures:
order, cursors, every filter, every 400, the routes of the two lookups, restart, index deleted,
index with a gap answering 503 while the node goes on, rebuild; a node that hides token state;
the shared rate limit); SDK tests in `sdk/python/tests` and `sdk/typescript/src/__tests__`.

## ADR-086 - `pqcd renew` Looks Signer Certificates Up In The EU Trusted Lists

**Date:** 2026-12-09 · **Status:** Accepted · Follows ADR-082 · No consensus rule changes, no new transaction type; a crate (`viper-trustlist`), a flag of `pqcd renew scan` (`--eu-trust`) and two optional members of the `viper-renewal-v1` manifest

### Context

A renewal package (ADR-082) says of a classical signature only that it matches the certificate
beside it (`KNOWN-ISSUES.md` R-22 (a)): "a self-made certificate passes". An archive of signed
contracts is renewed because the signatures in it matter, and the first thing a reader of the
package asks is whether the signer was a certificate of a qualified trust service provider. The
answer is public: every EU member state publishes a signed trusted list (ETSI TS 119 612), and
the Commission publishes a signed list of those lists. Nothing in the project could read them:
they are XML signatures over a canonical form, and the project had no XML canonicaliser (R-22
(b) records XML signatures as `not-checked` for that reason).

### Decision

1. **A lookup, on request, recorded with what it rests on.** `pqcd renew scan --eu-trust`
   fetches the list of the lists, the member state lists it needs and one OCSP answer or CRL per
   signer certificate; checks them; gives each signature a class (`eu-trusted-qualified`,
   `eu-trusted`, `revocation-unchecked`, `revoked`, `service-not-approved`,
   `certificate-not-valid-at-time`, `chain-not-trusted`, `signature-invalid`, `not-checked`);
   and writes into the manifest which lists were read (territory, sequence number, issue date,
   SHA-256, signer) and which answers were obtained. Without the flag a scan is what it was:
   offline, and silent about the certificate. Format and rules: `specs/renewal.md`, "EU trusted
   lists".

2. **The files relied on become objects of the package.** The list of the lists, the lists a
   path ended in and the revocation answers are copied to `<package>/trust/` and are leaves of
   the batch like any document. Two things follow. `pqcd renew verify` needs no network to show
   the classes: it reads the lists from the package, **verifies their signatures again**, builds
   the paths again and judges the stored answers again, taking from the record only the place of
   the files and the time of the check (the rule of ADR-082: the manifest is an index, not a
   proof). And an OCSP answer anchored with the documents is dated by the chain: years later it
   still shows the certificate was good on a day nobody can move.

3. **A crate with no network: `viper-trustlist` (Apache-2.0).** It judges bytes its caller
   obtained: exclusive XML canonicalisation, the enveloped XML signature of a list, the list
   itself, the path from a signer certificate to a listed service with the status of the
   service at a time, an OCSP response and a CRL. `pqcd` does the fetching and the caching
   (`reqwest`, already a dependency). The verification path stays buildable without a node
   crate.

4. **Dependencies: one new crate, `roxmltree` (MIT OR Apache-2.0), an XML tree parser with no
   dependencies of its own that refuses a DTD.** The rest was already in the tree for RFC 3161
   (`x509-cert`, `rsa`, `p256`, `p384`, `sha2`, `sha1`). What is written here instead of taken:
   - *Exclusive canonicalisation.* No maintained pure-Rust crate does XML Signature; the
     alternatives bind to libxml2 and xmlsec (C, and a system library on every machine that
     runs `pqcd`). The trusted lists need one algorithm (exclusive C14N without comments, no
     `InclusiveNamespaces` list) over documents with no DTD, which is about 200 lines over
     `roxmltree`. It is tested against the examples of the recommendation and against
     `xmllint --exc-c14n` (the fixtures are signed over xmllint's output), and it verifies the
     real list of the lists and a real member state list.
   - *OCSP.* The RustCrypto `x509-ocsp` crate is a release candidate against other versions of
     `der`. One request shape is written and one response shape is read (RFC 6960 basic
     response), with a 150-line DER reader.

5. **The trust anchor of the list of the lists is stated for what it is.** The program carries
   the certificates the list announced for its own signature when it was fetched over HTTPS on
   2026-12-09 (`crates/viper-trustlist/pins/eu-lotl-signers.pem`, append only). That is trust on
   first use; the authoritative anchor is the Official Journal (C 276, 16.8.2019) and the pivot
   lists. `--lotl-cert` replaces the built-in set with the operator's. A list signed with an
   unexpected certificate is accepted only when the last cached list, itself verified,
   announced that certificate; otherwise the scan stops and says what to check.

6. **Classes are conservative.** No class of trust without a verified revocation answer
   (`revocation-unchecked` instead). A list whose signature does not verify, or is made in a way
   that is not implemented, is not used and is named. A revoked certificate is `revoked`
   whenever it was revoked, with both times shown: the reference time is the signer's own clock
   unless a time-stamp covers the signature, and this is not the place to decide a dispute.
   Addresses of responders and CRLs are taken only from certificates a listed service issued.

### What this does not establish

It is not a validation under eIDAS and not ETSI EN 319 102-1. The `Sie` qualifiers of the lists
(`QCWithSSCD`, `QCForESig`, `QCForESeal`, `NotQualified`) are not read, so "qualified" here
means: a certificate that states `QcCompliance`, under a `CA/QC` service approved at the
reference time; whether the key was in a qualified device, and whether it is a signature or a
seal, is not decided. No name or policy constraints. Time-stamping authorities are not looked
up. Revocation is asked on the day of the scan. XML signatures inside documents stay
`not-checked`. The full list is in `specs/renewal.md` ("What this is not") and in R-22.

### Consequences

- A scan with `--eu-trust` is no longer offline, and tells the Commission, a member state and a
  CA which lists and which certificate serial numbers it asked about. `--offline` uses the
  cache and records revocation as not checked.
- A package grows by the lists it keeps: about half a megabyte for the list of the lists and up
  to a few megabytes for a member state list.
- The built-in certificates age. When the Commission rotates its signing certificate past what
  one cached list announces, a release must add the new one (the file is append only, so old
  packages keep verifying), or the operator gives it with `--lotl-cert`.
- `CertificateInfo` of `pqc-tsa` carries the DER of the certificate (one more public field).
- The manifest format is unchanged for a scan without the flag; with it, two optional members
  appear (`trust` at the top and in each signature). A reader that does not know them ignores
  them. `viper-renewal-v1` stays.

### Tests

`crates/viper-trustlist` (unit tests of canonicalisation, DER and time; `tests/trust.rs` on
generated fixtures, `tests/fixtures/generate.py`); `crates/pqcd/src/cli/renew/trust_tests.rs`
(scan against a local server, the package judged again offline, offline from the cache, an
expired answer, a signer of the list of the lists announced and not announced);
`crates/pqcd/tests/renew_e2e.rs` (the binary: scan with `--eu-trust`, anchor, verify offline);
`crates/pqcd/tests/renew_trust_network.rs` (ignored: the real lists from the network).

---

## ADR-087 - A Graphical Interface Served By The Binary On The Loopback Address (`pqcd gui`)

**Date:** 2026-12-09 · **Status:** Accepted · Follows ADR-074, ADR-080, ADR-082, ADR-084, ADR-086 · No consensus rule changes, no new transaction type, no new route on a node; one new command of `pqcd` and one new direct dependency that was already in the tree (`http-body-util`)

### Context

Everything the chain offers a user (seal a document, verify it, put a QR on its print, renew an
archive of signed documents) was reachable only through `pqcd` in a terminal. The people the
product is for are notaries, archivists, law firms and public offices: they will not type a
command, and a product they cannot use does not exist for them. The verification page of a
node (ADR-084) covers one case, a reader who scans a QR; it cannot seal, because sealing needs
a key.

Three shapes were possible. A **hosted web application** would hold users' keys, or sign in the
browser with JavaScript implementations of ML-DSA and SLH-DSA that this project does not have
and could not audit, and it would receive every document. A **desktop application** (a webview
shell or a native toolkit) is a second program to build, sign and distribute for each system,
with tens of new dependencies in a tree that `cargo deny` keeps small. A **page served by the
binary itself on the loopback address** needs neither: the key stays where the commands already
use it, the documents stay on the machine, and the code that runs is the code of the commands.

### Decision

1. **`pqcd gui` serves one page on `127.0.0.1` and nothing else.** A free port unless `--port`;
   the address is printed and, unless `--no-open`, handed to the desktop (`xdg-open`, `open`,
   `start`). There is no flag to listen on another address: a remote interface is a hosted
   application, which is the shape rejected above. Ctrl-C stops it.

2. **The page calls the commands' functions; it implements nothing.** The functions behind
   `wallet attest`, `wallet lt-key-add`, `wallet faucet`, `batch build`/`stamp`, `evidence
   fetch`/`verify`, `print stamp`/`qr`/`check` and `renew scan`/`anchor` were split where
   needed into a part that reads the command line and prints, and a part that takes a request
   and returns a result (`attest_lt_prepare` + `PreparedAttestation::sign_and_submit`,
   `lt_key_add_submit`, `faucet_request`, `check_fetched`, `scan_package`, `anchor_package`;
   `run_verify`, `run_stamp`, `run_qr`, `check_reference` were already that). The handlers of
   the page (`crates/pqcd/src/cli/gui/api.rs`) call those. A seal made from the page is the
   transaction `pqcd wallet attest` makes: `attestation_create_lt`, SHA3-384, ML-DSA envelope
   and SLH-DSA co-signature (ADR-074, the default since 0.16.0); several files are one batch
   (ADR-080). The split of `attest` into "build and price" and "sign and submit" is what lets
   the page show the cost and ask before anything is signed; the command signs right after.

3. **Who may talk to it: three checks on every request** (`gui/guard.rs`).
   - `Host` is `127.0.0.1:<port>` or `localhost:<port>`, exactly once. A page of another site
     whose name is made to resolve to 127.0.0.1 (DNS rebinding) sends its own name and is
     refused.
   - `Origin`, when present, is this origin; `Sec-Fetch-Site`, when present, is `same-origin`
     or `none`. A page of another site cannot make the program act (CSRF), whatever it holds.
   - Every route under `/api/` needs the token of the run as `Authorization: Bearer`. The token
     is 256 random bits, made at start, compared in constant time, and printed in the
     **fragment** of the address (`http://127.0.0.1:<port>/#t=<token>`): a fragment is not sent
     in a request, so the token is in no request line, no `Referer` and no log. The page reads
     it, keeps it in `sessionStorage` and removes it from the address bar.
   - **No cookie.** A session cookie (`HttpOnly`, `SameSite=Strict`) was the first design and
     was dropped: cookies are not kept apart by port, so the browser would send it to any other
     program listening on another port of 127.0.0.1 that the person is led to open, and on a
     machine with several users that program can belong to someone else. `sessionStorage` is
     kept apart by origin, port included, and ends with the tab.
   - The page itself (`GET /`) is served without the token: it is the same for everyone, holds
     no secret, and can do nothing without one.

4. **Keys and passphrase.** The keystore is read by the process, as by the commands. The page
   sends the passphrase in the body of the request that signs; the handler reads that body into
   memory that is zeroized on drop, hands the passphrase to the signing function and drops it.
   It is never logged, never echoed (a body that does not parse is answered with a fixed
   sentence, because a parser's message can quote its input), and not taken from
   `VIPER_PASSPHRASE`. No key, seed or mnemonic is in any answer; for that reason **creating
   and recovering a wallet stay commands**: showing the 24 words in a browser is exactly what
   this rule forbids. What cannot be promised: the HTTP layer's own read buffer is not wiped,
   and a process of the same user can read the memory of this one.

5. **Uploads go to disk as they arrive.** `POST /api/upload` writes the body piece by piece
   into a private directory (0700) under the temporary directory and stops at
   `--max-upload-mib` (default 512) with 413; a declared `Content-Length` over the limit is
   refused before a byte is read. The file is then hashed from disk by `fingerprint_file`, the
   function of the command. Stamping a PDF reads it whole, as `pqcd print stamp` does. The
   directory is removed when the program stops (Ctrl-C, hang-up, termination). A copy of each evidence file (digests and signatures, no
   document content) is kept under `~/.viper/evidence`, so that "verify" finds the evidence of
   a file sealed on this machine from the file alone.

6. **The page follows ADR-084.** One HTML document, style and script inline and named by
   SHA-256 in the content security policy (`default-src 'none'`, requests to this origin only),
   `no-store`, no external resource, no tracking, icons as inline SVG, Italian and English with
   the first taken from `Accept-Language`. The DOM is built with `textContent`, never with
   markup from an answer.

7. **Errors are sentences.** The commands' errors are written for a terminal. `gui/plain.rs`
   maps the known ones to a code the page acts on and a sentence in the two languages
   (`needs_key`: "this wallet is not ready to seal yet", with the button that fixes it); the
   original text travels as a "technical detail". Unknown errors get a generic sentence and
   the same detail. Never a backtrace.

8. **Every screen says what a seal does not prove**: not the identity behind the key, not the
   truth or legal value of the content, nothing about a printed copy; and that the network is a
   test network. A verification against a network the build does not know and without
   `--genesis` is shown with the warning `pqcd evidence verify` prints.

### What this does not do

It is not an installer, not a desktop application and not a hosted service: someone installs
`pqcd`, makes the wallet in a terminal once and starts `pqcd gui` (or prepares an icon that
does). Renewal takes a folder path typed by hand and a first scan only; a second generation,
exports, revocation, transfers and key management stay commands. The local routes under
`/api/` are the page's, not a public interface: they are not in `API.md` and may change with
the page. The limits are in `KNOWN-ISSUES.md` (D-09) and in `docs/gui.md`.

### Alternatives considered

- **Hosted web application**, **desktop shell**: above.
- **A cookie for the session**: above (point 3).
- **The token in the query string**: sent to the server in the request line and kept in the
  browser history; the fragment is neither sent nor needed by the server.
- **Unix socket or named pipe instead of TCP**: browsers do not open them.
- **TLS on loopback**: a certificate for 127.0.0.1 means a private CA in the user's trust
  store, a larger risk than the one it removes; the traffic never leaves the machine.
- **Multipart uploads**: a new dependency (`multer`) for what a request body already does.

### Consequences

- `pqcd` gains a command and about 3 000 lines, a third of them the page. One direct
  dependency is declared (`http-body-util`, already in `Cargo.lock` through axum and reqwest).
- `pqcd wallet attest`, `lt-key-add`, `evidence fetch`, `renew scan` and `renew anchor` print
  what they printed; `attest` and `renew anchor` now ask for the passphrase after the node has
  been reached and the cost computed instead of before (a wrong node address fails before the
  prompt).
- The security of a seal made from the page is the security of the machine it runs on, as for
  the commands; the page adds a browser to what must be trusted on that machine.

### Tests

`crates/pqcd/src/cli/gui/tests.rs` (no node: the command line, Host / Origin / token, the
upload limit, a good file and a changed file and a broken evidence file, the passphrase in no
answer, errors in plain words, the page and its policy);
`crates/pqcd/tests/gui_e2e.rs` (the binary and an in-process node: the address without the
token, the status line, the second signature switched on from the page, a PDF sealed and
compared with what `pqcd wallet attest` writes on chain, the evidence accepted by `pqcd
evidence verify`, the stamped PDF and the QR, verification of the file and of the file with
one byte changed, a batch of three, a folder renewed and accepted by `pqcd renew verify`, the
passphrase absent from every answer and from everything the program printed, the files of the
run removed at Ctrl-C, at a hang-up and at a termination).

---

## ADR-088 - Hybrid Signatures As Rules Versions 5 And 6: ML-DSA-65 With ECDSA P-384

**Status:** Accepted (2026-12-10). Implemented in v0.16.0 behind rules versions 5 and 6; **no
network has them scheduled**: the heights are chosen at release time (`UPGRADES.md`).
**Closes:** KNOWN-ISSUES R-19. **Touches:** ADR-074 (long-lived profile, unchanged), ADR-075
(rules upgrades), ADR-077 (two voting phases), ADR-078 (validators), ADR-080 (evidence files).

### Context

Up to rules version 4 every signature that agreement rests on is one ML-DSA-65 signature:
proposals, prevotes, precommits (which are the commit signatures of a block), the attestations
of state roots to light clients, the two votes of an equivocation proof. So are ordinary
transactions. BSI TR-02102-1 and ANSSI recommend ML-DSA only together with an established
scheme, and ANSSI requires it for qualified products; ETSI TS 119 312 §6.4.1 describes the same
combination. The long-lived attestation profile (ADR-074) already carries two signatures, but
both post-quantum (ML-DSA and SLH-DSA), and it covers one record, not the agreement that
finalizes it. A break of ML-DSA alone (a flaw in the scheme or in the one implementation every
validator runs) would let its author sign for every validator.

### Decision

1. **One composite algorithm, `alg_id = 0x0030`, `ml-dsa-65-ecdsa-p384`.** The construction is
   `id-MLDSA65-ECDSA-P384-SHA512` of the IETF LAMPS draft *Composite ML-DSA for use in X.509
   Public Key Infrastructure and CMS* (`draft-ietf-lamps-pq-composite-sigs`), read in the
   editor's copy on 2026-12-10: the text that uses the prefix
   `CompositeAlgorithmSignatures2025` and the label `COMPSIG-MLDSA65-ECDSA-P384-SHA512`.
   `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)` with an empty `ctx`; ML-DSA-65 signs
   `M'` with the label as its FIPS 204 context, ECDSA P-384 signs `M'` with SHA-384. A
   signature is valid only if **both** verify. Because both halves sign a message that names
   the composite, a half does not verify as a plain signature over `M` and a plain signature is
   not half of a composite.
   - Public key: `ML-DSA-65 pk (1952) || P-384 point, uncompressed (97)` = 2 049 bytes, as in
     the draft.
   - Signature: `ML-DSA-65 sig (3309) || r (48) || s (48)` = 3 405 bytes. **This is the one
     deviation**: the draft carries the ECDSA part as a DER `Ecdsa-Sig-Value` of variable
     length; here it is fixed-width and `s` must be in the lower half of the order. A consensus
     object needs one length per algorithm and one encoding per signature (with DER and either
     `s` anybody can make a second valid signature from a valid one). The components are the
     draft's: a test verifies the draft's own vector for this algorithm after re-encoding its
     ECDSA part (`crates/pqc-crypto/src/composite/tests.rs`, vectors under
     `crates/pqc-crypto/tests/vectors/`).
   - The draft is not an RFC. Its prefix and labels changed between revisions; the datatracker
     could not be read from the build machine, so which numbered revision the editor's copy
     corresponds to is not recorded here. If the final text differs, the fix is a new `alg_id`
     next to this one, not a change of `0x0030`.
   - P-384 and not P-256 or Ed25519: it is the curve BSI and ANSSI list at the level of
     ML-DSA-65 (NIST category 3), and the pair is one of the draft's named combinations.
     Implementation: the `p384` and `ecdsa` crates of RustCrypto, constant-time in the secret.
   - Both secret keys come from the 32-byte seed a wallet or a validator already keeps: the
     ML-DSA-65 key as FIPS 204 derives it, the P-384 scalar from
     `SHAKE-256("VIPER-ECDSA-P384-KEYGEN-V1" || seed || counter)`. There is no second secret to
     generate, store, back up or move to a new machine. The two keys are computationally
     independent; a stolen seed gives both, as a stolen file with two keys would.
   - Signing is hedged (FIPS 204 `rnd`; RFC 6979 nonce mixed with fresh randomness).
   - Fee class: premium, as SLH-DSA. A composite verification is one ML-DSA-65 verification
     plus one P-384 verification and measured about five times the cost of ML-DSA-65 alone
     (registry figure 11 400/s against 55 000/s); there is no class between standard and
     premium, and the higher one is the safe side for a new algorithm. Consensus signatures
     pay no fee.

2. **Two rules versions, not one.**
   - **Rules version 5, "classical keys".** From its first block the composite algorithm is in
     the algorithm registry of the state: an account may hold a composite key and sign with it.
     The transaction `ValidatorRegisterClassicalKey` (`0x0406`) becomes valid. Consensus
     signatures do not change.
   - **Rules version 6, "hybrid consensus signatures".** From its first block every proposal,
     prevote, precommit and commit signature, every light-client attestation and both votes of
     an equivocation proof about such a height are composite signatures, by the validator's
     ML-DSA-65 consensus key and its registered P-384 key. An ML-DSA-65 signature alone is not
     a vote and finalizes nothing.

   One version would mean registering keys under rules that do not know the transaction, or
   switching on signatures nobody could have registered keys for. With two, the interval
   between the heights is the time validators have to register, and the chain itself shows who
   has (`GET /v1/status`, `hybrid`). The schedule format already forces version 6 after
   version 5.

3. **A validator registers its classical key with a proof of both keys.**
   `ValidatorRegisterClassicalKey` is sent by the operator account and carries the algorithm
   (`0x0030`), the P-384 public key and one composite signature, by the validator's current
   consensus key and the new key, over a preimage that names the network (fork digest), the
   operator, the algorithm and both public keys. The chain refuses a key another validator
   holds, a malformed point, a proof that does not verify, a validator that is exiting or
   tombstoned, a consensus key that is not ML-DSA-65. Registering again replaces the key; the
   replaced keys stay in the record (at most four, each until the evidence window of its last
   height has passed) so that a double vote signed with a replaced key can still be proven.
   State: one leaf per validator in a new category `0x12`, and a singleton `0x13` with the
   first height of hybrid consensus. Both are absent, and the state root is what it was, until
   version 5.

4. **Under version 6 the active set stays what it is; who has no key cannot sign.**
   - Nobody is jailed or removed for not having a key. A validator without one stays in the
     set and in the turn order: its turns as proposer cost a round, its vote is missing. If
     fewer than a quorum have a key at the height, the chain stops there until enough register
     (the registration is a transaction, so it needs a block: **a network must not reach the
     height without a quorum of ready validators**, and the rollout checks it,
     `pqcd wallet hybrid-status`).
   - A candidate without a classical key is not activated (the ones behind it in the queue
     are); a jailed validator without one cannot unjail; a new validator, or a rotated
     consensus key, must be ML-DSA-65.
   - A node whose validator has no classical key on chain, or whose keystore does not hold the
     seed of the registered key, **refuses to sign**: it logs an error at every height
     (`HYBRID CONSENSUS: this validator CANNOT SIGN`), reports `hybrid.refusing_to_sign` in
     `/v1/status`, keeps following the chain and starts signing when the key is registered.
     It does not exit: registering needs a synced node. Before the height it logs a
     warning at regular intervals of blocks.

5. **Accounts: composite keys are accepted, ML-DSA-only keys stay valid.**
   - `pqcd wallet create --alg ml-dsa-65-ecdsa-p384` makes an account whose only key is
     composite: every transaction it signs is hybrid.
   - `pqcd wallet hybrid-key-add` adds a composite key (from the same seed) to an existing
     ML-DSA-65 account; `wallet send` and `wallet attest` then sign with it.
   - `wallet create` keeps ML-DSA-65 as its default in this release: the release ships before
     any network is at version 5, where a composite account cannot be opened. The default can
     change in the release after the heights have passed on the public network.
   - **Transactions signed with ML-DSA alone remain valid after version 6.** Refusing them
     would lock every existing account out of its funds at a height (the key that would have
     to sign the move to a composite key is the key being refused), and would break every
     client and hardware signer that knows ML-DSA only. What a forged user signature can do is
     bounded by that account; what a forged consensus signature can do is not. A user who
     wants hybrid protection has it today; a deadline for ML-DSA-only accounts, if one is ever
     set, is a later rules version with a long notice.
   - The long-lived profile (ADR-074) is unchanged: ML-DSA with SLH-DSA, both required. A
     composite key cannot be its lattice half.

6. **Evidence files** (`viper-evidence-v1`, ADR-080) carry, for a block of rules version 6,
   the classical keys of the validators with a proof that they are all the keys of that state
   (the whole category `0x12` under the state root). The verifier checks commit signatures of
   such a block as composite ones and refuses a file without the keys. Files about earlier
   blocks are unchanged and verify as before. A registration of a classical key is a change of
   the validator set for the chain of handoffs.

### What stays ML-DSA only, or not hybrid

- The identity of a node on the network (ML-DSA-65, ADR-079). The key exchange between nodes
  is a separate matter and is already a hybrid of ML-KEM and X25519.
- Checkpoints and archival signatures (SLH-DSA, hash-based, which BSI and ANSSI accept alone).
- The long-lived profile (two post-quantum families).
- Ordinary transactions of accounts that did not add a composite key (point 5).
- Blocks before the first height of version 6: their commit signatures are ML-DSA-65 and are
  not re-signed.
- Signing paths of rules versions 1 and 2 (single proposer): a network at version 6 is past
  them.

### Compatibility

Up to the first block of version 5 a node of this release builds and accepts exactly the
blocks of 0.15.x: same transactions, same state root (the new categories contribute no leaf
while empty), same signatures. The replay and cold-sync gates (ADR-052, P-COMPAT-001) and
`crates/pqcd/tests/upgrade_boundary.rs` run unchanged. A node of 0.15.x stops one block before
the first height of version 5 and says why, as at every rules upgrade (ADR-075).

The checkpoint record gains two optional fields (classical keys, first hybrid height); a
checkpoint written before them restores as before.

The ML-DSA-only rule for heights before the first block of version 6 stays in the binary for
as long as the chain has such blocks: a node that syncs from genesis verifies them under the
rules they were built with (ADR-075, which supersedes the removal schedule of P-COMPAT-001 §7
for rules that change at a height).

### Retiring the classical half

The P-384 half is there for the transition, not for ever. It is retired when one of these
happens, whichever comes first:

- NIST (the transition schedule of IR 8547), BSI or ANSSI mark ECDSA P-384 as to be withdrawn,
  or stop recommending it alongside ML-DSA;
- a credible estimate of a practical attack on P-384, quantum or classical, is published;
- a flaw in the P-384 code we depend on cannot be fixed in time, so that the half adds risk
  instead of removing it.

How it is retired:

1. **Consensus.** A new rules version, scheduled at a height like every other (ADR-075) and
   announced in `UPGRADES.md` with the usual notice, under which votes and commits are signed
   with ML-DSA-65 alone again, or with a composite of two post-quantum families if one is
   standardised by then. The lifecycle of the algorithm registry is not the tool here: it
   governs which transactions are admitted, not which consensus messages are accepted.
2. **Accounts with a composite key.** In the same release `0x0030` moves from `Active` to
   `Discouraged` (still admitted, flagged), and in a later one to `Deprecated` (no longer
   admitted), so that holders have time to rotate to an ML-DSA-65 key. The states only move
   forward (`alg.rs`, SPEC-ACCOUNT-001 §7.4).

What stays true of the past: blocks of version 6 are not re-signed and are still verified as
composite, under the rules of their height. Once P-384 falls, a forger can produce the
classical half of an old signature but not the ML-DSA-65 half, so an old block proves exactly
what ML-DSA-65 proves. Nothing that was valid becomes invalid.

The opposite case, a break of ML-DSA while P-384 still holds, is not a retirement: the
classical half is then what protects consensus, and the answer is a rules version that moves to
another post-quantum family.

### Alternatives considered

- **Two signatures side by side in every vote, without a composite algorithm.** Two fields to
  keep consistent in every structure that carries a signature, and no binding between the two
  (a half could be reused as a plain signature). The composite is one signature with one
  identifier everywhere.
- **SLH-DSA as the second signature of votes** (hash-based, accepted alone): 7 856 to 49 856
  bytes and tens of milliseconds per vote, three votes per validator per block.
- **Ed25519 or P-256**: below the level of ML-DSA-65; Ed25519 is not in the BSI list.
- **A separate keystore for the classical key**: a second secret for every operator to protect
  and to forget in a migration, for no gain against the attacker this defends from (one who
  can forge ML-DSA, not one who reads the disk).
- **Jail validators without a key at the height**: turns a missed step of an operator into a
  penalty and a state change at the boundary; refusing their signatures is enough.
- **Exit the node when it cannot sign**: the operator then cannot register the key through it.
- **Refuse ML-DSA-only transactions from version 6**: point 5.

### Consequences

- A block of version 6 with n signatures is 96·n bytes larger; a vote 96 bytes. Verifying a
  vote costs one P-384 verification more.
- A forger needs both ML-DSA-65 and ECDSA P-384 to sign a vote. Against a quantum computer
  alone the protection is ML-DSA-65's, as before; against a break of ML-DSA alone it is
  P-384's.
- An operator has one more step before the second height, and none after.
- The seed now protects two keys; its handling does not change.

### Tests

`crates/pqc-crypto/src/composite/tests.rs` (the draft's vector, each half wrong, malleability,
lengths); `crates/pqc-state/src/tests/hybrid.rs` (state root unchanged up to version 4,
registration and its refusals, replaced keys, activation and unjail under version 6);
`crates/pqc-consensus/src/commit/hybrid_tests.rs` (a block of version 6 with ML-DSA
signatures, with one wrong half, with a signer without key; versions up to 5 unchanged);
`crates/pqc-consensus/src/storage/tests.rs` (checkpoint with and without the new fields);
`crates/pqc-state/tests/evidence_cross.rs` (the leaf of a classical key in the node and in the
verifier); `crates/pqcd/tests/hybrid_consensus.rs` (four validators across both heights, a
composite account key, a restart, a late joiner, a node without the schedule; a validator
without key reported, taking no part, ML-DSA votes refused, registered late);
`crates/pqcd/tests/byzantine_collusion.rs` (two of seven signing everything twice across both
heights, removed by proofs from each side of the second); `fuzz/fuzz_targets/fuzz_composite_sig.rs`.

### Rehearsal

`scripts/hybrid-rehearsal.py`, run on 2026-12-10 with the v0.15.0 release binary and a release
build of this code (`--features hybrid-kem-tls`) on a private network of four validators, a
sentry and full nodes on one machine. The network started on v0.15.0; the nodes were moved
to the new binary one at a time while blocks went on being signed by validators on both
binaries; a node left on v0.15.0 stopped one block before the first height and said why;
three validators registered, the fourth did not, and was reported; at the second height the
last ML-DSA block was followed by blocks with composite signatures only (algorithm 48, 3 405
bytes), none by the fourth validator, whose node logged that it could not sign and went on
following; it registered and signed again a few blocks later, without a restart; transfers
and attestations were signed with a composite key added to an ML-DSA account and with a
composite-only account, an ML-DSA-only account went on working, and the evidence files of the
attestations verified offline (and did not without the classical keys); a validator
restarted after the height signed again; the old node, upgraded in place, and a node started
from an empty disk reached the same block and state root as the others.

Not rehearsed: moving the second height forward after a chain has stopped at it for lack of
a quorum (`UPGRADES.md`); a consensus key rotation to a new ML-DSA-65 key under version 6
on a running network (only the refusal of another algorithm is tested; the classical key
stays the registered one, and the node finds its seed among the entries of its keystore).

## ADR-089 - The Token Of The Early Design Is Withdrawn: Fees Are Paid In A Technical Unit

**Date**: 2026-12-10
**Status**: Accepted
**Supersedes**: ADR-024

### Context

The early design of the chain (ADR-024, April 2026) gave it a token in the usual sense: a
fixed supply of one billion units shared out at genesis among the project's author (released
over four years), a treasury, the first validators and a reserve, with staking amounts in
those units. The plans of that time also counted on grants and equity to fund the work. The
first public commits of this repository, from 2026-08-24 to 2026-11-16, carry those texts;
they were removed from the published tree on 2026-11-16, and they are left in the history on
purpose, so that what was planned and what was dropped can both be read.

The project became something else on the way: infrastructure for evidence that has to stay
verifiable for decades (attestations, timestamps, renewal of electronic signatures). Nothing
in that needs a tradable asset, and an asset would make the project read as a crypto-asset
offer to the people it is for: archives, public bodies, trust service providers, auditors.

### Decision

1. ADR-024 is superseded. Its supply, its allocation at genesis and its staking amounts are not
   in force on any network of this project, and none of them will be brought back.
2. Fees are paid in a technical unit of the chain (its smallest part is the base unit). It exists to put
   a price on bytes and signature checks (ADR-005), so that the network cannot be flooded; it
   is not an investment and carries no claim on anything.
3. On the public test networks the unit is given out free by a faucet and created by the
   network for the operator-run validators. It is not sold, it has no price, and there is no
   intention to seek its admission to trading on any platform.
4. Documents of this project do not present the unit as an opportunity, quote a price for it
   or announce a listing. A text that would is a change to this decision, not an editorial
   one.

### Consequences

- The fee model, the names of the fee units in code and specifications, and the
  validator set run by the operator are unchanged.
- An institution or an auditor reading the history finds the early token there, and this
  decision saying when and why it was dropped.
- A mainnet, if there is ever one, needs its own decision on fees and on who runs validators;
  it does not inherit ADR-024.

## ADR-090 - Validator Accountability As Rules Version 7: The Bond Outlasts The Evidence

**Status:** Accepted (2026-12-10). Implemented behind rules version 7; scheduled on
`viper-testnet-7` at block 16 600 by v0.17.0 and in force there since 2026-12-12 14:00 UTC. **Closes:** TASK-253, the weaknesses W-1 to W-5 of SPEC-ACCOUNTABILITY-001 §8 (from
the height version 7 is scheduled at). **Touches:** ADR-048 (correlation penalty), ADR-050
(slashing-verifier registry), ADR-075 (rules upgrades), ADR-078 (admission), ADR-088 (hybrid
signatures).

### Context

Writing SPEC-ACCOUNTABILITY-001 from the code found five places where the accountability rules
of the chain do not hold what they are commonly expected to (spec §8):

- **W-1** Unbonding lasted 120 blocks, the evidence window 2 419 200, and an Exited record kept
  the paid bond in `self_bond`: evidence against a validator that had left credited the
  protocol address with an amount no account was debited for, and the offender kept the bond.
- **W-2** `ConsensusKeyRotate` overwrote the consensus key: a double vote signed under the
  replaced key could no longer be proven.
- **W-3** The registry entry `0x01` (500 bps) was in the state root but not read; the
  transition used a constant of the same value.
- **W-4** The tombstone bound the address only: the consensus key of a slashed validator could
  be registered again from another address.
- **W-5** What remained of the bond after a slash stayed locked in the record with no rule
  saying so.

The correlation window, 6 220 800 blocks, had been sized for 500 ms blocks: 432 days at 6 s,
11.8 years at the one block per minute of an idle `viper-testnet-7`.

No validator outside the operator's runs on `viper-testnet-7`, and the admission condition of
the spec (§8) keeps it so until these rules are in force.

### Decision

All of it is one rules version, **7**, gated by height like versions 5 and 6
(`pqc_types::bonded_accountability(rules_version)`, i.e. `rules_version >= 7`). Below it every
code path is the one of 0.16.0.

1. **W-1: the bond is held for as long as evidence can come.**
   - Unbonding lasts `VALIDATOR_UNBONDING_PERIOD_V7 = 201 600` blocks, and the equivocation
     evidence window is `EVIDENCE_VALIDITY_WINDOW_BLOCKS_V7 = 201 600` blocks: 14 days of 6 s
     blocks. Both are parameters of version 7 (`crates/pqc-types/src/validator.rs`,
     `crates/pqc-types/src/slashing.rs`), and a compile-time assertion keeps the window no
     longer than unbonding. They are counted in blocks: on a chain that makes fewer blocks
     when idle (`viper-testnet-7` makes one a minute with an empty mempool) they last longer
     in time, up to 140 days, never shorter.
   - The validator that exits stays in its record as `Unbonding` with its bond in `self_bond`,
     out of the active set at once, and slashable for the whole period: that record is the
     unbonding entry. Its release is at the end of block `start_height + 201 600 + 2`
     (`pqc_types::unbonding_release_height`). The two blocks come from the conventions of the
     state, not from a choice: `start_height` is the state height the exit was applied to, so
     the exit is in block `start_height + 1`, the last height the validator voted at in the
     set; evidence is judged against the state height of the block that includes it, so
     evidence of that vote can be included up to block `start_height + 1 + 201 600 + 1`. That
     is the release block, and the transactions of a block come before the releases at its
     end. Up to version 6 the release stays at `start_height + 120`.
   - The release pays the bond to the operator and sets `self_bond` to zero.
   - A slash takes from what the record holds, bonded or unbonding; an `Exited` record holds
     nothing, whether released under version 7 or earlier (a record released under version 6
     still shows its paid bond). The amount credited to the protocol address is exactly the
     amount taken. Evidence that arrives after the release (a vote signed after the exit, or
     evidence of a validator that left before version 7) slashes zero, the zero is recorded in
     the correlation ledger, and the tombstone and the jail apply.
   - A unit that is still unbonding when version 7 comes into force waits for the new period
     from its own start height: it becomes slashable for longer, which is the point.

2. **W-2: retired consensus keys are kept with their heights.** At the activation of a rotation
   under version 7 the replaced key is stored with the range of heights whose votes it signed
   (`valid_from..=valid_until`, the last being the block at whose end the rotation took effect)
   in a new state category `0x14` (one leaf per validator: the start height of the current key
   and the retired keys, oldest first). Retired keys are kept while their last height is
   inside the version-7 evidence window, and dropped at the next rotation after that. Evidence
   is verified against the key valid at the evidence height: the retired key whose range holds
   it, else the current one; at a height of composite consensus, the composite of that
   consensus key and of the classical key valid at that height (a replaced classical key,
   registered away at state height `a`, signed the votes up to `a + 1`). The tolerance of
   version 6, any current or replaced classical key, is replaced by the key of the height. Keys
   replaced before version 7 are not recoverable: nothing kept them.

3. **W-3: the registry fraction is the one applied.** Under version 7 the base fraction is the
   `slash_fraction_bps` of the registry entry `0x01` (capped at 10 000), read at slash time. No
   governance effect can change that entry today (core types are code-governed, ADR-050); the
   point is that a reader of the state root reads the fraction in force, and that a later rules
   version that lets governance tune it needs no change of the slashing path.

4. **W-4: the tombstone binds the keys.** A slash under version 7 tombstones the validator's
   current consensus key, its retired consensus keys, its classical key and its replaced
   classical keys: their digests (`tagged_hash("VIPER-TOMBSTONED-KEY-V1", pk)`) go into a new
   state category `0x15`, permanently. Under version 7 `ValidatorRegister` and
   `ConsensusKeyRotate` refuse a tombstoned consensus key (`CONSENSUS_KEY_TOMBSTONED`) and
   `ValidatorRegisterClassicalKey` a tombstoned classical key (`CLASSICAL_KEY_TOMBSTONED`),
   from any address; a rotation to such a key recorded earlier is dropped at activation. The
   keys of validators tombstoned before version 7 have no digest, so the check also looks at
   the consensus and classical keys of every tombstoned record.

5. **W-5: the rest of the bond is released after unbonding.** Under version 7 `ValidatorExit`
   accepts a Jailed validator: it unbonds what is left, which is paid to its operator after
   the unbonding period, and it stays tombstoned. It never validates again: unjail refuses a
   tombstoned validator (as before), `ValidatorRegister` at a tombstoned address is refused
   even once the record is Exited (it would clear the tombstone), and its keys are refused
   everywhere (4). The release is the operator's choice; until it sends `ValidatorExit` the
   rest stays locked. A slash during unbonding stops the release (the record becomes Jailed);
   the operator unbonds again, for a new full period.

6. **Correlation window: 201 600 blocks**, the evidence window (`CORRELATION_WINDOW_BLOCKS_V7`).
   The ledger records a slash at the height it is applied, and evidence of a fault lands up to
   one window after the fault. With a correlation window equal to the evidence window, any two
   faults at the same height are always in each other's window, whenever each is proven; a
   longer window would correlate faults that cannot have been coordinated in one attack, a
   shorter one would let colluders escape the multiplier by spacing their proofs. The
   fixed-point formula (ADR-048) is unchanged.

A registration at an address whose (unslashed) validator exited starts a new key history: no
vote of the old one can still be within the window, which is no longer than unbonding.

### What it costs, what it does not change

- An operator who exits waits 14 days (or more on an idle chain) for its bond instead of 120
  blocks.
- The evidence window shrinks from 2 419 200 to 201 600 blocks under version 7: a double vote
  has to be submitted within 14 days of 6 s blocks. The node writes evidence files as soon as
  it sees two votes (spec §3.6); a submitter has that long to send one.
- Voting power stays one per validator; removal from the active set (what protects agreement)
  is unchanged. No liveness penalty, no proposal-equivocation offence, no reward for the
  submitter: those remain in spec §8.
- The retired classical keys keep their own retention rule of version 5 (2 419 200 blocks, at
  most four), which covers the shorter window.

### Compatibility

Up to the first block of version 7 a node of this branch computes exactly what 0.16.0 does:
same transactions accepted and refused, same state root (categories `0x14` and `0x15`
contribute no leaf while empty, and nothing writes them below version 7), same checkpoint
bytes (the two new checkpoint fields are not written while empty, and a checkpoint without them
restores as before). The replay and boundary gates run unchanged: ADR-052 / P-COMPAT-001,
`crates/pqcd/tests/upgrade_boundary.rs`, `crates/pqcd/tests/hybrid_consensus.rs`,
`crates/pqcd/tests/byzantine_collusion.rs`. The schedule of `viper-testnet-7`
(`BUILTIN_SCHEDULES`, `KNOWN_NETWORKS`) is not changed: version 6 at block 15 100 is its last
entry.

This build knows version 7 (`MAX_SUPPORTED_RULES_VERSION = 7`); the test-only no-op version
moves to 8 (`test-rules-v8`).

### Alternatives considered

- **Refuse evidence against Exited records** (W-1): the evidence of a vote signed after the
  exit would then prove nothing at all; with this decision it still tombstones.
- **Zero the bond on exit and keep a separate unbonding queue** (W-1): a second structure for
  the same funds; the record already holds them while it is Unbonding.
- **Keep the long evidence window and lengthen unbonding to match** (W-1): 2 419 200 blocks
  would lock a leaving operator's bond for about 168 days at 6 s, and for years idle.
- **Release the rest of the bond automatically at the slash** (W-5): an automatic transfer at
  a time the operator did not choose; the explicit exit costs one transaction.
- **Store the tombstoned keys in clear** (W-4): a digest is enough to refuse them and keeps
  the leaf 32 bytes.

### Tests

`crates/pqc-state/src/tests/accountability.rs`: each weakness as it is up to version 6 (kept)
and from version 7 (closed): the exact W-1 scenario (exit, release, then evidence: zero
slashed, zero credited, recorded, tombstoned) and the evidence that lands on the last block of
its window before the release; a double vote under the old key after a rotation, with real
ML-DSA-65 signatures, refused under version 6 and proven under version 7, and the old and new
keys refused outside their heights; the key of each height at composite heights; the registry
fraction changing the slash; a slashed key refused from another address for registration,
rotation and classical registration, including a key slashed under version 6; a slashed
validator unbonding its rest and never coming back; the correlation window; the new state
categories staying empty below version 7. `crates/pqc-consensus/src/storage/tests.rs`: a
checkpoint with and without the new fields.

### Rollout

Scheduled on `viper-testnet-7` at block 16 600 by v0.17.0, after the rehearsal of 2026-12-12
(`UPGRADES.md`), and in force from that block the same day: four validators of four ready, no stop. Before a rules version is scheduled, as for every one: a release that applies both rules by
height, a rehearsal on a private network with the two binaries (`scripts/upgrade-rehearsal.py`),
a row in `UPGRADES.md` and `BUILTIN_SCHEDULES` in the same commit, and the height in
`KNOWN_NETWORKS` of `crates/viper-evidence/src/networks.rs`. The admission condition of
SPEC-ACCOUNTABILITY-001 §8 is met only from the height version 7 comes into force.

## ADR-091 - `pqcd renew` Carries The Validation Report Of A DSS The User Chooses

**Date:** 2026-12-12 · **Status:** Accepted · Follows ADR-082, ADR-086 · No consensus rule changes, no new transaction type, no new dependency; flags of `pqcd renew scan` (`--dss`, `--dss-insecure-http`, `--dss-timeout`) and two optional members of the `viper-renewal-v1` manifest

### Context

`pqcd renew` says of a classical signature that it matches the certificate beside it and, with
`--eu-trust`, where that certificate stands in the EU trusted lists (`KNOWN-ISSUES.md` R-22
(a)). Neither is a validation under eIDAS: no ETSI EN 319 102-1 algorithm, no XAdES, no PAdES
beyond the CMS inside, no qualification of the signature. The question an archive is renewed
for ("was this a valid qualified signature?") stays open.

That validation exists, open source, maintained by the European Commission: the Digital
Signature Service (`esig/dss`), whose web application answers a REST call
(`POST <base>/services/rest/validation/validateSignature`, a JSON body with the document in
base64) with a simple report, a detailed report, the diagnostic data and the ETSI validation
report. Organisations run it themselves or get it from their provider. Writing a validator of
the three AdES families here would take years to reach what DSS does and would still be this
project's own reading of the standards; the Rust crates that start on it (`ades-rs`,
`underskrift`) are far from it.

### Decision

1. **The validation is the DSS's; this program carries its report.** `pqcd renew scan
   --dss <url>` sends every file in which detection found a signature (documents, detached
   signatures with the files they cover as `originalDocuments`, time-stamp tokens) to the
   instance at `<url>` and keeps each answer, **byte for byte as received**, under
   `<package>/dss/<SHA-256 of the file>.json`. No validator of XAdES, PAdES or CAdES is written
   here and no crate for one is added. Format: `specs/renewal.md`, "DSS validation reports".

2. **The answers are objects of the package.** Like the lists of `--eu-trust`, the reports are
   leaves of the batch (`location` `package`, role `dss-report`): the anchor covers them, and
   `pqcd renew verify` checks them against the batch and their evidence like any member. It
   also reads each report again from the package, checks that its bytes are those of the object
   anchored, and shows what the report says; the manifest only says where the report is (the
   rule of ADR-082).

3. **What is recorded, and in whose words.** A `dss` member at the top of the manifest (the URL
   given, the endpoint, the transport, the `Server` header of the answer, the time the scan
   began asking, three counts) and a `dss` member in each object asked about: a status
   (`report`, `no-report`, `not-sent`), the reason when there is no report, the time of the
   call, the name the file was sent under, the report's path, SHA3-384 and size, the policy
   name and `ValidationTime` of the simple report, and per signature and time-stamp the
   `Indication`, `SubIndication`, `SignatureLevel`/`TimestampLevel`, format, signer and time as
   the DSS states them. The REST interface of DSS states no version (DSS 6.3 sends
   `Server: ESIG-DSS`), so none is recorded. Every output that shows these says that they are
   what that instance answered on that day, under its policy and its trusted lists; none of the
   statuses means valid, and no line of `scan` or `verify` turns an indication into a judgement
   of this program.

4. **No default address; nothing leaves the machine without `--dss`.** The user names the
   instance: their own container, or their provider's. The help text and the documentation say
   that the files are sent to it, and that the Commission's public demonstration instance is a
   demonstration without guarantees, not a place for real documents.

5. **Transport.** `https` by default. Plain `http` is accepted to a literal loopback address
   (`127.0.0.1`, `[::1]`: the usual DSS container on the same machine), and elsewhere only with
   `--dss-insecure-http`. The flag exists because a DSS on an organisation's own network behind
   no TLS terminator is a real deployment, and refusing it would push users to send through
   less visible workarounds; it is explicit, recorded in the manifest (`transport:
   http-allowed`), and the help says what it costs (signed documents in clear on the network).
   A host name is not taken as loopback (a name can resolve anywhere). Redirections are not
   followed: a document goes only where it was addressed. An address with a user or a password
   is refused, since the address is written into the manifest.

6. **Failures are per file, explicit, and never valid.** Unreachable DSS, timeout (120 s by
   default, `--dss-timeout`: a DSS loads the trusted lists on its first call, 44 s in the run
   of 2026-12-12), an HTTP error (the status and the first 300 characters of its message are
   recorded), an answer that is not a JSON object with a simple report or that has a signature
   without an indication, an answer over 64 MiB: the file gets `no-report` with the reason and
   the scan goes on. An encrypted PDF (`/Encrypt` in it) is `not-sent`, whether or not a
   signature was seen in it; so is a file over the inspection limit (256 MiB), alone or with
   the files its detached signature covers. Files with the same bytes are sent once. The
   package is written in all cases; `scan` lists each file without a report and **exits with
   status 3** when there is one, so that a script sees the difference between "every signed
   file has a report" (0) and "the package is there, some report is missing" (3). An error of
   the scan itself stays status 1 with no package. `TOTAL_FAILED` is a report like any other:
   it does not change the status, because the program did what was asked.

7. **A renewal does not ask again.** `--dss` is refused when renewing a package: the reports
   and the record are objects of the earlier package and are carried forward with it.

8. **Tests use a DSS, the program never needs one.** The unit tests speak to a local mock
   written from the answers of a real DSS 6.3 and 6.5.1 (kept in
   `crates/pqcd/tests/fixtures/dss/`); real instances (a DSS 6.3 container, and DSS 6.5.1, the
   demonstration bundle of the Commission) were used to take those answers and to run the
   command end to end. No
   DSS is shipped, started or required.

### What this does not establish

The report is as trustworthy as the instance the user chose, its configuration, its validation
policy and its trusted lists on that day. It is not the report of a qualified validation
service (eIDAS art. 33) unless that instance is one, offered by a QTSP: legal value comes only
from there. This program does not check the DSS's conclusions, does not reproduce them at
`verify` (it re-reads the report, it does not validate again), and does not judge between a
report and the detection or the `--eu-trust` class when they disagree: it shows all of them.
The package remains evidence that the bytes and the report existed at the time of the anchor,
not a preservation service.

### Consequences

- With `--dss` the documents leave the machine, in full, to the named instance, and the
  instance learns their content and names. This is the point of the flag and the reason there
  is no default.
- A package grows by one report per distinct signed file: tens of kilobytes for a CMS envelope,
  more for documents with long chains (the diagnostic data carries the certificates).
- A DSS that answers in a shape this version does not read (a later DSS renaming the simple
  report) gives `no-report` with the reason, not a wrong verdict; the reader accepts the names
  of the XML schemas (`SimpleReport`, as the web application writes them) and the Java names
  (`simpleReport`), and dates as text or as milliseconds.
- The manifest format is unchanged for a scan without the flag. `viper-renewal-v1` stays.

### Tests

`crates/pqcd/src/cli/renew/dss_tests.rs`: a scan against a local server answering as DSS 6.3
does (one signature, several with time-stamps, `INDETERMINATE`, `TOTAL_FAILED`, a detached
signature sent with its document, the same bytes twice, HTTP 500, a non-JSON answer, an answer
over the limit, an encrypted PDF not sent, an unsigned file not sent), a timeout, an
unreachable port, plain HTTP refused to a non-loopback address before any file is read, a
report changed in the package detected by `verify` and by the re-reading, a manifest that does
not repeat its report, the reading of two real DSS 6.3 answers and two real DSS 6.5.1 answers
(a PAdES signature, a bare time-stamp token sent with the file it stamps), a time-stamp
response whose token (not the response) reaches the server with the stamped file and is
recorded as `sent: time-stamp-token` (DER and base64), a bare token sent as it is, and a
response with nothing granted not sent, the lines `verify` prints (`dss::outcome_lines`), and,
in `tests.rs`, a PDF document time-stamp padded with zeros read as its token. The end-to-end runs (2026-12-12) were made against a
DSS 6.3 container and against DSS 6.5.1, the demonstration bundle of the Commission, both on
the scanning machine; they are recorded outside the repository.

### Amendment (2026-12-12): a time-stamp response is sent as its token

The first run against DSS 6.5.1 (the Commission's demonstration bundle, `dss-*-6.5.1.jar`,
`Server: ESIG-DSS`, no version in the answer) showed what DSS 6.3 had shown: an RFC 3161
time-stamp response (`TimeStampResp`, `.tsr`) is refused with HTTP 500 "A CMS file is expected
: Not a valid CAdES file. Reason : Malformed content.", while the bare token taken out of it is
answered with a `Timestamp` element in the list of tokens of the simple report: sub-indication
`SIGNED_DATA_NOT_FOUND` when sent alone, and, sent with the stamped file as an original
document, the imprint matched and the indication down to the authority's chain
(`INDETERMINATE` / `NO_CERTIFICATE_CHAIN_FOUND` for a throwaway authority). Point 1 is amended:
for a file detection reads as a time-stamp response, the request carries the `TimeStampToken`
taken out of it (the response's own bytes, through `pqc_tsa::token::token_from_response`, the
reader detection uses; armoured responses are decoded as detection decodes them) as
`signedDocument`, with the stamped files (`protects`) as `originalDocuments`, and the object's
`dss` entry records the optional member `sent: "time-stamp-token"` (absent: the file as it is;
manifests written before it read unchanged). The stored report is still the answer byte for
byte. A response in which nothing was granted holds no token and is `not-sent` with the status.
The same run confirmed that the reader takes the 6.5.1 answers as they are (the same four
top-level members, `SignatureLevel` and `TimestampLevel` as objects with `value`, dates as
text, policy `QES AES/QC AES TL based`), and that DSS 6.5.1 reports a PAdES signature made by
pyHanko, the document time-stamp of a PAdES-BASELINE-T file inside that signature's
`Timestamps`, and no signature at all in a hand-made test PDF without a cross-reference table
or a signature field, where detection, reading bytes, reports one (`KNOWN-ISSUES.md` R-22
(c)). It also showed a defect on this side, fixed with it: detection checked the document
time-stamp of a PDF with the zero padding of `/Contents` and noted that the genuine token
failed the RFC 3161 profile check; the token is now the DER element at the start of
`/Contents`. A package of the genuine files scanned with `--dss` against DSS 6.5.1 was anchored
on `viper-testnet-7` with a throwaway wallet (block 16 113, attestation
`fd510c610a3cbcc33303ca045a9e7aa5017590cc63fa0d3eeb296559b902d0e0`, 2026-12-12) and verified
offline: 11 of 11 objects, the five reports among them, each report read again and shown as
that instance's answer of that day; one byte changed in a copy of a report is `CHANGED` and
`report NOT REPRODUCED`.

---

## ADR-092 - The Evidence Verifier As A WebAssembly Module With No Imports

**Date:** 2026-12-13 · **Status:** Accepted · Follows ADR-068 (crate boundary), ADR-070 (licence map), ADR-084/085 (printed QR) · No consensus rule changes, no change to the evidence format. New crate `viper-evidence-wasm` (Apache-2.0); `viper-evidence` gains `DocumentCheck::Hashed` and `DocumentHasher`.

### Context

A person who receives a sealed document could verify it in two ways: install `pqcd` and run
`pqcd evidence verify`, or open the page of the printed QR, which compares fingerprints and
says in its own words that it does **not** check the signatures of the validators or the state
proof. The first asks a recipient to install a program built for Linux; the second trusts the
node. The verifier itself (`viper-evidence`) was written to be buildable without the node
(ADR-068) and depends on pure-Rust cryptography only.

### Decision

1. `viper-evidence` builds for `wasm32-unknown-unknown` behind a crate of its own,
   `viper-evidence-wasm`, with a C-style interface of five functions and no generated glue
   (no `wasm-bindgen`): fewer dependencies in the path a verifier has to trust.
2. The module imports nothing. The signature crates name `getrandom`; the module registers a
   source that always fails instead of importing one from the page. A test of the site and
   `docs/browser-verifier.md` state the property (`WebAssembly.Module.imports` is empty).
3. A document is fingerprinted in pieces under the four document hash functions at once
   (`DocumentHasher`), because the caller does not know which one the evidence names before
   the evidence is read, and must not hold a large file whole.
4. The page that runs the module is published outside the node, on the project site; the page
   of the printed QR links to it for the networks that have one (`BROWSER_VERIFIERS` in
   `verify.js`). The node does not serve the module: a node that served both the facts and
   their verifier would be verifying itself.

### Consequences

- Verification by a recipient needs a browser and nothing else, on any operating system.
- The trust moved, not vanished: a page is code sent at every visit (`docs/browser-verifier.md`,
  "Limits"). The command stays the reference.
- The build is not yet reproducible across toolchains; the digest the page shows identifies
  the published file, not its source. Open as R-25 in `KNOWN-ISSUES.md`.

---

## ADR-093 - The First Run Of `pqcd gui` Makes The Wallet In The Program's Window

**Date:** 2026-12-13 · **Status:** Accepted · Amends ADR-087 (the interface) · No consensus rule changes. New flag `pqcd gui --no-setup`; new script `scripts/install-desktop.sh`.

### Context

ADR-087 kept the creation of the wallet out of the page, so that the 24 words never pass
through a browser, and left it to a command typed by "whoever installs". The person the
interface is for could therefore not start alone.

### Decision

1. When `pqcd gui` finds no wallet and a person is at its terminal, it offers to make one
   there, before the page opens: a passphrase of at least 8 characters typed twice, the 24
   words in a numbered grid, one word asked back, then the screen and its scroll-back wiped.
   The rule of ADR-087 holds: the words are never in the page or in an answer of the API.
2. Nothing is saved until the word is given back. A person who declines, mistypes three times
   or closes the window has no wallet, not a wallet whose words they did not write.
3. The messages are in Italian when the session's locale is, English otherwise.
4. `scripts/install-desktop.sh` installs the signed release for the current user and adds a
   launcher to the applications menu; the launcher opens a terminal window that runs
   `pqcd gui`. Linux only, as the release is.

### Consequences

- From an installed icon to a first seal no command is typed.
- One word of 24 asked back shows the person looked at what they wrote, not that they wrote
  all of it. Recovery from the words stays a command (`pqcd wallet import-mnemonic`).
- Windows and macOS are still without a build; recipients on those systems verify in the
  browser (ADR-092).

---

## ADR-094 - Every Node Gathers The Sync-Committee Signatures And Serves Them Over HTTP

**Date:** 2026-12-13 · **Status:** Accepted · Completes ADR-068 / SPEC-LIGHT-CLIENT-001 §4.2 · No consensus rule changes. New routes `GET /v1/light-client/attestations/latest` and `/{height}`.

### Context

Validators sign the compact header of every block and publish one signature each on gossip;
every node verifies them before relaying (v0.6.0). The specification left the gathering to an
"aggregator" that would publish a second envelope with a quorum, and nothing played that role:
the signatures were verified and forgotten. A client outside the network had no way to get them.

### Decision

1. **The node is the aggregator, and it answers instead of publishing.** Where an inbound
   attestation is accepted, and where the node signs its own, the signatures go to an
   `AttestationPool` (by height, by committee index). Two HTTP routes hand out one attestation
   with everything gathered. No second envelope on gossip: it would carry signatures every node
   already has.
2. **Bounded and in memory.** 128 heights; at a restart the pool is empty. Older blocks are
   proven by the evidence file, which carries the commit signatures of the same validators.
3. **The first header seen at a height stays.** Signatures for another header at that height
   are not mixed in; the node only records signatures for blocks of its own chain.
4. **Quorum for any committee size** is `n − ⌊(n − 1) / 3⌋`, the number of commit signatures
   that finalizes a block under the same set. The fallback formula of the specification was wrong
   (it asked for all four of four) and is corrected.
5. **The answer names the committee keys but does not prove them.** `verify_quorum` proves that
   those keys signed that header. Walking a client from one validator set to the next needs
   state proofs of the set, which the evidence file already has; a client that follows headers
   on its own is left for when somebody needs it.

### Consequences

- A full node behind a public API serves light-client headers with no validator key.
- A node that follows over HTTP block sync only (no gossip) has nothing to serve and answers 404.
- Memory: about 3.4 KB per composite signature, at most 16 per height, 128 heights.

---

## ADR-095 - The Wallet Waits For Its Own Pending Transaction

**Date:** 2026-12-13 · **Status:** Accepted · Closes TASK-257 · No consensus rule changes. New field `tx_pending` in `GET /v1/accounts/{address}`.

### Context

A transaction is signed with the account's nonce. The node reports the nonce of the state, and a
transaction that waits for a block has not changed it. Two wallet commands in a row therefore
signed with the same nonce: the pool keeps one transaction per sender and nonce, lets a second
one in when it pays 10 % more (SPEC-FEE-001 §11) and drops the first, or keeps the first when it
is already on its way into a block. Either way one command was answered "submitted" and its
transaction never reached a block. Measured on `viper-testnet-7`: 5 of 8 pairs.

### Decision

1. The node says, in the account, whether it holds a transaction under the current nonce
   (`tx_pending`). It does not say which: `GET /v1/txs/{hash}` keeps answering 404 until the
   transaction is in a block, because clients read a 2xx there as "included".
2. `pqcd wallet` waits while `tx_pending` is true, at most 90 s, before it reads the nonce. It
   prints one line when it waits. Replacement by fee stays in the protocol; the wallet no longer
   does it by accident.
3. Not chosen: reporting a "next nonce" that counts the pool. The pool admits only the nonce of
   the state, so a transaction signed with the next one would be refused until the first is in
   a block.

### Consequences

- Scripts that send several transactions of one account in a row now take one block per
  transaction instead of losing some.
- A transaction sent through another node that has not reached this node's pool yet is not
  seen; the window is the gossip delay, well under a second.


## ADR-096 - One Imprint For Any Digital Object

**Date:** 2026-12-15 · **Status:** Accepted · Opens TASK-266, TASK-267, TASK-268 · Part 1 changes no consensus rule. Part 2 is rules version 9.

### Context

The chain anchors the digest of a whole file, or the root of a batch of digests. The plan that
follows (software transparency on chain, SCITT, measured boot, C2PA, verifiable credentials,
model certification) would each need "a fingerprint of a thing, provable over time", and each
would grow its own. Three abilities are missing for all of them: proving one piece of a large or
composite object, saying that an object is the next version of another, and saying that an object
refers to others (result → model → data).

### Decision

1. **One core, `specs/imprint.md`.** Every object reduces to a 48-byte SHA3-384 imprint: a blob
   (bytes, in fixed chunks of 1 MiB, with its size bound in) or a tree (named entries, each a blob
   or a tree). A folder, a model, a release, a data set are trees. A part is proved with a path of
   siblings (`viper-object-proof-v1`).
2. **No new transaction type.** An imprint is the fingerprint of an ordinary
   `attestation_create_lt`; a `schema_id` says whether it is a blob or a tree, as one already says
   "batch root". Evidence, exports, revocation, the QR page and the two signatures apply
   unchanged.
3. **Versions and links are two optional fields of that same payload** (rules version 9):
   `previous`, an attestation of the same attester that has no successor yet, and `links`, up to
   16 typed pointers to existing attestations. The chain keeps the versions of an object in one
   line and refuses a second successor. Relations are numbers; the chain gives them no meaning.
4. **The attestation leaf grows only where the fields are present**, the way ADR-074 added the
   long-lived chunks. Records that carry them are proved by `viper-evidence-v2`; all others by
   `viper-evidence-v1`, byte for byte as before. `viper-evidence-bundle-v1` carries the evidence of
   what an attestation points at, for a verifier that never fetches.
5. Not chosen: a transaction type per kind of object (file, model, release): the adapters would
   diverge and the verifier would learn each. Content-defined chunking: deduplication belongs to
   storage. Versions kept in off-chain manifests, as `pqcd renew` does for its generations: the
   chain could not refuse a fork of the line, and a node could not ask "is this the current
   release?", which the next step of the plan needs. Reusing the batch domains for chunks: two
   equal chunks are legitimate in a file and a mistake in a batch.

### Consequences

- The existing whole-file digests and batches stay valid and keep verifying. New tools write
  imprints.
- A build older than the one that ships rules version 9 stops at the block before its height.
- A record that gains a successor changes its leaf: evidence fetched afterwards says it has been
  succeeded; evidence fetched before stays valid for its block.
- Model certification, software transparency, SCITT receipts, C2PA and credentials are built on
  attestation types, relations and metadata, with no further consensus change expected.

## ADR-097 - A Release Is Registered By An Object Attestation Of Its Folder

**Date:** 2026-12-17 · **Status:** Accepted · Opens TASK-270 · No consensus rule change.

### Context

Since TASK-269 the Linux binaries of a release can be rebuilt byte for byte. The next step of
software transparency is to write each release on the chain, so that anyone, and a node about
itself, can tell in one command whether a binary is a release of the project. ADR-096 already
gives the means: a release folder is a tree, a binary is a part of it, and an evidence file can
carry the proof of that part.

### Decision

1. **A release is an object attestation by a release publisher.** The operator assembles
   `pqcd-release-<tag>/linux-x86_64/{pqcd,viper-archival-sidecar}` and the release `SHA256SUMS`,
   only after `scripts/repro-build.sh --ref <tag> --compare <tag>` gave `SAME`, and attests the
   folder with `pqcd wallet attest <keystore> --object <folder>` (`scripts/attest-release.sh`).
   No new transaction, schema or file format.
2. **The publishers are compiled in, per network**, beside the fork digest and the rules schedule
   (`viper_evidence::networks`, `release_publishers`). For `viper-testnet-7`: the account
   `fbad2aa4…80d3`. The chain proves who attested; the build says whose attestation counts. A
   network with no publisher registers nothing, and the check says so.
3. **The proof of one binary is an evidence file with its object proof inside**, as
   `pqcd evidence fetch --object-proof` writes it: `release-proofs/<tag>/<binary>.proof.json` in
   the public repository (`release/` is not exported). `pqcd release verify` downloads it from
   `raw.githubusercontent.com` when no `--proof` is given. GitHub is transport only: a changed
   file fails verification, a missing one fails the check.
4. **Registered means all of**: the evidence verifies offline, every check, against a known
   network or a genesis given by the reader; the imprint of the binary is the imprint of the part
   the object proof names; the attester is a publisher of that network; the attestation is active,
   not expired and has no successor as of the state block of the file, and, unless `--offline`,
   as of `GET /v1/attestations/<id>` on a node (which can only take a registration away, never
   give one). The logic is `viper_evidence::release`; the command only finds the files.
5. **A starting node logs one line** about its own binary (INFO registered, WARN not or unknown),
   from a task of its own bounded to 90 seconds: nothing waits for it and nothing depends on it.
   Debug builds and `VIPER_RELEASE_CHECK=off` skip it.
6. Not chosen: a list of hashes signed by a key of the project (a second root of trust beside the
   genesis); the tag on the chain (the binary carries its version, and the binary is what is
   attested); refusing to start an unregistered binary (a later step, and a rule change).

### Consequences

- A release attested with `--previous <attestation of the release before>` supersedes that
  release: from then on the older binaries are no longer reported as registered. The operator
  uses `--previous` only for a release that must replace the one before.
- Releases before 0.26.1 are not registered: they were not reproducible.
- A node without a way out to GitHub logs WARN once at start; `VIPER_RELEASE_CHECK=off` silences
  it.
- A release publisher key is now a key whose loss or theft matters: a stolen key can register a
  binary until a build with another list is released.

## ADR-098 - Validators Declare Their Release, And Only Their Votes Count

**Date:** 2026-12-19 · **Status:** Accepted · Opens TASK-271 · Rules versions 10 and 11.

### Context

ADR-097 registers each release on the chain and lets a node say, in one log line, whether its own
binary is registered. Nothing depends on that line: a validator that runs a changed binary still
signs, and its signature counts like any other. The third step of software transparency is to make
the registration matter to agreement: a vote counts only when its validator has said, on the
chain, which registered release it runs. A validator cannot be forced to tell the truth about what
it executes (that needs measured boot, a later step of the plan); what this step gives is that a
validator who lies does so on the record, under its own key, and that an honest node never signs
with a binary that is not the one it declared.

### Decision

1. **Release publishers move into the state (rules version 10).** At the first block of version 10
   the state takes the publishers compiled in for the network (`pqc_types::upgrade`, the same list
   `viper_evidence::networks` reads), as a sorted set under its own leaf of the state root
   (domain `VIPER-RELEASE-PUBLISHERS-V1`). From then on governance changes it: proposal type
   `0x09 ReleasePublisherUpdate { add | remove, address }`, two thirds of the active validators,
   the usual voting window and timelock (1 440 + 1 440 blocks).
2. **A validator declares its release (rules version 10).** Transaction `0x0407
   ValidatorDeclareRelease { attestation_id, steps }`, sent by a validator (Candidate, Active or
   Jailed, not tombstoned). The chain checks: the attestation exists, its attester is a publisher,
   it is active and not expired, it anchors a tree (`schema_id` of a tree, long-lived fingerprint
   of 48 bytes); `steps` are tree steps only and `pqc_types::imprint::follow_proof` walks them from
   that root to a blob whose last name is `pqcd`. The state keeps, per validator, the attestation,
   the imprint of the binary and the height of the declaration (leaf domain
   `VIPER-RELEASE-DECLARATIONS-V1`). A new declaration replaces the old one. Fee lane and gas of
   the other validator transactions.
3. **A declaration is valid at height h** when the attestation's attester is still a publisher and
   the attestation is neither revoked nor expired, or was revoked or expired less than **1 440
   blocks** before h (the grace to install and declare the next release). A successor does not
   end a release: a release that must stop is revoked.
4. **Only valid declarations vote (rules version 11).** The quorum stays two thirds plus one of
   **all** active validators, but a commit signature, a prevote or a precommit counts only when its
   validator holds a valid declaration at that height. Votes of the others are ignored, not
   punished. If more than a third of the active validators have no valid declaration the chain
   stops until they declare: that is the point of the rule, and the reason version 11 activates
   well after version 10.
5. **An honest node does not sign what it did not declare (rules version 11).** At start the node
   takes the imprint of its own executable. Before it signs at a height of version 11 it checks
   that its validator holds a valid declaration and that the declared imprint is its own; if not it
   logs `CANNOT SIGN: …` and stays silent, as it does today without a classical key under version 6.
6. **Declaring is one command and is done by the node itself.** `pqcd release declare <node.json>
   [--proof <file>]` builds and sends the transaction from the validator's keystore, with the
   object proof of `release-proofs/<tag>/pqcd.proof.json` (downloaded when not given). A validator
   node from version 10 on sends it by itself at start when its declaration is missing or names
   another imprint; when that fails it logs why and goes on. So an upgrade is: install the new
   binary, restart; the node declares and signs again a block or two later.

### Consequences

- The four validators of `viper-testnet-7` must declare before version 11 activates. The heights go
  in `UPGRADES.md` with the release, version 11 at least 2 880 blocks after version 10.
- A rolling upgrade costs each validator a few blocks without its vote; with four validators and a
  quorum of three, one at a time.
- Revoking a release stops, after 1 440 blocks, every validator still running it; revoking the only
  release in use stops the chain after 1 440 blocks. The publisher revokes only a release that has
  a successor already declared by enough validators.
- A declaration is a claim, not a measurement: a validator that runs another binary and declares a
  registered one is not caught by this rule. It is caught by nothing yet; measured boot is step 3
  of the plan.
- Not chosen: refusing to start an unregistered binary (a full node or a wallet need not run a
  release); a quorum counted only over declared validators (a third of undeclared validators would
  lower the bar instead of stopping the chain); slashing a vote without declaration (a missing
  declaration is an operator's delay, not an attack).

## ADR-099 - A SCITT Transparency Service Beside The Chain

**Date:** 2026-12-20 · **Status:** Accepted · Point 2 of the self-defence plan · Closes R-23 (a).

### Context

ADR-083 §8 left the SCITT export without a receipt: no single key speaks for the chain, and a
document reaches a block through trees that are not the RFC 9162 tree COSE Receipts (RFC 9942)
register. A receipt is what makes a signed statement *transparent* (RFC 9943): a service says,
under its key, that the statement sits at a position of an append-only log whose root it signs.
Other people's software checks such receipts; it does not check our evidence files.

### Decision

1. **A transparency service, not a change to consensus.** `pqcd scitt serve` keeps an RFC 9162
   SHA-256 Merkle log of registered statements and answers the SCITT reference API (SCRAPI):
   `POST /entries` (201 with the receipt), `GET /entries/{id}`, `GET /.well-known/scitt-keys`.
   No rule of the chain changes; any operator can run one.
2. **Receipts as RFC 9942 says, signed with ML-DSA.** `vds` 1 (RFC9162_SHA256), one inclusion
   proof in `vdp`, the root as the detached payload, CWT claims `iss` (the service URL), `sub`
   (the entry id) and `iat`. The tree size and the leaf index, unsigned in RFC 9942, are also
   signed in a private-use protected parameter (-70010) that our verifier requires to match.
3. **The entry is the statement with an empty unprotected header.** Receipts, and the evidence
   file the export carries, may be added or removed without changing the leaf.
4. **What is registered.** A statement exported by `pqcd export scitt` that verifies offline
   against the chain (its evidence is checked as `pqcd export verify` does), or a statement signed
   by an ML-DSA key the operator lists as a trust anchor. Anything else is refused with a problem
   detail. Registering the same statement twice gives the same entry.
5. **Checkpoints on the chain.** The service key is the ML-DSA key of a wallet. Every few minutes,
   when the log grew, the service attests `SHA3-384(CBOR ["viper-scitt-checkpoint-v1", iss,
   tree_size, root])` on the chain with that wallet. A receipt asked for later is issued at the
   size of the newest checkpoint and names its attestation (private-use protected parameter
   -70011). `pqcd scitt verify --node` fetches the evidence of that attestation and requires its
   attester key to be the receipt's key: whoever later steals the service key cannot rewrite a
   checkpointed log without the chain showing a second, conflicting root under the same account.
6. **Interoperability is checked with other people's code.** `tools/scitt-interop/run.sh` verifies
   a statement and its receipt with `scitt-cose` (PyPI), which implements RFC 9942/9943/9964 on
   its own.

### Consequences

- A receipt issued at registration is signed but not yet anchored; the anchored one comes from
  `GET /entries/{id}` after the next checkpoint.
- Consistency proofs between two tree sizes (RFC 9162 §2.1.4) are not served yet: anchoring rests
  on checkpoints, one root per size, each on the chain.
- Statements of other algorithms (ECDSA, EdDSA) are not registered: the service checks ML-DSA only.
- Not chosen: receipts signed by the validator quorum (not a COSE_Sign1 of one key, so no
  verifier of other people would read them); a new transaction type for log entries (the log
  does not need consensus, only a dated root).

## ADR-100 - A Chain That Defends Itself: Automatic Expulsion And A Protected Mode

**Date:** 2026-12-20 · **Status:** Accepted · Point 4 of the self-defence plan · Rules version 12.

### Context

Since rules version 3 a node that hears two different votes of one validator for the same height,
round and step writes the evidence to its data directory (`EQUIVOCATION_DETECTED`), and since
TASK-097 a `SubmitEquivocationEvidence` transaction slashes, jails and tombstones that validator
(ADR-090 for rules version 7). Between the two there was a person: the node did not submit the
evidence, because "a node has no account to pay a fee from" (`equivocation.rs`). Since ADR-098 a
validator node does sign transactions with its operator account, unattended: it declares its
release. A double signer can therefore be removed with nobody awake.

Removing it is half of the answer. A validator that signs twice is either a stolen key or an
operator running one key twice; in the first case whoever holds the key, or whoever paid for the
attack, has reasons to act fast: propose a change of parameters, bring in validators of their
own, get the stolen validator back. The chain should become harder to change for a while after
it has seen proof of an attack, and easier again on its own.

Point 3 of the plan (measured boot) waits for hardware: no machine of the fleet has a TPM
(2026-12-20).

### Decision

1. **Validator nodes submit evidence themselves (no rule change).** When a validator node writes
   new evidence, it signs a `SubmitEquivocationEvidence` with its operator account, as it signs
   its release declaration, admits it to its mempool and gossips it. It retries every ten
   minutes until the accused validator is tombstoned or the evidence leaves the validity window,
   and at start it goes through the evidence directory again, so a restart loses nothing. Every
   honest validator does so; the first transaction in a block slashes, the others are refused as
   already tombstoned and cost their sender a fee. Nodes that are not validators keep the file,
   as before.
2. **A node that sees its own key sign twice stops signing.** Evidence naming the validator of
   the node itself means the key signs somewhere else too. The node keeps running and following
   the chain, but signs no proposal and no vote while such evidence is in its directory, and
   says why in its log and in `/v1/status`. The operator removes the file once the cause is
   understood (the validator is tombstoned on the chain by then and signs nothing anyway).
3. **Protected mode (rules version 12).** Applying a valid `SubmitEquivocationEvidence` puts the
   chain in protected mode until `height + PROTECTED_MODE_BLOCKS` (14 400 blocks: one day at the
   six-second block time; a later slash extends it, never shortens it). The state keeps one record
   (category 0x18: since, until, the validator that caused it); it is part of the state root and
   of checkpoints. While the chain is protected:
   - a `GovernanceProposal` is refused, and a proposal already passed waits: its effect is applied
     at the first block after protected mode ends, not before (votes and tallies go on);
   - `ValidatorRegister` and `ValidatorUnjail` are refused: the validator set only shrinks while
     the chain is protected;
   - everything else works: transfers, attestations, release declarations, key rotations
     (including the consensus key, which is how a robbed operator defends itself), exits and
     further evidence.
   Protected mode ends by itself; no transaction ends it early, so a stolen key cannot buy its
   way out either.
4. **Visible.** `/v1/status` gains `protected_mode` (`active`, `since`, `until`, `cause`), and
   the node's own refusal to sign under point 2.
5. **Rules version 12 on viper-testnet-7 at block 34 000.** Below it nothing changes; points 1
   and 2 are node behaviour and work at once.

### Consequences

- With four validators, an expelled one leaves three: the quorum is then three of three and the
  chain stops if one more fails. This is the cost of removing a validator that signed twice, and
  it is why protected mode refuses newcomers only for a day: the set can grow again afterwards.
- A bug that made an honest validator sign twice now expels it without a person deciding. The
  signing guard (one vote per height, round and step, kept across restarts) is what stands
  between the two; it is covered by the restart tests and the Byzantine tests.
- Two different proposals by one proposer are still not slashable (G-06a); a liveness rule is
  still missing (G-07).

## ADR-101 - The Rules Of Consensus And Governance, Checked By Machine

**Date:** 2026-12-21 · **Status:** Accepted · Point 5 of the self-defence plan · No rule change.

### Context

The chain now removes a double signer without a person (ADR-100), counts only the votes of
validators that run a registered release (ADR-098) and changes its rules at fixed heights. Each of
these was argued in an ADR and covered by tests, but a test checks the cases someone thought of.
`specs/bft_consensus.qnt` (TASK-153) is a first model of the three phases only: it knows nothing
of rules versions 10 to 12, it is not run anywhere, and its symbolic check cannot even start on
the 109 (the Z3 library of Apalache needs a newer C++ runtime than AlmaLinux 9). The quorum is
written five times in the code (`pqc-consensus` twice, `viper-evidence`, `pqc-light-client`,
governance), with two different formulas.

### Decision

1. **One toolbox, pinned.** `docker/formal/Dockerfile` holds Kani 0.68.0, Quint 0.35.0 and
   Apalache 0.63.0; `scripts/formal.sh` runs every check inside it. A version is bumped on purpose.
2. **Proofs on the code (Kani).** Small pure functions that decide safety are proved for all
   inputs (or all inputs up to a stated bound), on the Rust itself:
   - K1 every quorum of the code is the same function of `n`, two quorums of `n` always share at
     least `f + 1` validators (`f = (n - 1) / 3`), and the honest validators alone reach it;
   - K2 governance: the Byzantine validators alone never pass a proposal, and a passed proposal
     always has a majority of the honest ones (its threshold is ⌈2n/3⌉, not the ⌊2n/3⌋ + 1 of a
     block: the difference is stated, not changed);
   - K3 rules versions: the version at a height never goes down as the height grows, each switch
     happens exactly at its height, and once on, counting only declared validators (v11) and
     protected mode (v12) stay on;
   - K4 protected mode: a slash never shortens the period, its start only moves on a new period,
     and the chain is protected exactly up to `until`;
   Cryptographic signatures are assumed correct (out of reach of Kani); everything around them
   is not. The v11 counting (only declared validators count, against the threshold of all active
   ones) is S1 of the model below and the tests of `commit/release_tests.rs`: a Kani proof of
   `validate_block_commit_quorum` would have to replace the block hash, the hex keys and the
   hash set as well and says nothing the model does not.
3. **Models of the protocol (Quint, checked by Apalache and by random simulation).**
   `specs/bft_consensus.qnt` grows to rules version 12 and a new `specs/governance.qnt` covers
   the governance path:
   - S1 agreement with up to `f` Byzantine validators, counting only declared ones (v11);
   - S2 accountable safety: if two honest validators ever decide differently, at least `f + 1`
     validators have signed two different votes for one height, round and step;
   - S3 no honest validator is ever expelled: evidence exists only against a key that signed
     twice;
   - S4 agreement still holds after an expulsion shrinks the set;
   - G1 while protected, the set never grows and no passed proposal takes effect; protected mode
     ends by itself and nothing ends it early.
   Bounds: four validators, one Byzantine, two heights, two to three rounds; stated with each
   result. Every model also carries *witnesses*, properties that must be violated (a decision,
   an expulsion, a protected period, a decision after an expulsion are reachable), and runs that
   walk a scenario to its end, so that a property cannot hold only because nothing happens.
4. **Run by the CI.** A `formal` job runs `scripts/formal.sh`; a failed proof or a violated
   invariant fails it like a failed test. `specs/formal-verification.md` lists each property, its
   tool, its bound and what it leaves out.

### Consequences

- What is proved is what is written in the properties, for the bounds stated: a model is not
  the code (S1-S4 are about the model; K1-K5 are about the code), and liveness is still open
  (TASK-238, G-07).
- A refactor that only moves the quorum formula to one place is accepted, because K1 then proves
  the old and the new are the same function.
- Nothing changes on the chain: no rules version. One node behaviour changes (below, 2).

### What the checks found (2026-12-21)

1. **Two thresholds, both sound.** Governance passes a proposal with ⌈2n/3⌉ yes votes, a block
   needs ⌊2n/3⌋ + 1: for `n` a multiple of three one vote fewer. K2 proves it is enough (the
   Byzantine validators never reach it; any set that does holds a majority of the honest ones),
   so it stays; it is now written once, `pqc_types::quorum::governance_quorum`.
2. **A configured threshold could be lower than the quorum.** `CommitQuorumPolicy::new` accepted
   any threshold from 1 to `n`, and `devnet.quorum_threshold` of `node.json` reached it: a node
   so configured would take a block with fewer than two thirds plus one signatures as final. No
   node of the fleet sets it. Since 0.31.0 a threshold below the quorum is refused at start.
3. **Beyond `f` Byzantine validators, safety breaks without an equivocation.** Two Byzantine of
   four can make two honest validators decide different values at one height by voting one
   value in round 0 and another in round 1 ("amnesia"), never two votes in one round: ADR-100
   expels no one. The run `amnesiaBreaksAgreementWithoutEquivocationTest` shows it step by step.
   It does not contradict S1 (the protocol tolerates `f`, one of four), but it bounds what the
   self-defence of ADR-100 can see: proving amnesia needs the lock history of each validator
   (KNOWN-ISSUES R-27).
4. **The protected mode assumes slashes in height order.** `ProtectedMode::after_slash` keeps
   `since` when a slash comes before the end of the running period, even one below `since`;
   Kani found it. Blocks are applied in order, so it cannot happen; the assumption is now
   written on the function and in the proofs.

## ADR-102 - A Block Explorer In Every Node

**Date:** 2026-12-21 · **Status:** Accepted · Point 2 of the plan against the gaps (comparison with Bitcoin Core, Ethereum, Cosmos) · No rule change.

### Context

Every mature chain has a public explorer (mempool.space, Etherscan, Mintscan): it is how a person
who does not run a node sees that the chain exists, what is in a block, who signed it, what a
transaction did. Viper PQ Chain had the data behind the public API (`/v1/blocks`, `/v1/txs` with
its index, `/v1/accounts`, `/v1/attestations`, `/v1/validators`, `/v1/governance/proposals`) and
no page to read it: a JSON answer or the CLI. A separate explorer service (indexer, database,
another server) would be one more thing to run, to secure and to keep in step with the node.

### Decision

1. **The node serves the explorer** at `GET /explorer`: one self-contained HTML page with its
   style and script inside, built like the verification page of `GET /v/{attestation_id}`
   (ADR-084). Any node with the public API has it; nothing else to deploy.
2. **It reads only this node**, from the same origin: the content security policy allows
   `connect-src 'self'` and names the script and the style by their SHA-256 hash. No cookie, no
   outside resource, no analytics.
3. **No chain data is parsed as HTML**: the script builds DOM nodes and sets `textContent`; a test
   refuses `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write` and `eval`.
4. **Views:** network numbers (height, rules version, validators, base fee, epoch, protected
   mode), latest blocks and transactions (the home page refreshes every 15 s while visible), a
   block with its transactions and commit signatures, a transaction, an account with its
   transactions and attestations, an attestation with a link to its verification page, the
   validators with their declared release, governance proposals with their votes. Search takes a
   height or a 64-hex identifier (transaction, then attestation, then account). Italian or
   English from the browser.
5. **Load:** the home page asks for 12 blocks, one page of the transaction index, the status, the
   validators and the proposals; list requests share the per-IP limit of the API (ADR-085).

### Consequences

- The chain has a public face at `https://pqchain.agwswebconsulting.it/explorer` with no new
  service. A heavier explorer (charts, rich lists, history of balances) would need an indexer and
  is not part of this decision.
- The explorer shows what the node says; it is not a verifier. Checking a proof stays with
  `/v/{attestation_id}`, `pqcd evidence verify` and the verifier in the browser.

## ADR-103 - A Real-Time API: Server-Sent Events And WebSocket

**Date:** 2026-12-22 · **Status:** Accepted · Point 4 of the plan against the gaps (comparison with Bitcoin Core, Ethereum, Cosmos) · No rule change.

### Context

A wallet, an explorer or an integrator that wants to know when a transaction is included had to
poll `/v1/txs/{hash}` or `/v1/blocks/latest`. Ethereum nodes offer `eth_subscribe` over a
WebSocket, CometBFT a `/websocket` with event queries: a client is told, it does not ask every
second. Polling by many clients costs the node more than one stream, and each client picks its own
interval.

### Decision

1. **Two endpoints, one stream.** `GET /v1/events` speaks Server-Sent Events (works with `curl -N`
   and `EventSource` in a browser, crosses most proxies); `GET /v1/ws` speaks WebSocket. Both are
   in the always-on read part of the public API. Events: `block` {height, block_hash, proposer,
   timestamp, tx_count, tx_hashes, rules_version} for every committed block in height order without
   gaps, then `tx` {tx_hash, block_height, tx_index, sender, msg_type, op_type} for each of its
   transactions. A heartbeat every 15 s (SSE comment, WebSocket ping).
2. **One watcher per node, read only.** A task looks at the tip every 500 ms, holding the node lock
   only for one height read or one block read, reads each new block from the store and publishes
   it on a `tokio::sync::broadcast` channel of 256 blocks. It starts with the first subscriber and
   stops when none is left. It does not touch consensus, the commit path or the mempool: a stream
   can be late, it cannot slow a block.
3. **Filters on the subscriber side**: `types=block,tx`, `sender=<address>`, `tx=<hash>`; unknown
   parameters answer 400, as on the list endpoints (ADR-085).
4. **Resume.** The SSE `id` of the last event of a block is its height. `Last-Event-ID` (or
   `?from_height=`) replays from the store up to 100 blocks back, then goes live; a block published
   by the watcher before the replay caught up is filled from the store, so the client sees no gap.
5. **A slow client is told, not waited for.** A subscriber more than 256 blocks behind gets a
   `lagged` event with the number missed: on SSE the stream ends and the client resumes with
   `Last-Event-ID`; on WebSocket it goes on.
6. **Limits**: 256 streams per node, 4 per client address (derived as for the rate limit,
   `rate_limit.client_ip_header`), 429 beyond. WebSocket messages from the client are not needed;
   one over 1 KiB closes the connection.
7. **No new dependency outside the tree's licences**: the `ws` feature of axum (tungstenite, MIT /
   Apache-2.0) and `futures`, already in the tree through `pqc-p2p`.

### Consequences

- Events are about committed blocks only: no pending transactions, no mempool stream (a mempool
  feed would show what a block producer may still drop, and would invite front-running analysis).
- A stream says what this node committed; a client that needs certainty about finality checks the
  commit signatures (`/v1/blocks/{height}`) or uses the light client.
- A reverse proxy must not buffer `/v1/events` and must pass the WebSocket upgrade for `/v1/ws`.
- A tx event matches a transaction by its hash as the list index computes it, so the filters agree
  with `/v1/txs`.

## ADR-104 - Signing With The Key Offline

**Date:** 2026-12-22 · **Status:** Accepted · Point 4 of the plan against the gaps (comparison with Bitcoin Core, Ethereum, Cosmos) · No rule change.

### Context

`pqcd wallet send` and `pqcd wallet attest` read the nonce and the fee from a node and sign in the
same process: the machine that holds the key must reach the network. Bitcoin Core has PSBT
(BIP-174), Ethereum wallets sign a prepared transaction on an air-gapped device, the Cosmos SDK has
`tx sign --offline` with `--generate-only`. A key that never touches a connected machine is the
first defence of a large holder, a validator operator or an issuer of attestations.

### Decision

1. **Three commands, two files.** `pqcd wallet prepare transfer|attest` (online, no key) writes a
   `viper-unsigned-tx/1` file; `pqcd wallet sign-offline` (no network) writes a
   `viper-signed-tx/1` file; `pqcd wallet broadcast` (online, no key) submits it. Neither file
   holds secret material; they move by any means. Format in `specs/offline-signing.md`.
2. **The signer trusts neither the summary nor the bytes alone.** It rebuilds the transaction from
   the shown fields with the same encoders the online commands use, and refuses the file unless the
   rebuilt CBOR, its SHA3-256 and the signing preimage under the fork digest all match what the
   file carries. An edited summary cannot make the key sign other bytes.
3. **The keystore must be the sender**, and after signing the preimage of the signed transaction
   must equal the prepared one, so a keystore that would sign with another key or another key
   version is refused.
4. **A human confirms.** `sign-offline` prints chain id, fork digest, sender, kind, recipient and
   amount (or content hash), fee, nonce, signing key and digest, and asks `[y/N]` unless `--yes`.
5. **One encoder per payload.** The transfer payload is `offline_tx::encode_transfer_payload`,
   used by `wallet send`, by `prepare` and by the faucet; the short attestation payload is
   `pqc_types::attestation_lt::encode_short_attestation_payload`.
6. **Scope of version 1**: transfers and the short attestation (`attestation_create`, `0x0100`).
   The long-lived attestation (`attestation_create_lt`, ADR-074) needs a second signature over its
   payload and keeps its online command; a format version 2 can carry it.

### Consequences

- The `prepare` machine can still lie about the chain: the signer must compare the chain id and
  the fork digest shown with what it expects.
- A file goes stale when another transaction of the account lands first (nonce) or the fee market
  moves: the node refuses it and the user prepares again.
- A hardware wallet (point 5 of the plan) can implement the same check on the same file.


## ADR-105 - The SDKs Sign

**Date:** 2026-12-22 · **Status:** Accepted · Point 5 of the plan against the gaps (comparison with Bitcoin Core, Ethereum, Cosmos) · No rule change.

### Context

Up to SDK 0.4.0 the TypeScript and Python clients read the chain and encoded payloads but did not
sign: every transaction went through `pqcd wallet`. An application that wants to anchor an
attestation or move test coins had to ship the node binary or shell out to it. The SDKs of
Ethereum (ethers, web3.py), Cosmos (CosmJS) and Bitcoin (bitcoinjs) all sign. Point 5 of the plan
also asked about hardware wallets; no hardware wallet carries an ML-DSA application for this chain.

### Decision

1. **Both SDKs sign as `pqcd wallet` signs.** Same canonical CBOR of SPEC-TX-001 (`fee_tip`
   omitted when zero), same preimage `tagged_hash("PQC-TX-V1", fork_digest || keys 1..11)` with
   key 7 always present, same envelope `0x01 || alg_id LE || length LE || signature`, same
   transaction hash (SHAKE-256). Keys: ML-DSA-65 from the 32-byte seed of a `pqcd` keystore
   (argon2id, XChaCha20-Poly1305), opened by the SDK; the SLH-DSA-SHAKE-192s co-signing key of
   ADR-074 derived from the same seed. Signatures are hedged and checked before they are returned.
2. **What they build**: transfers, the short and the long-lived attestation (with its
   co-signature), the `key_add` that registers the co-signing key, and the offline files of
   ADR-104: an SDK reads a `viper-unsigned-tx/1` file, applies the checks of
   `specs/offline-signing.md` section 4 (rebuild from the fields; CBOR, SHA3-256 and preimage
   must match; the key must be the sender's; the signed transaction must cover the file's
   preimage) and writes `viper-signed-tx/1` byte for byte as `pqcd` writes it. It can also write
   the unsigned file.
3. **One set of vectors for three implementations.** `sdk/test-vectors/signing.json` is written
   and checked by `crates/pqcd/src/offline_tx/sdk_vectors.rs` (keystore, keys, addresses,
   unsigned bytes, preimages, one signed transaction per kind, the offline files as text) and
   read by jest and pytest. Signatures being hedged, the tests verify them instead of comparing
   them.
4. **Libraries.** TypeScript: `@noble/post-quantum` (ML-DSA, SLH-DSA), `@noble/hashes` (SHA-3,
   SHAKE, argon2id), `@noble/ciphers` (XChaCha20-Poly1305): MIT, pure JavaScript, no native code,
   widely used; they are ES modules only, so the package asks Node.js 20.19 or later.
   Python: `dilithium-py` (ML-DSA, MIT), `argon2-cffi` (MIT), `PyNaCl` (Apache-2.0) and `slh-dsa`
   (LGPL-3.0-or-later, pure Python) in an optional extra `sign`; the core package keeps no
   required dependency and imports them only when a key is used. `slh-dsa` is a separate,
   unmodified dependency, so its licence does not reach the SDK (Apache-2.0); it is slow (about
   15 s per co-signature).
5. **Hardware wallets**: none is built. An external signer (hardware device, HSM, air-gapped
   machine) plugs in through the `viper-unsigned-tx/1` file of ADR-104, which carries the
   fields to show and the 32 bytes to sign.

### What is not done

- Signing with ML-DSA-44/87 or the composite key of ADR-088; co-signing with another SLH-DSA set.
- Writing or re-encrypting keystores (`pqcd wallet` stays the place a key is made).
- Wiping secrets in memory: JavaScript and Python cannot promise it; `destroy()` overwrites or
  drops what the signer holds.
- A Ledger or other hardware-wallet application.

### Consequences

- An application signs without the node binary; the bytes are those `pqcd` produces, and a
  change to the transaction encoding must update the vectors in the same commit.
- The TypeScript package has three runtime dependencies instead of none.


## ADR-106 - Finding And Keeping Peers

**Date:** 2026-12-23 · **Status:** Accepted · Point 6 of the plan against the gaps (comparison with Bitcoin Core, Ethereum, Cosmos) · No rule change, no wire-format change.

### Context

Up to 0.34 a node knew the peers in `libp2p.bootstrap_peers` and nothing else: Kademlia was built
but never fed, nothing was remembered across a restart, there was no outbound target, the
external address came only from `libp2p.external_addrs`, and the on-chain PeerId bindings of
ADR-047 were stored but not used by the network layer. A network whose bootstrap node is down,
or that the bootstrap node chooses to misdescribe, could not be reached by any other route.
Bitcoin Core keeps a bucketed address book with anchor connections, go-ethereum a node database
fed by discv5, CometBFT a PEX address book with a ban list.

### Decision

1. **Address book** (`pqc-p2p::addrbook`, `<data_dir>/p2p-addrbook.json`). Peers enter from
   Identify (their own listen addresses; only peers that speak this chain's block-fetch
   protocol), from the bootstrap list once identified, and from Kademlia lookups. Every entry
   counts against the bucket of its source: the /16 (IPv4) or /32 (IPv6) of the connection the
   advertisement came over, or, for a Kademlia result, of the advertised address. At most
   `addrbook_bucket_cap` (32) entries per bucket and `addrbook_max_entries` (1024) in all; a full
   bucket makes room only by dropping an entry that never connected or is failing. Failed dials
   back off exponentially (30 s doubling, at most 1 h); five failures in a row, or seven days
   neither seen nor connected, drop the entry. The file is written to a temporary file, synced
   and renamed; one that does not parse is set aside and the book starts empty.
2. **Kademlia** under a chain-scoped protocol name, `/viper/<chain_id>/kad/1.0.0`, fed from
   Identify (only addresses that are public, unless `allow_private_addrs`), bootstrapped on the
   first identified peer and every 5 minutes, and walked towards a random key every
   `kad_walk_interval_secs` (120 s). Results go into the address book.
3. **Outbound target** `outbound_target` (8), topped up every 10 s from the book, best entries
   first, with at most `max_outbound_per_subnet` (2) outbound connections in one /16 (/32);
   bootstrap and validator peers are not counted against that cap. **Anchors**: the
   `anchor_peers` (2) longest-lived outbound peers are saved with the book and dialled first at
   the next start.
4. **External address.** Static `external_addrs` win: while one is set, no observed address is
   advertised. Otherwise the address Identify reports (moved onto the listen port) is advertised
   once `external_addr_confirmations` (3) peers in as many distinct /16s report it and AutoNAT v1
   (`autonat`, on) had it dialled back. An address AutoNAT confirms on its own is taken back and
   counts as its vote. No UPnP, no relay, no hole punching.
5. **Validator peers.** pqcd hands the swarm the on-chain bindings of active, candidate and jailed
   validators at start and every 30 s (`SwarmCommand::SetValidatorPeers`). Bound peers, the
   pinned `validator_peer_ids` and the bootstrap peers are *protected*: never banned, exempt from
   the per-subnet inbound cap, redialled every 10 s (looked up in the DHT
   when the book has no address). With `enforce_validator_bindings` (off by default) a node of
   role Validator refuses, before any behaviour sets up state for it, an inbound peer that is
   neither bound (checked with `validator_peer_id_matches`), nor pinned, nor a bootstrap peer —
   SPEC-P2P-002 §3a.5. While the chain holds no binding at all nothing is enforced, whatever the
   setting: `viper-testnet-7` has none.
6. **Bans.** Every 30 s a connected peer whose gossip score is below `ban_score_threshold`
   (-4000, the graylist threshold) is banned for `ban_duration_secs` (3600): disconnected,
   refused both ways, removed from the book and not redialled. Bans are saved with the book.
7. **Configuration**: everything under `libp2p.peering`, every field optional. A node.json
   without the section gets the defaults above; `discovery: false` gives back the 0.34 behaviour
   (bootstrap peers only, Kademlia routing table left empty).

### Compatibility

Nothing on the wire changes for the protocols a 0.34 node speaks: gossip topics, message
encoding, request-response protocols and Identify are those of 0.34. A 0.35 node adds two
protocols a 0.34 node does not speak — Kademlia under the new name, AutoNAT
(`/libp2p/autonat/1.0.0`) — and multistream negotiation refuses them cleanly; the 0.34 node's
own Kademlia (`/ipfs/kad/1.0.0`, never queried by its code) is not spoken by 0.35. Mixed networks
work: a 0.35 node learns 0.34 peers through Identify and dials them from its book.

### What is not done

- ENR-over-DNS and discv5 (`specs/p2p-libp2p.md` §11 L3, L4), ASN lookup (the cap is per /16),
  UPnP, circuit relay and DCUtR (L6).
- No address exchange protocol of our own (PEX): addresses travel only by Identify and Kademlia.
- The Transaction-topic allow-list of SPEC-P2P-002 §4.4 is still `validator_peer_ids` from
  config; on-chain bindings protect peers and gate the validator network but do not widen it.
- Protected peers are not made GossipSub explicit peers: their messages still go through the
  mesh and its scoring.
- Protected peers do not bypass libp2p's connection limits (64 established inbound, two per
  peer). The limits behaviour can only lift all of them at once, and with the per-peer cap lifted
  the multi-node release-declaration and collusion tests timed out waiting for blocks and
  transactions (twice in a row for the first); with the cap kept they pass. A
  full inbound table can therefore still refuse a protected peer; its own redial then retries.

### Consequences

- A node reaches the network through any peer it has met before, not only its bootstrap list.
- Restarting a node no longer hands the choice of its peers to whoever answers first.
- One more file in the data directory; deleting it is safe (the book is rebuilt).

## ADR-107 - A Light Client That Follows The Validator Set

**Date:** 2026-12-23 · **Status:** Accepted · Point 7 of the plan against the gaps · No rule change, no wire-format change (new read-only HTTP routes only).

### Context

A verifier could check a block against a validator set it already held (`viper-evidence`,
`pqc-light-client::verify_quorum`), and an evidence file walks from the genesis set to the set
that signed one block. Nothing kept that walk: every check started again from the genesis, and a
client that wanted to know "is this the head of the chain" had to fetch an evidence file built for
some attestation, or run a node (KNOWN-ISSUES D-06). Tendermint-style light clients keep a
*trusted state* (height, header hash, validator set) and move it forward by verifying headers.

What the chain commits to, as of rules version 12:

- A header does **not** carry a hash of the next validator set (`BlockHeader` has no such field;
  adding one is a `header_version` bump, a rule change).
- The `state_root` of block `H` is the root of the state *after* `H`, and that state holds every
  validator record (category `0x07`) and, from rules version 5, every classical key
  (category `0x12`). A range witness over a whole category (`state_category_witness`) proves the
  list complete: nothing hidden, nothing added.
- The set that signs block `H + 1` is the active set of the state after `H`. That is the rule
  `viper-evidence` applies and that the G-09 snapshot proofs, checked by every node that starts
  from a snapshot of `viper-testnet-7`, rely on.
- Each node already keeps the list of blocks after which the active set (operator, consensus key,
  classical key) changed, with the validator records and the witness of that block's state
  (the evidence index of ADR-080, also used by the snapshot proofs of G-09).

So the next validator set is provable from what is committed: a block signed by the set in force
whose state root commits, through a category witness, to the complete new set. No consensus or
header change is needed.

### Decision

1. **Sequential verification across every set change, no skipping.** The client trusts
   `(height, block hash, state root, set in force for the next block, rules schedule, fork
   digest)`. It moves forward only by:
   - a **handoff**: a block above the trusted height, signed by more than two thirds of the
     trusted set (the commit rule of the node: distinct signers of the set, ML-DSA-65 until rules
     version 5, the composite ML-DSA-65 + ECDSA P-384 with the classical key proven in the same
     state from version 6, the precommit preimage with its round from version 3, either preimage
     below), whose state root commits to a complete validator list whose active set differs;
     the new set becomes the trusted one;
   - a **head**: the tip block signed by the trusted set, with the validator list of its state;
     if that list's active set differs, the tip is a handoff and is taken as one.
   A header signed by a set that is no longer in force is refused (its signers are not in the
   trusted set, or not enough of them are). The check is the node's own code path, shared with
   `viper-evidence::verify_finalized_block` (now built on the same two step functions), not a
   second implementation of the cryptography.
2. **No skipping mode with the one-third trust level.** The skipping rule of Tendermint (accept
   a far header if more than a third of a trusted set signed it, within a trusting period) rests
   on slashing within an unbonding period that the light client can measure. Here the client
   would have to read a time from headers whose timestamp is not checked against a clock by
   anyone it trusts, the unbonding period changed at rules version 7, and the number of set
   changes is small (seven on `viper-testnet-7` in 37 000 blocks): sequential verification costs
   one block and one validator list per change. Skipping can come later as its own decision.
3. **The rules schedule** is the one compiled in for a known network (`viper_evidence::networks`),
   extended by the schedule the node declares when the node knows more upgrades, as evidence
   files are; the two must agree on every upgrade both list. The trusted state pins the schedule
   it was built with; a node that declares a different past is refused.
4. **Trust points:** the network's genesis file, a state file the client saved, or `height:hash`
   of a block after which the set changed (the node serves the validator list of that block's
   state). A `height:hash` elsewhere is refused: the node keeps validator lists only at change
   heights and at the tip, and a list from a later block does not bind to an earlier hash
   without walking every header between them.
5. **Node routes** (read-only, no state change): `GET /v1/light/network` (the anchor: chain id,
   fork version, genesis validators, rules schedule), `GET /v1/light/handoffs?after=H&limit=N`
   (changes above `H`, oldest first, at most 32 per page, with the blocks' commit signatures and
   the validator lists), `GET /v1/light/tip` (the tip block with its commit signatures and the
   validator list of its state, one view under the state lock, limited per IP like evidence),
   `GET /v1/light/blocks/{height}` (a block with its commit signatures). A client in front of a
   0.35 node falls back to `GET /v1/evidence/{attestation_id}` of any attestation, which carries
   the same handoffs, the tip and its validator list.
6. **CLI:** `pqcd light sync --node URL --trust <genesis file | height:hash> [--state FILE]`
   follows to the tip, prints every change it crossed and saves the state (written to a
   temporary file and renamed); `pqcd light verify-tx <hash>` checks that a transaction is
   listed in a block finalized by the set the light state holds for that height.
7. **What is not checked, as for evidence files (KNOWN-ISSUES R-26 (b)):** from rules version 11
   a vote counts only with a valid release declaration; the client counts every active signer.
   A header it accepts still carries the signatures of more than two thirds of all active
   validators.

### Consequences

- A client keeps a few kilobytes (the set and the history of sets since its trust point) and
  verifies the head in one request after the first sync.
- The client trusts the node to list every change. A node that leaves one out can only make the
  client check later blocks against an older set: those blocks must then carry the signatures of
  more than two thirds of that older set, and the validator list of the tip, which the tip's
  signatures bind, shows the set in force. The trust limit is the one evidence files already
  state (`viper_evidence::TRUST_LIMITS`): a quorum of the keys of a past set could sign another
  history.
- No change to blocks, votes, state or peer protocols: 0.35 and 0.36 nodes interoperate; the
  new routes exist only on 0.36 nodes, and the client works against 0.35 nodes through evidence.

## ADR-108 - How Performance Is Measured And Published

**Date:** 2026-12-23 · **Status:** Accepted · Point 8 of the plan against the gaps · No rule change, no wire-format change.

### Context

The repository carried performance numbers of three kinds: Criterion medians taken on a
development workstation in the spring (TESTING.md), a single-node load test at a 200 ms block
time on a retired network ("129.4 effective TPS"), and verify rates from eBATS for
assembly-optimised implementations on another processor (the "Verify throughput" column of
WHITEPAPER §9.3). None was taken on the network that runs now: four validators, composite
ML-DSA-65 + ECDSA P-384 consensus signatures, 6 s blocks, at most 256 KiB of transactions per
block. A reader could not tell which numbers described this software, on what machine, nor
rerun them.

### Decision

1. **A number is published only with the script that produced it and its raw output.**
   `scripts/bench-all.sh` reruns the whole set and writes JSON/CSV plus a summary
   (`scripts/bench-summary.py`); the run behind `docs/benchmarks.md` is kept under
   `docs/benchmarks/<date>/`. Every figure has a unit, a median and a spread (p95, or the
   Criterion confidence interval), and the machine it ran on.
2. **Three levels, kept apart.** Micro-benchmarks (Criterion, one core) for the cryptography and
   the verification steps; a local network of four validators in one process
   (`crates/pqcd/tests/bench_devnet.rs`, `#[ignore]`) for throughput and time to finality at
   chosen offered loads; read-only observation of the public test network for what the network
   actually does. Numbers from one level are not presented as numbers of another.
3. **The public network is observed, not loaded.** Measurements of `viper-testnet-7` only read
   the public API, except an optional probe of at most 50 transfers, one at a time, from a
   faucet wallet to itself (`scripts/bench-live.py --probe-txs`), to time submission to
   finality as a user sees it. Capacity is measured on the local network only.
4. **The local network runs the rules that cost something.** Two-phase agreement, composite
   consensus signatures (rules version 6, after the validators register their classical keys),
   execution re-checks (version 8), up to version 10. Versions 11 and 12 are left out: they need
   release declarations, and change no per-block work without equivocation evidence.
5. **Old numbers are labelled, not silently kept.** Where an earlier figure stays (history,
   external references), it says what it measured; claims the measurements contradict are
   corrected.

### Consequences

- `docs/benchmarks.md` states what was measured, how, on what hardware, and what the numbers
  do not say (one machine, four validators, transfers only, a shared virtual machine).
- Rerunning on other hardware is one command; numbers from different machines are not mixed in
  one table.
- The throughput ceiling of the current parameters is set by the block size limit and the
  block time, not by signature verification: about 11 transfers per second at 6 s blocks; with
  1 s blocks the CPU of the reference machine starts to count, around 40 per second
  (`docs/benchmarks.md`, KNOWN-ISSUES R-28). This is a property of the parameters, recorded,
  not changed here.

## ADR-109 - Delegation And Open Validator Entry

**Date:** 2026-12-24 · **Status:** Accepted · Point 9 of the plan against the gaps · Rule change: rules version 13. New transactions, new state category `0x19`, no change to blocks, votes, quorum or peer protocols.

### Context

As of rules version 12 a validator enters by registering with a self-bond of at least
`VALIDATOR_MIN_SELF_BOND` (10^12  units, ADR-078). The faucet gives 10^7  units a day, so the bond
can only come from whoever holds the coins of the test network: admission is "by invitation" in
practice, through a transfer of coins that then belong to the guest. Nobody but the operator can
put stake behind a validator, and the operator cannot take back what it gave.

Every quorum of the chain counts validators, one vote each (`pqc_types::quorum`, ADR-101): the
commit rule, the two-phase machine, governance, `viper-evidence`, the light client of ADR-107 and
the Kani proofs. The four validators of `viper-testnet-7` registered before version 4 and hold a
self-bond of 10^6  units each. Fees are paid half to the proposer and half in equal parts to the
active validators (`distribute_block_fees`); there is no other reward. Equivocation slashes the
self-bond (5 %, correlation multiplier) and tombstones the validator.

### Decision

1. **Validators keep one vote each.** Stake (self-bond plus delegations, the validator's
   *power*) decides who may enter, in which order, who must leave, and how the fees a validator
   earns are shared; it does not weight votes. Stake-weighted votes would change the commit rule,
   the light client, evidence files and their verifier in other languages, governance and the
   formal proofs at once, and on a network whose coins are held by one operator they would give
   that operator's choices more weight, not less. It can come later as its own rules version;
   nothing here prevents it. The light client of ADR-107 is unchanged: the set is still the
   active records of category `0x07`, and every change of it is a handoff it verifies.
2. **Delegation (`Delegate`, `0x0408`).** Payload `{1: validator (32 bytes), 2: amount (16 bytes
   big-endian)}`. The amount leaves the sender's balance and is bonded to the validator. Refused:
   below rules version 13; an amount below `MIN_DELEGATION` (10^7  units, one faucet drip) for a new
   delegation, or zero; the validator unknown, tombstoned, or not candidate or active; the sender
   is the validator itself (its stake is its self-bond); a validator that already has
   `MAX_DELEGATORS_PER_VALIDATOR` (64) delegators, for a new delegator; a balance below the amount.
3. **Undelegation (`Undelegate`, `0x0409`).** Same payload. The amount leaves the delegation and
   waits for the unbonding period of self-bonds (`unbonding_release_height`, 201 600 blocks plus
   two under version 7 and later), then returns to the delegator's balance at the end of that
   block. What stays delegated is zero or at least `MIN_DELEGATION`. At most
   `MAX_UNBONDING_PER_DELEGATION` (4) unbondings per delegator and validator, and
   `MAX_UNBONDING_PER_VALIDATOR` (256) per validator, are pending at once. Allowed whatever the
   validator's status. **No redelegation**: moving stake is an undelegation and a new delegation,
   so a stake is never bonded to two validators at once and is never moved away from a slash.
4. **Commission (`ValidatorSetCommission`, `0x040A`).** Payload `{1: commission_bps (uint)}`,
   sent by the validator. Default `DEFAULT_COMMISSION_BPS` (1 000, 10 %), at most
   `MAX_COMMISSION_BPS` (5 000); a change moves it by at most `MAX_COMMISSION_STEP_BPS` (500)
   and comes at least `COMMISSION_CHANGE_INTERVAL_BLOCKS` (14 400, one day of blocks) after the
   previous change. A delegator who disagrees has the time of one change to undelegate.
5. **Sharing what a validator earns.** From version 13, every amount `R` a validator is paid
   from the fees of a block (its proposer share, its pool share, the rounding remainder) is split
   when it has delegations: `C = R × commission / 10 000` stays with the validator; of the rest,
   each delegator receives `⌊(R − C) × d / P⌋` where `d` is its bonded delegation and `P` the
   validator's power; what the floors leave goes to the validator. The split is computed with
   exact 256-bit intermediate products, delegators in address order. Every base unit paid is credited
   once: nothing is created or burned. This is a share of fees the network already pays, in test
   coins; there is no issuance and no promised amount.
6. **Open entry.** From version 13:
   - `ValidatorRegister` needs a self-bond of `VALIDATOR_MIN_SELF_BOND_V13` (10^10  units) and
     enters a candidate, as from version 4. A candidate may leave with `ValidatorExit`
     (unbonding as for an active validator).
   - At an activation height (a multiple of 60) a candidate is **eligible** when its power is at
     least `VALIDATOR_MIN_POWER` (10^12, the floor of version 4: a validator still stands on the
     same stake, now gathered from delegators), it is ready to sign (classical key, version 6),
     it holds a release declaration valid at the next height (version 11), the chain is not in
     protected mode at the next height (version 12), and the active set has fewer than
     `VALIDATOR_MAX_ACTIVE_SET_SIZE` (24) members. **At most one** eligible candidate becomes
     active per activation height: the one with the highest power, then the earliest
     registration, then the lowest address. One change at a time keeps every handoff of the light
     client a change of one validator and gives operators sixty blocks to react.
   - A validator that became active under version 13 and whose power has fallen below
     `VALIDATOR_MIN_POWER` starts unbonding at the next activation height (as by `ValidatorExit`),
     unless it is the last active validator. This is how stake that admitted a validator can
     remove it: the holder undelegates. Validators active before version 13 are not subject to it
     (the four of `viper-testnet-7` hold 10^6  units each and would otherwise all leave at once).
   - No allowlist, no operator signature, no governance vote: what admits is stake. On
     `viper-testnet-7` the stake is, in practice, the operator's, so the operator admits a guest
     by delegating to it, and can withdraw by undelegating, without giving it coins.
7. **Slashing reaches delegations.** A slash under version 13 takes the same fraction (after the
   correlation multiplier) of every bonded delegation to the slashed validator and of every
   pending undelegation from it that started at or after the height of the evidence. The amounts
   go to the account the self-bond slash goes to. The correlation ledger keeps counting
   self-bonds only, as before.
8. **State.** Category `0x19`, one leaf per validator that has a commission set, a delegation or
   a pending undelegation, keyed by the validator's address: commission, height of its last
   change, whether the validator entered under version 13, delegations in delegator order,
   pending undelegations in (release height, delegator, start height) order. No leaf exists before
   the first transaction of version 13, so every state root of earlier heights is unchanged and
   blocks before the activation replay as they did.
9. **Feature.** Execution of the three transactions, the split and the slash of delegations are
   behind `token_economics`; a build without it refuses the transactions
   (`TokenEconomicsDisabled`) and has no leaf of category `0x19`.
10. **Schedule.** Version 13 is scheduled on `viper-testnet-7` at block 42 000 by v0.37.0
    (`UPGRADES.md`), and on local and test networks as their schedules say.

### Consequences

- Anyone can run a candidate; it enters when holders of enough stake delegate to it. On a
  network whose coins come from one operator this does not by itself open the set: it moves the
  decision from a transfer of coins to a delegation that can be withdrawn.
- With one vote each, a validator that enters and stays silent weighs on the quorum as before.
  The defences are the power floor, one entry per sixty blocks, the cap of 24, and removal when
  its delegators withdraw; there is still no removal for downtime (KNOWN-ISSUES).
- A delegator's stake is exposed to its validator's slash for the whole unbonding period, and
  locked for it after undelegating.
- 64 delegators per validator can be filled by small delegations from many accounts; the floor
  of one faucet drip makes that cost 64 drips. Recorded in KNOWN-ISSUES.
- Fee crediting costs one account update per delegator of each paid validator per block, at most
  64 × 24.

## ADR-110 - A Silent Validator Leaves The Set

**Date:** 2026-12-26 · **Status:** Accepted · Closes ADR-109's open point on downtime (KNOWN-ISSUES D-02 (c)) · Rule change: rules version 14. No new transaction, no change to blocks, votes, quorum or peer protocols.

### Context

From rules version 13 anyone with enough stake behind it enters the active set, and every active
validator counts in the quorum, one vote each. Nothing removed one that stopped working: with four
validators and one silent entrant, the next failure stops the chain. Slashing for downtime was put
off (ADR-030, ADR-042) because a chain cannot tell a dishonest silence from a network partition.

"Did not sign" cannot be the measure. A block is final with the signatures of a quorum, each node
keeps the ones it saw first, and two honest nodes hold different signatures for the same block
(seen on `viper-testnet-7` at block 42 000). A rule on them would split the state. Counting them
would need the signatures of a block inside the next one: 5 KB each, a new block format, a new
light client.

### Decision

1. **The measure is proposing.** The proposer of a block is in its header, is the same for every
   node, and turns go round the set by address (`proposer_of`). A validator that works proposes
   about one block in `n`. One that is off proposes none: its turn passes to the next round.
2. **The window is `LIVENESS_WINDOW_BLOCKS` = 7 200 blocks**, half a day at the six-second block
   time and about five days on an idle network (one block a minute). That is at least 300 turns
   in a set of 24. At an activation height (a multiple of 60) a validator that has not been the
   proposer of any block for the window starts unbonding, exactly as one below the stake floor.
   Every silent one leaves at that height: a chain that advances has a quorum without them.
3. **No penalty.** No slash, no jail, no tombstone. The self-bond and the delegations go through
   the normal unbonding period, delegators may undelegate, and the operator may register again.
   This is why the reasoning of ADR-030 does not apply: a validator on the wrong side of a
   partition loses its place, not its stake.
4. **Who it applies to.** Validators that entered on stake (`entered_on_stake`), as the stake
   floor does. The validators active before version 13 are not subject to it.
5. **Where the count starts.** At the height the validator enters; for one that entered under
   version 13, at the first activation height under version 14. Nobody leaves for a silence older
   than the rule.
6. **State.** The staking record (category `0x19`) gains `last_proposed_height`, appended to the
   leaf only when present: a record without it has the bytes of version 13, so earlier state
   roots are unchanged. Checkpoints carry it, omitted while absent.
7. **Protected mode** (ADR-100) does not stop the exit, as it does not stop the one for stake.
8. **Schedule.** Version 14 is scheduled on `viper-testnet-7` at block 48 000 by v0.38.0.

### Consequences

- An entrant that is switched off weighs on the quorum for at most the window plus sixty blocks.
- If the silent validators are enough to stop the chain, no block comes and nobody is removed:
  the rule limits how long one failure lasts, it does not restart a halted chain.
- A validator that proposes and does not vote is not caught. It has to run a node to do so.
- Validators holding more than a third of the votes could refuse the proposals of an entrant for a
  whole window and push it out. The same validators can already stop the chain; the entrant keeps
  its stake.
- A validator too slow to have its proposals accepted leaves like one that is off. For the quorum
  it is the same thing.
