# Request for an external audit — Viper PQ Chain

**Status:** open, no auditor engaged yet · **Last updated:** 2026-12-22 · **Release:** v0.32.0 ·
**Network:** `viper-testnet-7` (test network, rules version 12)

This page is what an audit firm or an independent reviewer needs to quote and start. Everything it
points to is in this repository. Contact: [SECURITY.md](../SECURITY.md).

## 1. What the system is

A post-quantum BFT chain for integrity proofs: attestations of documents, releases and records,
signed with ML-DSA (FIPS 204) and SLH-DSA (FIPS 205), finalized by a Tendermint-like BFT consensus
with instant finality, exported as standalone proofs (RFC 4998 evidence record, W3C VC with COSE,
IETF SCITT) that verify offline. No virtual machine, no smart contracts: transactions are a fixed
set of built-in types (`crates/pqc-types/src/transaction.rs`). Architecture:
[ARCHITECTURE.md](../ARCHITECTURE.md); decisions: [DECISIONS.md](../DECISIONS.md) (ADR-001…102).

## 2. What we ask for, in order of priority

| # | Area | Code | Size (Rust lines, no comments or blanks, unit tests included) | Questions for the auditor |
|---|---|---|---|---|
| 1 | Consensus and commit | `crates/pqc-consensus`, `crates/pqcd/src/devnet/bft_driver.rs` | ~11 600 + driver | Can two conflicting blocks be final with at most f faulty validators? Liveness under the round timeouts? Rules versions 10–12 (declared-release counting, expulsion, protected mode) |
| 2 | State transition | `crates/pqc-state/src/apply`, `store.rs` | ~17 000 | Can a transaction move value, change keys or change the validator set outside its rules? Replay, nonce, fee (G-08, G-12 closed in rules v8) |
| 3 | Cryptography use | `crates/pqc-crypto`, `crates/pqc-tx` | ~3 500 | Correct use of the RustCrypto ML-DSA / SLH-DSA / ML-KEM crates, domain separation (ForkDigest), composite ML-DSA-65 + ECDSA P-384 (ADR-088), hedged signing, key handling |
| 4 | Network | `crates/pqc-p2p`, `vendor/libp2p-identity`, `vendor/libp2p-tls` | ~2 500 + vendored patches | Hybrid ML-KEM TLS, ML-DSA peer identity (ADR-079), request budgets and connection limits (G-11), what a remote peer can make a node do |
| 5 | Evidence and light client | `crates/viper-evidence`, `crates/pqc-light-client` | ~10 000 | Can a proof verify that should not (wrong network, forged commit, stale validator set)? |
| 6 | Node API and admission | `crates/pqcd/src/devnet/*_api.rs`, `crates/pqc-mempool` | part of ~50 000 | Input handling, rate limits, the pages the node serves (`/v/{id}`, `/explorer`) |

Out of scope unless asked: the notary demo (`notary/`), the desktop GUI page, Helm and Ansible
recipes, the SDKs (read-only).

## 3. What is already checked, so the audit can go further

- **Machine checks (ADR-101, [specs/formal-verification.md](../specs/formal-verification.md)):**
  Kani proofs of the quorum arithmetic for every validator count up to 4096, of the rules-version
  schedule and of protected mode; Quint models of consensus and governance, simulated and checked
  with Apalache (bounded). They found the amnesia limit documented as R-27.
- **Tests:** about 1 650 Rust tests (`cargo test --workspace --all-features`), byzantine scenarios
  under the `attack-modes` feature, upgrade rehearsals with two real binaries
  (`scripts/upgrade-rehearsal.py`).
- **Fuzzing:** 12 `cargo-fuzz` targets in `fuzz/fuzz_targets` (blocks, transactions, P2P
  envelopes, votes, composite signatures, trust-list parsers), run by the `fuzz` workflow.
- **Conformance:** ACVP vectors for ML-DSA and SLH-DSA in `tests/acvp/`.
- **Supply chain:** `cargo deny` and `cargo audit` in CI, reproducible release builds
  (`docker/repro`, every release rebuilt and compared byte for byte), cosign-signed artefacts with
  SBOMs, release declarations on the chain (ADR-098).

## 4. Known limits (do not report these as findings, but do tell us if one is worse than written)

All of [KNOWN-ISSUES.md](../KNOWN-ISSUES.md). The main ones: R-01 (primitives from RustCrypto, not
formally verified implementations), R-27 (safety holds up to f byzantine validators; f+1 that
forget their lock can break agreement without signing twice, like every BFT protocol of this
family), G-06 (a double proposal is not slashable), D-06 (the light client does not follow
validator-set changes), and the network itself: four validators run by one operator.

## 5. How to build and run

```sh
cargo build --release -p pqcd                       # the node and the CLI
cargo test --workspace --exclude pqc-hsm --all-features -- --test-threads=1
scripts/formal.sh all                               # Kani, Quint, Apalache in a pinned image
scripts/repro-build.sh --ref v0.32.0 --compare v0.32.0 --out /tmp/repro   # byte-for-byte rebuild
```

A local network (one validator and two full nodes): [TESTING.md](../TESTING.md). The public test network can be read
at `https://pqchain.agwswebconsulting.it/v1/status` and joined with `scripts/join-testnet.sh`;
please no load or denial-of-service tests against it.

## 6. What we expect back

A report with each finding's severity, location, a reproduction and a suggested fix; a retest
of the fixes; permission to publish the report in `audit/` once the fixes are released. Findings
are fixed in the open, in a release that names them.

## 7. Engagement

There is no engagement yet and no budget committed. A firm or a reviewer interested in this work
can write to the contact in [SECURITY.md](../SECURITY.md) with a scope (all of §2 or a subset)
and an estimate.
