# Roadmap

Viper PQ Chain is a post-quantum trust layer: a BFT chain whose every
signature, key exchange and hash is a NIST post-quantum primitive, built
for attestations and proof anchoring rather than for payments. This
roadmap has three horizons: what was built and proven on the retired
chains, what this public release is, and what the first public network
needs. Dates appear only where they are facts; the public test network has
test coins without value, and there is nothing for sale.

`ADR-nnn` refers to `DECISIONS.md`.

---

## History — Phases 0 to 8.5 (closed)

Nine phases ran between the first specification and the retirement of
the last private chain. Each line is what the phase left behind in this
repository.

| Phase | Delivered |
|---|---|
| 0 — Foundations | Positioning, first ADR set, the decision to write specifications before code. |
| 1 — Protocol specification | Canonical transaction envelope in deterministic CBOR (SPEC-TX-001), account and keyset model, algorithm registry with lifecycle rules, fee classes by signature cost, validator model, attestation and vault operations. |
| 2 — Prototype node | `pqcd`: signature verification pipeline, mempool admission, deterministic block assembly, disk persistence with checkpoint-aware replay, first end-to-end attestation and key-management slices, Criterion benchmarks (ADR-018). |
| 3 — Controlled devnet | Real ML-DSA-65 verification in admission, ML-KEM-768 authenticated peer sessions, snapshot state sync (`snapshot-export/import`), Prometheus metrics, per-IP and per-sender admission budgets, algorithm deprecation drill, cross-algorithm key rotation drill, fault-injection and load tests (ADR-021). |
| 4 — Hardening | Threat model, audit scope, security scan with fixes, multi-algorithm verifier (ML-DSA-44/65/87, SLH-DSA), on-chain validator lifecycle, throughput tuning to the ≥ 100 TPS target (ADR-023). |
| 4b — BFT consensus | Tendermint-style Prevote → Precommit → Commit engine with post-quantum vote signatures, proposer rotation, equivocation detection, three-node convergence tests (SPEC-CONSENSUS-001, ADR-027). |
| 5 — Genesis preparation | Genesis specification with a deterministic hash formula, validator onboarding and rehearsal procedures (ADR-025). The token economics designed here are now *Reserved* (see below). |
| 6 — First multi-host chain | Three validators on separate hosts under Ansible, encrypted keystore (Argon2id + XChaCha20-Poly1305), first incident-response drill (ADR-040). |
| 7 — Product layer | TypeScript and Python SDKs, `pqcd wallet` with mnemonic and keystore (ADR-033, SPEC-WALLET-001), notary service specification. |
| 8 — P2P, agility, archival | libp2p transport with GossipSub v1.2 and peer scoring (ADR-041); dynamic validator set with epoch churn and pluggable slashing registry (ADR-042, ADR-050); SLH-DSA-SHAKE-192s as second signature family (ADR-043); TLV envelope and on-chain verifier registry (ADR-044, ADR-049); archival overlay with SLH-DSA-SHAKE-256s epoch roots and RFC 3161 anchoring via the sidecar (ADR-045); distributed commit signing (ADR-051). |
| 8.5 — Mainnet discipline | Forward-compatible state evolution policy P-COMPAT-001 with the always-on cold-sync replay gate (ADR-052); genesis architecture with versioned block header, ForkDigest signing domains, chain-bound addresses, hash registry, binary Merkle state tree, light-client scaffolding (ADR-053); BFT-correct block reception (ADR-054); HSM signer abstraction (`pqc-hsm`); on-disk prune and cold-storage rotation (ADR-057, ADR-058, ADR-060); hybrid X25519MLKEM768 TLS on the wire (feature `hybrid-kem-tls`); ceremony tooling (ADR-056); malicious-node test modes; fuzz targets and sanitiser jobs. |

Two chains carried this work. `viper-pq-1` (2026-04-25 to 2026-05-12,
archived at height 33,976) was the first no-reset chain.
`viper-research-1` (2026-05 to 2026-08) was tokenless, three validators,
and the first to run post-quantum TLS end to end. Both are retired; the
incidents they produced are summarised in `KNOWN-ISSUES.md` §5 and the
decisions they forced are in `DECISIONS.md`.

---

## Now — public release

This repository is the public release of the code base. The work of the
release itself:

- **Licence map** (ADR-070): the verification path (`pqc-crypto`,
  `pqc-types`, `pqc-tx`, `pqc-tsa`, `pqc-light-client`, `pqc-keystore`,
  the SDKs, the ACVP vectors) is open source under Apache-2.0; the node
  core (`pqc-consensus`, `pqc-state`, `pqc-mempool`, `pqc-p2p`,
  `pqc-hsm`, `pqcd`, the archival sidecar, charts, deploy, docker,
  scripts) is source-available under BUSL-1.1 with a four-year change
  date to Apache-2.0; specifications and documents are CC BY 4.0.
  `LICENSE.md` is the map; `scripts/check-licenses.sh` keeps it true.
- **Crate boundary** (ADR-068): a verifier of a 2026 attestation must be
  buildable in 2046 without the node. The light client and the keystore
  became their own crates; no verification-path crate links the node
  core.
- **One vocabulary for node roles** (ADR-069): `validator`, `sentry`,
  `full`, `rpc`, `archive`, `bootnode`, `single_node` in the binary, the
  ceremony and the chart, with reference configs under `configs/roles/`.
  The remaining producer/follower wording in Ansible and scripts is still to be cleaned up.
- **Repository hygiene**: internal run books, planning notes, host
  identifiers and the private notary product removed; SPDX headers on
  every source file; `SECURITY.md` with a private reporting channel.
- **Continuous integration on GitHub** (set up at cut-over, replacing
  the private pipeline): format, `clippy -D warnings`, `cargo deny`,
  licence check, the full test suite with the cold-sync replay gate on
  every pull request; fuzz and sanitiser jobs on a schedule
  (`TESTING.md`).
- **Documents that describe the tree as it is**: `ARCHITECTURE.md`,
  `API.md`, `TESTING.md`, `KNOWN-ISSUES.md`, this file.

---

## Now — `viper-testnet-7` (release v0.38.0, TEST network)

`viper-testnet-7` (2026-12-01) replaces `viper-testnet-6` (2026-11-30 → 2026-12-01), and it is
the last network born from a new genesis because of an incompatible release. v0.5.0 is not
compatible with v0.4.x on the wire or on disk — gossip without a classical signature, nothing
relayed before its post-quantum signature has been checked, byte-string block encoding — and it
brings the mechanism that makes the next incompatibility a scheduled event instead of a reset:
rules are versioned and change at a block height, registered in [UPGRADES.md](UPGRADES.md)
(ADR-075). The first real change is scheduled: rules version 2 (block time in nanoseconds,
strictly increasing, ADR-076), shipped in v0.6.0 for block 12 000 and brought forward to block
2 400 by v0.8.0, which also schedules rules version 3 — agreement in two voting phases, ADR-077 —
at block 2 500. Both were rehearsed with two real binaries (`scripts/upgrade-rehearsal.py`).
Since v0.3.0 the release build has the chain's test coins switched on
(`token_economics` feature), so that anyone can try wallets, transfers, fees, opening accounts,
validator registration with a bond and slashing; the faucet hands out the coins for free. They
have no value.

Four validators on four machines (rules version 3, two-phase agreement, since block 2 500; rules version 4, admission of validators through a candidate queue, since block 4 000; rules versions 5 and 6, hybrid consensus signatures, since blocks 13 600 and 15 100; rules version 7, validator accountability, since block 16 600; no further version is scheduled; the
fourth validator since block 2 689), all run by the author, one public seed reachable over **QUIC** (primary) and
TCP/TLS 1.3, both with X25519MLKEM768; a full node serving the read API. Anyone can join
as a `full` node with `scripts/join-testnet.sh`. Next: external `full`/`rpc` nodes; validator
admission stays closed until the author announces it.

Measured performance of this release (TASK-280, ADR-108): [docs/benchmarks.md](docs/benchmarks.md).
On the network, a transfer is final a median 1.6 s after `pqcd wallet send`; on a local
network of four validators the current block size and block time carry about 11 transfers per
second, which is the ceiling to raise before the network carries real load (KNOWN-ISSUES R-28).

## Retired — plan used for `viper-testnet-2` (2026-08-25 → 2026-09-23)

The plan below is what `viper-testnet-2` was built against; kept as the record. Not all of it was reached.


The first public network. It is a tokenless proof-of-authority chain
with an operator-run validator set; external participants join as
non-validating nodes first and can be admitted as validators.

**Genesis**

- Run `pqcd ceremony` for the public chain id, publish the genesis file
  and its hash, and let anyone reproduce the hash from the published
  inputs.
- Close the gaps in `KNOWN-ISSUES.md` §2 first; they are the exit
  criteria of the ceremony: transport identity salts generated by the
  ceremony (G-01), validator memory growth profiled and fixed (G-02), the multi-node test made deterministic under load (G-03), the chart rendering `node.json` from values (G-04), one role vocabulary end to end (G-05).
- Pin the block time for the public chain against the storage
  figures in `KNOWN-ISSUES.md` R-10.

**Topology run by the author**

- First validator behind sentries, a DNS-stable bootnode, and rpc nodes
  for the read API, deployed from `charts/viper-pq-chain`.
- Public endpoints: the status page and read API at
  `pqchain.agwswebconsulting.it`, the P2P seed at
  `boot1.pqchain.agwswebconsulting.it:26656`.

**External operators**

- Full, rpc and archive nodes from the reference configs, syncing from
  the bootnode; `docs/validator-onboarding.md` and the chart README are
  the entry points.
- Validator admission for external operators: key generation, on-chain
  registration, activation at an epoch boundary and the first elected
  proposer round (not reached; validator admission is still closed). The
  alias role names are removed at the first minor release after
  genesis.
- Re-aligned SDKs (`@v1p3r4llbl4ck/sdk`, `viper-pqchain`) published
  against the testnet chain id.

**Operations**

- Peer-id and KEM salt rotation on a schedule (ADR-047, `pqcd wallet
  rotate-peer-id`), NTS time sync, prune and cold-storage
  rotation on the non-archive roles, archival sidecar anchoring epoch
  roots at a real time-stamping authority.

---

## Next — from a tool for engineers to something an archive adopts

Whoever keeps signed documents for decades has three problems: signatures
expire, the provider may disappear, and a quantum computer breaks the
signatures of today. The chain answers the three; what follows is what
stands between that and a person who is not an engineer. In this order:

1. **Proofs other people's software accepts.** One named program of other
   people for each exported format. Evidence record: Bouncy Castle. W3C
   credential: `veraison/go-cose` + Go `crypto/mldsa` for the signature,
   `@digitalbazaar/vc` + `jsonld` for the data model (TASK-262, done).
   SCITT: receipts from `pqcd scitt serve` (ADR-099), checked with
   `scitt-cose` (`tools/scitt-interop`).
2. **Where the documents are.** `pqcd` for Windows and macOS in the signed
   release, with an installer (TASK-263). Sealing from a browser comes
   after: it needs keys and an opened account in the browser, which
   verifying does not.
3. **A folder that seals and renews itself** (TASK-264): renewal before a
   signature or an algorithm weakens, the whole history in one record.
4. **Validators of independent parties** (TASK-265). The code is there; the
   operators are not.

This layer adds to qualified preservation and time-stamps; it does not
replace them.

## Later

Open items with a reference; none is scheduled.

- **External cryptographic audit**: `pqc-crypto`,
  `pqc-state::apply`, the transaction validation pipeline, the P2P
  layer and the TLV envelope, scoped in `specs/audit-scope.md`.
  Findings are triaged into `KNOWN-ISSUES.md`.
- **Gossip without a classical signature** (R-14): done in v0.5.0
  — the Ed25519 envelope signature is removed and nothing is
  forwarded before its post-quantum signature has been checked. Still
  to do: a post-quantum libp2p peer identity when libp2p offers one.
- **Formally verified primitives**: libcrux behind the `PqVerifier`
  dispatch (R-01), once the crypto-agility envelope has been audited.
- **HSM-backed consensus signing**: cloud and hardware backends for the
  `CommitSigner` trait in `pqc-hsm`; automatic key rotation follows,
  not precedes, the HSM.
- **Light client that follows the validator set** (SPEC-LIGHT-CLIENT-001,
  ADR-068, D-06): done in 0.36.0 (ADR-107, `specs/light-client.md`):
  `pqcd light sync` follows every validator-set change from the genesis or
  a checkpoint, sequentially. Still to do: a skipping mode with a trusting
  period, and a client that reads release declarations (R-26).
- **Cold-sync replay gate on real history** (follow-up): run the
  replay-equivalence check against exported testnet history, not only
  the synthetic pin vector.
- **Larger fault-injection harness**, NTS/Roughtime time sync, the fairness assumption in the Quint model.
- **Validator set growth** (ADR-065: 3 → 64 → 256 → 1024) and the
  **permissionless entry plan** (ADR-066), each gated on measured
  behaviour of the previous step. Rules version 13 (ADR-109, 0.37.0):
  delegation, commission, entry on stake one validator per 60 blocks and
  removal of a validator whose stake is withdrawn; votes stay one per
  validator. Rules version 14 (ADR-110, 0.38.0): removal of a validator that
  stops proposing. Still to do, as its own decision: stake-weighted
  votes.
- **Long horizon**: STARK signature
  aggregation (ADR-061), PQ-VRF migration (ADR-062), a third signature
  family from the NIST on-ramp (ADR-063), operator diversity targets.
  Each carries a trigger condition rather than a date.

---

## Deferred until the trust layer proves itself

- generic smart-contract execution
- bridge-heavy interoperability
- retail payment optimisation
- ecosystem grants and expansion programmes
- any real-value coin: the test coins of `viper-testnet-7` have no value and no offering is
  planned; a build without the `token_economics` feature stays supported.

Last updated: 2026-11-30.
