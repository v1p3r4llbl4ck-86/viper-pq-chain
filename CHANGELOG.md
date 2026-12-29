# Changelog

The public history of Viper PQ Chain starts with its first public release. The code
had three private predecessors — `viper-pq-1` (2026-04 → 2026-05), `viper-research-1`
(2026-05 → 2026-08) and an internal lab — whose day-by-day changelog stays in the
private repository; what they decided is in DECISIONS.md, what they left open is in
KNOWN-ISSUES.md.

## [Unreleased] — public release preparation (opened 2026-08-24)

### 0.38.1 — the pages of the node take the look of albertogalassi.it (2026-12-28)

No consensus change: rules version 14 stays in force, nodes on 0.38.0 keep following the chain.

- **Changed — `GET /explorer` and `GET /v/{id}`**: new style, typefaces inside the page (Latin
  subset, OFL 1.1, one script and the same content security policy), tables as blocks on a phone,
  links to the project at `albertogalassi.it`. Same data, paths, API and headers.
- **Added — `https://pqchain.albertogalassi.it`** as a recognised page address of
  `viper-testnet-7`. New QRs keep `https://pqchain.agwswebconsulting.it`.
- **Fixed — the “API” link of the explorer** pointed to `/docs`, which the public host does not
  serve; it now opens the published `docs/openapi.yaml`.
- **Changed — addresses**: documents, scripts and defaults (`attest-release`, `join-validator`, SDK
  `TESTNET_API_URL`) use `https://pqchain.albertogalassi.it`; contact `info@albertogalassi.it`. The
  old host keeps answering: QRs, published proofs, the credential vocabulary, the genesis file and
  the P2P seed name it and do not change.

### 0.38.0 — a silent validator leaves the set, rules version 14 at block 48 000 (TASK-282, ADR-110) (2026-12-26)

**Consensus rule change.** Rules version 14 is scheduled on `viper-testnet-7` at block **48 000**
(`UPGRADES.md`). Every node must run v0.38.0 before that height; a node on an older release stops
following the chain there and says so.

- **Added — removal of a validator that stopped working (TASK-282, ADR-110,
  [specs/delegation.md](specs/delegation.md))**. A validator that entered on stake and has not been
  the proposer of a block for 7 200 blocks (half a day of six-second blocks, about five days on an
  idle network) starts unbonding at the next activation height. No penalty: self-bond and
  delegations come back after the normal unbonding period, and it may register again. The
  validators active before rules version 13 are not subject to it. The measure is the proposer
  named in the header, the same for every node; commit signatures differ from node to node and
  cannot be one. `GET /v1/validators/{address}/delegations` says `last_proposed_height` and
  `silent_exit_height`. State roots before the activation are unchanged. The test-only feature
  `test-rules-v14` is now `test-rules-v15`; `test-short-liveness` (test only) shortens the window.
- **Checked — delegation on the live network**: a delegation of 12 000 000 venom to a validator of
  `viper-testnet-7`, seven blocks with fees (43 426 to 43 432) split as ADR-109 §5 says to the
  venom, three refusals, an undelegation pending until block 245 034.

### 0.37.0 — delegation and open validator entry, rules version 13 at block 42 000 (TASK-281, ADR-109) (2026-12-24)

**Consensus rule change.** Rules version 13 (delegation and open entry) is scheduled on
`viper-testnet-7` at block **42 000** (`UPGRADES.md`). Every node must run v0.37.0 before that
height; a node on an older release stops following the chain there and says so. Every other change
below is benchmark code, scripts and documents.

- **Added — delegation and open validator entry, rules version 13 (TASK-281, ADR-109,
  [specs/delegation.md](specs/delegation.md))**. Three transactions: `Delegate` (`0x0408`) bonds
  test coins to a validator, `Undelegate` (`0x0409`) returns them after the unbonding period of
  self-bonds (201 600 + 2 blocks), `ValidatorSetCommission` (`0x040A`, default 1 000 bps, at most
  5 000, steps of at most 500 once every 14 400 blocks). The fees a validator is paid are shared
  with its delegators, net of commission, in proportion to stake; a slash takes the same fraction
  of its delegations and of undelegations started at or after the evidence height. A candidate
  registers with a self-bond of 10^10 venom and enters the set at an activation height when its
  self-bond plus delegations reach 10^12, one per activation height, highest stake first, ready
  to sign and declared, never in protected mode, at most 24 active; one that entered so and falls
  below the floor leaves; a candidate may exit. **Votes still count one per validator**: stake
  decides admission, removal and the share of fees, not voting weight, so the quorum, the light
  client and evidence files are unchanged. State category `0x19` (no leaf before the first
  staking transaction: earlier state roots unchanged), in checkpoints. Mempool admission runs the
  executor's checks (`STAKING_REFUSED`). Routes `GET /v1/validators/{address}/delegations` and
  `GET /v1/accounts/{address}/delegations`; CLI `pqcd wallet delegate | undelegate |
  set-commission | delegations`; `pqcd wallet exit-validator` accepts a candidate. The test-only
  feature `test-rules-v13` is now `test-rules-v14`. Test coins only: nothing here is an offer or
  a promised amount.

- **Added — benchmarks of the current network (TASK-280, ADR-108)**: [docs/benchmarks.md](docs/benchmarks.md)
  says what was measured, how, on what machine and what the numbers do not say; the raw results
  are in `docs/benchmarks/2026-12-23/`. Headline: on `viper-testnet-7` a transfer is final a
  median 1.6 s after `pqcd wallet send` (20 transfers); a block holds at most 76 ML-DSA-65
  transfers, so the public network's parameters carry about 11 transfers per second (measured on
  a local network of four validators with composite signatures); verifying a composite
  ML-DSA-65 + ECDSA P-384 signature takes 2.0 ms on one core, checking that a block of the
  four-validator network is final 5.7 ms, a light sync from the genesis 0.41 s.
- **Added — Criterion benches** `pqc-crypto/hybrid_sigs` (composite and SLH-DSA-SHAKE-192s sign
  and verify), `pqc-tx/tx_codec`, `viper-evidence/commit_verify` (4, 16, 64 validators),
  `pqc-light-client/light_verify`, and the group `state/root_and_witness` in
  `pqc-consensus/block_throughput`.
- **Added — `crates/pqcd/tests/bench_devnet.rs`** (`#[ignore]`): four validators in one process
  under offered loads, writes JSON (`BENCH_OUT`); `DevnetNodeHandle::block_tx_hashes_at`.
- **Added — `scripts/bench-all.sh`** (reruns everything), `scripts/bench-live.py` (read-only
  measurements of a public node; `--probe-txs N`, at most 50, sends transfers one at a time),
  `scripts/bench-summary.py` (CSV and Markdown summary).
- **Fixed — `block_throughput/sequential_blocks`** panicked from the second transfer (fee 0 under
  the base fee floor); its transfers now pay 1 000.
- **Docs** — WHITEPAPER §9.3: the verify rates are eBATS reference figures, with the measured
  ones beside; TESTING.md: the older load test and Criterion figures marked as history;
  KNOWN-ISSUES R-10 brought up to date (four validators, 10 215 bytes of commit signatures per
  block), R-28 (what the measured capacity is and where it stops); ROADMAP, README, docs/INDEX.

### 0.36.0 — a light client that follows the validator set (TASK-279, ADR-107) (2026-12-23)

No rule change: the network rules stay at version 12. No change on the wire: blocks, votes and
peer protocols are those of 0.35; mixed 0.35 / 0.36 networks work. The new HTTP routes exist only
on 0.36 nodes, and the light client also works against 0.35 nodes through their evidence files.

- **Added — `pqcd light sync --node <url> --trust <genesis.json | height:hash> [--state <file>]`**:
  follows the chain from a trust point to the tip, one validator-set change at a time (a block
  signed by more than two thirds of the set in force whose state root commits to the complete new
  set), prints every change it crosses (validators joined, left, consensus key rotated, classical
  key registered) and saves the light state (`viper-light-state-v1`). Every rules version is
  checked as the node checks it (ML-DSA-65, the composite with ECDSA P-384 from version 6, the
  precommit preimage from version 3).
- **Added — `pqcd light verify-tx <hash>`**: the transaction is listed in a block finalized by the
  set the light state holds for that block. `pqcd light show` prints the state.
- **Added — routes** `GET /v1/light/network`, `/v1/light/handoffs?after=H&limit=N`,
  `/v1/light/tip` (limited per IP like `/v1/evidence`), `/v1/light/blocks/{height}`
  (`specs/light-client.md` §5).
- **Added — `pqcd::light`** (`TrustedState`, `apply_handoff`, `verify_and_update`,
  `LightClient`) and, in `viper-evidence`, the step functions `light_network`,
  `verify_block_by`, `verify_handoff_by`; `verify_finalized_block` is now built on them
  (behaviour unchanged). `FinalizedBlock` carries `rules_version` and `signed_by`; `SignerSet`
  gains `len`, `quorum`, `members` and `from_members`.
- **Docs** — ADR-107, `specs/light-client.md`, KNOWN-ISSUES D-06 closed with its limits.

### 0.35.0 — finding and keeping peers (TASK-278, ADR-106) (2026-12-23)

No rule change: the network rules stay at version 12. No change on the wire for the protocols
0.34 speaks; mixed 0.34 / 0.35 networks work.

- **Added — persistent address book** (`<data_dir>/p2p-addrbook.json`, `pqc-p2p::addrbook`).
  Peers learned from Identify, from the bootstrap list and from Kademlia are kept across
  restarts, bucketed by the /16 (/32) of their source (32 per bucket, 1024 in all), aged out after
  five failed dials in a row or seven days unseen, written atomically. Anchors: the two
  longest-lived outbound peers are dialled first at the next start.
- **Added — Kademlia discovery** under `/viper/<chain_id>/kad/1.0.0`, fed from Identify (public
  addresses only unless `libp2p.peering.allow_private_addrs`), with random walks every 120 s.
- **Added — outbound target** (8) topped up from the address book with at most two outbound
  connections per /16 (/32).
- **Added — peer-confirmed external address**: with no static `external_addrs`, an observed
  address is advertised once peers in three distinct /16s report it and AutoNAT v1 had it dialled
  back. Static `external_addrs` still win.
- **Added — validator peers from the chain**: the ADR-047 bindings of active, candidate and jailed
  validators reach the swarm every 30 s; those peers, the pinned `validator_peer_ids` and the
  bootstrap peers are never banned, are exempt from the per-subnet inbound cap and are
  redialled; libp2p's connection caps, two connections per peer included, still apply to them.
  `libp2p.peering.enforce_validator_bindings` (off by default) makes a validator refuse unbound
  inbound peers; nothing is enforced while the chain holds no binding.
- **Added — ban list**: a peer whose gossip score falls below -4000 is banned for an hour
  (disconnected, refused, out of the address book); bans survive a restart.
- **Added — metrics** `pqchain_p2p_addrbook_entries`, `pqchain_p2p_outbound_peers`,
  `pqchain_p2p_banned_peers`, `pqchain_p2p_bans_total`, `pqchain_p2p_external_addrs`,
  `pqchain_p2p_validator_peers`, `pqchain_p2p_inbound_refused_unbound_total`.
- **Config** — every knob under the optional `libp2p.peering` section (`specs/p2p-libp2p.md`
  §8.1); a node.json without it gets the defaults, `discovery: false` gives back the 0.34
  behaviour. `pqcd ceremony` and the Ansible template now write `libp2p.external_addrs`.

### 0.34.0 — the SDKs sign; a key_add the executor refuses is refused at admission (TASK-277, ADR-105) (2026-12-22)

No rule change: the network rules stay at version 12.

- **Added — the SDKs sign (ADR-105, TASK-277, point 5 of the plan against the gaps).**
  `@v1p3r4llbl4ck/sdk` and `viper-pqchain` 0.5.0 sign transactions byte for byte as
  `pqcd wallet` does: ML-DSA-65 keys from a seed or a `pqcd` keystore, transfers, short and
  long-lived attestations (with the SLH-DSA co-signature), the `key_add` of the co-signing key,
  and the offline files of ADR-104 (read, check, sign, write `viper-signed-tx/1` as
  `pqcd wallet sign-offline` writes it). Shared vectors `sdk/test-vectors/signing.json`, written
  and checked by `crates/pqcd/src/offline_tx/sdk_vectors.rs` and read by jest and pytest. See
  `sdk/CHANGELOG.md`.
- **Fixed — mempool admission refuses a `key_add` / `key_rotate` whose new key execution would
  refuse** (step 5c of `pqc-mempool::admission`). On 2026-12-22 a `key_add` naming `alg_id`
  0x22, not in the chain's registry, was admitted by a full node, never gossiped nor included,
  and held the account's nonce slot. Admission now applies the executor's own rules
  (`pqc_state::apply::key_mgmt::check_new_key`, shared with `build_new_key_entry`): the
  algorithm registered and Active, the public key of the size the registry gives,
  `valid_from_height` not below the current height, SLH-DSA-SHA2-128s permissions, a payload
  that decodes. Answer `INVALID_PAYLOAD` (400) with `KEY_PAYLOAD_INVALID: <rule>`.
  `StateView` gains `alg_pk_size` (default `None`: size not checked). Execution is unchanged.

### 0.33.0 — a real-time API and signing with the key offline (TASK-275, TASK-276, ADR-103, ADR-104) (2026-12-22)

No rule change: the network rules stay at version 12.

- **Added — the real-time API, `GET /v1/events` and `GET /v1/ws` (ADR-103, TASK-275, point 4 of
  the plan against the gaps).** Server-Sent Events and WebSocket carry the same stream: a `block`
  event for every committed block in height order without gaps, then a `tx` event per
  transaction. Filters `types=block,tx`, `sender=`, `tx=`; resume with `Last-Event-ID` or
  `?from_height=` up to 100 blocks back; a `lagged` event for a client that falls behind; a
  heartbeat every 15 s. One read-only watcher per node feeds a broadcast channel; 256 streams per
  node, 4 per client address, 429 beyond. axum gains its `ws` feature; `futures` (already in the
  tree) becomes a direct dependency of `pqcd`. Documented in `API.md` and `docs/openapi.yaml`.
- **Added — signing with the key offline (ADR-104, TASK-276, point 4 of the plan against the
  gaps).** `pqcd wallet prepare transfer|attest` (online, no key) writes a `viper-unsigned-tx/1`
  file, `pqcd wallet sign-offline` (no network) checks it, shows a summary, asks for confirmation
  and writes a `viper-signed-tx/1` file, `pqcd wallet broadcast` submits it. The signer rebuilds
  the transaction from the shown fields and refuses the file unless the CBOR, its SHA3-256 and the
  signing preimage all match; the keystore must be the sender. Format in
  `specs/offline-signing.md`. The faucet now builds its transfer with the wallet's encoder.
- **Changed — the explorer's home follows the chain** through `/v1/events` (a `block` event redraws
  it, at most every 5 s) instead of a redraw every 15 s, which stays as the fallback when the
  stream is refused or the browser has no `EventSource`.

### 0.32.0 — a block explorer in every node; an audit request and a recognition programme (TASK-274, ADR-102) (2026-12-22)

No rule change: the network rules stay at version 12.

- **Added — the block explorer, `GET /explorer` (ADR-102, point 2 of the plan against the gaps).**
  Every node with the public API serves one self-contained page: network numbers (height, rules
  version, validators, base fee, epoch, protected mode), latest blocks and transactions, a block
  with its transactions and commit signatures, a transaction with what it does (a transfer shows
  recipient and amount, other payloads are decoded from CBOR), an account with its balance, keys,
  transactions and attestations, an attestation with its verification page, the validators with
  their declared release, governance proposals and votes. Search by height or by a 64-hex
  identifier; Italian or English from the browser. It reads only `/v1/*` of the node that serves
  it, under a content security policy that pins its script and style by hash, and never parses
  chain data as HTML. On the test network: `https://pqchain.agwswebconsulting.it/explorer`.
- **Added — `audit/REQUEST-FOR-AUDIT.md`**: what an audit firm needs to quote and start (scope by
  priority with sizes, what is already checked, known limits, how to build, what we expect back).
- **Changed — `SECURITY.md` has a recognition programme**: severities and credit in
  `audit/HALL-OF-FAME.md`; no paid reward today, and none without an announcement first.

### 0.31.0 — the rules of consensus and governance, checked by machine (TASK-273, ADR-101) (2026-12-21)

No rule change: the network rules stay at version 12.

- **Added — machine checks of the rules (ADR-101, point 5 of the self-defence plan).** The
  quorum arithmetic lives in one place, `pqc_types::quorum`, used by consensus, light client,
  evidence verifier and governance; Kani proves it for every validator count up to 4096 (two
  quorums share an honest validator, byzantine validators alone never reach one, the governance
  quorum keeps an honest majority), that the rules version never goes back and each upgrade takes
  effect exactly at its height, and that protected mode covers every slash and keeps its promise.
  Quint models of consensus (`specs/bft_consensus.qnt`, with v11 declared counting and expulsion)
  and governance (`specs/governance.qnt`) are simulated and checked with Apalache. Witness
  properties that must fail guard against empty proofs. `scripts/formal.sh` runs everything in a
  pinned image (`docker/formal`); the GitHub workflow `formal` runs it weekly and on `main`.
- **Changed — a commit threshold below the BFT quorum is refused at start.** `CommitQuorumPolicy`
  accepted any configured threshold; one below ⌊2n/3⌋+1 let two conflicting blocks commit with
  honest validators only. The node now refuses to start with it (or one above the validator
  count). Default configurations are not affected.
- **Documented — amnesia (KNOWN-ISSUES R-27).** The consensus model shows that f+1 byzantine
  validators that forget their lock can break agreement without signing twice, so no evidence is
  produced: the safety bound of ADR-100 is f, not f+1. `specs/formal-verification.md` lists what
  is proved, what is only simulated and the bounds.

### 0.30.0 — a chain that defends itself: automatic expulsion and a protected mode (TASK-272, ADR-100) (2026-12-20)

Rules version 12. On `viper-testnet-7` it starts at block 34000 (`UPGRADES.md`).

- **Added — validator nodes submit equivocation evidence themselves (ADR-100 §1, no rule
  change).** When a validator node writes the proof that a validator signed two different votes,
  it signs a `SubmitEquivocationEvidence` with its operator account, admits it to its own mempool
  and gossips it, priced at the current base fee. One proof per accused validator at a time, none
  while another transaction of the operator account waits in the pool; it is sent again every ten
  minutes until the validator is tombstoned or the proof leaves the validity window, and the
  evidence directory is read again after a restart. A double signer is expelled with nobody
  awake. `pqcd wallet submit-evidence` still works for anybody.
- **Added — a node that sees its own key sign twice stops signing (ADR-100 §2).** Evidence naming
  the node's own validator means the key signs somewhere else too: the node keeps following the
  chain but signs no proposal and no vote while the file is in its data directory, logs
  `OWN EQUIVOCATION` and shows it in `/v1/status`.
- **Added — protected mode (rules version 12, ADR-100 §3).** A valid slash puts the chain in
  protected mode for 14 400 blocks (a later slash extends it, never shortens it). Meanwhile a
  governance proposal is refused, a passed proposal takes effect at the first block after the
  end, and `ValidatorRegister` / `ValidatorUnjail` are refused: the validator set only shrinks.
  Transfers, attestations, release declarations, key rotations, exits and further evidence work.
  Nothing ends it early. The record is state category 0x18, part of the state root and of
  checkpoints, and `/v1/status.protected_mode` shows `active`, `since`, `until`, `cause`.
- **Fixed — the release declaration is priced at the current base fee**, as the block builder
  prices it, instead of the configured one.

### 0.29.0 — a SCITT transparency service beside the chain; a validator keeps itself declared (2026-12-20)

- **Added — `pqcd scitt`, an IETF SCITT transparency service (ADR-099, point 2 of the plan).**
  `pqcd scitt serve <config.json>` keeps an RFC 9162 Merkle log of signed statements and answers
  the SCITT reference API (`POST /entries`, `GET /entries/{id}`, `GET /.well-known/scitt-keys`).
  Receipts are COSE Receipts (RFC 9942, `RFC9162_SHA256`) signed with ML-DSA (RFC 9964); the tree
  size and the leaf index are signed too. It registers statements exported by `pqcd export scitt`
  that verify against the chain, and statements of trust-anchor keys the operator lists. Every few
  minutes it attests the root of its log on the chain with its own wallet; a later receipt names
  that attestation, and `pqcd scitt verify --node` checks that the attester key is the receipt's
  key. `pqcd scitt register | refresh | verify` are the client. Checked with other people's code:
  `tools/scitt-interop/run.sh` verifies statement and receipt with `scitt-cose` 0.7.0.

- **Changed — the node retries its release declaration.** From rules version 10 a validator node
  checks its declaration every 10 minutes for as long as it runs, instead of one attempt after the
  activation: a failed attempt (proof not published yet, network down) and a declaration that stops
  counting (revoked or expired attestation) are redone without a restart. A round that ends like
  the one before is not logged again. No consensus rule change.

### 0.28.0 — validators declare their release; only their votes count (TASK-271, ADR-098) (2026-12-19)

Rules versions 10 and 11. On `viper-testnet-7` version 10 starts at block 29000 and version 11 at block 32000
(`UPGRADES.md`); every validator must declare its release between the two.

- **Added — rules version 10: release publishers in the state and release declarations.** At
  the first block of version 10 the state takes the release publishers compiled in for the
  network; governance changes them (`ReleasePublisherUpdate`, proposal type `0x09`). A validator
  declares the registered release it runs with `ValidatorDeclareRelease` (`0x0407`): the
  attestation of the release folder and the tree steps down to its `pqcd`, checked by the chain.
  A declaration counts while the release is neither revoked nor expired, and 1 440 blocks more.
- **Changed — rules version 11: only declared validators vote.** The quorum stays two thirds plus
  one of all active validators; a commit signature (`CommitQuorumPolicy::counts_signer`), a
  prevote or a precommit (`Bft::ignore_votes_of`) counts only when its validator holds a valid
  declaration at that height. Below version 11 commit validation and the agreement machine
  behave exactly as before.
- **Changed — a node does not sign what it did not declare.** At a height of version 11 a
  validator node checks that its validator's declaration is valid and names the imprint of its
  own executable (taken once per process); if not it logs `CANNOT SIGN: …` once per reason and
  stays silent.
- **Added — `pqcd release declare <node.json> [--proof <file>] [--node <url>] [--fee <n>]
  [--wait-secs <n>] [--dry-run]`.** Builds the declaration from the object proof of this `pqcd`
  (downloaded from `release-proofs/<tag>/` when not given), refuses a proof of another binary,
  signs with the node keystore and prints `DECLARE_OK <tx hash>`. A validator node runs the same
  steps by itself at start from version 10 when its declaration is missing or names another
  binary (release builds; `VIPER_RELEASE_CHECK=off` turns it off).
- **Added — API:** `release_attestation_id`, `release_binary_imprint`, `release_declared_at`,
  `release_valid` in `GET /v1/validators` and `GET /v1/validators/{address}`;
  `GET /v1/release-publishers`.
- **Added — test feature `test-release-publishers`** (pqc-types, pqcd): the local network
  `viper-release-test` has a release publisher, for `crates/pqcd/tests/release_declaration.rs`.
  Never part of a release build.
- `KNOWN-ISSUES.md` R-26: a declaration is a claim, not a measurement; light and offline
  verifiers still count every active signature.

### 0.27.0 — what a peer may take from a node, and a snapshot proven from the genesis (2026-12-18)

No consensus rule change: a node on 0.26.x stays on the network. Closes `KNOWN-ISSUES.md` G-09, G-10 and G-11, the network issues left open by the review of 2026-12-14, before validators of other operators are invited.

- **A snapshot is proven from the genesis (G-09).** The snapshot answer carries a `viper-snapshot-proof-v1`: the block the snapshot was taken at, with its commit signatures, and every validator-set change before it. A node that starts empty checks it against its own genesis validators with the evidence verifier's chain of trust (`viper_evidence::verify_finalized_block`) and requires the snapshot to claim that block's height, hash and state root. Without a proof, or with one that does not hold, the snapshot is refused: the node asks the next bootstrap peer, then replays from genesis. The HTTP cold start fetches the proof from `/internal/p2p/snapshot-proof/{height}`. A peer on 0.26.x sends no proof: start new nodes from 0.27.0 peers. A development network with no genesis validator set has no commit signatures to prove a block with: there, as before, the snapshot is taken without a proof, with a warning in the log. A network with validators whose genesis anchor cannot be built skips the snapshot and replays from genesis. **A node that started from a snapshot proves its own snapshots.** The changes of the proof it was given are kept in its evidence index (`evidence-index/`), each with its block, and so is the snapshot block: the index is complete from genesis, the node serves `GET /v1/evidence` for what its blocks hold and gives the proof on to the next node. A node that started from a snapshot before 0.27.0 asks its bootstrap peers for a proof at start-up and completes its index the same way; `pqcd evidence seed <node.json> --proof <file>` does it by hand, with the node stopped, from a snapshot proof or the evidence file of any attestation of a node whose index is complete. `verify_finalized_block` now also refuses a listed change that leaves the validator set as it was, as `verify` does.
- **Per-address limits (G-10).** The API limiter counts an IPv6 client by its /64 and keeps at most 16 384 windows. Of an `X-Forwarded-For` list the node and the faucet take the last entry, the one the proxy in front wrote. The faucet refuses a public key of the wrong size for its algorithm before building a drip.
- **Connections and requests (G-11).** libp2p connection limits (32 pending and 64 established inbound, 2 per peer); `max_peers_per_asn` enforced per public IPv4 /24 or IPv6 /48 (bootstrap peers and private addresses not counted); a per-peer budget per minute for block, by-hash and snapshot requests (240, 240, 3); light-client attestations with a fault of their own cost score at any height, and refusals below the tip cost score past 4 a minute from one peer.

### 0.26.2 — is this binary a registered release? (2026-12-17)

v0.26.2 itself is registered: attestation `073b6e36…` at block 25 177, proofs in `release-proofs/v0.26.2/` (written by `scripts/attest-release.sh v0.26.2` after `scripts/repro-build.sh --ref v0.26.2 --compare v0.26.2` gave SAME for both binaries).

No consensus rule change: a node on v0.26.1 stays on the network. The release itself is attested on the chain like v0.26.1, as its own object (no `--previous`: an older release keeps verifying until it is withdrawn).

- **Releases registered on the chain** (TASK-270, ADR-097, `docs/reproducible-builds.md` "Registered on the chain"). The release publisher of `viper-testnet-7` (`fbad2aa4…80d3`, compiled in beside the fork digest: `viper_evidence::networks::release_publishers`) attested the folder of v0.26.1 (`linux-x86_64/pqcd`, `linux-x86_64/viper-archival-sidecar`, `SHA256SUMS`) as an object at block 24 901 (attestation `36c35e34…`).
- **`pqcd release verify [--binary <path>] [--proof <file>] [--tag <tag>] [--node <url> | --offline] [--genesis <file>] [--json]`**: VERIFIED (exit 0) when the proof verifies offline, the imprint of the binary is the part the proof names, the attester is a publisher of the network and the attestation is active and not superseded (in the proof, and on the node unless `--offline`); NOT VERIFIED (exit 1) otherwise. Defaults: this pqcd, its version, the public node, the proof downloaded from `release-proofs/<tag>/` of the public repository (transport only). Logic in `viper_evidence::release`.
- **`release-proofs/v0.26.1/`**: `pqcd.proof.json` and `viper-archival-sidecar.proof.json`, evidence files with the object proof of each binary inside (`pqcd evidence fetch --object-proof`).
- **`scripts/attest-release.sh <tag>`** for the release operator: downloads the Linux tarballs and `SHA256SUMS`, refuses unless `scripts/repro-build.sh --ref <tag> --compare <tag>` gave the same binaries (`--repro-out`), assembles and attests the folder (`--previous` only for a release that must stop verifying), writes the proofs. `--attestation <id> --folder <dir>` only writes the proofs.
- **A starting node logs whether its binary is registered** (`pqcd devnet-serve`): one INFO or WARN line from a background task bounded to 90 s; it never delays the start. `VIPER_RELEASE_CHECK=off` turns it off; debug builds skip it.

### 0.26.1 — Linux binaries anyone can rebuild byte for byte (2026-12-17)

No consensus rule change and no change to the node's code: a node on v0.26.0 stays on the network.

- **Reproducible Linux binaries** (TASK-269, `docs/reproducible-builds.md`). `pqcd` and `viper-archival-sidecar` for Linux x86_64 are built in `docker/repro/Dockerfile`: Ubuntu 20.04 by digest, every system package at an exact version (`docker/repro/packages.txt`), Rust 1.92.0 checked by sha256, fixed paths, the tagged tree only (`git archive`). The release workflow runs `scripts/repro-build.sh`, the same script anyone runs: `scripts/repro-build.sh --ref v0.26.1 --compare v0.26.1` rebuilds both binaries and compares them with the published ones. First step of software transparency: next, the hash of each release on the chain.
- **The Linux binaries need glibc 2.31 instead of 2.35**: they now run on Ubuntu 20.04+, Debian 11+ and RHEL/Rocky/Alma 9. Before, they did not start on RHEL 9 (glibc 2.34), and the author's validators on Rocky 9 ran binaries built on their host instead of the published ones. `scripts/join-testnet.sh` and `scripts/install-desktop.sh` check the new minimum.

### 0.26.0 — one file for a result, its model and its data (2026-12-16)

No consensus rule change: a node on v0.25.0 stays on the network. Rules version 9 has been in force on `viper-testnet-7` since block 22 400.

- **Bundles** (ADR-096 part 3, `specs/evidence.md` "Bundles"). `pqcd evidence fetch --node <url> --attestation <id> --follow <depth> --out bundle.json` writes a `viper-evidence-bundle-v1`: the evidence of the attestation and the evidence of what it points at (its previous version, its link targets), then of what those point at, `depth` times. Each file is verified as it arrives, and the bundle before it is written.
- **`pqcd evidence verify` reads a bundle.** It verifies every file inside, then follows the pointers with no network: a `previous` must be the version before in the same line of versions, of the same account; evidence that nothing points at is refused. A pointer whose evidence is not in the file is reported as not followed and fails nothing. `--file` compares the document with the first evidence; `--json` gives the report of each file and the list of pointers. Three new checks: `bundle.format`, `bundle.member`, `bundle.pointer`.
- **The browser verifier reads a bundle** (`viper-evidence-wasm`, `docs/browser-verifier.md`): the same page, the same drop of a file, and the pointers followed below the verdict.
- Checked on `viper-testnet-7`: an attestation with two links, the second version of the object it derives from and the first version, fetched with `--follow` and verified from one file. That bundle is the fixture of `crates/viper-evidence/tests/bundle.rs`.
- A verifier older than this release refuses a bundle by its format name. Single evidence files (`viper-evidence-v1`, `-v2`) are unchanged.

### 0.25.0 — rules version 9: versions of an object and links between objects (2026-12-15)

**Consensus rule change.** Rules version 9 is scheduled on `viper-testnet-7` at block **22 400** (`UPGRADES.md`). Every validator must run v0.25.0 before that height; a node on an older release stops following the chain there.

- **Versions** (ADR-096 part 2, `specs/imprint.md`). `pqcd wallet attest ... --previous <attestation id>` publishes the next version of an object. The chain accepts it only from the same account, on a version that is active and has no next version yet: the versions of an object are one line, never a tree, and the id of the first version names the object. The record holds `origin`, `version`, `previous`; the record of the previous version gains `successor`.
- **Links.** `--link <relation>:<attestation id>` (up to 16) says what the object refers to: `derived_from`, `produced_by`, `trained_on`, `part_of`, `about`, `built_from`, or a number. The target must exist and not be revoked; it may belong to anyone. A model can name the data it was trained on and the code that built it, a certificate the object it is about.
- **Node API.** `GET /v1/attestations/<id>` adds `origin`, `version`, `previous`, `successor`, `head` (the last version of the object), `links`, `linked_by`, `expires_at_height`.
- **Evidence.** A record with versions or links is proved by a `viper-evidence-v2` file (`specs/evidence.md`): the same file with `relations` in the record, checked against the state root and against the transaction. The report shows them and warns when the attestation is not the last version of its object. Records without them are `viper-evidence-v1`, unchanged. A verifier older than this release refuses a v2 file by its name; **the browser verifier must be rebuilt**.
- State: the attestation leaf gains the chunks `VN`, `NX`, `LK` only when present, so every existing leaf keeps its hash. Gas: +2 for `previous`, +1 for each link. Before block 22 400 a transaction that carries either field is not executed (`OBJECT_RELATIONS_NOT_ACTIVE`), as when the payload decoder refused the unknown key.
- The test-only build feature is now `test-rules-v10`.
- A node of a public network refuses to start when its build cannot apply the compiled-in upgrade schedule, instead of running with no upgrades and refusing every block. CI now tests the schedule with the features of a release build too.

### 0.24.0 — the imprint: a folder or a large file anchored as one object, one part proved alone (2026-12-15)

No consensus rule changes.

- **The imprint: one fingerprint for any digital object** (ADR-096, `specs/imprint.md`, part 1). A file is a blob, a folder is a tree; either reduces to 48 bytes of SHA3-384, and one part of it is proved alone: a file of a folder however deep, or one chunk (1 MiB) of a large file. `pqcd imprint make <path>` prints the imprint, `pqcd wallet attest <keystore> --node <url> --object <path>` anchors it in an ordinary long-lived attestation (the `schema_id` says blob or tree), `pqcd imprint prove <path> --part <a/b> [--chunk <n>]` writes the proof of a part (`viper-object-proof-v1`), `pqcd evidence fetch ... --object-proof <proof.json>` puts it in the evidence file.
- **The offline verifier compares objects.** For an attestation that anchors an imprint, `pqcd evidence verify <file> --file <path>` takes a file or a folder and compares its imprint; with an object proof it takes the part, or the chunk when the proof ends at one. Two new checks, `object.proof` and `object.anchored` (`specs/evidence.md`, 44 and 45); the report has an `object` section. Evidence files without an object are verified exactly as before.
- **SDKs**: `viper_pqchain.imprint` (Python) and `Blob`, `Tree`, `followProof` (TypeScript) compute the same imprints and follow the same proofs; the test vectors of `specs/imprint.md` are checked in Rust, Python and TypeScript.
- **Browser verifier**: with an evidence file that carries an object proof, the page checks one file of an anchored folder, or one piece of a large file (`docs/browser-verifier.md`). The module must be rebuilt for this release.
- **Fix: a second signature that was never registered on a slow machine.** `pqcd wallet lt-key-add` (and the button of the interface) read the height of the chain before opening the keystore and deriving the SLH-DSA key; when that took longer than the activation margin, the key asked to activate at a height already passed and the transaction was never included. The margin now counts from the tip read just before the transaction is built.
- Designed, not in this release: versions of an object and links between objects (ADR-096 part 2, rules version 9).

### 0.23.0 — rules version 8: a transaction is checked again at execution; governance thresholds; an unknown network is not "verified" (2026-12-14)

**Consensus rule change.** Rules version 8 is scheduled on `viper-testnet-7` at block **21 000** (`UPGRADES.md`). Every validator must run v0.23.0 before that height; a node on an older release stops following there and says so.

- **The nonce is checked when a transaction is executed (G-08).** Up to version 7 it was checked only when a transaction entered a pool: a block from a dishonest proposer carrying a transaction already executed, with its valid signature, was executed again by every node. From version 8 such a block is invalid (`NONCE_MISMATCH`) and a proposer leaves the transaction out.
- **The sender never pays more than the fee it signed (G-12).** If the base fee rose after admission the execution charged the new cost. From version 8 a transaction whose cost exceeds the signed fee is not executed (`FEE_EXCEEDS_SIGNED`) and waits in the pool.
- **Governance thresholds (G-13).** A proposal passes with two thirds of the active validators in favour (before: two thirds voting and more yes than no), the voting window is 1 440 blocks (before: 5) and the effect waits 1 440 blocks after the tally (before: none). New proposal status `passed` (read API: `"passed"`).
- **A proof of a network the verifier does not know is not "verified".** `pqcd evidence verify` without `--genesis` on an unknown network printed `VERIFIED` under a warning, wrote `"verified": true` and exited 0. It now prints `NOT VERIFIED: signatures consistent, network not recognised`, writes `"verified": false` and exits non-zero. Give `--genesis <file>` to verify.
- **An evidence file older than the latest rules upgrade still verifies.** The verifier required the file to list every upgrade the build knows, so each newly scheduled upgrade would have turned every earlier evidence file of a known network into a failure (`network.known`). The file and the build must now agree on the upgrades both list; the ones the file lacks are taken from the build.
- The test-only feature `test-rules-v8` is now `test-rules-v9`.
- `CONTRIBUTING.md` says how an accepted pull request reaches `main` (imported with its author, not merged with the button).

### 0.22.1 — a request that stopped a node's networking; one transaction, one byte string; wallet files (2026-12-14)

No consensus rule changes; nodes on v0.22.0 keep working, and should be updated: the first item can be used against any node whose P2P port is reachable.

Found in a review of the whole tree on 2026-12-14. What that review found and is **not** fixed here is in `KNOWN-ISSUES.md`, rows G-08 to G-13.

- **A block request for the heights 0 to 2^64-1 stopped the node's networking.** `BlockFetchRequest::validate` counted the heights with `to - from + 1`; the release profile turns an overflow into a panic, and the panic ended the task that runs libp2p. The node went on answering HTTP with no gossip, votes or sync. The count saturates and the request is refused as too large.
- **The pool admits only the canonical bytes of a transaction.** The decoder reads fields by key, so the same signed transaction could arrive with its keys in another order or with an explicit zero tip: the same signature, another hash. A proposer that took such a variant into a block gave it a transaction hash no other node recomputes. `try_admit` now refuses bytes that are not `encode_tx` of what they decode to.
- **Wallet files.** `wallet create`, `import-mnemonic` and `import-seed` refuse to write over a file that exists (it was silently replaced). Keystores, `export-seed --output-file` and `archival-keygen --output-sk` are created owner-only from the first byte, also over a file that was already there with a wider mode. Recovery words pasted with a double space, a tab or a line break passed the check and gave another wallet: the seed is derived from the words as parsed.
- **`renew watch` survives the folder it watches.** A file name that is not text, a file that cannot be read yet or a round that fails no longer end the watch: the file is named and left, the round is tried again.
- **Verifier wording.** A report without external anchors said "the node anchors blocks in windows; ask for the evidence again later". No external anchoring is run on the public test network and the text now says so (CLI, JSON, browser verifier, printed-QR page).
- **Delivery.** The Helm chart's default image tag was the chart's `appVersion` without the `v` the published images carry, so an install with default values could not pull. The Linux release build uses `--locked`. `join-testnet.sh` no longer falls back by itself to unsigned network files from the repository branch when a release does not carry them (set `VIPER_ALLOW_UNSIGNED_NETWORK_FILES=1` to ask for it). SDK and service-unit metadata named GitHub organisations that are not this project's.
- **Documents.** `WHITEPAPER.md`, `ARCHITECTURE.md`, `specs/validator-staking.md`, `specs/genesis-spec.md` and `specs/consensus.md` gave the unbonding period, the validator count, the bond and the block time of earlier trees; `TASKS.md` listed shipped work as open.

### 0.22.0 — a guest validator in four commands; `pqcd wallet exit-validator` (2026-12-14)

No consensus rule changes; nodes on v0.21.0 keep working.

- **A guest validator in four commands** (TASK-265). `scripts/join-validator.sh` on the
  directory `scripts/join-testnet.sh` made: `request` makes the operator wallet, the key the
  node signs with and the four lines the network's operator needs (name, address, public key,
  PeerId), and switches the node's config to the validator role; `register` checks the node is
  at the tip and the bond has arrived, then registers; `status`; `leave`. New
  `pqcd wallet exit-validator <keystore> --node <url>`: until now a `ValidatorExit` had to be
  assembled by hand. `docs/validator-invitation.md` (Italian and English) says in plain words
  what an invited organisation is asked for, what happens when its machine is off (nothing to
  it; the network goes on with one of five missing, stops with two) and what one outside
  validator changes and does not (the author's four still make a block alone; with two outside
  validators no block exists without one of them). `docs/validator-onboarding.md` §8 said an
  exiting validator had to stay online for 120 blocks: under rules version 7 it is out of the
  set at once and the bond is released 201 602 blocks later. Rehearsed on a local network
  (`scripts/validators-join-rehearsal.py`, steps 4 and 7). **Not done**: no outside validator
  has joined `viper-testnet-7`; whom to invite is the author's decision.
- **Documentation re-read for someone arriving from outside.** `README.md` opens with "What
  you can do here, and how to try it" (check a proof, seal without a terminal, CLI and API, run
  a node, run a validator by invitation, a local network, security review), each row with its
  command or page; `TESTING.md` has "Try it yourself" in six steps; `scripts/README.md` says
  which scripts are for a visitor, which are rehearsals and which are repository checks;
  `docs/INDEX.md` lists the wallet quickstart and the invitation. External anchors (OpenTimestamps,
  RFC 3161) are described as optional and switched off on `viper-testnet-7` wherever a guide
  still presented them as a step. `docs/openapi.yaml` named release v0.15.0 and an example
  `chain_id_hex` of the previous network; `docs/operators/RUNBOOK.md` and `configs/README.md`
  had the quorum and the validator lifecycle of an older tree.

### 0.21.0 — a folder that seals and renews itself; `pqcd` for Windows and macOS; credentials a strict JSON-LD processor accepts (2026-12-14)

No consensus rule changes; nodes on v0.20.0 keep working.

- **`pqcd renew watch`: a folder that seals and renews itself** (TASK-264, `specs/renewal.md`).
  Round after round it seals the files that arrived or changed in a folder (one package, one
  attestation, a copy of the files in the archive), renews the newest package of every batch
  when the node's algorithm registry no longer lists as `active` an algorithm its attestation was
  signed with, or by calendar (`--renew-every`), checks offline every package it made and writes
  `report.json`: which package proves which files and what it rests on. `--once` for cron or a
  systemd timer. **Not done**: no date "provable until" (the registry gives a state, not a
  calendar); the history of a document is a chain of packages, not one RFC 4998 record.

- **`pqcd` for Windows (x86_64) and macOS (arm64) in the signed release** (TASK-263). The release
  workflow builds both with one recipe (`.github/workflows/desktop-build.yml`), installs each
  package with the installer a person would use and asks the installed program to answer; the
  packages go under the same signed `SHA256SUMS` as the Linux ones. `scripts/install-desktop.sh`
  now also serves macOS (an icon on the desktop); `scripts/install-desktop.ps1` is new and does
  the same on Windows (Start menu and desktop, no administrator rights). Both refuse a package
  whose checksum does not match and both take `--from` / `-From` for a mirror.
- **Fixed** (Windows): the node identity's salt file was written with a Unix file mode and `pqcd`
  did not build; the audit log and the cache of the EU trust lists pointed to Unix-only folders
  and now go under `%LOCALAPPDATA%\Viper` (or `viper`) when nothing else is said.
- **Not done**: no code-signing certificate of Microsoft or Apple (the Sigstore signature of the
  release is the proof of origin); making a wallet and sealing from the window are tried by hand
  on Linux only.

- **External anchors are off on `viper-testnet-7`** (2026-12-14). The public node no longer sends
  the digest of each window of blocks to OpenTimestamps and to an RFC 3161 authority: the network
  is presented on its own signatures. The 31 windows anchored until then stay in the evidence
  files that cover them; the code (ADR-081) is unchanged and remains off by default.

- **A credential exported by `pqcd export vc` is now accepted by a strict JSON-LD processor**
  (TASK-262). The attestation was named by `id`, which is `@id` under the W3C context: a bare hex
  string there is no IRI, and `jsonld` in safe mode refused the credential. The member is now
  `attestationId`. `pqcd export verify` accepts both shapes; a file exported before this must be
  exported again to pass a strict processor.
- **`tools/vc-interop/`**: an exported credential checked with software of other people only
  (`veraison/go-cose` and Go's `crypto/mldsa` for the signature, `@digitalbazaar/vc` and `jsonld`
  for the data model). `specs/exports.md` says what was run and what it does not show.

### 0.20.0 — headers for light clients; two commands in a row no longer take each other's place (2026-12-13)

No consensus rule changes; nodes on v0.18.1 and v0.19.0 keep working.

**The node hands out headers signed by the sync committee** (ADR-094, SPEC-LIGHT-CLIENT-001 §4, `KNOWN-ISSUES.md` D-06). Since v0.6.0 every validator signs the compact header of each block and every node verifies those signatures before it relays them; then they were dropped. Nothing gathered them, so nobody outside could use them.

- **Added**: `GET /v1/light-client/attestations/latest` and `GET /v1/light-client/attestations/{height}`: the compact header, the committee keys as the node reads them in its state, and one attestation with every signature the node verified for that header (its own included). Kept in memory for the last 128 heights; node runtime only.
- **Added** (`pqc-light-client`): `verify_attestation` and `verify_quorum` (header, committee and attestation checked together, with the reason of a refusal), `quorum_for`, `CommitteeMember`, `AttestationPool`.
- **Fixed** (specification): the quorum of a committee smaller than 16 was written `⌈2/3 × n⌉ + 1`, which is every member for four validators and 12 for 16, against the 11 the same document fixes. It is all members but the `f` a BFT set tolerates: 3 of 4, 11 of 16.
- **Not done**: a client that follows the validator set from one committee to the next. The keys in the answer are not proven; a client compares them with keys it trusts. The evidence file stays the complete offline proof.
- Tests: 6 new in `pqc-light-client` (signatures of four ML-DSA-65 members, every refusal, the pool); `hybrid_consensus` checks on a four-validator network that a validator serves a quorum of composite signatures and that the answer verifies with the library.

**A transaction answered as submitted and never in a block: cause found, closed** (TASK-257). Reproduced on `viper-testnet-7` on 2026-12-13: of 8 pairs of commands sent one right after the other from the same account, 4 lost the first transaction and 1 the second, all answered as submitted. The wallet signs with the nonce the node reports, which does not count a transaction still waiting for a block: the second command signed with the same nonce and, paying more, took the place of the first in the pool, or lost to it when the first was already in a block being built.

- **Added**: `tx_pending` in `GET /v1/accounts/{address}`: `true` while the node holds a transaction of the account under its current nonce.
- **Changed**: every `pqcd wallet` command that signs a transaction first waits while `tx_pending` is `true` (it says so; 90 s at most, then it stops with an error), and only then reads the nonce. With a node older than v0.20.0 nothing changes.
- Test: `list_api::an_account_says_when_one_of_its_transactions_waits_for_a_block`.

### 0.19.0 — verification in a browser; the interface makes the wallet at its first start; the wallet pays the fee the node asks (2026-12-13)

No consensus rule changes; nodes on v0.18.1 keep working.

**An evidence file verified in a browser, with nothing to install** (ADR-092, `docs/browser-verifier.md`, `KNOWN-ISSUES.md` R-25). Until now a recipient either installed `pqcd` or trusted the page of the printed QR, which says itself that it does not check the validators' signatures or the state proof.

- **Added**: crate `viper-evidence-wasm` (Apache-2.0): the offline verifier of `pqcd evidence verify` built for `wasm32-unknown-unknown` behind five C-style functions (`ve_alloc`, `ve_free`, `ve_doc_new`, `ve_doc_update`, `ve_verify`), without `wasm-bindgen`. The module has no imports: it is given nothing of the page and cannot open a connection. The randomness source the signature crates name is one that always fails. `scripts/build-verifier-wasm.sh` builds it and prints its SHA-256. Tests on a real evidence file of `viper-testnet-7` (block 16 614, rules version 7): the sealed document, another document, no document, one flipped digit of a signature, what is not an evidence file, the C interface.
- **Added**: `viper_evidence::DocumentCheck::Hashed` and `DocumentHasher`: a document given in pieces and fingerprinted under the four document hash functions at once, for a caller with the bytes and no file system.
- **Added**: the public page <https://agwswebconsulting.it/en/viper-pq-chain/verify/> (Italian: `/it/viper-pq-chain/verifica/`) runs the module: evidence file (or the attestation identifier, fetched from the public node), optionally the document, read 1 MiB at a time and never uploaded. The page of the printed QR that a node serves (`/v/<id>`) links to it for `viper-testnet-7`, with the identifier.

**`pqcd gui` makes the wallet at its first start, and has an installer with an icon** (ADR-093, amends ADR-087; `docs/gui.md`).

- **Added**: with no wallet on the computer and a person at the terminal, `pqcd gui` offers to make one in its own window before the page opens: a passphrase of at least 8 characters typed twice, the 24 words in a numbered grid, one word asked back, then the screen and its scroll-back are wiped. Nothing is saved before the word is given back. The words are never in the page (the rule of ADR-087 holds). Italian when the session's locale is Italian, English otherwise. `--no-setup` turns the offer off; without a terminal nothing is offered.
- **Added**: `scripts/install-desktop.sh`: for the current user, without root, downloads the release, verifies the Sigstore signature of `SHA256SUMS` and the tarball, installs `pqcd` under `~/.local/share/viper/` and adds the launcher "Viper — Sigilla e verifica" to the applications menu (and to the desktop folder when there is one). `--binary <path>` installs a `pqcd` built from source, `--uninstall` removes program and launchers and leaves `~/.viper` alone. It stops with the reason on a system the release binary does not run on.

**`pqcd wallet send` pays the fee the node asks.**

- **Fixed**: without `--fee`, `pqcd wallet send` offered a fixed 30 000 venom, several times the minimum (about 6 500 for an ML-DSA-65 transfer on `viper-testnet-7`), and a wallet holding less than 30 000 plus the amount could not send without naming a fee by hand. The default is now the fee the node's parameters give for that transaction (`/v1/fee-market`) plus the 15 % margin the other wallet commands already use, for every signature algorithm. `--fee` is unchanged. Found by the transaction campaign of 2026-12-12.

### 0.18.1 — rules version 7 in force; three node defects found by a transaction campaign; secrets kept off the terminal (2026-12-12)

**Rules version 7 is in force on `viper-testnet-7` from block 16 600** (2026-12-12 14:00:32 UTC; TASK-253 closed). Blocks up to 16 599 carry version 6, 16 600 onwards version 7; four validators of four were ready on both sides, the chain did not stop. A campaign of transactions ran across the height: 449 included in blocks 16 188–16 664, every kind the wallet offers, the refusals that must be refused, 60 transfers in a row before and 20 after. Fees differ by 1 venom at most between the two versions, inclusion takes 2 to 7 seconds in both. It found the three defects below; none is a consensus rule, a node of v0.18.0 and one of v0.18.1 build and accept the same blocks.

- **Fixed**: a node that never proposes a block refused every transaction signed with a V-C algorithm (ML-DSA-65 with ECDSA P-384, SLH-DSA) after the tenth it had admitted since its start: `VC_CAP_REACHED`, HTTP 429. The count of the per-block cap started again only where a block is assembled. On `viper-testnet-7` this closed the public API to hybrid-signed transactions from block 16 229 until the nodes were updated. The count starts again at every block a node stores (`Mempool::note_block`).
- **Fixed**: a transfer of more than the sender's balance was admitted to the mempool, the wallet printed "submitted successfully", no block ever took it, and for 30 blocks every other transaction of the account was refused with `REPLACEMENT_UNDERPRICED`. Admission checked the balance against the fee alone. It now refuses the transfer: HTTP 400 `BALANCE_INSUFFICIENT: balance … < amount … + fee …`.
- **Fixed**: `GET /v1/txs/{hash}` answered 404 `tx not found` for a transaction waiting in the node's pool. It still answers 404, because clients (the wallet among them) read a 2xx as "in a block", but the body now carries `status: "pending"`, `block_height: null` and the transaction's fields, with `error: "tx not in a block yet"`. `API.md` now lists the fields the node returns and says that `fee_venom` is the fee offered, not the fee charged.
- **Changed**: `pqcd wallet archival-keygen` without `--output-sk`, and `kem-init` / `libp2p-init` without `--node-config`, refuse to run when standard output is a terminal and show how to write the secret to a file; nothing is generated. To a pipe or a file they answer as before. With `--output-sk` the secret key is no longer repeated in the output (`sk_hex` is null), and with `--node-config` the salt is repeated only when the output is not a terminal.
- **Changed**: a passphrase prompt with no terminal attached ends with what to do (run from a terminal, or set `VIPER_PASSPHRASE` / `VIPER_NEW_PASSPHRASE`) instead of the bare "No such device or address".
- **Changed**: `pqcd wallet vault-create` prints "Vault creation submitted" instead of "Vault created successfully": at that point the transaction is in no block yet.
- **Open**: one `vault-create` of the campaign was answered as submitted and never included; sent again it was. Cause not established (TASK-257).

### 0.18.0 — the validation report of a DSS in renewal packages; key rotation commands pay their fee (2026-12-12)

**`pqcd renew scan --dss <url>`: the validation report of a DSS the user chooses, kept and anchored in the package** (ADR-091, `specs/renewal.md` "DSS validation reports", `KNOWN-ISSUES.md` R-22). Every file in which a signature was found is sent to the REST validation service of the DSS (the European Commission's Digital Signature Service, `esig/dss`) named with `--dss`; its answer is stored byte for byte under `<package>/dss/`, is a leaf of the batch like the trusted lists of `--eu-trust`, and the manifest records the address, the time, the policy and, per signature and time-stamp, the indication, sub-indication and level as the DSS states them. `verify` re-reads each report from the package, checks it is the anchored file and shows it as what that instance answered on that day, never as this program's judgement. No default address: without `--dss` nothing leaves the machine. `https`; plain `http` only to a loopback address unless `--dss-insecure-http`; no redirections; 120 s per file (`--dss-timeout`), 64 MiB per answer. Unreachable DSS, timeout, HTTP error, an answer that is not a report or is too large: recorded for that file as not validated, with the reason; encrypted PDFs and files over 256 MiB are not sent; the scan goes on, writes the package and exits with status 3 when a signed file has no report. No new dependency. Tests: `crates/pqcd/src/cli/renew/dss_tests.rs`, against a mock written from the answers of a real DSS 6.3 (`crates/pqcd/tests/fixtures/dss/`).
- **Fixed**: `pqcd renew scan --dss` sent an RFC 3161 time-stamp response (`.tsr`) as it is, which DSS 6.3 and 6.5.1 refuse with HTTP 500 ("A CMS file is expected"), so the file always ended `no-report`. The `TimeStampToken` taken out of the response (with `pqc_tsa::token::token_from_response`, as detection reads it, base64 and PEM included) is now sent in its place, with the stamped files as original documents; the stored report is still the answer byte for byte. A response in which nothing was granted is `not-sent` with the status. A bare token is sent as it is (ADR-091 amendment of 2026-12-12, `specs/renewal.md` "DSS validation reports").
- **Fixed**: a PDF document time-stamp (`/SubFilter /ETSI.RFC3161`) was checked with the zero padding of its `/Contents`, so a genuine one (pyHanko, PAdES-BASELINE-T) got the note "does not pass the RFC 3161 profile check: ... bytes after the end"; the token is now the DER element at the start of `/Contents` (found in the run against DSS 6.5.1, which read the same token).
- **Added**: the optional member `sent` of an object's `dss` entry in the manifest, `"time-stamp-token"` when the token of a response was sent instead of the file (absent: the file as it is; older manifests read unchanged); `scan` and `verify` print `[sent: the time-stamp token taken out of the response]` beside such a file.
- **Changed**: the lines `verify` prints for a DSS answer are built by one function, `dss::outcome_lines`, and tested (the `[sent: ...]` note, `report NOT REPRODUCED` for a changed report, a manifest that does not repeat its report); the output is unchanged except that a `NOT REPRODUCED` line now carries the `[sent: ...]` note too.
- **Added**: two real answers of DSS 6.5.1, the Commission's demonstration bundle (a pyHanko PAdES signature, a bare time-stamp token sent with the stamped file), in `crates/pqcd/tests/fixtures/dss/`, read by the tests: the reader takes 6.5.1 answers unchanged.
- **Changed**: `KNOWN-ISSUES.md` R-22 (c) states that detection finds a PDF signature by its bytes, without parsing the PDF, and so reports one in a file a PDF reader does not take as signed (a hand-made test PDF without cross-reference table or signature field, in which DSS 6.5.1 found no signature).

**`pqcd wallet rotate-consensus-key` and `rotate-peer-id` work with their defaults.** The default fee (5 000 venom) never paid for the default gas limit (200 000: a node asks 2 000 000 venom of execution fee), so both commands were refused with `INSUFFICIENT_FEE` unless `--fee` and `--gas-limit` were given. Defaults are now those of `register-validator`: fee 30 000, gas limit 200. Found by the rehearsal below.

**A consensus key rotation rehearsed under rules version 7 with hybrid signatures in force** (`scripts/key-rotation-rehearsal.py`, 2026-12-12, v0.17.0): two validators, both needed for every block; one rotates its ML-DSA-65 key with `--in-place` and is not restarted; the chain crosses the rotation height, the record carries the new key, blocks carry two composite signatures before and after (the classical half still comes from the seed staged before), the validator is restarted and signs again, a new node replays the chain from an empty disk to the same block and state root.

### 0.17.0 — rules version 7 at block 16 600: validator accountability; a validator restarted at a stopped height; the interface by keyboard (2026-12-12)

**Consensus-changing: rules version 7, validator accountability, on `viper-testnet-7` from block 16 600** (ADR-090, `specs/validator-accountability.md` §9, `UPGRADES.md`; TASK-253). Install v0.17.0 before block 16 600: a node on v0.16.0 stops at 16 599 and says why; nothing else to do. Rehearsed with the two binaries on 2026-12-12 (`scripts/upgrade-rehearsal.py`, which from version 7 registers the validator's classical key before version 6 of its base). Below the first block of version 7 a node of this code computes what 0.16.0 does (same transactions, same state root, same checkpoint bytes). It closes W-1 to W-5 of SPEC-ACCOUNTABILITY-001 §8 from that height:

- **W-1** Unbonding lasts 201 600 blocks (14 days of 6 s blocks, longer on an idle chain) and the evidence window is 201 600 blocks, so a bond stays slashable for as long as evidence can come. A released bond leaves the record; a slash takes only what the record holds and credits exactly that; evidence after the release slashes zero, is recorded as zero and still tombstones.
- **W-2** A rotated consensus key is kept with the heights it signed for (state category `0x14`); evidence is checked against the consensus key, and at composite heights the classical key, of its height.
- **W-3** The slash fraction is read from the slashing-verifier registry entry `0x01`.
- **W-4** A slash tombstones the validator's consensus and classical keys (digests in state category `0x15`); `ValidatorRegister`, `ConsensusKeyRotate` and `ValidatorRegisterClassicalKey` refuse them from any address (`CONSENSUS_KEY_TOMBSTONED`, `CLASSICAL_KEY_TOMBSTONED`); registration at a tombstoned address is refused even after it exited.
- **W-5** A Jailed validator may `ValidatorExit`: the rest of its bond is paid after unbonding; it never validates again.
- Correlation window 201 600 blocks (it was sized for 500 ms blocks).
- The build knows version 7 (`MAX_SUPPORTED_RULES_VERSION = 7`). The test-only rules version is now 8 (`test-rules-v8`).
- Tests: `crates/pqc-state/src/tests/accountability.rs` (each weakness under version 6, kept, and under version 7, closed; the double vote under a rotated key with real ML-DSA-65 signatures), a checkpoint test in `crates/pqc-consensus/src/storage/tests.rs`.

**A validator restarted at a stopped height needs no restart order** (TASK-254; node-local, no rules version). A validator that had signed at a height came back one round above its last vote. With two others that had not signed there, it was alone in its round and they were one prevote short in theirs: no timeout started and the chain stayed stopped with three of four validators running (halt rehearsal of 2026-12-10). Now it comes back in the round of its record, with every vote it signed at that height counted as its own (`Bft::resume`), and publishes them again, at the start and whenever the height does not move; the signing record (`bft-signed.json`) keeps them (`said`). A record of v0.16.0 is read as before and gives its last vote. Nothing is signed twice: the record still refuses anything but the same vote at a point already signed. Tests: `crates/pqc-consensus/src/bft/tests.rs` (one validator that signed and two that did not, restarted together; a validator a round ahead), `bft_driver.rs`.

**Graphical interface** (D-09). `pqcd gui` removes at start the temporary folders left by a run that was killed outright (each folder names its process; one without a name is removed after a day). The tabs follow the WAI-ARIA pattern: one stop of the Tab key, arrows, Home and End. `scripts/gui-a11y.js` runs axe-core on the page in a headless browser (WCAG 2.2 A and AA, light and dark, the three tabs): no violation.

**Trusted lists: three defects of the canonical form** (`crates/viper-trustlist/src/c14n.rs`; the first found by the fuzzing job of the CI, the other two reading the code after it).

- A processing instruction with the reserved target `xml` is refused. The parser refuses `<?xml` only when a space follows and takes `<?xml`, a tab or a line end, and a value as a processing instruction; the canonical form wrote it back with one space, an XML declaration inside an element. No list was accepted that should not have been: the output was not XML, and the digest of a signature could only fail on it.
- The name of an element ends at the white space of XML (space, tab, line feed, carriage return), not at the white space of Unicode. U+1680 is a name character in XML: an element renamed from `Name` to `Name` + U+1680 + anything had the canonical form of the original, and so kept a valid signature while the reader of the list no longer found the element under its name.
- Elements nested more than 256 deep are refused (`c14n::MAX_DEPTH`). The canonicalisation recurses once per level and the parser sets no limit: a file of nested start tags ended the process on a stack overflow.
- Tests in `c14n.rs`; the fuzzing corpus is seeded with the first case (`fuzz/seed-trustlist.sh`).

### 0.16.0 — lists, who signed, 384 bits by default, hybrid signatures, a graphical interface (2026-12-10)

**Consensus-changing: two rules versions (5 and 6, hybrid signatures, ADR-088), scheduled on `viper-testnet-7` at blocks 13 600 and 15 100.** Until the first of the two heights a node of this release builds and accepts exactly the blocks of 0.15.x — same transactions, same state roots, same signatures — and validators on both releases sign together; a node on 0.15.x stops one block before the first height. The heights for `viper-testnet-7` are added at release time (`UPGRADES.md`). Apart from that: new routes on the public API of a node, one of its answers changes (evidence on a node that hides token state); the rest is client side.

- **Hybrid signatures: ML-DSA-65 with ECDSA P-384** (ADR-088, `UPGRADES.md` "Hybrid signatures"; closes R-19 from the second height). BSI and ANSSI recommend ML-DSA only together with an established scheme; until now every vote was one ML-DSA-65 signature.
  - **Composite algorithm `0x0030`** (`ml-dsa-65-ecdsa-p384`) in `pqc-crypto`: `id-MLDSA65-ECDSA-P384-SHA512` of `draft-ietf-lamps-pq-composite-sigs` (prefix `CompositeAlgorithmSignatures2025`, label `COMPSIG-MLDSA65-ECDSA-P384-SHA512`), valid only if both halves verify. One deviation: the ECDSA part is fixed-width `r || s` with low `s`, not DER (one length, one encoding per signature). Public key 2 049 bytes, signature 3 405. Both keys come from the 32-byte seed a wallet or validator already has. The draft's own test vector is verified after re-encoding; vectors under `crates/pqc-crypto/tests/vectors/`. Dependencies `p384` and `ecdsa` were in the tree.
  - **Rules version 5**: the algorithm enters the registry of the state; an account may hold a composite key and sign with it; new transaction `ValidatorRegisterClassicalKey` (`0x0406`) by which a validator registers its P-384 key with a proof of both keys. State categories `0x12` (classical keys) and `0x13` (first hybrid height), empty and without effect on the state root before.
  - **Rules version 6**: every proposal, prevote, precommit, commit signature and light-client attestation is the composite; an ML-DSA-65 signature alone is not a vote and finalizes nothing. Equivocation evidence is judged by the rules of its height, and reaches a key the validator replaced. A validator without a registered key stays in the set but cannot sign; candidates without one are not activated, jailed ones cannot unjail, new consensus keys must be ML-DSA-65.
  - **The node refuses loudly, and keeps following.** A validator without a key on chain (or whose keystore does not derive it) logs `HYBRID CONSENSUS: this validator CANNOT SIGN` at every height of version 6 and reports `hybrid.refusing_to_sign` in `GET /v1/status`; before the height it warns. It signs again as soon as the key is registered, without a restart.
  - **Operators**: `pqcd wallet register-classical-key <operator-keystore> --node <url>` derives the key from the keystore and registers it (no new secret); `pqcd wallet hybrid-status --node <url>` lists every validator, ready or not, and exits 1 without a quorum of ready ones. `GET /v1/status` carries `hybrid` (per-validator readiness, `quorum_ready`, what this node can sign); `GET /v1/validators/{address}` carries `classical_pk_hex`; `GET /v1/blocks/{height}` carries `rules_version` and `commit_signatures` (who signed, with which algorithm).
  - **Accounts**: `pqcd wallet create --alg ml-dsa-65-ecdsa-p384` (an account whose every transaction is hybrid) and `pqcd wallet hybrid-key-add <keystore> --node <url>` (a composite key next to the ML-DSA-65 one; `wallet send` and `wallet attest --short-hash` then sign with it). `wallet send` gains `--fee`. `GET /v1/accounts/{address}` carries the public key of each entry of `key_list`. **ML-DSA-only transactions stay valid** under every version: refusing them would lock existing accounts out, and a forged user signature reaches one account where a forged vote reaches the chain. The default of `wallet create` stays ML-DSA-65 until the heights have passed. The long-lived profile is unchanged (ML-DSA with SLH-DSA).
  - **Evidence files** of a state under version 5 or later carry the classical keys with the proof that they are all of them; `pqcd evidence verify` checks commit signatures of version 6 as composites and refuses a file without the keys. Files about earlier blocks are byte-identical and verify as before. `viper-evidence` knows the heights of a public network from `KNOWN_NETWORKS`, to be extended with the schedule.
  - **Not hybrid, by decision or by nature**: transactions of accounts that did not add a composite key; blocks finalized before the second height; a node's network identity (ML-DSA-65); checkpoints and archival signatures (SLH-DSA).
  - Tests: `crates/pqcd/tests/hybrid_consensus.rs` (four validators across both heights, with everybody ready and with one validator that registers late; a composite account key; a restart; a late joiner; a node without the schedule; ML-DSA votes refused), `byzantine_collusion.rs` (two of seven signing twice across both heights), `crates/pqc-consensus/src/commit/hybrid_tests.rs`, `crates/pqc-state/src/tests/hybrid.rs`, `crates/pqc-state/tests/evidence_cross.rs`, a fuzz target (`fuzz_composite_sig`). Rehearsal with the v0.15.0 binary and this one on a private network of four validators, passed on 2026-12-10 (ADR-088 "Rehearsal"): `scripts/hybrid-rehearsal.py`.
  - The test-only rules version is now 7 (`test-rules-v7`).

- **Lists on the read API** (ADR-085, `API.md`, `docs/openapi.yaml`; closes D-07). Four routes that were specified and not served:
  - `GET /v1/txs`: finalized transactions, most recent first; filters `sender`, `height`, `msg_type`, `status=finalized`.
  - `GET /v1/attestations`: attestation records by `anchor_height` descending; filters `subject`, `attestation_type`, `attester`, `status` (`active` or `revoked`, as of the tip).
  - `GET /v1/anchors/{anchor_id}` and `GET /v1/governance/parameters`.
  - **Pagination**: `?limit=` (default 50, at most 100) and `?cursor=`; the answer carries `next_cursor` (null at the end) and the heights the index covers. A cursor is opaque (`c1-…`): a position in an append-only list, so items are never repeated or skipped across pages while blocks arrive. `offset` and any parameter a route does not know are a 400. A page of a filtered list can be short or empty before the list ends: follow the cursor until it is null.
  - **The index** is a set of append-only files under `<data_dir>/list-index/`, written as blocks are committed; nothing of it is consensus state. A node started on an existing chain catches up by itself when it is at most 50 000 blocks behind; beyond that the lists answer `503 LIST_INDEX_UNAVAILABLE` until `pqcd lists reindex <node.json>` has run (with the node stopped). `GET /v1/status` says what the index covers (`lists`).
  - **A node that hides token state hides it everywhere.** With `api.expose_token_state` off (validators and bootnodes of the public network), the lists leave out what the single-record routes already refuse, and `GET /v1/evidence/{attestation_id}` now answers `403 TOKEN_STATE_HIDDEN`: an evidence file carries the transaction, with its fee and nonce, which the flag exists to hide. Ask a node that serves the public API (the RPC role). **This changes an answer that was 200 before on those nodes.**
  - SDKs: `listTransactions` / `list_transactions`, `listAttestations` / `list_attestations`, the iterators that follow the cursor, `getProofAnchor` / `get_proof_anchor`, `getGovernanceParameters` / `get_governance_parameters` (`sdk/CHANGELOG.md`).
- **`pqcd renew scan --eu-trust`: who signed, according to the EU trusted lists** (ADR-086, `specs/renewal.md` "EU trusted lists"; closes part (a) of R-22). Until now a renewal recorded that a signature matches the certificate inside the file, and nothing about whose certificate it is.
  - New crate **`viper-trustlist`** (Apache-2.0, no network code): ETSI TS 119 612 lists parsed and their enveloped XML signatures verified (exclusive canonicalisation written here; RSA PKCS#1 v1.5, RSASSA-PSS, ECDSA P-256/P-384, with SHA-256/384/512), the pointers of the list of the lists followed to the national lists with the signer certificates each pointer names, the path from a signer certificate to a listed service, the status of that service at a given time from its history, OCSP (RFC 6960) and CRL answers checked against the issuer.
  - `pqcd renew scan --eu-trust [--offline] [--trust-cache <dir>] [--lotl-cert <pem>] [--lotl-url <url>]` fetches the lists (cached, 6 h), and for each signature writes a class with its reason: `eu-trusted-qualified`, `eu-trusted`, `revocation-unchecked`, `revoked`, `service-not-approved`, `certificate-not-valid-at-time`, `chain-not-trusted`, `signature-invalid`, `not-checked`. The time a signature is judged at is that of its signature time-stamp when it has one, else the signer's claimed time, else the time of the check; the manifest says which.
  - **The lists and the revocation answers used are in the package** (`trust/`, members of the batch, so under the attestation with everything else). `pqcd renew verify` computes every class again from them with no network and fails if it is not the class the manifest records; `--lotl-cert` there replaces the pinned signers.
  - **Trust anchor.** The certificates that sign the list of the lists are pinned in the binary (six, as the list announced them on 2026-12-09). A list signed by a certificate that is not pinned is accepted only if the previous list in the cache, itself verified, announced it. This is trust on first use of what the European Commission publishes at `ec.europa.eu`; `--lotl-cert` is the way to pin something checked by other means (the Official Journal publishes the digests).
  - **What it is not**: the validation report of a qualified validation service (eIDAS art. 32–33), a judgement on the signature policy or on the signer's mandate, or a check of anything but CMS/PAdES/XAdES signer certificates. Stated in `specs/renewal.md` and in R-22, of which part (b) (PAdES/XAdES long-term profiles) stays open.
  - **Run against the real lists on 2026-12-09** (`crates/pqcd/tests/renew_trust_network.rs`, ignored by default because it needs the network): the list of the lists number 399 and all 31 national lists it points to were fetched and their signatures verified (RSA PKCS#1 v1.5 for most, RSASSA-PSS for DE, ECDSA P-256 for HU and SI); a signer outside the lists came out `chain-not-trusted`. Everything else is tested offline on generated lists, certificates, OCSP answers and CRLs (`crates/viper-trustlist/tests/fixtures/generate.py`).
  - New dependencies: `roxmltree` (MIT/Apache-2.0); the rest (`x509-cert`, `rsa`, `p256`, `p384`, `sha1`, `sha2`) was in the tree. `cargo deny check` passes.
- **`pqcd gui`: a graphical interface on this computer** (ADR-087, `docs/gui.md`; closes D-09 with the limits listed there). The product was usable from a terminal only.
  - `pqcd gui [<keystore>] [--node <url>] [--faucet <url>] [--port <n>] [--no-open] [--max-upload-mib <n>] [--wait-secs <n>] [--base-url <url>] [--genesis <genesis.json>] [--evidence-dir <dir>]` serves one page on `127.0.0.1` (a free port unless `--port`), prints its address and opens the browser. There is no option to listen elsewhere.
  - **Seal**: choose one or several files; the program computes the SHA3-384 on this machine, shows the cost and the balance, asks the passphrase, submits, waits for the block and offers the evidence file, the stamped PDF and the QR (SVG, PNG). Several files are one batch with one evidence file each. **Verify**: a file with its evidence file, with the identifier of the seal or the address of a QR, or alone when the evidence was kept on this machine; the verdict says what is proven and what is not. **Renew**: a folder of signed documents is scanned (optionally against the EU trusted lists), each signature described in plain words, and the folder sealed. A status line shows network, node, wallet, balance, test coins and whether the second signature is switched on (a button does both).
  - **It is the commands' code.** The handlers call the functions of `wallet attest` (long-lived profile), `lt-key-add`, `wallet faucet`, `batch`, `evidence fetch`/`verify`, `print stamp`/`qr`/`check`, `renew scan`/`anchor`, which were split into "read the command line and print" and "do it and return" where they were not. `attest` is now "build and price" then "sign and submit", so the page can ask before signing. For the commands: `pqcd wallet attest` and `pqcd renew anchor` ask for the passphrase after the node was reached and the cost computed, no longer before.
  - **Who may talk to it.** `Host` must be the loopback address and port (DNS rebinding); `Origin` and `Sec-Fetch-Site`, when sent, must be this origin (CSRF); every route but the page needs the token of the run as `Authorization: Bearer`. The token is 256 random bits, compared in constant time, printed in the fragment of the address (`/#t=…`, never sent in a request) and kept by the page in `sessionStorage`. No cookie: cookies are not kept apart by port.
  - **Keys and passphrase** stay in the process: the passphrase is sent once over loopback in the body of the request that signs, held in zeroized memory, never logged or echoed. No key or mnemonic is in any answer, which is why creating a wallet stays `pqcd wallet create`.
  - **Uploads** are written to a private temporary directory as they arrive, limited to 512 MiB by default (413 beyond), hashed from disk, removed when the program stops. A copy of each evidence file is kept under `~/.viper/evidence`.
  - The page: one document, script and style inline and named by hash in the content security policy, `no-store`, no external resource, Italian and English from `Accept-Language` with a switch, icons as inline SVG.
  - Tests: `crates/pqcd/src/cli/gui/tests.rs` and `crates/pqcd/tests/gui_e2e.rs` (the binary against an in-process node: seal, evidence accepted by `pqcd evidence verify`, stamped PDF, QR, a changed file refused, a batch, a renewal, the passphrase in no answer and no output). New direct dependency of `pqcd`: `http-body-util` (already in the tree).
- **The long-lived profile is the default of every attest path** (R-20). `pqcd wallet attest` is the command (`attest-lt` stays as its older name): a fingerprint of 384 bits or more and two signatures. The 32-byte `attestation_create` is written only by `pqcd wallet attest --short-hash`, which prints why it is not for evidence meant to last decades. The SDKs gain the encoders of both payloads and the bytes a co-signature covers; the short one refuses to run without `accept_256_bit_hash=True` / `accept256BitHash: true`. Existing short attestations stay valid everywhere. **Open, and it needs a consensus change:** `proof_anchor` hashes are 32 bytes by rule (R-20).
- **Colluding validators under the two-phase agreement** (R-08). New test file `crates/pqcd/tests/byzantine_collusion.rs` (feature `attack-modes`, as `malicious_node.rs`), under rules versions 3 and 4 in the same run: two of seven that propose two blocks per round and sign for everything (one chain, it goes on, every honest node holds the proof, the proof submitted removes both); two of four doing the same (no split over the node's gossip); two of four that stop voting (the chain stops and nothing else); two proposers of seven that stay silent or propose an old block again (rounds are lost, blocks are not). New test conditions in the agreement loop, compiled only with the feature: `Equivocate`, `Abstain`, `SilentProposer`, `ReplayProposer`.
- **Documents**: the version and network statements that still said v0.10.0 or an earlier network (`AGENTS.md`, `ROADMAP.md`, `ARCHITECTURE.md`, `WHITEPAPER.md`, `docs/openapi.yaml`, image tags in the operator documents); `KNOWN-ISSUES.md` checked again on 2026-12-09, G-02 closed with the memory figures of the running network.

### 0.15.0 — a QR on printed documents (2026-12-08)

Compatible with 0.14.x: no consensus rule changes, no new transaction type, blocks and state roots byte-identical. One new route on the public API of a node; the rest is client side.

- **`pqcd print`** (ADR-084, `specs/print-qr.md`, `docs/print-qr.md`). A chain proves bytes, not paper; for paper printed from a file, the sheet can carry a QR that points at the attestation of its digital original. The QR is a reference, never a proof (an ML-DSA-65 signature alone does not fit in a QR symbol): the proof stays the evidence file.
  - **The reference**: `<base>/v/<attestation id>?d=<document digest, base64url>[&a=<alg>][&p=<batch path, base64url>]`. One host per network (`https://pqchain.agwswebconsulting.it` for `viper-testnet-7`). For a document of a batch the inclusion path rides in the QR (49 bytes a step), because a node does not store batch proofs. 170 characters for one document: QR version 9 at level M, 53 modules, 0.41 mm a module at 25 mm; a batch of four, 304 characters, version 13.
  - `pqcd print stamp <original.pdf> --evidence <file.evidence.json> --out <printable.pdf> [--all-pages | --page <n>] [--corner <c>] [--size-mm <n>] [--margin-mm <n>] [--ecc m|q] [--no-text] [--base-url <url>]`: verifies the evidence, hashes the PDF and **refuses** a PDF the evidence does not cover; then appends the stamp as a PDF incremental update, so **the first bytes of the output are the original, byte for byte** (a signature inside it still covers what it covered). The symbol is drawn as filled rectangles, never an image, with a few lines of text beside it. Rotated pages, crop boxes, offset media boxes and user units are honoured; existing content is wrapped, not changed. An original without a readable cross-reference table gets an update with a complete one. Encrypted PDFs are refused.
  - `pqcd print qr --evidence <file | package> [--document <index | digest>] [--file <document>] --out <file.svg | file.png>`: the same symbol as an image, for documents that are not PDFs.
  - `pqcd print check <address> [--file <digital copy>] [--api <url>] [--evidence <file>] [--genesis <genesis.json>]`: reads the address of a QR, gets the evidence of the attestation, verifies it offline exactly as `pqcd evidence verify` does (with the path of the QR as batch proof), checks that the digest belongs to the attestation and compares a file. Verdict lines, `VERDICT: OK` or `VERDICT: FAIL`, exit code 0 or 1. Evidence of another network than the one of the host is refused.
  - Only attestations that name their hash function (long-lived, or a batch) can be printed; a plain `attestation_create` is refused.
- **`GET /v/{attestation_id}`** on the node: the page a QR opens. One self-contained HTML document (no external script, font or image; no cookie), Italian or English by `Accept-Language` with a switch, under `Content-Security-Policy: default-src 'none'; script-src 'sha256-…'; style-src 'sha256-…'; connect-src 'self'; …` (no `unsafe-inline`). It fetches `/v1/evidence/{id}` from its own origin and shows whether the digest of the QR belongs to the attestation (or to its batch, by the path), block and time, attester, status, signature count, the Bitcoin block of each OpenTimestamps proof and the time of each RFC 3161 time-stamp, a link to the evidence file and the commands that verify it. A file the reader chooses is hashed **in the browser, never uploaded**, and compared. The page compares hashes and **verifies no signature**: it says so, in both languages, and sends the reader to `pqcd` for the proof. 404 and 400 are pages too. SHA-3 in the page is a Keccak of its own, tested against FIPS 202 and against Node's SHA-3 (`tools/print-qr/test-verify-js.mjs`, 710 checks).
- **Deployment:** a reverse proxy or ingress that routes by path must send the prefix **`/v/`** to the node, beside `/v1/`, without rewriting the body or adding a policy. Chart 0.19.0 (`appVersion` 0.15.0): the README says so; no template changes.
- **What it does not prove** (`KNOWN-ISSUES.md` R-24): that a sheet is not a photocopy; that the text on a sheet is the text of the original; anything about paper that was never digital; who the attester is. The green result of the page is the word of the node that serves it.
- New dependencies of `pqcd`: `qrcodegen` (MIT, no dependency) and `lopdf` without default features (MIT); `rqrr` in tests only, as an independent decoder. `cargo deny check` passes with the licences already allowed. PNG is written by hand.
- `crates/viper-evidence` (test builder only): a transaction can be given an explicit fingerprint.
- **Run on `viper-testnet-7`, 2026-12-08.** (a) The signed PDF of the 0.13.0 renewal package (attestation `8cd2a563…14e3`, batch of four): stamped (version 13 symbol, 4 322 bytes appended, prefix identical); the page rendered at 300 dpi with MuPDF and the symbol read with ZXing gave back the reference character for character; `pqcd print check` of that address against the public API: `VERDICT: OK` with the original (40 evidence checks, three Bitcoin anchors and one RFC 3161 time-stamp), `VERDICT: FAIL` with a copy with one bit changed. (b) A four-page PDF made with another library (portrait, rotated 90 and 270 degrees, shifted crop box), attested alone in block 10936 (`22b55207…796f`): stamped on every page (version 9), every page rendered and read, the stamp upright in the bottom right corner of each as displayed; check OK with the original, FAIL with the stamped file itself, which is another file. (c) SVG and PNG symbols read by the same decoder. (d) The page in Chromium with the policy enforced, in front of the public API: batch and single document, the original recognised and the changed copy refused, wrong digest, batch without path, no digest; no console error, no cookie, two requests (the page and the evidence). Not done: a scan of a physical print.

### 0.14.0 — exports to standard formats (2026-12-08)

Compatible with 0.13.x: no consensus rule changes, no new transaction type, blocks and state roots byte-identical. Client side only.

- **`pqcd export`** (ADR-083, `specs/exports.md`). What an evidence file establishes, written in three formats other systems read, each verified offline by `pqcd export verify`. An export never replaces the evidence file: it carries it or covers it. Each claims only the conformance its bytes have.
  - `pqcd export ers <evidence.json> --file <document> --out <file.ers> [--tsa <url>]`: an **RFC 4998 evidence record** (DER) with one RFC 3161 time-stamp taken at export (default authority DigiCert) over a hash tree whose data objects are the document and its evidence file. Conforming, and plain about it: the time is the time of the export and the authority's signature is classical; the post-quantum proof is the evidence file the record covers. The time-stamps a window of blocks already has cannot be expressed as an RFC 4998 hash tree (three hash functions, tagged and positional nodes); the specification shows why.
  - `pqcd export vc ... --wallet <keystore>`: a **W3C verifiable credential** (Data Model 2.0) secured with COSE (`application/vc+cose`, W3C *Securing Verifiable Credentials using JOSE and COSE*), signed with the attester's ML-DSA key (RFC 9964). The subject states the SHA-256 and the on-chain fingerprint of the document, the attestation, network, block and external anchors; the evidence file is embedded. No Data Integrity proof: no standard ML-DSA cryptosuite exists.
  - `pqcd export scitt ... --wallet <keystore>`: an **IETF SCITT signed statement** (RFC 9943, payload as RFC 9995 hash envelope), same key. **No receipt**: the chain is not a transparency service with a COSE signing key and a registered verifiable data structure (RFC 9942), so none is written and none is claimed. The evidence file rides in an unprotected private-use parameter.
  - A renewal package instead of an evidence file exports every document of it into a directory, with an index; for `ers`, one request to the authority covers the whole package. `pqcd export verify <dir> --package <package>` checks them all.
  - `pqcd export verify <file> [--file <document>] [--evidence <evidence.json>] [--json]` needs no node. It tells the formats apart by their bytes, verifies the signature or the time-stamp, requires the signing key to be the key that signed the attestation, rebuilds every claim from the evidence and compares, and verifies the evidence. A failure names its check (`cose.signature`, `vc.claims`, `ers.tree`, ...).
  - Refused at export: a wallet that does not hold the attester's key, a revoked key, a revoked attestation, a document that is not the one attested, a batch without its proof.
- `crates/viper-export` (new, Apache-2.0, on the verification path): the three encoders and verifiers, deterministic CBOR, COSE_Sign1 with ML-DSA, key thumbprints (RFC 9679, RFC 7638).
- `crates/pqc-tsa`: new `ers` module (feature `verify`): RFC 4998 hash trees, strict DER encoding and decoding of `EvidenceRecord`, verification of a record with one `ArchiveTimeStamp`.
- `crates/viper-evidence`: the test builder of evidence files is available to other crates behind the `testing` feature.
- No new dependency.
- Interoperability: a record exported from the public testnet is accepted by Bouncy Castle 1.87 (`ERSEvidenceRecord`: same bytes re-encoded, token verified, same root, data group present, other file and tampered record refused); the ML-DSA-65 example of RFC 9964 verifies with this code. Credentials and statements were not checked with third-party software.
- Run on `viper-testnet-7` on 2026-12-08 on the renewal package of 0.13.0 (attestation `8cd2a5631032bd74199926bb66d431a77bc8e05ad35ee36281261889c98014e3`, block 10517): four records (6 166 bytes each, DigiCert time-stamp of 16:19:21Z), four credentials (about 272 kB), four statements (about 204 kB); 12 of 12 verified offline.
- Limits, in `KNOWN-ISSUES.md` R-23.

### 0.13.0 — post-quantum renewal of existing archives (2026-12-08)

Compatible with 0.12.x: no consensus rule changes, no new transaction type, blocks and state roots byte-identical. Client side only.

- **`pqcd renew`** (ADR-082, `specs/renewal.md`). One command on a folder of documents signed and time-stamped with classical cryptography, and a package (`viper-renewal-v1`) that proves with ML-DSA + SLH-DSA that those exact bytes, signatures included, existed at the time of a block.
  - `pqcd renew scan <dir|file>... --out <package> [--copy]` touches no network. It fingerprints every file (SHA3-384 and SHA-256), builds a batch over the bytes as stored, and describes the classical protection it finds: CMS `SignedData` (`.p7m`, `.p7s`, CAdES; DER, BER, PEM or base64), the signatures and document time-stamps of a PDF (through `/ByteRange` and `/Contents`), RFC 3161 responses and tokens, OpenTimestamps proofs, XML signatures (XMLDSig, XAdES). For each signature: algorithm, family, whether a quantum computer breaks it, the signer certificate (subject, issuer, serial, validity, key), the time the signer claims, embedded signature time-stamps. Detached signatures, tokens and proofs are objects of their own, linked to the file they are about.
  - Each signature gets one of three outcomes of a check against the certificate carried in the same file: `verified` (RSA PKCS#1 v1.5 from 2048 bits, ECDSA P-256/P-384, SHA-256/384/512), `failed`, or `not-checked` with the reason (SHA-1, RSASSA-PSS, EdDSA, DSA, XML signatures, a missing document). Nothing is called valid that was not checked, and `verified` says nothing about the certificate itself.
  - `pqcd renew anchor <package> --wallet <keystore> --node <url>` anchors the batch with one long-lived attestation, waits for its block, and writes one evidence file per document under `<package>/evidence/`. Run again it continues where it stopped (`anchor-state.json`); on an anchored package it needs no wallet and replaces the evidence files when the node has external anchors to add.
  - `pqcd renew verify <package> [--file <path>]... [--root <dir>] [--genesis ...] [--bitcoin-header ...] [--tsa-cert ...] [--json]` needs no node. It recomputes every fingerprint, verifies every evidence file, detects the protections again in the bytes just proven, and prints per file: the block, the external anchors, what the bytes carry, and one sentence, for example “the bytes of this file, including its RSA signature by CN=… dated … by the signer's own clock, existed no later than … (block … of viper-testnet-7), proven with ML-DSA-65 + SLH-DSA-SHAKE-192s, independent of RSA.” A changed file fails by name (`CHANGED`, with both fingerprints); the command exits non-zero.
  - **Chain of renewals.** `pqcd renew scan <package> --out <new>` renews a package: its documents, its manifest and its evidence files become objects of generation `n+1` (it refuses if the earlier package does not verify that day). The verifier follows the generations back and states the oldest block. This is how a package is carried past the day ML-DSA and SLH-DSA themselves age.
- `crates/pqc-tsa`: new `cms` module (feature `verify`) that describes any CMS `SignedData` and checks its signatures against the carried certificate; the DER reader has a BER mode used only there. The time-stamp verifier is unchanged and still DER only. `testing` gains a document signer and a signed-PDF builder.
- `pqcd wallet attest-lt` is unchanged for users; its submission is now a function `renew anchor` shares.
- No new dependency.
- Run on `viper-testnet-7` on 2026-12-08 with a PDF and a `.p7m` signed with OpenSSL (RSA 2048) and a time-stamp from DigiCert's public authority: attestation `8cd2a5631032bd74199926bb66d431a77bc8e05ad35ee36281261889c98014e3` in block 10517, four evidence files, verified offline; one byte changed in the PDF fails by name. The package renewed as generation 2: attestation `c379a87ef00cbaf60b7d30b3defb79b277af7bc909b7d793c86f3014010c62a4`, block 10519.
- Limits, in `KNOWN-ISSUES.md` R-22: this is not a signature validation service (no trust lists, no revocation), signatures are found without a PDF or XML parser, files over 256 MiB are renewed but not inspected, at most 2^20 files per package.

- **Fix.** The evidence builder took the block hashes of the anchored window
  from the in-memory tail of the chain only, so on a node that had restarted
  the `anchors` section was left out for every window older than the last
  checkpoint (seen on viper-testnet-7: all 17 windows anchored, none in the
  files served). Hashes now come from disk when the tail does not hold them,
  and the hashes of a window, final once it is closed, are kept in memory
  (64 windows at most) so an evidence request does not read a whole window
  of blocks under the state lock each time.

### 0.12.2 — windows never anchored come first (2026-12-08)

- **Fix.** A window anchored without one of its services (an authority that
  keeps refusing) stays due for a day so the missing service can be tried
  again. Those partial windows, newest first, filled every slot of every pass
  and the older windows waited for the day to run out (seen on
  viper-testnet-7 with FreeTSA refusing). Windows never anchored now go first;
  partial ones take the slots that are left.

### 0.12.1 — anchors read old blocks from disk (2026-12-08)

- **Fix.** A node that had restarted holds in memory only the blocks above its
  last checkpoint, and the anchoring task took block hashes from that memory
  only: every window older than the tail was skipped without a word, and since
  the newest due windows were always the ones tried, nothing was ever anchored
  (seen on viper-testnet-7 right after the 0.12.0 upgrade). Hashes now come from
  the in-memory tail when it has them and from the chain store on disk
  otherwise; the live node reads them in chunks of 50 heights so the state lock
  is never held for a whole window. `pqcd anchor run` reads the same way. A
  window the node really does not hold is now logged at `info`, not `debug`.

### 0.12.0 — block windows anchored outside the chain (2026-12-08)

Compatible with 0.11.x: no consensus rule changes, same schedule, blocks and state roots byte-identical. Off by default.

- **External anchors** (ADR-081, `specs/evidence.md` "External anchors"). A node with `"anchors": {"enabled": true}` in its configuration commits one digest per window of `window_blocks` blocks (default 600) to the Bitcoin chain through the public OpenTimestamps calendars and to RFC 3161 time-stamping authorities, and keeps the proofs in `<data_dir>/anchors/` (one JSON file per window). Pending OpenTimestamps proofs are completed by themselves when Bitcoin confirms. A failing service is a log line and `pqchain_anchor_failures_total{kind}`; consensus, block building and the API never wait on it.
- **The evidence file carries them**: optional `anchors` section (window bounds, Merkle path from the block of the transaction to the window root, the proofs). The format is still `viper-evidence-v1`; a 0.11 verifier ignores the section. The report has an "external anchors" section and five more checks (`anchors.window`, `anchors.ots`, `anchors.bitcoin_header`, `anchors.tsa`, `anchors.tsa_trust`); the long-range limit in "what this does not establish" now says what the anchors of the file bound, or that there are none.
- `pqcd evidence verify` gains `--bitcoin-header <hex|file>` (the 80-byte header of the Bitcoin block a proof ends in: Merkle root and proof of work are checked, its place in the Bitcoin chain is not) and `--tsa-cert <file>` (a certificate you trust for time-stamps; at least one must lead to it). Still no network.
- `pqcd anchor run <node.json> [--max <n>]` anchors by hand on a **stopped** node; `pqcd anchor upgrade <node.json>` and `pqcd anchor status <node.json> [--json]` work beside a running one.
- `GET /v1/status` has an `anchors` object (`enabled`, `window_blocks`, `windows`, `last_window`, `ots_pending`, `ots_complete`, `tsa_tokens`, `last_run_unix`, `last_error`). `/v1/metrics` has `pqchain_anchor_*`.
- `crates/viper-evidence`: the window tree (`anchor`), the OpenTimestamps format (`ots`, written here: parse, replay, merge, serialize), and time-stamp verification through `pqc-tsa` behind the default feature `tsa`. `crates/pqc-tsa`: offline verification of RFC 3161 tokens (feature `verify`).
- Limits, in `KNOWN-ISSUES.md` R-21: RSASSA-PSS tokens are refused, no revocation check, a pending proof proves nothing yet, a complete one must be compared with the Bitcoin block by the reader.

**Operators.** Nothing changes unless `anchors.enabled` is set. Turn it on on a full node rather than on a validator: it makes outbound requests to the calendars and authorities listed in `anchors` (defaults in `docs/operators/RUNBOOK.md`), and the network policy must allow them. `<data_dir>/anchors/` is **not** derived data: an anchor cannot be made again with its original date. Back it up.

### 0.11.0 — evidence anyone can verify offline (2026-12-08)

Compatible with 0.10.x: no consensus rule changes, same schedule, blocks and state roots byte-identical.

- **`GET /v1/evidence/{attestation_id}` returns an evidence file** (`viper-evidence-v1`, ADR-080, `specs/evidence.md`): the transaction, its block with the validators' signatures, every change of the validator set since genesis, and the attester's account and the attestation record proven against the state root of the tip. Whoever holds the file and knows the genesis checks it with no node.
- `pqcd evidence fetch --node <url> --attestation <id> [--batch-proof <proof.json>] --out <file>` fetches it, puts the batch proof in, and verifies before writing. `pqcd evidence verify <file> [--file <document> | --fingerprint <hex>] [--genesis <genesis.json>] [--json]` uses no network: it names every check it ran, and on a failure the one that failed, with a non-zero exit. `pqcd batch verify --node` now says that it rests on that node's word and prints the two commands.
- `crates/viper-evidence` (Apache-2.0): the verifier, with no storage, state or network code. It knows `viper-testnet-7` by its fork digest; for any other network give `--genesis`, or the report says the anchor was compared with nothing.
- State witnesses: a record, or all records of a kind, proven against a block's state root (`StateStore::state_leaf_witness`, `state_category_witness`). `state_root()` is unchanged; two golden roots computed with the previous code pin it.
- The node keeps a history of validator-set changes in `<data_dir>/evidence-index/` (plain files; an older binary ignores the directory, so going back to 0.10.x needs nothing). `GET /v1/status` has an `evidence` object that says whether the node can serve evidence and, if not, why.
- The route shares the per-IP limit of `POST /v1/txs` (`rate_limit`). `pqcd api-serve` does not have it.
- What a file does not prove is in `specs/evidence.md` ("Trust limits") and in every report: the genesis must be known from elsewhere; a quorum of keys of a past validator set could sign another history; the status is as of the block the file was made at; `viper-testnet-7` has one operator.

**Operators.** A node whose chain is past block 1 000 starts as before, logs once that its evidence index is incomplete, and answers 503 on `/v1/evidence/*`; everything else is unaffected. For each node that should serve evidence, one at a time: stop it, run `pqcd evidence reindex <node.json>` as the node's user (it replays the stored blocks from genesis and prints `REINDEX_OK`), start it, and check `curl <api>/v1/status | jq .evidence`. A node that does not hold the blocks from height 1 (bootstrapped from a snapshot, or pruned) cannot reindex: it serves evidence only after a new sync from genesis on an empty data directory with no snapshot source. The directory is derived data and need not be backed up.

### 0.10.1 — `viper-testnet-7` speaks only ML-DSA-65 between nodes (2026-12-07)

Compatible with 0.10.0: no consensus rule changes, same schedule. **A node older than 0.10.0 can no longer connect to `viper-testnet-7`.**

- On 2026-12-07 every node of the operator moved to `libp2p.identity: ml-dsa-65-only` (ADR-079, the four steps). The seed's PeerId changed: `boot1` is `/p2p/QmVYcGh2ynnpyUAAdzpbVQaCGAXah9CtwpvSfS9fN3o6tn`. `genesis/viper-testnet-7/full.json`, the README and the operators' documents have it.
- `join-testnet.sh` run again on a node that already has its `node.json` takes the seed list and the identity from the network template (nothing else), so re-running it is how a node of 0.9.x or 0.10.0 gets back on the network. It prints both PeerIds of the node.
- The network files in the release (`viper-testnet-7-full.json`) carry the new seed; v0.10.0's still had the old one.

### 0.10.0 — nodes can prove themselves with a post-quantum key (2026-12-04)

Compatible with 0.9.x as long as no node changes identity: no consensus rule changes, same schedule, and the default is the identity a node already has.

- **`libp2p.identity`: `ed25519` (default), `ml-dsa-65`, `ml-dsa-65-only` (ADR-079).** The last two elliptic-curve signatures of the peer-to-peer layer — the Ed25519 identity a PeerId is derived from, and the P-256 key of the certificate that carries it — can be replaced by ML-DSA-65. A node on `ml-dsa-65` still talks to peers with the old identity; on `ml-dsa-65-only` it refuses them and offers no key exchange but X25519MLKEM768. The PeerId changes with the identity, and **a node older than 0.10.0 cannot connect to one that has changed**: ADR-079 has the order in which a network moves.
- `pqcd peer-id --node-config <node.json>` prints both PeerIds of a node without putting its salt on a command line; `pqcd peer-id <node_id> --salt <hex> --alg ml-dsa-65` is the explicit form. Both are also in the log at startup.
- A node on an ML-DSA-65 identity with no salt in its configuration makes one at the first start (`<data_dir>/libp2p-identity.salt`, owner-only) and keeps it, so its PeerId survives restarts.
- `vendor/libp2p-identity` and `vendor/libp2p-tls`: the two libp2p crates with ML-DSA-65 added (KNOWN-ISSUES V-08).
- `serde_json` 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650: a crafted JSON could overflow the stack of whoever parses it, the node's API included).
- **The documents gave the seed address of `viper-testnet-4`.** `README.md`, `docs/validator-onboarding.md`, `docs/openapi.yaml` and the operators' runbook had an old PeerId for `boot1`: a node configured from them could not connect. `genesis/README.md` and the published `full.json` were right.

### 0.9.1 — three small repairs after the move to rules version 4 (2026-12-04)

Compatible with 0.9.0: no consensus rule changes, same schedule. `viper-testnet-7` moved to rules version 4 at block 4 000 on 2026-12-04, without a pause.

- **Faucet: an IPv6 client counts as its whole /64** in the cooldown. The limit was per address, and one host can use any of the 2^64 addresses of its network, so it did not limit IPv6 clients at all. IPv4 is unchanged. Only the faucet service has to be updated.
- **The light-client attestation of a checkpoint block is published and recognised.** A block that triggers a trusted checkpoint leaves the in-memory chain as soon as it is committed; the attestation code looked for it only there, so no validator attested block 4 000 of `viper-testnet-7` (one warning per node, no effect on consensus). Both sides now read it through the store.
- **Helm chart: the audit log goes to the data volume** (`VIPER_AUDIT_LOG_DIR=/var/lib/pqchain/data/audit`, unless `extraEnv` sets it). The default directory is not writable in the pod, so the nodes deployed by the chart wrote no audit log.

### 0.9.0 — rules version 4: admission of validators; `viper-testnet-7` moves to it at block 4 000

**Every node has to run 0.9.0 before block 4 000.** A node left on 0.8.x follows the chain to block 3 999 and stops with "install a newer pqcd".

- **Rules version 4 (ADR-078).** Up to version 3 a `ValidatorRegister` with any bond above zero made a validator that was active, and counted in the quorum, from the next block: the candidate queue and the epoch-boundary activation of the specification applied only to a full set of 24, which no network ever had. On a network with a faucet that let anybody raise the quorum with validators that never vote — two of them stop a network of four. From version 4 a registration needs a self-bond of at least **1 000 000 000 000 venom** (`VALIDATOR_BOND_TOO_LOW` otherwise) and makes the validator a **candidate**; candidates become active at heights that are multiples of 60, in registration order under the churn limit, by a rule that the proposer and every node replaying the block apply alike. Validators already active are not touched.
- **The activation of candidates was not mirrored by replay**: a node that imported a block would not have activated the candidate the proposer activated. It never showed because nobody was ever a candidate. Version 4 activates through one function called from both paths.
- `viper-testnet-7` has **four validators on four machines** since block 2 689 (the cluster's, and three nodes outside it that also reach each other directly). All four are run by the network's operator. The start-up banner of the node says so instead of "one validator".
- `scripts/validators-join-rehearsal.py` runs under version 4: bond from the faucet account, activation at the activation heights.
- The test-only rules version is now 5 (`test-rules-v5`).
- TypeScript SDK (repository, not yet on npm): the trailing slashes of `baseUrl` are removed without a regular expression that took quadratic time on a long run of slashes (CodeQL `js/polynomial-redos`).
- **CI: a change that touches only Markdown documents no longer builds or tests the code** (`scripts/ci-code-changed.sh`); links and licences are still checked. A push to `main` no longer cancels the run of the push before it.
- `docs/wallet-quickstart.md` says how to put `pqcd` on the `PATH`; it and `genesis/README.md` say four validators, one operator.

### 0.8.1 — four faults found on `viper-testnet-7` in its first hours with rules version 3 and a second validator (2026-12-03)

Compatible with 0.8.0: no consensus rule changes, same schedule. Validators should install it before the network takes a third validator.

`viper-testnet-7` crossed block 2 400 (rules version 2) and block 2 500 (rules version 3) on 2026-12-02, and took its second validator — a node outside the cluster, reaching the network through the sentry — at block 2 512. The chain then stopped for 24 minutes at block 2 513 and was restarted by hand. What that showed:

- **A validator locked on a block sends again the prevotes it is locked on.** A validator that sees a quorum of prevotes for a block votes for nothing else afterwards and proposes that block again; the others prevote it only if they saw the same quorum. When those prevotes did not reach them and the round was past — here: the new validator's votes were not leaving its node, and it was restarted — nothing carried them any more: one validator held to its block, the other could not know why, and no later round could close. A validator now keeps the signed prevotes behind its lock (in memory, and in `bft-lock-prevotes.bin` next to the signing record, so that a restart does not lose them) and publishes them again every 65 s while the height stays open past the round of the lock. Test: two validators, one not heard in round 0 and then restarted — without the change the height never closes.
- **A node hangs up on a peer whose gossip subscriptions never arrived.** gossipsub announces its subscriptions once per peer. The new validator went on receiving proposals and votes from the sentry while believing the sentry subscribed to nothing: every vote it published failed with `NoPeersSubscribedToTopic`, across restarts, until its node had stayed off for 40 s. The cause of the lost announcement is not established (a quick restart alone does not reproduce it). A node that has been connected to a peer for 20 s without learning any subscription now closes the connection and dials again after 30 s.
- **Before rules version 3, a node that holds no active validator's key does not build blocks.** A full node switched to the validator role ahead of its registration built a chain of its own from the next block and stopped following the network; the other nodes refused its blocks. From version 3 the two-phase agreement already kept such a node silent.
- **A transaction no block takes for 30 blocks leaves every node's pool.** A transfer to the sender is admitted to the pool and refused at execution: the proposer dropped it, every other node kept it for good, and that account could no longer send through them at the same fee. `pqcd wallet send` now refuses a transfer to its own address and an amount of zero.

Operating note: with two or three validators every one of them is needed. Before stopping a validator of such a network for more than a moment, expect the chain to wait for it.

### 0.8.0 — `viper-testnet-7` moves to rules version 2 at block 2 400 and to rules version 3 (two-phase agreement) at block 2 500

**Every node has to run 0.8.0 before block 2 400.** A node left on 0.6.x or 0.7.x expects rules version 2 at block 12 000: it refuses block 2 400 and stops there until it is upgraded (same data directory, no resync).

- **The schedule of `viper-testnet-7` changes** (`UPGRADES.md`, `BUILTIN_SCHEDULES`): rules version 2 — block time in nanoseconds, strictly increasing (ADR-076) — at block **2 400** instead of 12 000, and rules version 3 — agreement in two voting phases with rounds (ADR-077) — at block **2 500**. The network was at block 1 500, a week from 12 000 at its idle pace; no block had been built at either height. From block 2 500 the network can take validators that run as nodes of their own.

- **A node with an empty disk starts in seconds when there is no snapshot to wait for.** It asked the first bootstrap peer only and waited the whole retry schedule — 93 s — when that peer was down or was starting on an empty disk too (a new network, every validator started together). Now it asks every bootstrap peer in turn, a failed dial is reported to it, a peer that has no checkpoint says so at once (also while it is itself starting cold), and a peer is given up after three failed dials 3 s apart: about 11 s with every peer down, 5 s with every peer cold. A peer that is connected and silent is still waited for as before.
- **Round window (rules version 3).** A vote or a proposal for a round no honest validator can be in yet — a round starts no sooner than the precommit timeouts of the rounds before it, counted from the tip's timestamp, with 30 s of slack — is ignored: not relayed, not kept. A validator can no longer fill the network and the tables of the others with signed messages for rounds nobody is in.
- **Evidence of a double vote (rules version 3).** A node that receives two different votes of one validator for the same height, round and step writes the pair to `<data_dir>/equivocation-evidence/<height>-<round>-<step>-<validator>.cbor`, logs `EQUIVOCATION_DETECTED`, and relays the second vote once so that every node holds the pair. `pqcd wallet submit-evidence <keystore> --evidence <file> --node <url>` puts it on the chain (`SubmitEquivocationEvidence`, the transaction that existed already): 5% of the bond, the validator removed for good. A vote said again is not a second vote.
- **`pqcd ceremony --validator-nodes-dir DIR --validator-address HOST[:PORT] …`**: one `node.json` per validator — the network's genesis, that validator's signing seed and no other, identity salts of its own, the other validators as bootstrap peers — for validators that run as nodes of their own, which rules version 3 requires. With these flags every `node.json` of the ceremony turns distributed signing on. Files are created with mode 0600.
- **`pqcd wallet register-validator` works with its defaults.** The default gas limit was 1 000 000 for a transaction that uses 20: the fee a node asked for was over 10 000 000 venom — more than a faucet request gives — and the default fee did not pay it, so the command needed both `--fee` and `--gas-limit` to succeed. Defaults are now 200 gas and 30 000 venom.
- **Rehearsed before scheduling** (`scripts/validators-join-rehearsal.py`, `UPGRADES.md`): a network laid out like the public one — a validator, a sentry, a full node, a faucet — enters rules version 3 with its one validator; three operators then get coins from the faucet, start a node that reaches the network through the sentry only, and register. Each becomes active, every validator builds blocks in its turn, the chain goes on with one of the four down (the first validator too), and every node ends on the same state root.
- Tests: four validators where one votes twice — the evidence file, the transaction, the validator out of the set, the other three going on; evidence from really signed votes accepted by the state transition with the real verifier; the ceremony's per-validator files (own seed only, same genesis, dialable peers, loadable by the node), also started as four processes on loopback.

### 0.7.0 — rules version 3: agreement in two voting phases (ADR-077); not scheduled on a public network (2026-12-02)

Compatible with 0.6.x on `viper-testnet-7`: the schedule of that network is unchanged, and below a version 3 height nothing behaves differently.

- **Two-phase agreement with rounds.** `pqc_consensus::bft` is Tendermint's Algorithm 1 as a pure state machine (propose → prevote → precommit, lock, rounds); `pqcd::devnet::bft_driver` runs it in the node from the height at which a network activates rules version 3. Four validators finalise with three: one can be down or faulty and the chain goes on, and stays one chain. Until now a network of several validators finalised in one phase at round 0, stopped when the proposer of the turn was down, and its validators could be made to sign two blocks at one height.
- **Rules version 3**, checked by every node at import: a block's commit signatures are precommits of **one round**, and `BlockHeader.proposer` is the proposer of that round or of an earlier one of the height. Versions 1 and 2 accepted precommits of mixed rounds and did not look at the proposer.
- **A validator executes a block before voting for it**: a proposal that does not produce the state root it claims gets a nil prevote.
- **Proposal message**: `SignedProposal`, `MessageType::Proposal` (`0x06`) on the consensus-vote topic, sent only from a version 3 height. Prevotes travel too (they were dropped before).
- **Never signing twice**: `(height, round, step, block)` and the lock go to `bft-signed.json` in the data directory before every signature; a validator restarted mid-height re-enters one round above, still locked.
- **A validator that comes back behind a stopped chain catches up and the chain restarts.** Two validators of four down, one back: it needed one stale-tip threshold per missed block (minutes), and then the three sat on the same tip forever, because the votes the other two had cast were gossiped before it arrived. Now a vote for a height well past the tip starts a batch catch-up at once, stale-tip recovery asks for a batch (this part also helps a network on the earlier rules), and a validator whose height does not move for 5 s says again its proposal and votes of the current round.
- **A node that imports a block drops the transactions it settles from its mempool.** It did so only for blocks it had built: on a node that follows the chain an included transaction stayed in the mempool until it expired.
- The test-only rules version is now 4 (`test-rules-v4`).
- Tests: `bft` (15, among them agreement under 400 random hostile schedules and restart with a lock), `bft_driver` (signing record, pace, proposer turn), and with real nodes `four_validators_agree_in_two_phases`, `the_chain_goes_on_without_one_of_four_validators_and_takes_it_back`, `a_validator_back_behind_a_stopped_chain_catches_up_and_restarts_it`, `four_validators_in_two_phases_beat_slowly_and_a_transaction_wakes_them`.

### 0.6.1 — `snow` 0.10.3 (RUSTSEC-2026-0626); same rules and schedule as 0.6.0 (2026-12-01)

- **`snow` 0.10.0 → 0.10.3.** RUSTSEC-2026-0626, published the day 0.6.0 was tagged: the Noise handshake's error rollback did not restore the cipher state (unauthenticated denial of service). `snow` comes in through `libp2p-noise`; the node's transports are QUIC and TCP/TLS 1.3 and do not negotiate Noise, but the released binaries should not carry a known advisory. 0.6.0 is superseded: run 0.6.1.

### 0.6.0 — the first rule change at a block height: `viper-testnet-7` moves to rules version 2 at block 12 000

Compatible with 0.5.x up to block 11 999. **Every node has to run 0.6.0 before block 12 000**; a node left on 0.5.x stops at 11 999 and says "install a newer pqcd". Nothing is reset.

- **Rules version 2: block time as specified (ADR-076).** `BlockHeader.timestamp` is Unix nanoseconds and strictly greater than the parent's. The specification always said so; nodes wrote Unix seconds and checked nothing, so a block could be dated anywhere and governance's `activate_at_timestamp_ns` could never fire. A proposer whose clock is behind the parent writes one nanosecond past it; a block that breaks the rule is not imported and gets no precommit; from version 2 a validator also withholds its precommit from a proposal dated more than 10 s ahead of its clock (its own caution, not a validity rule).
- **Read API**: `timestamp` on a block stays Unix seconds, before and after the boundary; `timestamp_ns` (a string) is new.
- **Light-client attestations are relayed only after their signatures verify.** The last frame type that travelled on its shape alone: the node finds the recent block the attestation names, derives the sync committee of that header and checks every signature. Forged on the tip: refused, and the forwarding peer loses score. Closes the residue of R-14 noted in 0.5.0.
- The test-only rules version is now 3 (`test-rules-v3`); `upgrade_boundary` runs on every build and checks the real rule on both sides of the boundary.

### Docs

- SDK 0.4.0 is on npm (`@v1p3r4llbl4ck/sdk`) and PyPI (`viper-pqchain`) since 2026-12-01: the READMEs install from the registries, the example account is the `viper-testnet-7` faucet, KNOWN-ISSUES V-05 closed.

### 0.5.1 — a node that joins late reaches the tip; compatible with 0.5.0 on `viper-testnet-7` (2026-12-01)

The first release on a network that is not reset: nodes upgrade in place, no rule changes, nothing in `UPGRADES.md`.

- **A node one block behind stayed one block behind.** A node learns it is behind from a gossiped block ahead of its tip and fetches the heights in between; that block itself was dropped, so the node imported up to its parent and waited for the next block to hear about it. Six seconds on a busy chain, a whole heartbeat (60 s on `viper-testnet-7`) on an idle one: a transaction was visible on an outside node one block late. Found by the acceptance run of the launch, from a clean machine outside the cluster. The block is now parked in the orphan cache when its commit signatures verify and linked as soon as its parent arrives. Older than the heartbeat; the heartbeat made it visible.
- Tests: `a_node_that_joins_late_reaches_the_tip`; the relay test uses one bare peer per forged frame and proves each path through the node before it relies on it (it failed on loaded CI runners for reasons of its own).

### 0.5.0 — not wire-compatible with 0.4.x, ships with the `viper-testnet-7` genesis (2026-12-01)

- **Rules change at a block height, not with a new genesis.** A network has an upgrade schedule (`pqc_types::upgrade`): version 1 from block 0, then each later version from its activation height. A block states the rules it was built under in `header_version`, which until now was written and never checked: assembly stamps the version in force, import and proposal voting refuse a block whose version is not the one the schedule gives for its height, and a node that meets a version it does not know stops there and tells the operator to upgrade. The schedule of a public network is compiled in and mirrored in the new [`UPGRADES.md`](UPGRADES.md); a test fails when the two differ. Private networks use `devnet.upgrades`. `GET /v1/status` reports `rules_version` and `next_upgrade`. `tests/upgrade_boundary.rs` runs a producer across a boundary, a late joiner that replays the chain from block 1 through it, and a node without the schedule that stops at it.
- **Byte fields are CBOR byte strings; a block always fits in a gossip frame.** Found by the local launch rehearsal: a block carrying one long-lived attestation did not reach the other nodes by gossip (`gossipsub publish: MessageTooLarge`); they fetched it one block later. On `viper-testnet-6` this hides behind the 6 s block time; with several validators the proposal would not have reached the others at all. Two causes, both fixed. (1) The gossip frame, the block record and the block-fetch / snapshot responses wrote every `Vec<u8>` as a CBOR array of integers, about 1.9 bytes per byte: they are byte strings now (`pqc_types::cbor_bytes`, strict on decode). An empty block with one ML-DSA-65 commit signature goes from about 7.2 KB to about 3.7 KB, on the wire and on disk; a block with a long-lived attestation from over 64 KB to 24 KB. (2) The frame limit was libp2p's default 64 KiB and blocks had no byte limit: the limit is 1 MiB (`MAX_GOSSIP_FRAME_BYTES`) and a proposer puts at most 256 KiB of transactions in a block (`MAX_BLOCK_TX_BYTES`, its own limit, not a consensus rule). A block-fetch response stops at 8 MiB and the peer asks again. Not readable by 0.4.x, neither on the wire nor on disk: ships with the new genesis.
- **Idle heartbeat instead of empty blocks (`devnet.idle_block_interval_ms`).** Off by default. When set, a proposer with an empty mempool builds a block only when the tip is that old; a waiting transaction is still built on the next `block_time_ms` tick. At 6 s blocks an idle network writes 14 400 blocks a day; with a 60 s heartbeat, 1 440. It is not a consensus rule (no node checks how far apart blocks are), so it needs no rule upgrade. The stall detector's threshold moves above the heartbeat, `GET /v1/status` reports `block_time_ms` and `idle_block_interval_ms`, and `pqcd wallet lt-key-add` reads them: on a heartbeat network its default activation margin is 3 blocks instead of 10 and a tip up to one heartbeat older is not treated as stale. What it costs: everything counted in blocks (key activation, epochs, unbonding, voting periods) takes longer in wall-clock time while the network is idle. Proven with three validators that each sign with their own key: about one block per heartbeat while idle, and a transaction handed to one validator is in a block well before the next heartbeat, whoever proposes it. `scripts/health-check.sh` takes `IDLE_BLOCK_INTERVAL_S`. `pqcd ceremony --idle-block-interval-ms M` writes it into every role's node.json and refuses a value below the block time.
- **Document batches: many documents under one long-lived attestation.** A long-lived attestation is about 20 kB of signatures per document, kept by every node. `pqcd batch build` builds a SHA3-384 Merkle tree over the documents' fingerprints (`pqc_types::batch`, distinct leaf and branch domains, odd nodes carried up, never duplicated) and writes one inclusion proof per document; `pqcd wallet attest-lt --batch` anchors the 48-byte root as the fingerprint of one ordinary `attestation_create_lt` with a dedicated `schema_id`, then names the attestation in every proof; `pqcd batch verify` checks a document against its proof and against the chain. No consensus rule changes: a thousand documents cost the chain what one does. Format, limits and test vector in [`specs/document-batch.md`](specs/document-batch.md).
- **Gossip carries no classical signature (R-14).** The Ed25519 envelope signature of GossipSub is removed, not replaced: frames have no author, no sequence number and no signature (`MessageAuthenticity::Anonymous`, `ValidationMode::Anonymous`). Every block, vote, transaction and attestation already carries its own post-quantum signature. Zero bytes added per message.
- **Nothing is forwarded before it has been looked at.** GossipSub runs with `validate_messages`: a frame that does not decode, is on the wrong topic or carries a payload that does not parse stops at the first honest node and costs its sender peer score. New in `pqc-p2p`: `GossipVerdict`, `GossipValidation`, `SwarmHandle::report_gossip_validation`.
- **A forged signature is not relayed, not even once.** The verdict on a block, a consensus vote or a transaction is given after the post-quantum signature inside the frame has been checked against chain state, not on its shape alone. A transaction whose signature does not verify, a vote not signed by the validator it names, a block with a missing, repeated or invalid commit signature: refused at the first honest node, and the peer that forwarded it loses score. What a node cannot judge from where it stands (a block far ahead of its tip, a nonce or fee that does not fit its state, a vote from an address outside the set it knows) is dropped without a penalty. A node no longer relays a transaction its own mempool refuses. Table in `specs/p2p-libp2p.md` §5.1.
- **Message id is a SHAKE-256 digest** (`VIPER-GOSSIP-MSGID-V1`). It was a keyless 64-bit SipHash: a peer could craft a frame colliding with a block or vote and have the real one dropped as a duplicate.
- **`libp2p.validator_peer_ids` binds on the forwarding peer**, not on a publisher: list the peers the node takes transactions from (its sentries, or the other validators).

- **`pqcd ceremony` no longer writes the first validator's consensus seed into its `node.json`.** The seed already ships as the `viper-validator-1-consensus` Secret, which the chart mounts and `pqcd` reads through `VIPER_CONSENSUS_SEED_FILE` (0.4.2): one copy of the key instead of two. A validator beyond the first has no Secret of its own yet and keeps its seed in the validator's `node.json`. On `viper-testnet-6` the same field was removed from the running validator's configuration on 2026-11-30.

### 0.4.3 — stable ML-DSA, a validator without a key refuses to start; compatible with 0.4.2 on `viper-testnet-6` (2026-11-30)

A patch release: same wire format, same state, same genesis.

- **`ml-dsa` 0.1.0-rc.8 → 0.1.2**, the first stable line of the RustCrypto implementation (`signature` 3.0.0). Same keys from the same seed, same signatures accepted: the ACVP vectors and the replay-equivalence test pass unchanged, a 0.4.3 node verified the whole history of `viper-testnet-6` from genesis, and a transfer signed by 0.4.3 was included by the network while it ran 0.4.2.
- **A node with the validator role and no consensus seed refuses to start.** Until 0.4.2 it started, assembled blocks without a commit signature and wrote them to its store, which then refused to open at the next start.

### 0.4.2 — libp2p 0.57.1, consensus seed from a file; compatible with 0.4.1 on `viper-testnet-6` (2026-11-30)

A patch release: same wire format, same state, same genesis. Checked before the release: a 0.4.2 node joined the live network through the public seed (still on libp2p 0.56), synced from genesis and relayed a transfer that the validator included.

- **libp2p 0.56.0 → 0.57.1.** Closes `KNOWN-ISSUES.md` R-15, R-16 and R-17: `hickory-*` 0.26.4, `libp2p-gossipsub` 0.50.1, `yamux` 0.14.1 only, `curve25519-dalek` 5.1.0 on the libp2p path. Nineteen accepted advisories leave `deny.toml`.
- **The two vendored libp2p patches are gone** (V-02). libp2p-tls 0.7 / libp2p-quic 0.14 offer X25519MLKEM768 first by themselves. `hybrid_kem_enabled` in a node config is still accepted and no longer changes anything: the hybrid group is always offered, classical X25519 stays as the fallback.
- **`VIPER_CONSENSUS_SEED_FILE`.** A validator can take its consensus seed from a file of its own (32 bytes, hex) instead of `devnet.validators[].commit_seed_hex` in `node.json`. The Helm chart already set the variable and mounted the Secret; the node did not read it. The seed must derive the public key of a validator of the config, otherwise the node refuses to start.
- **Images on `debian:13-slim`, without `curl`** (closes R-11 and R-12): no GnuTLS in the image, zlib 1.3.1. The container health probe is unchanged in what it checks (`/v1/status` answers 200) and no longer needs `curl`. If you ran `curl` inside the container, run it from the host.
- `pqcd`: the "unknown command" message lists `fork-digest`.
- Docs: public documents aligned with 0.4.1 (release numbers, test counts, R-07 closed, review dates). R-06: the test network host synchronises over NTS.

### Docs

- Security: `libz-sys` 1.1.28 → 1.1.33 (RUSTSEC-2026-0418, build script leaked environment variables into the build directory; build time only) and `event-listener` 5.4.1 → 5.4.2 (RUSTSEC-2026-0221, unsound).

- Docs: full consistency pass against viper-testnet-4 (GENESIS, RUNBOOK, openapi, SDK READMEs, docker/deploy READMEs, chart notes); `/v1/peers` documented; retired standalone status page `site/` removed; internal task ids dropped from newcomer docs.

### 0.4.1 — SDKs that work, wallet and API fixes; compatible with 0.4.0 on `viper-testnet-6` (2026-11-30)

A patch release: same wire format, same state, same genesis. A v0.4.0 node keeps working next to v0.4.1 nodes; updating is replacing the binary or the image tag.

- **SDKs 0.4.0**: the TypeScript and Python clients are realigned with the v0.4.0 API and tested against `viper-testnet-6`. 0.3.0 could not talk to the network at all (the Python client was refused with HTTP 403 by the CDN in front of the public API; both parsed responses of a retired network). Details in `sdk/CHANGELOG.md`.
- **Node**: `GET /v1/blocks/latest` is served by `pqcd devnet-serve`; it was documented but answered 400 on a running node.
- **Fixed**: the archival overlay built its epoch submissions with the hex text of the chain id instead of the chain id, so a node holding an archival key would have had them refused (`CHAIN_ID_MISMATCH`). No archival signer is registered on `viper-testnet-6`, so nothing was affected there.
- **Wallet**: `pqcd wallet lt-key-add` refuses a node whose last block is more than 120 s old. Such a node is behind the chain, and the activation height counted from it would be in the past: the transaction was accepted and then dropped without a word. If the activation height passes before the transaction is in a block, the command now says so and exits with an error.
- **API docs** (`docs/openapi.yaml`): `fork_digest` in `/v1/status`, `fee_params` in `/v1/fee-market`, `long_term` in `/v1/attestations/{id}`, `peer_id_hex` in validators, and the real item shape of `/v1/accounts/{address}/attestations`.

### 0.4.0 — signatures are checked where they were assumed, a digest per chain, long-lived attestations; `viper-testnet-6` (2026-11-30)

Three defects found by reading the code against its own specification on 2026-11-29, fixed here, and the long-lived attestation profile of ADR-074. Every one of them changes what a node accepts: the release lands with a new network, `viper-testnet-6`.

- **Security: signatures inside state transitions were not verified.** `SubmitEquivocationEvidence` and `ArchivalRecordSubmit` carry signatures of their own (two votes; a set of SLH-DSA signatures). `pqc-state` verified them only when built with its `pq-verifier` feature, and no build enabled it: every released binary checked them with a verifier that accepted anything. On a network with `token_economics` on (`viper-testnet-5`, v0.3.0) any funded account could submit made-up equivocation evidence and have a validator tombstoned. `pqcd` now builds `pqc-state` with `pq-verifier` and refuses to compile without it; three tests pin that forged evidence is rejected through the dispatch path and genuine evidence still applies.
- **Security: a node did not check transaction signatures in blocks it received.** Transaction authorization (algorithm admitted, sender exists, key may sign this operation at this height, signature verifies) ran once, at mempool admission. It now runs three times (`pqc_tx::validate::authorize_tx`, SPEC-TX-001 §10.1): at admission; again when a proposer takes a transaction from its pool, so a key revoked since admission cannot sign its way into a block; and again before a node executes a block from the network — a block with an unauthorized transaction is rejected (`TX_NOT_AUTHORIZED`).
- **Every chain has its own fork digest.** The 4-byte signing-domain prefix of ADR-053 §T1.2 was specified as `SHAKE-256("VIPER-FORK-V1" || fork_version || genesis_validators_root)` and implemented as one constant shared by every network. A node now derives it at start-up from the genesis validator set in its configuration (`node::chain_fork_digest`), carries it in its state, and uses it for everything it signs or verifies: transactions, votes, commits, light-client attestations, archival signatures, equivocation evidence. `/v1/status` (and `/v1/network`) publish it as `fork_digest`; the wallet, the faucet, the archival sidecar and the notary read it from there. `pqcd wallet sign` (offline) takes `--fork-digest <hex>`. A signature made for one network no longer verifies on another. `pqcd fork-digest <node-config.json>` prints it from a configuration file alone, for signing offline.
- **Long-lived attestations: two post-quantum signatures, 384-bit fingerprint (ADR-074).** New operation `attestation_create_lt` (`0x0103`, SPEC-OPS-001 §6.4): the fingerprint is SHA3-384, SHA-384, SHA3-512 or SHA-512 and names its algorithm; the transaction is signed with ML-DSA-65 or -87 on the envelope and co-signed with SLH-DSA-SHAKE-192s or -256s inside the payload, by two keys of the same account, and is valid only if both verify. No classical algorithm. The fee charges both verifications. `attestation_create` is unchanged.
- **Wallet.** `pqcd wallet lt-key-add <keystore> --node <url>` adds the wallet's co-signing key to its account; the key is derived from the wallet seed, so one mnemonic backs up both keys. `pqcd wallet attest-lt <keystore> --node <url> --file <path>` hashes the file, signs twice and submits. Both compute the fee from the encoded transaction and the node's fee parameters, now published as `fee_params` in `/v1/fee-market`.
- **Hedged ML-DSA everywhere (closes R-18).** Transactions, votes, commit signatures and light-client attestations are signed with the hedged variant of FIPS 204 (fresh randomness in every signature) instead of the deterministic one; verification is unchanged. A block's identity does not cover its commit signatures and votes are collected per (height, block, validator), so two signatures over the same vote are the same vote.
- **`pqc-tsa`**: RFC 3161 requests for SHA-384 and SHA-512 imprints (`build_timestamp_request_for`); the SHA-256 request bytes are pinned.
- **Fees**: every SLH-DSA parameter set is priced as Premium. The SHAKE sets fell through to Standard and a 16–30 KB hash-based signature was priced like ML-DSA.
- **API**: `GET /v1/accounts/{address}` adds `key_list` (algorithm, version, activation height, status and permission mask of every key, no key material). `keys` stays the count. The wallet needs the list to pick a free key version: found on a local network before the release, where `lt-key-add` reused version 1 and the transaction was dropped at inclusion without a word.
- **Node**: a transaction dropped at inclusion is logged with its reason (`transaction dropped at inclusion`); until now only the count of skipped transactions was.
- **Network**: `viper-testnet-6` replaces `viper-testnet-5` (genesis in `genesis/viper-testnet-6/`, fork digest `5b9eed9f`). Same shape: one validator run by the author, public seed, faucet, test coins without value.
- **Upgrade notes.** Not compatible with v0.3.0 on the wire or in state: different fork digest, new operation, stricter block import. `viper-ricordi-1` keeps running its own binary and its historical digest; `tools/viper-ricordi` and the notary take the digest of a newer chain from `VIPER_FORK_DIGEST` / `NOTARY_FORK_DIGEST`.

### 0.3.0 — test coins, wallets and a faucet on `viper-testnet-5` (2026-11-28)

- **Network reset: `viper-testnet-4` → `viper-testnet-5`, with test coins.** The release build now uses the default feature set (`--features hybrid-kem-tls`, `token_economics` on) instead of `--no-default-features`: transfers, the fee market, the storage fund, the validator bond and slashing are in the binary, so the whole transaction path can be exercised by anyone. The coins are **test coins**: no value, not for sale, free from the faucet, wiped at every reset. The feature set is consensus — a tokenless build computes another state root and cannot follow `viper-testnet-5` — which is why this is a new chain id and a new genesis ([genesis/README.md](genesis/README.md)). ADR-073.
- **Faucet.** `pqcd faucet-serve <keystore> --node <url>` serves `GET /faucet` (address, balance, amount, cooldown) and `POST /faucet` (`{"public_key_hex": …}` opens the account with `vault_create` and funds it; `{"address": …}` only funds it). One request per address and per client address per cooldown, one at a time. The public one is at `https://pqchain.agwswebconsulting.it/faucet`.
- **Wallet.** `pqcd wallet create --network <chain id>` (the readable form of `--chain-id <hex>`, also on `import-mnemonic` and `import-seed`), `pqcd wallet balance <keystore | address> --node <url>`, `pqcd wallet faucet <keystore> --url <faucet-url>`. Walkthrough: [docs/wallet-quickstart.md](docs/wallet-quickstart.md).
- **Protocol: a keyless account can be claimed.** A transfer to an address not yet on chain creates a keyless account (it can receive, not sign). `vault_create` with the public key that address is derived from now installs the key and keeps the balance; before, it failed with `AccountExists` and the coins were stranded. Anything else already at that address is still rejected.
- **API.** `GET /v1/accounts/{address}` also returns `keys` (the number of keys; 0 = keyless). The public endpoint now accepts `POST /v1/txs`.
- **Per-client limit behind a proxy.** `rate_limit.client_ip_header` (e.g. `cf-connecting-ip`): the `POST /v1/txs` per-IP limit keys on the client address the proxy reports instead of the proxy itself (unset = TCP peer, as before). The limiter map is pruned of expired windows once it holds 16 384 addresses.
- **Ceremony.** `--service-account <label>:<public-key-hex>[:<balance>]`: a service account can carry its own genesis balance (a faucet needs more than a validator bond).

### 0.2.5 — Docker recipe that works, fast catch-up (2026-11-16)

- **Docker recipe fixed** (docs/validator-onboarding.md). The previous one could not work: a blanket `sed` on `"node_id"` also renamed the genesis validator (`validator-1`), so the node computed a different validator set and forked at block 1 (`STATE_ROOT_MISMATCH`); the config was `chmod 600` but read by the image's user 10001 (`Permission denied`); the API listened on `127.0.0.1` inside the container, so the published port reached nothing; the named volume was root-owned. The new recipe edits only the node's own fields with a few lines of Python, runs the container as your user with a local `./data` directory, and was verified end to end against `viper-testnet-4`.
- **Catch-up pipelining.** A node behind the network fetched one batch of 16 blocks per gossip block (one batch every 6 s), so joining a long chain took hours. After a full, cleanly imported batch it now requests the next one immediately; a short answer ends the run. Measured: 980 blocks in about a minute instead of about six. A node that joins after a checkpoint (every 1000 blocks) still starts from the seed's snapshot (14 s in the test).

### 0.2.4 — peer map data, honest peer counter, faster releases (2026-11-16)

- `pqchain_p2p_peers_connected` counts **peers**, not connections: a node reached over both QUIC and TCP was counted twice. `PeerConnected` now fires on the first connection to a peer and `PeerDisconnected` on the last one closed.
- New `GET /v1/peers` (connected peers with the IP and transport of their connection), **off by default** behind `api.expose_peer_addresses`. The operator turns it on only on the public seed, whose API is reachable inside the cluster; the public ingress blocks the path anyway. The status page turns it into an approximate map (city level) and never publishes an address.
- Releases: the `pqcd` container image is now the release binary itself (`docker/pqcd-release.Dockerfile`), so image and tarball are the same bytes — the 0.2.3 feature-set drift cannot recur — and the image job no longer compiles the node a second time. Release profile: thin LTO, 16 codegen units (about half the build time).

### 0.2.3 — nodes run by others actually sync; signed network files (2026-11-16)

- **Network reset: `viper-testnet-3` → `viper-testnet-4`.** No node outside the operator's cluster could ever join `viper-testnet-3`: its state could not be rebuilt from the published genesis (`STATE_ROOT_MISMATCH` at height 1, also from the height-1000 snapshot). Root cause: the container image was built with the default Cargo features — `token_economics` **on** — while the release binaries are built with `--no-default-features` (tokenless). The two compute different state transitions from the same block. The operator's nodes all ran the image, so they agreed with each other; every node installed from a release tarball diverged at block 1. The image now takes `PQCD_FEATURES` from the release workflow, the same value as the binaries (`RELEASE_FEATURES`), so the network runs tokenless as documented. `viper-testnet-4` is a new genesis; its digest is in [genesis/README.md](genesis/README.md). Joining was verified from a clean Ubuntu 22.04 host before announcing it.
- **Fix: a node outside the operator's cluster could not catch up.** On a block-height gap (or a missing parent) the node asked the block's *publisher* for the missing range — the validator, which sits behind the public seed and cannot be dialled — so every request failed and a fresh node stayed at height 0. The swarm now surfaces the gossip `propagation_source` as `forwarded_by`; block-fetch goes to that connected peer and falls back to the publisher. Identity checks (SPEC-P2P-002 §4.4) still use the publisher only.
- **Security: per-node ML-KEM salt.** `join-testnet.sh` (and the container recipe in the onboarding guide) now generate `kem_seed_salt_hex` as well as the libp2p salt; without it a node's ML-KEM identity key was derivable from its public `node_id`.
- **Signed network files.** Each release carries `viper-testnet-*-genesis.json` and `viper-testnet-*-full.json` inside the signed `SHA256SUMS`; `join-testnet.sh` takes them from the release instead of a branch.
- `join-testnet.sh`: audit log under the node directory (no more `/var/log/pqchain` permission error for a normal user); with `--systemd` the default directory is `/var/lib/viper-testnet` (the service user cannot enter `/root`).
- The startup banner describes the test network as it is (one operator, no audit, no token, may be reset).
- Ceremony: the notary write routes are off on every role.
- Public status page at <https://pqchain.agwswebconsulting.it/> (`site/`): height, block time, nodes connected to the seed, latest blocks, algorithms, how to join.
- Contributions: pull requests are now reviewed and merged by the maintainer; commits must be signed off under the new [CLA](CLA.md), enforced by the `contributor-terms` check.
- Docs: aligned with viper-testnet-3 (current network, endpoints, numbers, SDK status); notary references removed.
- Security: `aws-smithy-json` 0.62.5 → 0.62.7 (GHSA-8ffr-xgwf-xj56, uncontrolled recursion). Only reachable through the optional `s3-upload` feature, which release binaries do not enable.

### 0.2.2 — release binaries that run on Ubuntu 22.04 / Debian 12 (2026-11-16)

- The 0.2.1 binaries were built on the current `ubuntu-latest` image and required glibc 2.38 and a GCC 13+ libstdc++: they did not start on Ubuntu 22.04 or Debian 12. The binary job now builds on `ubuntu-22.04` and refuses a binary that needs more than glibc 2.35; `join-testnet.sh` says so upfront on an older system. Container images were not affected.

### 0.2.1 — dependency security updates (2026-11-16)

- **Dependencies:** `quinn-proto` 0.11.19 / `quinn-udp` 0.5.16 (six advisories on the QUIC transport, among them remote panics), `rustls` 0.23.46 (among others RUSTSEC-2026-0349, an unauthenticated ServerHello could downgrade later connections to classical key exchange), `rustls-webpki`, `webpki-roots`, `libp2p-gossipsub` 0.49.5, `tokio` 1.54.1, `zstd`, `cryptoki`, `ctutils`, `aws-lc-rs`. `cargo deny check` is green; the advisories with no fix on the libp2p 0.56 line are listed with their reachability in `deny.toml` and KNOWN-ISSUES R-17.
- **CI / release:** GitHub-hosted runners build RocksDB 8.10 with `CXXFLAGS=-include cstdint` (newer GCC). The `v0.2.0` tag has container images but no binaries and no GitHub Release (the binary job failed on exactly this); use `v0.2.1`.

### 0.2.0 — `viper-testnet-3`, QUIC on the wire (2026-11-16)

- **QUIC is now actually the primary transport.** ADR-041 said "QUIC primary, TCP/TLS 1.3 fallback" and the swarm was built with both transports, but `listen_addr_for_role` only ever produced a `/tcp/` multiaddr and `quic_enabled` / `tcp_tls_fallback` were read from `node.json` and then ignored — no node ever listened on UDP. The swarm now listens on `/ip4|ip6/<addr>/udp/<port>/quic-v1` when `quic_enabled` and on `/tcp/<port>` when `tcp_tls_fallback` (both on by default, same port number), and refuses a config with both off. Both handshakes negotiate X25519MLKEM768 with `hybrid-kem-tls`. New test `two_swarms_connect_and_gossip_over_quic_only` (TCP switched off) next to the existing TCP one; end-to-end, a validator and a full node with TCP disabled sync over QUIC alone.
- **`libp2p.external_addrs`** (`node.json`, `P2pConfig::external_addrs`): public multiaddrs a node advertises through Identify/Kademlia — needed by a seed that listens on a pod or NAT address.
- **Ceremony:** `quic_enabled: true` in every role; bootstrap lists carry each peer twice, QUIC first and TCP second. Reference configs (`configs/roles/*.json`) and the Ansible defaults switch QUIC on.
- **Chart 0.6.0:** UDP `p2p-quic` port on every chain container and headless Service; `chainNode.<role>.p2p.expose` publishes ordinal 0 of a role as a public seed (QUIC + TCP on one `LoadBalancer`/`NodePort` Service, `externalTrafficPolicy: Local`); `chainNode.<role>.config.secretRef` mounts `node.json` from a Secret; `extraObjects`.
- **`viper-testnet-3`** — the public test network (genesis in `genesis/viper-testnet-3/`, 6 s blocks, one validator, one public seed). `scripts/join-testnet.sh` installs a full node in one command (release binary checked against `SHA256SUMS`, genesis checked against its digest, ready `full.json`). `viper-testnet-2` retired 2026-09-23.
- **`tools/viper-ricordi`** — ML-DSA-65 key generation, signing and verification plus an `attestation_create` transaction builder: a worked example of anchoring an attestation on the chain.

### Security

- **`pqcd ceremony` put every validator's signing seed in every role's `node.json`.** The comment said it was for distributed signing; in practice the sentry, full, rpc, archive and bootnode configs — rendered by the chart into ConfigMaps — each carried `devnet.validators[].commit_seed_hex`, so anyone able to read one of them could sign as the validator. Only the validator role gets the seeds now (test `only_the_validator_node_json_carries_signing_seeds`), and its `node.json` belongs in a Secret (`config.secretRef`). Networks created with an earlier ceremony should treat the validator seed as exposed to whoever could read those ConfigMaps.
- Removed the `deploy-testnet` workflow: it targeted `viper-testnet-2` through a self-hosted runner that no longer exists.

### Changed

- **`crates/pqc-light-client`** — new crate: the `SPEC-LIGHT-CLIENT-001` module extracted from `pqc-consensus`, depending on `pqc-crypto` only. `pqc-consensus` re-exports it, existing paths unchanged (ADR-068, TASK-236).
- **`crates/pqc-keystore`** — new crate: the wallet keystore extracted from `pqcd` (`pqcd::wallet` is now a re-export). `viper-archival-sidecar` depends on it directly and no longer links `pqcd` (ADR-068, TASK-236).

- **Node roles in the binary (ADR-069, TASK-240).** `devnet.role` now speaks the chart's vocabulary: `validator`, `sentry`, `full`, `rpc`, `archive`, `bootnode`, plus `single_node`; `producer` and `follower` are read as aliases of `validator` / `full` and never written. `NodeRole` carries the behaviour as predicates (`is_validator`, `keeps_full_history`, `p2p_role`, `serves_public_tx_submission`, …) and every `matches!` on the role in `devnet.rs` / `node.rs` / `p2p.rs` goes through them; `snapshot-prune` now also refuses `archive` nodes; a startup lint reports a validator / bootnode / single node with `api.public_tx_submission` on. `$VIPER_NODE_ID` overrides `node_id` at load (the chart sets it from the pod name, so replicas of one role no longer share a libp2p / ML-KEM identity). `pqcd ceremony` emits one `node.json` per chart role (six) with the role-correct listen field, `api.public_tx_submission` and topology — sentries dial the validator, everything else dials the sentries, PeerIds derived from pod names — and records `_release_name` / `_namespace`. Chart 0.3.0: `VIPER_NODE_ID` from the downward API, a render guard that refuses ceremony values generated for another release or namespace (the `viper-lab-1` cold-start: followers dialling `viper-test-…` while the release was `pqchain`), README role table with the binary column. `configs/roles/<role>.json` reference examples, pinned by `configs_roles_examples_match_their_role`.

- **Licensing made explicit (ADR-070, TASK-244).** The repository had no LICENSE file. Now: Apache-2.0 on the verification path (`pqc-crypto`, `pqc-types`, `pqc-tx`, `pqc-tsa`, `pqc-light-client`, `pqc-keystore`, SDKs, ACVP evidence), BUSL-1.1 on the node crates and deployment tooling (Additional Use Grant: run nodes of a Viper PQ Chain network; Change Date four years per version, Change License Apache-2.0), CC BY 4.0 on specs and documents, proprietary marker on `notary/`, upstream licences reproduced for `vendor/`. `LICENSES/` texts, `LICENSE.md` map, `NOTICE`, `REUSE.toml`, `license` in every `Cargo.toml`, `// SPDX-License-Identifier` on every Rust source outside `vendor/` (246 files), `scripts/check-licenses.sh` as the guard.

- **Public documentation pass (TASK-245).** README is the public front door (status: no live network, `viper-testnet-1` at genesis; what is in the box with licences; cryptography; quick start; roles; gates; map). ARCHITECTURE, AGENTS, CONVENTIONS (status vocabularies for decisions, specs and roles; Rust 1.92), SECURITY (GitHub private reporting, testnet framing), WHITEPAPER (v0.3 framing: PoA validator model, token utility marked Reserved) updated; DECISIONS status spelling unified and the last host address removed. New: CONTRIBUTING.md, reports/README.md, audit/README.md, docs/operators/RUNBOOK.md (public half of RUNBOOK.txt; the private half is the private runbook), scripts/check-links.sh, `make ci`. KNOWN-ISSUES, ROADMAP, TESTING, API refreshed; specs carry one status vocabulary and the token specs are Reserved; docs/ operator documents rewritten for viper-testnet-1; Ansible and scripts speak the ADR-069 role vocabulary (TASK-243). Removed CONTEXT.md and the retired-chain launch targets from the Makefile; decks moved out of docs/ into the private business folder (private).

- **Public repository scaffolding (ADR-071, TASK-246).** `release/` (private): export script with exclusion list, public CHANGELOG/TASKS generator, verifier that refuses real addresses, host names, private URLs/paths and tooling attribution, plus the licence/link/`cargo metadata`/`helm lint`/gitleaks re-checks on the exported tree. `.github/`: `ci` workflow (fmt, clippy, licences, links, cargo deny, all-features tests with one thread, SoftHSM, chart lint + render guard) on GitHub-hosted runners, `release` workflow on `v*` tags (linux x86_64 binaries, ghcr.io images signed with cosign, CycloneDX SBOM, checksums, GitHub Release), dependabot, templates. Chart: notary off by default. `genesis/README.md` placeholder. SDK smoke test defaults to localhost.

- **Pre-genesis gaps (KNOWN-ISSUES §2).** G-01: `pqcd ceremony` now generates a libp2p salt and an ML-KEM salt per role, emits one identity Secret per role (`<release>-pqcd-<role>-identity`, keys `libp2p_seed_salt_hex` / `kem_seed_salt_hex`) referenced by `chainNode.<role>.identitySalts.secretName`, and derives the bootstrap PeerIds with them; pqcd reads the salts from `VIPER_LIBP2P_SEED_SALT_HEX` / `VIPER_KEM_SEED_SALT_HEX` (never from a ConfigMap) — no transport identity is recomputable from the public `node_id` any more; the Ansible template accepts the same two values from a vault. G-02 / TASK-241: `pending_precommits` and `own_precommits_emitted` were never evicted (the comment said they were) and grew by one entry per block for the life of the process — the most plausible cause of the validator OOM on the internal lab; both are now pruned at or below the tip on every insert. G-03 / TASK-239: every deadline in `product_workflows.rs` scales with `PQCD_TEST_TIME_SCALE`.

- **Disk growth on a single-node cluster: WAL cap, follower prune in the chart (0.4.0), `viper-testnet-2` at 2 s blocks (2026-09-11).** The testnet filled 91 % of its node's disk in 17 days — ~1.25 GB a day per chain node at 500 ms blocks, a quarter of it write-ahead logs. `open_rocksdb` now caps the WAL at 256 MiB (`max_total_wal_size`): each follower held 104 WAL files, 6.5 GB, pinned by the quiet `meta`/`checkpoints` column families. `chainNode.<role>.prune` wires TASK-187a on Kubernetes — a `snapshot-prune` initContainer (a failed prune never keeps the node down) and a weekly CronJob that restarts the StatefulSet; the chart refuses it on validator and archive. On the testnet the sentries and the full node keep the last 1 209 600 blocks, the validator keeps everything, and the block time goes from 500 to 2000 ms (TASK-186 option b), about four times less growth.
- **Chart 0.3.1 — `notary.persistence`; upgradable StatefulSets.** The chain StatefulSets' `volumeClaimTemplates` carried the chart-version label, so any chart bump broke `helm upgrade` (immutable field); they now carry selector labels only — existing releases need one `kubectl delete statefulset --cascade=orphan` before the first upgrade to 0.3.1. The notary's evidence-chain index can live on a PersistentVolumeClaim (`Recreate` strategy, `replicas: 1`); off by default. ADR-072 fixes the fee posture of tokenless networks: fees stay, operator services are funded at genesis.
- **`viper-testnet-2` genesis (2026-08-25) — `viper-testnet-1` retired the same day.** The first network could never fund an account after genesis (fees settle from the sender's balance even without token economics; `vault_create` opens accounts empty; transfers are compiled out), so the notary's service account could not exist. `pqcd ceremony --service-account <label>:<pk>` now funds operator services at genesis; `viper-testnet-2` was born with the notary and an operator account, and the public notary runs on it in anonymous mode. Genesis artefact and digest under `genesis/`; the retired `viper-testnet-1` files stay for the record.
- **`viper-testnet-1` genesis (2026-08-25).** Ceremony with one validator, install on the author's cluster (validator, two sentries, one full node, explorer; images `v0.1.2`), `genesis/viper-testnet-1.json` with its SHA-256 and the two sentry bootstrap multiaddrs published; explorer and read API on `https://pqchain.agwswebconsulting.it`, P2P on `boot1.pqchain.agwswebconsulting.it:26656`. The `rpc.` host was dropped (Cloudflare's Universal SSL does not cover a third-level name). The ceremony now emits `notary.enabled: false`; `.well-known/security.txt` ships in the frontend. Monitoring: Zabbix host `viper-testnet-1` (height stalled, API down, node behind, P2P port closed, explorer down).

### Removed

- Dead and superseded artefacts, one revertable commit (TASK-237): `config/` (second config tree in TOML, unread), `configs/viper-pq-1/` (duplicate of the devnet fixtures with the archived chain id), `scripts/smoke-viper-pq-1.sh`, `deployment_architecture.md` (superseded by `ARCHITECTURE.md` + the Helm chart), `docs/superpowers/` (tooling-workflow notes), `specs/historical/`, `deploy/ansible/playbooks/historical/` (2026-04-24 incident playbooks; record stays in KNOWN-ISSUES R-09), `deploy/ansible/playbooks/deploy-public-site.yml` + `roles/web/templates/nginx-public-site.conf.j2` + the `deploy-public-site` Makefile target (the GitHub site repo is re-cut separately), `inventory/hosts.yml.example.bak`, the two LinkedIn SVG banners. Every remaining reference was rewritten in the same commit.

### Fixed

- `pqc-light-client` / `pqc-keystore`: the extracted crates opt into the workspace lints (their origins, `pqc-consensus` and `pqcd::wallet`, never did), so `cargo clippy -D warnings` surfaced 17 `indexing_slicing` / `expect_used` sites. All fixed without behaviour change: committee selection sorts and walks the validator set through iterators instead of raw indexing, CBOR signature pairs are destructured with `<[Value; 2]>::try_from`, BIP39 seed derivation uses the infallible `pbkdf2_hmac_array`, the HMAC-SHAKE key padding zips instead of slicing; the one unreachable `expect` (ciborium writing into a `Vec`) lives in a single documented helper. Test modules carry the workspace's usual `#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]`. Direct `hmac` dependency dropped from `pqc-keystore`.
- `pqcd` doctest `cold_storage::upload_to_s3`: the `cargo build --features s3-upload` hint in the doc comment was an indented block, which rustdoc compiles as Rust; it only surfaced under `--all-features` (the CI test job never ran). Now a `text` fence.
- `crates/pqcd/tests/malicious_node.rs` — `invalid_parent_hash_blocks_get_rejected`: under `attack-modes` the attacker (validator-1) corrupts its own tip, so its own `append_block_trusted` rejects the block it built (`PARENT_HASH_MISMATCH`) and its consensus loop ends with an error; the test then failed on `shutdown()` although the property under test (honest majority keeps advancing) had passed. The attacker's join error is now reported, not propagated; the honest nodes must still shut down cleanly. The `malicious_node` binary gets `required-features = ["attack-modes"]`: without the feature no fault is injected and every scenario was vacuously green, which is how TASK-219b saw it pass in April.
- First full `cargo test --workspace --all-features` on record: 935 passed, 8 ignored; the three failures were the two above plus the load-sensitive `external_validator_registers_and_participates_in_quorum` (passes alone, TASK-239).
- `pqcd::tls`: the `tracing` import is now gated on `hybrid-kem-tls`, the only feature that uses it (was the single warning in a clean `cargo check --workspace --all-targets`).

### Security

- `cargo deny check advisories` is clean again (was 8 findings): `h2` 0.4.13→0.4.19 (RUSTSEC-2026-0258), `anyhow` →1.0.104 (RUSTSEC-2026-0190), `crossbeam-epoch` →0.9.20 (RUSTSEC-2026-0204), `postgres-protocol` →0.6.12 and `tokio-postgres` →0.7.18 (RUSTSEC-2026-0178/0179/0180), `quinn-proto` →0.11.17 (RUSTSEC-2026-0185), yanked `spin` 0.10.0→0.10.1. The AWS SDK (`pqcd` feature `s3-upload`) moves from the legacy `rustls` client to `default-https-client`: that drops the whole `hyper 0.14` / `rustls 0.21` / unpatched `h2 0.3` stack from the lock. `aws-smithy-types` held at 1.5.0 (1.6 needs rustc 1.94.1, the toolchain is pinned to 1.92.0).
