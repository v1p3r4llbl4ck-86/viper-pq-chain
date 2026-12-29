# Viper PQ Chain

A post-quantum-native layer-1 for long-lived proofs: attestations, notarisation anchors and
key-rotation records that must still verify decades from now. Every signature in a critical
path is a NIST FIPS 203/204/205 primitive, every signed object is deterministic CBOR with an
explicit algorithm identifier, and the fee model prices bytes and verification cost — so the
chain can retire an algorithm without retiring its accounts.

- **Verification path — open source (Apache-2.0).** Types, transaction envelope, verifiers,
  light client, keystore, SDKs: everything an external party needs to check the chain
  without running a node.
- **Node — source-available (BUSL-1.1).** Consensus, state, mempool, P2P, the `pqcd` daemon
  and the deployment tooling. Running nodes of a Viper PQ Chain network is granted; each
  version becomes Apache-2.0 four years after its release. See [LICENSE.md](LICENSE.md).
- **Test coins only.** The validator set is operator-run (proof of authority). The public test
  network runs with the chain's test coins switched on (`token_economics` feature, the crate
  default), so that anyone can try wallets, transfers, fees and validator registration. The
  coins have no value and nothing here is offered for sale. A build without the feature
  (`--no-default-features`) still exists for private or research deployments.

## Status — public TEST network

> **`viper-testnet-7` is a test network.** Its coins are test coins: they have no value, cannot be
> bought or sold and are given out for free by the faucet. Nothing here is an offer of a
> crypto-asset or an investment. A release does not reset the network: rules change at a block
> height, written in [UPGRADES.md](UPGRADES.md) before they ship. No guarantees beyond that: it is
> run by one operator, who runs all four of its validators, and it can stop. Run a node, break it, open issues.

### What you can do here, and how to try it

| You want to | Do this | Time | Read |
|---|---|---|---|
| **follow the chain without running a node** | `pqcd light sync --node https://pqchain.albertogalassi.it --trust viper-testnet-7-genesis.json` (the genesis file is an asset of every release, listed in its signed `SHA256SUMS`) checks every validator-set change from the genesis to the head, keeps the result in a small state file, and `pqcd light verify-tx <hash>` then proves a transaction is in a block signed by the set in force (from v0.36.0; with a 0.35 node it reads an evidence file instead) | 1 min (the whole chain in under a second) | [specs/light-client.md](specs/light-client.md) |
| **delegate test coins to a validator** | from block 42 000 (rules version 13): `pqcd wallet delegate`, `undelegate`, `set-commission`, `delegations`; `GET /v1/validators/{address}/delegations`. A candidate enters the set when its self-bond plus delegations reach the floor; votes still count one per validator ([specs/delegation.md](specs/delegation.md), ADR-109) |
| **check a proof someone gave you** | open <https://albertogalassi.it/en/projects/viper-pq-chain/verify/> and drop the evidence file and the document: nothing is uploaded, the check runs in your browser. Or `pqcd evidence verify <evidence.json> --file <document>`, with no network. Is a `pqcd` binary a registered release? `pqcd release verify --binary <path>` ([docs/reproducible-builds.md](docs/reproducible-builds.md#registered-on-the-chain)) | 1 min | [docs/browser-verifier.md](docs/browser-verifier.md) |
| **seal a document without a terminal** | install `pqcd` with an icon — Linux and macOS (Apple silicon): [`scripts/install-desktop.sh`](scripts/install-desktop.sh); Windows 64-bit: [`scripts/install-desktop.ps1`](scripts/install-desktop.ps1) — open "Viper", make the wallet in the window, take free test coins, choose a PDF | 10 min | [docs/gui.md](docs/gui.md) (IT + EN) |
| **use the command line or the API** | wallet, faucet, transfer, attestation, batch of documents, renewal of signed documents, a folder that seals and renews itself (`pqcd renew watch`), QR on a printed sheet, exports (RFC 4998, W3C VC, SCITT); follow blocks and transactions live (`/v1/events` SSE, `/v1/ws` WebSocket); sign on a machine that never touches the network (`pqcd wallet prepare` → `sign-offline` → `broadcast`, [specs/offline-signing.md](specs/offline-signing.md)) | 15 min | [docs/wallet-quickstart.md](docs/wallet-quickstart.md), [API.md](API.md), `sdk/` |
| **run a node of the public network** | the one command below (Linux x86_64) or the container image | 10 min | [docs/validator-onboarding.md](docs/validator-onboarding.md) |
| **run a validator** (by invitation) | `scripts/join-testnet.sh`, then `scripts/join-validator.sh request` (try `--dry-run` first) and attach the `validator-request.txt` it writes (5 fields, ~4 KB) to a [*Validator request* issue](https://github.com/v1p3r4llbl4ck-86/viper-pq-chain/issues/new?template=validator-request.yml). Admission is open by invitation, decided case by case by the network's operator | an afternoon | [docs/validator-invitation.md](docs/validator-invitation.md) (IT + EN) |
| **run a network of your own on one machine** | `scripts/setup_local_devnet.sh` and `scripts/run_local_devnet.sh` (see [Quick start](#quick-start)) | 20 min, builds from source | [TESTING.md](TESTING.md) |
| **review the security** | scope, threat model, what is known not to hold | — | [audit/README.md](audit/README.md), [KNOWN-ISSUES.md](KNOWN-ISSUES.md), [SECURITY.md](SECURITY.md) |

Everything above runs against `viper-testnet-7` with free test coins: nothing to buy, no account
to open with anyone.

**Run a node — one command, Linux x86_64 with glibc ≥ 2.31 (Ubuntu 20.04+, Debian 11+, RHEL/Rocky/Alma 9):**

```bash
curl -fsSL https://raw.githubusercontent.com/v1p3r4llbl4ck-86/viper-pq-chain/main/scripts/join-testnet.sh | bash
```

On a minimal Debian/Ubuntu first `sudo apt-get install -y curl ca-certificates jq python3`. It also needs [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) (not in the Ubuntu archive: download `cosign-linux-amd64` from the [Sigstore releases](https://github.com/sigstore/cosign/releases) and check it against that release's `cosign_checksums.txt`; the exact commands are in [docs/validator-onboarding.md](docs/validator-onboarding.md)). It downloads the latest release, verifies the Sigstore signature that this repository's release workflow put on `SHA256SUMS`, checks the tarball, the genesis and a ready `full` node config
against it (copies of [`genesis/viper-testnet-7/`](genesis/README.md)), generates the node's
secret identity salts and prints the start command (`--systemd` installs a unit instead). Options
after `| bash -s --`: `--version v0.29.0` pins a release instead of the latest; `--api-port N`
(field `api_listen_addr`, default 26657) and `--p2p-port N` (field `libp2p.public_listen`, default
26656) when those ports are taken. Open the P2P port only for a `full` node: a validator candidate
closes it again. Read the
script first — it is about 200 lines. Your node then shows up in the counter on the
[status page](https://albertogalassi.it/en/projects/viper-pq-chain/network/) (IT: [/progetti/viper-pq-chain/rete/](https://albertogalassi.it/progetti/viper-pq-chain/rete/)). Other ways in (container image, build from source, other roles) are in
[docs/validator-onboarding.md](docs/validator-onboarding.md).

| What | Where |
|---|---|
| **live status page** (height, block time, nodes, latest blocks) | <https://albertogalassi.it/en/projects/viper-pq-chain/network/> (IT: <https://albertogalassi.it/progetti/viper-pq-chain/rete/>) |
| chain status, read API | `https://pqchain.albertogalassi.it/v1/status` (submit a signed transaction with `POST /v1/txs`) |
| verification page of a printed document | `https://pqchain.albertogalassi.it/v/<attestation id>?d=<document digest>`: what the QR of `pqcd print stamp` opens (from v0.15.0). Guide: [docs/print-qr.md](docs/print-qr.md) |
| faucet (free test coins) | `GET https://pqchain.albertogalassi.it/faucet` (info), `POST` with `{"public_key_hex": "<hex>"}`: opens the account and sends 10,000,000 venom; one request per address and per client IP every 24 hours. Walkthrough: [docs/wallet-quickstart.md](docs/wallet-quickstart.md) |
| P2P seed — **QUIC** (primary) | `/dns4/boot1.pqchain.agwswebconsulting.it/udp/26656/quic-v1/p2p/QmVYcGh2ynnpyUAAdzpbVQaCGAXah9CtwpvSfS9fN3o6tn` |
| P2P seed — TCP/TLS 1.3 (fallback) | `/dns4/boot1.pqchain.agwswebconsulting.it/tcp/26656/p2p/QmVYcGh2ynnpyUAAdzpbVQaCGAXah9CtwpvSfS9fN3o6tn` |

The PeerId and the genesis digest are in [genesis/README.md](genesis/README.md). Both transports
negotiate **X25519MLKEM768** (hybrid ML-KEM-768 + X25519, FIPS 203) on every handshake when the
binary is built with `hybrid-kem-tls` — the release binaries and images are.

The author runs all four validators and the public seed. Anyone can run a `full`, `rpc` or
`archive` node without asking. Validators join by invitation: what an invited organisation is
asked for, in plain words, is in [docs/validator-invitation.md](docs/validator-invitation.md);
the mechanism is §7 of the onboarding guide.

Earlier networks — `viper-pq-1`, `viper-research-1`, an internal lab, `viper-testnet-1` and
`viper-testnet-2` (2026-08-25 → 2026-09-23), `viper-testnet-3` (2026-11-16, reset the
same day: its state could not be rebuilt from the published genesis, so no outside node could
join — see CHANGELOG 0.2.3) `viper-testnet-4` (replaced by `viper-testnet-5` with release
v0.3.0, which switched the test coins on) `viper-testnet-5` (2026-11-28 → 2026-11-30, replaced
with release v0.4.0, which is not compatible with it: see CHANGELOG 0.4.0) and `viper-testnet-6`
(2026-11-30 → 2026-12-01, replaced with release v0.5.0: the last network replaced by a new genesis,
see [UPGRADES.md](UPGRADES.md)) — are retired; what they taught is in
[KNOWN-ISSUES.md](KNOWN-ISSUES.md) and [ROADMAP.md](ROADMAP.md).

## What is in the repository

| Path | What | Licence |
|---|---|---|
| `crates/pqc-crypto` | FIPS 203/204/205 primitives, algorithm registry, verifiers | Apache-2.0 |
| `crates/pqc-types`, `pqc-tx` | protocol types, transaction envelope, deterministic CBOR, validation | Apache-2.0 |
| `crates/pqc-light-client` | sync-committee light client (SPEC-LIGHT-CLIENT-001) — verify headers without a node | Apache-2.0 |
| `crates/viper-evidence` | offline verifier of evidence files (`viper-evidence-v1`, [specs/evidence.md](specs/evidence.md)): an attestation checked against the genesis validators with no node | Apache-2.0 |
| `crates/viper-evidence-wasm` | the same verifier as a WebAssembly module with no imports, for verification in a browser ([docs/browser-verifier.md](docs/browser-verifier.md)); `scripts/build-verifier-wasm.sh` builds it. Public page for `viper-testnet-7`: <https://albertogalassi.it/en/projects/viper-pq-chain/verify/> |
| `crates/viper-export` | an evidence file written in formats other systems read ([specs/exports.md](specs/exports.md)): RFC 4998 evidence record, W3C verifiable credential (`application/vc+cose`, ML-DSA), IETF SCITT signed statement; and their offline verification | Apache-2.0 |
| `crates/viper-trustlist` | EU trusted lists (ETSI TS 119 612) read and verified offline: the list of the lists and the national lists (XML signature, exclusive canonicalisation), the path from a signer certificate to a listed trust service and its status at a given time, OCSP and CRL answers ([specs/renewal.md](specs/renewal.md), ADR-086). Used by `pqcd renew --eu-trust`; no network code | Apache-2.0 |
| `crates/pqc-keystore`, `pqc-tsa` | wallet keystore (SPEC-WALLET-001); RFC 3161 requests and offline verification of time-stamp tokens; reading of CMS `SignedData` (`.p7m`, `.p7s`, PDF signatures) for [renewal packages](specs/renewal.md) | Apache-2.0 |
| `crates/pqc-consensus`, `pqc-state`, `pqc-mempool`, `pqc-p2p` | BFT consensus, Merkle state, admission, libp2p transport with ML-KEM-768 sessions, a peer address book kept across restarts, Kademlia discovery, peer diversity limits and AutoNAT ([specs/p2p-libp2p.md](specs/p2p-libp2p.md)) | BUSL-1.1 |
| `crates/pqcd` | the node binary: `devnet-serve`, `ceremony`, snapshots, cold storage, wallet; `pqcd print`: the QR on a printed document that points at the attestation of its digital original, and the page behind it ([docs/print-qr.md](docs/print-qr.md), [specs/print-qr.md](specs/print-qr.md)) | BUSL-1.1 |
| `crates/pqc-hsm`, `viper-archival-sidecar` | signer backends (SoftHSM); RFC 3161 archival overlay | BUSL-1.1 |
| `specs/` | the normative protocol contract | CC BY 4.0 |
| `charts/viper-pq-chain`, `deploy/ansible`, `docker/` | Kubernetes chart (one StatefulSet per role), systemd path, images | BUSL-1.1 |
| `configs/` | reference `node.json` per role and the local devnet set | BUSL-1.1 |
| `sdk/typescript`, `sdk/python` | client SDKs: read client, fee estimate, live event stream, and from 0.5.0 signing on the client (ML-DSA-65 keys from a `pqcd` keystore, transfers, attestations, co-signing key, the offline-signing files of [specs/offline-signing.md](specs/offline-signing.md)); 0.5.0 follows the API of v0.34.0 and later ([sdk/CHANGELOG.md](sdk/CHANGELOG.md)); on npm (`@v1p3r4llbl4ck/sdk`) and PyPI (`viper-pqchain`) | Apache-2.0 |
| `tests/acvp`, `fuzz/` | ACVP conformance vectors; cargo-fuzz targets | Apache-2.0 / BUSL-1.1 |
| `vendor/` | patched `libp2p-tls`, `libp2p-quic` (post-quantum handshake), `slh-dsa` | upstream |

## Cryptography

| Use | Algorithm | Notes |
|---|---|---|
| transactions, consensus | ML-DSA-65 (default), ML-DSA-87 | ML-DSA-44 allowed for transactions only (ADR-046) |
| consensus from rules version 6; accounts that choose it, from version 5 | ML-DSA-65 **and** ECDSA P-384 as one composite signature (`alg_id 0x0030`) | valid only if both verify: the combination BSI and ANSSI recommend (ADR-088). In the code since v0.16.0; not in force on a network until its two heights are scheduled (`UPGRADES.md`) |
| consensus fallback, archival overlay | SLH-DSA-SHAKE-192s, -256s | hash-based; priced ~60× higher per verification |
| long-lived attestations | ML-DSA-65/87 **and** SLH-DSA-SHAKE-192s/256s, 384- or 512-bit fingerprint | two post-quantum signatures of different families, valid only if both verify; no classical algorithm (ADR-074) |
| P2P transport | QUIC (primary) and TCP/TLS 1.3 (fallback) on libp2p, both with X25519MLKEM768 hybrid key exchange (`hybrid-kem-tls`); ML-KEM-768 sessions | gossip frames carry no classical signature (v0.5.0); the libp2p peer identity and the TLS certificate key are ML-DSA-65 (ADR-079, vendored libp2p, V-08) |
| hashing | SHA3 / SHAKE with a hash registry | upgradable through governance, never by reset |
| encoding | deterministic CBOR (RFC 8949) | `alg_id` and `key_version` are part of every signed object |
| signing domain | a 4-byte fork digest per chain, derived from the genesis validator set | prefixed to everything signed; a signature for one network does not verify on another |

Fee classes, verification rates and commit sizes are in [ARCHITECTURE.md](ARCHITECTURE.md).

## Quick start

Rust 1.92.0 is pinned in `rust-toolchain.toml`; `rustup` picks it up.

```sh
cargo build --release -p pqcd

# a whole chain in one process (local quick-start, role single_node)
./target/release/pqcd bootstrap configs/single-node.json
./target/release/pqcd api-serve configs/single-node.json 127.0.0.1:26657
curl -s http://127.0.0.1:26657/v1/network      # read-only API; `devnet-serve` adds /v1/status and POST /v1/txs

# a local network: one validator + two full nodes on loopback
scripts/setup_local_devnet.sh          # installs configs/{producer,follower-a,follower-b}.json
scripts/run_local_devnet.sh            # three `pqcd devnet-serve` processes
```

### Without a terminal: `pqcd gui`

For sealing and verifying documents there is a page in the browser, served by the binary on
this computer only (`127.0.0.1`), from v0.16.0:

```sh
pqcd gui      # opens the browser; the first time the program's window makes the wallet with you
```

To get `pqcd` with an icon in the applications menu, signature of the release checked:
`scripts/install-desktop.sh` on Linux and on a Mac with an Apple processor,
`scripts/install-desktop.ps1` on 64-bit Windows (from v0.21.0; how to run them is in
[docs/gui.md](docs/gui.md)).

In the page: choose a PDF, see the cost, confirm with the passphrase, download the evidence
file, the PDF with the QR and the QR image; verify a file against its evidence; renew a folder
of signed documents. Keys and files stay on the computer; only fingerprints reach the network.
What a seal proves and what it does not, in Italian and English: [docs/gui.md](docs/gui.md)
(ADR-087).

Node roles (ADR-069): `validator`, `sentry`, `full`, `rpc`, `archive`, `bootnode`, `single_node` —
one word in `node.json`, in the Helm chart and in `pqcd ceremony`. `configs/roles/<role>.json`
are the reference configurations; [docs/operators/RUNBOOK.md](docs/operators/RUNBOOK.md) is the
operator playbook (build, configure, join, troubleshoot), and
[charts/viper-pq-chain/README.md](charts/viper-pq-chain/README.md) the Kubernetes path
(`pqcd ceremony` generates genesis, keys and per-role configuration; the chart deploys one
StatefulSet per role).

Verify without a node: `pqc-light-client` checks headers against the sync committee with
`pqc-crypto` alone — it never links the node core (ADR-068).

## Quality gates

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo deny check
cargo test --workspace --all-features        # the full workspace suite
scripts/check-licenses.sh
```

Multi-node integration tests are timing-sensitive on small machines: add `-- --test-threads=1`.
The malicious-node scenarios need `--features attack-modes`. [TESTING.md](TESTING.md) has the
test map, load-test baselines and fuzz harnesses.

## Documentation

| Read this | For |
|---|---|
| [WHITEPAPER.md](WHITEPAPER.md) | thesis, threat model, cryptographic architecture, consensus, fees, governance |
| [ARCHITECTURE.md](ARCHITECTURE.md) | as-built layers, roles, data objects, fee classes, consensus posture |
| [specs/](specs/) | the normative contract; status vocabulary in [CONVENTIONS.md](CONVENTIONS.md) |
| [API.md](API.md) | HTTP read API, transaction submission, service endpoints |
| [DECISIONS.md](DECISIONS.md) | every architecture decision (ADR-001 …), superseded ones marked |
| [docs/operators/RUNBOOK.md](docs/operators/RUNBOOK.md), [docs/validator-onboarding.md](docs/validator-onboarding.md) | run and join |
| [KNOWN-ISSUES.md](KNOWN-ISSUES.md), [ROADMAP.md](ROADMAP.md) | what is open, what is next |
| [docs/benchmarks.md](docs/benchmarks.md) | measured performance: signatures, block and light-client verification, a local four-validator network under load, the public network observed; how to rerun (`scripts/bench-all.sh`) |
| [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md) | disclosure, contributions |
| [docs/validator-invitation.md](docs/validator-invitation.md) | for an organisation invited to run a validator: what it takes, what happens when the machine is off, how to leave |
| [docs/gui.md](docs/gui.md) | the graphical interface (`pqcd gui`), for people who do not use a terminal |
| [docs/INDEX.md](docs/INDEX.md) | the full map of `docs/` |

## Security

Report vulnerabilities privately — see [SECURITY.md](SECURITY.md) and
[.well-known/security.txt](.well-known/security.txt). No external cryptographic audit has been
completed yet; the accepted risks are listed in [KNOWN-ISSUES.md](KNOWN-ISSUES.md).

## License

Three licences, by what a file is for — [LICENSE.md](LICENSE.md) has the map and the BUSL-1.1
parameters: **Apache-2.0** on the verification path and the SDKs, **BUSL-1.1** on the node and the
deployment tooling, **CC BY 4.0** on specifications and documents. Vendored code keeps its upstream
licence ([NOTICE](NOTICE)).

Copyright © 2026 Alberto Galassi.
