# SDK Changelog

This file tracks changes to the Viper PQ Chain client SDKs:

- `@v1p3r4llbl4ck/sdk` (TypeScript) at `sdk/typescript/`
- `viper-pqchain` (Python) at `sdk/python/`

Both SDKs ship in lockstep and share a major.minor.patch line.
The chain itself is tagged `vX.Y.Z` (top-level `CHANGELOG.md`); the SDK changelog is separate to keep dependency
diffs reviewable independently of node-binary diffs.

## [Unreleased]

## [0.5.0] — the SDKs sign (ADR-105, `pqcd` v0.34.0)

### Added

- **Signing** (`sign.ts` / `viper_pqchain.sign`): `Signer.fromSeed` / `Signer.from_seed` and
  `Signer.fromKeystore` / `Signer.from_keystore` (a `pqcd` keystore: argon2id +
  XChaCha20-Poly1305; a wrong passphrase or a keystore whose address does not match its seed is
  refused), hedged ML-DSA-65 signatures checked before they are returned, the SLH-DSA-SHAKE-192s
  co-signing key of ADR-074 from the same seed. `encodeTransaction`, `signingPreimage`,
  `signatureEnvelope`, `transactionHash`, `signTransaction`, `decodeTransaction` (canonical form
  only), `verifyTransaction`, and builders `transferTx`, `shortAttestationTx`,
  `longTermAttestationTx` (co-signs), `coSigningKeyAddTx`, `encodeKeyAddPayload`,
  `suggestedFee` (minimum fee plus the 15 % margin of `pqcd wallet`). Python names in
  snake_case.
- **Offline files** (`offline.ts` / `viper_pqchain.offline`, ADR-104): read, check and sign a
  `viper-unsigned-tx/1` file with the checks of `specs/offline-signing.md` section 4, write the
  `viper-signed-tx/1` file byte for byte as `pqcd wallet sign-offline` writes it, read a signed
  file back (`signedTxFileBytes`), write an unsigned file (`prepareUnsignedTxFile`), and the
  summary to show before signing.
- **Shared vectors** `sdk/test-vectors/signing.json`, written and checked by the node code
  (`crates/pqcd/src/offline_tx/sdk_vectors.rs`), read by both test suites.

### Changed

- TypeScript: runtime dependencies `@noble/post-quantum` 0.8, `@noble/hashes` 2.5,
  `@noble/ciphers` 2.5 (MIT, ES modules); Node.js 20.19 or later. Jest compiles the `@noble`
  modules for its CommonJS loader.
- Python: optional extra `sign` (`dilithium-py`, `argon2-cffi`, `PyNaCl`, `slh-dsa` —
  LGPL-3.0-or-later, pure Python, about 15 s per co-signature) and `test` (`pytest`). The core
  package still has no required dependency; `import viper_pqchain` works without the extra.
- The docs no longer say the SDK does not sign; the README has a section on signing a transfer,
  an attestation and an offline file, and on hardware wallets (none: external signers use the
  `viper-unsigned-tx/1` file).

### Added (versions and links, `pqcd` v0.25.0)

- **Versions of an object and links between objects** (`specs/imprint.md`,
  part 2, rules version 9): `encode_attestation_payload` and
  `attestation_cosig_preimage` take `previous` (the attestation this one is
  the next version of) and `links` (up to 16 `(relation, target)`), and in
  TypeScript `AttestationFields.previous` / `.links` (`AttestationLink`,
  `MAX_LINKS`). Links are put in the order the chain accepts; a duplicate, a
  relation 0 or more than 16 are refused before signing. Without the two
  fields every byte is as before. The chain accepts them from the activation
  height of rules version 9 (`UPGRADES.md`).

### Added (imprints, `pqcd` v0.24.0)

- **Imprints of objects** (`specs/imprint.md`): `viper_pqchain.imprint`
  (`blob_imprint`, `Tree`, `imprint_of_path`, `prove_part`, `follow_proof`)
  and, in TypeScript, `Blob`, `BlobReader`, `Tree`, `blobImprint`,
  `followProof`, `objectSchemaId`. One 48-byte fingerprint for a file or a
  whole folder, and the proof of one part of it. To anchor one, pass the
  imprint as a `sha3-384` fingerprint with the blob or tree `schema_id`. The
  TypeScript module has no file system and hashes a few MB per second: for
  large files use `pqcd imprint`.

Follows `pqcd` v0.16.0. Additions only; nothing that worked changes.

### Added

- **Lists** (`GET /v1/txs`, `GET /v1/attestations`): `listTransactions` /
  `list_transactions` and `listAttestations` / `list_attestations` return one
  page (`items`, `nextCursor` / `next_cursor`, the page size the node applied
  and the heights its index covers); `iterTransactions` / `iter_transactions`
  and `iterAttestations` / `iter_attestations` follow the cursor to the end. A
  page of a filtered list can be short or empty before the list ends: use the
  iterators, or follow the cursor until it is null. A node whose list index
  is not built answers 503 with code `LIST_INDEX_UNAVAILABLE`.
- `getProofAnchor` / `get_proof_anchor` (`GET /v1/anchors/{anchor_id}`) and
  `getGovernanceParameters` / `get_governance_parameters`
  (`GET /v1/governance/parameters`).
- **Attestation encoders, long-lived profile by default** (`attest` module):
  `fingerprint` / `fingerprint_file` (SHA3-384 unless another of `sha-384`,
  `sha3-512`, `sha-512` is named; a 256-bit function is refused),
  `attestationCosigPreimage` / `attestation_cosig_preimage` (the bytes the
  SLH-DSA co-signature covers) and `encodeAttestationPayload` /
  `encode_attestation_payload` (the `attestation_create_lt` payload). The
  short `attestation_create` payload has a separate encoder,
  `encodeShortAttestationPayload` / `encode_short_attestation_payload`, which
  throws unless called with `accept256BitHash: true` /
  `accept_256_bit_hash=True`. The SDKs still do not sign. Vectors are shared
  with `crates/pqc-types` (`sdk_vectors_match_the_rust_encoder`). The
  TypeScript SDK computes SHA-3 itself (no new dependency) and SHA-2 with Web
  Crypto.

## [0.4.0] - 2026-11-30

Realigns both SDKs with the REST API of `pqcd` v0.4.0. Every method was run
against the public test network `viper-testnet-7`. **Breaking**: 0.3.0 could
not talk to that network at all, so nothing was kept for compatibility.

Published to npm and PyPI on 2026-12-01.

### Fixed

- **Python: every request was refused with HTTP 403.** The public API sits
  behind a CDN that rejects the default `Python-urllib` user agent. The client
  now sends `viper-pqchain-python/<version>`.
- Responses are parsed as the node serves them today: `/v1/status`
  (`fork_digest`, `syncing`, epoch fields; no `timestamp_ms`), `/v1/blocks/{height}`
  (flat block with `tx_hashes`), `/v1/txs/{hash}` (`fee_venom`, `op_type`),
  `/v1/accounts/{address}` (`balance`, `keys` as a count, `key_list`),
  `/v1/validators`, `/v1/attestations/{id}`.
- `submitTx` / `submit_tx` sends `{"encoding": "cbor-base64", "tx_bytes": …}`,
  the only encoding `POST /v1/txs` accepts. It takes the signed bytes.
- Errors: both body shapes the node uses (`{"error": "text"}` and
  `{"error": {"code", "message"}}`) are read; the message of the exception is
  the node's message.

### Added

- `getLatestBlock` / `get_latest_block`.
- `getFeeMarket` / `get_fee_market` (`GET /v1/fee-market`).
- `getArchivalRecords`, `getArchivalRecord` / `get_archival_records`,
  `get_archival_record`.
- Long-lived attestations (ADR-074): `Attestation.longTerm` / `long_term`
  with the 384/512-bit fingerprint and the two signature algorithms.
- `Account.keyList` / `key_list`.
- `ChainStatus.forkDigest` / `fork_digest`.
- `TESTNET_API_URL`; `DEFAULT_CHAIN_ID` is now `viper-testnet-7`.
- `normalizeHex32` / `normalize_hex32`: addresses, hashes and ids are
  validated before any request and accepted with `0x` or in uppercase.

### Changed

- `FeeCalculator` implements the node's formula
  (`required_fee_breakdown` in `crates/pqc-tx`): base fee, byte fee, signature
  class, gas, co-signature of long-lived attestations, heavy lane. It is built
  from `fee_params` of `/v1/fee-market`.
- `getAccountAttestations` / `get_account_attestations` returns
  `AttestationSummary` with the fields the node serves (`attester`,
  `content_hash`, `anchor_height`, `status`).
- `getProposal` / `get_proposal` returns `ProposalSummary`: the node serves the
  same body for the list and the single proposal.
- TypeScript: balances and fees are `bigint`.

### Removed

- `buildVaultCreate`, `buildVaultTransfer`, `buildAttestationCreate`,
  `buildValidatorRegister`, `buildValidatorExit` and their `build_*` Python
  twins. They produced JSON for a `pqcd sign-tx` command that does not exist:
  transactions are built and signed by `pqcd wallet`.
  `encodeTokenTransferPayload` / `encode_token_transfer_payload` stays.
- `getGovernanceParameters` / `get_governance_parameters`: the node has no
  `/v1/governance/parameters`.
- `getBlockByHash` / `get_block_by_hash`: the node looks blocks up by height.
- `venomToVpr`, `vprToVenom` and the Python twins: the VPR denomination was
  removed from the chain. Amounts are in venom.
- `VERIFIER_TEMPLATE_*` constants, unused by any call.

## [0.3.0] - 2026-04-25

Aligns the SDK surface with the 7 new public read endpoints landed in
pqcd `880e29c` (2026-04-25). All changes are additive — every 0.2.0
caller continues to compile and run unchanged. Two pre-existing methods
(`getValidator` / `get_validator`, `getAccountAttestations` /
`get_account_attestations`) had their return types widened to track the
new `{ "data": ... }` envelope and richer fields the server now exposes;
the method names, arg lists, and error semantics are unchanged.

### Added

- **7 typed read methods** aligned to pqcd `880e29c`:
  - `getAlgorithms` / `get_algorithms` — `GET /v1/algorithms`
  - `getAlgorithm` / `get_algorithm` — `GET /v1/algorithms/:alg_id`
  - `getValidator` / `get_validator` — `GET /v1/validators/:address`
    (now returns the richer `ValidatorDetail` with `consensus_pk_hex`,
    `node_id`, `registered_height`, `self_bond`, `tombstoned`)
  - `getAccountAttestations` / `get_account_attestations` —
    `GET /v1/accounts/:address/attestations` (now returns
    `AttestationSummary[]`)
  - `getProposals` / `get_proposals` — `GET /v1/governance/proposals`
  - `getProposal` / `get_proposal` —
    `GET /v1/governance/proposals/:proposal_id`
  - `getProposalVotes` / `get_proposal_votes` —
    `GET /v1/governance/proposals/:proposal_id/votes`

- **New types**: `AlgorithmEntry`, `ValidatorDetail`, `AttestationSummary`,
  `ProposalSummary`, `ProposalDetail`, `ProposalVotes`, `VoteRecord`.
  `AlgorithmEntry.benchmark_verify_per_sec` and `AlgorithmEntry.min_fee`
  are deliberately **optional** so the SDK works unchanged before AND
  after a parallel pqcd commit redacts those calibration-internal fields
  from the public response. Consumers that read those fields MUST
  null-check.

- **Envelope-aware error handling**: the `ViperError.code` field is now
  populated from both the legacy flat `{"error":"...","code":"..."}`
  shape and the new nested `{"error":{"code":"...","message":"..."}}`
  shape used by the 0.3.0 endpoints. Existing callers see no behavioural
  change for the older endpoints.

### Notes

- Backwards-compatible with 0.2.0 — no breaking changes. `Validator`
  (list shape) is retained alongside the new `ValidatorDetail`; the
  `Attestation` per-id shape is retained alongside the new
  `AttestationSummary`. The two methods whose return types widened
  (`getValidator`, `getAccountAttestations`) hit the same URLs they
  always did; the server changed, not the SDK contract.
- Cross-link to API.md sections that document each endpoint:
  - `/v1/algorithms` → API.md §"Algorithm Registry"
  - `/v1/validators/{address}` → API.md §"Validators / Detail"
  - `/v1/accounts/{address}/attestations` → API.md §"Accounts / Attestations"
  - `/v1/governance/proposals` → API.md §"Governance / Proposals"
  - `/v1/governance/proposals/{id}` → API.md §"Governance / Proposal Detail"
  - `/v1/governance/proposals/{id}/votes` → API.md §"Governance / Vote Roster"

### Packaging

- TypeScript `package.json`:
  - `version` → `0.3.0`.
  - `description` extended to mention the new public read surface.
  - `keywords` add `governance`, `algorithm-registry`.
- Python `pyproject.toml`:
  - `version` → `0.3.0`.
  - `description` extended to mention the new public read surface.
- Python `viper_pqchain/__init__.py`: `__version__ = "0.3.0"` and
  re-exports for the 7 new types.

## [0.2.0] - 2026-04-25

Published 2026-04-25T14:41Z to npm (`@v1p3r4llbl4ck/sdk@0.2.0`,
shasum `8bf90dbe401b4d41fbf60a0c2694c22f6d91205b`) and PyPI
(`viper-pqchain==0.2.0`, wheel + sdist) following the live launch
of `viper-pq-1` on the 3 dev hosts (commit `40712f0`). The 0.1.0
versions on both registries (published 2026-04-20 against the
viper-mainnet-1 / viper-devnet-2 era) stay available but track an
older chain_id and pre-ADR-053 type shapes; consumers should pin
0.2.0 from this release onwards.

### viper-pq-1 launch architecture (ADR-053) alignment

First release tracking the permanent `viper-pq-1` development chain. The
0.1.0 line targeted the retired `viper-devnet-2`/`-3` chain_ids and the
pre-ADR-053 protocol shape. This release migrates the SDK surface to
ADR-053 without breaking any existing call sites: every new field is
optional on read, every new method parameter has a backward-compatible
default. Consumers that were green on 0.1.0 stay green on 0.2.0.

#### Changed

- **chain_id default → `viper-pq-1`** (ADR-053 §T1.3, TASK-206). New
  exported constants: `DEFAULT_CHAIN_ID = "viper-pq-1"` and
  `DEFAULT_CHAIN_ID_HEX = "76697065722d70712d31"`. The TS smoke test's
  `VIPER_EXPECT_CHAIN_ID` env-var default flips from `viper-devnet-2`
  to `viper-pq-1`.

#### Added

- **`BlockHeader` v1 fields** (ADR-053 §T1.1, TASK-205). Optional fields
  on the SDK type, populated by ADR-053-aware nodes:
  - `header_version` — explicit `u16` version slot, viper-pq-1 emits `1`.
  - `timestamp_ns` — Unix nanoseconds as a decimal string (carries beyond
    year 2554, retiring the Bitcoin-2106/Ethereum-uint32 timestamp class).
  - `extension_root` — 32-byte Merkle commitment over the future
    key→value extension map. At v1 launch always the canonical
    `tagged_hash("VIPER-EXT-EMPTY-V1", &[])` (ADR-053 §T3.4 reservation).

- **`Account` smart-account fields** (ADR-053 §T3.5, TASK-205). Optional
  fields on the SDK type, populated by ADR-053-aware nodes:
  - `verifier_template_id` — `u16`. Default EOA template = `0x0001`.
  - `auth_data` — template-specific auth-data hex; MUST be empty under
    the EOA template.

  New exported constants: `VERIFIER_TEMPLATE_ID_EOA = 0x0001`,
  `VERIFIER_TEMPLATE_CORE_RESERVED_MAX = 0x000F`,
  `VERIFIER_TEMPLATE_GOV_MIN = 0x0010`.

- **Multi-dimensional fee market** (ADR-053 §T2.1, TASK-201). Optional
  `multi_dim_fee` field on `GovernanceParameters` plus a new exported
  `MultiDimFee` shape with `compute_base_fee_venom`, `storage_base_fee_venom`,
  `witness_base_fee_venom`, `contention_base_fee_venom`. The single-dimension
  scalar fields (`base_fee_venom`, `byte_fee_venom`, `sigverify_fee_venom`)
  are retained for backward compatibility — they mirror the compute
  dimension under ADR-053.

- **Storage fund** (ADR-053 §T2.2, TASK-199). Optional
  `storage_perpetual_cost_per_byte_venom` on `GovernanceParameters`;
  `FeeCalculator.estimate(...)` and `.estimate_from_cbor(...)` accept a new
  `storage_growth_bytes`/`storageGrowthBytes` parameter (default `0` for
  pure-compute txs); `FeeBreakdown` exposes a `storage_fee_venom`
  component.

#### Documentation

- Module docstrings clarify that the SDK does NOT compute signing
  preimages or addresses locally, so:
  - **ADR-053 §T1.2 ForkDigest** signing-domain prefix is enforced by
    `pqcd sign-tx`, not the SDK. Signing remains delegated to the Rust
    binary because no mature ML-DSA / SLH-DSA implementation exists in
    JavaScript or Python as of 2026.
  - **ADR-053 §T1.3 chain_id-bound address derivation** is enforced by
    the node; addresses come back from the node API already-derived and
    the SDK never recomputes them locally. (Knock-on: ADR-053 §T2.4 BIP340
    double-tagged hashing also lives entirely in `pqc-crypto`, not the
    SDK.)

#### Packaging

- TypeScript `package.json`:
  - `version` → `0.2.0`.
  - Added `repository`, `bugs`, `homepage` URLs (in line with the Python
    `pyproject.toml` `Homepage`).
  - `description` now references "viper-pq-1 launch architecture
    (ADR-053)" so the npm registry surfaces the alignment.
  - `keywords` extended with `viper-pq-1`, `slh-dsa`.
- Python `pyproject.toml`:
  - `version` → `0.2.0`.
  - Added `authors`, `readme = "README.md"`, `keywords`, `classifiers`
    (Apache-2.0, Python 3.9+ matrix, blockchain, post-quantum).
  - Added `Repository`, `Issues`, `Changelog` URLs alongside the
    existing `Homepage` + `Documentation`.
  - `description` now references "viper-pq-1 launch architecture
    (ADR-053)".

#### Out of scope (intentionally not changed — see "Documentation" above)

- Local signing preimages — SDK delegates to `pqcd sign-tx`.
- Local address derivation — SDK consumes already-derived addresses.
- Local tagged hashing primitive — not exposed by either SDK.
- BIP340 double-tagged hash — used inside the Rust `pqc-crypto` crate
  only; the SDK never invokes it.
- Light-client SDK — ADR-053 §T3.6 `SPEC-LIGHT-CLIENT-001` ships as the
  consensus rule + spec at launch; the light-verifier client is post-launch
  (will land in a future SDK release once the wire format stabilises).

## [0.1.0] - 2026-04-20

Initial publication. Targeted `viper-devnet-2` (pre-ADR-053). See git
history for details.
