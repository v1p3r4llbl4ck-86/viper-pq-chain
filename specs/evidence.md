# Evidence files (`viper-evidence-v1`)

Status: implemented in `crates/viper-evidence` (the verifier, Apache-2.0, no
node code), `crates/pqcd/src/evidence.rs` (the builder) and `pqcd evidence`.
Not a consensus rule: an evidence file is a reading of the chain, and nothing
here changes a block, a hash or a signature. Decision record: ADR-080.

## Why

`GET /v1/attestations/{id}` answers "this node says the attestation exists".
An evidence file answers the same question without the node: it carries the
attestation, the block that contains it, the signatures of the validators on
that block, and the chain of validator-set changes from genesis up to it. A
reader who holds the file and knows the genesis of the network checks all of
it with hash functions and two signature schemes (ML-DSA, FIPS 204; SLH-DSA,
FIPS 205), offline, with no node to ask and no software of ours to trust.

This document is meant to be enough to write that reader from nothing.

## Notation

- `||` is concatenation. `u16be(x)`, `u32be(x)`, `u64be(x)`, `u128be(x)` are
  the big-endian encodings of `x` on 2, 4, 8, 16 bytes.
- `SHAKE256(m, n)` is the first `n` bytes of SHAKE-256 (FIPS 202) over `m`.
- **Tagged hash.** `T(tag, data) = SHAKE256(SHAKE256(tag, 32) || SHAKE256(tag, 32) || data, 32)`.
  `tag` is an ASCII string, without terminator.
- **Framed tagged hash.** `F(tag; c1, c2, ...)` is `T(tag, chunk(c1) || chunk(c2) || ...)`
  with `chunk(c) = u64be(len(c)) || c`. A number written as a chunk, `n64(x)`,
  is `chunk(u64be(x))`, that is `u64be(8) || u64be(x)`.
- `opt(x)`: `chunk(0x00)` when `x` is absent, `chunk(0x01) || chunk(x)` when
  present.

## The file

One JSON object (RFC 8259), UTF-8. Conventions:

- a byte string is a hex string without prefix, written lowercase (a reader
  accepts either case);
- 128-bit integers (`balance`, `self_bond`) are decimal strings; every other
  integer is a JSON number;
- a field marked `?` is omitted when absent; unknown fields are ignored;
- algorithm ids are the numbers of the algorithm registry: `2` ML-DSA-65,
  `3` ML-DSA-87, `33` (0x0021) SLH-DSA-SHAKE-192s, `34` SLH-DSA-SHAKE-256s
  (`specs/transaction-envelope.md` §5a has the whole table).

```
{ "format": "viper-evidence-v1",
  "attestation_id": hex32,
  "network":   NETWORK,
  "handoffs":  [ { "block": BLOCK, "validators": VALIDATORS } ],
  "inclusion": { "block": BLOCK, "tx_index": u64, "tx_bytes": hex },
  "state":     { "block": BLOCK,
                 "account":     { "record": ACCOUNT,     "witness": WITNESS },
                 "attestation": { "record": ATTESTATION, "witness": WITNESS },
                 "validators":  VALIDATORS },
  "batch_proof"?: BATCH_PROOF }
```

| Object | Fields |
|---|---|
| `NETWORK` | `chain_id`: string · `fork_version`: u32 · `genesis_validators`: array of `{ address: hex32, consensus_alg_id: u16, consensus_pk: hex, node_id?: string, bond?: any }` · `rules_schedule`: array of `{ rules_version: u16, activation_height: u64 }` |
| `BLOCK` | `header`: `{ header_version: u16, height: u64, prev_hash: hex32, state_root: hex32, tx_root: hex32, timestamp: u64, proposer: hex, extension_root: hex32 }` · `tx_hashes`: array of hex32, in block order · `commit_signatures`: array of `{ validator_address: hex32, sig_alg_id: u16, round: u32, signature: hex }` |
| `WITNESS` | `leaf_count`: u64 · `first_index`: u64 · `leaves`: array of `{ category: u8, sort_key: hex, leaf_hash: hex }` · `left`: array of hex32 · `right`: array of hex32 |
| `VALIDATORS` | `records`: array of `VALIDATOR`, every validator record of the state whatever its status, ascending by `operator` · `witness`: `WITNESS` |
| `VALIDATOR` | `operator`: hex32 · `node_id`: string · `consensus_alg_id`: u16 · `consensus_pk`: hex · `self_bond`: decimal string · `status`: `candidate`, `active`, `jailed`, `unbonding` or `exited` · `unbonding_start_height?`: u64, present exactly when the status is `unbonding` · `registered_height`: u64 · `tombstoned`: bool |
| `ACCOUNT` | `address`: hex32 · `balance`: decimal string · `nonce`: u64 · `keys`: array of `{ alg_id: u16, key_version: u32, valid_from_height: u64, status: "pending", "active" or "revoked", allowed_tx_types: u32, public_key: hex }` · `policy_version`: u32 · `policy_hash?`: hex32 · `verifier_template_id`: u16 · `auth_data`: hex |
| `ATTESTATION` | `attestation_id`, `attester`, `subject`: hex32 · `attestation_type`: u16 · `content_hash`, `schema_id`: hex32 · `metadata_hash?`: hex32 · `anchor_height`: u64 · `expires_at_height?`: u64 · `status`: `active` or `revoked` · `revocation?`: `{ revoked_at_height: u64, revoker: hex32, revocation_reason_hash?: hex32 }` · `long_term?`: `{ fingerprint_alg: "sha3-384", "sha-384", "sha3-512" or "sha-512", fingerprint: hex, sig_alg_id: u16, sig_key_version: u32, cosig_alg_id: u16, cosig_key_version: u32 }` |
| `BATCH_PROOF` | a `viper-batch-proof-v1` file, verbatim ([document-batch.md](document-batch.md)) |

What each part is:

- `network` is the **trust anchor**: what defines the network at genesis.
  `rules_schedule` lists the rule upgrades (version, first block), oldest
  first; a block below the first entry is under rules version 1.
- `handoffs` lists, oldest first, **every** block after which the set of
  active validators differs from the set after the block before it, up to the
  state block. Each carries the block and all validator records of the state
  after it.
- `inclusion` is the block that contains the transaction (block `H`), the
  position of the transaction in it, and the transaction as the chain holds
  it (`tx_bytes`).
- `state` is a later block (block `T`, the tip when the file was made, `T ≥ H`)
  and three readings of the state after it: the attester's account, the
  attestation record, the validator records.

## Hashes

### Transaction, transaction root, block

- `tx_hash = SHAKE256(tx_bytes, 32)`. The attestation id **is** the hash of
  the transaction that created it.
- `tx_root = F("PQC-TX-ROOT-V1"; n64(count), tx_hash_1, ..., tx_hash_count)`.
- `block_hash = F("VIPER-BLOCK-HASH-V1"; n64(header_version), n64(height),
  prev_hash, state_root, tx_root, n64(timestamp), proposer, extension_root,
  n64(count), tx_hash_1, ..., tx_hash_count)`.

  The commit signatures are not part of the block hash.

### Network identity

- Leaf of a genesis validator:
  `F("VIPER-VALIDATOR-GENESIS-LEAF-V1"; address, u16be(consensus_alg_id), n64(len(consensus_pk)), consensus_pk)`.
- `genesis_validators_root = F("VIPER-VALIDATORS-ROOT-V1"; leaf_1, ..., leaf_n)`,
  leaves in ascending order of `address` (bytewise).
- `fork_digest = SHAKE256("VIPER-FORK-V1" || u32be(fork_version) || genesis_validators_root, 4)`.

`node_id` and `bond` of a genesis validator are not hashed.

Every signature below is bound to the fork digest, hence to the genesis
validators: change one byte of the anchor and no signature of the file
verifies.

### What a validator signs to finalize a block

- **Precommit** (rules version 3 and later):
  `T("VIPER-VOTE-V1", fork_digest || u64be(height) || u32be(round) || 0x02 || block_hash)`,
  `round` being the one written in that commit signature.
- **Legacy commit** (before rules version 3):
  `T("PQC-COMMIT-V1", fork_digest || u64be(height) || block_hash)`.

The message given to ML-DSA is that 32-byte value, with an empty context
string.

### State tree

The state after a block is a list of leaves in a fixed order, folded into
`state_root`:

- a leaf is the triple (`category`: one byte, `sort_key`, `leaf_hash`); the
  order is ascending `category`, then ascending `sort_key` (bytewise);
- node of a leaf: `T("VIPER-STATE-LEAF-V1", category || sort_key || leaf_hash)`;
- node of two children: `T("VIPER-STATE-BRANCH-V1", left || right)`;
- each level pairs nodes from the left; a level with an odd count pairs its
  last node **with itself**; the root is the single node of the last level
  (the node of the leaf itself when the tree has one leaf).

Categories a verifier reads (others exist and appear only as neighbours in a
witness, where they are opaque):

| `category` | Record | `sort_key` | `leaf_hash` |
|---|---|---|---|
| `1` | account | address (32 bytes) | account leaf hash |
| `2` | attestation | attestation id (32 bytes) | attestation leaf hash |
| `7` | validator | operator address (32 bytes) | validator leaf hash |

**Account leaf hash** = `F("PQC-ACCOUNT-LEAF-V1"; address, u128be(balance),
u64be(nonce), n64(number of keys), KEY..., u32be(policy_version),
opt(policy_hash), u16be(verifier_template_id), auth_data)`, where the keys are
taken in ascending `key_version` and each `KEY` is six chunks:
`u16be(alg_id), u32be(key_version), u64be(valid_from_height), status,
u32be(allowed_tx_types), public_key`; `status` is one byte: `0` pending, `1`
active, `2` revoked.

**Attestation leaf hash** = `F("PQC-ATTESTATION-LEAF-V1"; attestation_id,
attester, subject, u16be(attestation_type), content_hash, schema_id,
opt(metadata_hash), u64be(anchor_height), opt(u64be(expires_at_height)),
status, REVOCATION, LONG_TERM)`. `status` is one byte: `0` active, `1`
revoked. `REVOCATION` is `chunk(0x00)` when absent, else `chunk(0x01),
u64be(revoked_at_height), revoker, opt(revocation_reason_hash)`. `LONG_TERM`
is nothing when absent, else seven chunks: the two ASCII bytes `LT`, the
one-byte fingerprint algorithm (`1` SHA3-384, `2` SHA-384, `3` SHA3-512, `4`
SHA-512), `fingerprint`, `u16be(sig_alg_id)`, `u32be(sig_key_version)`,
`u16be(cosig_alg_id)`, `u32be(cosig_key_version)`.

**Validator leaf hash** = `F("PQC-VALIDATOR-LEAF-V1"; operator, node_id
(UTF-8), u16be(consensus_alg_id), n64(len(consensus_pk)), consensus_pk,
u128be(self_bond), u64be(registered_height), status, [u64be(unbonding_start_height)],
tombstoned)`. `status` is one byte: `0` candidate, `1` active, `2` jailed, `3`
unbonding, `4` exited. The bracketed chunk is there exactly when the status is
unbonding; a record with an unbonding start height and another status, or
unbonding without one, is invalid. `tombstoned` is one byte, `0` or `1`.

Every element between `;` and `)` above is one chunk.

### Witness

A `WITNESS` shows a run of consecutive leaves of the tree, at positions
`first_index` to `first_index + len(leaves) - 1` of `leaf_count`, and the
sibling hashes needed to fold them to the root. To compute the root:

1. Reject if `leaf_count` is 0, `leaves` is empty, or the last position is
   not below `leaf_count`. Let `lo = first_index`, `hi` = the last position,
   `width = leaf_count`, and `layer` = the nodes of the leaves, in order.
2. While `width > 1`:
   - if `lo` is odd, take the next hash of `left`, put it in front of `layer`,
     and subtract 1 from `lo`;
   - if `hi` is even: when `hi = width - 1` append a copy of the last node of
     `layer`, otherwise append the next hash of `right`; add 1 to `hi`;
   - replace `layer` by the branch nodes of its consecutive pairs;
   - halve `lo` and `hi` (rounding down); `width = ceil(width / 2)`.
3. Reject if a hash of `left` or `right` was not used, or `layer` is not one
   node. That node must equal the `state_root` of the block.

A single record (account, attestation) is a run of one leaf.

**The whole of a category.** For the validators the file must show that no
record was left out. The run holds every leaf of category 7 and one more leaf
on each side where the tree has one. A reader checks, on top of the root:

- (`category`, `sort_key`) is **strictly increasing** along the run;
- the first leaf has a category below 7, or `first_index` is 0;
- the last leaf has a category above 7, or its position is `leaf_count - 1`.

The leaves of category 7 in the run are then all the validators of that
state; `records` must have one record for each, in the same order, with
`operator` equal to the `sort_key` and a recomputed leaf hash equal to the
`leaf_hash`.

Strict ordering is what makes this sound. The tree pairs an odd last node
with itself, so the same node can be read at two positions; a run that used
that to hide a record, or a wrong `leaf_count`, would have to show a leaf
twice or out of order. `leaf_count` itself is **not** authenticated: a larger
value that leaves the shape of the path unchanged also verifies. Nothing in
the verification depends on it beyond the folding.

## Verification

Each step has a name; a failure is reported under that name. Stop at the
first failure.

**Network**

1. `format` — the file parses and `format` is `viper-evidence-v1`;
   `attestation_id` is 32 bytes.
2. `network.anchor` — `chain_id` is not empty; there is at least one genesis
   validator; each has a 32-byte address and a public key; no address twice.
   Compute `fork_digest`. `S`, the validator set in force, starts as the
   genesis validators: a map from address to (algorithm, public key).
3. `network.rules_schedule` — versions go 2, 3, ... by one; activation heights
   strictly increase. `rules(h)` is the version of the last entry with
   `activation_height ≤ h`, or 1.
4. `network.known` — if the reader has the network compiled in under this
   `chain_id`, the fork digest must be the known one and the known schedule a
   prefix of the file's. `viper-testnet-7`: fork digest `49a43db8`, rules 2
   from block 2400, 3 from 2500, 4 from 4000 (`genesis/viper-testnet-7/genesis.json`).
5. `network.genesis_file` — if the reader was given a genesis file (JSON with
   `chain_id`, `fork_version`, `genesis_validators`): same chain id, same
   fork version, same set of (address, algorithm, public key).

A file that passes neither 4 nor 5 is consistent with *some* genesis, not
with a known one: a reader must say so loudly.

**Blocks.** Two procedures, used below for each block of the file.

*Header* of a block: `height ≥ 1`; `prev_hash`, `state_root`, `tx_root`,
`extension_root` are 32 bytes, every transaction hash is 32 bytes; `tx_root`
is the one recomputed from `tx_hashes`; `header_version = rules(height)`.
Then compute `block_hash`.

*Quorum* of a block under a set `S` of `n` validators: there is at least one
commit signature; no validator signs twice; every signer is in `S`; **every**
signature verifies (ML-DSA, with the signer's key in `S`) over the precommit
value — or, only when `header_version < 3`, over the precommit value or the
legacy commit value; the number of signatures is at least `floor(2n / 3) + 1`.

The set that signs block `X` is the set of active validators in the state
after block `X - 1` (the genesis validators for block 1): a block is decided
by the validators its parent state names.

**Handoffs**, in file order:

6. `handoffs.order` — heights strictly increase and none is above `T`.
7. `handoffs.header`, 8. `handoffs.quorum` — header, then quorum under `S`
   (the set *before* this change).
9. `handoffs.witness` — the witness folds to the block's `state_root` and
   shows the whole of category 7.
10. `handoffs.records` — the records are the leaves, as above.
11. `handoffs.change` — the new set, the records with status `active` as
    (operator → algorithm, public key), differs from `S`. It becomes `S`.

**The block of the transaction** (`H`), under the set in force after the
last handoff with a height **strictly below** `H`:

12. `inclusion.header`, 13. `inclusion.quorum`.
14. `inclusion.tx_index` — `tx_hashes[tx_index]` exists and equals
    `attestation_id`.
15. `inclusion.tx_hash` — `SHAKE256(tx_bytes, 32)` equals `attestation_id`.

**The transaction**

16. `tx.decode` — `tx_bytes` decodes as a transaction envelope
    (`specs/transaction-envelope.md`: a CBOR map with integer keys 1 to 12)
    and encoding it again gives the same bytes.
17. `tx.chain_id` — the envelope's `chain_id` is the anchor's, as UTF-8 bytes.
18. `tx.msg_type` — `0x0100` (`attestation_create`) or `0x0103`
    (`attestation_create_lt`).

**The state block** (`T`), under the set in force after the last handoff
with a height strictly below `T`:

19. `state.height` — `T ≥ H`.
20. `state.header`, 21. `state.quorum`.
22. `blocks.consistent` — two blocks of the file at the same height have the
    same hash.
23. `state.validators.witness`, 24. `state.validators.records` — as for a
    handoff, against `T`'s `state_root`.
25. `state.validator_set` — the active set of those records is the set after
    the last handoff. A change left out of `handoffs` fails here.
26. `state.account.witness` — a run of exactly one leaf, category 1,
    `sort_key` = the record's address, folding to `T`'s `state_root`.
27. `state.account.leaf` — the recomputed account leaf hash is the `leaf_hash`.
28. `state.account.sender` — the address is the envelope's `sender`.
29. `state.attestation.witness`, 30. `state.attestation.leaf` — the same for
    category 2 and the attestation id.
31. `state.attestation.matches_tx` — the record is the one this transaction
    made: `attestation_id`; `attester` = sender; `anchor_height` = `H`; and
    from the payload `subject`, `attestation_type`, `schema_id`,
    `metadata_hash`, `expires_at_height`. For `attestation_create` (payload:
    CBOR map, keys 1 subject, 2 attestation_type, 3 content_hash, 4 schema_id,
    5 metadata_hash, 6 expires_at_height) also `content_hash`, and `long_term`
    is absent. For `attestation_create_lt` (payload keys 1 to 10,
    `crates/pqc-types/src/attestation_lt.rs`): `long_term` holds the payload's
    fingerprint algorithm and fingerprint, the envelope's `sig_alg_id` and
    `sig_key_version`, the payload's `cosig_alg_id` and `cosig_key_version`,
    and `content_hash = SHAKE256("VIPER-ATTEST-LT-FP-V1" || alg || fingerprint, 32)`
    with `alg` the one-byte id.

**Signatures of the attester**, with keys taken from the proven account:

32. `signature.key` — the key rule below, for (`sig_key_version`, `sig_alg_id`).
33. `signature.envelope` — the envelope signature verifies over
    `T("PQC-TX-V1", fork_digest || CBOR(map of keys 1 to 11))`, key 7
    (`fee_tip`) written as 0 when the envelope omits it
    (`specs/transaction-envelope.md` §8).
34. `cosignature.key`, 35. `cosignature.signature` — long-term attestations
    only: the key rule for (`cosig_key_version`, `cosig_alg_id`), and the
    co-signature (SLH-DSA) over the byte string
    `"VIPER-ATTEST-LT-COSIG-V1" || fork_digest || sender || u64be(nonce) ||
    subject || u16be(attestation_type) || alg || len || fingerprint ||
    schema_id || M || E || u16be(cosig_alg_id) || u32be(cosig_key_version)`,
    where `alg` and `len` are one byte each, `M` is `0x00` or `0x01 ||
    metadata_hash`, `E` is `0x00` or `0x01 || u64be(expires_at_height)`. This
    string is signed as it is, not hashed first.

**Key rule.** The account holds exactly one key with that `key_version`; its
`alg_id` is the one named; `valid_from_height ≤ H`; `allowed_tx_types` has
bit 1 (value 2, attestations) set; its status in the state after `T` is not
`pending`. A key that is `revoked` at `T` does **not** fail the verification:
the signature was valid when the block was decided, and the report says the
key was revoked later. (A key's fields other than its status never change,
and keys are never removed from an account.)

**Batch and document**

36. `batch.proof` — only with `batch_proof`: `format` is
    `viper-batch-proof-v1`, `tree_hash` is `sha3-384`, `schema_id` is the
    batch schema id; an `anchor`, if present, names this `chain_id` and this
    attestation; the path folds the document's leaf to `root`
    ([document-batch.md](document-batch.md)).
37. `batch.anchored` — the attestation is long-term, its fingerprint
    algorithm is `sha3-384`, its fingerprint is `root`, and its `schema_id`
    is the batch schema id.
38. `document.fingerprint` — only when the reader has the document: its
    digest, under the algorithm the proof names for it (with a batch proof)
    or the attestation's `fingerprint_alg` (without), equals the proof's
    document fingerprint or the attested fingerprint. For a plain
    `attestation_create` the chain names no algorithm: only a digest computed
    by the reader can be compared, with `content_hash`.

## What to report

The network (chain id, fork digest, whether it was compared with a known
network or a genesis file); the attester; the fingerprint and its algorithm;
height and time of block `H`; the validators that signed `H`, out of how
many; the status of the attestation and of the two keys **as of block `T`**,
with the revocation data if revoked; whether `T ≥ expires_at_height`; the
checks done and those skipped.

**Time.** `timestamp` is what the proposer wrote, accepted by the validators:
Unix nanoseconds when `rules(height) ≥ 2`, Unix seconds before.

## Trust limits

An evidence file proves less than "this is true". It proves that the given
genesis validator set, through an unbroken chain of quorum signatures, leads
to a block that contains this transaction and to a state that holds this
record. What stays outside:

- **The genesis is the root of trust.** The file states its own anchor. A
  forger can make a whole file under validators of their own; it verifies,
  against *their* genesis. The reader must get the genesis (or the fork
  digest) of the real network from somewhere else.
- **Old keys.** A quorum of the keys of a *past* validator set — keys that
  may be retired, sold or stolen years later — can sign another history from
  the point where they were in force, and a file built on it verifies
  (long-range forgery). Nothing outside the chain anchors its history yet;
  anchoring it elsewhere is future work. Evidence from independent nodes, or
  kept from the time of the attestation, narrows this.
- **`T` is not today.** The status (active, revoked) and the keys are as of
  block `T`, the tip when the file was made. A revocation after `T` is not in
  the file; a file with an older `T` can be presented in its place. Fetch a
  fresh file to learn the present status.
- **One operator.** `viper-testnet-7` is a test network whose validators are
  run by a single operator. A quorum there is one party's word.
- **Time** is the proposer's clock.
- **The algorithms.** ML-DSA finalizes the blocks; if it falls, block
  signatures can be forged. The SLH-DSA co-signature of a long-term
  attestation still binds the attester's key to the document, but no longer
  to a block.

## Where it comes from

- `GET /v1/evidence/{attestation_id}` on a node (`docs/openapi.yaml`). The
  node needs a validator-set history that reaches back to genesis; one that
  lacks it answers 503 until `pqcd evidence reindex <node.json>` is run with
  the node stopped.
- `pqcd evidence fetch --node <url> --attestation <id> [--batch-proof <proof.json>] --out <file>`
  fetches it, adds the batch proof, and verifies before writing.
- `pqcd evidence verify <file> [--file <document> | --fingerprint <hex>] [--genesis <genesis.json>] [--json]`
  uses no network.

## Tests

`crates/viper-evidence/src/tests.rs` (every check, every tamper, the fork
digest of `viper-testnet-7` recomputed from its genesis file);
`crates/pqc-state/tests/evidence_cross.rs` and
`crates/pqc-consensus/src/evidence_cross_tests.rs` (the hashes here against
the node's own); `crates/pqcd/tests/evidence_api.rs` and
`crates/pqcd/tests/evidence_devnet.rs` (real networks, the second with
independent validators under rules version 4 and a validator that joins).
