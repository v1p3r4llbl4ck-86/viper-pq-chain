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
  `48` (0x0030) the composite ML-DSA-65 + ECDSA P-384 of rules version 6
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
  "batch_proof"?: BATCH_PROOF,
  "object_proof"?: OBJECT_PROOF,
  "anchors"?:     ANCHORS }
```

| Object | Fields |
|---|---|
| `NETWORK` | `chain_id`: string · `fork_version`: u32 · `genesis_validators`: array of `{ address: hex32, consensus_alg_id: u16, consensus_pk: hex, node_id?: string, bond?: any }` · `rules_schedule`: array of `{ rules_version: u16, activation_height: u64 }` |
| `BLOCK` | `header`: `{ header_version: u16, height: u64, prev_hash: hex32, state_root: hex32, tx_root: hex32, timestamp: u64, proposer: hex, extension_root: hex32 }` · `tx_hashes`: array of hex32, in block order · `commit_signatures`: array of `{ validator_address: hex32, sig_alg_id: u16, round: u32, signature: hex }` |
| `WITNESS` | `leaf_count`: u64 · `first_index`: u64 · `leaves`: array of `{ category: u8, sort_key: hex, leaf_hash: hex }` · `left`: array of hex32 · `right`: array of hex32 |
| `VALIDATORS` | `records`: array of `VALIDATOR`, every validator record of the state whatever its status, ascending by `operator` · `witness`: `WITNESS` · `classical_keys`?: `{ records: array of CLASSICAL_KEY, witness: WITNESS }`, every classical key record of the state (rules version 5 and later, ADR-088), ascending by `operator` |
| `CLASSICAL_KEY` | `operator`: hex32 · `composite_alg_id`: u16 (`48`) · `classical_pk`: hex, 97 bytes · `registered_at_height`: u64 · `retired`?: array of `{ classical_pk: hex, retired_at_height: u64 }`, the keys it replaced, oldest first |
| `VALIDATOR` | `operator`: hex32 · `node_id`: string · `consensus_alg_id`: u16 · `consensus_pk`: hex · `self_bond`: decimal string · `status`: `candidate`, `active`, `jailed`, `unbonding` or `exited` · `unbonding_start_height?`: u64, present exactly when the status is `unbonding` · `registered_height`: u64 · `tombstoned`: bool |
| `ACCOUNT` | `address`: hex32 · `balance`: decimal string · `nonce`: u64 · `keys`: array of `{ alg_id: u16, key_version: u32, valid_from_height: u64, status: "pending", "active" or "revoked", allowed_tx_types: u32, public_key: hex }` · `policy_version`: u32 · `policy_hash?`: hex32 · `verifier_template_id`: u16 · `auth_data`: hex |
| `ATTESTATION` | `attestation_id`, `attester`, `subject`: hex32 · `attestation_type`: u16 · `content_hash`, `schema_id`: hex32 · `metadata_hash?`: hex32 · `anchor_height`: u64 · `expires_at_height?`: u64 · `status`: `active` or `revoked` · `revocation?`: `{ revoked_at_height: u64, revoker: hex32, revocation_reason_hash?: hex32 }` · `long_term?`: `{ fingerprint_alg: "sha3-384", "sha-384", "sha3-512" or "sha-512", fingerprint: hex, sig_alg_id: u16, sig_key_version: u32, cosig_alg_id: u16, cosig_key_version: u32 }` |
| `BATCH_PROOF` | a `viper-batch-proof-v1` file, verbatim ([document-batch.md](document-batch.md)) |
| `OBJECT_PROOF` | a `viper-object-proof-v1` file, verbatim ([imprint.md](imprint.md)). Never together with `batch_proof` |
| `ANCHORS` | `first_height`, `last_height`: u64 · `path`: array of hex32 · `ots?`: array of `{ calendar: string, proof: hex }` · `tsa?`: array of `{ url: string, token: hex }` — see [External anchors](#external-anchors) |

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

**From rules version 6** (`header_version ≥ 6`, ADR-088) a commit signature
has `sig_alg_id = 48` and is 3 405 bytes, `mldsa (3309) || r (48) || s (48)`.
With `V` the 32-byte value above and
`M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA65-ECDSA-P384-SHA512" || 0x00 || SHA-512(V)`,
it is valid when **both** hold: ML-DSA-65 verifies `mldsa` over `M'` with the
context string `COMPSIG-MLDSA65-ECDSA-P384-SHA512` under the signer's
consensus key, and ECDSA P-384 with SHA-384 verifies (`r`, `s`), `s` at most
half the group order, over `M'` under the signer's classical key
(`specs/account-keyset-registry.md` §6.3.1).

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
| `18` (0x12) | classical key of a validator | operator address (32 bytes) | classical key leaf hash |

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

**Classical key leaf hash** = `F("VIPER-CLASSICAL-KEYS-V1"; operator,
u16be(composite_alg_id), n64(len(classical_pk)), classical_pk,
u64be(registered_at_height), n64(number of retired keys), RETIRED...)`, each
`RETIRED` being two chunks: `classical_pk, u64be(retired_at_height)`.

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

1. `format` — the file parses and `format` is `viper-evidence-v1`, or `viper-evidence-v2` when the attestation record carries `relations` (below): a record with versions or links under the name `v1`, or one without under `v2`, fails here;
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
When `header_version ≥ 6` every signature must be the composite of the
previous section, under the signer's consensus key (which must be ML-DSA-65)
and the classical key `S` has for it; a signer without a classical key in
`S`, or a signature of another algorithm, fails the block.

*Classical keys* of a `VALIDATORS` object: when `classical_keys` is present,
its witness folds to the same `state_root` and shows the whole of category
`0x12` (as for category 7), and each record hashes to its leaf. The set `S`
is then (operator → algorithm, public key, classical key or none). When it is
absent the set has no classical keys: right for every state before rules
version 5, and a file that leaves the keys out of a later state fails at the
quorum of the first block of version 6, because no signer has a key.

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

**Objects** ([imprint.md](imprint.md)). These two run before 38 and keep
the numbers they got when they were added. They apply when the attestation is
long-term with a `sha3-384` fingerprint and its `schema_id` is the blob or
the tree schema id, or when the file has an `object_proof`.

44. `object.proof` — only with `object_proof`: `format` is
    `viper-object-proof-v1`; an `anchor`, if present, names this `chain_id`
    and this attestation; every step leads to the imprint of the object above
    it, the first to `root.imprint`. A proof that ends at a chunk needs the
    bytes of that chunk from the reader and fails without them.
45. `object.anchored` — only with `object_proof`: the attestation's
    fingerprint is `root.imprint` and its `schema_id` is the one of
    `root.kind`.

For such an attestation 38 compares objects, not digests: what the reader
gives (a file is a blob, a folder is a tree, or 48 bytes of imprint) must
have the kind and the imprint of the part the proof is about, or of the
object attested when there is no proof. With a proof that ends at a chunk,
38 passes when 44 does: the bytes given are that chunk.

## External anchors

Optional, and **not run on any public network**: `viper-testnet-7` has them switched off
(`anchors.enabled: false` in `GET /v1/status`), so its evidence files carry none. The format
and the verifier keep them. They answer one question the chain cannot answer about itself:
*when, at the latest, did block `H` exist?* A block hash is committed to two
kinds of outside witness that do not depend on the validators' keys: the
Bitcoin chain, through OpenTimestamps, and time-stamping authorities
(RFC 3161). Committing every block would be thousands of requests a day, so
blocks are committed by **windows**.

These are not the on-chain proof anchors of `/v1/proofs/{anchor_id}`
(`proof_anchor` transactions), which put somebody's hash *into* the chain.
External anchors put the chain's hashes *outside* it.

### Window, root, digest

A window is a run of consecutive heights `a..=b`, `1 ≤ a ≤ b`,
`b − a + 1 ≤ 2^20`. A node with `window_blocks = W` anchors window `k ≥ 0`,
heights `kW + 1 ..= (k+1)W`, once block `(k+1)W` exists. The verifier does
not need `W`: the file states `a` and `b`, and both are hashed.

SHA-256 throughout (see ADR-081 for why not SHAKE here). Byte strings are
concatenated; `u64be` is 8 bytes big-endian; the three tags are ASCII
without terminator.

```
leaf(h)    = SHA-256( "VIPER-ANCHOR-LEAF-V1" ‖ u64be(h) ‖ block_hash(h) )
node(l, r) = SHA-256( "VIPER-ANCHOR-NODE-V1" ‖ l ‖ r )
root       = fold( leaf(a), leaf(a+1), ..., leaf(b) )
digest     = SHA-256( "VIPER-ANCHOR-WINDOW-V1" ‖ fork_digest ‖ u64be(a) ‖ u64be(b) ‖ root )
```

`fold`: while the level has more than one hash, pair them from the left,
`node(x0, x1), node(x2, x3), ...`; a last hash without a partner goes up
**unchanged** (it is not paired with itself). The single hash left is the
root; a window of one block has `root = leaf(a)`.

`digest`, 32 bytes, is what is anchored. It binds the network (`fork_digest`,
4 bytes), the bounds and every block hash of the window, each at its height.

**Path.** `path` lists the sibling hashes from the leaf of `H` to the root,
bottom up. A level where the node has no partner contributes nothing. With
`i = H − a` and `n = b − a + 1`, and `x = leaf(H)`:

```
while n > 1:
    if i is odd:        x = node(next(path), x)
    else if i + 1 < n:  x = node(x, next(path))
    (else: x goes up unchanged)
    i = i / 2 ;  n = (n + 1) / 2
```

All of `path` must be consumed, no more and no less; then `x` is the root.
The shape is fixed by `(i, n)`, both hashed into what is anchored, so a path
cannot be read as another position.

**Test vector.** `fork_digest = 49a43db8` (that of `viper-testnet-7`),
`a = 601`, `b = 605`, `block_hash(h) = SHA-256("viper-anchor-test-vector" ‖ u64be(h))`:

```
root   = 483e8685d9382e094cd32e82916a9a4b7ef8f67c663ac4f703bdd5e92cb0d8cd
digest = 5426113672155072cea667cb9177c10dc54e6d7ab185543408762a899fad2851
```

The path of `H = 605` has one hash; those of 601 to 604 have three.

### OpenTimestamps proof

`ots[].proof` is a detached OpenTimestamps file, the same bytes the
reference client writes as `.ots` (`ots info` and `ots verify` read them
once they are written to a file). `calendar` is the URL the proof was asked
from; it is a label, nothing is verified through it.

`varuint`: unsigned LEB128 (7 bits per byte, least significant group first,
high bit set on all bytes but the last). `varbytes`: `varuint` length, then
that many bytes.

```
file      = magic ‖ varuint(1) ‖ 0x08 ‖ digest[32] ‖ timestamp
magic     = 00 "OpenTimestamps" 00 00 "Proof" 00 bf 89 e2 e8 84 e8 92 94      (31 bytes)
timestamp = item, with every item but the last preceded by 0xff
item      = 0x00 ‖ tag[8] ‖ varbytes(payload)        attestation on the current message
          | op ‖ timestamp                           continue from op(current message)
```

The version is 1 and the file hash operation is `0x08` (SHA-256); the digest
after it is the first message, and must equal the window digest.

| Op | Byte | Result |
|---|---|---|
| SHA-256 | `08` | `SHA-256(msg)` |
| RIPEMD-160 | `03` | `RIPEMD-160(msg)` |
| append | `f0` ‖ `varbytes(x)` | `msg ‖ x` |
| prepend | `f1` ‖ `varbytes(x)` | `x ‖ msg` |

Any other operation byte fails the proof by name: SHA-1 (`02`), Keccak-256
(`67`), reverse (`f2`) and hexlify (`f3`) exist in the format and are
refused here — a proof that goes through SHA-1 is not evidence, and the
calendars do not produce the others on the Bitcoin path. Limits: a message
at most 4096 bytes, depth at most 256, the whole proof at most 64 KiB, `x`
between 1 and 4096 bytes.

| Attestation | Tag | Payload | Meaning |
|---|---|---|---|
| Bitcoin | `05 88 96 0d 73 d7 19 01` | `varuint(height)` | the current message, 32 bytes, is the Merkle root of the Bitcoin block at `height`, in the byte order of the block header |
| pending | `83 df e3 0d 2e f9 0c 8e` | `varbytes(uri)` | the calendar at `uri` promises to commit the current message; `GET <uri>/timestamp/<hex(message)>` returns the continuation (a `timestamp` whose first message is this one) once Bitcoin has confirmed |
| other | any | any | kept, ignored |

A proof with at least one Bitcoin attestation is **complete**; with only
pending ones, **pending**. A pending proof proves nothing yet: it is a
promise of the calendar. It is kept in the file because it becomes complete
by adding bytes, not by changing them.

**The Bitcoin header.** A header is 80 bytes: the Merkle root is bytes
36..68, the time is bytes 68..72 (u32 little-endian, Unix seconds), `nBits`
bytes 72..76 (little-endian). Its block hash is `SHA-256(SHA-256(header))`.
Block explorers print hashes and Merkle roots byte-reversed; the report
prints them that way too. A reader checks a complete proof by comparing the
Merkle root the proof ends in with that of block `height` of the Bitcoin
chain, from a source they trust — a node of their own, several explorers.
The verifier makes no network request. Given a header, it checks that the
Merkle root is the one the proof ends in and that the header's hash meets
the target its own `nBits` states, itself not above the limit `1d00ffff`.
**It does not check that the header is in the Bitcoin chain**: a header with
real proof of work at an invented time costs a fortune at today's
difficulty and almost nothing at the difficulty of 2009, and the header
alone does not say which. Compare the block hash the report prints.

A proof whose operations were altered still replays: it ends in *another*
Merkle root, which no Bitcoin block has. Offline, with no header, that
cannot be told from a good proof. The check is the comparison above.

### Time-stamp (RFC 3161)

`tsa[].token` is the DER of what the authority answered: a `TimeStampResp`
(status, then token) or the bare token (a CMS `ContentInfo` holding
`SignedData`). `url` is a label. Strict DER only; at most 64 KiB.

The verifier checks, in this order:

1. a `TimeStampResp` has status `granted` (0) or `grantedWithMods` (1);
2. the content is `SignedData` whose encapsulated content type is
   `id-ct-TSTInfo`; `TSTInfo.version` is 1;
3. `messageImprint` is SHA-256 and equals the window digest;
4. there is exactly one `SignerInfo`; its certificate is in the token
   (issuer and serial number, or subject key identifier);
5. the signed attributes are present; `content-type` is `id-ct-TSTInfo`;
   `message-digest` equals the digest of the `TSTInfo` bytes under the
   signer's digest algorithm (SHA-256, SHA-384 or SHA-512);
6. the signed `signingCertificateV2` (or `signingCertificate`, SHA-1, as
   RFC 3161 first defined it) attribute names that certificate by its hash;
7. the certificate has the `timeStamping` extended key usage and was valid
   at `genTime`;
8. the signature over the DER of the signed attributes (as `SET OF`)
   verifies under the certificate's key: RSA PKCS#1 v1.5 (2048 bits or
   more) or ECDSA on P-256 or P-384.

RSASSA-PSS, EdDSA and post-quantum signatures are refused by name, not
skipped. `genTime` (seconds; fractions dropped) is the time of the anchor.

Steps 1 to 8 prove that *whoever holds the key of the certificate inside the
token* signed that digest at that time. Anyone can make such a token. The
report therefore prints the signer's subject, issuer and the SHA-256 of the
certificate, to compare with what the authority publishes. With one or more
trusted certificates given (`--tsa-cert`), the verifier also builds a chain
from the signer's certificate to one of them — the same certificate, or its
issuer through at most 8 certificates carried in the token, each a
certification authority valid at `genTime`, each signature checked. No
revocation is checked (there is no network), and no name or policy
constraints.

### Checks

They follow check 38. Without an `anchors` section all five are skipped —
unless the reader gave a Bitcoin header or a trusted certificate, which
then fails under 41 or 43: a reader who asks for a check must not get a
report that silently lacks it.

39. `anchors.window` — the section has at least one proof or time-stamp;
    `1 ≤ first_height ≤ H ≤ last_height`, the window is at most `2^20`
    blocks; every path hash is 32 bytes; the path, from
    `leaf(H) = SHA-256("VIPER-ANCHOR-LEAF-V1" ‖ u64be(H) ‖ block_hash(H))`
    with the block hash of check 12's block, is consumed exactly. Compute
    `digest` with the `fork_digest` of check 2.
40. `anchors.ots` — every proof parses, is a proof of `digest`, and ends in
    at least one Bitcoin or pending attestation; a Bitcoin attestation is on
    a 32-byte message. Skipped when there is no proof.
41. `anchors.bitcoin_header` — only when headers are given: each one has the
    Merkle root of a Bitcoin attestation of the file and valid proof of
    work. A header that matches no attestation fails. Skipped otherwise.
42. `anchors.tsa` — every time-stamp passes steps 1 to 8 above against
    `digest`. Skipped when there is none (and when the verifier was built
    without the `tsa` feature: the report then counts them as unchecked).
43. `anchors.tsa_trust` — only when trusted certificates are given: at
    least one time-stamp chains to one of them. Those that do not are
    reported and not counted. Skipped otherwise.

### What the anchors establish

`existed before` in the report is the earliest of: `genTime` of the
time-stamps that passed (only the trusted ones, when trust was asked for),
and the time of the Bitcoin headers that were given and checked. A complete
OpenTimestamps proof without a header contributes a block height to look up,
not a time.

- With a time-stamp checked against a certificate the reader trusts: block
  `H` existed at `genTime`, on the word of that authority. One party, a
  classical signature (RSA or ECDSA): it holds as long as that signature
  scheme and that key do.
- With a complete proof and the Bitcoin block compared: block `H` existed
  when that Bitcoin block was mined, on the proof of work since. No
  signature is involved; SHA-256 (and RIPEMD-160 where a proof uses it)
  must keep second-preimage resistance.
- Without either comparison the anchors are self-described and bound
  nothing; the report says which of the two is missing.

The anchors do not say that the history is *the* history of the network —
that is still the genesis and the quorum signatures. They say that this
block was fixed by a certain time, so that keys compromised after that time
cannot have produced it. They also say nothing about block `T`: the status
of the attestation is as of `T`, and `T` is in a window that is not closed
when the file is made.

## What to report

The network (chain id, fork digest, whether it was compared with a known
network or a genesis file); the attester; the fingerprint and its algorithm;
height and time of block `H`; the validators that signed `H`, out of how
many; the status of the attestation and of the two keys **as of block `T`**,
with the revocation data if revoked; whether `T ≥ expires_at_height`; the
checks done and those skipped.

The external anchors, in a section of their own: the window, its digest,
each OpenTimestamps proof (complete or pending; for a complete one the
Bitcoin block height and the Merkle root that block must have, and whether
a header was given and checked), each time-stamp (time, signer, SHA-256 of
the signer's certificate, whether it leads to a certificate the reader
trusts), and the earliest verified time before which block `H` existed. A
file without anchors says so in that section.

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
  (long-range forgery). A file **without** `anchors` has nothing against
  this. A file **with** anchors bounds it in time: block `H` is proven to
  have existed before the time of a verified time-stamp, or before a
  Bitcoin block, so a forged history would have had to be made, and
  anchored, by then — before the keys were old. The bound is as good as
  what the reader checked: see [what the anchors establish](#what-the-anchors-establish).
  Evidence from independent nodes, or kept from the time of the
  attestation, narrows this further.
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
- `pqcd evidence verify <file> [--file <document> | --fingerprint <hex>] [--genesis <genesis.json>] [--bitcoin-header <hex|file>]... [--tsa-cert <file>]... [--json]`
  uses no network.
- The `anchors` section is there when the node that built the file has an
  anchor of the window of block `H` (`anchors.enabled` in its
  configuration, or `pqcd anchor run`). A window is anchored only after its
  last block: an attestation gets its anchors up to one window later, and
  its OpenTimestamps proof completes some hours after that. Fetch again.

## Tests

`crates/viper-evidence/src/tests.rs` (every check, every tamper, the fork
digest of `viper-testnet-7` recomputed from its genesis file);
`crates/pqc-state/tests/evidence_cross.rs` and
`crates/pqc-consensus/src/evidence_cross_tests.rs` (the hashes here against
the node's own); `crates/pqcd/tests/evidence_api.rs` and
`crates/pqcd/tests/evidence_devnet.rs` (real networks, the second with
independent validators under rules version 4 and a validator that joins).
External anchors: `crates/viper-evidence/src/tests/anchors.rs` (the test
vector above, real OpenTimestamps proofs, a real time-stamp, every tamper),
`crates/pqc-tsa/src/token.rs`, `crates/pqcd/src/anchors/tests.rs` and
`crates/pqcd/tests/anchors_e2e.rs` (a node, a calendar and an authority on
the loopback).

## Versions and links (`viper-evidence-v2`)

From rules version 9 an attestation record may carry the place of the
attestation among the versions of its object and what it points at
(`specs/imprint.md`, part 2). The evidence of such a record is the same file
with `"format": "viper-evidence-v2"` and one more object in
`state.attestation.record`:

```json
"relations": {
  "version":   { "origin": "<hex32>", "version": 2, "previous": "<hex32>" },
  "successor": "<hex32>",
  "links":     [ { "relation": 3, "target": "<hex32>" } ]
}
```

Each member is present only when the record has it. The leaf of the record
is recomputed with them (chunks `VN`, `NX`, `LK`), so the state witness
proves them as it proves the status. The check that compares the record with
the transaction also requires `version.previous` to be the `previous` of the
payload and `links` to be its `links`, in the same order. `origin`,
`version` and `successor` are the chain's own: nothing in the transaction
states them, the state root does.

The report gains `attestation.relations` (`origin`, `version`, `previous`,
`successor`, `links` with the name of each known relation), and a warning
when the record has a successor: the file is then not about the last version
of the object as of its state block.

A record without relations is written and read as `viper-evidence-v1`,
unchanged. A verifier older than v0.25.0 refuses a `viper-evidence-v2` at
check 1.

## Bundles (`viper-evidence-bundle-v1`)

A `previous` and a link are attestation ids. The evidence of the attestation
that carries them proves that it names them, not what they are: that is in
the evidence of each. A bundle puts those files beside the first, so a reader
with no network can go from a result to the model it came from and to the
data the model was trained on (`specs/imprint.md`, part 3).

```json
{
  "format":   "viper-evidence-bundle-v1",
  "evidence": { "format": "viper-evidence-v2", "...": "..." },
  "linked":   [ { "format": "viper-evidence-v2", "...": "..." } ]
}
```

`evidence` is the file the bundle is about. `linked` holds at most 256
evidence files, each complete and unchanged, in the order the maker followed
the pointers. A bundle with no `linked` says what its `evidence` says alone.

`pqcd evidence fetch --follow <depth>` makes one: it fetches the evidence of
the targets of the first, then of the targets of those, `depth` times (1 to
64), verifies each file as it arrives and the bundle before it writes it. A
target the node cannot give evidence for is left out and named.

### Checks

The verifier runs every check of "Verification" on `evidence` with the
options given, and on each of `linked` with the same genesis file and no
document. Then, with nothing fetched:

1. `bundle.format` — the file parses, `format` is `viper-evidence-bundle-v1`,
   `linked` has at most 256 files, no attestation is in the bundle twice.
2. `bundle.member` — each file of `linked` passes every check of one evidence
   file, and is of the network of the first: same chain id, same fork digest,
   same genesis validators root. The error names the position of the file,
   its attestation and the check that failed inside it.
3. `bundle.pointer` — starting from the first, each pointer whose target is
   in the bundle is followed. The id already ties the two: the target file
   proves the transaction whose hash is that id. For a `previous`, the two
   states must also describe one line of versions: same `origin`, version of
   the target one less, same attester; when the state of the target names a
   successor it is the attestation that points at it, and a state of the
   target at or after the block of that attestation must name one. A file of
   `linked` that nothing in the bundle points at is refused: a bundle carries
   what was followed and nothing else.

A pointer whose target is not in the bundle fails nothing. It is in the
report with `followed: false`, and the text says so: the bundle proves that
the attestation names that target, not what the target is.

### Report

```json
{
  "format": "viper-evidence-bundle-v1",
  "verified": true,
  "evidence": { "...the report of the first..." },
  "linked":   [ { "...the report of each other file..." } ],
  "pointers": [
    { "from": "<hex32>", "kind": "previous", "target": "<hex32>", "followed": true },
    { "from": "<hex32>", "kind": "link", "relation": 1, "relation_name": "derived_from",
      "target": "<hex32>", "followed": false }
  ],
  "pointers_not_followed": 1
}
```

`verified` is true when the report of every file is (see "What to report").
The state of each file is as of its own state block: a version revoked after
the bundle was made is not in it, as with a single file.

A verifier older than v0.26.0 refuses a bundle at check 1 of one evidence
file. Tests: `crates/viper-evidence/tests/bundle.rs`, on a bundle made on
`viper-testnet-7` after block 22 400 (an attestation with two links, the
second version of an object, the first).
