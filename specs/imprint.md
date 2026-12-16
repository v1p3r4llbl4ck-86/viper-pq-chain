# The imprint: one fingerprint for any digital object

Status: design (ADR-096). Part 1 (objects) is not a consensus rule. Part 2
(versions and links) is rules version 9.

## Why

Anything digital can be fingerprinted, and the chain should do that one way for
everything: a file, a folder, a model, a release of software, a data set, a
stream, a record. Before this document the chain anchored a digest of a whole
file (`attestation_create_lt`) or the root of a batch of such digests
(`specs/document-batch.md`). Three things were missing:

1. **Large and composite objects.** Proving one piece of a 40 GB model, or one
   file of a folder, needed the whole object.
2. **Objects that change.** A corrected file was a new, unrelated attestation.
   Nothing on chain said "this replaces that", and nothing stopped two
   competing successors.
3. **Objects that refer to objects.** A result could not point at the model
   that produced it, nor the model at the data it was trained on.

The imprint is the common core. C2PA, SCITT, verifiable credentials, software
transparency and model certification are adapters that produce or consume
imprints; none of them gets a transaction type of its own.

## Part 1 - Objects

All hashes are SHA3-384 (FIPS 202), 48 bytes. `||` is concatenation, `u16be`
and `u64be` are big-endian integers of that width. Every preimage starts with
its own domain string, so a value of one kind is never read as another, nor as
a node of a batch tree.

### Merkle shape

The shape is the one of the batch tree: each level pairs nodes from the left,
a level with an odd count carries its last node up unchanged, the last level
is the root alone. Internal node:

    node = SHA3-384("VIPER-OBJ-NODE-V1" || left || right)

The position of a leaf follows from its index and the number of leaves, so a
proof is the list of siblings from the leaf up, without sides: the verifier
derives the sides from `(index, count)` and refuses a proof whose length does
not match.

### Blob: a sequence of bytes

A blob is cut into chunks of 1 048 576 bytes (2^20); the last chunk holds the
rest and may be shorter. An empty blob has one empty chunk.

    chunk_leaf = SHA3-384("VIPER-OBJ-CHUNK-V1" || chunk)
    blob       = SHA3-384("VIPER-OBJ-BLOB-V1" || u64be(size) || merkle_root(chunk_leaves))

`size` is the length of the blob in bytes. It fixes the number of chunks and
the length of each, which the verifier checks.

The chunk size is fixed: an imprint must not depend on a choice of the tool.
Content-defined chunking was not chosen: it buys deduplication, which is the
business of a storage system and not of a proof.

### Tree: named objects

A tree is a set of entries. An entry has a name, a kind (`0x01` blob, `0x02`
tree) and the imprint of the object it names.

    entry_leaf = SHA3-384("VIPER-OBJ-ENTRY-V1" || kind || u16be(len(name)) || name || imprint)
    tree       = SHA3-384("VIPER-OBJ-TREE-V1" || u64be(count) || merkle_root(entry_leaves))

- A name is 1 to 255 bytes of valid UTF-8, does not contain `/` or a NUL byte,
  and is neither `.` nor `..`. Names are compared as bytes; no Unicode
  normalisation is applied.
- Entries are ordered by name, bytewise ascending. Two entries with one name
  are refused.
- A tree with no entries has `count` 0 and, in place of the Merkle root,
  `SHA3-384("VIPER-OBJ-EMPTY-V1")`.

A folder maps to a tree: files are blobs, sub-folders are trees. Nothing but
names and content enters the imprint: no dates, no owners, no permissions.
Symbolic links and special files are refused, not followed. A model, a data
set or a software release is a tree like any other; what it *is* is said by
the attestation (`attestation_type`, `metadata_hash`) and by its links.

A sub-tree has the imprint it would have alone. A data set inside a model's
folder and the same data set anchored on its own are the same 48 bytes.

### What is anchored

One `attestation_create_lt` with `fingerprint_alg` = `sha3-384`, `fingerprint`
= the imprint, and a `schema_id` that says what kind of root it is:

| Root | `schema_id` |
|---|---|
| blob | `SHAKE-256("VIPER-OBJECT-BLOB-SHA3-384-V1")`, 32 bytes |
| tree | `SHAKE-256("VIPER-OBJECT-TREE-SHA3-384-V1")`, 32 bytes |

A batch (`specs/document-batch.md`) and a whole-file digest stay what they
are. New tools write imprints.

### Proof of a part

`viper-object-proof-v1`, a JSON file:

    {
      "format": "viper-object-proof-v1",
      "root": { "kind": "tree", "imprint": "<hex 48>" },
      "anchor": { "chain_id": "...", "attestation_id": "<hex 32>" },
      "steps": [
        { "tree": { "count": 3, "index": 1, "name": "weights.bin",
                    "kind": "blob", "imprint": "<hex 48>", "siblings": ["<hex 48>", ...] } },
        { "chunk": { "size": 41234567890, "index": 17, "siblings": ["<hex 48>", ...] } }
      ]
    }

Steps go from the root down. A `tree` step proves that the tree reached so far
has an entry with that name, kind and imprint; the next step is about that
entry. A `chunk` step is last and optional: it proves that the blob reached so
far, of `size` bytes, has the given bytes as chunk `index`. Without it the
proof is of a whole entry and the verifier is given the entry (a file or a
folder) to recompute its imprint. `anchor` may be absent in a proof not yet
anchored. At most 64 steps; at most 64 siblings per step.

The verifier ends, as for a batch, with the check that the attestation's
fingerprint is `root.imprint` and its `schema_id` matches `root.kind`. The
evidence file carries the proof in `object_proof`, next to `batch_proof`.

## Part 2 - Versions and links (rules version 9)

Two optional fields are added to the payload of `attestation_create_lt`
(`0x0103`). Before rules version 9 a payload that carries either is refused,
as any unknown key is today.

| key | field | type |
|---|---|---|
| 11 | `previous` | bstr(32), an attestation id |
| 12 | `links` | array of 1 to 16 `[relation, target]`: uint (u16, not 0), bstr(32) |

Both are covered by the envelope signature, as the whole payload is, and by
the co-signature: its preimage gains them, after the existing fields, only
when present:

```text
... || cosig_alg_id(2, BE) || cosig_key_version(4, BE)
    || [ 0x0B previous(32) ]                                  only with previous
    || [ 0x0C count(2, BE) ( relation(2, BE) target(32) )* ]  only with links
```

A payload with neither has the preimage, the gas and the state leaf it had
before rules version 9.

The payload decodes under every rules version. Before version 9 a
transaction that carries either field is not executed
(`OBJECT_RELATIONS_NOT_ACTIVE`): a proposer leaves it out and a block that
carries one is invalid, exactly as when the decoder knew no such key. The
check runs before the gas is looked at, so such a transaction is never
included as "out of gas" either.

### Versions

`previous` says: this attestation is the next version of that one. A block
that includes it is valid only if the attestation `previous`

- exists and is a long-lived attestation;
- has the same attester;
- is active (not revoked, not expired) at this block;
- has no successor yet.

The new record stores `origin` (the id of the first version: the `origin` of
`previous`, or the id of `previous` when that one is a first version) and
`version` (that of `previous` plus one; a first version is 1). The record of
`previous` gains `successor`, the id of the new one.

So the versions of an object are a line, never a tree: an object has one
head, and the chain refuses a second successor. The id of the first version
names the object for ever.

Revoking a version does not undo the line. A revoked head cannot be
succeeded: the object ends there.

### Links

`links` says: this object refers to those. `target` is the id of an existing
attestation of any attester, not revoked at this block. The pairs are in
strictly ascending order of `(relation, target)`, so there are no duplicates
and one encoding. A target exists before whoever points at it, so the links
cannot form a cycle.

The chain checks that a relation is not zero and nothing else about it.

| relation | name | meaning: this object ... |
|---|---|---|
| 1 | `derived_from` | was made from the target |
| 2 | `produced_by` | was produced by the target (a result by a model, a binary by a compiler) |
| 3 | `trained_on` | is a model trained on the target |
| 4 | `part_of` | is a part of the target |
| 5 | `about` | is a statement about the target (a review, a certificate, a licence) |
| 6 | `built_from` | is a build of the target source |
| 0x8000-0xFFFF | | private use |

### State

The attestation leaf (`PQC-ATTESTATION-LEAF-V1`) gains chunks after the
long-lived ones, each group only when the field is present, so every leaf
written before keeps its hash:

- `"VN"`, `origin`, `u64be(version)`, `previous` - a version after the first;
- `"NX"`, `successor` - a version that has been succeeded;
- `"LK"`, `u16be(n)`, then `u16be(relation) || target` for each link.

Nothing else is written: a link does not touch the record it points at. The
node derives two answers from the records, neither part of the state root:
the head of an object (it follows `successor` from any version) and the
attestations that link to a target (an index rebuilt from the records when
the state is loaded).

Refusals at execution: `PREVIOUS_NOT_FOUND`, `PREVIOUS_OTHER_ATTESTER`,
`PREVIOUS_NOT_ACTIVE`, `PREVIOUS_HAS_SUCCESSOR`, `LINK_TARGET_NOT_FOUND`,
`LINK_TARGET_REVOKED`. A refused transaction is not included and costs
nothing; the wallet checks the same conditions against the node before it
signs, and says which one fails.

### Commands and API

```text
pqcd wallet attest <keystore> --node <url> --object <path> \
    [--previous <attestation id>] [--link <relation>:<attestation id>]...
```

`GET /v1/attestations/<id>` adds `origin`, `version`, `previous`,
`successor`, `head` (the last version of the object at the node's tip),
`links` and `linked_by` (the first 100 attestations that point at this one,
oldest first).

### Fee

The bytes are paid as any payload byte. Gas: `previous` adds 2 (one read, one
write of another record), each link adds 1 (one read).

### Evidence

A record with none of the new chunks is proved by `viper-evidence-v1`
unchanged. A record with any of them is proved by `viper-evidence-v2`: the
same file with the new record fields, which a verifier of v1 refuses by its
name instead of failing on a leaf it cannot recompute.

`viper-evidence-bundle-v1` carries one evidence file and the evidence of the
attestations it points at (previous versions, link targets), to any depth the
maker chose. The verifier checks each, then that every pointer followed lands
on the attestation with that id, and reports the pointers it could not follow
for lack of the file. It never fetches.

```text
pqcd evidence fetch --node <url> --attestation <id> --follow <depth> --out bundle.json
pqcd evidence verify bundle.json [--file <the object of the first>]
```

`--follow 1` takes the previous version and the link targets of the
attestation; each further step takes theirs. The format, the three checks of
a bundle and its report are in `specs/evidence.md`, "Bundles". The browser
verifier reads a bundle as it reads a single file.

## Not in this design

- Moving an object to another attester. The line of versions belongs to one
  account; its keys rotate inside the account.
- Deleting. A version can be revoked, never removed.
- Meaning. The chain does not know what a model or a licence is.

## Test vectors

Computed with an independent implementation and checked by
`pqc_types::imprint::tests::test_vectors`.

| Object | Imprint |
|---|---|
| blob, empty | `4184f79fc4972b563078b1cc415a7432b947d796322167fb2a211143f89acacd709d752d2934c0ea2670c368728ea4cf` |
| blob `abc` | `bf54550b3f604d18ebffcc610bb5d224d3706fa39cb378e5d65a051f761e7bc1e71974554cd411819462ce2224953d34` |
| blob of 2 097 153 bytes, byte `i` = `i mod 256` | `35f37b45da1d2f2172b3ee6ffc7b9a10e998ad7b6d12074b40ab814d6bc2b0a2e905a412c0c7b46d282b3af5dfb63457` |
| tree, empty | `609b8dc0d565960fa81dd9e246ed2f994594cdaf54dbf7e6e016220dd62e856bc6c70eed4d4ac41b9865a2d3c3b2e643` |
| tree `a` = empty tree, `b` = blob `abc`, `c` = empty blob | `5981042743c2097f8f637621ac93ff6af1f89c1d201f7963a2bf8578858add86efaf0b956b5b90221ccf30f1bb925186` |

`schema_id`: blob `8266bf66a5d5dd4b99bb9c817a4c21711273f848cc3e19c6cfd90d79e7632ee4`,
tree `67225c710c66da06f5e85ec4d67d0e93f00067e485295511eff695ae2fc50357`.
