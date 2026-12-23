# Light Client That Follows The Validator Set

**Status:** implemented in 0.36.0 · **Decision:** ADR-107 · **Code:** `pqcd::light`
(`crates/pqcd/src/light.rs`), node routes in `crates/pqcd/src/devnet/light_api.rs`, step
functions in `viper_evidence::verify` (`light_network`, `verify_block_by`, `verify_handoff_by`).

This is the client half of the light-client protocol. `SPEC-LIGHT-CLIENT-001` describes the
sync-committee signatures over compact headers; this document describes how a client that holds
no chain follows the full validator set from a trust point to the head, and checks blocks against
it. No rule, block, vote or peer protocol changes: everything below reads what the chain already
commits to.

## 1. What the chain commits to

- The `state_root` of block `H` is the root of the state after `H`. That state holds every
  validator record (category `0x07`: operator, node id, consensus algorithm and key, bond,
  status, unbonding start, registration height, tombstone) and, from rules version 5, every
  classical key (category `0x12`).
- A **category witness** (`StateWitness` over the whole category with one neighbour leaf on
  each side) proves a list of records complete against a state root.
- Block `H + 1` is finalized by the **active** validators of the state after `H`: more than two
  thirds of them by count (`bft_quorum(n) = floor(2n/3) + 1`), each signer distinct and in the
  set. Signature rules by rules version:

  | rules version | commit signature | preimage |
  |---|---|---|
  | 1–2 | ML-DSA-65 | precommit digest or legacy commit digest |
  | 3–5 | ML-DSA-65 | precommit digest (with the signature's round) |
  | 6–12 | ML-DSA-65 + ECDSA P-384 composite (`0x0030`), classical key from the same state | precommit digest |

  From rules version 11 the node also requires a release declaration of each counted signer
  (ADR-098); the light client does not read declarations (§6).
- `header_version` equals the rules version in force at the height.

## 2. Trusted state

`viper-light-state-v1` (JSON, `TrustedState`):

| field | meaning |
|---|---|
| `chain_id`, `fork_digest` | the network; the fork digest scopes every signature |
| `rules_schedule` | upgrades, oldest first |
| `trusted_from` | `{"kind":"genesis","genesis_sha256":…}` or `{"kind":"checkpoint","height":…,"block_hash":…}` |
| `height`, `block_hash`, `state_root`, `rules_version` | the latest verified block (height 0, empty hashes at the genesis) |
| `history` | every set since the trust point: `{height, block_hash, validators}`, oldest first; the last is in force for `height + 1` |

A validator entry is `{address, consensus_alg_id, consensus_pk, classical_pk?}`. The file is
written to a temporary file, synced and renamed.

## 3. Steps

**Handoff** (`apply_handoff`): a block `B` at height `h > height` with the validator list of its
state.

1. `B` is finalized by the set in force (`verify_block_by`: header consistency, quorum,
   signatures under the rules of `h`).
2. The list is complete against `B.state_root` (category witness for `0x07`, and for `0x12` when
   the state has classical keys); each record hashes to its leaf.
3. The active set of the list (keys included) differs from the set in force: otherwise it is not
   a handoff (`handoffs.change`).
4. The new set is appended to `history`; the head moves to `B`.

A handoff at a height the state already holds, with the same hash, is skipped; with another hash
it is a **conflict** (two finalized blocks at one height, or a lying node).

**Head** (`verify_and_update`): the tip block `T` with the validator list of its state. Steps 1
and 2 as above; if the active set differs, `T` is a handoff and its set is appended. The head
moves to `T`. `T` at the trusted height with the trusted hash changes nothing; with another hash
it is a conflict; below it, refused.

**Old blocks** (`verify_block`): a block at height `h` with `trust point < h ≤ height + 1` is
checked against the last set of `history` whose height is below `h`.

A refused step leaves the state as it was.

## 4. Trust points

- **Genesis file** (`genesis.json`: `chain_id`, `fork_version`, `genesis_validators`). The rules
  schedule is the one compiled in for a known network (`viper_evidence::networks`), extended by
  the node's when the node lists more.
- **Checkpoint `height:hash`** of a block after which the set changed: the node lists a handoff
  at that height; its block must hash to `hash`; its validator list is checked against its state
  root. The fork digest and schedule come from the node's anchor (and, for a known network, the
  fork digest must be the compiled one). A checkpoint elsewhere is refused: the node keeps
  validator lists only at change heights and at the tip.
- **A saved state.**

**Schedule from the node.** The upgrades both list must be equal; upgrades the node lists beyond
the trusted ones are taken only when they activate above the trusted height.

## 5. Node routes (0.36)

All `GET`, JSON, read-only.

| route | answer |
|---|---|
| `/v1/light/network` | `NetworkAnchor`: `chain_id`, `fork_version`, `genesis_validators`, `rules_schedule` |
| `/v1/light/handoffs?after=H&limit=N` | `viper-light-handoffs-v1`: `{format, index_height, handoffs: [Handoff], more}`; changes above `H` (default 0), oldest first, `N` from 1 to 32 (default 32); 503 when the node's index does not reach back to genesis |
| `/v1/light/tip` | `viper-light-tip-v1`: `{format, block, validators}`; the tip block (commit signatures included) and the validator list of the state after it, one view under the state lock; limited per IP (`rate_limit`) like `/v1/evidence` |
| `/v1/light/blocks/{height}` | an `EvidenceBlock` with its commit signatures; 404 when absent |

`Handoff`, `EvidenceBlock` and `ValidatorSetProof` are the types of evidence files
(`specs/evidence.md`). A node before 0.36 answers 404 on these routes; the client then reads
`GET /v1/attestations?limit=1` and `GET /v1/evidence/{attestation_id}`, whose `network`,
`handoffs`, `state.block` and `state.validators` carry the same data (the node must expose token
state to serve evidence).

## 6. Security

- **Assumption:** fewer than a third of the validators of every set the client crosses are
  faulty. Sequential verification only: no skipping with a one-third trust level (ADR-107 §2).
- **Completeness of the change list** is the node's: a node that leaves a change out can make the
  client check later blocks against the older set; those blocks must then carry the signatures of
  more than two thirds of that set, and the tip's validator list, bound by the tip's signatures,
  shows the set in force (a differing set is taken at the tip). A quorum of a past set's keys
  could sign another history (`viper_evidence::TRUST_LIMITS`); query more than one node to
  narrow this.
- **Release declarations** (rules version 11) are not checked (KNOWN-ISSUES R-26 (b)): a header
  the client accepts still carries more than two thirds of all active validators.
- **Inclusion, not execution:** `verify-tx` shows that a transaction hash is listed in a
  finalized block (and that `tx_root` matches the list), not what executing it did.

## 7. CLI

```
pqcd light sync --node <url> [--trust <genesis.json | height:hash>] [--state <file>]
pqcd light verify-tx <tx-hash> --node <url> [--state <file>]
pqcd light show [--state <file>]
```

`--state` defaults to `light-state.json`. `sync` prints one `set change:` line per change
crossed (height, hash, rules version, signatures, size before and after, joined, left, consensus
key rotated, classical key registered) and a final `SYNCED:` line; the state is saved even when a
later step fails, with everything verified before it.
