# Upgrades

The register of rule changes on the public networks: which rules are in force from which block.

A network is born once, from its genesis. After that its rules do not change with a new genesis: a change is scheduled at a block height. Below that height every node applies the old rules, from it the new ones, and a node that replays the chain from block 1 crosses each boundary the same way the network did. Balances, accounts and attestations carry over.

## Register

| Network | Rules version | From block | Minimum release | What changes |
|---|---|---|---|---|
| `viper-testnet-7` | 1 | 0 | v0.5.0 | Genesis rules. |
| `viper-testnet-7` | 2 | 2400 | v0.8.0 | Block time as specified: `BlockHeader.timestamp` is Unix nanoseconds and strictly greater than the parent's. Until then nodes wrote Unix seconds and checked nothing (ADR-076). The read API keeps `timestamp` in seconds and adds `timestamp_ns`. First scheduled at block 12000 by v0.6.0; brought forward by v0.8.0 before the network reached it. |
| `viper-testnet-7` | 3 | 2500 | v0.8.0 | Agreement in two voting phases with rounds: a block is final with the precommits of one round, built by a validator that had its turn; a validator executes a block before voting for it (ADR-077). A node votes as one validator. |
| `viper-testnet-7` | 4 | 4000 | v0.9.0 | Admission of validators (ADR-078): `ValidatorRegister` needs a self-bond of at least 1 000 000 000 000 venom and makes the validator a candidate; candidates become active at heights that are multiples of 60, one at a time while the active stake is small. Until then any bond above zero was enough and the validator was active from the next block. |

`viper-testnet-7` is live since 2026-12-01. Networks up to `viper-testnet-6` were replaced by a new genesis at each incompatible release and are listed in [`genesis/README.md`](genesis/README.md).

## How to read it

- **Rules version** is the number a block states in its header (`header_version`). A block whose version is not the one this table gives for its height is invalid.
- **From block** is the first block built under that version.
- **Minimum release** is the oldest `pqcd` that knows the version. A node on an older release follows the chain up to the block before the boundary, then stops and logs `the network has upgraded: install a newer pqcd`. It does not follow the new rules by accident and it does not fork off quietly.
- The fork digest of a network (`GET /v1/status`, `pqcd fork-digest`) identifies the chain and does **not** change at an upgrade: a transaction signed before a boundary is valid after it.

## What makes this binding

This file is the readable copy. The authority is the table compiled into the node, `BUILTIN_SCHEDULES` in `crates/pqc-types/src/upgrade.rs`; a test (`upgrades_md_matches_the_compiled_schedule`) fails when the two differ, so a release cannot ship a schedule that is not written here. A public network ignores any schedule in a node's configuration.

`header_version` is part of the block hash and validators vote on block hashes. A validator that missed an upgrade proposes blocks nobody else votes for, and cannot help finalise a block of the upgraded chain.

## Scheduling an upgrade

1. The change ships in a release that applies both the old and the new rules, selected by height, with a test that replays a chain across the boundary.
2. A row is added here and to `BUILTIN_SCHEDULES` in the same commit, with an activation height far enough ahead for operators to install the release.
3. The release notes name the height. `GET /v1/status` reports the rules version in force and the next scheduled upgrade.

Private and test networks schedule upgrades in the node configuration (`devnet.upgrades`); every node of the network must carry the same list.

## Rehearsal

Before an upgrade is scheduled on a public network it is run on a private one with the two real
binaries: `scripts/upgrade-rehearsal.py` (validator upgraded first, a node left on the old binary
must stop one block before the boundary, then be upgraded in place; a new node must sync from an
empty disk across the boundary; state roots must match). Design and limits: ADR-075 in
[DECISIONS.md](DECISIONS.md).

Rules version 3 lets a network of one validator take more. Before it was scheduled on
`viper-testnet-7`, `scripts/validators-join-rehearsal.py` ran the whole path on a private network
with the same layout: one validator behind a sentry enters version 3, three operators register
through the faucet and the public API, each becomes active, and the chain goes on with any one of
the four down. Between the first and the third registration the network has two, then three
validators and needs every one of them: a validator that stops then stops the chain until it is
back.
