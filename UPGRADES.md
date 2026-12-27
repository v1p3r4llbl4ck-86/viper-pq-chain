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
| `viper-testnet-7` | 5 | 13600 | v0.16.0 | Classical keys (ADR-088): composite `alg_id 0x0030` (ML-DSA-65 + ECDSA P-384) accepted for account keys; validators register their P-384 key with `ValidatorRegisterClassicalKey` (`0x0406`). |
| `viper-testnet-7` | 6 | 15100 | v0.16.0 | Hybrid consensus signatures (ADR-088): proposals, votes, commit signatures, light-client attestations and equivocation evidence must carry the composite signature; ML-DSA alone finalizes nothing. |
| `viper-testnet-7` | 7 | 16600 | v0.17.0 | Validator accountability (ADR-090, TASK-253): unbonding and the equivocation evidence window last 201 600 blocks, a released bond leaves the record and a slash takes only what the record holds; a rotated consensus key is kept with its heights and evidence is checked against the key of its height; the slash fraction is the one of the slashing-verifier registry; a slash tombstones the consensus and classical keys; a Jailed validator may exit; correlation window 201 600 blocks. No operator action. A node older than v0.17.0 stops at block 16 599. |
| `viper-testnet-7` | 8 | 21000 | v0.23.0 | A transaction is checked again when it is executed (KNOWN-ISSUES G-08, G-12): its nonce must be the sender's nonce in the state the block is applied to, and the fee charged must not exceed the fee signed; a block carrying a transaction that fails either check is invalid. Governance (G-13): a proposal passes with two thirds of the active validators in favour, the voting window is 1 440 blocks and the effect waits 1 440 more blocks (proposal status `passed`). |
| `viper-testnet-7` | 9 | 22400 | v0.25.0 | Versions of an object and links between objects (ADR-096 part 2, `specs/imprint.md`): the payload of `attestation_create_lt` may carry `previous` (the attestation it is the next version of: same attester, active, not yet succeeded) and `links` (up to 16 pairs of relation and target attestation, which must exist and not be revoked). The record gains `origin`, `version`, `previous`, `successor` and the links; gas +2 for `previous`, +1 for each link. Before this block a transaction that carries either field is not executed. |
| `viper-testnet-7` | 10 | 29000 | v0.28.0 | Release declarations (ADR-098, TASK-271): the release publishers enter the state (leaf `VIPER-RELEASE-PUBLISHERS-V1`, filled from the network's list at this block) and governance changes them with `ReleasePublisherUpdate` (proposal kind 0x09). A validator declares the release it runs with `ValidatorDeclareRelease` (0x0407): an attestation of a release publisher and the steps from its tree root to the `pqcd` blob; the declaration stays valid while the attestation is neither revoked nor expired, and for 1 440 blocks after. Before this block both transactions are not executed. |
| `viper-testnet-7` | 11 | 32000 | v0.28.0 | Declared quorum (ADR-098 §4-§5): a block is final with the commit signatures of more than two thirds of all active validators, counting only those that hold a valid release declaration; votes of the others are ignored. A node without a valid declaration, or whose own executable differs from the one it declared, does not sign (`CANNOT SIGN`). Every validator must declare between block 29000 and this block. |
| `viper-testnet-7` | 12 | 34000 | v0.30.0 | Protected mode (ADR-100, TASK-272): a valid `SubmitEquivocationEvidence` puts the chain in protected mode for 14 400 blocks (a later slash extends it). Meanwhile a `GovernanceProposal` is refused and a passed proposal takes effect only after the end, `ValidatorRegister` and `ValidatorUnjail` are refused; everything else works. The record is state category 0x18, in checkpoints and in `/v1/status.protected_mode`. Validator nodes submit the evidence they see themselves from v0.30.0, at any height. |
| `viper-testnet-7` | 13 | 42000 | v0.37.0 | Delegation and open entry (ADR-109, TASK-281): `Delegate` (`0x0408`), `Undelegate` (`0x0409`, unbonding of 201 600 + 2 blocks, as self-bonds) and `ValidatorSetCommission` (`0x040A`, default 1 000 bps, at most 5 000, steps of 500 at most once a day of blocks). The fees a validator is paid are shared with its delegators, net of commission, in proportion to stake; a slash takes the same fraction of its delegations. `ValidatorRegister` needs a self-bond of 10 000 000 000 venom; a candidate enters at an activation height when its self-bond plus delegations reach 1 000 000 000 000 venom (one per activation height, highest first, ready to sign, declared, not in protected mode, at most 24 active); one that entered so and falls below the floor leaves. Votes count one per validator, as before. State category 0x19. Before this block the three transactions are not executed. |
| `viper-testnet-7` | 14 | 48000 | v0.38.0 | A silent validator leaves (ADR-110, TASK-282): a validator that entered on stake and has not been the proposer of a block for 7 200 blocks starts unbonding at the next activation height, without a penalty. The four validators active before version 13 are not subject to it. The staking record of category `0x19` gains the height of the last proposal. |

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

## Hybrid signatures: rules versions 5 and 6 (ADR-088)

In force on `viper-testnet-7`, scheduled by v0.16.0: version 5 from block 13 600, version 6 from block 15 100
(register above, `BUILTIN_SCHEDULES`, `KNOWN_NETWORKS` of `crates/viper-evidence/src/networks.rs`).

**What the two versions are.** Version 5 lets validators register an ECDSA P-384 key next to
their ML-DSA-65 consensus key, and lets accounts hold composite keys; nothing else changes.
Version 6 makes every proposal, vote and commit signature the composite of the two keys. A
validator that reaches the second height without a registered key cannot sign: it is not
penalised, but it does not count toward the quorum either, and **with fewer than a quorum of
registered validators the chain stops at that height** until enough of them register.

**Choosing the heights.**

- The first height (version 5) far enough ahead for every validator and every public node to
  install the release: a node on an older release stops one block before it.
- The second height (version 6) far enough after the first for every operator to register
  and for the registrations to be checked: at least a day of blocks on a public network. The
  registration is one command and one transaction; the margin is for people, not for the
  chain.
- Before publishing the second height as final, and again before it arrives:
  `pqcd wallet hybrid-status --node <url>` must show every active validator ready (it exits 1
  when fewer than a quorum are). A candidate about to be activated must be ready too, or it
  will not be activated under version 6.

**Order of operations.**

1. Release with both heights in the schedule. Every operator installs it before the first
   height: full nodes and sentries first, validators one at a time, checking after each that
   the chain goes on and the validator signs (`GET /v1/blocks/{height}`: `commit_signatures`).
   Until the first height the new release builds and accepts the same blocks as 0.15.x, so
   validators on both releases sign together.
2. After the first height, each operator registers the classical key of its validator, from
   the machine that holds the operator's wallet keystore:

   ```
   pqcd wallet register-classical-key <operator-keystore.json> --node <url>
   pqcd wallet hybrid-status --node <url>
   ```

   The P-384 key is derived from the seed in the keystore, the same seed the node signs with:
   there is no new secret and nothing to copy to the node. The command costs one fee from the
   operator account. For a validator whose operator account is the address of its consensus
   key and has no wallet keystore (a genesis validator set up by `pqcd ceremony`), make one
   from the consensus seed first: `pqcd wallet import-seed <hex-seed> --network <chain id>
   --output <operator-keystore.json>`, on a trusted machine, and delete it afterwards if the
   seed lives elsewhere.
3. On each validator's own node, `GET /v1/status` → `hybrid.local[0].can_sign` must be true:
   the key on chain is the one the node's keystore derives. If it is false the `reason` says
   why (a key registered from another seed, a node started with another keystore).
4. The second height arrives. `GET /v1/blocks/{height}` from it shows `rules_version: 6` and
   `sig_alg_id: 48` with 3 405 bytes on every commit signature.

**If a validator is not ready at the second height.** Its node logs `HYBRID CONSENSUS: this
validator CANNOT SIGN` at every height and reports `hybrid.refusing_to_sign: true`; the chain
goes on while a quorum of the others sign (its turns as proposer take a round timeout).
Registering then, through a node that accepts transactions (a full or rpc node: a validator's
own API does not), makes it sign again from the next height; no restart is needed.

**Rollback.**

- Before the first height: remove the two rows and ship a release without them, or move the
  heights forward; nothing on chain has changed.
- Between the heights: the second height can still be moved forward by a release that every
  node installs before the old second height. Registered keys stay and are harmless.
  Version 5 itself cannot be undone on a running chain (the registry entry and the
  registrations are in the state).
- After the second height there is no way back on the same chain, as for every rules
  version.
- If the chain stops at the second height for lack of a quorum of ready validators, a
  registration cannot be included any more (it needs a block, and a block needs the quorum).
  No block of version 6 exists at that point, so the way out is a release (or, on a private
  network, a configuration) that moves the second height forward, installed on enough
  validators to make a quorum: the chain resumes under version 5, the missing operators
  register, and the new height is crossed with everybody ready. The checks above exist so
  that it is never needed. Rehearsed on 2026-12-10 (`scripts/hybrid-halt-rehearsal.py`): the
  chain resumed in the first round after the restart, with no conflicting vote. **Order
  matters:** a validator that has signed at the stopped height restarts one round above its
  last vote, so every validator that signed there must be among the first validators
  restarted to make a quorum, or all of them restarted together; otherwise the chain stays
  stuck. A validator's data directory (its record of what it signed) must survive the
  release: never restore a backup or a snapshot into it. A vote under version 6 and one under
  version 5 at the same height cannot make equivocation evidence: the height is verified
  under the version in force when the chain finally crosses it.

**Rehearsal.** `scripts/hybrid-rehearsal.py` runs the whole procedure with a v0.15.x binary
and the new one on a private network of four validators: the move of each node, both
heights, a validator that registers late, composite account keys, a restart, a node left on
the old binary, a new node syncing across both heights.

## Validator accountability: rules version 7 (ADR-090)

In force on `viper-testnet-7` from block 16 600 (2026-12-12 14:00 UTC), scheduled by v0.17.0 (register above, `BUILTIN_SCHEDULES`,
`KNOWN_NETWORKS` of `crates/viper-evidence/src/networks.rs`). Operators had nothing to do but install
v0.17.0 before that block; a node left on v0.16.0 stops at block 16 599 and says why.
It closes the weaknesses W-1 to W-5 of
[SPEC-ACCOUNTABILITY-001 §8](specs/validator-accountability.md) (TASK-253):

- unbonding lasts 201 600 blocks (14 days of 6 s blocks, longer on an idle chain) instead of
  120, and the equivocation evidence window is 201 600 blocks instead of 2 419 200, so a bond is
  slashable for as long as evidence against it can come; a released bond leaves the record, and
  a slash never credits more than it took (evidence after the release slashes zero and
  tombstones);
- a rotated consensus key is kept with the heights it signed for, and evidence is checked
  against the key of its height;
- the slash fraction is the one of the slashing-verifier registry entry;
- a slash tombstones the validator's consensus and classical keys, refused from then on from
  any address;
- a slashed validator can unbond the rest of its bond with `ValidatorExit` and never validates
  again;
- the correlation window is 201 600 blocks.

Below its first block nothing changes: same transactions, same state root, same checkpoint
bytes. What an operator sees from it: an exit pays the bond after 201 600 blocks, not 120.
Rehearsed on 2026-12-12 with the two binaries, v0.16.0 and v0.17.0
(`REHEARSE_RULES_VERSION=7 scripts/upgrade-rehearsal.py`): the node left on v0.16.0 stopped one
block before the boundary and said why, was upgraded in place and caught up, a new node replayed
the chain from an empty disk, and the three state roots were equal. A consensus key
rotation under version 7, with composite signatures in force, was rehearsed the same day
(`scripts/key-rotation-rehearsal.py`). No validator that the
operator does not run is admitted before it is in force (spec §8).

## Delegation and open entry: rules version 13 (ADR-109)

In force on `viper-testnet-7` from block 42 000, scheduled by v0.37.0 (register above, `BUILTIN_SCHEDULES`,
`KNOWN_NETWORKS` of `crates/viper-evidence/src/networks.rs`). A node left on v0.36.0 or earlier stops
at block 41 999 and says why. Below its first block nothing changes: same transactions, same state
root, same checkpoint bytes (category 0x19 has no leaves until the first staking transaction).

What operators do: nothing for the four validators, whose self-bonds are not subject to the floor.
To admit a guest without giving it coins, an account that holds stake delegates to its candidate
(`pqcd wallet delegate`); undelegating removes it at the next activation height after its stake
falls below the floor. Every node of the network must run v0.37.0 or later before the height.

## A silent validator leaves: rules version 14 (ADR-110)

Scheduled on `viper-testnet-7` at block 48 000 by v0.38.0 (register above, `BUILTIN_SCHEDULES`,
`KNOWN_NETWORKS` of `crates/viper-evidence/src/networks.rs`). A node left on v0.37.0 or earlier stops
at block 47 999 and says why. Below its first block nothing changes: same state root, same
checkpoint bytes.

What operators do: nothing for the four validators. Whoever entered on stake keeps its node
working: `GET /v1/validators/{address}/delegations` gives `silent_exit_height`, the height at which
the validator leaves if it proposes nothing more. One that left gets its stake back after the
unbonding period and may register again.
