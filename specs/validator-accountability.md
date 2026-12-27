# Validator Accountability

**Spec ID**: SPEC-ACCOUNTABILITY-001
**Version**: 0.2
**Status**: Accepted (describes the rules as implemented; where this text and the code differ, the code is the rule and this text is wrong). §1–§8 describe rules versions up to 6, in force on `viper-testnet-7`; §9 describes rules version 7, in force on `viper-testnet-7` from block 16 600 (v0.17.0, 2026-12-12)
**Date**: 2026-12-10
**Licence**: CC BY 4.0, as all of `specs/` ([LICENSE.md](../LICENSE.md))
**Depends on**: SPEC-CONSENSUS-001 ([consensus.md](consensus.md)), SPEC-ADDRESS-001 ([address.md](address.md)), ADR-050, ADR-077, ADR-078, ADR-088, ADR-090 ([DECISIONS.md](../DECISIONS.md)), [UPGRADES.md](../UPGRADES.md)

This document states which validator misbehaviour the chain can prove, how a proof is checked,
and what the state transition does once a proof is accepted. It is written for a reviewer of the
BFT protocol and for a trust service provider who has to judge what a signature of the validator
set is worth. It covers consensus rules only: what is in the state root, and so what every node
must compute the same way. It does not describe incentives; amounts are accounting units of the chain and nothing more.

Every statement of §1–§8 points at the code (`path:line`, at the commit that added this file;
line numbers of later commits may have moved). Where a
parameter matters to consensus, it says whether it is a compile-time constant or a value in state
that governance can change.

## 1 Scope and build

The state transition of §3–§5 exists only in a node built with the Cargo feature
`token_economics`. Without it, a `SubmitEquivocationEvidence` transaction is rejected at dispatch
(`crates/pqc-state/src/apply.rs:167-170`) and nothing here applies.

- The feature is a crate default (`crates/pqcd/Cargo.toml:110`). The public release binaries and
  the release image are built with the default set plus `hybrid-kem-tls`
  (`.github/workflows/release.yml:20`), so the feature is on in the release build of
  `viper-testnet-7` (KNOWN-ISSUES D-01).
- The node enables `pq-verifier` on `pqc-state` (`crates/pqcd/Cargo.toml:26`), so evidence
  signatures are verified with the real ML-DSA / composite verifier
  (`crates/pqc-state/src/apply.rs:371-380`). A build without `pq-verifier` falls back to a
  verifier that accepts every signature (`crates/pqc-state/src/apply.rs:386-397`); such a build is
  not a node of a public network, and its state transition differs.

The feature set is consensus-relevant: all nodes of one network must be built with the same one.

## 2 Offences

Offences are identified by a one-byte evidence type, kept in an on-chain registry
(the slashing-verifier registry, ADR-050) that is folded into the state root
(`crates/pqc-state/src/store.rs:491-503`).

| Type | Meaning | State in code |
|---|---|---|
| `0x00` | invalid sentinel, never an offence | reserved (`crates/pqc-state/src/store.rs:116-125`) |
| `0x01` | **equivocation**: two different signed votes for the same height, round and step | implemented; the only offence with a state transition (§3) |
| `0x02` | downtime | a named constant only (`crates/pqc-state/src/store.rs:124`). No transaction, no handler, no registry entry: **not an offence today** |
| `0x03..=0x0F` | core types reserved for code changes | nothing defined |
| `0x10..=0xFF` | types governance may register | registry entries only; see §6.2 |

`0x00..=0x0F` cannot be registered by governance: the check is at decode time
(`crates/pqc-state/src/apply/governance.rs:1013-1020`) and again at execution
(`crates/pqc-state/src/apply/governance.rs:522-529`).

What is **not** an offence today:

- two different signed **proposals** for the same height and round (the evidence carries votes
  only; KNOWN-ISSUES G-06 (a));
- being active and not voting, or not proposing (from rules version 14 a validator that entered on
  stake and stops proposing leaves the set, without a penalty: ADR-110);
- invalid blocks, censorship, or anything not signed as a vote.

## 3 Equivocation evidence (`0x01`)

### 3.1 Format

The evidence is the payload of a `SubmitEquivocationEvidence` transaction (MsgType `0x0403`,
`crates/pqc-types/src/transaction.rs:34`), deterministic CBOR with integer keys
(`crates/pqc-types/src/slashing.rs:13-34`, `:53-60`):

```
EquivocationEvidence = {
  1: validator_address  bstr .size 32
  2: height             uint (u64)
  3: vote_a             EquivocationVote
  4: vote_b             EquivocationVote
}
EquivocationVote = {
  1: height      uint (u64)
  2: round       uint (u32)
  3: block_hash  bstr .size 32      ; 32 zero bytes = vote for nothing (nil)
  4: step        uint               ; 0x01 prevote, 0x02 precommit
  5: signature   bstr
}
```

Unknown keys, missing keys, a `block_hash` that is not 32 bytes and a `step` other than `0x01`
or `0x02` are rejected by the decoder (`crates/pqc-types/src/slashing.rs:158-275`, step check at
`:246-247`).

### 3.2 What is signed

A vote signature is over the 32-byte preimage
(`crates/pqc-state/src/apply/slashing.rs:316-324`):

```
tagged_hash("VIPER-VOTE-V1",
            fork_digest[4] || height_be64 || round_be32 || step_u8 || block_hash[32])
```

`tagged_hash` is the BIP340-style double-tagged SHAKE-256 of SPEC-CONSENSUS-001. This is the same
preimage the consensus engine signs, so a vote seen on the wire is directly usable as evidence.
`fork_digest` is the signing domain of the network (`crates/pqc-state/src/store.rs:1799-1801`): a
vote of another network does not verify.

### 3.3 Verification rules, in order

The transition `apply_submit_equivocation_evidence`
(`crates/pqc-state/src/apply/slashing.rs:80-278`) checks, and fails the transaction on the first
rule that does not hold:

1. **Format**: the payload decodes (§3.1) (`:88-89`).
2. **Same height**: `vote_a.height == vote_b.height == height` (`:95-97`).
3. **Same round** (`:100-102`).
4. **Same step** (`:105-107`).
5. **Conflict**: `vote_a.block_hash != vote_b.block_hash` (`:112-119`). A vote for a block and a
   nil vote of the same round and step conflict; two equal votes do not.
6. **Not from the future**: `height <= H`, where `H` is the height of the block applying the
   transaction (`:126-128`).
7. **Validity window**: `H - height <= EVIDENCE_VALIDITY_WINDOW_BLOCKS` (`:129-132`), see §3.4.
8. **Validator exists**: there is a validator record at `validator_address`, **in any status**
   (Candidate, Active, Unbonding, Exited) (`:136-139`).
9. **Not tombstoned** (`:142-144`).
10. **Both signatures** verify against a key of that validator (`:166-183`):
    - if `height` is a height of composite consensus signatures on this chain (rules version 6
      or later in force at that height, `crates/pqc-state/src/store.rs:1566-1569`), each vote must
      carry a composite ML-DSA-65 + ECDSA P-384 signature under the validator's current consensus
      key combined with its current classical key, or with one of the classical keys it replaced
      (`crates/pqc-state/src/store.rs:1580-1601`). The two votes need not be under the same
      classical key. Two ML-DSA-only signatures at such a height prove nothing and are refused
      (ADR-088);
    - at an earlier height, each vote must carry an ML-DSA signature under the validator's current
      consensus key (`crates/pqc-state/src/store.rs:1612-1622`).

Signature checks come last so that malformed evidence costs no lattice verification. A
transaction that fails any rule is invalid: no block includes it, and the submitter's nonce does
not advance (asserted in `crates/pqcd/tests/byzantine_collusion.rs:570-583`).

### 3.4 Validity window

`EVIDENCE_VALIDITY_WINDOW_BLOCKS = 2_419_200` blocks, a compile-time constant
(`crates/pqc-state/src/apply/slashing.rs:33`). The comment above it says governance can update
it; no governance effect does. The window is counted in blocks, not time. On `viper-testnet-7`
(6 s blocks while transactions wait, one block per 60 s when idle) it is at least 168 days.

The same constant bounds how long a replaced classical key is kept for evidence
(`crates/pqc-state/src/apply/classical_key.rs:106-123`), with at most
`MAX_RETIRED_CLASSICAL_KEYS = 4` retired keys per validator (`crates/pqc-types/src/hybrid.rs:47`).

### 3.5 Deduplication and replay

- **One penalty per validator record.** A successful evidence sets `tombstoned = true`
  (`crates/pqc-state/src/apply/slashing.rs:234`); any further evidence against the same record,
  for any height, fails rule 9. Several double votes of one validator are punished once.
- **Transaction replay** is prevented by the account nonce of the submitter, as for every
  transaction. The evidence payload itself carries no nonce: the same two votes submitted again
  hit rule 9.
- **Cross-network replay** is prevented by `fork_digest` in the vote preimage (§3.2).
- Nodes keep one evidence file per (validator, height, round, step)
  (`crates/pqcd/src/equivocation.rs:89-104`); this is local, not a consensus rule.

### 3.6 Who submits

Anyone with an account that can pay the fee. A node that sees two conflicting votes writes the
evidence to `<data_dir>/equivocation-evidence/` and logs `EQUIVOCATION_DETECTED`
(`crates/pqcd/src/devnet/dispatch.rs:1173-1200`); it does not submit it itself, having no account
to pay from (`crates/pqcd/src/equivocation.rs:6-10`). `pqcd wallet submit-evidence` builds and
signs the transaction (`crates/pqcd/src/cli/wallet.rs:1223-1236`). The base gas is 30
(`crates/pqc-state/src/gas_schedule.rs:97`). The submitter receives nothing from the penalty
(`sender` is unused, `crates/pqc-state/src/apply/slashing.rs:270-275`).

## 4 Consequence of accepted evidence

All mutations happen in the working copy of the transaction and commit together or not at all
(`crates/pqc-state/src/apply/slashing.rs:76-79`). In order:

### 4.1 Effective fraction

Let `B` be the validator's `self_bond`, `A` the sum of `self_bond` over validators whose status
is Active (`crates/pqc-state/src/store.rs:1426-1431`; the offender is included if it is Active),
and `W` the sum of amounts slashed by earlier evidence in the last `CORRELATION_WINDOW_BLOCKS`
blocks, after pruning older entries (`crates/pqc-state/src/apply/slashing.rs:191-212`,
`crates/pqc-state/src/store.rs:1304-1330`). The current slash is not in `W`. All integer, floor
division (`crates/pqc-state/src/apply/slashing.rs:354-390`):

```
base_bps       = 500                                   ; 5 %
if A == 0: effective_bps = base_bps
else:
  ratio_bps      = min(10_000, W * 10_000 / A)
  multiplier_bps = min(10_000, ratio_bps * 3)          ; saturates at W = A/3
  boost_bps      = 10_000 + multiplier_bps * 19        ; 1x .. 20x
  effective_bps  = min(10_000, base_bps * boost_bps / 10_000)
slash_amount   = B * effective_bps / 10_000
```

A single slash in an empty window takes 5 % of the bond. When the stake slashed in the window
reaches a third of the active stake, the fraction reaches 100 %. Example: four validators with
equal bond `b`, two of them equivocate. The first proof takes `0.05 b` (W = 0). For the second,
`A = 3b` (the first is no longer active), `W = 0.05 b`: `ratio_bps = 166`, `multiplier_bps = 498`,
`boost_bps = 19 462`, `effective_bps = 973`, about 9.7 % of `b`.

| Parameter | Value | Where | Kind |
|---|---|---|---|
| base fraction | 500 bps | `crates/pqc-state/src/apply/slashing.rs:36` | constant (see §6.1) |
| `CORRELATION_WINDOW_BLOCKS` | 6 220 800 blocks | `crates/pqc-state/src/apply/slashing.rs:50` | constant |
| saturation factor | 3 | `crates/pqc-state/src/apply/slashing.rs:65` | constant |
| maximum boost | 19 (20x) | `crates/pqc-state/src/apply/slashing.rs:58` | constant |

The correlation window was sized for 500 ms blocks; on 6 s blocks it is about 432 days, and on
the one-minute blocks of an idle `viper-testnet-7` about 11.8 years. The
ledger of recent slashes is part of the state root (`crates/pqc-state/src/store.rs:479-489`).

### 4.2 Bond, status, tombstone

- `self_bond -= slash_amount`, or `self_bond = 0` if smaller
  (`crates/pqc-state/src/apply/slashing.rs:218-228`).
- `status = Jailed`, from whatever status the record had (`:231`).
- `tombstoned = true`, permanently (`:234`).
- `(H, slash_amount)` is appended to the correlation ledger (`:245-248`).

### 4.3 Where the amount goes

`slash_amount` is credited to the protocol address `[0x01; 32]` of
[address.md §4.2](address.md) (`crates/pqc-state/src/apply/slashing.rs:42`, `:239`, `:406-430`);
the account is created if absent, with no keys. The address is not derived from a public key, so
no transaction can be signed for it, and no governance effect in force moves funds
(`crates/pqc-types/src/governance.rs`). The amounts are therefore out of circulation. The
remainder of the bond, `B - slash_amount`, stays in the validator record (§4.5).

### 4.4 Removal from the active set; later votes

The consensus engine derives the validator set and the commit quorum from the state:
`active_validators()` keeps status Active only (`crates/pqc-state/src/store.rs:1154-1162`,
`crates/pqc-consensus/src/commit.rs:230-262`), and the quorum is `floor(2n/3) + 1` validators,
one vote each (`crates/pqc-consensus/src/quorum.rs:13-15`). Setting `Jailed` is therefore the
whole removal: from the first height whose validator set is read from the state after the
evidence, the offender's proposals and votes count for nothing and its signatures are not part
of a valid commit. Votes it signed before that height stay valid where they were valid; a block
it helped finalise is not undone.

Voting power does not depend on the bond. The economic part of the penalty (§4.1) and the
consensus part (removal) are independent: removal is what protects agreement.

### 4.5 Jail, unjail, exit after a slash

`ValidatorUnjail` (`crates/pqc-state/src/apply/validator.rs:146-181`) moves a Jailed validator
back to Active (or Candidate if the set is full) but refuses a tombstoned one (`:151-153`), and
from rules version 6 one without a classical key (`:160-165`). The only transition that sets
`Jailed` is equivocation, and it always tombstones, so **today unjail never succeeds**: removal is
permanent.

A tombstoned validator also cannot exit (`ValidatorExit` needs status Active,
`crates/pqc-state/src/apply/validator.rs:119-127`) nor register again at the same address
(`ValidatorRegister` refuses an existing record that is not Exited,
`crates/pqc-state/src/apply/validator.rs:57-61`). The remaining bond stays locked in the record;
no transition in force returns it.

## 5 Bond and unbonding as security parameters

| Parameter | Value | Where | Kind |
|---|---|---|---|
| `VALIDATOR_MIN_SELF_BOND` | 1 000 000 000 000 venom | `crates/pqc-types/src/validator.rs:17` | constant; enforced on `ValidatorRegister` from rules version 4 (`crates/pqc-state/src/apply/validator.rs:51-55`) |
| `VALIDATOR_ACTIVATION_PERIOD_BLOCKS` | 60 | `crates/pqc-types/src/validator.rs:21` | constant, rules version 4 |
| `VALIDATOR_UNBONDING_PERIOD` | 120 blocks | `crates/pqc-types/src/validator.rs:24` | constant |
| `VALIDATOR_MAX_ACTIVE_SET_SIZE` | 24 | `crates/pqc-types/src/validator.rs:8` | constant |

The minimum bond is an **admission gate**, not a security deposit sized against an attack: with
one vote per validator, it makes registering a validator require coins someone chose to give
(ADR-078). Genesis validators are not subject to it (the genesis validator of `viper-testnet-7`
has a bond of 10⁹ venom).

`ValidatorExit` sets `Unbonding { start_height }` (`crates/pqc-state/src/apply/validator.rs:119-138`).
At the end of each block, a record with `H >= start_height + 120` becomes Exited and its bond is
credited to the operator account (`crates/pqc-state/src/store.rs:1185-1207`,
`crates/pqc-consensus/src/engine.rs:287-295`). An Unbonding validator is out of the active set
at once.

**Relation to the evidence window.** The unbonding period (120 blocks) is about 20 000 times
shorter than the evidence window (2 419 200 blocks). A bond is commonly required to stay
slashable for at least the evidence window; here it does not:

- evidence that lands **during** unbonding is effective: the record becomes Jailed, the
  unbonding transition no longer matches it, and the remaining bond stays locked (tested:
  `crates/pqc-state/src/apply/slashing/tests.rs:338-362`);
- evidence that lands **after** the validator has Exited still passes rule 8 (an Exited record
  exists). The bond has already been paid out, but `self_bond` in the record is not set to zero
  on exit (`crates/pqc-state/src/store.rs:1192-1195`). The transition then deducts from a bond
  that no longer exists and credits the protocol address with an amount debited from no
  account. The offender keeps the whole bond. This path is not covered by a test. See §7, W-1.

The removal (§4.4) does not depend on the bond and is not affected: an Exited validator is
already outside the set.

## 6 Governance and the registry

### 6.1 The equivocation entry

At genesis the registry holds one entry, `0x01`, with `slash_fraction_bps = 500`,
`tombstone = true`, `jail_duration_blocks = 0` (`crates/pqc-state/src/store.rs:575-587`). The
entry is in the state root, but the equivocation transition does **not** read it: it uses the
constant `SLASH_FRACTION_BPS = 500` (`crates/pqc-state/src/apply/slashing.rs:36`, `:214`). The
accessor that would read the registry, `effective_slash_fraction_bps`
(`crates/pqc-state/src/store.rs:1418-1423`), has no caller. No governance effect can change entry
`0x01` (§2). The base fraction, the windows and every number of §4–§5 are constants: changing any
of them is a change of rules, scheduled at a block height ([UPGRADES.md](../UPGRADES.md)).

### 6.2 Governance-added types

`AddSlashingVerifier` (governance effect `0x06`, `crates/pqc-types/src/governance.rs:21`)
registers an entry in `0x10..=0xFF` with a fraction of at most 10 000 bps and a lifecycle of
Active or Discouraged (`crates/pqc-state/src/apply/governance.rs:516-571`). Such an entry is data
only: there is no transaction that submits evidence of a type other than `0x01`, and no code that
verifies it. A new offence needs a code change and a rules version. A pending `AddSlashingVerifier`
proposal does not survive a checkpoint restore (`crates/pqc-consensus/src/storage.rs:1745-1760`).

## 7 On `viper-testnet-7` today

- **Validator set.** Proof of authority: every validator is run by the one operator of the
  network (genesis has one validator; [genesis/README.md](../genesis/README.md), README). From
  rules version 4 others can be admitted only with a bond that someone holding coins gives them.
  The accountability rule therefore binds validators the operator runs; it is in force so that a
  double vote is provable and removable by anyone, not because outside validators exist.
- **Rules versions** ([UPGRADES.md](../UPGRADES.md)): version 3 from block 2 500 (two voting
  phases with rounds, ADR-077: prevote and precommit both exist and both are evidence); version 4
  from block 4 000 (admission, ADR-078); version 5 from block 13 600 (classical keys); version 6
  from block 15 100 (composite consensus signatures, ADR-088: from that height evidence must carry
  composite signatures, §3.3 rule 10). The evidence rule itself is the same under every version;
  only the signature scheme follows the height of the votes.
- **Coins** are test coins with no value (ADR-089). The economic penalty exists because the
  feature is built in; what protects agreement is the removal.

### 7.1 What the collusion tests show

`crates/pqcd/tests/byzantine_collusion.rs` (built only with `--features attack-modes`) runs
in-process networks whose colluding validators sign two votes for every round and step:

- `two_of_seven_sign_everything_twice_and_five_keep_one_chain` (`:636`): with `f = 2` of
  `n = 7`, every node holds the same chain, it goes on, every honest node has written evidence
  against both colluders, and each evidence submitted removes its validator (active set 7 → 6 →
  5); the five that remain go on, and later commits carry no signature of the two.
- `two_of_seven_sign_everything_twice_across_the_change_to_composite_signatures` (`:423`): the
  same across rules versions 5 and 6. Evidence of ML-DSA votes from before the boundary and of
  composite votes from after it both remove their validator; evidence made of two ML-DSA-only
  votes at a composite height is refused and the validator stays.
- `two_of_four_signing_everything_twice_do_not_split_the_other_two` (`:752`): with `f + 1`
  colluders the protocol promises nothing; the test observes that the two honest nodes are not
  made to commit different blocks over its gossip, and that evidence exists. This is an
  observation about this implementation, not a safety claim.
- `two_of_four_abstaining_stop_the_chain_and_nothing_else` (`:794`) and
  `two_proposers_of_seven_silent_or_replaying_cost_rounds_not_blocks` (`:829`): silence stops or
  slows the chain; no offence is recorded, as none exists for it.

Limits of these tests are in KNOWN-ISSUES R-08: the colluders use the node's own gossip, which
sends the same messages to every peer; the network is loopback; sets larger than seven are not
covered.

## 8 Known limits and weaknesses

**Admission condition.** No validator that the operator does not run is admitted on a network of
this project before the rules version that closes W-1 to W-5 is in force on it. Until then every
validator is operator-run, and the weaknesses below cost nothing to anyone but the operator.
That rules version is **7** (§9, ADR-090): W-1 to W-5 are **closed from rules version 7**, in force
on `viper-testnet-7` from block 16 600 (2026-12-12). Below that block they stood as described here.

- **W-1 Evidence after exit** (closed from rules version 7, in force on `viper-testnet-7` from block 16 600; §9.1). Unbonding (120 blocks) is far shorter than the evidence window
  (2 419 200 blocks), and the bond of an Exited record is not zeroed. Evidence against an Exited
  validator credits the protocol address with an amount debited from no one, and the offender
  keeps its bond (§5). A fix needs a rules version: zero `self_bond` on exit, or refuse evidence
  against Exited records, or make unbonding at least as long as the window.
- **W-2 Consensus key rotation erases evidence** (closed from rules version 7, not yet
  scheduled; §9.2). `ConsensusKeyRotate` overwrites
  `consensus_pk` at activation (`crates/pqc-state/src/store.rs:911-950`, overwrite at `:948`) and keeps no
  retired ML-DSA key; rule 10 verifies against the current one only. Double votes signed under a
  replaced consensus key can no longer be proven. (Replaced classical keys are kept, §3.4.)
- **W-3 Registry not wired** (closed from rules version 7, in force on `viper-testnet-7` from block 16 600; §9.3). The registry entry `0x01` is not read by the transition (§6.1). Today
  this is harmless, because both say 500 bps; a reader of the state root must not assume the
  registry value is the one applied.
- **W-4 Tombstone binds the address, not the key** (closed from rules version 7, not yet
  scheduled; §9.4). `consensus_key_in_use` considers only Active
  and Candidate records (`crates/pqc-state/src/store.rs:1213-1220`), so the consensus key of a
  tombstoned validator can be registered again from another operator address. Under rules
  version 4 that needs the minimum bond.
- **W-5 Remaining bond locked** (closed from rules version 7, in force on `viper-testnet-7` from block 16 600; §9.5). After a slash the remaining bond can be neither withdrawn nor
  reused (§4.5); this is a property of the code, not a stated decision.
- No liveness penalty (`0x02` is a name only); no proposal-equivocation offence; no evidence of
  invalid blocks or of censorship.
- No reward for the submitter; a node does not submit evidence by itself (§3.6). Accountability
  relies on someone with an account submitting the file within the window.
- The correlation penalty is computed on bond, while voting power is one per validator: it scales
  money, not influence on agreement.
- Accountability does not extend past `f`: with more than a third of the validators faulty the
  protocol gives no safety guarantee, and what remains is the signed evidence against those who
  voted twice. On a network where one operator runs every validator, that evidence identifies the
  operator's keys; it does not protect against the operator.

## 9 From rules version 7 (ADR-090)

Rules version 7 is in force on `viper-testnet-7` from block 16 600 (2026-12-12, scheduled by v0.17.0;
[UPGRADES.md](../UPGRADES.md), `BUILTIN_SCHEDULES`). On a network that schedules it,
everything of §1–§8 holds below its first block, and from that block the rules below replace
the ones they name. Each is gated by `pqc_types::bonded_accountability(rules_version)`
(`crates/pqc-types/src/upgrade.rs`), the rules version of the block that applies the
transaction or runs the end-of-block step.

| | Up to version 6 | From version 7 |
|---|---|---|
| Unbonding period | 120 blocks | 201 600 blocks (`VALIDATOR_UNBONDING_PERIOD_V7`, `crates/pqc-types/src/validator.rs`) |
| Evidence validity window (§3.4) | 2 419 200 blocks | 201 600 blocks (`EVIDENCE_VALIDITY_WINDOW_BLOCKS_V7`, `crates/pqc-types/src/slashing.rs`), never longer than unbonding |
| Correlation window (§4.1) | 6 220 800 blocks | 201 600 blocks (`CORRELATION_WINDOW_BLOCKS_V7`) |
| Bond of a released (Exited) record | stays in `self_bond` | zero |
| Amount slashed | fraction of `self_bond`, whatever the status | fraction of what the record holds: `self_bond` if bonded, jailed or unbonding, nothing if Exited; credited exactly |
| Base fraction | constant 500 bps | `slash_fraction_bps` of registry entry `0x01` |
| Key a vote is checked against (§3.3 rule 10) | current consensus key (with current or replaced classical keys at composite heights) | the consensus key, and at composite heights the classical key, valid at the evidence height |
| Retired consensus keys | not kept | kept with their heights, state category `0x14` |
| Tombstone | the address | the address and every known key of the validator, state category `0x15` |
| `ValidatorExit` of a Jailed validator | refused | accepted: the rest of the bond unbonds |

201 600 blocks are 14 days of 6 s blocks. The windows are counted in blocks: on a chain that
makes one block a minute when idle they last up to 140 days, never less than 14.

### 9.1 Bond and evidence (W-1)

A validator that exits is Unbonding with its bond in `self_bond`, out of the active set at once;
it is slashable throughout. Its bond is released at the end of block
`start_height + 201 600 + 2` (`pqc_types::unbonding_release_height`): `start_height` is the
state height the exit was applied to, so the exit is in block `start_height + 1`, the last height
the validator voted at in the set, and evidence, judged against the state height of the block
that includes it (§3.3 rule 7), can show that vote up to block `start_height + 201 602`, whose
transactions are applied before its end-of-block releases. The release credits the bond to the
operator and sets `self_bond` to zero.

A slash takes the effective fraction (§4.1) of what the record holds: `self_bond` while the
validator is Active, Candidate, Jailed or Unbonding, nothing once it is Exited (released under
version 7, or under an earlier version with the paid amount still showing). The protocol address
is credited exactly the amount taken. Evidence that lands after the release slashes zero; the
zero is recorded in the correlation ledger, and the validator is jailed and tombstoned as by any
accepted evidence. A record that was Unbonding when version 7 came into force is released
201 600 blocks after its own start height.

A slash during unbonding makes the record Jailed, which stops its release; the rest is released
as in §9.5.

### 9.2 Retired consensus keys (W-2)

When a consensus key rotation takes effect under version 7, the replaced key is stored with the
heights whose votes it signed, `valid_from..=valid_until`, where `valid_until` is the block at
whose end the rotation took effect and `valid_from` the start of that key (the registration
height for the key a validator registered with). One leaf per validator in category `0x14`
holds the start height of the current key and the retired keys. A retired key is dropped at the
next rotation once `valid_until` is more than 201 600 blocks old.

Rule 10 of §3.3 becomes: each vote must verify under the key valid at the evidence height,
which is the retired key whose range holds the height, else the current key; at a height of
composite consensus, the composite of that ML-DSA key and of the classical key valid at that
height (a classical key replaced by a registration applied at state height `a` signed the votes
up to height `a + 1`). Keys replaced before version 7 were not kept and cannot be used.

### 9.3 Fraction (W-3)

The base fraction of §4.1 is `slash_fraction_bps` of registry entry `0x01`, at most 10 000, read
at slash time. No governance effect can change that entry (§2, §6.1); the registry value in the
state root is now the value applied.

### 9.4 Tombstoned keys (W-4)

Accepted evidence under version 7 also tombstones the validator's current consensus key, its
retired consensus keys, its current classical key and its replaced classical keys: the digest
`tagged_hash("VIPER-TOMBSTONED-KEY-V1", pk)` of each enters category `0x15`, permanently. From
version 7 a tombstoned key is refused from any address by `ValidatorRegister` and
`ConsensusKeyRotate` (`CONSENSUS_KEY_TOMBSTONED`) and by `ValidatorRegisterClassicalKey`
(`CLASSICAL_KEY_TOMBSTONED`), and a rotation to it recorded earlier does not take effect. The
keys of a record tombstoned under an earlier version count as tombstoned too.

### 9.5 The rest of the bond (W-5)

A Jailed validator may send `ValidatorExit` under version 7: it becomes Unbonding and its
remaining bond is paid to its operator 201 600 blocks later. It stays tombstoned and never
validates again: unjail refuses it (§4.5), `ValidatorRegister` at its address is refused even
once it is Exited (`ALREADY_TOMBSTONED`), and its keys are refused everywhere (§9.4). Until it
exits, the rest stays in the record.

### 9.6 Correlation window

201 600 blocks, the evidence window: a slash is recorded at the height it is applied, and
evidence of a fault lands at most one window after the fault, so any two faults at the same
height are in each other's window whenever each is proven. The formula of §4.1 is unchanged.

### 9.7 What version 7 does not change

Removal from the active set (§4.4), voting power one per validator, the offences (§2), the
absence of a liveness penalty, of a proposal-equivocation offence and of a reward for the
submitter (§8). Nothing of version 7 writes state below its first block: categories `0x14` and
`0x15` are empty and the state root is that of version 6.

Tests: `crates/pqc-state/src/tests/accountability.rs`.
