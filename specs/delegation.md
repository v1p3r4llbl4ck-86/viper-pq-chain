# Delegation And Open Validator Entry

**Status:** implemented in 0.37.0, rules version 13, in force on `viper-testnet-7` from block 42 000; removal of silent validators in 0.38.0, rules version 14, from block 48 000 (ADR-110) ·
**Decision:** ADR-109 · **Code:** `pqc_types::staking`, `pqc_state::apply::delegation`,
`StateStore::process_open_entry`, routes in `crates/pqcd/src/devnet/staking_api.rs`, CLI in
`crates/pqcd/src/cli/wallet/staking.rs`.

The coins of the test network are test coins: no value, not for sale, free from the faucet.
Delegating bonds them to a validator; what a delegator receives is a share of the transaction
fees the network already pays to validators, in the same test coins. Nothing here is an offer or a
promise of any amount. It extends `SPEC-VAL-001` (`validator-staking.md`); where the
two differ for rules version 13 and later, this document applies.

## 1. Votes

Every quorum counts validators, one vote each, as before version 13 (`pqc_types::quorum`). Stake
decides admission, removal of validators that entered on stake, and how fees are shared. The
light client (`specs/light-client.md`) is unchanged: the validator set is the list of active
records of state category `0x07`.

The **power** of a validator is its self-bond plus the sum of the delegations bonded to it.

## 2. Parameters

Fixed by the rules (`pqc_types::staking`):

| Name | Value |
|---|---|
| `VALIDATOR_MIN_SELF_BOND_V13` | 10 000 000 000 venom |
| `VALIDATOR_MIN_POWER` | 1 000 000 000 000 venom |
| `MIN_DELEGATION` | 10 000 000 venom |
| `MAX_DELEGATORS_PER_VALIDATOR` | 64 |
| `MAX_UNBONDING_PER_DELEGATION` | 4 |
| `MAX_UNBONDING_PER_VALIDATOR` | 256 |
| `DEFAULT_COMMISSION_BPS` | 1 000 |
| `MAX_COMMISSION_BPS` | 5 000 |
| `MAX_COMMISSION_STEP_BPS` | 500 |
| `COMMISSION_CHANGE_INTERVAL_BLOCKS` | 14 400 |
| `ACTIVATIONS_PER_PERIOD_V13` | 1 |
| `LIVENESS_WINDOW_BLOCKS` | 7 200 (rules version 14) |
| activation period | 60 blocks (`VALIDATOR_ACTIVATION_PERIOD_BLOCKS`) |
| active set cap | 24 (`VALIDATOR_MAX_ACTIVE_SET_SIZE`) |
| unbonding | `unbonding_release_height`: 201 600 + 2 blocks from rules version 7 |

## 3. Transactions

All three are refused before rules version 13 — not executed at all, not even as out of gas —
and in a build without `token_economics` (`TOKEN_ECONOMICS_DISABLED`). Mempool admission runs the
same checks against the current state (`STAKING_REFUSED`), and for `Delegate` also checks the
balance against amount plus signed fees.

### 3.1 `Delegate`, `msg_type = 0x0408`

Sender: any account. Permission bit: vault (as a transfer). Gas: 10. Payload, deterministic CBOR
map, exactly these keys in this order:

| Key | Field | Type |
|---|---|---|
| 1 | `validator` | bstr, 32 bytes, operator address |
| 2 | `amount` | bstr, 16 bytes, big-endian u128, venom |

Refused when: the amount is zero; the sender has no delegation to that validator and the amount
is below `MIN_DELEGATION`, or the validator already has `MAX_DELEGATORS_PER_VALIDATOR`
delegators; the sender is the validator; the validator does not exist, is tombstoned, or is not
`candidate` or `active`; the balance is below the amount. Effect: the amount leaves the balance
and is added to the delegation `(validator, sender)`.

### 3.2 `Undelegate`, `msg_type = 0x0409`

Same payload and gas. Refused when: the amount is zero or above the sender's delegation to the
validator; what is left would be above zero and below `MIN_DELEGATION`; the sender already has
`MAX_UNBONDING_PER_DELEGATION` pending undelegations from that validator, or the validator has
`MAX_UNBONDING_PER_VALIDATOR`. Allowed whatever the validator's status. Effect: the amount leaves
the delegation (removed when zero) and a pending undelegation `(delegator, amount, start_height =
state height, release_height = unbonding_release_height(rules_version, start_height))` is
recorded. At the end of block `release_height` the amount is credited to the delegator, with the
self-bond releases of that block (`process_validator_unbonding_expirations`).

There is no redelegation: a move is an undelegation then a delegation.

### 3.3 `ValidatorSetCommission`, `msg_type = 0x040A`

Sender: the validator's operator; not exited, not tombstoned. Permission bit: governance (as the
other validator transactions). Gas: 5. Payload: CBOR map `{1: commission_bps (uint)}`. Refused
when the value is above `MAX_COMMISSION_BPS`, differs from the commission in force by more than
`MAX_COMMISSION_STEP_BPS`, or when a previous change was made less than
`COMMISSION_CHANGE_INTERVAL_BLOCKS` before the state height. The commission in force before any
change is `DEFAULT_COMMISSION_BPS`.

### 3.4 `ValidatorRegister` and `ValidatorExit`

From version 13 `ValidatorRegister` needs a self-bond of at least `VALIDATOR_MIN_SELF_BOND_V13`
(`VALIDATOR_BOND_TOO_LOW` with the minimum otherwise); the validator is a candidate. A candidate
may send `ValidatorExit`: it starts unbonding as an active validator does.

## 4. Sharing fees

`distribute_block_fees` is unchanged in what it pays to whom (half to the proposer, the rest in
equal parts to the active validators, rounding to the proposer). From version 13 every amount `R`
it credits to a validator that has delegations is split: `C = ⌊R × commission / 10 000⌋` and the
floors' remainder stay with the validator; each delegator `i` receives `⌊(R − C) × dᵢ / P⌋`, where
`dᵢ` is its bonded delegation and `P` the validator's power, in delegator address order. The
products are exact (256-bit). The parts add up to `R`.

## 5. Entering and leaving the set

At every activation height `h` (a multiple of 60, after the block's height advanced), under
version 13, in this order:

1. Every active validator whose record of category `0x19` says `entered_on_stake` and whose power
   is below `VALIDATOR_MIN_POWER` starts unbonding with `start_height = h`, in address order,
   while more than one validator stays active. Under rules version 14 so does every active
   validator with `entered_on_stake` whose `last_proposed_height` is at least
   `LIVENESS_WINDOW_BLOCKS` below `h`; before the check, one that has no `last_proposed_height`
   (it entered under version 13) gets `h`. Leaving clears the field. There is no penalty.
2. If the chain is in protected mode at `h + 1`, nothing more.
3. The eligible candidates are those not tombstoned with power at least `VALIDATOR_MIN_POWER`, a
   registered classical key (version 6), a release declaration valid at `h + 1` (version 11). They
   are ordered by power (higher first), registration height (earlier first), address (lower
   first). The first `ACTIVATIONS_PER_PERIOD_V13` become active while the set has fewer than 24
   members, and their record gains `entered_on_stake` and, under version 14,
   `last_proposed_height = h`.

Under rules version 14, at the end of every block and before the height advances, if the proposer
named in the header is active and has `entered_on_stake`, its `last_proposed_height` becomes the
height of the block.

Validators active before version 13 never have `entered_on_stake`: step 1 does not apply to them.
The stake-weighted churn limit of version 4 is not used under version 13.

## 6. Slashing

A valid equivocation evidence under version 13 slashes, besides the self-bond, with the same
effective fraction (after the correlation multiplier): every bonded delegation to the validator,
and every pending undelegation from it whose `start_height` is at least the evidence height. The
amounts are credited to the account the self-bond slash goes to (`[0x01; 32]`). The correlation
ledger records the self-bond slash only.

## 7. State

Category `0x19` (`StateCategory::Staking`), one leaf per validator with a record, keyed by the
32-byte validator address. Leaf: `tagged_hash("VIPER-STAKING-V1", chunk(payload))`, payload:

```
commission:      0x00 | 0x01 || u16_be
changed_at:      0x00 | 0x01 || u64_be
entered_on_stake u8 (0 or 1)
n_delegations    u64_be, then per delegation in delegator order: delegator[32] || amount u128_be
n_unbonding      u64_be, then per entry in (release_height, delegator, start_height) order:
                 delegator[32] || amount u128_be || start_height u64_be || release_height u64_be
last_proposed    absent | 0x01 || u64_be (rules version 14)
```

A record with no commission set, no `entered_on_stake`, no delegation and no pending undelegation
is removed. No leaf exists before the first transaction of version 13: every earlier state root
is unchanged. Checkpoints carry the records (`staking`, omitted while empty).

## 8. Reading

- `GET /v1/validators/{address}/delegations`: `validator`, `status`, `self_bond`, `delegated`,
  `power`, `commission_bps`, `commission_changed_at`, `entered_on_stake`, `last_proposed_height`,
  `silent_exit_height` (the height it leaves at if it proposes nothing more), `delegations`
  (`delegator`, `amount`), `unbonding` (`delegator`, `amount`, `start_height`, `release_height`).
- `GET /v1/accounts/{address}/delegations`: `delegator`, `delegations` (`validator`, `amount`),
  `unbonding` (`validator`, `amount`, `start_height`, `release_height`).

Amounts are decimal strings. CLI: `pqcd wallet delegate | undelegate | set-commission |
delegations`.
