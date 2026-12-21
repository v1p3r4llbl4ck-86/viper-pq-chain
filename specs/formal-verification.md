# Formal verification of the rules (ADR-101)

What the machine checks about the rules of consensus and governance, with
which tool, up to which bound, and what it leaves out. Run everything with

```sh
scripts/formal.sh            # Kani, Quint (tests and simulation), Apalache
scripts/formal.sh kani       # proofs on the Rust code only (a few minutes)
scripts/formal.sh quint      # models: typecheck, runs, simulation
scripts/formal.sh apalache   # models: symbolic check (slow)
```

The tools are pinned in `docker/formal/Dockerfile` (Kani 0.68.0, Quint
0.35.0, Apalache 0.63.0 on Java 21); nothing is installed on the host. The
GitHub workflow `formal` runs Kani and Quint on each push to `main`, and
Apalache weekly.

## On the code: Kani

Kani checks a Rust function for **every** input satisfying the stated
assumptions (bounded model checking with CBMC): a proof is not a sample.

| ID | Property | Where | Bound |
|---|---|---|---|
| K1 | The quorum of a block is `⌊2n/3⌋ + 1`; the honest validators alone reach it; two quorums share at least `f + 1` validators; the Byzantine ones alone never make one | `pqc-types/src/quorum.rs` (`bft_quorum`, `max_faulty`, `one_honest`) | every `n` from 1 to 4096 |
| K1 | The light client's quorum `n − ⌊(n−1)/3⌋` is the same function | `pqc-light-client/src/lib.rs` (`quorum_for`) | every `n` from 1 to 4096 |
| K2 | The governance quorum `⌈2n/3⌉`: the Byzantine validators never reach it, and any set of yes votes that does holds a strict majority of the honest ones; it is the block quorum or one less (one less exactly when `3 ∣ n`) | `pqc-types/src/quorum.rs` (`governance_quorum`) | every `n` from 1 to 4096 |
| K3 | The rules version of a height never goes back; each upgrade takes effect exactly at its height; the switches of v10, v11, v12 stay on once on | `pqc-types/src/upgrade.rs` (`UpgradeSchedule::new`, `rules_version_at`) | every schedule of up to three upgrades `new` accepts, every height |
| K4 | A slash never shortens protected mode; it protects every height up to its promise and ends by itself; `since` moves only on a new period | `pqc-state/src/store.rs` (`ProtectedMode::after_slash`, `covers`) | every height and period, slashes in height order |

Every other quorum of the code (`pqc-consensus` `bft::quorum`,
`quorum::quorum_size`, `viper-evidence` `quorum_size`, governance
`quorum_required`) calls the functions of `pqc_types::quorum`.

## On the protocol: Quint models

`specs/bft_consensus.qnt` models the three phases (propose, prevote,
precommit) up to rules version 12: per-height validator sets, the v11 rule
(only declared validators count, against the threshold of all active ones)
and the expulsion of a validator proved to have signed two different votes
for one height, round and step (ADR-100). `specs/governance.qnt` models
proposals, votes, tallies, registrations, jails, slashes and protected mode.

| ID | Property | Model, instance | How |
|---|---|---|---|
| S1 | No two honest validators ever decide different values at one height (every decision, not the last one only) | `bft_consensus_n4` (4 validators, 1 Byzantine), `bft_consensus_n4_v11` (honest validator 2 not declared) | Apalache (bounded depth), simulation 10 000 runs × 40 steps |
| S3 | Only Byzantine validators are ever proved to have signed twice, so no honest one is expelled | all instances, also `bft_consensus_n4_f2` (2 Byzantine) | Apalache, simulation |
| S4 | Agreement holds after an expulsion shrinks the set | `bft_consensus_n4`; run `expelledThenDecidedTest` (expulsion, then a decision with 3 of 3) | simulation, run |
| S2 | Accountable safety *by equivocation*: **does not hold** beyond `f` | `bft_consensus_amnesia`, run `amnesiaBreaksAgreementWithoutEquivocationTest` | a counterexample (below) |
| G1 | While protected, the validator set never grows and no proposal is submitted or takes effect; protected mode lasts exactly as long as the latest promise; every slash is covered | `governance_n4` (4 validators, 1 Byzantine, 1 outsider, 2 proposals, period 2 over 5 blocks) | Apalache, simulation |
| G2 | While the Byzantine validators are at most `f` of the active set, a passed proposal has a strict majority of the honest active validators | `governance_n4` | Apalache, simulation; a mutation (threshold `n/2 + 1`) is caught |

**Witnesses.** Each model carries properties that MUST be violated
(`witnessNoDecision`, `witnessNoExpulsion`, `witnessNoProtection`,
`witnessNoPassDuringProtection`, `witnessNoApplyAfterProtection`):
`scripts/formal.sh` fails if the checker cannot violate one, because then the
model never reaches what the real properties are about.

### The counterexample of S2

With two Byzantine validators of four (more than the `f = 1` the protocol
tolerates), honest 2 proposes and decides value 1 in round 0 with the votes
of 3 and 4; honest 1 saw nothing of round 0, moves to round 1, where
Byzantine 4 proposes value 2, and decides it with the votes of 3 and 4.
Validators 3 and 4 never signed two different votes for one round: they
forgot their lock ("amnesia"). Equivocation evidence cannot prove it;
proving it needs the lock history of each validator, the accountability
protocol of Tendermint. Within the assumption of the protocol S1 holds; the
limit is recorded in KNOWN-ISSUES R-27.

## What this does not prove

- **Bounds.** Kani: up to the stated bounds. Quint: four validators, one or
  two heights, two or three rounds; Apalache explores every execution only a
  few steps deep (6 for the consensus, 8 for governance; `FORMAL_APALACHE_STEPS`), and the
  simulation samples deeper executions.
- **A model is not the code.** S1-S4 and G1-G2 are about `specs/*.qnt`; only
  K1-K4 are about the Rust. The model mirrors `pqc-consensus/src/{round,commit,quorum}.rs`
  and `pqc-state/src/apply/{governance,slashing}.rs` by reading, not by
  extraction.
- **Cryptography** (ML-DSA, SLH-DSA, ECDSA, hashes) is assumed correct.
- **Liveness** is not proved (TASK-238).
- **Network**: the model has every vote visible to every validator once
  sent; delays and partitions appear only as the order in which validators
  act.
