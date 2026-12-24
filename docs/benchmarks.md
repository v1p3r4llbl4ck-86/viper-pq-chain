# Benchmarks

How fast Viper PQ Chain is, measured, with the method and the limits of each number.
Release v0.36.0 (commit `ccc05314` plus the benchmark code of TASK-280), measured on
2026-12-23 and 2026-12-24. The raw results of this run, from which every number below is
copied, are in [benchmarks/2026-12-23/](benchmarks/2026-12-23/). How the numbers are taken
and published is ADR-108 in [../DECISIONS.md](../DECISIONS.md).

## The short version

| Question | Answer (median, spread in the sections below) | Where it comes from |
|---|---|---|
| How long does the public network take to make a transaction final? | **1.6 s** from `pqcd wallet send` to the transaction being in a committed block (20 transfers; p95 7.7 s, max 9.1 s) | public network, 20 transfers |
| How often does the public network make a block? | every **60 s** when idle (median of 5 000 blocks; it makes one at once when a transaction waits, at least 6 s after the previous) | public network, read only |
| How many transfers per second does it take at the public network's parameters? | about **11 per second**: a block holds at most 76 ML-DSA-65 transfers (256 KiB of transactions), one block every 6.7 s under load; above that the backlog grows. Measured 10.5 to 11.0 at 15 and 20 offered | local network, four validators |
| And how long to finality below that? | median **4 s** at a 6 s block time (p95 7.2 s) | local network |
| How long does verifying a signature take? | ML-DSA-65 **0.64 ms**; composite ML-DSA-65 + ECDSA P-384 (consensus) **2.0 ms**; SLH-DSA-SHAKE-192s (long-lived attestations) **8.4 ms**; one core | Criterion |
| How long does checking that a block is final take? | **5.7 ms** with the public network's 4 validators (3 composite signatures); 22 ms with 16, 83 ms with 64 | Criterion |
| How long does a light client take to follow the chain from its genesis? | **0.41 s** wall, 0.25 s of CPU, from the genesis to block 37 472 across 7 validator-set changes (it checks the blocks of the changes and the tip, not every block) | public network |
| How long does an offline check of an evidence file take? | **54 ms** for a 377 KB file (whole `pqcd evidence verify` process) | public network file, offline |

These numbers describe this software on one shared virtual machine. Read
[what they do not say](#what-these-numbers-do-not-say) before comparing them with anything.

## What was measured, and how

Three levels, kept apart: a number of one level is never presented as a number of another.

1. **Micro-benchmarks** ([Criterion](https://github.com/bheisler/criterion.rs) 0.5, one
   thread, release build): the cryptography and the verification steps, in isolation, with
   synthetic inputs of the real sizes. Each figure is the median of 100 samples (20 for the
   slow ones, 10 for SLH-DSA signing), with the 95th percentile of the per-iteration time across
   samples.
2. **A local network of four validators** (`crates/pqcd/tests/bench_devnet.rs`): four
   `pqcd` validator nodes in one process, talking over libp2p on loopback, with the rules that
   cost something on the public network: agreement in two voting phases, composite consensus
   signatures (rules version 6, after the four validators registered their classical keys),
   execution re-checks (version 8), up to rules version 10. Transfers are signed beforehand
   (ML-DSA-65, one per sender, as `pqcd wallet send` builds them) and injected at a fixed rate,
   in turn on the four nodes, for 60 s (30 s at the shorter block time) per level. A transfer is
   final when a block that lists it is committed on validator 1: the agreement is BFT, a
   committed block is final, there are no confirmations to wait for. Each level waits for every
   transfer of the previous one to be final.
3. **The public test network observed** (`scripts/bench-live.py`), `viper-testnet-7` through
   its public API: the last 5 000 blocks, ten minutes of watching new blocks appear, a light
   sync from the genesis, the offline check of an evidence file, and 20 transfers (see below).

What was sent to the public network: one faucet request (a new wallet, 10 000 000 test venom)
and 20 transfers of 1 venom from it to a second new address, one at a time, each after the
previous one was final, about 5 s apart (blocks 37 508 to 37 527; the hashes are in
[live-probe.csv](benchmarks/2026-12-23/live-probe.csv)). Nothing else was written. The
capacity of the network is measured on the local network only; the public one is not loaded.

## The machine

One virtual machine (KVM), the same for the three levels:

| | |
|---|---|
| CPU | 8 vCPUs, reported as "AMD EPYC Processor (with IBPB)", 2.8 GHz, one thread per core |
| Memory | 23 GiB |
| System | AlmaLinux 9, kernel 5.14 |
| Rust | 1.97.1, the distribution's toolchain (`rust-toolchain.toml` pins 1.92.0 for CI; there is no rustup on this machine), release profile of the workspace |
| Cap | every benchmark process ran in a systemd unit with `MemoryMax=10G`, `CPUQuota=400%` (four CPUs), `Nice=15`, two build jobs |
| Other load | the machine is shared: it runs other services, one node of the public network among them; the load average was about 5 on 8 vCPUs while the benchmarks ran |

At `Nice=15` on a busy machine the benchmarks get the CPU time the other processes leave:
absolute times are pessimistic and noisier than on an idle machine (the p95 columns show how
much). The ratios between operations are steadier than the absolute values.
[machine.txt](benchmarks/2026-12-23/machine.txt) is what the script recorded.

## 1. Micro-benchmarks

One core. Raw: [micro.csv](benchmarks/2026-12-23/micro.csv) (median, its 95 % confidence
interval, mean, p95, samples, in nanoseconds).

### Signatures

| Operation | Median | p95 | Signature | Bench |
|---|---|---|---|---|
| ML-DSA-44 verify | 0.38 ms | 0.57 ms | 2 420 B | `pqc-crypto/sig_verify` |
| ML-DSA-65 verify | 0.64 ms | 1.36 ms | 3 309 B | same |
| ML-DSA-87 verify | 0.95 ms | 1.55 ms | 4 627 B | same |
| ML-DSA-44 sign | 0.47 ms | 0.75 ms | | same |
| ML-DSA-65 sign | 1.09 ms | 2.13 ms | | same |
| ML-DSA-87 sign | 6.76 ms | 10.94 ms | | same |
| ML-DSA-65 public key decode | 0.34 ms | 0.54 ms | | same |
| ML-DSA-65 sign / verify of a commit digest | 2.07 ms / 0.66 ms | 3.46 ms / 2.07 ms | | same |
| **Composite ML-DSA-65 + ECDSA P-384 verify** (`0x0030`, every consensus signature from rules version 6) | **2.01 ms** | 4.37 ms | 3 405 B | `pqc-crypto/hybrid_sigs` |
| Composite ML-DSA-65 + ECDSA P-384 sign (hedged) | 6.03 ms | 26.05 ms | | same |
| **SLH-DSA-SHAKE-192s verify** (`0x0021`, co-signature of long-lived attestations) | **8.42 ms** | 15.83 ms | 16 224 B | same |
| SLH-DSA-SHAKE-192s sign | **13.2 s** | 15.7 s | | same (10 samples) |
| SHAKE-256 of 256 B / 4 KiB | 4.1 µs / 48.1 µs | 6.0 µs / 67.0 µs | | `pqc-crypto/sig_verify` |

The ECDSA P-384 half costs about two thirds of a composite verification: the pure-Rust `p384`
crate is slower than the lattice part. Signing with SLH-DSA-SHAKE-192s takes seconds, not
milliseconds: that is the price of the hash-based co-signature of `attestation_create_lt`, paid
once by whoever seals, never by the network; verifying it is 8 ms.

### Transactions

| Operation | Median | p95 | Bench |
|---|---|---|---|
| Encode an ML-DSA-65 transfer (3 430 B with the chain id of the public network) | 1.4 µs | 1.9 µs | `pqc-tx/tx_codec` |
| Decode it | 8.6 µs | 18.0 µs | same |
| Its hash | 36.4 µs | 50.2 µs | same |
| Its signing preimage | 8.7 µs | 39.2 µs | same |

Next to a signature verification (640 µs) the codec is noise: admitting a transaction costs
its signature check.

### Blocks, finality and the light client

| Operation | Median | p95 | Bench |
|---|---|---|---|
| **Is a block final?** 4 validators, 3 composite commit signatures (`viper_evidence::verify_block_by`) | **5.68 ms** | 7.02 ms | `viper-evidence/commit_verify` |
| same, 16 validators, 11 signatures | 21.8 ms | 32.3 ms | same |
| same, 64 validators, 43 signatures | 83.1 ms | 130.8 ms | same |
| **Light-client step**: a compact header and the quorum of its committee, 4 members, 3 composite signatures (`pqc_light_client::verify_quorum`) | **5.83 ms** | 7.00 ms | `pqc-light-client/light_verify` |
| same, 16 members, 11 signatures | 22.5 ms | 26.9 ms | same |
| Assemble and commit an empty block (stub signatures: the state machine alone) | 0.21 ms | 0.31 ms | `pqc-consensus/block_throughput` |
| same with one transfer | 0.30 ms | 0.56 ms | same |
| 100 blocks of one transfer each | 39.2 ms | 65.2 ms | same |

Checking a commit is the composite verification times the quorum: about 1.9 ms per signature,
linear in the size of the validator set. The 16 and 64 rows are what a
larger set would cost a light client and an evidence verifier; the network has 4.

### State root and witness

Accounts with one ML-DSA-65 key each (1 952 bytes).

| Operation | 1 000 accounts | 10 000 accounts | Bench |
|---|---|---|---|
| State root | 12.6 ms (p95 15.7) | 120.8 ms (p95 133.2) | `pqc-consensus/block_throughput`, group `state/root_and_witness` |
| Witness of one account leaf | 12.7 ms (p95 19.4) | 114.4 ms (p95 134.0) | same |
| Verify that witness against the root | 67 µs (p95 88) | 86 µs (p95 103) | same |
| Clone of the state (shared key bytes) | 0.17 ms | 7.0 ms | `block_throughput/state_clone_realistic_pk` |
| Commit an empty block over N accounts | 6.65 ms (500 accounts) | 128.3 ms | `block_throughput/state_root_account_count` |

The state root is recomputed over the whole state at every block, so its cost grows with the
number of accounts: about 12 µs per account here, 120 ms per block at 10 000 accounts. The public
network has far fewer accounts today; this is the cost that grows first with use. Verifying a
witness stays under 0.1 ms: it is logarithmic.

## 2. A local network of four validators

Four validators in one process, composite consensus signatures (3 per block, the quorum),
rules version 10, at most 262 144 bytes of transactions per block (`MAX_BLOCK_TX_BYTES`, one
gossip frame), ML-DSA-65 transfers of 3 433 bytes, so **at most 76 transfers per block**. Raw:
[devnet-6000.json](benchmarks/2026-12-23/devnet-6000.json),
[devnet-1000.json](benchmarks/2026-12-23/devnet-1000.json).

### At the public network's block time (6 000 ms)

Setup 162 s (19 blocks, the classical keys registered, rules 6 to 10 crossed). Idle: a block
every 6.41 s (median of 9 intervals). 60 s per level.

| Offered (transfers/s) | Final / sent | Achieved (transfers/s) | Submit → final: median | p95 | max | Transfers per block: median / max | Block interval: median | Pool peak |
|---|---|---|---|---|---|---|---|---|
| 2 | 120 / 120 | 1.9 | 3.9 s | 6.6 s | 7.1 s | 13 / 14 | 6.52 s | 12 |
| 5 | 300 / 300 | 4.5 | 4.0 s | 7.2 s | 8.6 s | 33 / 40 | 6.64 s | 43 |
| 10 | 600 / 600 | 9.3 | 4.1 s | 7.2 s | 8.4 s | 67 / 75 | 6.73 s | 67 |
| 15 | 900 / 900 | 10.5 | 6.0 s | 61.6 s | 77.7 s | **76 / 76** | 6.78 s | 280 |
| 20 | 1 200 / 1 200 | 11.0 | 6.6 s | 80.9 s | 107.7 s | **76 / 76** | 6.66 s | 567 |

### At a shorter block time (1 000 ms), to find where the work starts to count

Setup 74 s. Idle: a block every 1.45 s. 30 s per level.

| Offered (transfers/s) | Final / sent | Achieved (transfers/s) | Submit → final: median | p95 | max | Transfers per block: median / max | Block interval: median | Pool peak |
|---|---|---|---|---|---|---|---|---|
| 10 | 300 / 300 | 9.7 | 1.5 s | 2.7 s | 3.4 s | 16 / 29 | 1.61 s | 24 |
| 25 | 750 / 750 | 23.6 | 1.4 s | 2.1 s | 2.4 s | 40 / 50 | 1.59 s | 40 |
| 50 | 1 500 / 1 500 | 37.7 | 1.9 s | 24.6 s | 37.3 s | **76 / 76** | 1.88 s | 355 |
| 75 | 2 250 / 2 250 | 35.3 | 8.3 s | 49.0 s | 63.1 s | **76 / 76** | 2.07 s | 1 247 |
| 100 | 2 772 / 3 000 | 30.1 | 34.6 s | 72.8 s | 78.6 s | **76 / 76** | 1.63 s | 2 145 |

"Achieved" is the transfers that became final divided by the time from the first submission to
the last finality; "Submit → final" is per transfer, from its injection to the commit of the
block that lists it on validator 1.

What the two runs show:

- **The ceiling is the block size.** Every block of a saturated level carries exactly 76
  transfers (260 908 bytes): at the public network's 6 s block time (6.7 s measured between
  blocks) that is **about 11 transfers per second**, and the achieved rate levels off at 10.5 to
  11.0. Above it the pool grows and the time to finality grows with it (p95 62 to 81 s).
- **Below the ceiling, finality takes one block.** Median 4 s at the 6 s block time (half a
  block of waiting on average, then the agreement), 1.4 to 1.9 s at the 1 s block time.
- **The agreement costs about 0.5 to 0.7 s per block** on this machine: a 6 000 ms block time
  gives blocks 6.4 to 6.8 s apart, a 1 000 ms one 1.45 s idle and up to 2.1 s full. Four
  validators share four CPUs here; a full block means 76 transaction signatures checked on
  every node, and three composite commit signatures made and checked.
- **At the shorter block time the CPU starts to count.** With the block full, the interval
  rises from 1.6 to 2.1 s and the achieved rate falls from 37.7 to 30.1 transfers per second as
  the pool grows: the four nodes spend more of the four CPUs on admitting and gossiping a
  backlog. The capacity of this machine is around 40 transfers per second with 1 s blocks.
- **A transfer that waits more than 30 blocks is dropped** (`MAX_BLOCKS_PENDING`, TASK-256): at
  100 offered per second for 30 s with 1 s blocks, 228 of 3 000 accepted transfers were never
  final; their senders would have to send them again. At 6 s blocks that takes a backlog of
  more than 30 × 76 = 2 280 transfers, about three minutes of overload; none was dropped in the
  6 000 ms run.

## 3. The public test network, observed

`viper-testnet-7`, v0.36.0 on its nodes, read through `https://pqchain.agwswebconsulting.it`.
Raw: [live.json](benchmarks/2026-12-23/live.json),
[live-blocks.csv](benchmarks/2026-12-23/live-blocks.csv) (one line per block),
[live-probe.csv](benchmarks/2026-12-23/live-probe.csv).

| Measure | Value |
|---|---|
| Window | blocks 32 479 to 37 478 (5 000 blocks, 3.4 days), rules versions 11 and 12 |
| Validators | 4 active, quorum 3 |
| Block interval | median **60.4 s**, p95 61.4 s, p99 62.3 s, max 203.4 s, min 6.1 s |
| Commit signatures per block | **3 in every block** (a block carries the quorum, not all four), 10 215 bytes of signatures |
| Blocks that needed a second round | 24 of 5 000 (0.5 %) |
| Transactions in the window | 254 in 253 blocks (at most 2 per block); 0.0009 per second |
| Transaction bytes of a block with one transaction | median 3 431 B, max 19 755 B |
| New block seen on the API, after its proposal timestamp | median 0.58 s, max 0.85 s (10 blocks in 10 minutes, polled every 0.25 s) |
| **`pqcd wallet send` → final** (20 transfers, one at a time) | median **1.57 s**, p95 7.73 s, max 9.08 s, min 0.97 s |
| `pqcd light sync` from the genesis to block 37 472 (7 set changes), fresh state | wall median **0.41 s** (min 0.29, max 0.75, 5 runs), CPU of the process median 0.25 s |
| `pqcd evidence verify` of a 376 980-byte evidence file, offline | wall median **54 ms** (max 65 ms, 5 runs), CPU median 49 ms; `verified: true` |

How to read them:

- **The interval is set by configuration, not by the work.** The network makes a block every
  60 s when nothing waits (`devnet.idle_block_interval_ms`) and builds one as soon as a
  transaction is waiting, no sooner than 6 s after the previous block (`block_time_ms`). The 6.1 s
  minimum is a block that followed a busy one; the 203 s maximum is the longest gap of the
  window.
- **Submission to finality** is what a user waits: start of the CLI, the nonce lookup, the
  ML-DSA-65 signature, `POST /v1/txs` through the public host, one block of agreement among four
  validators on four machines, and a poll every 0.2 s. The probe waited 5 s after each final
  transfer, so each probe block but the first came at least 6.1 s after the previous one (the
  block time). The first (after an idle minute) and 11 others that came 6.1 to 6.9 s after the
  previous block carried transfers final in 1.0 to 2.4 s; the eight blocks 37 513 to 37 520 took
  7.5 to 14 s, all in round 0, and their transfers 2.8 to 9.1 s. This measurement does not say
  why those eight were slower.
- **Proposal to "seen on the API"** compares this machine's clock with the proposer's (it
  assumes both are synchronised) and includes up to one poll interval; read it as "under a
  second", not to the millisecond.
- **The light sync is mostly waiting on the network**: of 0.41 s, 0.25 s is the CPU of the
  process (start-up, parsing, the commit signatures of the 7 set-change blocks and of the tip),
  the rest is HTTP.

## What these numbers do not say

- **One machine, one moment.** A shared virtual machine with other services running, the
  benchmark processes at the lowest priority but one. Another machine gives other absolute
  numbers; rerun before comparing.
- **Four validators.** The public network has four, on four machines run by one operator. The
  local network puts four in one process, on loopback: no network latency, no packet loss, and
  the four share the same CPUs. Larger sets are only covered by the commit-verification
  micro-benchmark (16 and 64), not by a running network.
- **Transfers only.** The load is token transfers signed with ML-DSA-65, each from its own
  sender. Attestations, long-lived attestations (with SLH-DSA), batches and governance
  transactions have other sizes and costs; a sender who sends many transactions in a row is
  limited by its nonce (one transaction per sender in the pool at a time) and by the per-sender
  budget, which the local network switches off.
- **Not a throughput claim.** The capacity found on the local network is a property of the
  parameters (block size, block time) on this machine, not a figure to compare with other
  chains, which measure different things. The public network today carries almost nothing (254
  transactions in 3.4 days).
- **Rules 11 and 12 not on the local network.** Declared quorum and protected mode need release
  declarations that the harness does not make; neither changes the work of a block without
  equivocation evidence.
- **The public probe is small.** 20 transfers, one at a time: a latency sample, not a load test.
- **Pure-Rust cryptography.** `ml-dsa`, `slh-dsa` and `p384` are portable Rust crates, without
  assembly; optimised implementations are several times faster (the eBATS figures in
  [WHITEPAPER.md](../WHITEPAPER.md) §9.3 are of that kind and are not measurements of this
  software).

## Older numbers in this repository

- [TESTING.md](../TESTING.md) keeps the Criterion medians of the spring (development workstation,
  ML-DSA-65 verify 233 µs) and the single-node load test of a retired network (129.4 effective
  transactions per second at a 200 ms block time, one validator, no agreement among nodes).
  They are history: different hardware, one node, an earlier release. The numbers on this page
  replace them for the current release.
- [specs/testnet-metrics.md](../specs/testnet-metrics.md) sets targets (≥ 100 and ≥ 200
  transfers per second on a devnet). At the public network's block size and block time they
  are not reachable: see [§2](#2-a-local-network-of-four-validators).

## How to reproduce

```bash
# everything: micro-benchmarks, local network, public network read-only (more than an hour)
scripts/bench-all.sh --out bench-results/$(date -u +%F) --pqcd "$(command -v pqcd)"

# one level only
scripts/bench-all.sh --only micro
scripts/bench-all.sh --only devnet
scripts/bench-all.sh --only live            # read-only
scripts/bench-all.sh --only live --probe-txs 20   # also 20 transfers (asks the faucet once)

# a single piece
cargo bench -p pqc-crypto --features pq-verifier --bench hybrid_sigs
cargo bench -p viper-evidence --bench commit_verify
BENCH_BLOCK_TIME_MS=6000 BENCH_LEVELS=2,5,10 BENCH_LEVEL_SECONDS=60 BENCH_OUT=devnet.json \
  cargo test -p pqcd --release --test bench_devnet -- --ignored --nocapture
scripts/bench-live.py --out live/ --pqcd pqcd --genesis genesis/viper-testnet-7/genesis.json
```

`scripts/bench-all.sh` writes `machine.txt`, `micro.csv`, `devnet-<block time>.json`,
`live.json`, `live-blocks.csv`, `live-probe.csv` and a `summary.md` built from them by
`scripts/bench-summary.py`. The numbers of this page were taken with every command run inside
`systemd-run -p MemoryMax=10G -p CPUQuota=400% -p Nice=15` and `CARGO_BUILD_JOBS=2`; on a
machine of your own, a cap is only needed if it runs other work. The public host limits
requests per client address: `bench-live.py` fetches blocks one at a time, 0.2 s apart, and
backs off on `429`, so 5 000 blocks take about half an hour.
