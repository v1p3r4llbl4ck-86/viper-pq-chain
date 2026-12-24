#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# bench-all.sh — rerun the benchmark set of docs/benchmarks.md (TASK-280).
#
#   micro   Criterion benches: signatures (ML-DSA, composite ML-DSA-65 +
#           ECDSA P-384, SLH-DSA-SHAKE-192s), transaction codec, commit
#           verification of a block, light-client quorum step, state root
#           and witness, block assembly.
#   devnet  crates/pqcd/tests/bench_devnet.rs: four validators in one
#           process on loopback, offered loads at two block times.
#   live    scripts/bench-live.py: read-only measurements of the public
#           test network (blocks, lag, light sync, evidence verification).
#
# Usage:
#   scripts/bench-all.sh [--out DIR] [--only micro,devnet,live]
#                        [--node URL] [--pqcd PATH] [--probe-txs N]
#
# Writes into DIR (default bench-results/<UTC date>): machine.txt, the raw
# Criterion estimates (micro.csv), devnet-*.json, live.json, live-blocks.csv,
# and summary.md (scripts/bench-summary.py). Cargo builds go to
# $CARGO_TARGET_DIR (default target/). On a machine shared with other work,
# run the whole script under a memory and CPU cap; the numbers in
# docs/benchmarks.md were taken that way.
#
# --probe-txs N (N <= 50, default 0) sends N transfers of 1 venom from a fresh
# faucet wallet to itself on the network of --node, one at a time, to time
# submission to finality. Everything else only reads.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$REPO/bench-results/$(date -u +%Y-%m-%d)"
ONLY="micro,devnet,live"
NODE="https://pqchain.agwswebconsulting.it"
PQCD="${PQCD:-pqcd}"
PROBE=0
GENESIS="$REPO/genesis/viper-testnet-7/genesis.json"
DEVNET_RUNS="${BENCH_DEVNET_RUNS:-6000:2,5,10,15,20:60 1000:10,25,50,75,100:30}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out) OUT="$2"; shift 2 ;;
        --only) ONLY="$2"; shift 2 ;;
        --node) NODE="$2"; shift 2 ;;
        --pqcd) PQCD="$2"; shift 2 ;;
        --probe-txs) PROBE="$2"; shift 2 ;;
        -h|--help) sed -n '2,28p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
TARGET="${CARGO_TARGET_DIR:-$REPO/target}"
want() { [[ ",$ONLY," == *",$1,"* ]]; }

{
    echo "date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "commit: $(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo unknown)"
    echo "rustc: $(rustc --version 2>/dev/null || echo unknown)"
    echo "kernel: $(uname -sr)"
    lscpu | grep -E '^(Model name|CPU\(s\)|Thread\(s\) per core|Core\(s\) per socket|CPU MHz|Hypervisor vendor|Virtualization type):' || true
    free -h | sed -n '1,2p'
    # A cgroup limit, when the script runs under one (systemd-run -p ...).
    cg="/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup | head -1)"
    [[ -r "$cg/memory.max" ]] && echo "cgroup memory.max: $(cat "$cg/memory.max")"
    [[ -r "$cg/cpu.max" ]] && echo "cgroup cpu.max: $(cat "$cg/cpu.max")"
    echo "nice: $(nice)"
    echo "load average at start: $(cut -d' ' -f1-3 /proc/loadavg)"
} > "$OUT/machine.txt"
cat "$OUT/machine.txt"

cd "$REPO"
if want micro; then
    echo "== micro (Criterion)"
    CRIT=(-- --warm-up-time 1 --measurement-time 4 --noplot)
    cargo bench -p pqc-crypto --features ml-dsa-backend --bench sig_verify "${CRIT[@]}"
    cargo bench -p pqc-crypto --features pq-verifier --bench hybrid_sigs "${CRIT[@]}"
    cargo bench -p pqc-tx --bench tx_codec "${CRIT[@]}"
    cargo bench -p viper-evidence --bench commit_verify "${CRIT[@]}"
    cargo bench -p pqc-light-client --bench light_verify "${CRIT[@]}"
    cargo bench -p pqc-consensus --bench block_throughput "${CRIT[@]}"
    python3 "$REPO/scripts/bench-summary.py" criterion "$TARGET/criterion" > "$OUT/micro.csv"
fi

if want devnet; then
    echo "== devnet (four validators, one process)"
    cargo test -p pqcd --release --test bench_devnet --no-run
    for run in $DEVNET_RUNS; do
        IFS=: read -r bt levels secs <<< "$run"
        echo "-- block time ${bt} ms, offered ${levels} tx/s, ${secs} s per level"
        BENCH_OUT="$OUT/devnet-${bt}.json" BENCH_BLOCK_TIME_MS="$bt" BENCH_LEVELS="$levels" \
            BENCH_LEVEL_SECONDS="$secs" \
            cargo test -p pqcd --release --test bench_devnet -- --ignored --nocapture \
            2>&1 | grep -E '^bench_devnet level|test result|panicked|Error' || true
        [[ -s "$OUT/devnet-${bt}.json" ]] || { echo "devnet run ${bt} ms wrote nothing" >&2; exit 1; }
    done
fi

if want live; then
    echo "== live (read-only; probe transfers: ${PROBE})"
    python3 "$REPO/scripts/bench-live.py" --out "$OUT" --node "$NODE" --pqcd "$PQCD" \
        --genesis "$GENESIS" --blocks 5000 --lag-seconds 600 --repeat 5 \
        --probe-txs "$PROBE" > /dev/null
fi

python3 "$REPO/scripts/bench-summary.py" summary "$OUT" > "$OUT/summary.md"
echo "== done: $OUT/summary.md"
