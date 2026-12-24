#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Read-only measurements of a running network (TASK-280, docs/benchmarks.md).

What it measures, from the public read API of one node:

  blocks     the last --blocks blocks (GET /v1/blocks/{height}): interval
             between consecutive block timestamps, transactions and bytes
             per block, commit signatures per block and their size, commits
             that needed a round above 0.
  lag        for --lag-seconds, polls GET /v1/status and records when each
             new height is first seen, against the block's own timestamp:
             proposal to "final and visible on the API". It includes the
             offset between this machine's clock and the proposer's.
  light      `pqcd light sync` from the genesis file to the tip, with a fresh
             light state: wall time and the CPU time of the process (the
             verification work; the rest is waiting on the network).
  evidence   `pqcd evidence fetch` of a recent attestation, then
             `pqcd evidence verify` of that file, offline, --repeat times.
  probe      ONLY with --probe-txs N (N <= 50): a fresh wallet asks the faucet
             for test coins (or --probe-wallet, a funded one) and sends N
             transfers of 1 venom to a second, new address, one at a time, each
             after the previous one is in a block. Records the time
             from submission to the transaction being final (GET /v1/txs/{hash}
             answers with a block height). This writes to the network: keep N
             small.

Nothing else is sent to the node. Results go to --out (JSON and CSV).

Usage:
  scripts/bench-live.py --out results/live [--node URL] [--blocks 5000]
      [--lag-seconds 120] [--genesis genesis/viper-testnet-7/genesis.json]
      [--pqcd pqcd] [--repeat 5] [--probe-txs 0] [--probe-wallet FILE] [--merge]
"""

import argparse
import concurrent.futures
import csv
import json
import os
import resource
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

DEFAULT_NODE = "https://pqchain.agwswebconsulting.it"
UA = "viper-bench/1 (read-only measurement)"
PROBE_MAX = 50


def get_json(url, timeout=30, tries=4):
    last = None
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as err:
            if err.code == 404:
                return None
            last = err
            if err.code == 429:
                # The public host limits clients per address: back off.
                wait = err.headers.get("Retry-After")
                time.sleep(float(wait) if wait and wait.isdigit() else 20.0 * (attempt + 1))
                continue
        except (urllib.error.URLError, TimeoutError, OSError) as err:
            last = err
        time.sleep(1.0 + attempt)
    raise RuntimeError("GET %s failed: %s" % (url, last))


def unwrap(doc):
    """Some routes wrap their answer in {"data": ...}."""
    if isinstance(doc, dict) and "data" in doc and len(doc) <= 3:
        return doc["data"]
    return doc


def pct(values, p):
    if not values:
        return None
    ordered = sorted(values)
    k = (len(ordered) - 1) * p / 100.0
    lo = int(k)
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (k - lo)


def spread(values, unit):
    if not values:
        return {"n": 0, "unit": unit}
    return {
        "n": len(values),
        "unit": unit,
        "min": min(values),
        "median": statistics.median(values),
        "mean": statistics.fmean(values),
        "p95": pct(values, 95),
        "p99": pct(values, 99),
        "max": max(values),
    }


def measure_blocks(node, count, workers, pause, out):
    status = get_json(node + "/v1/status")
    tip = status["height"]
    first = max(1, tip - count + 1)
    heights = list(range(first, tip + 1))
    started = time.time()

    def fetch(h):
        block = unwrap(get_json("%s/v1/blocks/%d" % (node, h), tries=10))
        time.sleep(pause)
        return h, block

    blocks = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for h, block in pool.map(fetch, heights):
            if block is not None:
                blocks[h] = block
    fetch_seconds = time.time() - started

    rows = []
    for h in heights:
        b = blocks.get(h)
        if b is None:
            continue
        sigs = b.get("commit_signatures") or []
        rows.append(
            {
                "height": h,
                "timestamp_ns": int(b.get("timestamp_ns") or int(b["timestamp"]) * 10**9),
                "tx_count": int(b.get("tx_count", len(b.get("tx_hashes") or []))),
                "bytes_used": int(b.get("bytes_used") or 0),
                "commit_signatures": len(sigs),
                "commit_bytes": sum(int(s.get("signature_bytes") or 0) for s in sigs),
                "max_round": max([int(s.get("round") or 0) for s in sigs] or [0]),
                "rules_version": b.get("rules_version"),
            }
        )
    with open(os.path.join(out, "live-blocks.csv"), "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    intervals = []
    for prev, cur in zip(rows, rows[1:]):
        if cur["height"] == prev["height"] + 1:
            intervals.append((cur["timestamp_ns"] - prev["timestamp_ns"]) / 1e9)
    signer_hist = {}
    for r in rows:
        signer_hist[r["commit_signatures"]] = signer_hist.get(r["commit_signatures"], 0) + 1
    with_tx = [r for r in rows if r["tx_count"] > 0]
    span = (rows[-1]["timestamp_ns"] - rows[0]["timestamp_ns"]) / 1e9 if len(rows) > 1 else 0
    total_tx = sum(r["tx_count"] for r in rows)
    return {
        "chain_id": status.get("chain_id"),
        "configured_block_time_ms": status.get("block_time_ms"),
        "quorum": (status.get("hybrid") or {}).get("quorum"),
        "active_validators": (status.get("hybrid") or {}).get("active_validators"),
        "first_height": rows[0]["height"],
        "last_height": rows[-1]["height"],
        "blocks": len(rows),
        "window_seconds": span,
        "fetch_seconds": round(fetch_seconds, 1),
        "interval_s": spread(intervals, "s"),
        "intervals_over_2x_target": sum(
            1 for i in intervals if i > 2 * (status.get("block_time_ms") or 6000) / 1000
        ),
        "commit_signers_histogram": {str(k): v for k, v in sorted(signer_hist.items())},
        "commit_bytes": spread([r["commit_bytes"] for r in rows], "B"),
        "blocks_with_round_above_0": sum(1 for r in rows if r["max_round"] > 0),
        "transactions": total_tx,
        "blocks_with_transactions": len(with_tx),
        "tx_per_block_when_nonempty": spread([r["tx_count"] for r in with_tx], "tx"),
        "bytes_used_when_nonempty": spread([r["bytes_used"] for r in with_tx], "B"),
        "observed_tps": (total_tx / span) if span else None,
        "rules_versions": sorted({r["rules_version"] for r in rows if r["rules_version"]}),
    }


def measure_lag(node, seconds):
    seen = {}
    deadline = time.time() + seconds
    last = None
    while time.time() < deadline:
        try:
            status = get_json(node + "/v1/status", timeout=10, tries=1)
        except RuntimeError:
            time.sleep(0.5)
            continue
        now = time.time()
        h = status["height"]
        if last is not None and h > last:
            for missed in range(last + 1, h):
                seen.setdefault(missed, None)
            seen[h] = now
        last = h
        time.sleep(0.25)
    lags = []
    for h, wall in seen.items():
        if wall is None:
            continue
        block = unwrap(get_json("%s/v1/blocks/%d" % (node, h)))
        ts = int(block.get("timestamp_ns") or int(block["timestamp"]) * 10**9) / 1e9
        lags.append(wall - ts)
    return {
        "observed_seconds": seconds,
        "heights_seen": len(lags),
        "poll_interval_s": 0.25,
        "proposal_to_visible_s": spread(lags, "s"),
        "note": "includes the clock offset between this machine and the proposer, "
        "and up to one poll interval",
    }


def run_timed(argv, env=None):
    """Run argv; return (returncode, wall seconds, child CPU seconds, stdout)."""
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.perf_counter()
    proc = subprocess.run(argv, capture_output=True, text=True, env=env)
    wall = time.perf_counter() - started
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = (after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime)
    return proc.returncode, wall, cpu, proc.stdout + proc.stderr


def pqcd_env(workdir):
    env = dict(os.environ)
    # pqcd writes an audit log; point it where it can write.
    env.setdefault("VIPER_AUDIT_LOG_DIR", os.path.join(workdir, "audit"))
    env.setdefault("VIPER_PASSPHRASE", "bench-probe-only")
    env.setdefault("VIPER_NEW_PASSPHRASE", env["VIPER_PASSPHRASE"])
    return env


def measure_light(node, pqcd, genesis, repeat, workdir):
    runs = []
    output = ""
    for i in range(repeat):
        state = os.path.join(workdir, "light-state-%d.json" % i)
        code, wall, cpu, output = run_timed(
            [pqcd, "light", "sync", "--node", node, "--trust", genesis, "--state", state],
            env=pqcd_env(workdir),
        )
        if code != 0:
            return {"error": output.strip()[-800:]}
        runs.append({"wall_s": wall, "cpu_s": cpu})
    changes = sum(1 for line in output.splitlines() if "change" in line.lower())
    return {
        "runs": runs,
        "wall_s": spread([r["wall_s"] for r in runs], "s"),
        "cpu_s": spread([r["cpu_s"] for r in runs], "s"),
        "output_tail": output.strip().splitlines()[-6:],
        "lines_mentioning_a_change": changes,
    }


def measure_evidence(node, pqcd, genesis, repeat, workdir):
    listing = get_json(node + "/v1/attestations?limit=1")
    items = (listing or {}).get("data") or []
    if not items:
        return {"error": "no attestation listed"}
    att = items[0]["attestation_id"]
    path = os.path.join(workdir, "evidence.json")
    env = pqcd_env(workdir)
    code, wall_fetch, _, output = run_timed(
        [pqcd, "evidence", "fetch", "--node", node, "--attestation", att, "--out", path], env=env
    )
    if code != 0:
        return {"error": output.strip()[-800:]}
    runs = []
    for _ in range(repeat):
        code, wall, cpu, output = run_timed(
            [pqcd, "evidence", "verify", path, "--genesis", genesis, "--json"], env=env
        )
        runs.append({"wall_s": wall, "cpu_s": cpu, "exit": code})
    report = {}
    try:
        report = json.loads(output[output.index("{"):])
    except ValueError:
        pass
    return {
        "attestation_id": att,
        "evidence_file_bytes": os.path.getsize(path),
        "fetch_wall_s": wall_fetch,
        "verify_exit_codes": sorted({r["exit"] for r in runs}),
        "verify_wall_s": spread([r["wall_s"] for r in runs], "s"),
        "verify_cpu_s": spread([r["cpu_s"] for r in runs], "s"),
        "verified": report.get("verified"),
    }


def wallet_address(pqcd, wallet, env):
    _, _, _, output = run_timed([pqcd, "wallet", "address", wallet], env=env)
    return [line.split()[-1] for line in output.splitlines() if "hex" in line][0]


def measure_probe(node, pqcd, count, gap, workdir, wallet=None):
    if count > PROBE_MAX:
        raise SystemExit("--probe-txs is limited to %d" % PROBE_MAX)
    env = pqcd_env(workdir)
    chain = get_json(node + "/v1/status")["chain_id"]
    faucet_wall = None
    if wallet is None:
        # A fresh wallet funded by the faucet (one request per address and
        # per client address every 24 hours: keep the file to run again).
        wallet = os.path.join(workdir, "probe-wallet.json")
        code, _, _, output = run_timed(
            [pqcd, "wallet", "create", "--network", chain, "--output", wallet], env=env
        )
        if code != 0:
            return {"error": "wallet create: " + output.strip()[-400:]}
        code, faucet_wall, _, output = run_timed(
            [pqcd, "wallet", "faucet", wallet, "--url", node + "/faucet"], env=env
        )
        if code != 0:
            return {"error": "faucet: " + output.strip()[-400:]}
    # The chain refuses a transfer to oneself: the transfers go to a second,
    # keyless address (the first one creates it, ADR-073).
    sink = os.path.join(workdir, "probe-sink.json")
    if not os.path.exists(sink):
        code, _, _, output = run_timed(
            [pqcd, "wallet", "create", "--network", chain, "--output", sink], env=env
        )
        if code != 0:
            return {"error": "wallet create (sink): " + output.strip()[-400:]}
    address = wallet_address(pqcd, sink, env)
    samples = []
    for i in range(count):
        sent = time.time()
        code, _, _, output = run_timed(
            [pqcd, "wallet", "send", wallet, "--to", address, "--amount", "1", "--node", node],
            env=env,
        )
        if code != 0:
            samples.append({"i": i, "error": output.strip()[-300:]})
            time.sleep(gap)
            continue
        tx_hash = None
        for token in output.replace(":", " ").split():
            if len(token) == 64 and all(c in "0123456789abcdef" for c in token):
                tx_hash = token
        final_at = None
        height = None
        while time.time() - sent < 120 and tx_hash:
            doc = unwrap(get_json("%s/v1/txs/%s" % (node, tx_hash), timeout=10, tries=1))
            if doc and doc.get("block_height") is not None:
                final_at = time.time()
                height = doc["block_height"]
                break
            time.sleep(0.2)
        samples.append(
            {
                "i": i,
                "tx_hash": tx_hash,
                "block_height": height,
                "submit_to_final_s": (final_at - sent) if final_at else None,
            }
        )
        time.sleep(gap)
    lat = [s["submit_to_final_s"] for s in samples if s.get("submit_to_final_s")]
    with open(os.path.join(out_dir, "live-probe.csv"), "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["i", "tx_hash", "block_height", "submit_to_final_s", "error"]
        )
        writer.writeheader()
        for s in samples:
            writer.writerow(s)
    return {
        "sent": count,
        "final": len(lat),
        "faucet_wall_s": faucet_wall,
        "gap_s": gap,
        "submit_to_final_s": spread(lat, "s"),
        "sample_hashes": [s.get("tx_hash") for s in samples[:5]],
        "note": "includes the CLI start, the nonce lookup, signing, the HTTP round trips "
        "and a 0.2 s poll",
    }


out_dir = None


def main():
    global out_dir
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--node", default=DEFAULT_NODE)
    ap.add_argument("--out", required=True)
    ap.add_argument("--blocks", type=int, default=5000)
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--pause", type=float, default=0.2, help="seconds between block requests")
    ap.add_argument("--lag-seconds", type=int, default=120)
    ap.add_argument("--genesis", default="genesis/viper-testnet-7/genesis.json")
    ap.add_argument("--pqcd", default="pqcd")
    ap.add_argument("--repeat", type=int, default=5)
    ap.add_argument("--probe-txs", type=int, default=0)
    ap.add_argument("--probe-gap", type=float, default=10.0)
    ap.add_argument("--probe-wallet", help="a funded wallet to reuse instead of asking the faucet")
    ap.add_argument("--skip", default="", help="comma list of: blocks,lag,light,evidence")
    ap.add_argument(
        "--merge", action="store_true", help="keep the other results of an existing live.json"
    )
    args = ap.parse_args()
    out_dir = args.out
    os.makedirs(out_dir, exist_ok=True)
    skip = set(filter(None, args.skip.split(",")))
    workdir = tempfile.mkdtemp(prefix="viper-bench-live-")
    result = {}
    previous = os.path.join(out_dir, "live.json")
    if args.merge and os.path.exists(previous):
        with open(previous) as fh:
            result = json.load(fh)
    result.update({
        "node": args.node,
        "started_unix": int(time.time()),
        "pqcd_version": run_timed([args.pqcd, "version"], env=pqcd_env(workdir))[3].strip()[-200:],
    })
    steps = [
        (
            "blocks",
            lambda: measure_blocks(args.node, args.blocks, args.workers, args.pause, out_dir),
        ),
        ("lag", lambda: measure_lag(args.node, args.lag_seconds)),
        ("light", lambda: measure_light(args.node, args.pqcd, args.genesis, args.repeat, workdir)),
        (
            "evidence",
            lambda: measure_evidence(args.node, args.pqcd, args.genesis, args.repeat, workdir),
        ),
    ]
    if args.probe_txs > 0:
        steps.append(
            (
                "probe",
                lambda: measure_probe(
                    args.node,
                    args.pqcd,
                    args.probe_txs,
                    args.probe_gap,
                    workdir,
                    args.probe_wallet,
                ),
            )
        )
    for name, step in steps:
        if name in skip:
            continue
        print("[bench-live] %s ..." % name, file=sys.stderr, flush=True)
        try:
            result[name] = step()
        except Exception as err:  # keep the other measurements
            result[name] = {"error": str(err)}
        with open(os.path.join(out_dir, "live.json"), "w") as f:
            json.dump(result, f, indent=2)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
