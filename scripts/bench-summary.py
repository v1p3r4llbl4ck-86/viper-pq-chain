#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Collect benchmark results into CSV and a Markdown summary (TASK-280).

  bench-summary.py criterion <target/criterion>   CSV of every Criterion
      benchmark found: id, median, its 95 % confidence interval, mean, and the
      95th percentile of the per-iteration time across samples (ns).
  bench-summary.py summary <results dir>          summary.md from micro.csv,
      devnet-*.json, live.json and machine.txt in that directory.
"""

import csv
import glob
import io
import json
import os
import sys


def pct(values, p):
    ordered = sorted(values)
    if not ordered:
        return None
    k = (len(ordered) - 1) * p / 100.0
    lo = int(k)
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (k - lo)


def criterion(root):
    rows = []
    for est in sorted(glob.glob(os.path.join(root, "**", "new", "estimates.json"), recursive=True)):
        new = os.path.dirname(est)
        try:
            with open(os.path.join(new, "benchmark.json")) as f:
                bench = json.load(f)
            with open(est) as f:
                e = json.load(f)
            with open(os.path.join(new, "sample.json")) as f:
                s = json.load(f)
        except (OSError, ValueError):
            continue
        per_iter = [t / i for t, i in zip(s["times"], s["iters"]) if i]
        rows.append(
            {
                "id": bench["full_id"],
                "median_ns": round(e["median"]["point_estimate"], 1),
                "median_ci95_low_ns": round(e["median"]["confidence_interval"]["lower_bound"], 1),
                "median_ci95_high_ns": round(e["median"]["confidence_interval"]["upper_bound"], 1),
                "mean_ns": round(e["mean"]["point_estimate"], 1),
                "p95_ns": round(pct(per_iter, 95), 1),
                "samples": len(per_iter),
            }
        )
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=list(rows[0].keys()) if rows else ["id"])
    writer.writeheader()
    writer.writerows(rows)
    sys.stdout.write(out.getvalue())


def human_ns(ns):
    ns = float(ns)
    if ns >= 1e9:
        return "%.2f s" % (ns / 1e9)
    if ns >= 1e6:
        return "%.2f ms" % (ns / 1e6)
    if ns >= 1e3:
        return "%.1f µs" % (ns / 1e3)
    return "%.0f ns" % ns


def f(x, digits=2):
    if x is None:
        return "–"
    if isinstance(x, (int,)) or (isinstance(x, float) and x.is_integer() and abs(x) >= 100):
        return "{:,}".format(int(x))
    return ("{:,.%df}" % digits).format(x)


def summary(out):
    lines = ["# Benchmark results", ""]
    machine = os.path.join(out, "machine.txt")
    if os.path.exists(machine):
        lines += ["## Machine", "", "```text", open(machine).read().rstrip(), "```", ""]

    micro = os.path.join(out, "micro.csv")
    if os.path.exists(micro):
        lines += [
            "## Micro-benchmarks (Criterion, one core)",
            "",
            "| Benchmark | Median | 95 % CI of the median | p95 of samples |",
            "|---|---|---|---|",
        ]
        with open(micro) as fh:
            for r in csv.DictReader(fh):
                lines.append(
                    "| `%s` | %s | %s – %s | %s |"
                    % (
                        r["id"],
                        human_ns(r["median_ns"]),
                        human_ns(r["median_ci95_low_ns"]),
                        human_ns(r["median_ci95_high_ns"]),
                        human_ns(r["p95_ns"]),
                    )
                )
        lines.append("")

    for path in sorted(glob.glob(os.path.join(out, "devnet-*.json"))):
        d = json.load(open(path))
        lines += [
            "## Local network: %d validators, block time %d ms" % (d["validators"], d["block_time_ms"]),
            "",
            "%d commit signatures per block (%s), rules version %d, at most %s bytes of "
            "transactions per block; %d s per level. Idle block interval: median %s s."
            % (
                d["commit_signatures_per_block"],
                d["consensus_signature"],
                d["rules_version"],
                f(d["max_block_tx_bytes"]),
                d["level_seconds"],
                f(d["idle"]["interval_s"].get("median")),
            ),
            "",
            "| Offered tx/s | Final / sent | Achieved tx/s | Submit→final median | p95 | max "
            "| Tx per block (median / max) | Tx bytes per block (max) | Block interval median "
            "| Mempool peak |",
            "|---|---|---|---|---|---|---|---|---|---|",
        ]
        for lv in d["levels"]:
            lat = lv["submit_to_final_s"]
            tpb = lv["tx_per_block"]
            lines.append(
                "| %s | %d / %d | %s | %s s | %s s | %s s | %s / %s | %s | %s s | %d |"
                % (
                    lv["offered_tps"],
                    lv["final"],
                    lv["transfers"],
                    f(lv["achieved_tps"], 1),
                    f(lat.get("median")),
                    f(lat.get("p95")),
                    f(lat.get("max")),
                    f(tpb.get("median"), 0),
                    f(tpb.get("max"), 0),
                    f(lv["tx_bytes_per_block"].get("max")),
                    f(lv["block_interval_s"].get("median")),
                    lv["mempool_peak_validator_1"],
                )
            )
        lines.append("")

    live = os.path.join(out, "live.json")
    if os.path.exists(live):
        d = json.load(open(live))
        b = d.get("blocks", {})
        lines += ["## Public test network (read-only)", "", "Node: %s, %s." % (d["node"], d.get("pqcd_version", "").splitlines()[0] if d.get("pqcd_version") else ""), ""]
        if "interval_s" in b:
            iv = b["interval_s"]
            lines += [
                "Blocks %s–%s (%s blocks, %.1f days), chain %s, %s active validators, quorum %s."
                % (
                    f(b["first_height"]),
                    f(b["last_height"]),
                    f(b["blocks"]),
                    b["window_seconds"] / 86400,
                    b["chain_id"],
                    b["active_validators"],
                    b["quorum"],
                ),
                "",
                "| Measure | Value |",
                "|---|---|",
                "| block interval median / p95 / max | %s / %s / %s s |"
                % (f(iv["median"]), f(iv["p95"]), f(iv["max"])),
                "| block interval min | %s s |" % f(iv["min"]),
                "| commit signatures per block (histogram) | %s |"
                % ", ".join("%s: %s" % kv for kv in b["commit_signers_histogram"].items()),
                "| commit signature bytes per block (median) | %s B |" % f(b["commit_bytes"]["median"]),
                "| blocks that needed a round above 0 | %s |" % b["blocks_with_round_above_0"],
                "| transactions in the window | %s in %s blocks |"
                % (b["transactions"], b["blocks_with_transactions"]),
                "| observed transactions per second | %.4f |" % (b["observed_tps"] or 0),
            ]
            lag = d.get("lag", {}).get("proposal_to_visible_s", {})
            if lag.get("n"):
                lines.append(
                    "| proposal → final and visible on the API (median / max, %d blocks) | %s / %s s |"
                    % (lag["n"], f(lag["median"]), f(lag["max"]))
                )
        light = d.get("light", {})
        if "wall_s" in light:
            lines.append(
                "| `pqcd light sync` from genesis, wall (median of %d) | %s s |"
                % (light["wall_s"]["n"], f(light["wall_s"]["median"]))
            )
            lines.append(
                "| `pqcd light sync` from genesis, CPU of the process (median) | %s s |"
                % f(light["cpu_s"]["median"])
            )
        ev = d.get("evidence", {})
        if "verify_wall_s" in ev:
            lines.append(
                "| `pqcd evidence verify` of a %s-byte file, wall (median of %d) | %s s |"
                % (f(ev["evidence_file_bytes"]), ev["verify_wall_s"]["n"], f(ev["verify_wall_s"]["median"], 3))
            )
        probe = d.get("probe", {})
        if probe.get("submit_to_final_s", {}).get("n"):
            p = probe["submit_to_final_s"]
            lines.append(
                "| probe: `pqcd wallet send` → final (median / p95 / max, %d of %d) | %s / %s / %s s |"
                % (probe["final"], probe["sent"], f(p["median"]), f(p["p95"]), f(p["max"]))
            )
        lines.append("")
    sys.stdout.write("\n".join(lines) + "\n")


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("criterion", "summary"):
        sys.stderr.write(__doc__)
        sys.exit(2)
    if sys.argv[1] == "criterion":
        criterion(sys.argv[2])
    else:
        summary(sys.argv[2])


if __name__ == "__main__":
    main()
