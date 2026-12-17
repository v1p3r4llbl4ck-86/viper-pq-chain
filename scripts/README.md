# scripts/

What is in this directory: the ways in for someone arriving from outside, the scripts that run
a local network, the rehearsals, the repository's own checks.

## Overview

The node binary (`pqcd`) exposes:

- `pqcd bootstrap <node.json>` — recover chain state, print tip
- `pqcd status <node.json>` — print local chain status
- `pqcd api-serve <node.json> [addr]` — start read API (default `0.0.0.0:26657`)
- `pqcd devnet-serve <node.json>` — run devnet node (validator or full node)
- `pqcd release verify [--binary <path>]` — is a binary a release registered on the chain (ADR-097)

Real runnable configs live in `configs/` (see `configs/README.md`).

---

## Scripts

| Script | Purpose |
|--------|---------|
| `join-testnet.sh` | Join `viper-testnet-7` as a full node (verifies the Sigstore signature) |
| `repro-build.sh` | Rebuild the Linux release binaries byte for byte and compare them with a release (`docs/reproducible-builds.md`) |
| `attest-release.sh` | Release operator: attest a reproduced release folder on the chain and write `release-proofs/<tag>/` (ADR-097) |
| `setup_single_node.sh` | Create data dir, install config to `/etc/pqchain/single-node.json` |
| `setup_local_devnet.sh` | Create data dirs, install validator/full-node configs to `/etc/pqchain/` |
| `run_single_node_api.sh` | Run `pqcd bootstrap` then `pqcd api-serve` (foreground) |
| `run_local_devnet.sh` | Start validator + follower-a + follower-b in background; logs to `/tmp/` |
| `stop_local_devnet.sh` | Stop background devnet nodes via PID files |
| `check_api.sh` | Curl the read endpoints of `pqcd api-serve` and report pass/fail (it asks `/v1/network`, which `devnet-serve` does not serve) |
| `check_devnet_convergence.sh` | Poll `/internal/p2p/status` on all three nodes; wait for tip convergence |

All scripts use `set -euo pipefail` and are safe to run more than once.

### For someone arriving from outside

| Script | Purpose |
|--------|---------|
| `join-testnet.sh` | A `full` node of `viper-testnet-7` from the signed release, one command (`--systemd` for a service) |
| `join-validator.sh` | For an invited operator, on the directory `join-testnet.sh` made: `request`, `register`, `status`, `leave` ([docs/validator-invitation.md](../docs/validator-invitation.md)) |
| `install-desktop.sh`, `install-desktop.ps1` | `pqcd` with an icon for people who do not use a terminal: Linux and macOS (arm64), Windows ([docs/gui.md](../docs/gui.md)) |
| `install_vm.sh` | System packages, Rust toolchain and a build of `pqcd` on Ubuntu |
| `build-verifier-wasm.sh` | The offline evidence verifier as a WebAssembly module ([docs/browser-verifier.md](../docs/browser-verifier.md)) |

### Rehearsals: a private network on localhost that proves one thing

Each takes an empty work directory and release binaries in the environment, prints what it
checks and ends with `REHEARSAL PASSED` or the reason it failed. How to run them:
[TESTING.md](../TESTING.md), "Try it yourself".

| Script | What it proves | Needs |
|--------|----------------|-------|
| `validators-join-rehearsal.py` | validators join a network of one; the third joins and leaves with `join-validator.sh`; the chain goes on with one of four down | `PQCD` |
| `key-rotation-rehearsal.py` | a consensus key rotation under rules version 7 with hybrid signatures | `PQCD` |
| `upgrade-rehearsal.py` | a rules upgrade at a block height with an old and a new binary; the old one stops and says so | `PQCD_OLD`, `PQCD_NEW` |
| `hybrid-rehearsal.py` | the move to hybrid signatures (rules versions 5 and 6) | `PQCD_OLD`, `PQCD_NEW` |
| `hybrid-halt-rehearsal.py` | the way out when a chain stops at the second height of the hybrid move | `PQCD_OLD`, `PQCD_NEW` |

### Checks the repository runs on itself

| Script | Purpose |
|--------|---------|
| `check-release-docs.sh` | every document names the release in `Cargo.toml` |
| `check-links.sh` | no relative link in the documents points nowhere |
| `check-licenses.sh` | the licence of every crate and source matches the licence map (ADR-070) |
| `ci-code-changed.sh` | tells CI whether a change touches anything but Markdown |
| `fuzz-all.sh` | every libFuzzer target with a time budget (nightly toolchain) |
| `gui-a11y.js` | automatic accessibility check of the page of `pqcd gui` (axe-core, headless Chromium) |
| `k6/`, `zap/` | load and baseline web-scan recipes for a node's HTTP API |

### Operator tooling from the earlier private chains

Written for the retired `viper-pq-1` deployment and kept because they still work against any
node, given the right hosts in the environment: `health-check.sh`, `daily-check.sh`,
`p2p-health.sh`, `log-alert-watcher.sh`, `chaos-runner.sh`, `canary-tx-soak.sh`,
`libp2p-soak.sh`, `validate-onboarding.sh`, `archival-renewal.sh`, `gen_mainnet_keys.sh`,
`generate-bootstrap-peers.py`, `compute-nakamoto.py`, `analyze-block-time.py`,
`summarize-report.py`, `pdf_to_md.py`. Read the header of each before running it.

---

## Quick-start — cold start on fresh VM

```sh
# 1. Install the Rust toolchain and build (`cargo build --release -p pqcd`);
#    copy the binary to /usr/local/bin/pqcd (scripts/install_vm.sh does the first two on Ubuntu).

# 2a. Single-node path
scripts/setup_single_node.sh
pqcd bootstrap /etc/pqchain/single-node.json
scripts/run_single_node_api.sh            # foreground
scripts/check_api.sh

# 2b. Local devnet path (3 nodes)
scripts/setup_local_devnet.sh
scripts/run_local_devnet.sh               # background
sleep 3
scripts/check_devnet_convergence.sh
scripts/stop_local_devnet.sh
```

---

## Environment variable overrides

All scripts respect these variables (defaults shown):

| Variable | Default | Purpose |
|----------|---------|---------|
| `PQCD` | `pqcd` | Path to pqcd binary (e.g. `./target/release/pqcd`) |
| `PQCHAIN_DATA_DIR` | `/var/lib/pqchain/<node>` | Data directory (single-node) |
| `PQCHAIN_BASE_DATA` | `/var/lib/pqchain` | Base data directory (devnet) |
| `PQCHAIN_CONFIG_DIR` | `/etc/pqchain` | Config install directory |
| `PQCHAIN_LOG_DIR` | `/tmp` | Background log/PID file directory |
| `RUST_LOG` | `info` | Log level for devnet nodes |
| `TIMEOUT` | `30` | Seconds for convergence check |
| `MIN_HEIGHT` | `1` | Minimum height for convergence check |

Example — run entirely from repo without system install:

```sh
PQCD=./target/release/pqcd \
PQCHAIN_DATA_DIR=/tmp/pqchain/single-node \
PQCHAIN_CONFIG_DIR=/tmp/pqchain/configs \
  scripts/setup_single_node.sh

PQCD=./target/release/pqcd \
PQCHAIN_CONFIG_DIR=/tmp/pqchain/configs \
  scripts/run_single_node_api.sh
```

---

## Port model

| Port | Protocol | Purpose | Exposure |
|------|----------|---------|---------|
| 26656 | TCP | Validator P2P (`/internal/p2p/*`) | validator-to-validator only |
| 26657 | TCP | Read/status API (`/v1/*`) | internal or restricted public |
| 26660 | TCP | Metrics (reserved — not yet implemented) | operator/monitoring only |
| 26661 | TCP | Admin/operator API (reserved — not yet implemented) | localhost or VPN only |

---

## On-disk layout (per node)

```
/var/lib/pqchain/<node>/
  blocks/          # persisted block records (one CBOR file per height)
  hashes/          # hash → height index files
  staging/         # atomic write staging (must be empty at startup)
  checkpoints/     # trusted-checkpoint.cbor (latest trusted snapshot)
```

Config:   `/etc/pqchain/<node>.json` (see `configs/`)
Binary:   `/usr/local/bin/pqcd`
Logs:     via systemd journal or `/tmp/pqchain-<node>.log` (background mode)
Service:  `pqchain` Unix user (dedicated, no login shell, created by you)

---

## systemd unit (template)

```ini
[Unit]
Description=PQ Chain Node
After=network.target
Wants=network.target

[Service]
Type=simple
User=pqchain
Group=pqchain
ExecStart=/usr/local/bin/pqcd devnet-serve /etc/pqchain/producer.json
Restart=on-failure
RestartSec=5s
LimitNOFILE=65536
Environment=RUST_LOG=info

[Install]
WantedBy=multi-user.target
```

Repeat for `follower-a` and `follower-b`, changing `ExecStart` config path.

---
