#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds the evidence verifier as a WebAssembly module (crate
# viper-evidence-wasm) and prints its path and SHA-256.
#
#   scripts/build-verifier-wasm.sh [output directory]
#
# Needs the wasm32-unknown-unknown target of the Rust toolchain in use.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS='--cfg getrandom_backend="custom" -C opt-level=s'
cargo build -p viper-evidence-wasm --target wasm32-unknown-unknown --release --locked
target_dir=${CARGO_TARGET_DIR:-target}
wasm="$target_dir/wasm32-unknown-unknown/release/viper_evidence_wasm.wasm"
out=${1:-}
if [ -n "$out" ]; then
  mkdir -p "$out"
  cp "$wasm" "$out/viper-evidence.wasm"
  wasm="$out/viper-evidence.wasm"
fi
sha256sum "$wasm"
