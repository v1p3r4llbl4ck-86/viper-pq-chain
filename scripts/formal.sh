#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Formal checks of the rules of consensus and governance (ADR-101, TASK-273,
# specs/formal-verification.md). Everything runs in the pinned image of
# docker/formal (Kani, Quint, Apalache); nothing is installed on the host.
#
#   scripts/formal.sh               # all: Kani, Quint simulation, Apalache
#   scripts/formal.sh kani          # only the Kani proofs on the code
#   scripts/formal.sh quint         # only the Quint models (simulation)
#   scripts/formal.sh apalache      # only the symbolic checks (slowest)
#
# Environment:
#   FORMAL_IMAGE      image to use (default: built from docker/formal, tag
#                     = hash of the Dockerfile)
#   FORMAL_TARGET     cargo target directory for Kani (default
#                     target/formal)
#   FORMAL_MEMORY     memory limit of the container (default 10g)
#   FORMAL_CPUS       CPUs of the container (default 4)
#
# Exit status: 0 when every proof and every invariant holds and every
# witness is violated; 1 otherwise. A witness is a property that MUST be
# violated (a decision, an expulsion, a protected period are reachable):
# if it holds, the model never reaches what the real properties are about.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
what=${1:-all}
memory=${FORMAL_MEMORY:-10g}
cpus=${FORMAL_CPUS:-4}
target=${FORMAL_TARGET:-$root/target/formal}

if [[ -z "${FORMAL_IMAGE:-}" ]]; then
  tag=$(sha256sum "$root/docker/formal/Dockerfile" | cut -c1-12)
  FORMAL_IMAGE="viper-formal:$tag"
  if ! docker image inspect "$FORMAL_IMAGE" >/dev/null 2>&1; then
    echo "building $FORMAL_IMAGE (first run: about ten minutes)"
    docker build -q -t "$FORMAL_IMAGE" "$root/docker/formal" >/dev/null
  fi
fi

mkdir -p "$target/cargo" "$target/build" "$target/quint"

# HOME: /tmp for Kani (it does not start with HOME on the mounted volume);
# Quint keeps its Apalache server in /formal/quint between runs.
in_image() {
  docker run --rm --memory "$memory" --cpus "$cpus" \
    --user "$(id -u):$(id -g)" \
    -e HOME="${in_home:-/tmp}" -e CARGO_HOME=/formal/cargo -e CARGO_TARGET_DIR=/formal/build \
    -v "$target:/formal" -v "$root:/src" -w /src \
    "$FORMAL_IMAGE" sh -c '[ -x /formal/cargo/bin/cargo ] || cp -r /usr/local/cargo/bin /formal/cargo/; export PATH=/formal/cargo/bin:/usr/local/cargo/bin:$PATH; "$@"' formal "$@"
}

failures=0
report() { # status name detail
  printf '%-4s %-58s %s\n' "$1" "$2" "$3"
  [[ "$1" == ok ]] || failures=$((failures + 1))
}

# ── Kani: proofs on the code (K1-K4) ──────────────────────────────────────
kani_crates=(pqc-types pqc-light-client pqc-state)

run_kani() {
  for crate in "${kani_crates[@]}"; do
    local log="$target/kani-$crate.log"
    if in_image cargo kani -p "$crate" >"$log" 2>&1; then
      report ok "kani $crate" "$(grep -E '^Complete' "$log" | tail -1)"
    else
      report FAIL "kani $crate" "see $log"
      grep -E 'Checking harness|VERIFICATION:- FAILED|Failed Checks' "$log" | tail -6 || true
    fi
  done
}

# ── Quint: models of the protocol (S1-S4, G1-G2) ──────────────────────────
# file:module:invariant:expect   expect = hold | violate (a witness)
quint_checks=(
  specs/bft_consensus.qnt:bft_consensus_n4:safety:hold
  specs/bft_consensus.qnt:bft_consensus_n4:selfDefence:hold
  specs/bft_consensus.qnt:bft_consensus_n4_v11:selfDefence:hold
  specs/bft_consensus.qnt:bft_consensus_n4_f2:noHonestExpelled:hold
  specs/bft_consensus.qnt:bft_consensus_n4:witnessNoDecision:violate
  specs/bft_consensus.qnt:bft_consensus_n4:witnessNoExpulsion:violate
  specs/bft_consensus.qnt:bft_consensus_n4_v11:witnessNoDecision:violate
  specs/governance.qnt:governance_n4:governanceSafety:hold
  specs/governance.qnt:governance_n4:witnessNoProtection:violate
  specs/governance.qnt:governance_n4:witnessNoPassDuringProtection:violate
  specs/governance.qnt:governance_n4:witnessNoApplyAfterProtection:violate
)

check_quint() { # mode file module invariant expect [steps]
  local mode=$1 file=$2 module=$3 invariant=$4 expect=$5 steps=${6:-} log out
  log="$target/quint-$mode-$module-$invariant.log"
  if [[ $mode == run ]]; then
    set +e
    in_home=/formal/quint in_image quint run "$file" --main "$module" --invariant "$invariant" \
      --max-samples=10000 --max-steps=40 --seed=0x5eed >"$log" 2>&1
    out=$?
    set -e
  else
    set +e
    in_home=/formal/quint in_image quint verify "$file" --main "$module" --invariant "$invariant" \
      --max-steps="$steps" >"$log" 2>&1
    out=$?
    set -e
  fi
  local found=hold
  grep -qE '^\[violation\]|Invariant violated|Found an issue' "$log" && found=violate
  if [[ $out -ne 0 && $found == hold ]]; then
    report FAIL "quint $mode $module $invariant" "tool error, see $log"
  elif [[ $found == "$expect" ]]; then
    report ok "quint $mode $module $invariant" "$( [[ $expect == hold ]] && echo holds || echo 'violated (witness)')"
  else
    report FAIL "quint $mode $module $invariant" "expected $expect, got $found: see $log"
  fi
}

run_quint() {
  for file in specs/bft_consensus.qnt specs/governance.qnt; do
    if in_home=/formal/quint in_image quint typecheck "$file" >"$target/quint-typecheck.log" 2>&1; then
      report ok "quint typecheck $file" ""
    else
      report FAIL "quint typecheck $file" "see $target/quint-typecheck.log"
    fi
  done
  # Runs written out step by step (`run ...Test`): S4 after an expulsion,
  # and the counterexample of S2 beyond f Byzantine validators.
  for module in bft_consensus_n4 bft_consensus_amnesia; do
    local log="$target/quint-test-$module.log"
    if in_home=/formal/quint in_image quint test specs/bft_consensus.qnt --main "$module" >"$log" 2>&1; then
      report ok "quint test $module" "$(grep -E 'passing' "$log" | tr -s ' ')"
    else
      report FAIL "quint test $module" "see $log"
    fi
  done
  for c in "${quint_checks[@]}"; do
    IFS=: read -r file module invariant expect <<<"$c"
    check_quint run "$file" "$module" "$invariant" "$expect"
  done
}

# Apalache explores EVERY execution up to a depth: 6 steps of the consensus
# model (~4 min) and 8 of the governance model (~12 min) on 4 CPUs. The
# witnesses need deeper executions (a decision takes 8 steps), so they are
# left to the simulation and the runs above; here only what must hold.
run_apalache() {
  local steps
  for c in "${quint_checks[@]}"; do
    IFS=: read -r file module invariant expect <<<"$c"
    [[ $expect == hold ]] || continue
    case $file in
      *governance*) steps=${FORMAL_APALACHE_STEPS:-8} ;;
      *) steps=${FORMAL_APALACHE_STEPS:-6} ;;
    esac
    check_quint verify "$file" "$module" "$invariant" "$expect" "$steps"
  done
}

case $what in
  kani) run_kani ;;
  quint) run_quint ;;
  apalache) run_apalache ;;
  all) run_kani; run_quint; run_apalache ;;
  *) echo "usage: $0 [all|kani|quint|apalache]" >&2; exit 2 ;;
esac

if [[ $failures -gt 0 ]]; then
  echo "formal: $failures check(s) failed"
  exit 1
fi
echo "formal: every check passed"
