#!/usr/bin/env bash
# The documents that tell a reader which release to install must name the
# release of this tree. On 2026-12-12 six of them still named v0.15.0 or
# v0.16.0 three releases later, one in an install command that starts a node
# which stops at block 16 599: nothing checked them. A release that forgets
# one now fails here.
set -euo pipefail
cd "$(dirname "$0")/.."
ver=$(grep -m1 '^version = ' Cargo.toml | cut -d'"' -f2)
fail=0
need() { # file, fixed string that must be in it
  if ! grep -qF -- "$2" "$1"; then echo "check-release-docs: $1 does not name $2"; fail=1; fi
}
for f in KNOWN-ISSUES.md ARCHITECTURE.md WHITEPAPER.md ROADMAP.md docs/public-sector.md; do
  need "$f" "release v$ver"
done
need docs/validator-onboarding.md "pqcd:v$ver"
need docker/README.md "pqcd:v$ver"
need docs/operators/GENESIS.md "--image-tag v$ver"
need charts/viper-pq-chain/Chart.yaml "appVersion: \"$ver\""
need CHANGELOG.md "### $ver "
[ "$fail" -eq 0 ] && echo "check-release-docs: every document names v$ver"
exit "$fail"
