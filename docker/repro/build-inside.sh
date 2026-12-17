#!/bin/bash
# Runs inside the image of docker/repro/Dockerfile (TASK-269).
# In:  /in/src.tar  (git archive of the commit to build)
# Out: /out/pqcd, /out/viper-archival-sidecar, /out/SHA256SUMS
set -euo pipefail
: "${RELEASE_FEATURES:=--features hybrid-kem-tls}"
: "${JOBS:=4}"
tar -xf /in/src.tar -C /build/src
# shellcheck disable=SC2086 # RELEASE_FEATURES is a list of words
cargo build --locked --release -j "$JOBS" $RELEASE_FEATURES -p pqcd -p viper-archival-sidecar
for b in pqcd viper-archival-sidecar; do
  cp "/build/target/release/$b" "/out/$b"
done
(cd /out && sha256sum pqcd viper-archival-sidecar > SHA256SUMS && cat SHA256SUMS)
{ rustc --version; gcc --version | head -1; } > /out/TOOLCHAIN
