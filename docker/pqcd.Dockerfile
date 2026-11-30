# syntax=docker/dockerfile:1.7
#
# pqcd — Viper PQ Chain node binary.
#
# Multi-arch: amd64 + arm64 via buildx.
# Layer cache via BuildKit `--mount=type=cache` for cargo registry + target dir.
# Runtime: debian:13-slim, non-root user (uid 10001), healthcheck over bash /dev/tcp.

ARG RUST_VERSION=1.92
ARG DEBIAN_CODENAME=bookworm

# ============================================================================
# Stage 1: builder — Rust toolchain + system deps + workspace build
# ============================================================================
FROM rust:${RUST_VERSION}-slim-${DEBIAN_CODENAME} AS builder
RUN apt-get update -qq && apt-get install -y --no-install-recommends \
        clang \
        libclang-dev \
        pkg-config \
        build-essential \
        cmake \
        git \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /workspace
# Copy the entire workspace. Layer-cache savings come from BuildKit's
# `--mount=type=cache` for /usr/local/cargo/registry and target/, plus the
# CI's registry-based buildcache (.gitlab-ci.yml `images:build` job).
COPY . .
# Cargo feature set of the node. It is consensus-relevant: `token_economics`
# changes the state transition, so every node of one network must be built
# with the same set. The public release workflow passes the same value it uses
# for the release binaries (RELEASE_FEATURES); the default keeps older private
# builds unchanged.
ARG PQCD_FEATURES="--features hybrid-kem-tls"
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=cargo-registry \
    --mount=type=cache,target=/usr/local/cargo/git,id=cargo-git \
    --mount=type=cache,target=/workspace/target,id=target-pqcd \
    cargo build --release --bin pqcd $PQCD_FEATURES \
    && cp /workspace/target/release/pqcd /workspace/pqcd \
    && strip /workspace/pqcd

# ============================================================================
# Stage 2: runtime — minimal Debian slim with libstdc++ for RocksDB
# ============================================================================
FROM debian:13-slim AS runtime
ARG TARGETPLATFORM

# Runtime deps:
#   - ca-certificates: TLS to upstream services (pqcd → archival TSA, etc.)
#   - libstdc++6:      RocksDB statically links the C++ stdlib at compile but
#                      uses libstdc++.so at runtime via the bundled C++ glue.
#   - libgcc-s1:       same as above for the unwinder.
#   - tini:            PID 1 reaper / signal forwarder for clean SIGTERM.
RUN apt-get update -qq && apt-get install -y --no-install-recommends \
        ca-certificates \
        libstdc++6 \
        libgcc-s1 \
        tini \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 pqchain \
    && useradd  --system --uid 10001 --gid pqchain \
        --home-dir /home/pqchain --shell /usr/sbin/nologin --create-home pqchain \
    && mkdir -p /var/lib/pqchain /etc/pqchain \
    && chown -R pqchain:pqchain /var/lib/pqchain /etc/pqchain

COPY --from=builder /workspace/pqcd /usr/local/bin/pqcd

USER pqchain
WORKDIR /home/pqchain

# Default exposed ports — overridden via NodeConfig at runtime.
#   26656 — P2P (libp2p TCP)
#   26657 — public read API + /v1/metrics
#   26658 — libp2p QUIC (when enabled)
EXPOSE 26656 26657 26658

# Healthcheck: pqcd exposes /v1/status on the API port; if we cannot reach
# it the node is failed (block production stalled, API down, or pqcd crashed).
# No curl in the image (it drags GnuTLS in): the probe speaks HTTP/1.0 over
# bash's /dev/tcp and wants a 200 from /v1/status.
HEALTHCHECK --interval=30s --timeout=5s --start-period=120s --retries=3 \
    CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/${VIPER_API_PORT:-26657} && printf 'GET /v1/status HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n' >&3 && head -n 1 <&3 | grep -q ' 200'"]

# Default cmd: print --help. Operators set the real argv via the systemd /
# helm chart command override, e.g. `pqcd devnet-serve /etc/pqchain/node.json`.
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/pqcd"]
CMD ["--help"]

# OCI metadata (filled in by buildx args at build time so they reflect the
# actual git context).
ARG VCS_REF
ARG BUILD_DATE
ARG VERSION
LABEL org.opencontainers.image.title="pqcd" \
      org.opencontainers.image.description="Viper PQ Chain node binary — post-quantum L1, FIPS 203/204/205 baseline" \
      org.opencontainers.image.url="https://github.com/v1p3r4llbl4ck-86/viper-pq-chain" \
      org.opencontainers.image.source="https://github.com/v1p3r4llbl4ck-86/viper-pq-chain" \
      org.opencontainers.image.documentation="https://github.com/v1p3r4llbl4ck-86/viper-pq-chain/blob/main/docs/operators/RUNBOOK.md" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="Alberto Galassi" \
      org.opencontainers.image.authors="Alberto Galassi <agalassi@agwswebconsulting.it>" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.version="${VERSION}"
