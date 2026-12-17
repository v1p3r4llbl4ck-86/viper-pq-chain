# The build environment of the Linux release binaries (TASK-269).
#
# Everything that ends up in the binaries is fixed here, so that anyone who
# runs `scripts/repro-build.sh` on a tag gets the same bytes as the binaries
# published for that tag:
#   - the base image, by digest. Ubuntu 20.04 on purpose: the binaries link
#     the glibc and libstdc++ of the build system, and 2.31 is old enough for
#     every supported host (Ubuntu 20.04+, Debian 11+, RHEL/Rocky/Alma 9 with
#     glibc 2.34, where the validators of the author run). The C/C++ code
#     built here (RocksDB, the PQ C libraries) is compiled from the crates'
#     own sources, not taken from the distribution;
#   - the system packages, every one at an exact version (packages.txt):
#     GCC, the C runtime objects and the libraries do not move with apt (a
#     rebuild of 0.26.0 on 2026-12-16 differed from the GitHub binary only
#     in the GCC version string of `.comment`, ~22.04.4 against ~22.04.5).
#     The Ubuntu snapshot service would pin them too, but on 2026-12-17 it
#     answered 5xx for hours; the archive of a release out of support does
#     not change and is served by every Ubuntu mirror;
#   - the Rust toolchain, by version and sha256;
#   - the paths: the source is always /build/src and CARGO_HOME /build/cargo.
# The crates come from Cargo.lock (checksums) and vendor/.
#
# Changing anything here changes the binaries: do it in a release of its own
# and say so in the CHANGELOG.
FROM ubuntu:20.04@sha256:8feb4d8ca5354def3d8fce243717141ce31e2c428701f6682bd2fafe15388214

ARG RUST_VERSION=1.92.0
ARG RUST_SHA256=d2ccef59dd9f7439f2c694948069f789a044dc1addcc0803613232af8f88ee0c

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    TZ=UTC

COPY packages.txt /tmp/packages.txt
# Plain http as in the base image: apt checks every package against the
# signed InRelease, not against the transport.
RUN set -eux; \
    printf '%s\n' 'Acquire::Retries "10";' > /etc/apt/apt.conf.d/80retries; \
    apt-get update -qq; \
    grep -v '^#' /tmp/packages.txt | xargs apt-get install -y -qq --no-install-recommends; \
    rm -rf /var/lib/apt/lists/* /tmp/packages.txt; \
    gcc --version | head -1

RUN set -eux; \
    cd /tmp; \
    curl -sSfO "https://static.rust-lang.org/dist/rust-${RUST_VERSION}-x86_64-unknown-linux-gnu.tar.xz"; \
    echo "${RUST_SHA256}  rust-${RUST_VERSION}-x86_64-unknown-linux-gnu.tar.xz" | sha256sum -c -; \
    tar -xJf "rust-${RUST_VERSION}-x86_64-unknown-linux-gnu.tar.xz"; \
    "rust-${RUST_VERSION}-x86_64-unknown-linux-gnu/install.sh" \
      --prefix=/usr/local --components=rustc,cargo,rust-std-x86_64-unknown-linux-gnu; \
    rm -rf /tmp/rust-*; \
    rustc --version; cargo --version

ENV CARGO_HOME=/build/cargo \
    CARGO_TARGET_DIR=/build/target \
    CARGO_INCREMENTAL=0 \
    RUSTUP_TOOLCHAIN= \
    PATH=/usr/local/bin:/usr/bin:/bin

COPY build-inside.sh /usr/local/bin/build-inside.sh
# Built as the calling user (scripts/repro-build.sh passes --user), so the
# binaries in the output folder are theirs.
RUN mkdir -p /build/src /build/cargo /build/target && chmod -R 0777 /build
WORKDIR /build/src
ENTRYPOINT ["/bin/bash", "/usr/local/bin/build-inside.sh"]
