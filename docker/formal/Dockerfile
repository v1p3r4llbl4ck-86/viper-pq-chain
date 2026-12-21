# Formal verification toolbox (ADR-101, TASK-273): Kani for bounded proofs on
# the Rust code, Quint with Apalache for the protocol models.
#
#   docker build -t viper-formal docker/formal
#   scripts/formal.sh            # runs everything inside this image
#
# Versions are pinned: a new Kani or Apalache release can change what a proof
# accepts, so it is bumped on purpose, never picked up by a rebuild.
FROM eclipse-temurin:21-jre AS java

FROM rust:1.92-bookworm

ARG KANI_VERSION=0.68.0
ARG QUINT_VERSION=0.35.0
ARG APALACHE_VERSION=0.63.0

RUN apt-get update \
 && apt-get install -y --no-install-recommends nodejs npm python3 python3-pip \
 && rm -rf /var/lib/apt/lists/*

RUN cargo install --locked kani-verifier --version "${KANI_VERSION}" \
 && cargo kani setup \
 && rm -rf /usr/local/cargo/registry /usr/local/cargo/git

RUN npm install -g "@informalsystems/quint@${QUINT_VERSION}" \
 && mkdir -p /opt/apalache \
 && curl -fsSL "https://github.com/apalache-mc/apalache/releases/download/v${APALACHE_VERSION}/apalache-${APALACHE_VERSION}.tgz" \
    | tar -xz -C /opt/apalache --strip-components=1

# Apalache 0.63 needs Java 21; bookworm has 17.
COPY --from=java /opt/java/openjdk /opt/java
ENV JAVA_HOME=/opt/java APALACHE_HOME=/opt/apalache PATH=/opt/java/bin:/opt/apalache/bin:$PATH
WORKDIR /src
