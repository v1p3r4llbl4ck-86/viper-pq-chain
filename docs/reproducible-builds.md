# Reproducible builds of the Linux binaries

From the first release built with it (TASK-269), the Linux x86_64 binaries
`pqcd` and `viper-archival-sidecar` of a release can be rebuilt by anyone,
byte for byte, from the tagged source. This is the first step of software
transparency on the chain: once the hash of a release binary is written on the
chain, anyone can check that the binary a node runs comes from the published
source and from nothing else.

## Check a release

On any x86_64 Linux machine with Docker and git (about 30 minutes on 4 cores,
7 GB of memory):

```sh
git clone https://github.com/v1p3r4llbl4ck-86/viper-pq-chain
cd viper-pq-chain
scripts/repro-build.sh --ref v0.27.0 --compare v0.27.0
```

`SAME` for both binaries means the published binaries are exactly the ones
the source of the tag produces. `DIFFERENT` exits with 1: do not run that
binary, and open an issue with the two hashes.

The binaries are left in `./repro-out` (or `--out <dir>`), with
`SHA256SUMS`, the commit (`COMMIT`) and the toolchain (`TOOLCHAIN`).

## What makes the bytes the same

The release workflow (`.github/workflows/release.yml`, job `binaries`) runs
the same script as above, so the published binaries and a local rebuild come
out of one recipe, `release/repro/Dockerfile`:

| Input | How it is fixed |
|---|---|
| Base system (glibc 2.31, so the binaries run on Ubuntu 20.04+, Debian 11+, RHEL/Rocky/Alma 9) | `ubuntu:20.04` by digest |
| GCC, C runtime objects, OpenSSL headers, clang | every package at an exact version, `release/repro/packages.txt` (Ubuntu 20.04 is out of standard support: its archive no longer changes) |
| Rust | 1.92.0 tarball, checked by sha256 |
| Crates | `Cargo.lock` checksums, `vendor/` |
| Source | `git archive` of the commit: local changes and untracked files never enter |
| Paths | source in `/build/src`, `CARGO_HOME` in `/build/cargo` |
| Features | `RELEASE_FEATURES` of `release.yml` |

The number of jobs does not change the output (`codegen-units` is fixed in
`Cargo.toml`).

The base was Ubuntu 22.04 (glibc 2.35) before this recipe. Its binaries did
not start on RHEL/Rocky/Alma 9 (glibc 2.34), so the author's own validators
ran binaries built on their host, not the published ones. With glibc 2.31
every node can run the published bytes, and a hash written on the chain means
the same thing everywhere.

Why each one matters was measured on 0.26.0 (2026-12-16), built before this
recipe on a GitHub runner: a rebuild of its source in Ubuntu 22.04 with the
runner's paths gave the same code, and differed only in the GCC version
string in `.comment` (`11.4.0-1ubuntu1~22.04.4` on the runner,
`~22.04.5` from apt that day) and in the build id that hashes it: 129 bytes.
Paths are embedded too (panic locations of the crates), which is why they are
fixed.

## Not covered

- Releases before the first one built with this recipe (0.26.0 and older):
  their binaries came from the runner's own toolchain and paths.
- The desktop packages (Windows, macOS) and the container images. The `pqcd`
  image copies the Linux binary of the release, so its binary is covered; the
  image layers around it are not.

## Changing the recipe

Anything in `release/repro/` changes the binaries. Change it in a release of
its own and say so in the CHANGELOG. The Ubuntu snapshot service
(`snapshot.ubuntu.com`) was tried first and dropped: on 2026-12-17 it answered
5xx for hours, which would have stopped a release.
