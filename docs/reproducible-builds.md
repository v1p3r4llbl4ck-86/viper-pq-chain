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
out of one recipe, `docker/repro/Dockerfile`:

| Input | How it is fixed |
|---|---|
| Base system (glibc 2.31, so the binaries run on Ubuntu 20.04+, Debian 11+, RHEL/Rocky/Alma 9) | `ubuntu:20.04` by digest |
| GCC, C runtime objects, OpenSSL headers, clang | every package at an exact version, `docker/repro/packages.txt` (Ubuntu 20.04 is out of standard support: its archive no longer changes) |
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

## Registered on the chain

From 0.26.1 (TASK-270, ADR-097) each release is also written on the chain:
the release publisher of `viper-testnet-7` attests the folder
`pqcd-release-<tag>` (`linux-x86_64/pqcd`, `linux-x86_64/viper-archival-sidecar`,
`SHA256SUMS`) as an object, once the reproducible build gave `SAME`. Check a
binary in one command:

```sh
pqcd release verify                      # this pqcd, its own version
pqcd release verify --binary ./pqcd --tag v0.26.1
pqcd release verify --binary ./pqcd --proof pqcd.proof.json --offline
```

```text
binary:           ./pqcd
result:           VERIFIED
tag:              v0.26.1
network:          viper-testnet-7
attestation:      36c35e34a5c6056ed6cd260c0228ca31506a986add42d6b5928808393b39c7b2
block height:     24901
state block:      24906
publisher:        fbad2aa440a691a512daa046bed2cde544be453fb1b82490cdde7fda3e9e80d3
part:             linux-x86_64/pqcd
part imprint:     3c7993269475ca5515f9b1a86de280328127bbad88797079...
release imprint:  d73d42632a8312066c0ae6c15bca32fafffee2610d7d025f...
status:           active
status on node:   active
```

It exits 0 only for `VERIFIED`, 1 otherwise (`--json` for the verdict as
JSON). A binary is registered when all of these hold:

- the proof verifies offline, every check of `pqcd evidence verify`, against
  a network this build knows (or `--genesis <file>` for another);
- the imprint of the binary is the imprint of the part the proof names;
- the attester is a release publisher of that network, as compiled into
  `pqcd` (`crates/viper-evidence/src/networks.rs`);
- the attestation is active, not expired and not superseded by a newer
  version: as of the block in the proof and, unless `--offline`, as of
  `GET /v1/attestations/<id>` on `--node` (default the public node).

The proof is `release-proofs/<tag>/<binary>.proof.json` in the repository: an
evidence file with the object proof of the binary inside (`pqcd evidence
fetch --object-proof`). Without `--proof` it is downloaded from
`raw.githubusercontent.com`. Where it comes from does not matter: the trust is
in the genesis and the list of publishers, and a changed file does not verify.

A node started with `pqcd devnet-serve` logs one line about its own binary, in
the background and within 90 seconds: `INFO this binary is a registered
release`, or `WARN ... not a registered release` with the reason. It does not
wait for the answer and does nothing else with it. `VIPER_RELEASE_CHECK=off`
turns it off; debug builds never check.

The release operator registers a release with
`scripts/attest-release.sh <tag> --repro-out <dir> --keystore <publisher>`:
it downloads the published tarballs and `SHA256SUMS`, refuses unless the
output of `scripts/repro-build.sh --ref <tag> --compare <tag>` holds the same
two binaries, assembles and attests the folder, and writes the proofs to
`release-proofs/<tag>/`. `--attestation <id> --folder <dir>` writes the proofs
of a folder attested before. `--previous <id>` makes the new release the next
version of the one before, which is then superseded and no longer verifies:
use it only for a release that replaces the previous one.

## Not covered

- Releases before the first one built with this recipe (0.26.0 and older):
  their binaries came from the runner's own toolchain and paths. They are not
  registered on the chain either.
- The desktop packages (Windows, macOS) and the container images. The `pqcd`
  image copies the Linux binary of the release, so its binary is covered; the
  image layers around it are not.

## Changing the recipe

Anything in `docker/repro/` changes the binaries. Change it in a release of
its own and say so in the CHANGELOG. The Ubuntu snapshot service
(`snapshot.ubuntu.com`) was tried first and dropped: on 2026-12-17 it answered
5xx for hours, which would have stopped a release.
