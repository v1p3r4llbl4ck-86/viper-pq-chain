# Release v0.28.0: proofs of registration

The Linux binaries of release v0.28.0 are registered on `viper-testnet-7`: the release
publisher attested the folder `pqcd-release-v0.28.0` (`linux-x86_64/pqcd`,
`linux-x86_64/viper-archival-sidecar`, `SHA256SUMS`) as an object.

- attestation: `7723ebbd87133591c6fb32e438e95aefacc799ab98c83914d6074fcf668d2be9`
- block: 28289

Each `<binary>.proof.json` is an evidence file (`pqcd evidence fetch
--object-proof`) with the object proof of that binary inside. Check a binary:

    pqcd release verify --binary ./pqcd --tag v0.28.0

or, with no network at all:

    pqcd release verify --binary ./pqcd --proof pqcd.proof.json --offline

These files are transport: the verdict rests on the genesis of the network and
the release publishers compiled into `pqcd` (ADR-097,
`docs/reproducible-builds.md`, "Registered on the chain").
