# Release v0.36.0: proofs of registration

The Linux binaries of release v0.36.0 are registered on `viper-testnet-7`: the release
publisher attested the folder `pqcd-release-v0.36.0` (`linux-x86_64/pqcd`,
`linux-x86_64/viper-archival-sidecar`, `SHA256SUMS`) as an object.

- attestation: `d1097a12bf4ff002fbf67ed0f119e46154527e9a2c90b7115005ed09e8b03626`
- block: 37402

Each `<binary>.proof.json` is an evidence file (`pqcd evidence fetch
--object-proof`) with the object proof of that binary inside. Check a binary:

    pqcd release verify --binary ./pqcd --tag v0.36.0

or, with no network at all:

    pqcd release verify --binary ./pqcd --proof pqcd.proof.json --offline

These files are transport: the verdict rests on the genesis of the network and
the release publishers compiled into `pqcd` (ADR-097,
`docs/reproducible-builds.md`, "Registered on the chain").
