# Release v0.34.0: proofs of registration

The Linux binaries of release v0.34.0 are registered on `viper-testnet-7`: the release
publisher attested the folder `pqcd-release-v0.34.0` (`linux-x86_64/pqcd`,
`linux-x86_64/viper-archival-sidecar`, `SHA256SUMS`) as an object.

- attestation: `a62858f48d5130f001f7365ff386550addf0c9e4ba6c0472c2215e14d620eb28`
- block: 36149

Each `<binary>.proof.json` is an evidence file (`pqcd evidence fetch
--object-proof`) with the object proof of that binary inside. Check a binary:

    pqcd release verify --binary ./pqcd --tag v0.34.0

or, with no network at all:

    pqcd release verify --binary ./pqcd --proof pqcd.proof.json --offline

These files are transport: the verdict rests on the genesis of the network and
the release publishers compiled into `pqcd` (ADR-097,
`docs/reproducible-builds.md`, "Registered on the chain").
