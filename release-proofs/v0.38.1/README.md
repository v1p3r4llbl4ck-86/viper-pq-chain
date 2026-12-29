# Release v0.38.1: proofs of registration

The Linux binaries of release v0.38.1 are registered on `viper-testnet-7`: the release
publisher attested the folder `pqcd-release-v0.38.1` (`linux-x86_64/pqcd`,
`linux-x86_64/viper-archival-sidecar`, `SHA256SUMS`) as an object.

- attestation: `2102937d81302acad5b32e317c824a3a73251db86c8093652fec6d99ab758c49`
- block: 50954

Each `<binary>.proof.json` is an evidence file (`pqcd evidence fetch
--object-proof`) with the object proof of that binary inside. Check a binary:

    pqcd release verify --binary ./pqcd --tag v0.38.1

or, with no network at all:

    pqcd release verify --binary ./pqcd --proof pqcd.proof.json --offline

These files are transport: the verdict rests on the genesis of the network and
the release publishers compiled into `pqcd` (ADR-097,
`docs/reproducible-builds.md`, "Registered on the chain").
