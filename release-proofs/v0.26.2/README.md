# Release v0.26.2: proofs of registration

The Linux binaries of release v0.26.2 are registered on `viper-testnet-7`: the release
publisher attested the folder `pqcd-release-v0.26.2` (`linux-x86_64/pqcd`,
`linux-x86_64/viper-archival-sidecar`, `SHA256SUMS`) as an object.

- attestation: `073b6e362dac5e8e113d9ff5e64447a50597077d590cbb9b02013ad1d7a03708`
- block: 25177

Each `<binary>.proof.json` is an evidence file (`pqcd evidence fetch
--object-proof`) with the object proof of that binary inside. Check a binary:

    pqcd release verify --binary ./pqcd --tag v0.26.2

or, with no network at all:

    pqcd release verify --binary ./pqcd --proof pqcd.proof.json --offline

These files are transport: the verdict rests on the genesis of the network and
the release publishers compiled into `pqcd` (ADR-097,
`docs/reproducible-builds.md`, "Registered on the chain").
