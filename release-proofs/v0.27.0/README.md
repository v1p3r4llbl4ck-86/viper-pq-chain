# Release v0.27.0: proofs of registration

The Linux binaries of release v0.27.0 are registered on `viper-testnet-7`: the release
publisher attested the folder `pqcd-release-v0.27.0` (`linux-x86_64/pqcd`,
`linux-x86_64/viper-archival-sidecar`, `SHA256SUMS`) as an object.

- attestation: `f22593ab40092887dc339519d140b4044805cf6bfec1eb7ed7cff0db0837958d`
- block: 27151

Each `<binary>.proof.json` is an evidence file (`pqcd evidence fetch
--object-proof`) with the object proof of that binary inside. Check a binary:

    pqcd release verify --binary ./pqcd --tag v0.27.0

or, with no network at all:

    pqcd release verify --binary ./pqcd --proof pqcd.proof.json --offline

These files are transport: the verdict rests on the genesis of the network and
the release publishers compiled into `pqcd` (ADR-097,
`docs/reproducible-builds.md`, "Registered on the chain").
