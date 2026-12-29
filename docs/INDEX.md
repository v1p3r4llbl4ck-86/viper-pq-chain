# `docs/` — index

The root of the repository holds the canonical documents (README, WHITEPAPER, ARCHITECTURE,
API, DECISIONS, CONVENTIONS, TESTING, ROADMAP, KNOWN-ISSUES, SECURITY, CONTRIBUTING,
LICENSE). `specs/` is the normative protocol contract. This directory holds what an operator,
an integrator or an auditor needs beyond that.

## Quick reads by role

| You are | Start with |
|---|---|
| trying it for the first time | the table "What you can do here" in [../README.md](../README.md) |
| checking a proof | <https://albertogalassi.it/en/projects/viper-pq-chain/verify/>, [browser-verifier.md](browser-verifier.md) |
| sealing documents without a terminal | [gui.md](gui.md) (IT + EN) |
| using the command line | [wallet-quickstart.md](wallet-quickstart.md) |
| invited to run a validator | [validator-invitation.md](validator-invitation.md) (IT + EN) |
| running a node | [operators/RUNBOOK.md](operators/RUNBOOK.md) → [validator-onboarding.md](validator-onboarding.md) → [observability.md](observability.md) |
| integrating a client | [../API.md](../API.md), [openapi.yaml](openapi.yaml), the SDKs under `../sdk/`, [use-cases.md](use-cases.md) |
| auditing | [../audit/README.md](../audit/README.md) → [../specs/audit-scope.md](../specs/audit-scope.md), [../specs/threat-model.md](../specs/threat-model.md), [../specs/validator-accountability.md](../specs/validator-accountability.md), [../KNOWN-ISSUES.md](../KNOWN-ISSUES.md) |
| deploying on Kubernetes | [../charts/viper-pq-chain/README.md](../charts/viper-pq-chain/README.md) (`pqcd ceremony` + Helm) |
| deploying on hosts | [../deploy/ansible/README.md](../deploy/ansible/README.md) |
| reading the plan | [../ROADMAP.md](../ROADMAP.md) |
| asking how fast it is | [benchmarks.md](benchmarks.md) |

## Current documents

| File | What |
|---|---|
| [operators/RUNBOOK.md](operators/RUNBOOK.md) | build, configure, run, join, troubleshoot a node; `pqcd` command reference |
| [benchmarks.md](benchmarks.md) | measured performance (micro-benchmarks, a local four-validator network, the public network observed), the machine, what the numbers do not say; raw results in `benchmarks/<date>/` |
| [operators/GENESIS.md](operators/GENESIS.md) | how a network is born: ceremony, install, verification, publication, first external node |
| [validator-onboarding.md](validator-onboarding.md) | joining `viper-testnet-7` as a full/rpc/archive node; how validators are admitted |
| [validator-invitation.md](validator-invitation.md) | for an organisation invited to run a validator: what it takes, what happens when the machine is off, how to leave (Italian and English) |
| [wallet-quickstart.md](wallet-quickstart.md) | the command line from zero: wallet, test coins, transfer, attestation, batches, renewal of signed documents, `renew watch`, exports |
| [observability.md](observability.md) | metrics, logs, tracing, alert expressions |
| [public-sector.md](public-sector.md) | for public bodies, archives and cybersecurity authorities (IT + EN): the problem, what the chain does today, what it is not, a possible pilot |
| [gui.md](gui.md) | `pqcd gui`, the graphical interface on this computer: seal, verify, renew without a terminal; what a seal proves and what it does not (Italian and English) |
| [print-qr.md](print-qr.md) | a QR on a printed document that points at the attestation of its digital original: `pqcd print stamp`, `qr`, `check`, the page a node serves at `/v/<id>`, and what none of it proves |
| [browser-verifier.md](browser-verifier.md) | the evidence verifier as a WebAssembly module with no imports and the public page that runs it: what it checks, what leaves the browser, how to build it, its limits |
| [reproducible-builds.md](reproducible-builds.md) | rebuilding the Linux release binaries byte for byte from a tag, and checking them against the published ones: the pinned recipe, what it fixes, what it does not cover |
| [use-cases.md](use-cases.md) | what the chain is for: attestations, anchors, key-rotation records |
| [multicodec-mapping.md](multicodec-mapping.md) | multicodec / multihash identifiers used on the wire |
| [openapi.yaml](openapi.yaml) | OpenAPI 3.0 description of the HTTP API (served by the node at `/openapi.yaml`) |
| [examples/three-network/](examples/three-network/) | worked example of the validator / VFN / public P2P networks |
| [site/swagger.html](site/swagger.html) | Swagger UI page served by the node at `/docs` (not exposed on the public host) |

## `historical/` — retained for the audit trail

Everything under [historical/](historical/README.md) describes the private chains that preceded
the public release (`viper-pq-1`, `viper-research-1`) or plans that were executed and closed:
phase plans, audit readiness and audit plan, incident-response drill, dress rehearsal, demo
runbook, the original product thesis and technical blueprint, the notary service specification.
Nothing in it is current; it is kept because ADRs and reports cite it.

## Not in the public tree

Business material and internal plans (decks, funding material, pivot plans,
archived-chain snapshots, the token-economics reserve design) stay in the private repository.
Internal deployment, soak and audit reports are not part of this repository.

## Conventions

- English, precise, no hype ([../CONVENTIONS.md](../CONVENTIONS.md)).
- Status vocabularies: decisions `Accepted / Proposed / Deferred / Rejected / Superseded / Reserved`;
  specs `Draft / Proposed / Accepted / Normative / Reserved / Historical`.
- Deployment roles: `validator`, `sentry`, `full`, `rpc`, `archive`, `bootnode`, `single_node` (ADR-069).
- Relative links are checked by `scripts/check-links.sh` (part of `make ci`).
