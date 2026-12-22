# Audit entry point

No external cryptographic or protocol audit has been completed yet. This
directory is the entry point for one: start with
[REQUEST-FOR-AUDIT.md](REQUEST-FOR-AUDIT.md) (scope by priority, sizes, what is already checked,
how to build, what we expect back).

- Scope, assets and threat assumptions: [specs/audit-scope.md](../specs/audit-scope.md) and
  [specs/threat-model.md](../specs/threat-model.md).
- Consensus starter kit for auditors, including the Quint model:
  [specs/bft_consensus_README.md](../specs/bft_consensus_README.md), `specs/bft_consensus.qnt`.
- Machine checks (Kani, Quint, Apalache) and what they found:
  [specs/formal-verification.md](../specs/formal-verification.md), run with `scripts/formal.sh`.
- Validator accountability in force (equivocation evidence, removal, penalty, known weaknesses):
  [specs/validator-accountability.md](../specs/validator-accountability.md).
- Cryptographic conformance evidence: `tests/acvp/` (ACVP vectors) exercised by
  `crates/pqc-crypto/tests/acvp_conformance.rs`.
- Accepted risks and known gaps: [KNOWN-ISSUES.md](../KNOWN-ISSUES.md).
- Internal reports are not part of this repository.
- Disclosure and contact: [SECURITY.md](../SECURITY.md).

The verification path (`pqc-crypto`, `pqc-types`, `pqc-tx`, `pqc-light-client`,
`pqc-keystore`, `pqc-tsa`) is Apache-2.0 and, by ADR-068, never links the node core —
an audit can start there and stay there.
