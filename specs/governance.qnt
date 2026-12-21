// -*- mode: Bluespec; -*-
//
// Governance and protected mode of Viper PQ Chain (ADR-101 G1-G2).
//
// Spec ID:   ADR-100 §3 (protected mode, rules v12), ADR-101
// Mirrors:   crates/pqc-state/src/store.rs (ProtectedMode::after_slash,
//            ProtectedMode::covers), crates/pqc-state/src/apply/governance.rs
//            (quorum_required = pqc_types::quorum::governance_quorum),
//            crates/pqc-state/src/apply/{validator,slashing}.rs
//
// One block per step at most: `tick` moves the height, every other action
// is a transaction of the current block. A slash starts or extends
// protected mode; while protected, proposals, registrations and unjails
// are refused and a passed proposal waits; protected mode ends by itself.
//
// Checked by `scripts/formal.sh` (simulation and Apalache); the bound is
// stated in the instances at the end.

module governance {

  type Address = int
  type ProposalId = int

  /// Validators active at genesis.
  const Validators: Set[Address]
  /// The Byzantine ones among them: they vote as they like, and only they
  /// ever sign twice (S3 of bft_consensus.qnt), so only they are slashed.
  const Byzantine: Set[Address]
  /// Outsiders that may try to register as validators.
  const Candidates: Set[Address]
  /// Proposals that may be submitted.
  const Proposals: Set[ProposalId]
  /// Last height of the run.
  const MaxHeight: int
  /// PROTECTED_MODE_BLOCKS, scaled down for the checker (14 400 on chain).
  const ProtectedBlocks: int

  pure def governanceQuorum(n: int): int =
    if (n == 0) 1 else (2 * n + 2) / 3

  // ── State ──────────────────────────────────────────────────────────────

  var height: int
  var active: Set[Address]
  /// Validators jailed for downtime: they may come back with an unjail.
  var jailed: Set[Address]
  /// Validators slashed for equivocation: tombstoned, never back.
  var tombstoned: Set[Address]
  /// The last protected period, as `ProtectedMode` in store.rs; `until` is
  /// -1 when the chain was never protected.
  var protectedSince: int
  var protectedUntil: int
  /// The latest end any slash promised: what protected mode must reach.
  var promisedUntil: int
  var submitted: Set[ProposalId]
  var yes: ProposalId -> Set[Address]
  var passed: Set[ProposalId]
  var applied: Set[ProposalId]
  /// What happened at which height, for the invariants.
  var log: Set[{ kind: str, height: int, protected: bool, honestYes: int, honestActive: int, byzActive: int }]

  pure val Honest: Set[Address] = Validators.union(Candidates).exclude(Byzantine)

  /// ProtectedMode::covers.
  def protectedAt(h: int): bool = protectedUntil >= 0 and h <= protectedUntil

  /// A log entry: what happened, at which height, and whether the chain
  /// was protected at that moment.
  def event(kind: str): { kind: str, height: int, protected: bool, honestYes: int, honestActive: int, byzActive: int } =
    { kind: kind, height: height, protected: protectedAt(height),
      honestYes: 0, honestActive: 0, byzActive: 0 }

  // ── Actions ────────────────────────────────────────────────────────────

  action init: bool = all {
    height' = 0,
    active' = Validators,
    jailed' = Set(),
    tombstoned' = Set(),
    protectedSince' = -1,
    protectedUntil' = -1,
    promisedUntil' = -1,
    submitted' = Set(),
    yes' = Proposals.mapBy(_ => Set()),
    passed' = Set(),
    applied' = Set(),
    log' = Set(),
  }

  /// The next block.
  action tick: bool = all {
    height < MaxHeight,
    height' = height + 1,
    active' = active, jailed' = jailed, tombstoned' = tombstoned,
    protectedSince' = protectedSince, protectedUntil' = protectedUntil,
    promisedUntil' = promisedUntil,
    submitted' = submitted, yes' = yes, passed' = passed, applied' = applied,
    log' = log,
  }

  /// SubmitEquivocationEvidence against `x` (rules v12): slash, tombstone,
  /// and start or extend protected mode (ProtectedMode::after_slash).
  action slash(x: Address): bool = {
    val until = height + ProtectedBlocks
    all {
      x.in(Byzantine),
      x.in(active) or x.in(jailed),
      size(active.exclude(Set(x))) >= 1,
      active' = active.exclude(Set(x)),
      jailed' = jailed.exclude(Set(x)),
      tombstoned' = tombstoned.union(Set(x)),
      if (protectedAt(height)) all {
        protectedSince' = protectedSince,
        protectedUntil' = if (until > protectedUntil) until else protectedUntil,
      } else all {
        protectedSince' = height,
        protectedUntil' = until,
      },
      promisedUntil' = if (until > promisedUntil) until else promisedUntil,
      height' = height,
      submitted' = submitted, yes' = yes, passed' = passed, applied' = applied,
      log' = log.union(Set(event("slash"))),
    }
  }

  /// Downtime jail: any active validator, while at least one stays.
  action jail(x: Address): bool = all {
    x.in(active),
    size(active) >= 2,
    active' = active.exclude(Set(x)),
    jailed' = jailed.union(Set(x)),
    tombstoned' = tombstoned,
    protectedSince' = protectedSince, protectedUntil' = protectedUntil,
    promisedUntil' = promisedUntil,
    height' = height,
    submitted' = submitted, yes' = yes, passed' = passed, applied' = applied,
    log' = log.union(Set(event("jail"))),
  }

  /// ValidatorUnjail: refused while protected (ADR-100 §3).
  action unjail(x: Address): bool = all {
    x.in(jailed),
    not(protectedAt(height)),
    active' = active.union(Set(x)),
    jailed' = jailed.exclude(Set(x)),
    tombstoned' = tombstoned,
    protectedSince' = protectedSince, protectedUntil' = protectedUntil,
    promisedUntil' = promisedUntil,
    height' = height,
    submitted' = submitted, yes' = yes, passed' = passed, applied' = applied,
    log' = log.union(Set(event("grow"))),
  }

  /// ValidatorRegister: refused while protected (ADR-100 §3).
  action register(c: Address): bool = all {
    c.in(Candidates),
    not(c.in(active)), not(c.in(tombstoned)),
    not(protectedAt(height)),
    active' = active.union(Set(c)),
    jailed' = jailed,
    tombstoned' = tombstoned,
    protectedSince' = protectedSince, protectedUntil' = protectedUntil,
    promisedUntil' = promisedUntil,
    height' = height,
    submitted' = submitted, yes' = yes, passed' = passed, applied' = applied,
    log' = log.union(Set(event("grow"))),
  }

  /// GovernanceProposal: refused while protected (ADR-100 §3).
  action propose(p: ProposalId): bool = all {
    p.in(Proposals),
    not(p.in(submitted)),
    not(protectedAt(height)),
    submitted' = submitted.union(Set(p)),
    active' = active, jailed' = jailed, tombstoned' = tombstoned,
    protectedSince' = protectedSince, protectedUntil' = protectedUntil,
    promisedUntil' = promisedUntil,
    height' = height,
    yes' = yes, passed' = passed, applied' = applied,
    log' = log.union(Set(event("propose"))),
  }

  /// A yes vote: allowed while protected (votes and tallies go on).
  action vote(p: ProposalId, v: Address): bool = all {
    p.in(submitted),
    not(p.in(passed)),
    v.in(active),
    yes' = yes.set(p, yes.get(p).union(Set(v))),
    active' = active, jailed' = jailed, tombstoned' = tombstoned,
    protectedSince' = protectedSince, protectedUntil' = protectedUntil,
    promisedUntil' = promisedUntil,
    height' = height,
    submitted' = submitted, passed' = passed, applied' = applied,
    log' = log,
  }

  /// The tally: the yes votes of active validators reach the governance
  /// quorum of the active set.
  action pass(p: ProposalId): bool = {
    val counted = yes.get(p).intersect(active)
    all {
      p.in(submitted),
      not(p.in(passed)),
      size(counted) >= governanceQuorum(size(active)),
      passed' = passed.union(Set(p)),
      active' = active, jailed' = jailed, tombstoned' = tombstoned,
      protectedSince' = protectedSince, protectedUntil' = protectedUntil,
      promisedUntil' = promisedUntil,
      height' = height,
      submitted' = submitted, yes' = yes, applied' = applied,
      log' = log.union(Set({
        kind: "pass",
        height: height,
        protected: protectedAt(height),
        honestYes: size(counted.intersect(Honest)),
        honestActive: size(active.intersect(Honest)),
        byzActive: size(active.intersect(Byzantine)),
      })),
    }
  }

  /// The effect of a passed proposal: waits while protected.
  action apply(p: ProposalId): bool = all {
    p.in(passed),
    not(p.in(applied)),
    not(protectedAt(height)),
    applied' = applied.union(Set(p)),
    active' = active, jailed' = jailed, tombstoned' = tombstoned,
    protectedSince' = protectedSince, protectedUntil' = protectedUntil,
    promisedUntil' = promisedUntil,
    height' = height,
    submitted' = submitted, yes' = yes, passed' = passed,
    log' = log.union(Set(event("apply"))),
  }

  action step: bool = any {
    tick,
    nondet x = Validators.oneOf()
    slash(x),
    nondet x = Validators.union(Candidates).oneOf()
    jail(x),
    nondet x = Validators.union(Candidates).oneOf()
    unjail(x),
    nondet c = Candidates.oneOf()
    register(c),
    nondet p = Proposals.oneOf()
    propose(p),
    nondet p = Proposals.oneOf()
    nondet v = Validators.union(Candidates).oneOf()
    vote(p, v),
    nondet p = Proposals.oneOf()
    pass(p),
    nondet p = Proposals.oneOf()
    apply(p),
  }

  // ── Properties (ADR-101) ───────────────────────────────────────────────

  /// G1: while protected, the validator set never grows and no proposal
  /// is submitted or takes effect.
  val nothingChangesWhileProtected: bool =
    log.forall(e =>
      (e.kind == "grow" or e.kind == "propose" or e.kind == "apply") implies not(e.protected)
    )

  /// G1: protected mode lasts exactly as long as the latest promise of a
  /// slash: never shorter (nothing ends it early), never longer (it ends
  /// by itself).
  val protectionKeepsItsPromise: bool =
    protectedUntil == promisedUntil

  /// G1: a slash always leaves the chain protected up to its promise.
  val everySlashIsCovered: bool =
    log.forall(e => e.kind == "slash" implies e.height + ProtectedBlocks <= protectedUntil
      or protectedUntil < height)

  /// G2: while the Byzantine validators are at most `f` of the active set
  /// (the assumption of the whole protocol), a passed proposal has the yes
  /// votes of a strict majority of the honest active validators, so the
  /// Byzantine ones never pass it alone.
  val passedHasHonestMajority: bool =
    log.forall(e =>
      (e.kind == "pass"
        and 3 * e.byzActive + 1 <= e.honestActive + e.byzActive)
        implies 2 * e.honestYes > e.honestActive)

  /// Slashed validators never come back.
  val tombstonedStayOut: bool =
    tombstoned.forall(x => not(x.in(active)) and not(x.in(jailed)))

  val governanceSafety: bool =
    nothingChangesWhileProtected and protectionKeepsItsPromise
      and everySlashIsCovered and passedHasHonestMajority and tombstonedStayOut

  /// Witnesses: each MUST be violated, or the properties hold vacuously.
  val witnessNoProtection: bool = protectedUntil < 0
  val witnessNoPassDuringProtection: bool =
    not(log.exists(e => e.kind == "pass" and e.protected))
  val witnessNoApplyAfterProtection: bool =
    not(log.exists(e => e.kind == "apply" and protectedUntil >= 0 and e.height > protectedUntil))
}

module governance_n4 {
  // Four validators, one Byzantine, one outsider, two proposals, a
  // protected period of two blocks over a run of five.
  import governance(
    Validators      = Set(1, 2, 3, 4),
    Byzantine       = Set(4),
    Candidates      = Set(5),
    Proposals       = Set(1, 2),
    MaxHeight       = 5,
    ProtectedBlocks = 2,
  ).*
}
