// SPDX-License-Identifier: BUSL-1.1
//! Two-phase BFT agreement on one block per height, with rounds.
//!
//! This is the Tendermint consensus algorithm as published in "The latest
//! gossip on BFT consensus" (Buchman, Kwon, Milosevic, 2018), Algorithm 1,
//! for one validator and one height. The line numbers in the comments are
//! the paper's.
//!
//! Why it exists. With one voting phase a validator that has signed block
//! `B` cannot know whether `B` gathered a quorum somewhere, so it can
//! neither sign another block at that height (two blocks could be
//! finalised) nor refuse to (the height could hang forever when the
//! proposer of `B` is gone). Two phases and a lock solve it: a validator
//! precommits `B` only after it has seen a quorum of prevotes for `B` in
//! that round, and from then on it prevotes nothing else unless a later
//! round shows a quorum of prevotes for something else. A round whose
//! proposer is silent ends on a timeout and the next round has the next
//! proposer.
//!
//! The machine is pure: no clock, no network, no signatures, no block
//! execution. The caller feeds it what happened ([`Input`]) and does what
//! it says ([`Action`]): build or re-send a proposal, sign and gossip a
//! vote, arm a timer, commit a block. A proposal reaches the machine only
//! after the caller has checked that it comes from the proposer of its
//! round and has judged the block itself (`valid`).
//!
//! Safety (two honest validators never decide different blocks at one
//! height) holds with fewer than a third of the validators faulty and does
//! not depend on timing. Liveness needs the timeouts to eventually exceed
//! the real message delay, which is why the caller makes them grow with
//! the round number.

use std::collections::{BTreeMap, HashMap, HashSet};

/// A validator, by its operator address.
pub type ValidatorId = [u8; 32];
/// A block, by its hash.
pub type BlockId = [u8; 32];

/// The two votes of a round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VoteType {
    Prevote,
    Precommit,
}

/// Where a validator is within a round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    Propose,
    Prevote,
    Precommit,
}

/// The three timers of a round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimeoutKind {
    Propose,
    Prevote,
    Precommit,
}

/// Something that happened, told to the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// A proposal for `round` from the proposer of that round (the caller
    /// has checked the sender). `valid_round` is the round in which the
    /// proposer saw a quorum of prevotes for this block, if it is
    /// re-proposing one. `valid` is the caller's verdict on the block
    /// itself: right parent, right rules, executes to the state root it
    /// claims.
    Proposal {
        round: u32,
        block: BlockId,
        valid_round: Option<u32>,
        valid: bool,
    },
    /// A vote of `validator`; `block` is `None` for nil. The caller has
    /// verified the signature and that the validator is in the set.
    Vote {
        round: u32,
        vote_type: VoteType,
        validator: ValidatorId,
        block: Option<BlockId>,
    },
    /// A timer armed by [`Action::ScheduleTimeout`] fired.
    Timeout { kind: TimeoutKind, round: u32 },
}

/// Something the caller must do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// This validator is the proposer of `round`. With `block` set it
    /// re-proposes that block (it holds it) with that `valid_round`;
    /// otherwise it builds a new one. The caller broadcasts the proposal
    /// and feeds it back as [`Input::Proposal`].
    Propose {
        round: u32,
        block: Option<(BlockId, u32)>,
    },
    /// Sign and broadcast this vote. The machine has already counted it.
    Vote {
        round: u32,
        vote_type: VoteType,
        block: Option<BlockId>,
    },
    /// Arm a timer; when it fires, feed [`Input::Timeout`].
    ScheduleTimeout { kind: TimeoutKind, round: u32 },
    /// The height is decided: `block`, with the precommits of `round`.
    Decide { round: u32, block: BlockId },
}

/// One validator's view of the agreement on one height.
#[derive(Debug, Clone)]
pub struct Bft {
    me: ValidatorId,
    /// The validator set of this height, sorted by address.
    validators: Vec<ValidatorId>,
    height: u64,
    round: u32,
    step: Step,
    /// `lockedRound`, `lockedValue`.
    locked: Option<(u32, BlockId)>,
    /// `validRound`, `validValue`.
    valid: Option<(u32, BlockId)>,
    /// Proposals seen, by round: block, its `valid_round`, the verdict.
    proposals: BTreeMap<u32, (BlockId, Option<u32>, bool)>,
    /// First vote of each validator per round and type.
    votes: HashMap<(u32, VoteType), HashMap<ValidatorId, Option<BlockId>>>,
    /// Rounds whose "for the first time" rules already fired.
    prevote_timeout_armed: HashSet<u32>,
    precommit_timeout_armed: HashSet<u32>,
    /// Rounds in which line 36 already ran.
    polka_seen: HashSet<u32>,
    decided: Option<(u32, BlockId)>,
    /// Validators of the set whose votes are not counted (rules version
    /// 11, ADR-098 §4: no valid release declaration at this height). They
    /// stay in the set: the quorum is still over all of them.
    ignored: HashSet<ValidatorId>,
}

/// Votes needed for a quorum among `n` equal validators: more than two
/// thirds.
pub fn quorum(n: usize) -> usize {
    pqc_types::quorum::bft_quorum(n)
}

/// Votes that prove at least one honest validator among `n`: more than a
/// third (`f + 1`).
pub fn one_honest(n: usize) -> usize {
    pqc_types::quorum::one_honest(n)
}

/// Proposer of `(height, round)`: the validators sorted by address, taken
/// in turn. `validators` must be sorted and non-empty.
pub fn proposer_of(validators: &[ValidatorId], height: u64, round: u32) -> ValidatorId {
    let index = (u128::from(height) + u128::from(round)) % validators.len() as u128;
    validators[index as usize]
}

impl Bft {
    /// The machine for `height` and its first actions (round 0). The
    /// validator set is sorted here; it must not be empty and must contain
    /// `me`.
    pub fn start(
        me: ValidatorId,
        mut validators: Vec<ValidatorId>,
        height: u64,
    ) -> (Self, Vec<Action>) {
        validators.sort_unstable();
        validators.dedup();
        let mut machine = Self {
            me,
            validators,
            height,
            round: 0,
            step: Step::Propose,
            locked: None,
            valid: None,
            proposals: BTreeMap::new(),
            votes: HashMap::new(),
            prevote_timeout_armed: HashSet::new(),
            precommit_timeout_armed: HashSet::new(),
            polka_seen: HashSet::new(),
            decided: None,
            ignored: HashSet::new(),
        };
        let mut actions = Vec::new();
        machine.start_round(0, &mut actions);
        (machine, actions)
    }

    /// The machine for a height this validator had already voted in before
    /// it stopped. It re-enters at `round`, the last round it signed
    /// anything in, with `said`, every vote it signed at this height
    /// `(round, type, block)`, counted as its own: it is where it was, and
    /// the caller publishes those votes again. It still holds `locked`, the
    /// block it had precommitted, and with the block `in_hand` it can
    /// propose it again when its turn comes.
    ///
    /// It does not re-enter one round above. A validator alone in a round
    /// is no reason for the others to leave theirs (that takes more than a
    /// third), and with it gone from their round two validators that never
    /// signed at this height are one prevote short of every timeout: the
    /// height stays where it is until someone restarts them in the right
    /// order (TASK-254). In its own round, saying what it said, it is the
    /// third.
    ///
    /// The machine asks for no second vote where `said` has one. A vote of
    /// `round` for another step, or of a later round, is new and the
    /// caller's signing record allows it.
    pub fn resume(
        me: ValidatorId,
        validators: Vec<ValidatorId>,
        height: u64,
        round: u32,
        locked: Option<(u32, BlockId)>,
        in_hand: bool,
        said: &[(u32, VoteType, Option<BlockId>)],
    ) -> (Self, Vec<Action>) {
        let (mut machine, _) = Self::start(me, validators, height);
        machine.locked = locked;
        if in_hand {
            // A lock is taken on a quorum of prevotes: the block is also
            // the latest this validator knows to be acceptable.
            machine.valid = locked;
        }
        for (said_round, vote_type, block) in said {
            machine
                .votes
                .entry((*said_round, *vote_type))
                .or_default()
                .entry(me)
                .or_insert(*block);
        }
        let voted = |vote_type: VoteType| {
            said.iter()
                .any(|(said_round, said_type, _)| *said_round == round && *said_type == vote_type)
        };
        let step = if voted(VoteType::Precommit) {
            Some(Step::Precommit)
        } else if voted(VoteType::Prevote) {
            Some(Step::Prevote)
        } else {
            None
        };
        let mut actions = Vec::new();
        match step {
            Some(step) => {
                machine.round = round;
                machine.step = step;
                machine.run_rules(&mut actions);
            }
            // Nothing voted in `round` yet: it is at the start of it.
            None => machine.start_round(round, &mut actions),
        }
        (machine, actions)
    }

    /// Count no vote of `ignored` from now on (rules version 11, ADR-098
    /// §4): validators of the set without a valid release declaration at
    /// this height. They stay in the set — the quorum is still more than
    /// two thirds of all of them, and the proposer rotation is unchanged —
    /// but nothing they vote moves the machine, so no quorum, no round
    /// skip and no commit certificate ([`Self::precommitters`]) holds a
    /// vote of theirs. Votes of theirs already counted are dropped.
    pub fn ignore_votes_of(&mut self, ignored: impl IntoIterator<Item = ValidatorId>) {
        self.ignored.extend(ignored);
        if self.ignored.is_empty() {
            return;
        }
        for votes in self.votes.values_mut() {
            votes.retain(|validator, _| !self.ignored.contains(validator));
        }
    }

    /// Validators whose votes this machine does not count.
    pub fn ignored(&self) -> &HashSet<ValidatorId> {
        &self.ignored
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn round(&self) -> u32 {
        self.round
    }

    pub fn step(&self) -> Step {
        self.step
    }

    pub fn locked(&self) -> Option<(u32, BlockId)> {
        self.locked
    }

    /// The block this validator saw a quorum of prevotes for most
    /// recently, with the round of that quorum (`validValue`,
    /// `validRound`): what it proposes again when its turn comes.
    pub fn valid(&self) -> Option<(u32, BlockId)> {
        self.valid
    }

    pub fn decided(&self) -> Option<(u32, BlockId)> {
        self.decided
    }

    pub fn validators(&self) -> &[ValidatorId] {
        &self.validators
    }

    /// Proposer of `round` at this height.
    pub fn proposer(&self, round: u32) -> ValidatorId {
        proposer_of(&self.validators, self.height, round)
    }

    /// The validators whose precommit for `block` in `round` this machine
    /// holds — the commit certificate once [`Action::Decide`] came out.
    pub fn precommitters(&self, round: u32, block: BlockId) -> Vec<ValidatorId> {
        let mut signers: Vec<ValidatorId> = self
            .votes
            .get(&(round, VoteType::Precommit))
            .into_iter()
            .flatten()
            .filter(|(_, voted)| **voted == Some(block))
            .map(|(validator, _)| *validator)
            .collect();
        signers.sort_unstable();
        signers
    }

    /// Feed one event; returns what to do, in order.
    pub fn step_with(&mut self, input: Input) -> Vec<Action> {
        let mut actions = Vec::new();
        if self.decided.is_some() {
            return actions;
        }
        match input {
            Input::Proposal {
                round,
                block,
                valid_round,
                valid,
            } => {
                // One proposal per round: the proposer's first.
                self.proposals
                    .entry(round)
                    .or_insert((block, valid_round, valid));
            }
            Input::Vote {
                round,
                vote_type,
                validator,
                block,
            } => {
                if self.validators.binary_search(&validator).is_err()
                    || self.ignored.contains(&validator)
                {
                    return actions;
                }
                // The first vote of a validator per round and type counts;
                // a second, different one is equivocation and changes
                // nothing here.
                self.votes
                    .entry((round, vote_type))
                    .or_default()
                    .entry(validator)
                    .or_insert(block);
            }
            Input::Timeout { kind, round } => self.on_timeout(kind, round, &mut actions),
        }
        self.run_rules(&mut actions);
        actions
    }

    // ── Algorithm 1 ──────────────────────────────────────────────────────

    /// Lines 11-21.
    fn start_round(&mut self, round: u32, actions: &mut Vec<Action>) {
        self.round = round;
        self.step = Step::Propose;
        if self.proposer(round) == self.me {
            actions.push(Action::Propose {
                round,
                block: self.valid.map(|(valid_round, block)| (block, valid_round)),
            });
        } else {
            actions.push(Action::ScheduleTimeout {
                kind: TimeoutKind::Propose,
                round,
            });
        }
    }

    /// Lines 57-67.
    fn on_timeout(&mut self, kind: TimeoutKind, round: u32, actions: &mut Vec<Action>) {
        if round != self.round {
            return;
        }
        match kind {
            TimeoutKind::Propose if self.step == Step::Propose => {
                self.cast(VoteType::Prevote, None, actions);
                self.step = Step::Prevote;
            }
            TimeoutKind::Prevote if self.step == Step::Prevote => {
                self.cast(VoteType::Precommit, None, actions);
                self.step = Step::Precommit;
            }
            TimeoutKind::Precommit => self.start_round(round + 1, actions),
            _ => {}
        }
    }

    /// Every "upon" rule, until none fires any more.
    fn run_rules(&mut self, actions: &mut Vec<Action>) {
        loop {
            let before = (self.round, self.step, actions.len(), self.decided);
            self.rule_decide(actions);
            if self.decided.is_some() {
                return;
            }
            self.rule_skip_to_higher_round(actions);
            self.rule_prevote_on_proposal(actions);
            self.rule_polka(actions);
            self.rule_prevote_timeout(actions);
            self.rule_nil_polka(actions);
            self.rule_precommit_timeout(actions);
            if before == (self.round, self.step, actions.len(), self.decided) {
                return;
            }
        }
    }

    /// Lines 22-33: prevote on the proposal of the current round.
    fn rule_prevote_on_proposal(&mut self, actions: &mut Vec<Action>) {
        if self.step != Step::Propose {
            return;
        }
        let Some(&(block, valid_round, valid)) = self.proposals.get(&self.round) else {
            return;
        };
        let acceptable = match valid_round {
            // Line 22: a fresh proposal.
            None => self.locked.is_none_or(|(_, locked)| locked == block),
            // Line 28: a re-proposal, with the quorum of prevotes it names.
            Some(vr) => {
                // The quorum of prevotes of round `vr`: counted here, or
                // seen before a restart — this validator's own lock or
                // valid block of that round was taken on exactly that
                // quorum.
                let seen_before =
                    self.locked == Some((vr, block)) || self.valid == Some((vr, block));
                if vr >= self.round
                    || !(seen_before || self.has_quorum(vr, VoteType::Prevote, Some(block)))
                {
                    return;
                }
                self.locked
                    .is_none_or(|(locked_round, locked)| locked_round <= vr || locked == block)
            }
        };
        let vote = (valid && acceptable).then_some(block);
        self.cast(VoteType::Prevote, vote, actions);
        self.step = Step::Prevote;
    }

    /// Lines 34-35.
    fn rule_prevote_timeout(&mut self, actions: &mut Vec<Action>) {
        if self.step == Step::Prevote
            && self.count_any(self.round, VoteType::Prevote) >= quorum(self.validators.len())
            && self.prevote_timeout_armed.insert(self.round)
        {
            actions.push(Action::ScheduleTimeout {
                kind: TimeoutKind::Prevote,
                round: self.round,
            });
        }
    }

    /// Lines 36-43: a quorum of prevotes for the proposal of this round.
    fn rule_polka(&mut self, actions: &mut Vec<Action>) {
        if self.step < Step::Prevote || self.polka_seen.contains(&self.round) {
            return;
        }
        let Some(&(block, _, valid)) = self.proposals.get(&self.round) else {
            return;
        };
        if !valid || !self.has_quorum(self.round, VoteType::Prevote, Some(block)) {
            return;
        }
        self.polka_seen.insert(self.round);
        if self.step == Step::Prevote {
            self.locked = Some((self.round, block));
            self.cast(VoteType::Precommit, Some(block), actions);
            self.step = Step::Precommit;
        }
        self.valid = Some((self.round, block));
    }

    /// Lines 44-46.
    fn rule_nil_polka(&mut self, actions: &mut Vec<Action>) {
        if self.step == Step::Prevote && self.has_quorum(self.round, VoteType::Prevote, None) {
            self.cast(VoteType::Precommit, None, actions);
            self.step = Step::Precommit;
        }
    }

    /// Lines 47-48.
    fn rule_precommit_timeout(&mut self, actions: &mut Vec<Action>) {
        if self.count_any(self.round, VoteType::Precommit) >= quorum(self.validators.len())
            && self.precommit_timeout_armed.insert(self.round)
        {
            actions.push(Action::ScheduleTimeout {
                kind: TimeoutKind::Precommit,
                round: self.round,
            });
        }
    }

    /// Lines 49-54: a proposal and a quorum of precommits for it, in any
    /// round.
    fn rule_decide(&mut self, actions: &mut Vec<Action>) {
        let decision = self
            .proposals
            .iter()
            .find_map(|(&round, &(block, _, valid))| {
                (valid && self.has_quorum(round, VoteType::Precommit, Some(block)))
                    .then_some((round, block))
            });
        if let Some((round, block)) = decision {
            self.decided = Some((round, block));
            actions.push(Action::Decide { round, block });
        }
    }

    /// Lines 55-56: more than a third of the validators are in a later
    /// round, so at least one honest validator is: join it.
    fn rule_skip_to_higher_round(&mut self, actions: &mut Vec<Action>) {
        let mut seen: BTreeMap<u32, HashSet<ValidatorId>> = BTreeMap::new();
        for ((round, _), votes) in &self.votes {
            if *round > self.round {
                seen.entry(*round)
                    .or_default()
                    .extend(votes.keys().copied());
            }
        }
        let needed = one_honest(self.validators.len());
        let target = seen
            .into_iter()
            .rev()
            .find(|(_, validators)| validators.len() >= needed)
            .map(|(round, _)| round);
        if let Some(round) = target {
            self.start_round(round, actions);
        }
    }

    // ── helpers ──────────────────────────────────────────────────────────

    /// Cast this validator's own vote: count it and tell the caller.
    fn cast(&mut self, vote_type: VoteType, block: Option<BlockId>, actions: &mut Vec<Action>) {
        // A validator whose votes do not count does not count its own
        // either (its node stays silent before it gets here: ADR-098 §5).
        if !self.ignored.contains(&self.me) {
            self.votes
                .entry((self.round, vote_type))
                .or_default()
                .entry(self.me)
                .or_insert(block);
        }
        actions.push(Action::Vote {
            round: self.round,
            vote_type,
            block,
        });
    }

    fn has_quorum(&self, round: u32, vote_type: VoteType, block: Option<BlockId>) -> bool {
        let count = self.votes.get(&(round, vote_type)).map_or(0, |votes| {
            votes.values().filter(|voted| **voted == block).count()
        });
        count >= quorum(self.validators.len())
    }

    fn count_any(&self, round: u32, vote_type: VoteType) -> usize {
        self.votes.get(&(round, vote_type)).map_or(0, HashMap::len)
    }
}

#[cfg(test)]
mod tests;
