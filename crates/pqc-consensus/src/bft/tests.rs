// SPDX-License-Identifier: BUSL-1.1
//! The agreement machine under a small network simulator: every validator
//! runs its own [`Bft`], the test decides which messages arrive, which
//! timers fire and which validators are silent.
use super::*;

fn id(n: u8) -> ValidatorId {
    [n; 32]
}

/// Block a proposer builds in `round`: distinct per proposer and round.
fn block_of(proposer: ValidatorId, round: u32) -> BlockId {
    let mut block = [0xB0; 32];
    block[0] = proposer[0];
    block[1] = round as u8;
    block
}

struct Net {
    nodes: Vec<Bft>,
    ids: Vec<ValidatorId>,
    /// Validators that are switched off: they neither send nor receive.
    down: Vec<bool>,
    /// Messages on the wire: `(recipient index, input)`.
    wire: Vec<(usize, Input)>,
    /// Timers armed and not yet fired: `(node index, kind, round)`.
    timers: Vec<(usize, TimeoutKind, u32)>,
    decided: Vec<Option<(u32, BlockId)>>,
    /// Every vote each node signed, to check it never signs twice.
    signed: Vec<Vec<(u32, VoteType, Option<BlockId>)>>,
}

impl Net {
    fn new(n: u8, down: &[u8]) -> Self {
        let ids: Vec<ValidatorId> = (1..=n).map(id).collect();
        let mut net = Self {
            nodes: Vec::new(),
            ids: ids.clone(),
            down: (1..=n).map(|i| down.contains(&i)).collect(),
            wire: Vec::new(),
            timers: Vec::new(),
            decided: vec![None; n as usize],
            signed: vec![Vec::new(); n as usize],
        };
        for (index, me) in ids.iter().enumerate() {
            let (machine, actions) = Bft::start(*me, ids.clone(), 7);
            net.nodes.push(machine);
            net.apply(index, actions);
        }
        net
    }

    fn apply(&mut self, from: usize, actions: Vec<Action>) {
        if self.down[from] {
            return;
        }
        for action in actions {
            match action {
                Action::Propose { round, block } => {
                    let (block, valid_round) = match block {
                        Some((block, valid_round)) => (block, Some(valid_round)),
                        None => (block_of(self.ids[from], round), None),
                    };
                    for to in 0..self.nodes.len() {
                        self.wire.push((
                            to,
                            Input::Proposal {
                                round,
                                block,
                                valid_round,
                                valid: true,
                            },
                        ));
                    }
                }
                Action::Vote {
                    round,
                    vote_type,
                    block,
                } => {
                    self.signed[from].push((round, vote_type, block));
                    for to in 0..self.nodes.len() {
                        if to != from {
                            self.wire.push((
                                to,
                                Input::Vote {
                                    round,
                                    vote_type,
                                    validator: self.ids[from],
                                    block,
                                },
                            ));
                        }
                    }
                }
                Action::ScheduleTimeout { kind, round } => self.timers.push((from, kind, round)),
                Action::Decide { round, block } => self.decided[from] = Some((round, block)),
            }
        }
    }

    fn deliver(&mut self, to: usize, input: Input) {
        if self.down[to] {
            return;
        }
        let actions = self.nodes[to].step_with(input);
        self.apply(to, actions);
    }

    /// Deliver everything on the wire, in order, until it is empty.
    fn settle(&mut self) {
        while !self.wire.is_empty() {
            let (to, input) = self.wire.remove(0);
            self.deliver(to, input);
        }
    }

    /// Fire every armed timer of `kind`, then settle.
    fn fire(&mut self, kind: TimeoutKind) {
        let (due, later): (Vec<_>, Vec<_>) =
            self.timers.drain(..).partition(|(_, k, _)| *k == kind);
        self.timers = later;
        for (node, kind, round) in due {
            self.deliver(node, Input::Timeout { kind, round });
        }
        self.settle();
    }

    fn assert_agreement(&self) {
        let mut decisions = self.decided.iter().flatten().map(|(_, block)| *block);
        if let Some(first) = decisions.next() {
            assert!(
                decisions.all(|block| block == first),
                "two validators decided different blocks: {:?}",
                self.decided
            );
        }
    }

    fn assert_nobody_signed_twice(&self) {
        for (node, votes) in self.signed.iter().enumerate() {
            let mut seen = std::collections::HashMap::new();
            for (round, vote_type, block) in votes {
                if let Some(previous) = seen.insert((*round, *vote_type), *block) {
                    panic!("validator {node} signed two {vote_type:?}s in round {round}: {previous:?} and {block:?}");
                }
            }
        }
    }
}

#[test]
fn quorum_and_one_honest_thresholds() {
    for (n, q, h) in [
        (1, 1, 1),
        (2, 2, 1),
        (3, 3, 1),
        (4, 3, 2),
        (7, 5, 3),
        (10, 7, 4),
    ] {
        assert_eq!(quorum(n), q, "quorum of {n}");
        assert_eq!(one_honest(n), h, "f + 1 of {n}");
    }
}

#[test]
fn a_single_validator_decides_alone_in_round_zero() {
    let mut net = Net::new(1, &[]);
    net.settle();
    assert_eq!(net.decided[0], Some((0, block_of(id(1), 0))));
    assert!(net
        .timers
        .iter()
        .all(|(_, kind, _)| *kind != TimeoutKind::Propose));
}

#[test]
fn four_validators_decide_the_proposers_block_in_round_zero() {
    let mut net = Net::new(4, &[]);
    net.settle();
    // Height 7, round 0, four validators: (7 + 0) % 4 = index 3.
    let proposer = id(4);
    assert_eq!(net.nodes[0].proposer(0), proposer);
    for decided in &net.decided {
        assert_eq!(*decided, Some((0, block_of(proposer, 0))));
    }
    net.assert_nobody_signed_twice();
    // A validator decides as soon as it holds a quorum and stops counting.
    assert!(net.nodes[0].precommitters(0, block_of(proposer, 0)).len() >= quorum(4));
}

#[test]
fn a_silent_proposer_costs_one_round_and_the_next_proposer_decides() {
    // The proposer of round 0 (validator 4) is switched off.
    let mut net = Net::new(4, &[4]);
    net.settle();
    assert!(net.decided.iter().all(Option::is_none));

    // Nobody proposed: propose timeout → nil prevotes → nil precommits →
    // precommit timeout → round 1, whose proposer is validator 1.
    net.fire(TimeoutKind::Propose);
    net.fire(TimeoutKind::Precommit);
    assert_eq!(net.nodes[0].proposer(1), id(1));
    for node in 0..3 {
        assert_eq!(
            net.decided[node],
            Some((1, block_of(id(1), 1))),
            "node {node}"
        );
    }
    net.assert_nobody_signed_twice();
}

#[test]
fn one_silent_voter_does_not_stop_four_validators() {
    // Validator 2 is off; the proposer (4) and two others are enough.
    let mut net = Net::new(4, &[2]);
    net.settle();
    for node in [0, 2, 3] {
        assert_eq!(
            net.decided[node],
            Some((0, block_of(id(4), 0))),
            "node {node}"
        );
    }
}

#[test]
fn three_validators_need_all_three() {
    let mut net = Net::new(3, &[2]);
    net.settle();
    net.fire(TimeoutKind::Propose);
    net.fire(TimeoutKind::Prevote);
    net.fire(TimeoutKind::Precommit);
    assert!(net.decided.iter().all(Option::is_none));
}

#[test]
fn a_locked_validator_refuses_another_block_and_accepts_its_own_again() {
    let me = id(1);
    let validators = vec![id(1), id(2), id(3), id(4)];
    let (mut bft, _) = Bft::start(me, validators, 7);
    let b = block_of(id(4), 0);

    // Round 0: proposal B, a quorum of prevotes for it → lock, precommit B.
    bft.step_with(Input::Proposal {
        round: 0,
        block: b,
        valid_round: None,
        valid: true,
    });
    for voter in [id(2), id(3)] {
        bft.step_with(Input::Vote {
            round: 0,
            vote_type: VoteType::Prevote,
            validator: voter,
            block: Some(b),
        });
    }
    assert_eq!(bft.locked(), Some((0, b)));
    assert_eq!(bft.step(), Step::Precommit);

    // The round does not decide; round 1 starts (this validator proposes
    // in round 1: it must re-propose B, with valid_round 0).
    let actions = bft.step_with(Input::Timeout {
        kind: TimeoutKind::Precommit,
        round: 0,
    });
    assert_eq!(bft.round(), 1);
    assert_eq!(
        actions,
        vec![Action::Propose {
            round: 1,
            block: Some((b, 0))
        }]
    );

    // Round 2 (proposer validator 2) offers a different, fresh block:
    // the locked validator prevotes nil.
    bft.step_with(Input::Timeout {
        kind: TimeoutKind::Precommit,
        round: 1,
    });
    assert_eq!(bft.round(), 2);
    let other = block_of(id(2), 2);
    let actions = bft.step_with(Input::Proposal {
        round: 2,
        block: other,
        valid_round: None,
        valid: true,
    });
    assert!(actions.contains(&Action::Vote {
        round: 2,
        vote_type: VoteType::Prevote,
        block: None
    }));

    // Round 3 re-proposes B with the round-0 quorum behind it: accepted.
    bft.step_with(Input::Timeout {
        kind: TimeoutKind::Prevote,
        round: 2,
    });
    bft.step_with(Input::Timeout {
        kind: TimeoutKind::Precommit,
        round: 2,
    });
    assert_eq!(bft.round(), 3);
    let actions = bft.step_with(Input::Proposal {
        round: 3,
        block: b,
        valid_round: Some(0),
        valid: true,
    });
    assert!(actions.contains(&Action::Vote {
        round: 3,
        vote_type: VoteType::Prevote,
        block: Some(b)
    }));
}

#[test]
fn a_later_quorum_of_prevotes_unlocks() {
    let (mut bft, _) = Bft::start(id(1), vec![id(1), id(2), id(3), id(4)], 7);
    let b = block_of(id(4), 0);
    bft.step_with(Input::Proposal {
        round: 0,
        block: b,
        valid_round: None,
        valid: true,
    });
    for voter in [id(2), id(3)] {
        bft.step_with(Input::Vote {
            round: 0,
            vote_type: VoteType::Prevote,
            validator: voter,
            block: Some(b),
        });
    }
    assert_eq!(bft.locked(), Some((0, b)));
    bft.step_with(Input::Timeout {
        kind: TimeoutKind::Precommit,
        round: 0,
    });
    bft.step_with(Input::Timeout {
        kind: TimeoutKind::Precommit,
        round: 1,
    });
    assert_eq!(bft.round(), 2);

    // In round 1 the others prevoted C (this validator was not part of
    // it). Round 2 re-proposes C with valid_round 1 > locked round 0.
    let c = block_of(id(1), 1);
    for voter in [id(2), id(3), id(4)] {
        bft.step_with(Input::Vote {
            round: 1,
            vote_type: VoteType::Prevote,
            validator: voter,
            block: Some(c),
        });
    }
    let actions = bft.step_with(Input::Proposal {
        round: 2,
        block: c,
        valid_round: Some(1),
        valid: true,
    });
    assert!(actions.contains(&Action::Vote {
        round: 2,
        vote_type: VoteType::Prevote,
        block: Some(c)
    }));
}

#[test]
fn an_invalid_block_gets_a_nil_prevote() {
    let (mut bft, _) = Bft::start(id(1), vec![id(1), id(2), id(3), id(4)], 7);
    let actions = bft.step_with(Input::Proposal {
        round: 0,
        block: [9; 32],
        valid_round: None,
        valid: false,
    });
    assert_eq!(
        actions,
        vec![Action::Vote {
            round: 0,
            vote_type: VoteType::Prevote,
            block: None
        }]
    );
}

#[test]
fn votes_from_a_later_round_pull_a_validator_forward() {
    let (mut bft, _) = Bft::start(id(1), vec![id(1), id(2), id(3), id(4)], 7);
    // One vote from round 5 is not enough (f + 1 = 2 of 4)…
    bft.step_with(Input::Vote {
        round: 5,
        vote_type: VoteType::Prevote,
        validator: id(2),
        block: None,
    });
    assert_eq!(bft.round(), 0);
    // …two are.
    bft.step_with(Input::Vote {
        round: 5,
        vote_type: VoteType::Precommit,
        validator: id(3),
        block: None,
    });
    assert_eq!(bft.round(), 5);
    assert_eq!(bft.step(), Step::Propose);
}

#[test]
fn a_second_vote_and_a_stranger_change_nothing() {
    let (mut bft, _) = Bft::start(id(1), vec![id(1), id(2), id(3), id(4)], 7);
    let b = block_of(id(4), 0);
    bft.step_with(Input::Proposal {
        round: 0,
        block: b,
        valid_round: None,
        valid: true,
    });
    // Validator 2 equivocates: nil first, then B. Only the first counts.
    bft.step_with(Input::Vote {
        round: 0,
        vote_type: VoteType::Prevote,
        validator: id(2),
        block: None,
    });
    bft.step_with(Input::Vote {
        round: 0,
        vote_type: VoteType::Prevote,
        validator: id(2),
        block: Some(b),
    });
    // A vote from outside the set.
    bft.step_with(Input::Vote {
        round: 0,
        vote_type: VoteType::Prevote,
        validator: id(9),
        block: Some(b),
    });
    bft.step_with(Input::Vote {
        round: 0,
        vote_type: VoteType::Prevote,
        validator: id(3),
        block: Some(b),
    });
    // Own prevote + validator 3 = 2 for B: no quorum, no lock.
    assert_eq!(bft.locked(), None);
}

/// Safety under an adversarial schedule: messages are delivered in a
/// random order, some are dropped, timers fire at random moments, one
/// validator of four is silent from a random point. Whatever happens, no
/// two validators decide different blocks and none signs twice.
#[test]
fn no_schedule_makes_two_validators_decide_differently() {
    let mut seed: u64 = 0x5EED_1234_ABCD_0001;
    let mut next = move || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) as usize
    };
    let mut decided_runs = 0;
    for _ in 0..400 {
        let mut net = Net::new(4, &[]);
        let crash_at = next() % 60;
        let victim = next() % 4;
        for tick in 0..400 {
            if tick == crash_at {
                net.down[victim] = true;
            }
            match next() % 10 {
                // Deliver a random message.
                0..=6 if !net.wire.is_empty() => {
                    let pick = next() % net.wire.len();
                    let (to, input) = net.wire.remove(pick);
                    net.deliver(to, input);
                }
                // Lose one.
                7 if !net.wire.is_empty() && next() % 4 == 0 => {
                    let pick = next() % net.wire.len();
                    net.wire.remove(pick);
                }
                // Fire a random timer.
                _ if !net.timers.is_empty() => {
                    let pick = next() % net.timers.len();
                    let (node, kind, round) = net.timers.remove(pick);
                    net.deliver(node, Input::Timeout { kind, round });
                }
                _ => {}
            }
            net.assert_agreement();
        }
        net.assert_nobody_signed_twice();
        if net.decided.iter().flatten().count() >= 3 {
            decided_runs += 1;
        }
    }
    // The schedule is hostile but not hopeless: most runs still decide.
    assert!(
        decided_runs > 100,
        "only {decided_runs} of 400 runs decided"
    );
}

#[test]
fn a_restarted_validator_keeps_its_lock_and_skips_the_rounds_it_signed_in() {
    let ids: Vec<ValidatorId> = (1..=4).map(id).collect();
    let locked_block = block_of(id(1), 0);
    // Validator 3 had precommitted `locked_block` in round 0, then stopped.
    // It comes back in round 1 (height 7: the proposer of round 1 is 1).
    let (mut machine, actions) = Bft::resume(
        id(3),
        ids.clone(),
        7,
        1,
        Some((0, locked_block)),
        false,
        &[],
    );
    assert_eq!(machine.round(), 1);
    assert_eq!(machine.locked(), Some((0, locked_block)));
    assert_eq!(
        actions,
        vec![Action::ScheduleTimeout {
            kind: TimeoutKind::Propose,
            round: 1
        }]
    );
    // A fresh block in round 1: the lock says no.
    let other = block_of(machine.proposer(1), 1);
    let actions = machine.step_with(Input::Proposal {
        round: 1,
        block: other,
        valid_round: None,
        valid: true,
    });
    assert!(actions.contains(&Action::Vote {
        round: 1,
        vote_type: VoteType::Prevote,
        block: None
    }));
}

#[test]
fn a_lone_validator_that_restarts_after_its_precommit_finishes_the_same_block() {
    // One validator: it precommitted its block in round 0 and stopped
    // before writing it. Back in round 1 with the block in hand, it
    // proposes the same block again and decides it — the prevotes of round
    // 0 are gone with the restart, its lock stands for them.
    let me = id(1);
    let block = block_of(me, 0);
    let (mut machine, actions) = Bft::resume(me, vec![me], 7, 1, Some((0, block)), true, &[]);
    assert_eq!(
        actions,
        vec![Action::Propose {
            round: 1,
            block: Some((block, 0))
        }]
    );
    let actions = machine.step_with(Input::Proposal {
        round: 1,
        block,
        valid_round: Some(0),
        valid: true,
    });
    assert!(actions.contains(&Action::Decide { round: 1, block }));
    assert_eq!(machine.decided(), Some((1, block)));
}

/// Four validators at height 7, the fourth switched off; validator 1 comes
/// back with `said` on its record, in `round`, and says it again; 2 and 3
/// never signed at this height and start it.
fn restarted_together(round: u32, said: &[(u32, VoteType, Option<BlockId>)]) -> Net {
    let mut net = Net::new(4, &[4]);
    let ids = net.ids.clone();
    // Validator 1 is not the machine `Net::new` started: drop what that one
    // armed and sent.
    net.timers.retain(|(node, _, _)| *node != 0);
    net.wire.clear();
    net.signed[0].clear();
    let (machine, actions) = Bft::resume(ids[0], ids.clone(), 7, round, None, false, said);
    net.nodes[0] = machine;
    for (said_round, vote_type, block) in said {
        net.signed[0].push((*said_round, *vote_type, *block));
        for to in 1..ids.len() {
            net.wire.push((
                to,
                Input::Vote {
                    round: *said_round,
                    vote_type: *vote_type,
                    validator: ids[0],
                    block: *block,
                },
            ));
        }
    }
    net.apply(0, actions);
    net.settle();
    net
}

/// Fire every kind of timer, in the order of a round, until the three
/// validators that are up have decided or `rounds` rounds have gone by.
fn run_rounds(net: &mut Net, rounds: usize) {
    for _ in 0..rounds {
        for kind in [
            TimeoutKind::Propose,
            TimeoutKind::Prevote,
            TimeoutKind::Precommit,
        ] {
            net.fire(kind);
        }
        if net.decided.iter().take(3).all(Option::is_some) {
            return;
        }
    }
}

fn assert_the_three_decided(net: &Net) {
    assert!(
        net.decided.iter().take(3).all(Option::is_some),
        "the height did not move: {:?}",
        net.decided
    );
    net.assert_agreement();
    net.assert_nobody_signed_twice();
}

#[test]
fn a_validator_that_prevoted_and_two_that_did_not_restart_together() {
    // TASK-254. Validator 1 had prevoted nil in round 0 (the proposer, 4,
    // was silent) and everything stopped. One round above it would be alone
    // there, and 2 and 3 one prevote short in round 0, for ever.
    let mut net = restarted_together(0, &[(0, VoteType::Prevote, None)]);
    assert_eq!(net.nodes[0].round(), 0);
    assert_eq!(net.nodes[0].step(), Step::Prevote);
    run_rounds(&mut net, 4);
    assert_the_three_decided(&net);
}

#[test]
fn a_validator_that_precommitted_and_two_that_did_not_restart_together() {
    let said = [(0, VoteType::Prevote, None), (0, VoteType::Precommit, None)];
    let mut net = restarted_together(0, &said);
    assert_eq!(net.nodes[0].step(), Step::Precommit);
    run_rounds(&mut net, 4);
    assert_the_three_decided(&net);
}

#[test]
fn a_validator_a_round_ahead_brings_the_others_through_the_round_it_left() {
    // Validator 1 had gone through round 0 with validators that are now
    // down, and prevoted in round 1. Its votes of round 0, said again, are
    // what 2 and 3 need to leave round 0.
    let said = [
        (0, VoteType::Prevote, None),
        (0, VoteType::Precommit, None),
        (1, VoteType::Prevote, None),
    ];
    let mut net = restarted_together(1, &said);
    assert_eq!(net.nodes[0].round(), 1);
    run_rounds(&mut net, 6);
    assert_the_three_decided(&net);
}

#[test]
fn a_resumed_validator_does_not_vote_again_where_it_voted() {
    let ids: Vec<ValidatorId> = (1..=4).map(id).collect();
    let block = block_of(id(4), 0);
    let (mut machine, actions) = Bft::resume(
        id(1),
        ids,
        7,
        0,
        None,
        false,
        &[(0, VoteType::Prevote, Some(block))],
    );
    assert!(actions.is_empty(), "{actions:?}");
    // The proposal of the round it prevoted in, and its timer, change
    // nothing: the prevote is cast.
    let mut actions = machine.step_with(Input::Proposal {
        round: 0,
        block: block_of(id(4), 9),
        valid_round: None,
        valid: true,
    });
    actions.extend(machine.step_with(Input::Timeout {
        kind: TimeoutKind::Propose,
        round: 0,
    }));
    assert!(
        !actions
            .iter()
            .any(|action| matches!(action, Action::Vote { .. })),
        "{actions:?}"
    );
}

// ── Rules version 11: only declared validators' votes count (ADR-098) ─────

/// `Net::new` with the votes of `ignored` not counted by anybody: they are
/// up and vote, as a validator without a valid release declaration that
/// did not refuse to sign would.
fn net_ignoring(n: u8, ignored: &[u8]) -> Net {
    let mut net = Net::new(n, &[]);
    for node in &mut net.nodes {
        node.ignore_votes_of(ignored.iter().map(|&i| id(i)));
    }
    net
}

#[test]
fn the_votes_of_undeclared_validators_count_toward_no_quorum() {
    // One of four undeclared: the three others are a quorum of four.
    let mut net = net_ignoring(4, &[2]);
    net.settle();
    let decided = Some((0, block_of(id(4), 0)));
    for node in [0, 2, 3] {
        assert_eq!(net.decided[node], decided, "node {node}");
    }
    // The commit certificate holds no vote of the undeclared validator.
    let precommitters = net.nodes[0].precommitters(0, block_of(id(4), 0));
    assert!(!precommitters.contains(&id(2)));
    assert!(precommitters.len() >= quorum(4));
    net.assert_agreement();
}

#[test]
fn two_undeclared_of_four_stop_the_height_though_everyone_votes() {
    // Two of four undeclared: everybody votes for the same block, yet the
    // two declared votes are not more than two thirds of four.
    let mut net = net_ignoring(4, &[1, 2]);
    net.settle();
    for _ in 0..3 {
        net.fire(TimeoutKind::Propose);
        net.fire(TimeoutKind::Prevote);
        net.fire(TimeoutKind::Precommit);
    }
    assert!(net.decided.iter().all(Option::is_none), "{:?}", net.decided);
    // The threshold is still over all four: the set did not shrink.
    assert_eq!(net.nodes[2].validators().len(), 4);
    net.assert_nobody_signed_twice();
}

#[test]
fn ignoring_a_validator_drops_the_votes_already_counted() {
    let (mut machine, _) = Bft::start(id(1), vec![id(1), id(2), id(3), id(4)], 7);
    for v in [2, 3] {
        machine.step_with(Input::Vote {
            round: 5,
            vote_type: VoteType::Prevote,
            validator: id(v),
            block: None,
        });
    }
    // Two of four in round 5 pull it forward (more than a third)...
    assert_eq!(machine.round(), 5);
    let (mut machine, _) = Bft::start(id(1), vec![id(1), id(2), id(3), id(4)], 7);
    machine.step_with(Input::Vote {
        round: 5,
        vote_type: VoteType::Prevote,
        validator: id(2),
        block: None,
    });
    machine.ignore_votes_of([id(2)]);
    machine.step_with(Input::Vote {
        round: 5,
        vote_type: VoteType::Prevote,
        validator: id(3),
        block: None,
    });
    // ...but not when one of them is ignored.
    assert_eq!(machine.round(), 0);
    assert!(machine.ignored().contains(&id(2)));
}
