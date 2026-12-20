// SPDX-License-Identifier: BUSL-1.1
//! Rules version 12, protected mode (ADR-100 §3): a slash keeps the chain
//! from changing its rules or its validator set for a while.

use super::*;
use crate::apply::governance::apply_governance_proposal;
use crate::apply::slashing::apply_submit_equivocation_evidence;
use crate::error::ApplyError;
use crate::store::StateCategory;
use pqc_types::{
    slashing::{encode_equivocation_evidence, EquivocationEvidence, EquivocationVote},
    PROTECTED_MODE_BLOCKS, RULES_VERSION_V11, RULES_VERSION_V12,
};

const SUBMITTER: Address = Address([0x5E; 32]);
const START: u64 = 1_000;

/// A state at height [`START`] under `rules_version` with five active
/// validators `0x71..=0x75`.
fn store_at(rules_version: u16) -> StateStore {
    let mut store = StateStore::new();
    store.set_block_height_for_test(START);
    store.set_rules_version(rules_version);
    for i in 0x71..=0x75 {
        insert_active_validator(&mut store, i);
    }
    store
}

/// Evidence that `operator` signed two prevotes at `height`, applied in
/// the block at `at`.
fn slash(store: &mut StateStore, operator: u8, height: u64, at: u64) -> Result<(), ApplyError> {
    let vote = |hash: u8| EquivocationVote {
        height,
        round: 0,
        step: 0x01,
        block_hash: [hash; 32],
        signature: vec![0xAA; 16],
    };
    let payload = encode_equivocation_evidence(&EquivocationEvidence {
        validator_address: [operator; 32],
        height,
        vote_a: vote(0xA1),
        vote_b: vote(0xB2),
    });
    apply_submit_equivocation_evidence(store, &SUBMITTER, &payload, at, &StubVerifier)
}

fn leaves_of(store: &StateStore, category: StateCategory) -> usize {
    store
        .state_category_witness(category)
        .leaves
        .iter()
        .filter(|l| l.category == category as u8)
        .count()
}

#[test]
fn up_to_version_11_a_slash_changes_nothing_but_the_validator() {
    let mut store = store_at(RULES_VERSION_V11);
    slash(&mut store, 0x75, START, START + 1).expect("slashed");
    assert!(
        store
            .get_validator(&Address([0x75; 32]))
            .unwrap()
            .tombstoned
    );
    assert_eq!(store.protected_mode(), None);
    assert!(!store.protected_at(START + 1));
    assert_eq!(leaves_of(&store, StateCategory::ProtectedMode), 0);
}

#[test]
fn from_version_12_a_slash_protects_the_chain_for_a_day() {
    let mut store = store_at(RULES_VERSION_V12);
    let root_before = store.state_root();
    slash(&mut store, 0x75, START, START + 1).expect("slashed");
    let protected = store.protected_mode().expect("protected");
    assert_eq!(protected.since, START + 1);
    assert_eq!(protected.until, START + 1 + PROTECTED_MODE_BLOCKS);
    assert_eq!(protected.cause, [0x75; 32]);
    assert!(store.protected_at(START + 1));
    assert!(store.protected_at(protected.until));
    assert!(!store.protected_at(protected.until + 1));
    assert_eq!(leaves_of(&store, StateCategory::ProtectedMode), 1);
    assert_ne!(store.state_root(), root_before);
}

#[test]
fn a_later_slash_extends_protected_mode_and_never_shortens_it() {
    let mut store = store_at(RULES_VERSION_V12);
    slash(&mut store, 0x75, START, START + 1).expect("first");
    slash(&mut store, 0x74, START, START + 100).expect("second");
    let p = store.protected_mode().unwrap();
    assert_eq!(
        (p.since, p.until, p.cause),
        (START + 1, START + 100 + PROTECTED_MODE_BLOCKS, [0x74; 32])
    );

    // A period that ended is not extended: a new one starts.
    let later = p.until + 10;
    slash(&mut store, 0x73, START, later).expect("third");
    let p = store.protected_mode().unwrap();
    assert_eq!((p.since, p.until), (later, later + PROTECTED_MODE_BLOCKS));
}

#[test]
fn while_protected_proposals_registrations_and_unjails_are_refused() {
    let mut store = store_at(RULES_VERSION_V12);
    slash(&mut store, 0x75, START, START + 1).expect("slashed");
    let until = store.protected_mode().unwrap().until;
    let proposer = Address([0x71; 32]);
    let refused = |store: &mut StateStore, msg_type: MsgType| {
        let payload = match msg_type {
            MsgType::GovernanceProposal => {
                make_governance_proposal_payload(0x02, None, None, None, Some(1_234), None)
            }
            _ => Vec::new(),
        };
        let tx = make_gov_tx(proposer.clone(), 0, msg_type, payload);
        apply_tx(store, &tx, exec_ctx(&tx))
    };
    for msg_type in [
        MsgType::GovernanceProposal,
        MsgType::ValidatorRegister,
        MsgType::ValidatorUnjail,
    ] {
        assert_eq!(
            refused(&mut store, msg_type).unwrap_err(),
            ApplyError::ProtectedMode { until },
            "{msg_type:?} at the first protected height"
        );
    }

    // The last protected block still refuses; the one after does not.
    store.set_block_height_for_test(until - 1);
    assert_eq!(
        refused(&mut store, MsgType::GovernanceProposal).unwrap_err(),
        ApplyError::ProtectedMode { until }
    );
    store.set_block_height_for_test(until);
    for msg_type in [
        MsgType::GovernanceProposal,
        MsgType::ValidatorRegister,
        MsgType::ValidatorUnjail,
    ] {
        assert!(
            !matches!(
                refused(&mut store, msg_type),
                Err(ApplyError::ProtectedMode { .. })
            ),
            "{msg_type:?} after protected mode"
        );
    }
}

#[test]
fn a_passed_proposal_waits_until_protected_mode_ends() {
    let mut store = store_at(RULES_VERSION_V12);
    let proposer = Address([0x71; 32]);
    let tx = make_gov_tx(
        proposer.clone(),
        0,
        MsgType::GovernanceProposal,
        make_governance_proposal_payload(0x02, None, None, None, Some(1_234), None),
    );
    apply_governance_proposal(&mut store, &tx).expect("proposal registered");
    let proposal = store.pending_proposals_in_order()[0].clone();
    for i in 0x71..=0x74 {
        let vote = make_gov_tx(
            Address([i; 32]),
            0,
            MsgType::GovernanceVote,
            make_governance_vote_payload(proposal.proposal_id.0, true),
        );
        apply_governance_vote(&mut store, &vote).expect("vote");
    }
    process_governance_tallies(&mut store, proposal.voting_deadline + 1);
    let status = |store: &StateStore| {
        store
            .get_pending_proposal(&proposal.proposal_id)
            .unwrap()
            .status
    };
    assert_eq!(status(&store), ProposalStatus::Passed);

    // A slash before the timelock ends: the effect waits for the end of
    // protected mode, not for the timelock.
    let burn_before = store.fee_market.burn_rate_bps;
    slash(&mut store, 0x75, START, proposal.execute_after).expect("slashed");
    let until = store.protected_mode().unwrap().until;
    process_governance_tallies(&mut store, proposal.execute_after + 1);
    process_governance_tallies(&mut store, until);
    assert_eq!(status(&store), ProposalStatus::Passed);
    assert_eq!(store.fee_market.burn_rate_bps, burn_before);

    process_governance_tallies(&mut store, until + 1);
    assert_eq!(status(&store), ProposalStatus::Executed);
    assert_eq!(store.fee_market.burn_rate_bps, 1_234);
}

#[test]
fn a_proposal_decided_while_protected_is_passed_not_executed() {
    let mut store = store_at(RULES_VERSION_V12);
    let tx = make_gov_tx(
        Address([0x71; 32]),
        0,
        MsgType::GovernanceProposal,
        make_governance_proposal_payload(0x02, None, None, None, Some(4_321), None),
    );
    apply_governance_proposal(&mut store, &tx).expect("proposal registered");
    let proposal = store.pending_proposals_in_order()[0].clone();
    for i in 0x71..=0x74 {
        let vote = make_gov_tx(
            Address([i; 32]),
            0,
            MsgType::GovernanceVote,
            make_governance_vote_payload(proposal.proposal_id.0, true),
        );
        apply_governance_vote(&mut store, &vote).expect("vote");
    }
    slash(&mut store, 0x75, START, START + 1).expect("slashed");
    let until = store.protected_mode().unwrap().until;
    // Decided at the last protected height, its timelock long over.
    assert!(proposal.execute_after < until);
    process_governance_tallies(&mut store, until);
    let p = store.get_pending_proposal(&proposal.proposal_id).unwrap();
    assert_eq!(p.status, ProposalStatus::Passed);
    process_governance_tallies(&mut store, until + 1);
    assert_eq!(
        store
            .get_pending_proposal(&proposal.proposal_id)
            .unwrap()
            .status,
        ProposalStatus::Executed
    );
}
