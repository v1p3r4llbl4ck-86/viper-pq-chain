// SPDX-License-Identifier: BUSL-1.1
//! Rules version 13, delegation and open entry (ADR-109).

use super::*;
use crate::apply::delegation::{apply_delegate, apply_set_commission, apply_undelegate};
use crate::apply::slashing::apply_submit_equivocation_evidence;
use crate::apply::validator::apply_validator_exit;
use crate::apply::{distribute_block_fees, FeeDistributionParams};
use crate::error::ApplyError;
use crate::store::StateCategory;
use pqc_types::{
    attestation::{
        Attestation, AttestationId, AttestationStatus, FingerprintAlg, LongTermEvidence, Relations,
    },
    imprint::{Imprint, ObjectKind},
    slashing::{encode_equivocation_evidence, EquivocationEvidence, EquivocationVote},
    staking::{
        DelegationPayload, SetCommissionPayload, COMMISSION_CHANGE_INTERVAL_BLOCKS,
        LIVENESS_WINDOW_BLOCKS, MAX_DELEGATORS_PER_VALIDATOR, MAX_UNBONDING_PER_DELEGATION,
        MIN_DELEGATION, VALIDATOR_MIN_POWER, VALIDATOR_MIN_SELF_BOND_V13,
    },
    validator::{unbonding_release_height, ValidatorRecord, ValidatorStatus},
    ReleaseDeclaration, ValidatorClassicalKey, RULES_VERSION_V12, RULES_VERSION_V13,
    RULES_VERSION_V14, VALIDATOR_ACTIVATION_PERIOD_BLOCKS as PERIOD,
};
use std::collections::BTreeSet;

const START: u64 = 1_000;
const PUBLISHER: Address = Address([0x9B; 32]);
const ALICE: Address = Address([0xA1; 32]);
const BOB: Address = Address([0xB0; 32]);
/// Validators active before version 13, with the self-bond the four of
/// `viper-testnet-7` hold.
const GENESIS: [u8; 4] = [0x71, 0x72, 0x73, 0x74];
const GUEST: Address = Address([0x51; 32]);

fn funded(store: &mut StateStore, who: &Address, balance: u128) {
    let mut account = governance_sender(who.clone(), 0);
    account.balance = balance;
    store.insert_account(account);
}

/// Classical key and release declaration: what a candidate needs from
/// rules versions 6 and 11 to be eligible.
fn make_ready(store: &mut StateStore, operator: &Address) {
    let mut pk = vec![operator.0[0]; 97];
    pk[0] = 0x04;
    store.insert_classical_key(ValidatorClassicalKey {
        operator: operator.0,
        composite_alg_id: AlgId::MlDsa65EcdsaP384,
        classical_pk: pk,
        registered_at_height: 1,
        retired: Vec::new(),
    });
    store.insert_release_declaration(ReleaseDeclaration {
        validator: operator.0,
        attestation_id: AttestationId([0xEE; 32]),
        binary_imprint: Imprint::try_from([0x33u8; 48].as_slice()).unwrap(),
        declared_at_height: 1,
    });
}

fn validator(store: &mut StateStore, operator: &Address, status: ValidatorStatus, bond: u128) {
    funded(store, operator, 10_000_000);
    store.insert_validator(ValidatorRecord {
        operator: operator.clone(),
        node_id: format!("node-{}", operator.0[0]),
        consensus_alg_id: AlgId::MlDsa65,
        consensus_pk: vec![operator.0[0]; 1_952],
        self_bond: bond,
        status,
        registered_height: u64::from(operator.0[0]),
        tombstoned: false,
    });
    make_ready(store, operator);
}

/// Height [`START`], `rules_version`, four active validators with a
/// self-bond of 10^6, a publisher and its release attestation.
fn store_at(rules_version: u16) -> StateStore {
    let mut store = StateStore::new();
    store.set_block_height_for_test(START);
    store.set_rules_version(rules_version);
    store.restore_release_publishers(Some(BTreeSet::from([PUBLISHER.0])));
    store.insert_attestation(Attestation {
        attestation_id: AttestationId([0xEE; 32]),
        attester: PUBLISHER,
        subject: [0x01; 32],
        attestation_type: 0x0002,
        content_hash: [0xEE; 32],
        schema_id: ObjectKind::Tree.schema_id(),
        metadata_hash: None,
        anchor_height: 1,
        expires_at_height: None,
        status: AttestationStatus::Active,
        revocation: None,
        long_term: Some(LongTermEvidence {
            fingerprint_alg: FingerprintAlg::Sha3_384,
            fingerprint: vec![0x22; 48],
            sig_alg_id: AlgId::MlDsa65,
            sig_key_version: 1,
            cosig_alg_id: AlgId::SlhDsaShake192s,
            cosig_key_version: 1,
        }),
        relations: Relations::default(),
    });
    for i in GENESIS {
        validator(
            &mut store,
            &Address([i; 32]),
            ValidatorStatus::Active,
            1_000_000,
        );
    }
    funded(&mut store, &ALICE, 10 * VALIDATOR_MIN_POWER);
    funded(&mut store, &BOB, 10 * VALIDATOR_MIN_POWER);
    store
}

fn tx(sender: &Address, msg_type: MsgType, payload: Vec<u8>) -> Transaction {
    Transaction {
        tx_version: 1,
        chain_id: CHAIN_ID.to_vec(),
        msg_type,
        sender: sender.clone(),
        nonce: 0,
        fee: 0,
        fee_tip: 0,
        gas_limit: 1_000,
        payload,
        sig_alg_id: AlgId::MlDsa65,
        sig_key_version: 1,
        signature: vec![],
    }
}

fn delegation(validator: &Address, amount: u128) -> Vec<u8> {
    DelegationPayload {
        validator: validator.0,
        amount,
    }
    .encode()
}

fn delegate(
    store: &mut StateStore,
    who: &Address,
    to: &Address,
    amount: u128,
) -> Result<(), ApplyError> {
    apply_delegate(store, &tx(who, MsgType::Delegate, delegation(to, amount)))
}

fn undelegate(
    store: &mut StateStore,
    who: &Address,
    from: &Address,
    amount: u128,
) -> Result<(), ApplyError> {
    apply_undelegate(
        store,
        &tx(who, MsgType::Undelegate, delegation(from, amount)),
    )
}

fn commission(store: &mut StateStore, who: &Address, bps: u16) -> Result<(), ApplyError> {
    let payload = SetCommissionPayload {
        commission_bps: bps,
    }
    .encode();
    apply_set_commission(store, &tx(who, MsgType::ValidatorSetCommission, payload))
}

fn balance(store: &StateStore, who: &Address) -> u128 {
    store.get_account(who).map_or(0, |a| a.balance)
}

fn leaves_of(store: &StateStore, category: StateCategory) -> usize {
    store
        .state_category_witness(category)
        .leaves
        .iter()
        .filter(|l| l.category == category as u8)
        .count()
}

/// Run the end of the block at `height` as the engine does: releases, then
/// the height, then the activation step.
fn end_block(store: &mut StateStore, height: u64) {
    for (who, amount) in store.process_validator_unbonding_expirations(height) {
        if let Some(account) = store.get_account_mut(&who) {
            account.balance = account.balance.saturating_add(amount);
        }
        store.commit_account_mutation(&who);
    }
    store.set_block_height_for_test(height);
    store.activate_candidates_if_due(height);
}

fn next_period_after(height: u64) -> u64 {
    (height / PERIOD + 1) * PERIOD
}

// ── Before the version ───────────────────────────────────────────────────────

#[test]
fn before_version_13_nothing_exists_and_the_root_does_not_move() {
    let mut store = store_at(RULES_VERSION_V12);
    let root = store.state_root();
    for (msg_type, payload) in [
        (
            MsgType::Delegate,
            delegation(&Address([0x71; 32]), MIN_DELEGATION),
        ),
        (MsgType::Undelegate, delegation(&Address([0x71; 32]), 1)),
        (
            MsgType::ValidatorSetCommission,
            SetCommissionPayload {
                commission_bps: 900,
            }
            .encode(),
        ),
    ] {
        let mut t = tx(&ALICE, msg_type, payload);
        // Not even executed as out of gas: a node of 0.36 cannot decode it.
        t.gas_limit = 0;
        let err = apply_tx(&mut store, &t, exec_ctx(&t)).unwrap_err();
        assert!(matches!(err, ApplyError::DelegationNotActive), "{err}");
    }
    assert_eq!(store.state_root(), root);
    assert_eq!(leaves_of(&store, StateCategory::Staking), 0);

    // Fees and the activation step are those of version 12.
    distribute_block_fees(
        &mut store,
        &Address([0x71; 32]),
        1_000,
        &GENESIS.map(|i| Address([i; 32])),
        &FeeDistributionParams::default(),
    );
    assert_eq!(
        balance(&store, &Address([0x71; 32])),
        10_000_000 + 500 + 125
    );
}

#[test]
fn the_first_block_of_version_13_changes_no_root() {
    let mut v12 = store_at(RULES_VERSION_V12);
    let mut v13 = v12.clone();
    v13.set_rules_version(RULES_VERSION_V13);
    assert_eq!(
        v13.state_root(),
        v12.state_root(),
        "no leaf before a transaction"
    );
    let h = next_period_after(START);
    end_block(&mut v12, h);
    end_block(&mut v13, h);
    assert_eq!(
        v13.state_root(),
        v12.state_root(),
        "activation step with nothing to do"
    );
}

// ── Delegate / Undelegate ────────────────────────────────────────────────────

#[test]
fn a_delegation_moves_coins_and_adds_to_the_power() {
    let mut store = store_at(RULES_VERSION_V13);
    let v = Address([0x71; 32]);
    let root = store.state_root();
    delegate(&mut store, &ALICE, &v, 5 * MIN_DELEGATION).unwrap();
    assert_eq!(
        balance(&store, &ALICE),
        10 * VALIDATOR_MIN_POWER - 5 * MIN_DELEGATION
    );
    assert_eq!(store.validator_power(&v), 1_000_000 + 5 * MIN_DELEGATION);
    assert_ne!(store.state_root(), root);
    assert_eq!(leaves_of(&store, StateCategory::Staking), 1);
    // A top-up of any amount above zero.
    delegate(&mut store, &ALICE, &v, 1).unwrap();
    assert_eq!(
        store.validator_staking(&v).unwrap().delegations[&ALICE.0],
        5 * MIN_DELEGATION + 1
    );
}

#[test]
fn a_delegation_out_of_bounds_is_refused() {
    let mut store = store_at(RULES_VERSION_V13);
    let v = Address([0x71; 32]);
    assert!(matches!(
        delegate(&mut store, &ALICE, &v, MIN_DELEGATION - 1),
        Err(ApplyError::DelegationTooSmall { .. })
    ));
    assert!(matches!(
        delegate(&mut store, &ALICE, &v, 0),
        Err(ApplyError::DelegationAmountZero)
    ));
    assert!(matches!(
        delegate(&mut store, &v, &v, MIN_DELEGATION),
        Err(ApplyError::DelegationToSelf)
    ));
    assert!(matches!(
        delegate(&mut store, &ALICE, &Address([0x99; 32]), MIN_DELEGATION),
        Err(ApplyError::DelegationValidatorNotFound)
    ));
    assert!(matches!(
        delegate(&mut store, &ALICE, &v, 100 * VALIDATOR_MIN_POWER),
        Err(ApplyError::InsufficientFunds)
    ));
    // Not to a validator that is leaving.
    let leaving = Address([0x72; 32]);
    apply_validator_exit(&mut store, &tx(&leaving, MsgType::ValidatorExit, vec![])).unwrap();
    assert!(matches!(
        delegate(&mut store, &ALICE, &leaving, MIN_DELEGATION),
        Err(ApplyError::DelegationValidatorNotOpen)
    ));
    // At most 64 delegators.
    for i in 0..MAX_DELEGATORS_PER_VALIDATOR {
        let mut raw = [0x10u8; 32];
        raw[1] = i as u8;
        let who = Address(raw);
        funded(&mut store, &who, MIN_DELEGATION);
        delegate(&mut store, &who, &v, MIN_DELEGATION).unwrap();
    }
    assert!(matches!(
        delegate(&mut store, &ALICE, &v, MIN_DELEGATION),
        Err(ApplyError::DelegatorsFull { .. })
    ));
}

#[test]
fn an_undelegation_returns_after_the_unbonding_period_of_self_bonds() {
    let mut store = store_at(RULES_VERSION_V13);
    let v = Address([0x71; 32]);
    delegate(&mut store, &ALICE, &v, 3 * MIN_DELEGATION).unwrap();
    let before = balance(&store, &ALICE);
    assert!(matches!(
        undelegate(&mut store, &ALICE, &v, 4 * MIN_DELEGATION),
        Err(ApplyError::DelegationNotFound { .. })
    ));
    assert!(matches!(
        undelegate(&mut store, &ALICE, &v, 3 * MIN_DELEGATION - 1),
        Err(ApplyError::DelegationTooSmall { .. }),
    ));
    undelegate(&mut store, &ALICE, &v, MIN_DELEGATION).unwrap();
    let release = unbonding_release_height(RULES_VERSION_V13, START);
    assert_eq!(release, START + 201_600 + 2);
    assert_eq!(store.validator_power(&v), 1_000_000 + 2 * MIN_DELEGATION);
    assert_eq!(balance(&store, &ALICE), before);

    end_block(&mut store, release - 1);
    assert_eq!(balance(&store, &ALICE), before, "not before its block");
    end_block(&mut store, release);
    assert_eq!(balance(&store, &ALICE), before + MIN_DELEGATION);
    assert!(store.validator_staking(&v).unwrap().unbonding.is_empty());

    // Emptying the delegation removes the leaf.
    store.set_block_height_for_test(release);
    undelegate(&mut store, &ALICE, &v, 2 * MIN_DELEGATION).unwrap();
    let release2 = unbonding_release_height(RULES_VERSION_V13, release);
    end_block(&mut store, release2);
    assert_eq!(balance(&store, &ALICE), before + 3 * MIN_DELEGATION);
    assert!(store.validator_staking(&v).is_none());
    assert_eq!(leaves_of(&store, StateCategory::Staking), 0);
}

#[test]
fn pending_undelegations_are_bounded() {
    let mut store = store_at(RULES_VERSION_V13);
    let v = Address([0x71; 32]);
    delegate(&mut store, &ALICE, &v, 10 * MIN_DELEGATION).unwrap();
    for _ in 0..MAX_UNBONDING_PER_DELEGATION {
        undelegate(&mut store, &ALICE, &v, MIN_DELEGATION).unwrap();
    }
    assert!(matches!(
        undelegate(&mut store, &ALICE, &v, MIN_DELEGATION),
        Err(ApplyError::UnbondingFull(_))
    ));
}

// ── Commission ───────────────────────────────────────────────────────────────

#[test]
fn the_commission_moves_in_small_steps_and_not_too_often() {
    let mut store = store_at(RULES_VERSION_V13);
    let v = Address([0x71; 32]);
    assert!(matches!(
        commission(&mut store, &v, 1_501),
        Err(ApplyError::CommissionRefused(_))
    ));
    commission(&mut store, &v, 1_500).unwrap();
    assert!(matches!(
        commission(&mut store, &v, 1_400),
        Err(ApplyError::CommissionRefused(_))
    ));
    store.set_block_height_for_test(START + COMMISSION_CHANGE_INTERVAL_BLOCKS);
    commission(&mut store, &v, 1_400).unwrap();
    assert!(matches!(
        commission(&mut store, &ALICE, 1_000),
        Err(ApplyError::CommissionValidatorNotEligible)
    ));
    // Bounded above whatever the steps.
    let mut st = store.validator_staking(&v).unwrap().clone();
    st.commission_bps = Some(4_800);
    st.commission_changed_at = None;
    store.set_validator_staking(&v, st);
    assert!(matches!(
        commission(&mut store, &v, 5_001),
        Err(ApplyError::CommissionRefused(_))
    ));
}

// ── Fees ─────────────────────────────────────────────────────────────────────

#[test]
fn fees_are_shared_with_delegators_and_nothing_is_created() {
    let mut store = store_at(RULES_VERSION_V13);
    let v = Address([0x71; 32]);
    // Power 4 000 000: 1 000 000 own, 2 000 000 Alice, 1 000 000 Bob.
    let mut st = pqc_types::staking::ValidatorStaking::default();
    st.delegations.insert(ALICE.0, 2_000_000);
    st.delegations.insert(BOB.0, 1_000_000);
    store.set_validator_staking(&v, st);
    let pool: Vec<Address> = GENESIS.map(|i| Address([i; 32])).to_vec();
    let before: Vec<u128> = [&v, &ALICE, &BOB]
        .iter()
        .map(|a| balance(&store, a))
        .collect();
    let others: u128 = pool[1..].iter().map(|a| balance(&store, a)).sum();
    // 40 000 in fees: 20 000 to the proposer, 5 000 to each validator.
    distribute_block_fees(
        &mut store,
        &v,
        40_000,
        &pool,
        &FeeDistributionParams::default(),
    );
    // `v` earns 25 000: 10 % commission 2 500, then 22 500 by stake:
    // Alice 11 250, Bob 5 625, the validator 5 625 + 2 500.
    assert_eq!(balance(&store, &v) - before[0], 8_125);
    assert_eq!(balance(&store, &ALICE) - before[1], 11_250);
    assert_eq!(balance(&store, &BOB) - before[2], 5_625);
    let others_after: u128 = pool[1..].iter().map(|a| balance(&store, a)).sum();
    assert_eq!(others_after - others, 15_000);
}

// ── Open entry ───────────────────────────────────────────────────────────────

fn register(store: &mut StateStore, operator: &Address, bond: u128) -> Result<(), ApplyError> {
    funded(store, operator, bond + 10_000_000);
    let payload = crate::encode_register_payload(&pqc_types::ValidatorRegisterPayload {
        node_id: "guest".into(),
        consensus_alg_id: AlgId::MlDsa65.as_u16(),
        consensus_pk: vec![operator.0[0]; 1_952],
        self_bond: bond,
        peer_id: vec![],
    });
    crate::apply::validator::apply_validator_register(
        store,
        &tx(operator, MsgType::ValidatorRegister, payload),
    )
}

#[test]
fn a_candidate_enters_on_delegated_stake_and_leaves_when_it_is_withdrawn() {
    let mut store = store_at(RULES_VERSION_V13);
    assert!(matches!(
        register(&mut store, &GUEST, VALIDATOR_MIN_SELF_BOND_V13 - 1),
        Err(ApplyError::ValidatorBondTooLow { .. })
    ));
    register(&mut store, &GUEST, VALIDATOR_MIN_SELF_BOND_V13).unwrap();
    make_ready(&mut store, &GUEST);
    let first = next_period_after(START);

    // Below the floor: stays a candidate.
    end_block(&mut store, first);
    assert_eq!(
        store.get_validator(&GUEST).unwrap().status,
        ValidatorStatus::Candidate
    );

    // Alice delegates the rest: it enters at the next activation height.
    let rest = VALIDATOR_MIN_POWER - VALIDATOR_MIN_SELF_BOND_V13;
    delegate(&mut store, &ALICE, &GUEST, rest).unwrap();
    end_block(&mut store, first + 1);
    assert_eq!(
        store.get_validator(&GUEST).unwrap().status,
        ValidatorStatus::Candidate
    );
    end_block(&mut store, first + PERIOD);
    assert_eq!(
        store.get_validator(&GUEST).unwrap().status,
        ValidatorStatus::Active
    );
    assert!(store.validator_staking(&GUEST).unwrap().entered_on_stake);
    assert_eq!(store.active_validator_count(), 5);

    // The genesis validators, far below the floor, stay.
    end_block(&mut store, first + 2 * PERIOD);
    assert_eq!(store.active_validator_count(), 5);

    // Alice takes back a part: below the floor, it leaves at the next one.
    store.set_block_height_for_test(first + 2 * PERIOD);
    undelegate(&mut store, &ALICE, &GUEST, MIN_DELEGATION).unwrap();
    end_block(&mut store, first + 3 * PERIOD);
    assert!(matches!(
        store.get_validator(&GUEST).unwrap().status,
        ValidatorStatus::Unbonding { .. }
    ));
    assert_eq!(store.active_validator_count(), 4);
}

#[test]
fn one_candidate_enters_per_activation_height_highest_stake_first() {
    let mut store = store_at(RULES_VERSION_V13);
    let small = Address([0x52; 32]);
    let large = Address([0x53; 32]);
    let not_ready = Address([0x54; 32]);
    for c in [&small, &large] {
        register(&mut store, c, VALIDATOR_MIN_POWER).unwrap();
        make_ready(&mut store, c);
    }
    register(&mut store, &not_ready, 3 * VALIDATOR_MIN_POWER).unwrap();
    delegate(&mut store, &ALICE, &large, MIN_DELEGATION).unwrap();
    let first = next_period_after(START);
    end_block(&mut store, first);
    assert_eq!(
        store.get_validator(&large).unwrap().status,
        ValidatorStatus::Active
    );
    assert_eq!(
        store.get_validator(&small).unwrap().status,
        ValidatorStatus::Candidate
    );
    end_block(&mut store, first + PERIOD);
    assert_eq!(
        store.get_validator(&small).unwrap().status,
        ValidatorStatus::Active
    );
    // Without a classical key and a declaration it never enters.
    end_block(&mut store, first + 2 * PERIOD);
    assert_eq!(
        store.get_validator(&not_ready).unwrap().status,
        ValidatorStatus::Candidate
    );
    // A candidate can leave.
    apply_validator_exit(&mut store, &tx(&not_ready, MsgType::ValidatorExit, vec![])).unwrap();
    // Under version 12 it could not.
    let mut v12 = store_at(RULES_VERSION_V12);
    v12.insert_validator(store.get_validator(&small).unwrap().clone());
    let mut rec = v12.get_validator(&small).unwrap().clone();
    rec.status = ValidatorStatus::Candidate;
    v12.insert_validator(rec);
    assert!(matches!(
        apply_validator_exit(&mut v12, &tx(&small, MsgType::ValidatorExit, vec![])),
        Err(ApplyError::ValidatorNotActive)
    ));
}

#[test]
fn nobody_enters_while_the_chain_is_protected() {
    let mut store = store_at(RULES_VERSION_V13);
    register(&mut store, &GUEST, VALIDATOR_MIN_POWER).unwrap();
    make_ready(&mut store, &GUEST);
    store.enter_protected_mode(START, [0x71; 32]);
    let first = next_period_after(START);
    end_block(&mut store, first);
    assert_eq!(
        store.get_validator(&GUEST).unwrap().status,
        ValidatorStatus::Candidate
    );
}

// ── Rules version 14: a silent validator leaves (ADR-110) ────────────────────

fn is_active(store: &StateStore, who: &Address) -> bool {
    store.get_validator(who).unwrap().status == ValidatorStatus::Active
}

/// A store under `rules_version` where `GUEST` entered on stake, and the
/// height it entered at.
fn with_guest(rules_version: u16) -> (StateStore, u64) {
    let mut store = store_at(rules_version);
    register(&mut store, &GUEST, VALIDATOR_MIN_POWER).unwrap();
    make_ready(&mut store, &GUEST);
    let entered = next_period_after(START);
    end_block(&mut store, entered);
    assert!(is_active(&store, &GUEST));
    (store, entered)
}

/// Every activation height in `(from, to]`.
fn end_periods(store: &mut StateStore, from: u64, to: u64) {
    let mut h = next_period_after(from);
    while h <= to {
        end_block(store, h);
        h += PERIOD;
    }
}

#[test]
fn a_silent_validator_leaves_after_the_window_with_its_whole_stake() {
    let (mut store, entered) = with_guest(RULES_VERSION_V14);
    let window_end = entered + LIVENESS_WINDOW_BLOCKS;
    assert_eq!(
        store
            .validator_staking(&GUEST)
            .unwrap()
            .silent_exit_height(),
        Some(window_end)
    );
    end_periods(&mut store, entered, window_end - PERIOD);
    assert!(is_active(&store, &GUEST));
    end_block(&mut store, window_end);
    let record = store.get_validator(&GUEST).unwrap();
    assert_eq!(
        record.status,
        ValidatorStatus::Unbonding {
            start_height: window_end
        }
    );
    assert_eq!(record.self_bond, VALIDATOR_MIN_POWER);
    assert!(!record.tombstoned);
    assert_eq!(
        store
            .validator_staking(&GUEST)
            .unwrap()
            .last_proposed_height,
        None
    );
    // The four from before version 13 never proposed here and stay.
    end_periods(
        &mut store,
        window_end,
        window_end + 2 * LIVENESS_WINDOW_BLOCKS,
    );
    assert_eq!(store.active_validator_count(), 4);
}

#[test]
fn one_proposal_restarts_the_window() {
    let (mut store, entered) = with_guest(RULES_VERSION_V14);
    let proposed = entered + LIVENESS_WINDOW_BLOCKS - 1;
    end_periods(&mut store, entered, proposed);
    store.record_proposal(&GUEST, proposed);
    end_periods(&mut store, proposed, proposed + LIVENESS_WINDOW_BLOCKS - 1);
    assert!(is_active(&store, &GUEST));
    let leaves = store
        .validator_staking(&GUEST)
        .unwrap()
        .silent_exit_height()
        .unwrap();
    assert!(leaves >= proposed + LIVENESS_WINDOW_BLOCKS);
    end_block(&mut store, leaves);
    assert!(!is_active(&store, &GUEST));
}

#[test]
fn under_version_13_silence_changes_nothing_and_is_not_recorded() {
    let (mut store, entered) = with_guest(RULES_VERSION_V13);
    let before = store.validator_staking(&GUEST).unwrap().leaf_payload();
    store.record_proposal(&GUEST, entered + 1);
    end_periods(&mut store, entered, entered + 2 * LIVENESS_WINDOW_BLOCKS);
    assert!(is_active(&store, &GUEST));
    assert_eq!(
        store.validator_staking(&GUEST).unwrap().leaf_payload(),
        before
    );

    // Version 14 begins: the window starts there, not at the entry.
    store.set_rules_version(RULES_VERSION_V14);
    let first = next_period_after(entered + 2 * LIVENESS_WINDOW_BLOCKS);
    end_block(&mut store, first);
    assert!(is_active(&store, &GUEST));
    end_periods(&mut store, first, first + LIVENESS_WINDOW_BLOCKS - 1);
    assert!(is_active(&store, &GUEST));
    end_block(&mut store, first + LIVENESS_WINDOW_BLOCKS);
    assert!(!is_active(&store, &GUEST));
}

#[test]
fn proposals_of_other_validators_write_nothing() {
    let (mut store, entered) = with_guest(RULES_VERSION_V14);
    let root = store.state_root();
    store.record_proposal(&Address([0x71; 32]), entered + 1);
    store.record_proposal(&ALICE, entered + 1);
    assert_eq!(store.state_root(), root);
    store.record_proposal(&GUEST, entered + 1);
    assert_ne!(store.state_root(), root);
}

#[test]
fn delegators_take_their_stake_back_from_a_validator_that_left_silent() {
    let (mut store, entered) = with_guest(RULES_VERSION_V14);
    delegate(&mut store, &ALICE, &GUEST, MIN_DELEGATION).unwrap();
    let gone = entered + LIVENESS_WINDOW_BLOCKS;
    end_periods(&mut store, entered, gone);
    assert!(!is_active(&store, &GUEST));
    undelegate(&mut store, &ALICE, &GUEST, MIN_DELEGATION).unwrap();
    let before = store.get_account(&ALICE).unwrap().balance;
    end_block(
        &mut store,
        unbonding_release_height(RULES_VERSION_V14, gone),
    );
    assert_eq!(
        store.get_account(&ALICE).unwrap().balance,
        before + MIN_DELEGATION
    );
}

// ── Slashing ─────────────────────────────────────────────────────────────────

#[test]
fn a_slash_takes_the_same_fraction_of_the_delegations() {
    let mut store = store_at(RULES_VERSION_V13);
    let v = Address([0x71; 32]);
    let mut st = pqc_types::staking::ValidatorStaking::default();
    st.delegations.insert(ALICE.0, 1_000_000);
    st.push_unbonding(pqc_types::staking::PendingUndelegation {
        delegator: BOB.0,
        amount: 1_000_000,
        start_height: START - 10,
        release_height: START + 10,
    });
    st.push_unbonding(pqc_types::staking::PendingUndelegation {
        delegator: BOB.0,
        amount: 2_000_000,
        start_height: START,
        release_height: START + 20,
    });
    store.set_validator_staking(&v, st);
    let vote = |hash: u8| EquivocationVote {
        height: START,
        round: 0,
        step: 0x01,
        block_hash: [hash; 32],
        signature: vec![0xAA; 16],
    };
    let payload = encode_equivocation_evidence(&EquivocationEvidence {
        validator_address: v.0,
        height: START,
        vote_a: vote(0xA1),
        vote_b: vote(0xB2),
    });
    apply_submit_equivocation_evidence(&mut store, &BOB, &payload, START + 1, &StubVerifier)
        .unwrap();
    let st = store.validator_staking(&v).unwrap();
    // 5 %: the bonded delegation and the undelegation started at the
    // evidence height lose it; the one started before does not.
    assert_eq!(st.delegations[&ALICE.0], 950_000);
    let amounts: Vec<u128> = st.unbonding.iter().map(|e| e.amount).collect();
    assert_eq!(amounts, vec![1_000_000, 1_900_000]);
    assert_eq!(store.get_validator(&v).unwrap().self_bond, 950_000);
}
