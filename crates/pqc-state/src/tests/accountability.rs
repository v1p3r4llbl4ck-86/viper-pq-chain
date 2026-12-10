// SPDX-License-Identifier: BUSL-1.1
//! Rules version 7, validator accountability (ADR-090, TASK-253): the
//! weaknesses W-1..W-5 of SPEC-ACCOUNTABILITY-001 §8, each shown as it is
//! up to version 6 (kept) and as it is from version 7.

use super::*;
use crate::apply::classical_key::apply_validator_register_classical_key;
use crate::apply::consensus_rotate::apply_consensus_key_rotate;
use crate::apply::slashing::apply_submit_equivocation_evidence;
use crate::error::ApplyError;
use crate::store::StateCategory;
use pqc_types::{
    slashing::{
        encode_equivocation_evidence, EquivocationEvidence, EquivocationVote,
        CORRELATION_WINDOW_BLOCKS_V7, EVIDENCE_VALIDITY_WINDOW_BLOCKS_V7,
    },
    RegisterClassicalKeyPayload, ValidatorClassicalKey, RULES_VERSION_V6, RULES_VERSION_V7,
    VALIDATOR_UNBONDING_PERIOD_V7,
};

/// The protocol address slashed amounts are credited to (address.md §4.2).
const PROTOCOL: Address = Address([0x01; 32]);
const BOND: u128 = 1_000_000;
const SUBMITTER: Address = Address([0x5E; 32]);
const MIN_BOND: u128 = pqc_types::VALIDATOR_MIN_SELF_BOND;

/// A state at `height` under `rules_version`. Under version 6 or later the
/// first composite height is `height + 1`, so evidence of heights up to
/// `height` is of ML-DSA votes and the stub verifier accepts it.
fn store_at(rules_version: u16, height: u64) -> StateStore {
    let mut store = StateStore::new();
    store.set_block_height_for_test(height);
    store.set_rules_version(rules_version);
    store
}

fn validator(store: &mut StateStore, operator: &Address, key: u8, status: ValidatorStatus) {
    store.insert_validator(ValidatorRecord {
        operator: operator.clone(),
        node_id: format!("node-{key}"),
        consensus_alg_id: AlgId::MlDsa65,
        consensus_pk: vec![key; 1_952],
        self_bond: BOND,
        status,
        registered_height: 0,
        tombstoned: false,
    });
    // A classical key, so that evidence of composite heights has a key.
    let mut classical_pk = vec![key; 97];
    classical_pk[0] = 0x04;
    store.insert_classical_key(ValidatorClassicalKey {
        operator: operator.0,
        composite_alg_id: AlgId::MlDsa65EcdsaP384,
        classical_pk,
        registered_at_height: 0,
        retired: Vec::new(),
    });
    if store.get_account(operator).is_none() {
        store.insert_account(Account {
            address: operator.clone(),
            balance: 0,
            nonce: 0,
            keys: KeySet::default(),
            policy_version: 0,
            policy_hash: None,
            verifier_template_id: pqc_types::account::VERIFIER_TEMPLATE_ID_EOA,
            auth_data: Vec::new(),
        });
    }
}

fn evidence(operator: &Address, height: u64) -> Vec<u8> {
    let vote = |hash: u8| EquivocationVote {
        height,
        round: 0,
        step: 0x01,
        block_hash: [hash; 32],
        signature: vec![0xAA; 16],
    };
    encode_equivocation_evidence(&EquivocationEvidence {
        validator_address: operator.0,
        height,
        vote_a: vote(0xA1),
        vote_b: vote(0xB2),
    })
}

fn submit(
    store: &mut StateStore,
    operator: &Address,
    height: u64,
    at: u64,
) -> Result<(), ApplyError> {
    apply_submit_equivocation_evidence(
        store,
        &SUBMITTER,
        &evidence(operator, height),
        at,
        &StubVerifier,
    )
}

fn balance(store: &StateStore, address: &Address) -> u128 {
    store.get_account(address).map_or(0, |a| a.balance)
}

/// Release what is due at the end of block `height`, crediting operators
/// as the engine does.
fn end_of_block(store: &mut StateStore, height: u64) {
    for (operator, bond) in store.process_validator_unbonding_expirations(height) {
        if let Some(account) = store.get_account_mut(&operator) {
            account.balance = account.balance.saturating_add(bond);
        }
        store.commit_account_mutation(&operator);
    }
}

fn exit(store: &mut StateStore, operator: &Address) -> Result<(), ApplyError> {
    apply_validator_exit(store, &validator_exit_tx(operator.clone(), 0))
}

fn leaves_of(store: &StateStore, category: StateCategory) -> usize {
    store
        .state_category_witness(category)
        .leaves
        .iter()
        .filter(|l| l.category == category as u8)
        .count()
}

// ── W-1: evidence after exit ─────────────────────────────────────────────

/// Up to version 6 (kept as it is): unbonding lasts 120 blocks, the paid
/// bond stays in the record, and evidence against the Exited validator
/// credits the protocol address with an amount taken from no account.
#[test]
fn w1_up_to_version_6_evidence_after_exit_credits_an_amount_no_one_paid() {
    let a = Address([0xA1; 32]);
    let mut store = store_at(RULES_VERSION_V6, 1_000);
    validator(&mut store, &a, 0xA1, ValidatorStatus::Active);
    validator(
        &mut store,
        &Address([0xA2; 32]),
        0xA2,
        ValidatorStatus::Active,
    );
    exit(&mut store, &a).unwrap();

    end_of_block(&mut store, 1_000 + 119);
    assert!(matches!(
        store.get_validator(&a).unwrap().status,
        ValidatorStatus::Unbonding { .. }
    ));
    end_of_block(&mut store, 1_000 + 120);
    let record = store.get_validator(&a).unwrap();
    assert_eq!(record.status, ValidatorStatus::Exited);
    assert_eq!(
        record.self_bond, BOND,
        "version 6 leaves the paid bond in the record"
    );
    assert_eq!(balance(&store, &a), BOND);

    // A double vote of height 1 000 proven 10 000 blocks later.
    submit(&mut store, &a, 1_000, 11_000).unwrap();
    assert_eq!(
        balance(&store, &PROTOCOL),
        BOND / 20,
        "5 % of a bond no longer held"
    );
    assert_eq!(balance(&store, &a), BOND, "the offender keeps all of it");
}

/// From version 7: unbonding lasts the evidence window, the bond is
/// slashable throughout, and the last height a vote of the bonded
/// validator can be proven at comes before the release.
#[test]
fn w1_from_version_7_the_bond_is_held_for_as_long_as_evidence_can_come() {
    assert_eq!(VALIDATOR_UNBONDING_PERIOD_V7, 201_600);
    assert_eq!(EVIDENCE_VALIDITY_WINDOW_BLOCKS_V7, 201_600);

    let a = Address([0xA1; 32]);
    let mut store = store_at(RULES_VERSION_V7, 1_000);
    validator(&mut store, &a, 0xA1, ValidatorStatus::Active);
    validator(
        &mut store,
        &Address([0xA2; 32]),
        0xA2,
        ValidatorStatus::Active,
    );
    exit(&mut store, &a).unwrap();

    // 120 blocks no longer release anything.
    end_of_block(&mut store, 1_000 + 120);
    assert!(matches!(
        store.get_validator(&a).unwrap().status,
        ValidatorStatus::Unbonding {
            start_height: 1_000
        }
    ));

    // The exit was applied to state height 1 000, so it is in block
    // 1 001, the last height the validator voted at in the set. Evidence
    // of that vote is judged against the state height of the block that
    // includes it: valid up to state height 1 001 + window, which is
    // block 1 002 + window, the block at whose end the bond is released.
    // Its transactions come first and find the bond.
    let release = 1_000 + VALIDATOR_UNBONDING_PERIOD_V7 + 2;
    assert_eq!(
        pqc_types::unbonding_release_height(RULES_VERSION_V7, 1_000),
        release
    );
    end_of_block(&mut store, release - 1);
    assert!(matches!(
        store.get_validator(&a).unwrap().status,
        ValidatorStatus::Unbonding { .. }
    ));
    let last_state_height = 1_001 + EVIDENCE_VALIDITY_WINDOW_BLOCKS_V7;
    assert_eq!(last_state_height + 1, release);
    assert_eq!(
        submit(&mut store, &a, 1_001, last_state_height + 1),
        Err(ApplyError::EvidenceExpired)
    );
    submit(&mut store, &a, 1_001, last_state_height).unwrap();
    end_of_block(&mut store, release);

    let record = store.get_validator(&a).unwrap();
    assert_eq!(
        record.status,
        ValidatorStatus::Jailed,
        "a slash stops the release"
    );
    assert!(record.tombstoned);
    assert_eq!(record.self_bond, BOND - BOND / 20);
    assert_eq!(balance(&store, &PROTOCOL), BOND / 20);
    assert_eq!(balance(&store, &a), 0, "nothing paid out");
}

/// The exact scenario of W-1 under version 7: the validator exits, the
/// bond is paid out (and leaves the record), then evidence of a vote it
/// signed afterwards arrives. The slash is zero and recorded as zero, no
/// amount is credited, the tombstone applies.
#[test]
fn w1_from_version_7_evidence_after_the_release_slashes_nothing_and_tombstones() {
    let a = Address([0xA1; 32]);
    let mut store = store_at(RULES_VERSION_V7, 1_000);
    validator(&mut store, &a, 0xA1, ValidatorStatus::Active);
    validator(
        &mut store,
        &Address([0xA2; 32]),
        0xA2,
        ValidatorStatus::Active,
    );
    exit(&mut store, &a).unwrap();
    let released_at = 1_000 + VALIDATOR_UNBONDING_PERIOD_V7 + 2;
    end_of_block(&mut store, released_at - 1);
    assert_eq!(balance(&store, &a), 0);
    end_of_block(&mut store, released_at);
    let record = store.get_validator(&a).unwrap();
    assert_eq!(record.status, ValidatorStatus::Exited);
    assert_eq!(record.self_bond, 0, "the paid bond leaves the record");
    assert_eq!(balance(&store, &a), BOND);

    // A double vote it signed after leaving, proven within its window.
    let ledger_before = store.recent_slashes_snapshot().len();
    submit(&mut store, &a, released_at - 5, released_at + 10).unwrap();
    let record = store.get_validator(&a).unwrap();
    assert!(record.tombstoned);
    assert_eq!(record.status, ValidatorStatus::Jailed);
    assert_eq!(record.self_bond, 0);
    assert_eq!(
        balance(&store, &PROTOCOL),
        0,
        "nothing credited from nothing"
    );
    assert_eq!(
        balance(&store, &a),
        BOND,
        "a released bond is not taken back"
    );
    let ledger = store.recent_slashes_snapshot();
    assert_eq!(ledger.len(), ledger_before + 1);
    assert_eq!(
        ledger.last().unwrap().slashed_stake,
        0,
        "the slash is recorded as zero"
    );
}

/// A validator that exited under version 6 keeps its paid bond in the
/// record; evidence that reaches it under version 7 takes nothing either.
#[test]
fn w1_from_version_7_a_record_released_under_version_6_holds_nothing() {
    let a = Address([0xA1; 32]);
    let mut store = store_at(RULES_VERSION_V6, 1_000);
    validator(&mut store, &a, 0xA1, ValidatorStatus::Active);
    validator(
        &mut store,
        &Address([0xA2; 32]),
        0xA2,
        ValidatorStatus::Active,
    );
    exit(&mut store, &a).unwrap();
    end_of_block(&mut store, 1_120);
    assert_eq!(store.get_validator(&a).unwrap().self_bond, BOND);

    store.set_rules_version(RULES_VERSION_V7);
    submit(&mut store, &a, 1_000, 2_000).unwrap();
    assert_eq!(balance(&store, &PROTOCOL), 0);
    assert!(store.get_validator(&a).unwrap().tombstoned);
}

// ── W-2: evidence under a rotated consensus key ──────────────────────────

/// From version 7 a rotation keeps the replaced key with its heights, and
/// evidence is checked against the key of its height: under the composite
/// rule, the composite of the consensus key and of the classical key of
/// that height. Up to version 6 nothing is kept.
#[test]
fn w2_the_key_of_the_evidence_height_is_the_one_checked() {
    let a = Address([0xA1; 32]);
    let old_pk = vec![0x11; 1_952];
    let new_pk = vec![0x22; 1_952];
    let rotate = |store: &mut StateStore, at: u64| {
        store.insert_consensus_key_rotation(pqc_types::consensus_rotation::ConsensusKeyRotation {
            operator: a.clone(),
            new_alg_id: AlgId::MlDsa65,
            new_pk_bytes: new_pk.clone(),
            rotation_start_height: at,
            recorded_at_height: 0,
        });
        store.activate_pending_consensus_key_rotations(at);
    };

    // Version 6: the old key is gone.
    let mut v6 = store_at(RULES_VERSION_V6, 500);
    validator(&mut v6, &a, 0x11, ValidatorStatus::Active);
    rotate(&mut v6, 600);
    assert!(v6.consensus_key_history(&a).is_none());
    assert_eq!(leaves_of(&v6, StateCategory::ConsensusKeyHistory), 0);

    // Version 7, ML-DSA heights (the first composite height is 2 001).
    let mut v7 = store_at(RULES_VERSION_V7, 2_000);
    validator(&mut v7, &a, 0x11, ValidatorStatus::Active);
    v7.get_validator_mut(&a).unwrap().registered_height = 100;
    rotate(&mut v7, 600);
    let history = v7
        .consensus_key_history(&a)
        .expect("history from version 7");
    assert_eq!(history.current_since, 601);
    assert_eq!(history.retired.len(), 1);
    assert_eq!(
        (
            history.retired[0].valid_from,
            history.retired[0].valid_until
        ),
        (100, 600)
    );
    assert_eq!(leaves_of(&v7, StateCategory::ConsensusKeyHistory), 1);
    let key_at = |s: &StateStore, h: u64| s.evidence_keys_at(&a, h)[0].bytes.clone();
    assert_eq!(
        key_at(&v7, 600),
        old_pk,
        "the votes up to the rotation block"
    );
    assert_eq!(key_at(&v7, 601), new_pk, "the votes after it");
    assert_eq!(key_at(&v7, 2_000), new_pk);

    // Version 7 at composite heights: both halves follow the height.
    let classical = |b: u8| {
        let mut pk = vec![b; 97];
        pk[0] = 0x04;
        pk
    };
    v7.insert_classical_key(ValidatorClassicalKey {
        operator: a.0,
        composite_alg_id: AlgId::MlDsa65EcdsaP384,
        classical_pk: classical(0xC2),
        registered_at_height: 2_499,
        // Replaced by the registration applied at state height 2 499, so
        // it signed the votes up to height 2 500.
        retired: vec![(classical(0xC1), 2_499)],
    });
    rotate(&mut v7, 3_000);
    let composite =
        |m: &[u8], c: &[u8]| pqc_crypto::composite::composite_public_key_join(m, c).unwrap();
    assert_eq!(key_at(&v7, 2_500), composite(&new_pk, &classical(0xC1)));
    assert_eq!(key_at(&v7, 2_501), composite(&new_pk, &classical(0xC2)));
    assert_eq!(key_at(&v7, 3_000), composite(&new_pk, &classical(0xC2)));
    let newest = v7.get_validator(&a).unwrap().consensus_pk.clone();
    assert_eq!(key_at(&v7, 3_001), composite(&newest, &classical(0xC2)));
    assert_eq!(v7.consensus_key_history(&a).unwrap().retired.len(), 2);

    // A retired key ages out once no evidence can reach it.
    rotate(&mut v7, 600 + EVIDENCE_VALIDITY_WINDOW_BLOCKS_V7 + 1);
    let retired = &v7.consensus_key_history(&a).unwrap().retired;
    assert_eq!(retired.len(), 2, "the key of 100..=600 is gone");
    assert_eq!(retired[0].valid_from, 601);
}

/// The double vote under the old key after a rotation, with real ML-DSA
/// signatures: provable from version 7, not up to version 6.
#[cfg(feature = "pq-verifier")]
#[test]
fn w2_a_double_vote_under_the_old_key_after_a_rotation_is_provable() {
    use pqc_crypto::sign::{ml_dsa_public_key_from_seed, ml_dsa_sign_with_seed};
    const OLD: [u8; 32] = [0x31; 32];
    const NEW: [u8; 32] = [0x32; 32];
    let a = Address([0xA1; 32]);

    let setup = |rules_version: u16| {
        let mut store = store_at(rules_version, 50_000);
        validator(&mut store, &a, 0, ValidatorStatus::Active);
        store.get_validator_mut(&a).unwrap().consensus_pk =
            ml_dsa_public_key_from_seed(AlgId::MlDsa65, &OLD).unwrap();
        store.commit_validator_mutation(&a);
        store.insert_consensus_key_rotation(pqc_types::consensus_rotation::ConsensusKeyRotation {
            operator: a.clone(),
            new_alg_id: AlgId::MlDsa65,
            new_pk_bytes: ml_dsa_public_key_from_seed(AlgId::MlDsa65, &NEW).unwrap(),
            rotation_start_height: 40_000,
            recorded_at_height: 0,
        });
        store.activate_pending_consensus_key_rotations(40_000);
        store
    };
    let signed = |store: &StateStore, seed: &[u8; 32], height: u64| {
        let vote = |hash: u8| {
            let mut vote = EquivocationVote {
                height,
                round: 0,
                step: 0x02,
                block_hash: [hash; 32],
                signature: Vec::new(),
            };
            let preimage =
                crate::apply::slashing::compute_vote_preimage(&store.fork_digest(), &vote);
            vote.signature = ml_dsa_sign_with_seed(AlgId::MlDsa65, seed, &preimage).unwrap();
            vote
        };
        encode_equivocation_evidence(&EquivocationEvidence {
            validator_address: a.0,
            height,
            vote_a: vote(0xA1),
            vote_b: vote(0xB2),
        })
    };
    let verifier = pqc_crypto::PqVerifier;

    // Up to version 6 the old key is forgotten: the double vote is lost.
    let mut v6 = setup(RULES_VERSION_V6);
    let payload = signed(&v6, &OLD, 39_000);
    assert_eq!(
        apply_submit_equivocation_evidence(&mut v6, &SUBMITTER, &payload, 50_000, &verifier),
        Err(ApplyError::InvalidSignature)
    );

    // From version 7 it is proven against the key of its height.
    let mut v7 = setup(RULES_VERSION_V7);
    let payload = signed(&v7, &OLD, 39_000);
    apply_submit_equivocation_evidence(&mut v7.clone(), &SUBMITTER, &payload, 50_000, &verifier)
        .expect("the old key signed the votes of height 39 000");
    // The old key does not prove votes of a height after the rotation,
    // and the new key does not prove votes of a height before it.
    for (seed, height) in [(&OLD, 40_001), (&NEW, 39_000)] {
        let payload = signed(&v7, seed, height);
        assert_eq!(
            apply_submit_equivocation_evidence(&mut v7, &SUBMITTER, &payload, 50_000, &verifier),
            Err(ApplyError::InvalidSignature)
        );
    }
    let payload = signed(&v7, &NEW, 40_001);
    apply_submit_equivocation_evidence(&mut v7, &SUBMITTER, &payload, 50_000, &verifier)
        .expect("the new key signed the votes after the rotation");
}

// ── W-3: the registry fraction ───────────────────────────────────────────

fn set_registry_fraction(store: &mut StateStore, bps: u16) {
    let mut entry = store
        .slashing_verifier_entry(crate::store::SLASHING_EVIDENCE_TYPE_EQUIVOCATION)
        .unwrap()
        .clone();
    entry.slash_fraction_bps = bps;
    store.insert_slashing_verifier_entry(entry);
}

#[test]
fn w3_from_version_7_the_registry_entry_is_the_fraction_applied() {
    let a = Address([0xA1; 32]);
    for (rules_version, bps, expected) in [
        (RULES_VERSION_V6, 500, BOND / 20),
        (RULES_VERSION_V6, 1_000, BOND / 20),
        (RULES_VERSION_V7, 500, BOND / 20),
        (RULES_VERSION_V7, 1_000, BOND / 10),
        (RULES_VERSION_V7, 0, 0),
    ] {
        let mut store = store_at(rules_version, 1_000);
        validator(&mut store, &a, 0xA1, ValidatorStatus::Active);
        set_registry_fraction(&mut store, bps);
        submit(&mut store, &a, 900, 1_000).unwrap();
        assert_eq!(
            balance(&store, &PROTOCOL),
            expected,
            "version {rules_version}, registry {bps} bps"
        );
        assert_eq!(store.get_validator(&a).unwrap().self_bond, BOND - expected);
    }
}

// ── W-4: the tombstone binds the keys ────────────────────────────────────

fn classical_registration(
    store: &mut StateStore,
    operator: &Address,
    pk: Vec<u8>,
) -> Result<(), ApplyError> {
    let payload = RegisterClassicalKeyPayload {
        composite_alg_id: AlgId::MlDsa65EcdsaP384.as_u16(),
        classical_pk: pk,
        proof: vec![0u8; 3_405],
    }
    .encode();
    let mut tx = validator_exit_tx(operator.clone(), 0);
    tx.msg_type = MsgType::ValidatorRegisterClassicalKey;
    tx.payload = payload;
    apply_validator_register_classical_key(store, &tx, &StubVerifier)
}

#[test]
fn w4_from_version_7_a_slashed_key_is_refused_from_any_address() {
    let a = Address([0xA1; 32]);
    let b = Address([0xB1; 32]);
    let c = Address([0xC1; 32]);
    let slashed_pk = vec![0xA1; 1_952];
    let mut slashed_classical = vec![0xA7; 97];
    slashed_classical[0] = 0x04;

    let setup = |rules_version: u16| {
        let mut store = store_at(rules_version, 1_000);
        validator(&mut store, &a, 0xA1, ValidatorStatus::Active);
        validator(&mut store, &c, 0xC1, ValidatorStatus::Active);
        store.insert_classical_key(ValidatorClassicalKey {
            operator: a.0,
            composite_alg_id: AlgId::MlDsa65EcdsaP384,
            classical_pk: slashed_classical.clone(),
            registered_at_height: 0,
            retired: Vec::new(),
        });
        submit(&mut store, &a, 900, 1_000).unwrap();
        store.insert_account(Account {
            address: b.clone(),
            balance: 10 * MIN_BOND,
            nonce: 0,
            keys: KeySet::default(),
            policy_version: 0,
            policy_hash: None,
            verifier_template_id: pqc_types::account::VERIFIER_TEMPLATE_ID_EOA,
            auth_data: Vec::new(),
        });
        store
    };
    let register = |store: &mut StateStore, pk: Vec<u8>| {
        apply_validator_register(
            store,
            &validator_register_tx(b.clone(), 0, "b", pk, MIN_BOND),
        )
    };

    // Up to version 6 the key of the slashed validator registers again.
    let mut v6 = setup(RULES_VERSION_V6);
    register(&mut v6, slashed_pk.clone()).expect("version 6 binds the address only");
    assert_eq!(leaves_of(&v6, StateCategory::TombstonedKey), 0);

    // From version 7 it does not, from any address, in any way.
    let mut v7 = setup(RULES_VERSION_V7);
    assert_eq!(
        leaves_of(&v7, StateCategory::TombstonedKey),
        2,
        "ML-DSA and classical"
    );
    assert_eq!(
        register(&mut v7, slashed_pk.clone()),
        Err(ApplyError::ConsensusKeyTombstoned)
    );
    let mut rotate = validator_exit_tx(c.clone(), 0);
    rotate.msg_type = MsgType::ConsensusKeyRotate;
    rotate.payload = {
        let map = Value::Map(vec![
            (
                Value::Integer(1.into()),
                Value::Integer(AlgId::MlDsa65.as_u16().into()),
            ),
            (Value::Integer(2.into()), Value::Bytes(slashed_pk.clone())),
            (Value::Integer(3.into()), Value::Integer(5_000u64.into())),
        ]);
        let mut out = Vec::new();
        ciborium::ser::into_writer(&map, &mut out).unwrap();
        out
    };
    assert_eq!(
        apply_consensus_key_rotate(&mut v7, &rotate),
        Err(ApplyError::ConsensusKeyTombstoned)
    );
    assert_eq!(
        classical_registration(&mut v7, &c, slashed_classical.clone()),
        Err(ApplyError::ClassicalKeyTombstoned)
    );
    // Another key is fine.
    register(&mut v7, vec![0xB1; 1_952]).expect("an unslashed key");

    // A key tombstoned under version 6 is refused once version 7 is in
    // force, though no digest was recorded for it.
    let mut crossing = setup(RULES_VERSION_V6);
    crossing.set_rules_version(RULES_VERSION_V7);
    assert_eq!(leaves_of(&crossing, StateCategory::TombstonedKey), 0);
    assert_eq!(
        register(&mut crossing, slashed_pk),
        Err(ApplyError::ConsensusKeyTombstoned)
    );
    assert_eq!(
        classical_registration(&mut crossing, &c, slashed_classical),
        Err(ApplyError::ClassicalKeyTombstoned)
    );
}

// ── W-5: what is left of the bond ────────────────────────────────────────

#[test]
fn w5_from_version_7_a_slashed_validator_unbonds_the_rest_and_never_validates_again() {
    let a = Address([0xA1; 32]);
    let rest = BOND - BOND / 20;

    // Up to version 6 the rest is locked: a Jailed validator cannot exit.
    let mut v6 = store_at(RULES_VERSION_V6, 1_000);
    validator(&mut v6, &a, 0xA1, ValidatorStatus::Active);
    validator(&mut v6, &Address([0xA2; 32]), 0xA2, ValidatorStatus::Active);
    submit(&mut v6, &a, 900, 1_000).unwrap();
    assert_eq!(exit(&mut v6, &a), Err(ApplyError::ValidatorNotActive));

    // From version 7 it unbonds and is paid after the unbonding period.
    let mut v7 = store_at(RULES_VERSION_V7, 1_000);
    validator(&mut v7, &a, 0xA1, ValidatorStatus::Active);
    // Alone in the set: the exit of a Jailed validator empties nothing.
    submit(&mut v7, &a, 900, 1_000).unwrap();
    assert_eq!(v7.active_validator_count(), 0);
    exit(&mut v7, &a).expect("a slashed validator unbonds what is left");
    end_of_block(&mut v7, 1_000 + VALIDATOR_UNBONDING_PERIOD_V7 + 1);
    assert_eq!(balance(&v7, &a), 0);
    end_of_block(&mut v7, 1_000 + VALIDATOR_UNBONDING_PERIOD_V7 + 2);
    assert_eq!(balance(&v7, &a), rest);
    let record = v7.get_validator(&a).unwrap();
    assert_eq!(record.status, ValidatorStatus::Exited);
    assert_eq!(record.self_bond, 0);
    assert!(record.tombstoned, "the tombstone stays");

    // It never validates again: no unjail, no registration at its address
    // (which would clear the tombstone), and its key from no other one.
    assert_eq!(
        apply_validator_unjail(&mut v7, &validator_unjail_tx(a.clone(), 0)),
        Err(ApplyError::AlreadyTombstoned)
    );
    v7.get_account_mut(&a).unwrap().balance = 10 * MIN_BOND;
    v7.commit_account_mutation(&a);
    assert_eq!(
        apply_validator_register(
            &mut v7,
            &validator_register_tx(a.clone(), 0, "again", vec![0xEE; 1_952], MIN_BOND)
        ),
        Err(ApplyError::AlreadyTombstoned)
    );
    assert!(v7.key_tombstoned(&[0xA1; 1_952]));
}

/// An Exited validator that was never slashed registers again under
/// version 7 as before, and starts a new key history.
#[test]
fn from_version_7_an_exited_validator_registers_again_with_a_new_history() {
    let a = Address([0xA1; 32]);
    let mut store = store_at(RULES_VERSION_V7, 1_000);
    validator(&mut store, &a, 0xA1, ValidatorStatus::Exited);
    store.insert_consensus_key_rotation(pqc_types::consensus_rotation::ConsensusKeyRotation {
        operator: a.clone(),
        new_alg_id: AlgId::MlDsa65,
        new_pk_bytes: vec![0xA2; 1_952],
        rotation_start_height: 900,
        recorded_at_height: 0,
    });
    store.activate_pending_consensus_key_rotations(900);
    assert!(store.consensus_key_history(&a).is_some());
    store.get_account_mut(&a).unwrap().balance = 10 * MIN_BOND;
    store.commit_account_mutation(&a);
    apply_validator_register(
        &mut store,
        &validator_register_tx(a.clone(), 0, "again", vec![0xA3; 1_952], MIN_BOND),
    )
    .expect("not tombstoned");
    assert!(store.consensus_key_history(&a).is_none());
}

// ── Correlation window ───────────────────────────────────────────────────

#[test]
fn from_version_7_the_correlation_window_is_the_evidence_window() {
    assert_eq!(
        CORRELATION_WINDOW_BLOCKS_V7,
        EVIDENCE_VALIDITY_WINDOW_BLOCKS_V7
    );
    let first = Address([0xA1; 32]);
    let second = Address([0xA2; 32]);
    let others = [0xB1u8, 0xB2, 0xB3];
    for (gap, correlated) in [
        (CORRELATION_WINDOW_BLOCKS_V7, true),
        (CORRELATION_WINDOW_BLOCKS_V7 + 1, false),
    ] {
        let start = 10_000;
        let mut store = store_at(RULES_VERSION_V7, start + gap);
        for (i, op) in [&first, &second].into_iter().enumerate() {
            validator(&mut store, op, 0xA1 + i as u8, ValidatorStatus::Active);
        }
        for b in others {
            validator(&mut store, &Address([b; 32]), b, ValidatorStatus::Active);
        }
        submit(&mut store, &first, start, start).unwrap();
        submit(&mut store, &second, start + gap - 1, start + gap).unwrap();
        let taken = BOND - store.get_validator(&second).unwrap().self_bond;
        assert_eq!(taken > BOND / 20, correlated, "gap {gap}");
    }
}

// ── Nothing of this below version 7 ──────────────────────────────────────

/// Up to version 6 the two new state categories stay empty whatever
/// happens, so the state root is what it was.
#[test]
fn up_to_version_6_the_new_categories_stay_empty() {
    let a = Address([0xA1; 32]);
    let mut store = store_at(RULES_VERSION_V6, 1_000);
    validator(&mut store, &a, 0xA1, ValidatorStatus::Active);
    validator(
        &mut store,
        &Address([0xA2; 32]),
        0xA2,
        ValidatorStatus::Active,
    );
    store.insert_consensus_key_rotation(pqc_types::consensus_rotation::ConsensusKeyRotation {
        operator: a.clone(),
        new_alg_id: AlgId::MlDsa65,
        new_pk_bytes: vec![0xA9; 1_952],
        rotation_start_height: 1_000,
        recorded_at_height: 0,
    });
    store.activate_pending_consensus_key_rotations(1_000);
    submit(&mut store, &a, 900, 1_000).unwrap();
    assert_eq!(leaves_of(&store, StateCategory::ConsensusKeyHistory), 0);
    assert_eq!(leaves_of(&store, StateCategory::TombstonedKey), 0);
    assert!(store.tombstoned_keys_in_order().is_empty());
}
