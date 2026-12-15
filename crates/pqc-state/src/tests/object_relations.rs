// SPDX-License-Identifier: BUSL-1.1
//! Rules version 9: versions of an object and links between objects
//! (ADR-096 part 2, `specs/imprint.md`). The signatures are checked before a
//! transaction is executed (`tests/attestation_lt.rs`); what is exercised
//! here is the state transition.

use super::*;
use crate::error::ApplyError;
use crate::gas_schedule::{scheduled_gas_for_tx, GAS_ATTESTATION_CREATE_LT};
use pqc_types::{
    attestation::{AttestationId, AttestationStatus, FingerprintAlg},
    attestation_lt::AttestationCreateLtPayload,
    RULES_VERSION_V8, RULES_VERSION_V9,
};

const ALICE: Address = Address([0xA1; 32]);
const BOB: Address = Address([0xB0; 32]);

fn store(rules_version: u16) -> StateStore {
    let mut store = StateStore::new();
    store.set_rules_version(rules_version);
    for who in [ALICE, BOB] {
        let mut account = creator_account(who, 0);
        account.balance = 1_000_000_000;
        store.insert_account(account);
    }
    store
}

fn payload(tag: u8) -> AttestationCreateLtPayload {
    AttestationCreateLtPayload {
        subject: [0x01; 32],
        attestation_type: 0x0002,
        fingerprint_alg: FingerprintAlg::Sha3_384,
        fingerprint: vec![tag; 48],
        schema_id: [0x03; 32],
        metadata_hash: None,
        expires_at_height: None,
        cosig_alg_id: AlgId::SlhDsaShake192s,
        cosig_key_version: 2,
        cosignature: vec![0xC0; 64],
        previous: None,
        links: Vec::new(),
    }
}

fn tx_of(
    store: &StateStore,
    sender: &Address,
    payload: &AttestationCreateLtPayload,
) -> Transaction {
    Transaction {
        tx_version: 1,
        chain_id: CHAIN_ID.to_vec(),
        msg_type: MsgType::AttestationCreateLt,
        sender: sender.clone(),
        nonce: store.get_account(sender).expect("account").nonce,
        fee: 100_000_000,
        fee_tip: 0,
        gas_limit: 50,
        payload: payload.encode(),
        sig_alg_id: AlgId::MlDsa65,
        sig_key_version: 1,
        signature: vec![0u8; 3_309],
    }
}

fn id_of(tx: &Transaction) -> AttestationId {
    AttestationId(compute_tx_hash(&encode_tx(tx).unwrap()))
}

/// Execute an attestation of `sender`; its id, or why it was refused.
fn attest(
    store: &mut StateStore,
    sender: &Address,
    payload: &AttestationCreateLtPayload,
) -> Result<AttestationId, ApplyError> {
    let tx = tx_of(store, sender, payload);
    apply_tx(store, &tx, exec_ctx(&tx)).map(|_| id_of(&tx))
}

fn revoke(store: &mut StateStore, sender: &Address, id: &AttestationId) {
    let tx = Transaction {
        msg_type: MsgType::AttestationRevoke,
        payload: attestation_revoke_payload(id, None),
        gas_limit: 100_000,
        ..tx_of(store, sender, &payload(0))
    };
    apply_tx(store, &tx, exec_ctx(&tx)).expect("revoke");
}

#[test]
fn before_version_9_previous_and_links_are_not_executed() {
    let mut store = store(RULES_VERSION_V8);
    let first = attest(&mut store, &ALICE, &payload(1)).expect("a plain attestation");
    let root = store.state_root();

    for with in [
        AttestationCreateLtPayload {
            previous: Some(first.0),
            ..payload(2)
        },
        AttestationCreateLtPayload {
            links: vec![(1, first.0)],
            ..payload(2)
        },
    ] {
        assert_eq!(
            attest(&mut store, &ALICE, &with),
            Err(ApplyError::ObjectRelationsNotActive)
        );
        // Not included as "out of gas" either: it is refused before the gas.
        let mut tx = tx_of(&store, &ALICE, &with);
        tx.gas_limit = 1;
        assert_eq!(
            apply_tx(&mut store, &tx, exec_ctx(&tx)).map(|r| r.status),
            Err(ApplyError::ObjectRelationsNotActive)
        );
    }
    assert_eq!(
        store.state_root(),
        root,
        "a refused transaction changes nothing"
    );
}

#[test]
fn the_versions_of_an_object_are_one_line() {
    let mut store = store(RULES_VERSION_V9);
    let v1 = attest(&mut store, &ALICE, &payload(1)).expect("v1");
    let leaf_alone = store.state_root();
    let next = |previous: &AttestationId, tag: u8| AttestationCreateLtPayload {
        previous: Some(previous.0),
        ..payload(tag)
    };

    let v2 = attest(&mut store, &ALICE, &next(&v1, 2)).expect("v2");
    assert_ne!(store.state_root(), leaf_alone);
    let first = store.get_attestation(&v1).unwrap().clone();
    assert_eq!(first.relations.successor, Some(v2));
    assert!(first.relations.version.is_none());
    assert_eq!(first.version_number(), 1);
    let second = store.get_attestation(&v2).unwrap().clone();
    let version = second
        .relations
        .version
        .clone()
        .expect("a version after the first");
    assert_eq!(
        (version.origin, version.version, version.previous),
        (v1, 2, v1)
    );
    assert_eq!(second.origin(), &v1);

    // A second successor of the first version is refused: no branches.
    assert_eq!(
        attest(&mut store, &ALICE, &next(&v1, 3)),
        Err(ApplyError::PreviousHasSuccessor)
    );
    let v3 = attest(&mut store, &ALICE, &next(&v2, 3)).expect("v3");
    let third = store.get_attestation(&v3).unwrap();
    let version = third.relations.version.as_ref().unwrap();
    assert_eq!(
        (version.origin, version.version, version.previous),
        (v1, 3, v2)
    );
    assert_eq!(
        store.get_attestation(&v2).unwrap().relations.successor,
        Some(v3)
    );

    // Revoking the head ends the object: nothing can follow it.
    revoke(&mut store, &ALICE, &v3);
    assert_eq!(
        store.get_attestation(&v3).unwrap().status,
        AttestationStatus::Revoked
    );
    assert_eq!(
        attest(&mut store, &ALICE, &next(&v3, 4)),
        Err(ApplyError::PreviousNotActive)
    );
    // Revoking keeps the line: the record still names its place.
    assert!(store
        .get_attestation(&v3)
        .unwrap()
        .relations
        .version
        .is_some());
}

#[test]
fn a_previous_version_must_be_ones_own_long_lived_and_active() {
    let mut store = store(RULES_VERSION_V9);
    let mine = attest(&mut store, &ALICE, &payload(1)).expect("alice");
    let next = |previous: [u8; 32]| AttestationCreateLtPayload {
        previous: Some(previous),
        ..payload(9)
    };

    assert_eq!(
        attest(&mut store, &ALICE, &next([0xEE; 32])),
        Err(ApplyError::PreviousNotFound)
    );
    assert_eq!(
        attest(&mut store, &BOB, &next(mine.0)),
        Err(ApplyError::PreviousOtherAttester)
    );

    // An attestation that expires: it can be followed until it does.
    let anchor = store.block_height() + 1;
    let short_lived = attest(
        &mut store,
        &ALICE,
        &AttestationCreateLtPayload {
            expires_at_height: Some(anchor + 1),
            ..payload(2)
        },
    )
    .expect("expiring");
    store.set_block_height_for_test(anchor);
    assert_eq!(
        attest(&mut store, &ALICE, &next(short_lived.0)),
        Err(ApplyError::PreviousNotActive)
    );
}

#[test]
fn links_point_at_attestations_that_exist_and_are_not_revoked() {
    let mut store = store(RULES_VERSION_V9);
    let data = attest(&mut store, &BOB, &payload(1)).expect("bob's data");
    let code = attest(&mut store, &ALICE, &payload(2)).expect("alice's code");
    let mut links = vec![(3u16, data.0), (6u16, code.0), (0x8001u16, data.0)];
    links.sort();
    let model = AttestationCreateLtPayload {
        links: links.clone(),
        ..payload(3)
    };

    let tx = tx_of(&store, &ALICE, &model);
    assert_eq!(
        scheduled_gas_for_tx(&tx).unwrap(),
        GAS_ATTESTATION_CREATE_LT + 3
    );
    let with_previous = AttestationCreateLtPayload {
        previous: Some(code.0),
        ..model.clone()
    };
    assert_eq!(
        scheduled_gas_for_tx(&tx_of(&store, &ALICE, &with_previous)).unwrap(),
        GAS_ATTESTATION_CREATE_LT + 5
    );
    assert_eq!(
        scheduled_gas_for_tx(&tx_of(&store, &ALICE, &payload(4))).unwrap(),
        GAS_ATTESTATION_CREATE_LT
    );

    let id = attest(&mut store, &ALICE, &model).expect("a model that links to both");
    let record = store.get_attestation(&id).unwrap();
    assert_eq!(
        record.relations.links,
        links
            .iter()
            .map(|(relation, target)| (*relation, AttestationId(*target)))
            .collect::<Vec<_>>()
    );
    assert!(record.relations.version.is_none());
    // The targets are not written to: a link is one-way in the state.
    assert!(store.get_attestation(&data).unwrap().relations.is_empty());
    assert_eq!(store.linked_by(&data), vec![id]);

    assert_eq!(
        attest(
            &mut store,
            &ALICE,
            &AttestationCreateLtPayload {
                links: vec![(1, [0xEE; 32])],
                ..payload(5)
            }
        ),
        Err(ApplyError::LinkTargetNotFound)
    );
    revoke(&mut store, &BOB, &data);
    assert_eq!(
        attest(
            &mut store,
            &ALICE,
            &AttestationCreateLtPayload {
                links: vec![(1, data.0)],
                ..payload(6)
            }
        ),
        Err(ApplyError::LinkTargetRevoked)
    );
    // What already pointed at it stays as it was written.
    assert_eq!(store.get_attestation(&id).unwrap().relations.links.len(), 3);
}

#[test]
fn a_record_without_relations_keeps_its_leaf() {
    // The same attestation under rules 8 and 9: the same state root.
    let mut old = store(RULES_VERSION_V8);
    let mut new = store(RULES_VERSION_V9);
    attest(&mut old, &ALICE, &payload(1)).unwrap();
    attest(&mut new, &ALICE, &payload(1)).unwrap();
    assert_eq!(old.state_root(), new.state_root());
}
