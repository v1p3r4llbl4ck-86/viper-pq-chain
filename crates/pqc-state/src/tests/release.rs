// SPDX-License-Identifier: BUSL-1.1
//! Release publishers and release declarations, rules version 10
//! (ADR-098 §1-§3).

use super::*;
use crate::apply::governance::apply_governance_proposal;
use crate::apply::release::{apply_validator_declare_release, declaration_valid_at};
use crate::error::ApplyError;
use crate::store::StateCategory;
use pqc_types::{
    attestation::{
        Attestation, AttestationId, AttestationRevocation, AttestationStatus, FingerprintAlg,
        LongTermEvidence, Relations,
    },
    governance::{ProposalEffect, ProposalStatus},
    imprint::{Blob, Entry, Imprint, ObjectKind, ProofStep, Tree},
    DeclareReleasePayload, RELEASE_GRACE_BLOCKS, RULES_VERSION_V10, RULES_VERSION_V9,
};
use std::collections::BTreeSet;

const PUBLISHER: Address = Address([0x9B; 32]);
const STRANGER: Address = Address([0x5A; 32]);
const VALIDATOR: Address = Address([0x71; 32]);

/// A release folder as `scripts/attest-release.sh` assembles it:
/// `linux-x86_64/{pqcd,viper-archival-sidecar}` and `SHA256SUMS`.
struct Release {
    folder: Tree,
    platform: Tree,
    pqcd: Imprint,
}

fn release(build: &[u8]) -> Release {
    let pqcd = Blob::of(build).imprint();
    let platform = Tree::new(vec![
        Entry {
            name: "pqcd".into(),
            kind: ObjectKind::Blob,
            imprint: pqcd,
        },
        Entry {
            name: "viper-archival-sidecar".into(),
            kind: ObjectKind::Blob,
            imprint: Blob::of(b"sidecar").imprint(),
        },
    ])
    .unwrap();
    let folder = Tree::new(vec![
        Entry {
            name: "linux-x86_64".into(),
            kind: ObjectKind::Tree,
            imprint: platform.imprint(),
        },
        Entry {
            name: "SHA256SUMS".into(),
            kind: ObjectKind::Blob,
            imprint: Blob::of(b"sums").imprint(),
        },
    ])
    .unwrap();
    Release {
        folder,
        platform,
        pqcd,
    }
}

impl Release {
    fn steps_to(&self, binary: &str) -> Vec<ProofStep> {
        vec![
            self.folder.entry_step("linux-x86_64").unwrap(),
            self.platform.entry_step(binary).unwrap(),
        ]
    }
}

fn attestation(id: u8, attester: &Address, kind: ObjectKind, imprint: Imprint) -> Attestation {
    Attestation {
        attestation_id: AttestationId([id; 32]),
        attester: attester.clone(),
        subject: [0x01; 32],
        attestation_type: 0x0002,
        content_hash: [id; 32],
        schema_id: kind.schema_id(),
        metadata_hash: None,
        anchor_height: 1,
        expires_at_height: None,
        status: AttestationStatus::Active,
        revocation: None,
        long_term: Some(LongTermEvidence {
            fingerprint_alg: FingerprintAlg::Sha3_384,
            fingerprint: imprint.to_vec(),
            sig_alg_id: AlgId::MlDsa65,
            sig_key_version: 1,
            cosig_alg_id: AlgId::SlhDsaShake192s,
            cosig_key_version: 1,
        }),
        relations: Relations::default(),
    }
}

fn validator(store: &mut StateStore, operator: &Address, status: ValidatorStatus) {
    store.insert_account(governance_sender(operator.clone(), 0));
    store.insert_validator(ValidatorRecord {
        operator: operator.clone(),
        node_id: "release-test".into(),
        consensus_alg_id: AlgId::MlDsa65,
        consensus_pk: vec![0x42; 1_952],
        self_bond: 1_000,
        status,
        registered_height: 0,
        tombstoned: false,
    });
}

/// A store at `rules_version` with one publisher, one active validator and
/// the attestation `0x01` of [`release`]`(b"v1")` by the publisher.
fn store(rules_version: u16) -> StateStore {
    let mut store = StateStore::new();
    store.set_rules_version(rules_version);
    if pqc_types::release_declarations(rules_version) {
        store.restore_release_publishers(Some(BTreeSet::from([PUBLISHER.0])));
    }
    validator(&mut store, &VALIDATOR, ValidatorStatus::Active);
    store.insert_attestation(attestation(
        0x01,
        &PUBLISHER,
        ObjectKind::Tree,
        release(b"v1").folder.imprint(),
    ));
    store
}

fn declare_tx(sender: &Address, attestation_id: u8, steps: Vec<ProofStep>) -> Transaction {
    let payload = DeclareReleasePayload {
        attestation_id: AttestationId([attestation_id; 32]),
        steps,
    }
    .encode()
    .expect("tree steps encode");
    make_gov_tx(sender.clone(), 0, MsgType::ValidatorDeclareRelease, payload)
}

fn declare(
    store: &mut StateStore,
    sender: &Address,
    attestation_id: u8,
    steps: Vec<ProofStep>,
) -> Result<(), ApplyError> {
    apply_validator_declare_release(store, &declare_tx(sender, attestation_id, steps))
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
fn a_validator_declares_the_pqcd_of_a_registered_release() {
    let mut store = store(RULES_VERSION_V10);
    let v1 = release(b"v1");
    let mut account = store.get_account(&VALIDATOR).unwrap().clone();
    account.balance = 1_000_000_000;
    store.insert_account(account);
    let mut tx = declare_tx(&VALIDATOR, 0x01, v1.steps_to("pqcd"));
    tx.fee = 100_000_000;
    let result = apply_tx(&mut store, &tx, exec_ctx(&tx)).expect("declared");
    assert_eq!(result.status, ExecutionStatus::Applied);
    assert_eq!(
        result.gas_used,
        crate::gas_schedule::GAS_VALIDATOR_DECLARE_RELEASE
    );

    let declaration = store.get_release_declaration(&VALIDATOR).unwrap();
    assert_eq!(declaration.attestation_id, AttestationId([0x01; 32]));
    assert_eq!(declaration.binary_imprint, v1.pqcd);
    assert_eq!(declaration.declared_at_height, store.block_height() + 1);
    assert!(declaration_valid_at(&store, &VALIDATOR, 1_000_000));
    assert!(!declaration_valid_at(&store, &STRANGER, 1));
}

#[test]
fn before_version_10_the_declaration_does_not_exist() {
    let mut store = store(RULES_VERSION_V9);
    let root = store.state_root();
    assert_eq!(
        declare(
            &mut store,
            &VALIDATOR,
            0x01,
            release(b"v1").steps_to("pqcd")
        ),
        Err(ApplyError::ReleaseDeclarationNotActive)
    );
    assert_eq!(store.state_root(), root);
    assert!(store.release_publishers().is_none());
}

#[test]
fn only_a_validator_that_can_be_active_declares() {
    let mut store = store(RULES_VERSION_V10);
    let steps = release(b"v1").steps_to("pqcd");
    store.insert_account(governance_sender(STRANGER.clone(), 0));
    assert_eq!(
        declare(&mut store, &STRANGER, 0x01, steps.clone()),
        Err(ApplyError::ReleaseValidatorNotEligible)
    );
    validator(&mut store, &STRANGER, ValidatorStatus::Exited);
    assert_eq!(
        declare(&mut store, &STRANGER, 0x01, steps.clone()),
        Err(ApplyError::ReleaseValidatorNotEligible)
    );
    let mut record = store.get_validator(&VALIDATOR).unwrap().clone();
    record.tombstoned = true;
    store.insert_validator(record);
    assert_eq!(
        declare(&mut store, &VALIDATOR, 0x01, steps.clone()),
        Err(ApplyError::ReleaseValidatorNotEligible)
    );
    for status in [
        ValidatorStatus::Candidate,
        ValidatorStatus::Active,
        ValidatorStatus::Jailed,
    ] {
        validator(&mut store, &STRANGER, status);
        declare(&mut store, &STRANGER, 0x01, steps.clone()).expect("eligible");
    }
}

#[test]
fn the_attestation_must_be_a_live_release_by_a_publisher() {
    let mut store = store(RULES_VERSION_V10);
    let v1 = release(b"v1");
    let steps = v1.steps_to("pqcd");
    assert_eq!(
        declare(&mut store, &VALIDATOR, 0x09, steps.clone()),
        Err(ApplyError::ReleaseAttestationNotFound)
    );

    // Made by someone who is not a publisher.
    store.insert_attestation(attestation(
        0x02,
        &STRANGER,
        ObjectKind::Tree,
        v1.folder.imprint(),
    ));
    assert_eq!(
        declare(&mut store, &VALIDATOR, 0x02, steps.clone()),
        Err(ApplyError::ReleaseAttesterNotPublisher)
    );

    // Revoked.
    let mut revoked = attestation(0x03, &PUBLISHER, ObjectKind::Tree, v1.folder.imprint());
    revoked.status = AttestationStatus::Revoked;
    revoked.revocation = Some(AttestationRevocation {
        revoked_at_height: 1,
        revoker: PUBLISHER,
        revocation_reason_hash: None,
    });
    store.insert_attestation(revoked);
    assert_eq!(
        declare(&mut store, &VALIDATOR, 0x03, steps.clone()),
        Err(ApplyError::ReleaseAttestationNotActive)
    );

    // Expired at the height of the block.
    let mut expired = attestation(0x04, &PUBLISHER, ObjectKind::Tree, v1.folder.imprint());
    expired.expires_at_height = Some(store.block_height() + 1);
    store.insert_attestation(expired);
    assert_eq!(
        declare(&mut store, &VALIDATOR, 0x04, steps.clone()),
        Err(ApplyError::ReleaseAttestationNotActive)
    );

    // A blob, not a folder.
    store.insert_attestation(attestation(0x05, &PUBLISHER, ObjectKind::Blob, v1.pqcd));
    assert_eq!(
        declare(&mut store, &VALIDATOR, 0x05, steps.clone()),
        Err(ApplyError::ReleaseNotATree)
    );

    // A fingerprint that is not a 48-byte SHA3-384 imprint.
    let mut sha512 = attestation(0x06, &PUBLISHER, ObjectKind::Tree, v1.folder.imprint());
    if let Some(lt) = sha512.long_term.as_mut() {
        lt.fingerprint_alg = FingerprintAlg::Sha512;
        lt.fingerprint = vec![0; 64];
    }
    store.insert_attestation(sha512);
    assert_eq!(
        declare(&mut store, &VALIDATOR, 0x06, steps),
        Err(ApplyError::ReleaseNotATree)
    );
    assert_eq!(leaves_of(&store, StateCategory::ReleaseDeclaration), 0);
}

#[test]
fn the_steps_must_lead_from_the_folder_to_pqcd() {
    let mut store = store(RULES_VERSION_V10);
    let v1 = release(b"v1");

    // Another binary of the folder.
    assert_eq!(
        declare(
            &mut store,
            &VALIDATOR,
            0x01,
            v1.steps_to("viper-archival-sidecar")
        ),
        Err(ApplyError::ReleaseNotTheBinary)
    );
    // Stops at a folder.
    assert_eq!(
        declare(
            &mut store,
            &VALIDATOR,
            0x01,
            vec![v1.folder.entry_step("linux-x86_64").unwrap()]
        ),
        Err(ApplyError::ReleaseNotTheBinary)
    );
    // A sibling changed.
    let mut tampered = v1.steps_to("pqcd");
    if let ProofStep::Tree { siblings, .. } = &mut tampered[1] {
        siblings[0][0] ^= 0x01;
    }
    assert!(matches!(
        declare(&mut store, &VALIDATOR, 0x01, tampered),
        Err(ApplyError::ReleaseProofInvalid(_))
    ));
    // The pqcd of another release, under this release's attestation.
    assert!(matches!(
        declare(
            &mut store,
            &VALIDATOR,
            0x01,
            release(b"v2").steps_to("pqcd")
        ),
        Err(ApplyError::ReleaseProofInvalid(_))
    ));
    assert!(store.get_release_declaration(&VALIDATOR).is_none());
}

#[test]
fn a_new_declaration_replaces_the_old_and_moves_the_root() {
    let mut store = store(RULES_VERSION_V10);
    let v2 = release(b"v2");
    store.insert_attestation(attestation(
        0x02,
        &PUBLISHER,
        ObjectKind::Tree,
        v2.folder.imprint(),
    ));

    let before = store.state_root();
    declare(
        &mut store,
        &VALIDATOR,
        0x01,
        release(b"v1").steps_to("pqcd"),
    )
    .unwrap();
    let declared_v1 = store.state_root();
    assert_ne!(declared_v1, before, "a declaration is in the state root");
    assert_eq!(leaves_of(&store, StateCategory::ReleaseDeclaration), 1);

    declare(&mut store, &VALIDATOR, 0x02, v2.steps_to("pqcd")).unwrap();
    assert_ne!(store.state_root(), declared_v1);
    assert_eq!(leaves_of(&store, StateCategory::ReleaseDeclaration), 1);
    let declaration = store.get_release_declaration(&VALIDATOR).unwrap();
    assert_eq!(declaration.attestation_id, AttestationId([0x02; 32]));
    assert_eq!(declaration.binary_imprint, v2.pqcd);
}

#[test]
fn a_declaration_outlives_its_release_by_the_grace_and_no_more() {
    let mut store = store(RULES_VERSION_V10);
    declare(
        &mut store,
        &VALIDATOR,
        0x01,
        release(b"v1").steps_to("pqcd"),
    )
    .unwrap();

    // Revoked at block r: valid up to r + 1 439.
    let r = 5_000;
    let mut revoked = store
        .get_attestation(&AttestationId([0x01; 32]))
        .unwrap()
        .clone();
    revoked.status = AttestationStatus::Revoked;
    revoked.revocation = Some(AttestationRevocation {
        revoked_at_height: r,
        revoker: PUBLISHER,
        revocation_reason_hash: None,
    });
    store.insert_attestation(revoked.clone());
    assert!(declaration_valid_at(&store, &VALIDATOR, r - 1));
    assert!(declaration_valid_at(&store, &VALIDATOR, r));
    assert!(declaration_valid_at(
        &store,
        &VALIDATOR,
        r + RELEASE_GRACE_BLOCKS - 1
    ));
    assert!(!declaration_valid_at(
        &store,
        &VALIDATOR,
        r + RELEASE_GRACE_BLOCKS
    ));

    // Expired at block e: the same.
    let e = 7_000;
    let mut expiring = revoked;
    expiring.status = AttestationStatus::Active;
    expiring.revocation = None;
    expiring.expires_at_height = Some(e);
    store.insert_attestation(expiring);
    assert!(declaration_valid_at(&store, &VALIDATOR, e + 1_439));
    assert!(!declaration_valid_at(&store, &VALIDATOR, e + 1_440));

    // A publisher taken off the list takes its releases with it at once.
    assert!(declaration_valid_at(&store, &VALIDATOR, e));
    assert!(store.update_release_publisher(false, PUBLISHER.0));
    assert!(!declaration_valid_at(&store, &VALIDATOR, e));
}

/// A `ReleasePublisherUpdate` proposal: type 0x09, key 50 add, key 51
/// address.
fn publisher_proposal(add: bool, address: &Address, rationale: u8) -> Vec<u8> {
    use ciborium::value::Value;
    let map = Value::Map(vec![
        (Value::Integer(1.into()), Value::Integer(0x09.into())),
        (Value::Integer(6.into()), Value::Bytes(vec![rationale; 32])),
        (Value::Integer(50.into()), Value::Bool(add)),
        (Value::Integer(51.into()), Value::Bytes(address.0.to_vec())),
    ]);
    let mut out = Vec::new();
    ciborium::ser::into_writer(&map, &mut out).unwrap();
    out
}

/// Propose, vote with every validator, wait out the voting window and the
/// timelock: the status the proposal ends in.
fn pass(store: &mut StateStore, proposer: &Address, payload: Vec<u8>) -> ProposalStatus {
    let tx = make_gov_tx(proposer.clone(), 0, MsgType::GovernanceProposal, payload);
    apply_governance_proposal(store, &tx).expect("proposal registered");
    let proposal = store
        .pending_proposals_in_order()
        .into_iter()
        .find(|p| p.status == ProposalStatus::Voting)
        .unwrap()
        .clone();
    for voter in [&VALIDATOR, proposer] {
        let vote = make_gov_tx(
            voter.clone(),
            0,
            MsgType::GovernanceVote,
            make_governance_vote_payload(proposal.proposal_id.0, true),
        );
        apply_governance_vote(store, &vote).expect("vote");
    }
    process_governance_tallies(store, proposal.voting_deadline + 1);
    process_governance_tallies(store, proposal.execute_after + 1);
    store
        .get_pending_proposal(&proposal.proposal_id)
        .unwrap()
        .status
}

#[test]
fn governance_adds_and_removes_a_publisher_from_version_10() {
    let mut store = store(RULES_VERSION_V10);
    let second = insert_active_validator(&mut store, 0x72);

    assert_eq!(
        pass(&mut store, &second, publisher_proposal(true, &STRANGER, 1)),
        ProposalStatus::Executed
    );
    assert!(store.is_release_publisher(&STRANGER.0));
    assert!(matches!(
        store.pending_proposals_in_order()[0].effect,
        ProposalEffect::ReleasePublisherUpdate { add: true, .. }
    ));
    // Adding it again changes nothing: the effect is not applied.
    assert_eq!(
        pass(&mut store, &second, publisher_proposal(true, &STRANGER, 2)),
        ProposalStatus::ExecutionFailed
    );

    let before = store.state_root();
    assert_eq!(
        pass(
            &mut store,
            &second,
            publisher_proposal(false, &PUBLISHER, 3)
        ),
        ProposalStatus::Executed
    );
    assert_ne!(store.state_root(), before);
    assert_eq!(
        store.release_publishers().unwrap(),
        &BTreeSet::from([STRANGER.0])
    );
}

#[test]
fn before_version_10_the_proposal_type_and_its_keys_do_not_exist() {
    let mut store = store(RULES_VERSION_V9);
    let tx = make_gov_tx(
        VALIDATOR,
        0,
        MsgType::GovernanceProposal,
        publisher_proposal(true, &STRANGER, 1),
    );
    assert_eq!(
        apply_governance_proposal(&mut store, &tx),
        Err(ApplyError::PayloadDecode("unknown payload key: 50".into()))
    );
    // Without the keys: the unknown type it always was.
    use ciborium::value::Value;
    let map = Value::Map(vec![
        (Value::Integer(1.into()), Value::Integer(0x09.into())),
        (Value::Integer(6.into()), Value::Bytes(vec![0xAB; 32])),
    ]);
    let mut payload = Vec::new();
    ciborium::ser::into_writer(&map, &mut payload).unwrap();
    let tx = make_gov_tx(VALIDATOR, 0, MsgType::GovernanceProposal, payload);
    assert_eq!(
        apply_governance_proposal(&mut store, &tx),
        Err(ApplyError::ProposalOutOfScope)
    );
}

/// Up to version 9 the state root has no leaf of either category, so it is
/// the root of the same leaves as before ADR-098. The first block of
/// version 10 adds the publishers leaf, even for a network that has none.
#[test]
fn the_root_gains_the_publishers_leaf_at_version_10_only() {
    let mut store = store(RULES_VERSION_V9);
    for version in 1..=RULES_VERSION_V9 {
        store.set_rules_version(version);
    }
    assert_eq!(leaves_of(&store, StateCategory::ReleasePublishers), 0);
    assert_eq!(leaves_of(&store, StateCategory::ReleaseDeclaration), 0);
    assert!(store.release_publishers().is_none());

    let v9_root = store.state_root();
    store.set_rules_version(RULES_VERSION_V10);
    assert_eq!(store.release_publishers(), Some(&BTreeSet::new()));
    assert_eq!(leaves_of(&store, StateCategory::ReleasePublishers), 1);
    assert_ne!(store.state_root(), v9_root);

    // Taken once: a later block of version 10 does not take it again.
    store.update_release_publisher(true, PUBLISHER.0);
    store.set_rules_version(RULES_VERSION_V10);
    assert!(store.is_release_publisher(&PUBLISHER.0));
}

#[test]
fn a_public_network_starts_version_10_with_its_compiled_publishers() {
    let mut store = StateStore::new();
    store.set_chain_id(b"viper-testnet-7".to_vec());
    store.set_rules_version(RULES_VERSION_V9);
    assert!(store.release_publishers().is_none());
    store.set_rules_version(RULES_VERSION_V10);
    let expected: BTreeSet<[u8; 32]> = pqc_types::builtin_release_publishers("viper-testnet-7")
        .iter()
        .copied()
        .collect();
    assert_eq!(expected.len(), 1);
    assert_eq!(store.release_publishers(), Some(&expected));
}
