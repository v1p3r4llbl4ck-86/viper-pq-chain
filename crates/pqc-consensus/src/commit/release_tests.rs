// SPDX-License-Identifier: BUSL-1.1
//! Commit signatures under rules version 11 (ADR-098 §4): the quorum is
//! two thirds plus one of all active validators, and only the signatures
//! of validators with a valid release declaration count toward it.

use super::*;
use crate::round::{vote_preimage, VoteStep};
use pqc_crypto::{
    composite_sign_hedged_with_seeds, ecdsa_p384_public_key_from_seed, ml_dsa_public_key_from_seed,
};
use pqc_types::attestation::{Attestation, AttestationId, AttestationStatus};
use pqc_types::block::{BlockHeader, CommitSig};
use pqc_types::validator::{ValidatorRecord, ValidatorStatus};
use pqc_types::{
    Address, ReleaseDeclaration, ValidatorClassicalKey, RULES_VERSION_V10, RULES_VERSION_V11,
};
use std::collections::BTreeSet;

const N: usize = 4;
const PUBLISHER: [u8; 32] = [0x9B; 32];
const RELEASE: AttestationId = AttestationId([0x51; 32]);

fn seed(i: usize) -> [u8; 32] {
    [0x40 + i as u8; 32]
}

fn classical_seed(i: usize) -> [u8; 32] {
    [0x80 + i as u8; 32]
}

fn address(i: usize) -> [u8; 32] {
    [0xA0 + i as u8; 32]
}

/// Four active validators with their classical keys, at height 0, rules
/// version 10, a publisher and its release; the validators in `declared`
/// declared that release.
fn state(declared: &[usize]) -> StateStore {
    let mut store = StateStore::new();
    store.set_rules_version(RULES_VERSION_V10);
    store.restore_release_publishers(Some(BTreeSet::from([PUBLISHER])));
    for i in 0..N {
        store.insert_validator(ValidatorRecord {
            operator: Address(address(i)),
            node_id: format!("v{i}"),
            consensus_alg_id: AlgId::MlDsa65,
            consensus_pk: ml_dsa_public_key_from_seed(AlgId::MlDsa65, &seed(i)).expect("pk"),
            self_bond: 1_000,
            status: ValidatorStatus::Active,
            registered_height: 0,
            tombstoned: false,
        });
        store.insert_classical_key(ValidatorClassicalKey {
            operator: address(i),
            composite_alg_id: AlgId::MlDsa65EcdsaP384,
            classical_pk: ecdsa_p384_public_key_from_seed(&classical_seed(i)).expect("pk"),
            registered_at_height: 0,
            retired: Vec::new(),
        });
    }
    store.insert_attestation(Attestation {
        attestation_id: RELEASE,
        attester: Address(PUBLISHER),
        subject: [0x01; 32],
        attestation_type: 0x0002,
        content_hash: [0x51; 32],
        schema_id: [0x00; 32],
        metadata_hash: None,
        anchor_height: 0,
        expires_at_height: None,
        status: AttestationStatus::Active,
        revocation: None,
        long_term: None,
        relations: Default::default(),
    });
    for &i in declared {
        store.insert_release_declaration(ReleaseDeclaration {
            validator: address(i),
            attestation_id: RELEASE,
            binary_imprint: [0x77; 48],
            declared_at_height: 0,
        });
    }
    store
}

fn policy(store: &StateStore) -> CommitQuorumPolicy {
    CommitQuorumPolicy::from_state_store(store, None)
        .expect("policy")
        .expect("four active validators")
        .with_distributed_preimage(0)
}

/// The block after `store` (height 1) under `header_version`, signed by
/// `signers`.
fn signed_block(policy: &CommitQuorumPolicy, header_version: u16, signers: &[usize]) -> Block {
    let mut block = Block {
        header: BlockHeader {
            header_version,
            height: 1,
            prev_hash: BlockHash([0x00; 32]),
            state_root: BlockHash([0x11; 32]),
            tx_root: BlockHash([0x22; 32]),
            timestamp: 1_800_000_000_000_000_000,
            proposer: address(0).to_vec(),
            ..Default::default()
        },
        tx_hashes: Vec::new(),
        commit_signatures: Vec::new(),
    };
    let hash = crate::engine::compute_block_hash(&block);
    let preimage = vote_preimage(
        policy.fork_digest(),
        block.header.height,
        0,
        VoteStep::Precommit,
        &hash.0,
    );
    for &i in signers {
        block.commit_signatures.push(CommitSig {
            validator_address: address(i).to_vec(),
            sig_alg_id: AlgId::MlDsa65EcdsaP384,
            round: 0,
            signature: composite_sign_hedged_with_seeds(&seed(i), &classical_seed(i), &preimage)
                .expect("composite signature"),
        });
    }
    block
}

#[test]
fn the_threshold_is_over_all_active_validators_whoever_declared() {
    for declared in [&[][..], &[0], &[0, 1, 2, 3]] {
        let policy = policy(&state(declared));
        assert_eq!(policy.validators().len(), N);
        assert_eq!(policy.quorum_threshold(), 3);
    }
}

#[test]
fn under_version_10_every_active_signature_counts() {
    // Nobody declared: under version 10 that changes nothing.
    let policy = policy(&state(&[]));
    let block = signed_block(&policy, RULES_VERSION_V10, &[0, 1, 2]);
    validate_block_commit_quorum(&block, &policy).expect("three of four, version 10");
    assert_eq!(policy.counted_signatures(&block), 3);
}

#[test]
fn under_version_11_only_declared_signatures_count() {
    // Validator 2 did not declare: three valid signatures, two that count.
    let policy = policy(&state(&[0, 1, 3]));
    let block = signed_block(&policy, RULES_VERSION_V11, &[0, 1, 2]);
    assert_eq!(
        validate_block_commit_quorum(&block, &policy),
        Err(CommitValidationError::InsufficientQuorum {
            required: 3,
            got: 2
        })
    );
    assert_eq!(policy.counted_signatures(&block), 2);

    // The same three signatures under version 10 finalize the block.
    let block_v10 = signed_block(&policy, RULES_VERSION_V10, &[0, 1, 2]);
    validate_block_commit_quorum(&block_v10, &policy).expect("version 10 counts every signature");

    // Under version 11 the three declared validators finalize it, and the
    // undeclared one's signature beside them is ignored, not refused.
    let block = signed_block(&policy, RULES_VERSION_V11, &[0, 1, 3]);
    validate_block_commit_quorum(&block, &policy).expect("three declared of four");
    let block = signed_block(&policy, RULES_VERSION_V11, &[0, 1, 2, 3]);
    validate_block_commit_quorum(&block, &policy).expect("an undeclared signature is ignored");
    assert_eq!(policy.counted_signatures(&block), 3);
}

#[test]
fn under_version_11_a_revoked_release_counts_until_the_grace_ends() {
    let mut store = state(&[0, 1, 2]);
    let mut revoked = store.get_attestation(&RELEASE).expect("release").clone();
    revoked.status = AttestationStatus::Revoked;
    revoked.revocation = Some(pqc_types::attestation::AttestationRevocation {
        revoked_at_height: 0,
        revoker: Address(PUBLISHER),
        revocation_reason_hash: None,
    });
    store.insert_attestation(revoked);
    // Height 1 is within the grace: the declarations still count.
    let policy = policy(&store);
    let block = signed_block(&policy, RULES_VERSION_V11, &[0, 1, 2]);
    validate_block_commit_quorum(&block, &policy).expect("within the grace");

    // A publisher that is no longer one ends every declaration of its
    // releases at once.
    store.restore_release_publishers(Some(BTreeSet::new()));
    let policy = self::policy(&store);
    let block = signed_block(&policy, RULES_VERSION_V11, &[0, 1, 2]);
    assert!(matches!(
        validate_block_commit_quorum(&block, &policy),
        Err(CommitValidationError::InsufficientQuorum { got: 0, .. })
    ));
}

#[test]
fn a_policy_used_for_another_height_counts_every_signature() {
    // The tail of a checkpoint is checked against one state: the
    // declarations are known only for the block after it.
    let policy = policy(&state(&[]));
    let mut block = signed_block(&policy, RULES_VERSION_V11, &[0, 1, 2]);
    assert!(validate_block_commit_quorum(&block, &policy).is_err());
    block.header.height = 2;
    assert_eq!(policy.counted_signatures(&block), 3);
    // A static policy (not built from a state) never filters.
    let validators = policy.validators().to_vec();
    let static_policy = CommitQuorumPolicy::new(validators, None).expect("policy");
    assert!(static_policy.counts_signer(&address(3), 1, RULES_VERSION_V11));
}
