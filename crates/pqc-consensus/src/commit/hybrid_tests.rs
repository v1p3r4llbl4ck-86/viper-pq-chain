// SPDX-License-Identifier: BUSL-1.1
//! Commit signatures under rules version 6 (ADR-088): composite, by an
//! ML-DSA-65 consensus key and the registered ECDSA P-384 key, and nothing
//! less.

use super::*;
use crate::round::{vote_preimage, VoteStep};
use pqc_crypto::{
    composite_sign_hedged_with_seeds, ecdsa_p384_public_key_from_seed, ml_dsa_public_key_from_seed,
    ml_dsa_sign_with_seed,
};
use pqc_types::block::{BlockHeader, CommitSig};
use pqc_types::{RULES_VERSION_V5, RULES_VERSION_V6};

const N: usize = 4;

fn seed(i: usize) -> [u8; 32] {
    [0x40 + i as u8; 32]
}

/// The classical key of validator `i` comes from another seed than its
/// consensus key, to show the two are independent inputs.
fn classical_seed(i: usize) -> [u8; 32] {
    [0x80 + i as u8; 32]
}

fn address(i: usize) -> Vec<u8> {
    vec![0xA0 + i as u8; 32]
}

/// Four validators; the ones in `with_classical_key` have registered.
fn policy(with_classical_key: &[usize]) -> CommitQuorumPolicy {
    let validators = (0..N)
        .map(|i| CommitValidator {
            node_id: format!("v{i}"),
            address: address(i),
            sig_alg_id: AlgId::MlDsa65,
            public_key: ml_dsa_public_key_from_seed(AlgId::MlDsa65, &seed(i)).expect("pk"),
        })
        .collect();
    let keys = with_classical_key
        .iter()
        .map(|&i| {
            (
                address(i),
                ecdsa_p384_public_key_from_seed(&classical_seed(i)).expect("classical pk"),
            )
        })
        .collect();
    CommitQuorumPolicy::new(validators, None)
        .expect("policy")
        .with_distributed_preimage(0)
        .with_classical_keys(keys)
}

fn block(header_version: u16) -> Block {
    Block {
        header: BlockHeader {
            header_version,
            height: 100,
            prev_hash: BlockHash([0x00; 32]),
            state_root: BlockHash([0x11; 32]),
            tx_root: BlockHash([0x22; 32]),
            timestamp: 1_800_000_000_000_000_000,
            proposer: address(0),
            ..Default::default()
        },
        tx_hashes: Vec::new(),
        commit_signatures: Vec::new(),
    }
}

fn preimage(policy: &CommitQuorumPolicy, block: &Block) -> Vec<u8> {
    let hash = crate::engine::compute_block_hash(block);
    vote_preimage(
        policy.fork_digest(),
        block.header.height,
        0,
        VoteStep::Precommit,
        &hash.0,
    )
    .to_vec()
}

fn composite_commit(policy: &CommitQuorumPolicy, block: &Block, i: usize) -> CommitSig {
    CommitSig {
        validator_address: address(i),
        sig_alg_id: AlgId::MlDsa65EcdsaP384,
        round: 0,
        signature: composite_sign_hedged_with_seeds(
            &seed(i),
            &classical_seed(i),
            &preimage(policy, block),
        )
        .expect("composite signature"),
    }
}

fn ml_dsa_commit(policy: &CommitQuorumPolicy, block: &Block, i: usize) -> CommitSig {
    CommitSig {
        validator_address: address(i),
        sig_alg_id: AlgId::MlDsa65,
        round: 0,
        signature: ml_dsa_sign_with_seed(AlgId::MlDsa65, &seed(i), &preimage(policy, block))
            .expect("ML-DSA signature"),
    }
}

fn invalid_signature_of(result: Result<(), CommitValidationError>, i: usize) -> String {
    match result {
        Err(CommitValidationError::InvalidSignature {
            validator_address_hex,
            detail,
        }) => {
            assert_eq!(validator_address_hex, hex::encode(address(i)));
            detail
        }
        other => panic!("expected INVALID_COMMIT_SIGNATURE of validator {i}, got {other:?}"),
    }
}

#[test]
fn under_version_6_a_quorum_of_composite_signatures_finalizes() {
    let policy = policy(&[0, 1, 2, 3]);
    let mut block = block(RULES_VERSION_V6);
    let template = block.clone();
    for i in 0..3 {
        block
            .commit_signatures
            .push(composite_commit(&policy, &template, i));
    }
    validate_block_commit_quorum(&block, &policy).expect("three composite signatures of four");
}

#[test]
fn under_version_6_ml_dsa_signatures_alone_finalize_nothing() {
    let policy = policy(&[0, 1, 2, 3]);
    let template = block(RULES_VERSION_V6);

    // Every validator signs, correctly, with ML-DSA alone.
    let mut all_ml_dsa = template.clone();
    for i in 0..N {
        all_ml_dsa
            .commit_signatures
            .push(ml_dsa_commit(&policy, &template, i));
    }
    invalid_signature_of(validate_block_commit_quorum(&all_ml_dsa, &policy), 0);

    // The same signatures relabelled as composite: wrong length.
    let mut relabelled = all_ml_dsa.clone();
    for commit in &mut relabelled.commit_signatures {
        commit.sig_alg_id = AlgId::MlDsa65EcdsaP384;
    }
    invalid_signature_of(validate_block_commit_quorum(&relabelled, &policy), 0);

    // A quorum of composite signatures and one ML-DSA one: the block is
    // invalid, not "valid with one signature less".
    let mut mixed = template.clone();
    for i in 0..3 {
        mixed
            .commit_signatures
            .push(composite_commit(&policy, &template, i));
    }
    mixed
        .commit_signatures
        .push(ml_dsa_commit(&policy, &template, 3));
    invalid_signature_of(validate_block_commit_quorum(&mixed, &policy), 3);
}

#[test]
fn under_version_6_each_half_of_the_composite_must_verify() {
    let policy = policy(&[0, 1, 2, 3]);
    let template = block(RULES_VERSION_V6);
    let good = |i| composite_commit(&policy, &template, i);

    // The ML-DSA half of validator 0 is right and the ECDSA half is by
    // another key: what a forger of ML-DSA alone could produce.
    let mut wrong_classical = good(0);
    wrong_classical.signature =
        composite_sign_hedged_with_seeds(&seed(0), &[0x99; 32], &preimage(&policy, &template))
            .expect("signature");
    // The ECDSA half is right and the ML-DSA half is by another key: what
    // a forger of ECDSA alone could produce.
    let mut wrong_ml_dsa = good(0);
    wrong_ml_dsa.signature = composite_sign_hedged_with_seeds(
        &[0x99; 32],
        &classical_seed(0),
        &preimage(&policy, &template),
    )
    .expect("signature");
    for bad in [wrong_classical, wrong_ml_dsa] {
        let mut block = template.clone();
        block.commit_signatures = vec![bad, good(1), good(2), good(3)];
        invalid_signature_of(validate_block_commit_quorum(&block, &policy), 0);
    }
}

#[test]
fn under_version_6_a_validator_without_a_classical_key_cannot_sign() {
    // Validator 3 never registered.
    let policy = policy(&[0, 1, 2]);
    let template = block(RULES_VERSION_V6);

    // The three that did finalize the block without it.
    let mut block = template.clone();
    for i in 0..3 {
        block
            .commit_signatures
            .push(composite_commit(&policy, &template, i));
    }
    validate_block_commit_quorum(&block, &policy).expect("quorum of the three ready validators");

    // Its signature, ML-DSA or composite, makes a block invalid.
    for extra in [
        ml_dsa_commit(&policy, &template, 3),
        composite_commit(&policy, &template, 3),
    ] {
        let mut with_it = block.clone();
        with_it.commit_signatures.push(extra);
        let detail = invalid_signature_of(validate_block_commit_quorum(&with_it, &policy), 3);
        assert!(detail.contains("no classical key"), "{detail}");
    }

    // Two ready validators are not a quorum of four.
    let mut two = template.clone();
    for i in 0..2 {
        two.commit_signatures
            .push(composite_commit(&policy, &template, i));
    }
    assert_eq!(
        validate_block_commit_quorum(&two, &policy),
        Err(CommitValidationError::InsufficientQuorum {
            required: 3,
            got: 2
        })
    );
}

#[test]
fn up_to_version_5_commit_signatures_are_ml_dsa_as_before() {
    // The classical keys are registered and change nothing yet.
    let policy = policy(&[0, 1, 2, 3]);
    for version in [pqc_types::RULES_VERSION_V4, RULES_VERSION_V5] {
        let template = block(version);
        let mut block = template.clone();
        for i in 0..3 {
            block
                .commit_signatures
                .push(ml_dsa_commit(&policy, &template, i));
        }
        validate_block_commit_quorum(&block, &policy).expect("ML-DSA quorum");

        // A composite signature is not accepted before its height either:
        // one rule per height, the same on every node.
        let mut early = template.clone();
        for i in 0..3 {
            early
                .commit_signatures
                .push(composite_commit(&policy, &template, i));
        }
        invalid_signature_of(validate_block_commit_quorum(&early, &policy), 0);
    }
}

#[test]
fn the_policy_of_a_state_carries_the_classical_keys() {
    use pqc_types::validator::{ValidatorRecord, ValidatorStatus};
    let mut store = StateStore::new();
    for i in 0..N {
        let mut operator = [0u8; 32];
        operator.copy_from_slice(&address(i));
        store.insert_validator(ValidatorRecord {
            operator: pqc_types::Address(operator),
            node_id: format!("v{i}"),
            consensus_alg_id: AlgId::MlDsa65,
            consensus_pk: ml_dsa_public_key_from_seed(AlgId::MlDsa65, &seed(i)).expect("pk"),
            self_bond: 1,
            status: ValidatorStatus::Active,
            registered_height: 0,
            tombstoned: false,
        });
        if i != 3 {
            store.insert_classical_key(pqc_types::ValidatorClassicalKey {
                operator,
                composite_alg_id: AlgId::MlDsa65EcdsaP384,
                classical_pk: ecdsa_p384_public_key_from_seed(&classical_seed(i)).expect("pk"),
                registered_at_height: 0,
                retired: Vec::new(),
            });
        }
    }
    let policy = CommitQuorumPolicy::from_state_store(&store, None)
        .expect("policy")
        .expect("active validators")
        .with_distributed_preimage(0);
    let template = block(RULES_VERSION_V6);
    let mut block = template.clone();
    for i in 0..3 {
        block
            .commit_signatures
            .push(composite_commit(&policy, &template, i));
    }
    validate_block_commit_quorum(&block, &policy).expect("composite quorum from state");
    let validator_3 = policy.validator_by_address(&address(3)).expect("validator");
    assert!(policy
        .verification_key(validator_3, RULES_VERSION_V6)
        .is_err());
    assert_eq!(
        policy
            .verification_key(validator_3, RULES_VERSION_V5)
            .expect("ML-DSA key")
            .alg_id,
        AlgId::MlDsa65
    );
}
