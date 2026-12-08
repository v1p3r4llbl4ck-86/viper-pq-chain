// SPDX-License-Identifier: BUSL-1.1
//! The offline verifier (`viper-evidence`) against this crate.
//!
//! The verifier does not depend on `pqc-consensus`: it re-implements the
//! block hash, the transaction root, the quorum size and the two digests a
//! validator may sign to commit a block. These tests require both sides to
//! produce the same bytes, and a block this crate accepts as finalized to
//! carry signatures over the digest the verifier computes.

use pqc_crypto::{ml_dsa_public_key_from_seed, ml_dsa_sign_with_seed, AlgId};
use pqc_types::account::Address;
use pqc_types::block::{Block, BlockHash, BlockHeader, CommitSig};
use pqc_types::transaction::TxHash;
use pqc_types::ForkDigest;
use viper_evidence::{hashing, EvidenceBlock, GenesisValidator};

use crate::commit::{
    commit_preimage, commit_preimage_for_mode, validate_block_commit_quorum, CommitPreimageMode,
    CommitQuorumPolicy, CommitValidator,
};
use crate::engine::{compute_block_hash, compute_tx_root};
use crate::round::{vote_preimage, VoteStep};

fn blocks() -> Vec<Block> {
    let block = |header_version: u16, height: u64, txs: usize, proposer_len: usize| Block {
        header: BlockHeader {
            header_version,
            height,
            prev_hash: BlockHash([height as u8; 32]),
            state_root: BlockHash([0x5A ^ height as u8; 32]),
            tx_root: BlockHash(compute_tx_root(
                &(0..txs).map(|i| TxHash([i as u8; 32])).collect::<Vec<_>>(),
            )),
            timestamp: 1_796_688_000_000_000_000u64.wrapping_add(height),
            proposer: vec![0xA0; proposer_len],
            extension_root: pqc_types::block::empty_extension_root(),
        },
        tx_hashes: (0..txs).map(|i| TxHash([i as u8; 32])).collect(),
        commit_signatures: Vec::new(),
    };
    vec![
        block(1, 1, 0, 32),
        block(1, 2, 1, 32),
        block(2, 2_400, 3, 32),
        block(3, 2_500, 17, 32),
        block(4, u64::MAX, 2, 0),
        Block {
            header: BlockHeader {
                extension_root: [0x77; 32],
                timestamp: 1_796_688_000,
                ..block(1, 9, 0, 32).header
            },
            ..block(1, 9, 5, 32)
        },
    ]
}

#[test]
fn block_hash_and_tx_root_agree() {
    for block in blocks() {
        let evidence = EvidenceBlock::from(&block);
        assert_eq!(
            hashing::block_hash(&evidence),
            compute_block_hash(&block).0,
            "block {}",
            block.header.height
        );
        let hashes: Vec<[u8; 32]> = block.tx_hashes.iter().map(|h| h.0).collect();
        assert_eq!(hashing::tx_root(&hashes), compute_tx_root(&block.tx_hashes));
        assert_eq!(
            hashing::tx_root(
                &evidence
                    .tx_hashes
                    .iter()
                    .map(|h| h.as_slice())
                    .collect::<Vec<_>>()
            ),
            compute_tx_root(&block.tx_hashes)
        );
        // Through JSON and back, as an evidence file carries it.
        let json = serde_json::to_string(&evidence).expect("encode");
        let back: EvidenceBlock = serde_json::from_str(&json).expect("decode");
        assert_eq!(hashing::block_hash(&back), compute_block_hash(&block).0);
    }
}

#[test]
fn commit_and_precommit_digests_agree() {
    let forks = [
        ForkDigest::viper_research_1(),
        ForkDigest([0x49, 0xa4, 0x3d, 0xb8]),
        ForkDigest([0; 4]),
    ];
    for fork in forks {
        for block in blocks() {
            let hash = compute_block_hash(&block);
            let height = block.header.height;
            assert_eq!(
                hashing::legacy_commit_digest(&fork.0, height, &hash.0).as_slice(),
                commit_preimage(&fork, height, &hash).as_slice()
            );
            assert_eq!(
                hashing::legacy_commit_digest(&fork.0, height, &hash.0).as_slice(),
                commit_preimage_for_mode(&fork, CommitPreimageMode::Legacy, height, &hash)
                    .as_slice()
            );
            for round in [0u32, 1, 7, u32::MAX] {
                let precommit = hashing::precommit_digest(&fork.0, height, round, &hash.0);
                assert_eq!(
                    precommit,
                    vote_preimage(&fork, height, round, VoteStep::Precommit, &hash.0)
                );
                assert_eq!(
                    precommit.as_slice(),
                    commit_preimage_for_mode(
                        &fork,
                        CommitPreimageMode::Distributed { round },
                        height,
                        &hash
                    )
                    .as_slice()
                );
                // A prevote is never a commit.
                assert_ne!(
                    precommit,
                    vote_preimage(&fork, height, round, VoteStep::Prevote, &hash.0)
                );
            }
        }
    }
    assert_eq!(hashing::VOTE_STEP_PRECOMMIT, VoteStep::Precommit as u8);
    assert_eq!(
        hashing::LEGACY_COMMIT_DOMAIN,
        crate::commit::LEGACY_COMMIT_DOMAIN_TAG
    );
    assert_eq!(hashing::VOTE_DOMAIN, crate::round::VOTE_DOMAIN_TAG);
}

#[test]
fn quorum_size_agrees() {
    for n in 0..=200usize {
        assert_eq!(
            viper_evidence::verify::quorum_size(n),
            crate::quorum_size(n),
            "n={n}"
        );
    }
}

#[test]
fn fork_digest_of_a_validator_set_agrees() {
    let validators: Vec<(Address, AlgId, Vec<u8>)> = (0u8..5)
        .map(|i| {
            (
                Address([0xF0 - i; 32]),
                if i.is_multiple_of(2) {
                    AlgId::MlDsa65
                } else {
                    AlgId::MlDsa87
                },
                vec![i; 1952 + usize::from(i)],
            )
        })
        .collect();
    let anchor: Vec<GenesisValidator> = validators
        .iter()
        .map(|(address, alg, pk)| GenesisValidator::new(address.as_bytes(), alg.as_u16(), pk))
        .collect();
    let root = hashing::genesis_validators_root(&anchor);
    assert_eq!(
        root,
        pqc_types::fork::compute_genesis_validators_root(&validators)
    );
    for fork_version in [1u32, 2, u32::MAX] {
        assert_eq!(
            hashing::fork_digest(fork_version, &root),
            ForkDigest::from_genesis_validators(fork_version, &validators).0
        );
    }
}

/// A block this crate accepts as finalized, in either preimage mode, carries
/// signatures over exactly the digest the verifier computes.
#[test]
fn a_block_finalized_here_is_signed_over_the_verifier_digest() {
    let fork = ForkDigest([0x49, 0xa4, 0x3d, 0xb8]);
    let seeds: Vec<[u8; 32]> = (0u8..4).map(|i| [0x10 + i; 32]).collect();
    let validators: Vec<CommitValidator> = seeds
        .iter()
        .enumerate()
        .map(|(i, seed)| CommitValidator {
            node_id: format!("validator-{i}"),
            address: vec![0xA0 + i as u8; 32],
            sig_alg_id: AlgId::MlDsa65,
            public_key: ml_dsa_public_key_from_seed(AlgId::MlDsa65, seed).expect("public key"),
        })
        .collect();
    let template = blocks().remove(3);
    let evidence_hash = hashing::block_hash(&EvidenceBlock::from(&template));
    let height = template.header.height;

    for legacy in [true, false] {
        let mut block = template.clone();
        block.commit_signatures = seeds
            .iter()
            .enumerate()
            .take(3)
            .map(|(i, seed)| {
                let round = i as u32;
                // Signed over the verifier's digest, checked by this crate.
                let digest = if legacy {
                    hashing::legacy_commit_digest(&fork.0, height, &evidence_hash)
                } else {
                    hashing::precommit_digest(&fork.0, height, round, &evidence_hash)
                };
                CommitSig {
                    validator_address: vec![0xA0 + i as u8; 32],
                    sig_alg_id: AlgId::MlDsa65,
                    round,
                    signature: ml_dsa_sign_with_seed(AlgId::MlDsa65, seed, &digest)
                        .expect("signature"),
                }
            })
            .collect();
        let policy = CommitQuorumPolicy::new(validators.clone(), None)
            .expect("policy")
            .with_fork_digest(fork);
        let policy = if legacy {
            policy
        } else {
            policy.with_distributed_preimage(0)
        };
        assert_eq!(policy.quorum_threshold(), 3);
        assert_eq!(
            validate_block_commit_quorum(&block, &policy),
            Ok(()),
            "legacy={legacy}"
        );

        // And the other mode refuses them: the two digests are not interchangeable.
        let other = CommitQuorumPolicy::new(validators.clone(), None)
            .expect("policy")
            .with_fork_digest(fork);
        let other = if legacy {
            other.with_distributed_preimage(0)
        } else {
            other
        };
        assert!(validate_block_commit_quorum(&block, &other).is_err());
    }
}
