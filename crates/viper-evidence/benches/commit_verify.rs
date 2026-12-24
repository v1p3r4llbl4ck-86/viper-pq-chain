// SPDX-License-Identifier: Apache-2.0
//! Is a block finalized by a validator set? (TASK-280)
//!
//! [`verify_block_by`] is the check a light client (`pqcd light sync`,
//! `pqcd light verify-tx`) and the offline evidence verifier make for every
//! block they trust: header consistency, then one composite ML-DSA-65 +
//! ECDSA P-384 commit signature per signer, the quorum of the set (more
//! than two thirds). The set sizes are 4 (the public test network), 16 and
//! 64; the block carries exactly the quorum of signatures, the fewest that
//! finalize it, and no transaction.
//!
//! Run with:
//!   cargo bench -p viper-evidence --bench commit_verify

#![allow(clippy::expect_used, clippy::unwrap_used)]

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};
use pqc_crypto::{
    composite_sign_hedged, ecdsa_p384_public_key_from_seed, ml_dsa_public_key_from_seed, AlgId,
};
use viper_evidence::{
    hashing, verify_block_by, EvidenceBlock, EvidenceCommitSig, EvidenceHeader, HexBytes,
    LightNetwork, RulesUpgrade, SignerEntry, SignerSet,
};

const HEIGHT: u64 = 100;
const FORK_DIGEST: [u8; 4] = [0x49, 0xa4, 0x3d, 0xb8];

fn seed(i: usize) -> [u8; 32] {
    let mut seed = [0x33; 32];
    seed[..8].copy_from_slice(&(i as u64).to_be_bytes());
    seed
}

fn address(i: usize) -> [u8; 32] {
    let mut address = [0xA0; 32];
    address[..8].copy_from_slice(&(i as u64).to_be_bytes());
    address
}

fn network() -> LightNetwork {
    LightNetwork {
        chain_id: "bench".into(),
        fork_digest: FORK_DIGEST,
        // Composite commit signatures (rules version 6) from block 5.
        schedule: (2u16..=6)
            .map(|rules_version| RulesUpgrade {
                rules_version,
                activation_height: u64::from(rules_version) - 1,
            })
            .collect(),
    }
}

/// Quorum of a BFT set of `n`: more than two thirds.
fn quorum(n: usize) -> usize {
    n * 2 / 3 + 1
}

fn signed_block(n: usize) -> (SignerSet, EvidenceBlock) {
    let members: Vec<SignerEntry> = (0..n)
        .map(|i| SignerEntry {
            address: HexBytes::from(address(i)),
            consensus_alg_id: AlgId::MlDsa65.as_u16(),
            consensus_pk: ml_dsa_public_key_from_seed(AlgId::MlDsa65, &seed(i))
                .expect("ML-DSA key")
                .into(),
            classical_pk: Some(
                ecdsa_p384_public_key_from_seed(&seed(i))
                    .expect("P-384 key")
                    .into(),
            ),
        })
        .collect();
    let set = SignerSet::from_members(&members).expect("signer set");
    let mut block = EvidenceBlock {
        header: EvidenceHeader {
            header_version: 6,
            height: HEIGHT,
            prev_hash: HexBytes::from([0x11; 32]),
            state_root: HexBytes::from([0x22; 32]),
            tx_root: HexBytes::from(hashing::tx_root(&Vec::<[u8; 32]>::new())),
            timestamp: 1_798_000_000_000_000_000,
            proposer: HexBytes::from(address(0)),
            extension_root: HexBytes::from([0x77; 32]),
        },
        tx_hashes: Vec::new(),
        commit_signatures: Vec::new(),
    };
    let hash = hashing::block_hash(&block);
    let digest = hashing::precommit_digest(&FORK_DIGEST, HEIGHT, 0, &hash);
    block.commit_signatures = (0..quorum(n))
        .map(|i| EvidenceCommitSig {
            validator_address: HexBytes::from(address(i)),
            sig_alg_id: AlgId::MlDsa65EcdsaP384.as_u16(),
            round: 0,
            signature: composite_sign_hedged(&seed(i), &digest)
                .expect("composite signature")
                .into(),
        })
        .collect();
    (set, block)
}

fn bench_commit_verify(c: &mut Criterion) {
    let network = network();
    let mut group = c.benchmark_group("commit_verify/composite_quorum");
    group.sample_size(20);
    for n in [4usize, 16, 64] {
        let (set, block) = signed_block(n);
        let finalized = verify_block_by(&network, &set, &block).expect("the block is finalized");
        assert_eq!(finalized.signed_by, quorum(n));
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, _| {
            b.iter(|| {
                verify_block_by(black_box(&network), black_box(&set), black_box(&block))
                    .expect("verify")
            });
        });
    }
    group.finish();
}

criterion_group!(benches, bench_commit_verify);
criterion_main!(benches);
