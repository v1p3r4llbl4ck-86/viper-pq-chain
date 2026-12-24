// SPDX-License-Identifier: Apache-2.0
//! One step of a light client on the sync-committee path (TASK-280):
//! [`verify_quorum`] of a compact header and the attestation of its
//! committee (SPEC-LIGHT-CLIENT-001 §4), with composite ML-DSA-65 + ECDSA
//! P-384 signatures as on the public test network. The attestation carries
//! exactly the quorum of signatures. Committee sizes 4 and 16.
//!
//! Run with:
//!   cargo bench -p pqc-light-client --bench light_verify

#![allow(clippy::expect_used, clippy::unwrap_used)]

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};
use pqc_crypto::{composite_public_key_from_seed, composite_sign_hedged, AlgId};
use pqc_light_client::{
    quorum_for, verify_quorum, CommitteeMember, CompactHeader, LightClientAttestation,
};

const FORK_DIGEST: [u8; 4] = [0x49, 0xa4, 0x3d, 0xb8];

fn seed(i: usize) -> [u8; 32] {
    let mut seed = [0x44; 32];
    seed[..8].copy_from_slice(&(i as u64).to_be_bytes());
    seed
}

fn header() -> CompactHeader {
    CompactHeader {
        header_version: 12,
        height: 37_000,
        prev_hash: [0x11; 32],
        state_root: [0x22; 32],
        tx_root: [0x33; 32],
        extension_root: [0x44; 32],
        epoch: 616,
    }
}

fn attested(n: usize) -> (Vec<CommitteeMember>, LightClientAttestation) {
    let header = header();
    let committee: Vec<CommitteeMember> = (0..n)
        .map(|i| CommitteeMember {
            alg_id: AlgId::MlDsa65EcdsaP384,
            public_key: composite_public_key_from_seed(&seed(i)).expect("composite key"),
        })
        .collect();
    let preimage = header.preimage(FORK_DIGEST);
    let sigs = (0..quorum_for(n))
        .map(|i| {
            (
                u8::try_from(i).expect("small committee"),
                composite_sign_hedged(&seed(i), &preimage).expect("signature"),
            )
        })
        .collect();
    let attestation = LightClientAttestation {
        epoch: header.epoch,
        header_root: header.header_root(FORK_DIGEST),
        sigs,
        agg_proof: None,
    };
    (committee, attestation)
}

fn bench_verify_quorum(c: &mut Criterion) {
    let header = header();
    let mut group = c.benchmark_group("light_client/verify_quorum");
    group.sample_size(20);
    for n in [4usize, 16] {
        let (committee, attestation) = attested(n);
        assert_eq!(
            verify_quorum(&header, &committee, &attestation, FORK_DIGEST).expect("quorum"),
            quorum_for(n)
        );
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, _| {
            b.iter(|| {
                verify_quorum(
                    black_box(&header),
                    black_box(&committee),
                    black_box(&attestation),
                    FORK_DIGEST,
                )
                .expect("verify")
            });
        });
    }
    group.finish();
}

criterion_group!(benches, bench_verify_quorum);
criterion_main!(benches);
