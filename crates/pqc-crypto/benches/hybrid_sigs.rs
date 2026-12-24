// SPDX-License-Identifier: Apache-2.0
//! Signatures the running network uses besides plain ML-DSA (TASK-280).
//!
//! - the composite ML-DSA-65 + ECDSA P-384 signature (`0x0030`, ADR-088)
//!   that every consensus message and commit carries from rules version 6;
//! - the SLH-DSA-SHAKE-192s signature (`0x0021`) that long-lived
//!   attestations carry as a co-signature (`attestation_create_lt`).
//!
//! Run with:
//!   cargo bench -p pqc-crypto --features pq-verifier --bench hybrid_sigs
//!
//! `scripts/bench-all.sh` runs it and collects the numbers.

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use pqc_crypto::{
    composite_public_key_from_seed, composite_sign_hedged,
    sign::{PublicKey, Signature, SignatureVerifier},
    slh_dsa_shake_192s_generate, slh_dsa_shake_192s_sign, AlgId, MlDsaVerifier, PqVerifier,
};

/// A 32-byte digest: what a commit or a vote signs (a tagged hash).
const DIGEST: [u8; 32] = [0x5C; 32];
/// A representative transaction preimage (prefix + CBOR body).
const PREIMAGE: [u8; 256] = [0xA7; 256];
const SEED: [u8; 32] = [0x42; 32];

fn bench_composite(c: &mut Criterion) {
    let pk = composite_public_key_from_seed(&SEED).expect("composite public key");
    let sig = composite_sign_hedged(&SEED, &DIGEST).expect("composite signature");
    let public_key = PublicKey {
        alg_id: AlgId::MlDsa65EcdsaP384,
        bytes: pk,
    };
    let signature = Signature {
        alg_id: AlgId::MlDsa65EcdsaP384,
        bytes: sig,
    };
    MlDsaVerifier
        .verify(&public_key, &DIGEST, &signature)
        .expect("the composite signature verifies");

    c.bench_function("composite_mldsa65_p384/sign", |b| {
        b.iter(|| composite_sign_hedged(black_box(&SEED), black_box(&DIGEST)).expect("sign"));
    });
    c.bench_function("composite_mldsa65_p384/verify", |b| {
        b.iter(|| {
            MlDsaVerifier
                .verify(
                    black_box(&public_key),
                    black_box(&DIGEST),
                    black_box(&signature),
                )
                .expect("verify");
        });
    });
}

fn bench_slh_dsa_192s(c: &mut Criterion) {
    let (pk, sk) = slh_dsa_shake_192s_generate().expect("SLH-DSA key");
    let sig = slh_dsa_shake_192s_sign(&sk, &PREIMAGE).expect("SLH-DSA signature");
    let public_key = PublicKey {
        alg_id: AlgId::SlhDsaShake192s,
        bytes: pk,
    };
    let signature = Signature {
        alg_id: AlgId::SlhDsaShake192s,
        bytes: sig,
    };
    PqVerifier
        .verify(&public_key, &PREIMAGE, &signature)
        .expect("the SLH-DSA signature verifies");

    let mut group = c.benchmark_group("slh_dsa_shake_192s");
    // Signing takes hundreds of milliseconds: ten samples are enough.
    group.sample_size(10);
    group.bench_function("sign", |b| {
        b.iter(|| slh_dsa_shake_192s_sign(black_box(&sk), black_box(&PREIMAGE)).expect("sign"));
    });
    group.finish();
    c.bench_function("slh_dsa_shake_192s/verify", |b| {
        b.iter(|| {
            PqVerifier
                .verify(
                    black_box(&public_key),
                    black_box(&PREIMAGE),
                    black_box(&signature),
                )
                .expect("verify");
        });
    });
}

criterion_group!(benches, bench_composite, bench_slh_dsa_192s);
criterion_main!(benches);
