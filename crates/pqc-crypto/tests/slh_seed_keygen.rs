// SPDX-License-Identifier: Apache-2.0
//! Deterministic SLH-DSA-SHAKE-192s key derivation from a wallet seed.

use pqc_crypto::{
    sign::{
        slh_dsa_shake_192s_keypair_from_seed, slh_dsa_shake_192s_sign, PublicKey, Signature,
        SignatureVerifier,
    },
    AlgId, PqVerifier,
};

#[test]
fn the_same_seed_gives_the_same_keypair_and_it_signs() {
    let seed = [0x42u8; 32];
    let Ok((pk, sk)) = slh_dsa_shake_192s_keypair_from_seed(&seed) else {
        panic!("keygen from seed");
    };
    assert_eq!(pk.len(), 48);
    assert_eq!(sk.len(), 96);
    assert_eq!(
        slh_dsa_shake_192s_keypair_from_seed(&seed).ok(),
        Some((pk.clone(), sk.clone()))
    );

    let message = b"long-lived attestation";
    let Ok(sig) = slh_dsa_shake_192s_sign(&sk, message) else {
        panic!("sign");
    };
    assert_eq!(sig.len(), 16_224);
    let public_key = PublicKey {
        alg_id: AlgId::SlhDsaShake192s,
        bytes: pk,
    };
    let signature = Signature {
        alg_id: AlgId::SlhDsaShake192s,
        bytes: sig,
    };
    assert!(PqVerifier.verify(&public_key, message, &signature).is_ok());
    assert!(PqVerifier
        .verify(&public_key, b"another message", &signature)
        .is_err());
}

#[test]
fn different_seeds_give_different_keys() {
    let a = slh_dsa_shake_192s_keypair_from_seed(&[1u8; 32]).ok();
    let b = slh_dsa_shake_192s_keypair_from_seed(&[2u8; 32]).ok();
    assert!(a.is_some() && b.is_some());
    assert_ne!(a, b);
}

#[test]
fn the_public_key_for_a_fixed_seed_is_pinned() {
    // A wallet restored from its mnemonic years later must find the same
    // co-signing key: this value may never change.
    let Ok((pk, _)) = slh_dsa_shake_192s_keypair_from_seed(&[0u8; 32]) else {
        panic!("keygen from seed");
    };
    assert_eq!(hex::encode(pk), PINNED_PK_FOR_ZERO_SEED);
}

const PINNED_PK_FOR_ZERO_SEED: &str =
    "9a529e7415e9b702d6a2f05c813a1e3f7fcb08263db2ded17d2e60a72804b83dc9a080edbcfd79945459ec22746ad94e";

// ── Hedged ML-DSA (FIPS 204 Algorithm 2 with fresh rnd) ────────────────────

#[test]
fn hedged_ml_dsa_signatures_differ_and_both_verify() {
    use pqc_crypto::sign::{
        ml_dsa_public_key_from_seed, ml_dsa_sign_with_seed, ml_dsa_sign_with_seed_hedged,
    };

    let seed = [0x17u8; 32];
    let message = b"same message, signed twice";
    for alg in [AlgId::MlDsa44, AlgId::MlDsa65, AlgId::MlDsa87] {
        let Ok(pk) = ml_dsa_public_key_from_seed(alg, &seed) else {
            panic!("public key");
        };
        let public_key = PublicKey {
            alg_id: alg,
            bytes: pk,
        };
        let (Ok(a), Ok(b)) = (
            ml_dsa_sign_with_seed_hedged(alg, &seed, message),
            ml_dsa_sign_with_seed_hedged(alg, &seed, message),
        ) else {
            panic!("hedged sign");
        };
        assert_ne!(a, b, "hedged signatures over one message must differ");
        for bytes in [a, b] {
            let signature = Signature { alg_id: alg, bytes };
            assert!(PqVerifier.verify(&public_key, message, &signature).is_ok());
        }

        // The deterministic variant is still what it says.
        assert_eq!(
            ml_dsa_sign_with_seed(alg, &seed, message).ok(),
            ml_dsa_sign_with_seed(alg, &seed, message).ok()
        );
    }
}
