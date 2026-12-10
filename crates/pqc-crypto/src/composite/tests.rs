// SPDX-License-Identifier: Apache-2.0
//! Tests of the composite ML-DSA-65 + ECDSA P-384 signature (ADR-088).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use ml_dsa::{MlDsa65, Seed};
use p384::ecdsa::signature::Signer;

use super::backend::verify_parts;
use super::*;
use crate::{
    sign::{PublicKey, Signature, SignatureVerifier},
    AlgId, CryptoError, MlDsaVerifier,
};

const SEED: [u8; 32] = [0x42; 32];
const MESSAGE: &[u8] = b"a block of viper-testnet-7";

fn keypair() -> (Vec<u8>, Vec<u8>) {
    let pk = composite_public_key_from_seed(&SEED).unwrap();
    let sig = composite_sign_hedged(&SEED, MESSAGE).unwrap();
    (pk, sig)
}

fn failed(result: Result<(), CryptoError>) -> bool {
    matches!(result, Err(CryptoError::VerificationFailed))
}

#[test]
fn sizes_are_the_sum_of_the_parts() {
    let (pk, sig) = keypair();
    assert_eq!(pk.len(), 2_049);
    assert_eq!(sig.len(), 3_405);
    assert_eq!(pk[ML_DSA_65_PK_LEN], 0x04, "uncompressed point");
    let (ml_dsa_pk, ecdsa_pk) = composite_public_key_split(&pk).unwrap();
    assert_eq!(
        ml_dsa_pk,
        crate::ml_dsa_public_key_from_seed(AlgId::MlDsa65, &SEED).unwrap()
    );
    assert_eq!(ecdsa_pk, ecdsa_p384_public_key_from_seed(&SEED).unwrap());
    assert_eq!(composite_public_key_join(ml_dsa_pk, ecdsa_pk).unwrap(), pk);
}

#[test]
fn a_signature_with_both_halves_valid_verifies() {
    let (pk, sig) = keypair();
    composite_verify(&pk, MESSAGE, &sig).unwrap();
    // And through the verifier the node uses.
    MlDsaVerifier
        .verify(
            &PublicKey {
                alg_id: AlgId::MlDsa65EcdsaP384,
                bytes: pk,
            },
            MESSAGE,
            &Signature {
                alg_id: AlgId::MlDsa65EcdsaP384,
                bytes: sig,
            },
        )
        .unwrap();
}

#[test]
fn hedged_signatures_differ_and_all_verify() {
    let pk = composite_public_key_from_seed(&SEED).unwrap();
    let first = composite_sign_hedged(&SEED, MESSAGE).unwrap();
    let second = composite_sign_hedged(&SEED, MESSAGE).unwrap();
    assert_ne!(first[..ML_DSA_65_SIG_LEN], second[..ML_DSA_65_SIG_LEN]);
    assert_ne!(first[ML_DSA_65_SIG_LEN..], second[ML_DSA_65_SIG_LEN..]);
    composite_verify(&pk, MESSAGE, &first).unwrap();
    composite_verify(&pk, MESSAGE, &second).unwrap();
}

#[test]
fn an_invalid_ml_dsa_half_fails_whatever_the_ecdsa_half() {
    let (pk, mut sig) = keypair();
    sig[10] ^= 0x01;
    assert!(failed(composite_verify(&pk, MESSAGE, &sig)));
}

#[test]
fn an_invalid_ecdsa_half_fails_whatever_the_ml_dsa_half() {
    let (pk, mut sig) = keypair();
    // In `r`.
    sig[ML_DSA_65_SIG_LEN + 5] ^= 0x01;
    assert!(failed(composite_verify(&pk, MESSAGE, &sig)));
    // In `s`.
    let (_, mut sig) = keypair();
    let last = sig.len() - 1;
    sig[last] ^= 0x01;
    assert!(failed(composite_verify(&pk, MESSAGE, &sig)));
}

#[test]
fn each_half_must_be_of_the_key_it_is_checked_against() {
    let (pk, sig) = keypair();
    let other_seed = [0x43; 32];
    let other_pk = composite_public_key_from_seed(&other_seed).unwrap();
    // Right ML-DSA key, somebody else's P-384 key; and the other way round.
    let (ml_dsa_pk, ecdsa_pk) = composite_public_key_split(&pk).unwrap();
    let (other_ml_dsa_pk, other_ecdsa_pk) = composite_public_key_split(&other_pk).unwrap();
    let mixed = composite_public_key_join(ml_dsa_pk, other_ecdsa_pk).unwrap();
    assert!(failed(composite_verify(&mixed, MESSAGE, &sig)));
    let mixed = composite_public_key_join(other_ml_dsa_pk, ecdsa_pk).unwrap();
    assert!(failed(composite_verify(&mixed, MESSAGE, &sig)));
    // A signature made with two seeds verifies under the two keys only.
    let two = composite_sign_hedged_with_seeds(&SEED, &other_seed, MESSAGE).unwrap();
    let joined = composite_public_key_join(ml_dsa_pk, other_ecdsa_pk).unwrap();
    composite_verify(&joined, MESSAGE, &two).unwrap();
    assert!(failed(composite_verify(&pk, MESSAGE, &two)));
}

#[test]
fn a_signature_does_not_verify_for_another_message() {
    let (pk, sig) = keypair();
    assert!(failed(composite_verify(&pk, b"another block", &sig)));
    let other = composite_sign_hedged(&SEED, b"another block").unwrap();
    assert!(failed(composite_verify(&pk, MESSAGE, &other)));
    // Halves of two signatures over two messages do not combine.
    let mut spliced = sig[..ML_DSA_65_SIG_LEN].to_vec();
    spliced.extend_from_slice(&other[ML_DSA_65_SIG_LEN..]);
    assert!(failed(composite_verify(&pk, MESSAGE, &spliced)));
    assert!(failed(composite_verify(&pk, b"another block", &spliced)));
}

/// The ML-DSA half of a composite signature is not an ML-DSA-65 signature
/// of the message, and the other way round: nobody can strip the classical
/// half and present the rest as the validator's plain signature, nor wrap a
/// plain signature into a composite.
#[test]
fn a_component_cannot_be_stripped_and_used_alone() {
    let (pk, sig) = keypair();
    let (ml_dsa_pk, ecdsa_pk) = composite_public_key_split(&pk).unwrap();
    let (ml_dsa_sig, ecdsa_sig) = composite_signature_split(&sig).unwrap();

    // The ML-DSA half, presented as a plain ML-DSA-65 signature.
    let plain_key = PublicKey {
        alg_id: AlgId::MlDsa65,
        bytes: ml_dsa_pk.to_vec(),
    };
    let stripped = Signature {
        alg_id: AlgId::MlDsa65,
        bytes: ml_dsa_sig.to_vec(),
    };
    assert!(MlDsaVerifier
        .verify(&plain_key, MESSAGE, &stripped)
        .is_err());
    // Not even over the message representative: its ML-DSA context is the
    // composite label, a plain signature has the empty context.
    let representative = composite_message_representative(MESSAGE, &[]).unwrap();
    assert!(MlDsaVerifier
        .verify(&plain_key, &representative, &stripped)
        .is_err());

    // The ECDSA half, presented as a plain ECDSA signature of the message.
    use p384::ecdsa::signature::Verifier;
    let ecdsa_key = p384::ecdsa::VerifyingKey::from_sec1_bytes(ecdsa_pk).unwrap();
    let ecdsa_only = p384::ecdsa::Signature::from_slice(ecdsa_sig).unwrap();
    assert!(ecdsa_key.verify(MESSAGE, &ecdsa_only).is_err());

    // A plain ML-DSA-65 signature of the message, wrapped with a valid
    // ECDSA half: not a composite signature.
    let plain = crate::ml_dsa_sign_with_seed(AlgId::MlDsa65, &SEED, MESSAGE).unwrap();
    MlDsaVerifier
        .verify(
            &plain_key,
            MESSAGE,
            &Signature {
                alg_id: AlgId::MlDsa65,
                bytes: plain.clone(),
            },
        )
        .unwrap();
    let mut wrapped = plain;
    wrapped.extend_from_slice(ecdsa_sig);
    assert!(failed(composite_verify(&pk, MESSAGE, &wrapped)));

    // And the algorithm identifiers are not interchangeable in the verifier.
    let composite_key = PublicKey {
        alg_id: AlgId::MlDsa65EcdsaP384,
        bytes: pk.clone(),
    };
    assert!(MlDsaVerifier
        .verify(&composite_key, MESSAGE, &stripped)
        .is_err());
    assert!(MlDsaVerifier
        .verify(
            &plain_key,
            MESSAGE,
            &Signature {
                alg_id: AlgId::MlDsa65EcdsaP384,
                bytes: sig,
            }
        )
        .is_err());
}

/// Both halves made correctly, but over a message representative with
/// another prefix or another label: the signature of another protocol, or
/// of another composite algorithm, is not accepted.
#[test]
fn a_wrong_prefix_or_label_is_rejected() {
    let pk = composite_public_key_from_seed(&SEED).unwrap();
    let good = composite_message_representative(MESSAGE, &[]).unwrap();
    let sign_over = |representative: &[u8], label: &[u8]| -> Vec<u8> {
        let ml_dsa_key = ml_dsa::SigningKey::<MlDsa65>::from_seed(&Seed::from(SEED));
        let ml_dsa_sig = ml_dsa_key
            .expanded_key()
            .sign_deterministic(representative, label)
            .unwrap();
        // The same scalar the module derives.
        let scalar: [u8; 48] = crate::hash::shake256_n(&[ECDSA_P384_SEED_DOMAIN, &SEED, &[0u8]]);
        let ecdsa_key = p384::ecdsa::SigningKey::from_slice(&scalar).unwrap();
        let ecdsa_sig: p384::ecdsa::Signature = ecdsa_key.sign(representative);
        let mut out = ml_dsa_sig.encode().as_slice().to_vec();
        out.extend_from_slice(&ecdsa_sig.normalize_s().to_bytes());
        out
    };
    // The helper signs like the module does.
    composite_verify(
        &pk,
        MESSAGE,
        &sign_over(&good, COMPOSITE_LABEL_MLDSA65_ECDSA_P384),
    )
    .unwrap();

    let mut wrong_prefix = good.clone();
    wrong_prefix[0] ^= 0x20;
    assert!(failed(composite_verify(
        &pk,
        MESSAGE,
        &sign_over(&wrong_prefix, COMPOSITE_LABEL_MLDSA65_ECDSA_P384)
    )));

    let other_label = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512";
    let mut wrong_label = COMPOSITE_PREFIX.to_vec();
    wrong_label.extend_from_slice(other_label);
    wrong_label.extend_from_slice(&good[COMPOSITE_PREFIX.len() + other_label.len()..]);
    assert!(failed(composite_verify(
        &pk,
        MESSAGE,
        &sign_over(&wrong_label, other_label)
    )));
    // Right representative, ML-DSA context of a plain signature.
    assert!(failed(composite_verify(
        &pk,
        MESSAGE,
        &sign_over(&good, b"")
    )));
    // A context that is not the empty one this chain uses.
    let with_ctx = composite_message_representative(MESSAGE, b"ctx").unwrap();
    assert!(failed(composite_verify(
        &pk,
        MESSAGE,
        &sign_over(&with_ctx, COMPOSITE_LABEL_MLDSA65_ECDSA_P384)
    )));
}

/// `(r, s)` and `(r, n - s)` verify alike in plain ECDSA. Only the lower
/// `s` is a composite signature here: one signature, one encoding.
#[test]
fn the_other_s_is_not_accepted() {
    let (pk, sig) = keypair();
    let (ml_dsa_sig, ecdsa_sig) = composite_signature_split(&sig).unwrap();
    let low = p384::ecdsa::Signature::from_slice(ecdsa_sig).unwrap();
    let (r, s) = low.split_scalars();
    let high = p384::ecdsa::Signature::from_scalars(r, -*s).unwrap();
    assert_ne!(high, low);
    assert_eq!(high.normalize_s(), low);
    let mut malleated = ml_dsa_sig.to_vec();
    malleated.extend_from_slice(&high.to_bytes());
    assert!(failed(composite_verify(&pk, MESSAGE, &malleated)));
    // The same bytes pass when the rule is off: it is the rule that
    // refuses them, not a broken signature.
    let (ml_dsa_pk, ecdsa_pk) = composite_public_key_split(&pk).unwrap();
    verify_parts(
        ml_dsa_pk,
        ecdsa_pk,
        MESSAGE,
        &[],
        ml_dsa_sig,
        &high.to_bytes(),
        false,
    )
    .unwrap();
}

#[test]
fn malformed_keys_and_signatures_are_errors_not_panics() {
    let (pk, sig) = keypair();
    for len in [0, 1, 96, 3_309, sig.len() - 1, sig.len() + 1] {
        let mut bytes = sig.clone();
        bytes.resize(len, 0);
        assert!(matches!(
            composite_verify(&pk, MESSAGE, &bytes),
            Err(CryptoError::InvalidSignatureSize)
        ));
    }
    for len in [0, 1_952, pk.len() - 1, pk.len() + 1] {
        let mut bytes = pk.clone();
        bytes.resize(len, 0);
        assert!(matches!(
            composite_verify(&bytes, MESSAGE, &sig),
            Err(CryptoError::InvalidKeySize)
        ));
    }
    // A compressed or hybrid point tag where the uncompressed one belongs.
    for tag in [0x00, 0x02, 0x03, 0x06] {
        let mut bytes = pk.clone();
        bytes[ML_DSA_65_PK_LEN] = tag;
        assert!(composite_verify(&bytes, MESSAGE, &sig).is_err());
    }
    // A point that is not on the curve.
    let mut bytes = pk.clone();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    assert!(failed(composite_verify(&bytes, MESSAGE, &sig)));
    // r = 0, s = 0, and values at or above the group order.
    for filler in [0x00u8, 0xFF] {
        let mut bytes = sig.clone();
        for b in &mut bytes[ML_DSA_65_SIG_LEN..] {
            *b = filler;
        }
        assert!(failed(composite_verify(&pk, MESSAGE, &bytes)));
    }
    assert!(composite_message_representative(MESSAGE, &[0u8; 256]).is_none());
}

#[test]
fn the_message_representative_is_the_one_of_the_draft() {
    let representative = composite_message_representative(b"abc", &[]).unwrap();
    assert_eq!(
        hex::encode(&representative[..32]),
        "436f6d706f73697465416c676f726974686d5369676e61747572657332303235"
    );
    assert_eq!(
        &representative[32..65],
        b"COMPSIG-MLDSA65-ECDSA-P384-SHA512"
    );
    assert_eq!(representative[65], 0, "len(ctx)");
    // SHA-512("abc"), FIPS 180-4 example.
    assert_eq!(
        hex::encode(&representative[66..]),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
    assert_eq!(representative.len(), 32 + 33 + 1 + 64);
}

// ── Vectors ──────────────────────────────────────────────────────────────────

#[derive(serde::Deserialize, serde::Serialize)]
struct OwnVector {
    seed: String,
    message: String,
    public_key: String,
    signature: String,
}

const OWN_VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/viper_composite_mldsa65_ecdsa_p384.json"
);

fn own_vector_inputs() -> Vec<([u8; 32], Vec<u8>)> {
    vec![
        ([0u8; 32], Vec::new()),
        ([0x42; 32], MESSAGE.to_vec()),
        (
            core::array::from_fn(|i| i as u8),
            (0u16..600).map(|i| (i % 251) as u8).collect(),
        ),
    ]
}

fn compute_own_vectors() -> Vec<OwnVector> {
    own_vector_inputs()
        .into_iter()
        .map(|(seed, message)| OwnVector {
            seed: hex::encode(seed),
            public_key: hex::encode(composite_public_key_from_seed(&seed).unwrap()),
            signature: hex::encode(composite_sign_deterministic(&seed, &message).unwrap()),
            message: hex::encode(message),
        })
        .collect()
}

/// Deterministic vectors of this implementation: key derivation and the
/// deterministic signature, byte for byte. A change here changes what
/// every wallet and validator derives from its seed.
#[test]
fn deterministic_vectors_are_pinned() {
    let computed = compute_own_vectors();
    if std::env::var_os("VIPER_WRITE_VECTORS").is_some() {
        std::fs::write(
            OWN_VECTORS,
            serde_json::to_string_pretty(&computed).unwrap(),
        )
        .unwrap();
    }
    let committed: Vec<OwnVector> =
        serde_json::from_str(&std::fs::read_to_string(OWN_VECTORS).unwrap()).unwrap();
    assert_eq!(committed.len(), computed.len());
    for (committed, computed) in committed.iter().zip(&computed) {
        assert_eq!(committed.seed, computed.seed);
        assert_eq!(committed.message, computed.message);
        assert_eq!(committed.public_key, computed.public_key);
        assert_eq!(committed.signature, computed.signature);
        composite_verify(
            &hex::decode(&committed.public_key).unwrap(),
            &hex::decode(&committed.message).unwrap(),
            &hex::decode(&committed.signature).unwrap(),
        )
        .unwrap();
    }
}

#[derive(serde::Deserialize)]
#[allow(non_snake_case)]
struct LampsVector {
    m: String,
    ctx: String,
    pk: String,
    s: String,
    sWithContext: String,
}

/// A signature of the draft's own test vectors for
/// `id-MLDSA65-ECDSA-P384-SHA512` verifies here once its ECDSA half is
/// re-encoded from DER to `r || s`: the message representative, the ML-DSA
/// context and the hash inside ECDSA are the draft's. (The vector's `s`
/// may be in the upper half, which this chain refuses; the check below
/// runs with that rule off and then says which half it was.)
#[test]
fn a_signature_of_the_draft_test_vectors_verifies() {
    let vector: LampsVector = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/lamps_mldsa65_ecdsa_p384.json"
    )))
    .unwrap();
    let pk = hex::decode(vector.pk).unwrap();
    let message = hex::decode(vector.m).unwrap();
    let (ml_dsa_pk, ecdsa_pk) = composite_public_key_split(&pk).unwrap();
    for (signature, ctx) in [
        (vector.s, Vec::new()),
        (vector.sWithContext, hex::decode(vector.ctx).unwrap()),
    ] {
        let signature = hex::decode(signature).unwrap();
        let (ml_dsa_sig, der) = signature.split_at(ML_DSA_65_SIG_LEN);
        let ecdsa_sig = p384::ecdsa::Signature::from_der(der).unwrap();
        verify_parts(
            ml_dsa_pk,
            ecdsa_pk,
            &message,
            &ctx,
            ml_dsa_sig,
            &ecdsa_sig.to_bytes(),
            false,
        )
        .unwrap();
        // With the lower `s` it is a signature this chain accepts as is
        // (for the empty context, the only one it uses).
        let mut ours = ml_dsa_sig.to_vec();
        ours.extend_from_slice(&ecdsa_sig.normalize_s().to_bytes());
        if ctx.is_empty() {
            composite_verify(&pk, &message, &ours).unwrap();
        } else {
            assert!(failed(composite_verify(&pk, &message, &ours)));
        }
        // And not for another message.
        assert!(verify_parts(
            ml_dsa_pk,
            ecdsa_pk,
            b"The quick brown fox",
            &ctx,
            ml_dsa_sig,
            &ecdsa_sig.to_bytes(),
            false,
        )
        .is_err());
    }
}

/// The figure behind `benchmark_verify_per_sec` of the registry entry:
/// composite verifications per second next to ML-DSA-65 ones, on this
/// machine. Run it in release mode:
/// `cargo test --release -p pqc-crypto --all-features -- --ignored --nocapture verifications_per_second`.
#[test]
#[ignore = "a measurement, not a check"]
fn verifications_per_second() {
    use std::time::Instant;
    let preimage = [0x5Au8; 32];
    let (pk, _) = keypair();
    let sig = composite_sign_deterministic(&SEED, &preimage).unwrap();
    let ml_pk = crate::ml_dsa_public_key_from_seed(AlgId::MlDsa65, &SEED).unwrap();
    let ml_sig = crate::ml_dsa_sign_with_seed(AlgId::MlDsa65, &SEED, &preimage).unwrap();
    let rate = |alg_id: AlgId, pk: &[u8], sig: &[u8]| {
        let pk = PublicKey {
            alg_id,
            bytes: pk.to_vec(),
        };
        let sig = Signature {
            alg_id,
            bytes: sig.to_vec(),
        };
        let start = Instant::now();
        let mut n = 0u32;
        while start.elapsed().as_secs_f64() < 3.0 {
            MlDsaVerifier.verify(&pk, &preimage, &sig).unwrap();
            n += 1;
        }
        f64::from(n) / start.elapsed().as_secs_f64()
    };
    let ml_dsa = rate(AlgId::MlDsa65, &ml_pk, &ml_sig);
    let composite = rate(AlgId::MlDsa65EcdsaP384, &pk, &sig);
    println!(
        "ML-DSA-65: {ml_dsa:.0} verifications/s; composite ML-DSA-65 + ECDSA P-384: \
         {composite:.0}/s; ratio {:.4}",
        composite / ml_dsa
    );
}
