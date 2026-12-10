// SPDX-License-Identifier: BUSL-1.1
//! cargo-fuzz target: the decoders and the verifier of the composite
//! signature ML-DSA-65 + ECDSA P-384 (ADR-088).
//!
//! From rules version 6 every proposal, vote and commit signature a node
//! receives from a peer is a composite, and from version 5 a transaction
//! may be signed with one and may register a validator's classical key.
//! All of it reaches these functions as bytes an adversary chose.
//!
//! # Running
//!
//! ```bash
//! cargo +nightly fuzz run fuzz_composite_sig --manifest-path fuzz/Cargo.toml
//! ```
//!
//! # Invariants
//!
//! 1. Splitting a public key or a signature, joining a public key,
//!    verifying, and decoding a registration payload never panic, whatever
//!    the bytes and their lengths.
//! 2. A split succeeds exactly at the one length the encoding has (for a
//!    public key, with the point in uncompressed form), and joining the
//!    two halves gives back the input.
//! 3. A registration payload that decodes re-encodes to the same bytes:
//!    one encoding per payload.
//! 4. `composite_verify` accepts nothing here: the fuzzer holds no key.
//!    (A hit would be a forgery or, far more likely, a verifier that
//!    accepts malformed input.)

#![no_main]
use libfuzzer_sys::fuzz_target;
use pqc_crypto::composite::{
    composite_public_key_join, composite_public_key_split, composite_signature_split,
    composite_verify, COMPOSITE_MLDSA65_ECDSA_P384_PK_LEN, COMPOSITE_MLDSA65_ECDSA_P384_SIG_LEN,
};
use pqc_types::RegisterClassicalKeyPayload;

fuzz_target!(|data: &[u8]| {
    // The whole input as a public key, and as a signature.
    match composite_public_key_split(data) {
        Ok((ml_dsa, ecdsa)) => {
            assert_eq!(data.len(), COMPOSITE_MLDSA65_ECDSA_P384_PK_LEN);
            let joined = composite_public_key_join(ml_dsa, ecdsa).expect("halves of a split");
            assert_eq!(joined, data);
        }
        // The wrong length, or a point that is not in uncompressed form.
        Err(_) => assert!(
            data.len() != COMPOSITE_MLDSA65_ECDSA_P384_PK_LEN || data[1_952] != 0x04
        ),
    }
    match composite_signature_split(data) {
        Ok((ml_dsa, ecdsa)) => {
            assert_eq!(data.len(), COMPOSITE_MLDSA65_ECDSA_P384_SIG_LEN);
            assert_eq!(ml_dsa.len() + ecdsa.len(), data.len());
        }
        Err(_) => assert_ne!(data.len(), COMPOSITE_MLDSA65_ECDSA_P384_SIG_LEN),
    }

    // The input cut in three at fuzzer-chosen points: key, message,
    // signature of any lengths, and the same with the two fixed lengths so
    // that the component verifiers are reached.
    if data.len() >= 4 {
        let a = usize::from(u16::from_be_bytes([data[0], data[1]])) % data.len();
        let b = usize::from(u16::from_be_bytes([data[2], data[3]])) % data.len();
        let (lo, hi) = (a.min(b), a.max(b));
        let (pk, message, sig) = (&data[..lo], &data[lo..hi], &data[hi..]);
        let _ = composite_public_key_join(pk, sig);
        assert!(composite_verify(pk, message, sig).is_err());

        let mut fixed_pk = vec![0u8; COMPOSITE_MLDSA65_ECDSA_P384_PK_LEN];
        let mut fixed_sig = vec![0u8; COMPOSITE_MLDSA65_ECDSA_P384_SIG_LEN];
        for (dst, src) in fixed_pk.iter_mut().zip(data.iter().cycle()) {
            *dst = *src;
        }
        for (dst, src) in fixed_sig.iter_mut().zip(data.iter().rev().cycle()) {
            *dst = *src;
        }
        // An uncompressed point starts with 0x04; let some inputs have it.
        if data[0] & 1 == 1 {
            fixed_pk[1_952] = 0x04;
        }
        assert!(composite_verify(&fixed_pk, message, &fixed_sig).is_err());
    }

    // The registration payload.
    if let Ok(payload) = RegisterClassicalKeyPayload::decode(data) {
        assert_eq!(payload.encode(), data);
    }
});
