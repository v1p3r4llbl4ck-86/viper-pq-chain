// SPDX-License-Identifier: Apache-2.0
//! Composite signature: ML-DSA-65 with ECDSA on NIST P-384 (ADR-088).
//!
//! One signature made of two, a post-quantum one and a classical one, that
//! is valid only if **both** verify. It answers the recommendation of BSI
//! TR-02102-1 and ANSSI to use ML-DSA together with an established scheme
//! (KNOWN-ISSUES R-19): a forger has to break ML-DSA-65 *and* ECDSA P-384.
//!
//! # Construction
//!
//! The construction is `id-MLDSA65-ECDSA-P384-SHA512` of the IETF LAMPS
//! draft *Composite ML-DSA for use in X.509 Public Key Infrastructure*
//! (`draft-ietf-lamps-pq-composite-sigs`, the text with the prefix
//! `CompositeAlgorithmSignatures2025` and per-algorithm labels):
//!
//! ```text
//! M'       = Prefix || Label || len(ctx) || ctx || SHA-512(M)
//! mldsaSig = ML-DSA-65.Sign(mldsaSK, M', ctx = Label)
//! ecdsaSig = ECDSA-P384-SHA384.Sign(ecdsaSK, M')
//! ```
//!
//! with `Prefix = "CompositeAlgorithmSignatures2025"`, `Label =
//! "COMPSIG-MLDSA65-ECDSA-P384-SHA512"` and an empty application context
//! (`len(ctx) = 0`; what this chain signs is already bound to its network
//! and purpose by the preimage, see `pqc_types::fork`). Both components
//! sign the same `M'`, which names the composite algorithm: neither
//! signature verifies as a plain ML-DSA-65 or a plain ECDSA signature over
//! `M`, so a component cannot be taken out of a composite and used alone,
//! and a plain signature cannot be passed off as half of a composite.
//!
//! # Encoding, and the one place it leaves the draft
//!
//! - public key: `mldsaPK (1952) || ecdsaPK (97)`, the ECDSA key as an
//!   uncompressed X9.62 point with its leading `0x04`, as in the draft;
//! - signature: `mldsaSig (3309) || r (48) || s (48)`.
//!
//! The draft encodes the ECDSA part as a DER `Ecdsa-Sig-Value`, whose
//! length varies. Here it is the fixed-width `r || s` of IEEE P1363 and
//! `s` must be in the lower half of the group order. A consensus object
//! wants one length per algorithm (the algorithm registry prices and
//! bounds signatures by it) and one encoding per signature: with DER and
//! either `s`, anybody could turn a valid signature into another valid
//! one. The two components are the draft's; only their container differs,
//! and [`tests`] checks a signature of the draft's own test vectors after
//! re-encoding it.
//!
//! # Keys
//!
//! Both secret keys come from one 32-byte seed, the same seed a wallet or
//! a validator keystore already keeps encrypted: the ML-DSA-65 key as
//! FIPS 204 derives it, the P-384 scalar from
//! `SHAKE-256("VIPER-ECDSA-P384-KEYGEN-V1" || seed || counter)` (first
//! candidate in `[1, n-1]`). The hash keeps the two keys computationally
//! independent: recovering one secret key from its public key says nothing
//! about the seed or the other key. Losing the seed loses both, as losing
//! a file with two keys would.
//!
//! # Signing
//!
//! [`composite_sign_hedged`] is what the node and the wallet use: ML-DSA
//! hedged (FIPS 204, fresh `rnd`), ECDSA with the RFC 6979 nonce mixed
//! with fresh randomness. [`composite_sign_deterministic`] exists for test
//! vectors. The arithmetic of both libraries is constant-time in the
//! secret; verification handles public data only.

/// `Prefix` of the message representative.
pub const COMPOSITE_PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// `Label` of `id-MLDSA65-ECDSA-P384-SHA512`.
pub const COMPOSITE_LABEL_MLDSA65_ECDSA_P384: &[u8] = b"COMPSIG-MLDSA65-ECDSA-P384-SHA512";
/// ML-DSA-65 public key length (FIPS 204).
pub const ML_DSA_65_PK_LEN: usize = 1_952;
/// ML-DSA-65 signature length (FIPS 204).
pub const ML_DSA_65_SIG_LEN: usize = 3_309;
/// Uncompressed P-384 point: `0x04 || x || y`.
pub const ECDSA_P384_PK_LEN: usize = 97;
/// Fixed-width ECDSA P-384 signature: `r || s`.
pub const ECDSA_P384_SIG_LEN: usize = 96;
/// Composite public key length.
pub const COMPOSITE_MLDSA65_ECDSA_P384_PK_LEN: usize = ML_DSA_65_PK_LEN + ECDSA_P384_PK_LEN;
/// Composite signature length.
pub const COMPOSITE_MLDSA65_ECDSA_P384_SIG_LEN: usize = ML_DSA_65_SIG_LEN + ECDSA_P384_SIG_LEN;
/// Domain separator of the P-384 key derivation.
pub const ECDSA_P384_SEED_DOMAIN: &[u8] = b"VIPER-ECDSA-P384-KEYGEN-V1";

/// The message both components sign:
/// `Prefix || Label || len(ctx) || ctx || SHA-512(message)`.
/// `None` when `ctx` is longer than 255 bytes.
#[cfg(feature = "ml-dsa-backend")]
pub fn composite_message_representative(message: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
    use sha2::Digest;
    let ctx_len = u8::try_from(ctx.len()).ok()?;
    let mut out = Vec::with_capacity(
        COMPOSITE_PREFIX.len() + COMPOSITE_LABEL_MLDSA65_ECDSA_P384.len() + 1 + ctx.len() + 64,
    );
    out.extend_from_slice(COMPOSITE_PREFIX);
    out.extend_from_slice(COMPOSITE_LABEL_MLDSA65_ECDSA_P384);
    out.push(ctx_len);
    out.extend_from_slice(ctx);
    out.extend_from_slice(&sha2::Sha512::digest(message));
    Some(out)
}

/// Join an ML-DSA-65 public key and a P-384 public key into a composite
/// public key. Lengths and the point's leading byte are checked; that the
/// point is on the curve is checked when the key is used.
pub fn composite_public_key_join(
    ml_dsa_pk: &[u8],
    ecdsa_pk: &[u8],
) -> Result<Vec<u8>, crate::CryptoError> {
    if ml_dsa_pk.len() != ML_DSA_65_PK_LEN
        || ecdsa_pk.len() != ECDSA_P384_PK_LEN
        || ecdsa_pk.first() != Some(&0x04)
    {
        return Err(crate::CryptoError::InvalidKeySize);
    }
    let mut out = Vec::with_capacity(COMPOSITE_MLDSA65_ECDSA_P384_PK_LEN);
    out.extend_from_slice(ml_dsa_pk);
    out.extend_from_slice(ecdsa_pk);
    Ok(out)
}

/// Split a composite public key into `(ml_dsa_pk, ecdsa_pk)`.
pub fn composite_public_key_split(pk: &[u8]) -> Result<(&[u8], &[u8]), crate::CryptoError> {
    if pk.len() != COMPOSITE_MLDSA65_ECDSA_P384_PK_LEN {
        return Err(crate::CryptoError::InvalidKeySize);
    }
    let (ml_dsa, ecdsa) = pk.split_at(ML_DSA_65_PK_LEN);
    if ecdsa.first() != Some(&0x04) {
        return Err(crate::CryptoError::InvalidKeySize);
    }
    Ok((ml_dsa, ecdsa))
}

/// Split a composite signature into `(ml_dsa_sig, ecdsa_sig)`.
pub fn composite_signature_split(sig: &[u8]) -> Result<(&[u8], &[u8]), crate::CryptoError> {
    if sig.len() != COMPOSITE_MLDSA65_ECDSA_P384_SIG_LEN {
        return Err(crate::CryptoError::InvalidSignatureSize);
    }
    Ok(sig.split_at(ML_DSA_65_SIG_LEN))
}

#[cfg(feature = "ml-dsa-backend")]
mod backend {
    use ml_dsa::{EncodedVerifyingKey, MlDsa65, Seed, Signature as MlDsaSig, VerifyingKey};
    use p384::ecdsa::{
        signature::{RandomizedSigner, Signer, Verifier},
        Signature as EcdsaSig, SigningKey as EcdsaSigningKey, VerifyingKey as EcdsaVerifyingKey,
    };
    use zeroize::Zeroize;

    use super::{
        composite_message_representative, composite_public_key_join, composite_public_key_split,
        composite_signature_split, COMPOSITE_LABEL_MLDSA65_ECDSA_P384,
        COMPOSITE_MLDSA65_ECDSA_P384_SIG_LEN, ECDSA_P384_SEED_DOMAIN,
    };
    use crate::CryptoError;

    /// The P-384 signing key of `seed`.
    fn ecdsa_signing_key_from_seed(seed: &[u8; 32]) -> Result<EcdsaSigningKey, CryptoError> {
        // The group order is 2^384 minus about 2^190: a 384-bit string is
        // a valid scalar except with probability about 2^-194. The loop is
        // there so that the derivation is total, not because it turns.
        for counter in 0u8..=255 {
            let mut candidate: [u8; 48] =
                crate::hash::shake256_n(&[ECDSA_P384_SEED_DOMAIN, seed, &[counter]]);
            let key = EcdsaSigningKey::from_slice(&candidate);
            candidate.zeroize();
            if let Ok(key) = key {
                return Ok(key);
            }
        }
        Err(CryptoError::Backend(
            "P-384 key derivation found no scalar".into(),
        ))
    }

    /// The P-384 public key derived from `seed`: 97 bytes, uncompressed.
    pub fn ecdsa_p384_public_key_from_seed(seed: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
        let key = ecdsa_signing_key_from_seed(seed)?;
        Ok(key.verifying_key().to_sec1_point(false).as_bytes().to_vec())
    }

    /// The composite public key of `seed`: `mldsaPK || ecdsaPK`.
    pub fn composite_public_key_from_seed(seed: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
        let ml_dsa_pk = crate::sign::ml_dsa_public_key_from_seed(crate::AlgId::MlDsa65, seed)?;
        composite_public_key_join(&ml_dsa_pk, &ecdsa_p384_public_key_from_seed(seed)?)
    }

    fn ecdsa_fixed(signature: &EcdsaSig) -> Vec<u8> {
        // Lower half of the order: one encoding per signature.
        signature.normalize_s().to_bytes().to_vec()
    }

    fn sign(
        ml_dsa_seed: &[u8; 32],
        ecdsa_seed: &[u8; 32],
        message: &[u8],
        hedged: bool,
    ) -> Result<Vec<u8>, CryptoError> {
        let representative = composite_message_representative(message, &[])
            .ok_or_else(|| CryptoError::Backend("composite context too long".into()))?;
        let ml_dsa_key = ml_dsa::SigningKey::<MlDsa65>::from_seed(&Seed::from(*ml_dsa_seed));
        let ecdsa_key = ecdsa_signing_key_from_seed(ecdsa_seed)?;
        let no_randomness =
            |_| CryptoError::Backend("composite hedged signing: no OS randomness".into());
        let (ml_dsa_sig, ecdsa_sig): (MlDsaSig<MlDsa65>, EcdsaSig) = if hedged {
            let mut rng = getrandom::SysRng;
            (
                ml_dsa_key
                    .expanded_key()
                    .sign_randomized(
                        &representative,
                        COMPOSITE_LABEL_MLDSA65_ECDSA_P384,
                        &mut rng,
                    )
                    .map_err(no_randomness)?,
                ecdsa_key
                    .try_sign_with_rng(&mut rng, &representative)
                    .map_err(no_randomness)?,
            )
        } else {
            (
                ml_dsa_key
                    .expanded_key()
                    .sign_deterministic(&representative, COMPOSITE_LABEL_MLDSA65_ECDSA_P384)
                    .map_err(|e| CryptoError::Backend(format!("ML-DSA signing: {e}")))?,
                ecdsa_key
                    .try_sign(&representative)
                    .map_err(|e| CryptoError::Backend(format!("ECDSA signing: {e}")))?,
            )
        };
        let mut out = Vec::with_capacity(COMPOSITE_MLDSA65_ECDSA_P384_SIG_LEN);
        out.extend_from_slice(ml_dsa_sig.encode().as_slice());
        out.extend_from_slice(&ecdsa_fixed(&ecdsa_sig));
        Ok(out)
    }

    /// Sign `message` with both keys of `seed`, hedged (see the module).
    /// Fails, rather than falling back, without operating-system randomness.
    pub fn composite_sign_hedged(seed: &[u8; 32], message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        sign(seed, seed, message, true)
    }

    /// As [`composite_sign_hedged`], with the ML-DSA key of one seed and
    /// the P-384 key of another: a validator whose ML-DSA consensus key was
    /// rotated keeps the classical key it registered.
    pub fn composite_sign_hedged_with_seeds(
        ml_dsa_seed: &[u8; 32],
        ecdsa_seed: &[u8; 32],
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        sign(ml_dsa_seed, ecdsa_seed, message, true)
    }

    /// Sign without fresh randomness (FIPS 204 deterministic variant and
    /// plain RFC 6979): the same input gives the same bytes. For test
    /// vectors only.
    pub fn composite_sign_deterministic(
        seed: &[u8; 32],
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        sign(seed, seed, message, false)
    }

    /// Check the ECDSA half: a point on the curve, `r` and `s` in range,
    /// `s` in the lower half when `low_s_only`, and the signature itself.
    fn ecdsa_verifies(pk: &[u8], representative: &[u8], sig: &[u8], low_s_only: bool) -> bool {
        let Ok(key) = EcdsaVerifyingKey::from_sec1_bytes(pk) else {
            return false;
        };
        let Ok(signature) = EcdsaSig::from_slice(sig) else {
            return false;
        };
        if low_s_only && signature.normalize_s() != signature {
            return false;
        }
        key.verify(representative, &signature).is_ok()
    }

    fn ml_dsa_verifies(pk: &[u8], representative: &[u8], sig: &[u8]) -> bool {
        let Ok(encoded) = EncodedVerifyingKey::<MlDsa65>::try_from(pk) else {
            return false;
        };
        let Ok(signature) = MlDsaSig::<MlDsa65>::try_from(sig) else {
            return false;
        };
        VerifyingKey::<MlDsa65>::decode(&encoded).verify_with_context(
            representative,
            COMPOSITE_LABEL_MLDSA65_ECDSA_P384,
            &signature,
        )
    }

    pub(crate) fn verify_parts(
        ml_dsa_pk: &[u8],
        ecdsa_pk: &[u8],
        message: &[u8],
        ctx: &[u8],
        ml_dsa_sig: &[u8],
        ecdsa_sig: &[u8],
        low_s_only: bool,
    ) -> Result<(), CryptoError> {
        let representative = composite_message_representative(message, ctx)
            .ok_or(CryptoError::VerificationFailed)?;
        // Both halves are checked whatever the first one says: the answer
        // is one bit, "both verify" or not.
        let ml_dsa_ok = ml_dsa_verifies(ml_dsa_pk, &representative, ml_dsa_sig);
        let ecdsa_ok = ecdsa_verifies(ecdsa_pk, &representative, ecdsa_sig, low_s_only);
        if ml_dsa_ok & ecdsa_ok {
            Ok(())
        } else {
            Err(CryptoError::VerificationFailed)
        }
    }

    /// Verify a composite signature: `Ok` only if the ML-DSA-65 signature
    /// **and** the ECDSA P-384 signature verify over the message
    /// representative of `message`.
    pub fn composite_verify(pk: &[u8], message: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        let (ml_dsa_pk, ecdsa_pk) = composite_public_key_split(pk)?;
        let (ml_dsa_sig, ecdsa_sig) = composite_signature_split(sig)?;
        verify_parts(
            ml_dsa_pk,
            ecdsa_pk,
            message,
            &[],
            ml_dsa_sig,
            ecdsa_sig,
            true,
        )
    }
}

#[cfg(feature = "ml-dsa-backend")]
pub use backend::{
    composite_public_key_from_seed, composite_sign_deterministic, composite_sign_hedged,
    composite_sign_hedged_with_seeds, composite_verify, ecdsa_p384_public_key_from_seed,
};

#[cfg(all(test, feature = "ml-dsa-backend"))]
mod tests;
