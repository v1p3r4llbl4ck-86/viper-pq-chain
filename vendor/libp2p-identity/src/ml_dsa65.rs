// Viper PQ Chain addition to libp2p-identity (not part of upstream).
// Same licence as the rest of this crate (MIT).

//! ML-DSA-65 (FIPS 204) identity keys.

use std::{cmp, fmt, hash};

use aws_lc_rs::signature::{
    KeyPair as _, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use zeroize::{Zeroize, Zeroizing};

use crate::error::DecodingError;

/// Length of an encoded ML-DSA-65 public key.
pub const PUBLIC_KEY_LENGTH: usize = 1952;

/// An ML-DSA-65 keypair, kept together with the 32-byte seed it comes from.
#[derive(Clone)]
pub struct Keypair {
    pair: PqdsaKeyPair,
    seed: Zeroizing<[u8; 32]>,
    post_quantum_only: bool,
}

impl Keypair {
    /// The keypair of a 32-byte seed (FIPS 204 `ML-DSA.KeyGen_internal`).
    /// The input is zeroed on success.
    pub fn from_seed(mut seed: impl AsMut<[u8]>) -> Result<Keypair, DecodingError> {
        let bytes = seed.as_mut();
        let copy = Zeroizing::new(
            <[u8; 32]>::try_from(&*bytes)
                .map_err(|e| DecodingError::failed_to_parse("ML-DSA-65 seed", e))?,
        );
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &copy[..])
            .map_err(|e| DecodingError::failed_to_parse("ML-DSA-65 seed", e))?;
        bytes.zeroize();
        Ok(Keypair {
            pair,
            seed: copy,
            post_quantum_only: false,
        })
    }

    /// Ask the TLS layer to accept only peers with an ML-DSA-65 identity and
    /// only the hybrid key exchange.
    pub fn post_quantum_only(mut self, on: bool) -> Keypair {
        self.post_quantum_only = on;
        self
    }

    /// See [`Keypair::post_quantum_only`].
    pub fn is_post_quantum_only(&self) -> bool {
        self.post_quantum_only
    }

    /// Sign a message (empty context string).
    pub fn sign(&self, msg: &[u8]) -> Option<Vec<u8>> {
        let mut sig = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
        let len = self.pair.sign(msg, &mut sig).ok()?;
        sig.truncate(len);
        Some(sig)
    }

    /// The public key of this keypair.
    pub fn public(&self) -> PublicKey {
        PublicKey(self.pair.public_key().as_ref().to_vec())
    }

    /// The seed this keypair comes from.
    pub(crate) fn seed(&self) -> [u8; 32] {
        *self.seed
    }
}

impl fmt::Debug for Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keypair")
            .field("public", &self.public())
            .finish()
    }
}

/// An ML-DSA-65 public key.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    /// Verify a signature on a message (empty context string).
    #[must_use]
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        UnparsedPublicKey::new(&ML_DSA_65, &self.0)
            .verify(msg, sig)
            .is_ok()
    }

    /// The encoded public key.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone()
    }

    /// Parse an encoded public key. Every string of the right length is one.
    pub fn try_from_bytes(bytes: &[u8]) -> Result<PublicKey, DecodingError> {
        if bytes.len() != PUBLIC_KEY_LENGTH {
            return Err(DecodingError::failed_to_parse::<std::io::Error, _>(
                "ML-DSA-65 public key: wrong length",
                None,
            ));
        }
        Ok(PublicKey(bytes.to_vec()))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublicKey(ML-DSA-65): ")?;
        for byte in &self.0[..16] {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("..")
    }
}

impl hash::Hash for PublicKey {
    fn hash<H: hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl cmp::PartialOrd for PublicKey {
    fn partial_cmp(&self, other: &Self) -> Option<cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl cmp::Ord for PublicKey {
    fn cmp(&self, other: &Self) -> cmp::Ordering {
        self.0.cmp(&other.0)
    }
}
