// SPDX-License-Identifier: Apache-2.0
//! `COSE_Sign1` (RFC 9052) signed with ML-DSA (RFC 9964).
//!
//! ```text
//! COSE_Sign1 = #6.18([ protected : bstr .cbor header_map,
//!                      unprotected : header_map,
//!                      payload : bstr / nil,
//!                      signature : bstr ])
//! Sig_structure = [ "Signature1", protected, external_aad : h'', payload ]
//! ```
//!
//! The signature is ML-DSA over the encoding of `Sig_structure`, with the
//! empty context string and without pre-hashing (RFC 9964 section 4): the
//! same operation a wallet signs transactions with. The two never meet: a
//! transaction preimage starts with the four bytes of a network's fork
//! digest followed by the ASCII tag `PQC-TX-V1`, a `Sig_structure` with the
//! bytes `84 6a` and the ASCII text `Signature1`.
//!
//! Keys are named by thumbprint: `kid` is the COSE Key Thumbprint (RFC 9679)
//! of the public key as an Algorithm Key Pair key (`kty` 7, RFC 9964
//! section 6), and an issuer is the JWK Thumbprint URI (RFC 9278, RFC 7638)
//! of the same key.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ciborium::value::Value;
use pqc_crypto::{AlgId, PqVerifier, PublicKey, Signature, SignatureVerifier};
use sha2::{Digest as _, Sha256};

use crate::cbor;
use crate::{fail, ExportError, Signer};

/// CBOR tag of a `COSE_Sign1`.
pub const TAG_SIGN1: u64 = 18;

/// Header parameters (IANA "COSE Header Parameters").
pub const HDR_ALG: i64 = 1;
pub const HDR_CRIT: i64 = 2;
pub const HDR_CONTENT_TYPE: i64 = 3;
pub const HDR_KID: i64 = 4;
/// CWT Claims (RFC 9597).
pub const HDR_CWT_CLAIMS: i64 = 15;
/// `typ` (RFC 9596).
pub const HDR_TYP: i64 = 16;
/// Hash envelope (RFC 9995).
pub const HDR_PAYLOAD_HASH_ALG: i64 = 258;
pub const HDR_PREIMAGE_CONTENT_TYPE: i64 = 259;
pub const HDR_PAYLOAD_LOCATION: i64 = 260;
/// Receipts (RFC 9942).
pub const HDR_RECEIPTS: i64 = 394;

/// CWT claims (RFC 8392).
pub const CWT_ISS: i64 = 1;
pub const CWT_SUB: i64 = 2;

/// SHA-256 in the IANA "COSE Algorithms" registry.
pub const COSE_ALG_SHA256: i64 = -16;

/// Key type "Algorithm Key Pair" and its public key parameter (RFC 9964).
const KTY_AKP: i64 = 7;
const KEY_KTY: i64 = 1;
const KEY_ALG: i64 = 3;
const KEY_PUB: i64 = -1;

/// A signature larger than this is not read (ML-DSA-87 signs on 4627
/// bytes).
const MAX_SIGNATURE: usize = 8 * 1024;

/// The COSE algorithm of an ML-DSA parameter set of the chain's registry
/// (RFC 9964 section 4): ML-DSA-44, -65, -87.
pub fn cose_alg(alg_id: u16) -> Option<i64> {
    match AlgId::from_u16(alg_id)? {
        AlgId::MlDsa44 => Some(-48),
        AlgId::MlDsa65 => Some(-49),
        AlgId::MlDsa87 => Some(-50),
        _ => None,
    }
}

/// The registry id of a COSE ML-DSA algorithm.
pub fn alg_id_of(cose_alg: i64) -> Option<u16> {
    match cose_alg {
        -48 => Some(AlgId::MlDsa44.as_u16()),
        -49 => Some(AlgId::MlDsa65.as_u16()),
        -50 => Some(AlgId::MlDsa87.as_u16()),
        _ => None,
    }
}

/// The JOSE name of a COSE ML-DSA algorithm (RFC 9964 section 3).
pub fn jose_alg(cose_alg: i64) -> Option<&'static str> {
    match cose_alg {
        -48 => Some("ML-DSA-44"),
        -49 => Some("ML-DSA-65"),
        -50 => Some("ML-DSA-87"),
        _ => None,
    }
}

/// COSE Key Thumbprint (RFC 9679) with SHA-256 of an ML-DSA public key:
/// the digest of the deterministic encoding of `{1: 7, 3: alg, -1: pub}`.
pub fn cose_key_thumbprint(cose_alg: i64, public_key: &[u8]) -> [u8; 32] {
    let key = cbor::map(vec![
        (cbor::int(KEY_KTY), cbor::int(KTY_AKP)),
        (cbor::int(KEY_ALG), cbor::int(cose_alg)),
        (cbor::int(KEY_PUB), cbor::bytes(public_key)),
    ]);
    Sha256::digest(cbor::encode(&key)).into()
}

/// JWK Thumbprint (RFC 7638) with SHA-256 of an ML-DSA public key, in
/// base64url: the digest of `{"alg":"ML-DSA-65","kty":"AKP","pub":"..."}`.
/// `None` for an algorithm that is not ML-DSA.
pub fn jwk_thumbprint(cose_alg: i64, public_key: &[u8]) -> Option<String> {
    let alg = jose_alg(cose_alg)?;
    let jwk = format!(
        "{{\"alg\":\"{alg}\",\"kty\":\"AKP\",\"pub\":\"{}\"}}",
        URL_SAFE_NO_PAD.encode(public_key)
    );
    Some(URL_SAFE_NO_PAD.encode(Sha256::digest(jwk.as_bytes())))
}

/// The JWK Thumbprint URI (RFC 9278) of an ML-DSA public key.
pub fn jwk_thumbprint_uri(cose_alg: i64, public_key: &[u8]) -> Option<String> {
    jwk_thumbprint(cose_alg, public_key)
        .map(|thumbprint| format!("urn:ietf:params:oauth:jwk-thumbprint:sha-256:{thumbprint}"))
}

/// The Named Information URI (RFC 6920) of a SHA-256 digest.
pub fn ni_sha256(digest: &[u8; 32]) -> String {
    format!("ni:///sha-256;{}", URL_SAFE_NO_PAD.encode(digest))
}

pub(crate) fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    cbor::encode(&Value::Array(vec![
        cbor::text("Signature1"),
        cbor::bytes(protected),
        cbor::bytes(&[]),
        cbor::bytes(payload),
    ]))
}

/// A `COSE_Sign1` as read: the protected header both as the bytes that are
/// signed and as a map.
#[derive(Debug, Clone, PartialEq)]
pub struct Sign1 {
    pub protected_bytes: Vec<u8>,
    pub protected: Vec<(Value, Value)>,
    pub unprotected: Vec<(Value, Value)>,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Sign `payload` under the protected header `protected` (a map built with
/// [`cbor::map`]; its `alg` must be the signer's) and write the tagged
/// `COSE_Sign1` with the payload inside.
pub fn sign1(
    signer: &dyn Signer,
    protected: &Value,
    unprotected: Vec<(Value, Value)>,
    payload: &[u8],
) -> Result<Vec<u8>, ExportError> {
    let protected_bytes = cbor::encode(protected);
    let signature = signer
        .sign(&sig_structure(&protected_bytes, payload))
        .map_err(|e| ExportError::new("cose.sign", e))?;
    Ok(cbor::encode(&Value::Tag(
        TAG_SIGN1,
        Box::new(Value::Array(vec![
            cbor::bytes(&protected_bytes),
            cbor::map(unprotected),
            cbor::bytes(payload),
            cbor::bytes(&signature),
        ])),
    )))
}

/// Sign `payload` and write the tagged `COSE_Sign1` with the payload
/// detached (`nil`, RFC 9052 section 2): the verifier brings it, as a COSE
/// Receipt's verifier brings the root it recomputes (RFC 9942).
pub fn sign1_detached(
    signer: &dyn Signer,
    protected: &Value,
    unprotected: Vec<(Value, Value)>,
    payload: &[u8],
) -> Result<Vec<u8>, ExportError> {
    let protected_bytes = cbor::encode(protected);
    let signature = signer
        .sign(&sig_structure(&protected_bytes, payload))
        .map_err(|e| ExportError::new("cose.sign", e))?;
    Ok(cbor::encode(&Value::Tag(
        TAG_SIGN1,
        Box::new(Value::Array(vec![
            cbor::bytes(&protected_bytes),
            cbor::map(unprotected),
            Value::Null,
            cbor::bytes(&signature),
        ])),
    )))
}

/// Read a tagged `COSE_Sign1` whose payload is detached; `payload` of the
/// result is empty. Deterministic encoding is required, as in
/// [`parse_sign1`].
pub fn parse_sign1_detached(data: &[u8]) -> Result<Sign1, ExportError> {
    match parse(data)? {
        (sign1, true) => Ok(sign1),
        (_, false) => fail(
            "cose.payload",
            "the payload is inside: a message with a detached payload was expected",
        ),
    }
}

/// Read a tagged `COSE_Sign1` with its payload inside. Deterministic
/// encoding is required of the whole and of the protected header.
pub fn parse_sign1(data: &[u8]) -> Result<Sign1, ExportError> {
    match parse(data)? {
        (sign1, false) => Ok(sign1),
        (_, true) => fail(
            "cose.payload",
            "the payload is detached: this reads messages that carry it",
        ),
    }
}

/// Read a tagged `COSE_Sign1`; the flag is true when the payload is
/// detached (`payload` is then empty).
fn parse(data: &[u8]) -> Result<(Sign1, bool), ExportError> {
    const CHECK: &str = "cose.encoding";
    let value = cbor::decode(data, "COSE_Sign1").map_err(|e| ExportError::new(CHECK, e))?;
    let Value::Tag(TAG_SIGN1, inner) = value else {
        return fail(CHECK, "not a COSE_Sign1: the CBOR tag 18 is missing");
    };
    let Value::Array(parts) = *inner else {
        return fail(CHECK, "not a COSE_Sign1: tag 18 is not on an array");
    };
    let [Value::Bytes(protected_bytes), Value::Map(unprotected), payload, Value::Bytes(signature)] =
        <[Value; 4]>::try_from(parts).map_err(|_| {
            ExportError::new(CHECK, "not a COSE_Sign1: the array has not four elements")
        })?
    else {
        return fail(
            CHECK,
            "not a COSE_Sign1: expected [bstr, map, bstr / nil, bstr]",
        );
    };
    let (payload, detached) = match payload {
        Value::Bytes(payload) => (payload, false),
        Value::Null => (Vec::new(), true),
        _ => return fail(CHECK, "not a COSE_Sign1: the payload is not a byte string"),
    };
    if signature.len() > MAX_SIGNATURE {
        return fail(CHECK, format!("a signature of {} bytes", signature.len()));
    }
    let Value::Map(protected) = cbor::decode(&protected_bytes, "protected header")
        .map_err(|e| ExportError::new(CHECK, e))?
    else {
        return fail(CHECK, "the protected header is not a map");
    };
    Ok((
        Sign1 {
            protected_bytes,
            protected,
            unprotected,
            payload,
            signature,
        },
        detached,
    ))
}

impl Sign1 {
    /// `alg` of the protected header.
    pub fn alg(&self) -> Result<i64, ExportError> {
        cbor::get(&self.protected, HDR_ALG)
            .and_then(cbor::as_i64)
            .ok_or_else(|| {
                ExportError::new("cose.header", "the protected header has no integer alg (1)")
            })
    }

    /// `kid` of the protected header.
    pub fn kid(&self) -> Result<&[u8], ExportError> {
        cbor::get(&self.protected, HDR_KID)
            .and_then(|v| v.as_bytes())
            .map(Vec::as_slice)
            .ok_or_else(|| ExportError::new("cose.header", "the protected header has no kid (4)"))
    }

    /// A text header parameter of the protected header.
    pub fn protected_text(&self, label: i64) -> Option<&str> {
        cbor::get(&self.protected, label).and_then(|v| v.as_text())
    }

    /// The protected header must hold these labels and no other: a label
    /// this code does not know could change what the message means, and
    /// `crit` (2) is not implemented.
    pub fn only_protected(&self, allowed: &[i64]) -> Result<(), ExportError> {
        for (key, _) in &self.protected {
            if !cbor::as_i64(key).is_some_and(|label| allowed.contains(&label)) {
                return fail(
                    "cose.header",
                    format!("unexpected parameter {key:?} in the protected header"),
                );
            }
        }
        Ok(())
    }

    /// Check the signature with `public_key`, an ML-DSA key of the
    /// algorithm the protected header names. Also checks that `kid` is the
    /// COSE Key Thumbprint of that key.
    pub fn verify(&self, public_key: &[u8]) -> Result<(), ExportError> {
        self.verify_with_payload(public_key, &self.payload)
    }

    /// [`Sign1::verify`] with the payload the verifier brings: for a
    /// message whose payload is detached.
    pub fn verify_with_payload(
        &self,
        public_key: &[u8],
        payload: &[u8],
    ) -> Result<(), ExportError> {
        let alg = self.alg()?;
        let Some(alg_id) = alg_id_of(alg).and_then(AlgId::from_u16) else {
            return fail(
                "cose.header",
                format!("alg {alg} is not ML-DSA-44 (-48), ML-DSA-65 (-49) or ML-DSA-87 (-50)"),
            );
        };
        if self.kid()? != cose_key_thumbprint(alg, public_key) {
            return fail(
                "cose.key",
                "kid is not the COSE Key Thumbprint (RFC 9679) of the key the signature is \
                 checked with",
            );
        }
        PqVerifier
            .verify(
                &PublicKey {
                    alg_id,
                    bytes: public_key.to_vec(),
                },
                &sig_structure(&self.protected_bytes, payload),
                &Signature {
                    alg_id,
                    bytes: self.signature.clone(),
                },
            )
            .map_err(|e| {
                ExportError::new(
                    "cose.signature",
                    format!("the ML-DSA signature does not verify under the key: {e}"),
                )
            })
    }
}
