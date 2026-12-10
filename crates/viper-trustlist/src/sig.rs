// SPDX-License-Identifier: Apache-2.0
//! Classical signature verification with the key of a certificate: RSA
//! PKCS#1 v1.5 (2048 bits or more) and ECDSA on P-256 and P-384, with
//! SHA-256, SHA-384 or SHA-512.
//!
//! Not implemented, and reported as unsupported, never as valid or invalid:
//! SHA-1 and MD5 digests, RSASSA-PSS, EdDSA, DSA, other curves.

use sha2::Digest as _;

use crate::der::{oid_to_string, Reader, TAG_BIT_STRING, TAG_INTEGER, TAG_OID, TAG_SEQUENCE};

const MIN_RSA_BITS: usize = 2048;

const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_RSASSA_PSS: &str = "1.2.840.113549.1.1.10";
const OID_MGF1: &str = "1.2.840.113549.1.1.8";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_CURVE_P256: &str = "1.2.840.10045.3.1.7";
const OID_CURVE_P384: &str = "1.3.132.0.34";

/// Digest of a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Digest {
    Sha256,
    Sha384,
    Sha512,
}

impl Digest {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        }
    }

    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => sha2::Sha256::digest(data).to_vec(),
            Self::Sha384 => sha2::Sha384::digest(data).to_vec(),
            Self::Sha512 => sha2::Sha512::digest(data).to_vec(),
        }
    }
}

/// Signature scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    RsaPkcs1,
    /// RSASSA-PSS with MGF1 over the same hash as the message, and this
    /// salt length in bytes.
    RsaPss {
        salt_len: usize,
    },
    /// ECDSA with the signature as an ASN.1 `SEQUENCE { r, s }` (X.509, CMS,
    /// OCSP).
    EcdsaDer,
    /// ECDSA with the signature as `r || s` (XML Signature).
    EcdsaRaw,
}

/// Why a signature was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigError {
    /// The algorithm is one this crate does not implement.
    Unsupported(String),
    /// The key or the signature cannot be read.
    Malformed(String),
    /// The signature does not verify.
    Invalid(String),
}

impl std::fmt::Display for SigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported(what) => write!(f, "not implemented: {what}"),
            Self::Malformed(what) => write!(f, "malformed: {what}"),
            Self::Invalid(what) => write!(f, "signature does not verify: {what}"),
        }
    }
}

impl std::error::Error for SigError {}

/// The name [`x509_algorithm`] takes for the content of an X.509
/// `AlgorithmIdentifier`: its OID, and for RSASSA-PSS (whose OID says
/// nothing of the hash) the parameters as `pss:<hash OID>:<salt length>`.
pub fn algorithm_name(algorithm: &[u8]) -> Result<String, String> {
    let mut fields = Reader::new(algorithm);
    let oid = oid_to_string(fields.expect(TAG_OID, "signature algorithm")?.content);
    if oid != OID_RSASSA_PSS {
        return Ok(oid);
    }
    // RSASSA-PSS-params (RFC 4055): every field has a default, and the
    // defaults are SHA-1. Only what names its hash is taken.
    let Some(params) = fields.optional(TAG_SEQUENCE)? else {
        return Ok(oid);
    };
    let mut params = params.reader();
    let mut hash = None;
    let mut mgf_hash = None;
    let mut salt_len: usize = 20;
    while !params.is_empty() {
        let field = params.any()?;
        let mut inner = field.reader();
        match field.tag {
            0xa0 => {
                let alg = inner.expect(TAG_SEQUENCE, "PSS hash")?;
                hash = Some(oid_to_string(
                    alg.reader().expect(TAG_OID, "PSS hash")?.content,
                ));
            }
            0xa1 => {
                let alg = inner.expect(TAG_SEQUENCE, "PSS mask generation")?;
                let mut mgf = alg.reader();
                if oid_to_string(mgf.expect(TAG_OID, "PSS mask generation")?.content) != OID_MGF1 {
                    return Ok(oid);
                }
                let of = mgf.expect(TAG_SEQUENCE, "MGF1 hash")?;
                mgf_hash = Some(oid_to_string(
                    of.reader().expect(TAG_OID, "MGF1 hash")?.content,
                ));
            }
            0xa2 => {
                let value = inner.expect(TAG_INTEGER, "PSS salt length")?.content;
                if value.len() > 2 {
                    return Err("PSS salt length out of range".to_string());
                }
                salt_len = value.iter().fold(0, |n, b| (n << 8) | usize::from(*b));
            }
            // A trailer field other than the default does not exist.
            _ => {}
        }
    }
    match (hash, mgf_hash) {
        (Some(hash), Some(mgf_hash)) if hash == mgf_hash => Ok(format!("pss:{hash}:{salt_len}")),
        _ => Ok(oid),
    }
}

/// The scheme and digest an X.509 signature algorithm names (see
/// [`algorithm_name`]).
pub fn x509_algorithm(oid: &str) -> Result<(Scheme, Digest), SigError> {
    if let Some(pss) = oid.strip_prefix("pss:") {
        let (hash, salt) = pss.split_once(':').unwrap_or((pss, ""));
        let digest = match hash {
            "2.16.840.1.101.3.4.2.1" => Digest::Sha256,
            "2.16.840.1.101.3.4.2.2" => Digest::Sha384,
            "2.16.840.1.101.3.4.2.3" => Digest::Sha512,
            other => {
                return Err(SigError::Unsupported(format!(
                    "RSASSA-PSS with the hash {other}"
                )))
            }
        };
        let salt_len = salt
            .parse()
            .map_err(|_| SigError::Malformed("PSS salt length".to_string()))?;
        return Ok((Scheme::RsaPss { salt_len }, digest));
    }
    match oid {
        "1.2.840.113549.1.1.11" => Ok((Scheme::RsaPkcs1, Digest::Sha256)),
        "1.2.840.113549.1.1.12" => Ok((Scheme::RsaPkcs1, Digest::Sha384)),
        "1.2.840.113549.1.1.13" => Ok((Scheme::RsaPkcs1, Digest::Sha512)),
        "1.2.840.10045.4.3.2" => Ok((Scheme::EcdsaDer, Digest::Sha256)),
        "1.2.840.10045.4.3.3" => Ok((Scheme::EcdsaDer, Digest::Sha384)),
        "1.2.840.10045.4.3.4" => Ok((Scheme::EcdsaDer, Digest::Sha512)),
        "1.2.840.113549.1.1.5" => Err(SigError::Unsupported("RSA with SHA-1".to_string())),
        "1.2.840.113549.1.1.4" => Err(SigError::Unsupported("RSA with MD5".to_string())),
        OID_RSASSA_PSS => Err(SigError::Unsupported(
            "RSASSA-PSS with SHA-1 or without its parameters".to_string(),
        )),
        "1.2.840.10045.4.1" => Err(SigError::Unsupported("ECDSA with SHA-1".to_string())),
        "1.3.101.112" | "1.3.101.113" => Err(SigError::Unsupported("EdDSA".to_string())), // OIDs of Ed25519, Ed448
        other => Err(SigError::Unsupported(format!(
            "signature algorithm {other}"
        ))),
    }
}

/// The scheme and digest an XML Signature `SignatureMethod` names.
pub fn xml_algorithm(uri: &str) -> Result<(Scheme, Digest), SigError> {
    match uri {
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" => {
            Ok((Scheme::RsaPkcs1, Digest::Sha256))
        }
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" => {
            Ok((Scheme::RsaPkcs1, Digest::Sha384))
        }
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" => {
            Ok((Scheme::RsaPkcs1, Digest::Sha512))
        }
        // RFC 6931, 2.3.9 and following: MGF1 over the same hash, a salt
        // as long as the hash.
        "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1" => {
            Ok((Scheme::RsaPss { salt_len: 32 }, Digest::Sha256))
        }
        "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1" => {
            Ok((Scheme::RsaPss { salt_len: 48 }, Digest::Sha384))
        }
        "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1" => {
            Ok((Scheme::RsaPss { salt_len: 64 }, Digest::Sha512))
        }
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256" => {
            Ok((Scheme::EcdsaRaw, Digest::Sha256))
        }
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384" => {
            Ok((Scheme::EcdsaRaw, Digest::Sha384))
        }
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512" => {
            Ok((Scheme::EcdsaRaw, Digest::Sha512))
        }
        other => Err(SigError::Unsupported(format!("signature method {other}"))),
    }
}

/// The digest an XML Signature `DigestMethod` names.
pub fn xml_digest(uri: &str) -> Result<Digest, SigError> {
    match uri {
        "http://www.w3.org/2001/04/xmlenc#sha256" => Ok(Digest::Sha256),
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => Ok(Digest::Sha384),
        "http://www.w3.org/2001/04/xmlenc#sha512" => Ok(Digest::Sha512),
        other => Err(SigError::Unsupported(format!("digest method {other}"))),
    }
}

/// The key algorithm, the named curve if any, and the key bytes of a
/// `SubjectPublicKeyInfo`.
fn split_spki(spki: &[u8]) -> Result<(String, Option<String>, &[u8]), String> {
    let mut outer = Reader::new(spki);
    let info = outer.expect(TAG_SEQUENCE, "SubjectPublicKeyInfo")?;
    let mut fields = info.reader();
    let algorithm = fields.expect(TAG_SEQUENCE, "key algorithm")?;
    let mut alg_fields = algorithm.reader();
    let oid = oid_to_string(alg_fields.expect(TAG_OID, "key algorithm")?.content);
    let curve = alg_fields
        .optional(TAG_OID)?
        .map(|tlv| oid_to_string(tlv.content));
    let key = fields
        .expect(TAG_BIT_STRING, "subjectPublicKey")?
        .bit_string_bytes()?;
    Ok((oid, curve, key))
}

/// The bytes of the public key inside a `SubjectPublicKeyInfo` (what an OCSP
/// `issuerKeyHash` is the hash of).
pub fn spki_key_bytes(spki: &[u8]) -> Result<&[u8], SigError> {
    split_spki(spki)
        .map(|(_, _, key)| key)
        .map_err(SigError::Malformed)
}

/// Verify `signature` over `message` with the key in `spki` (DER
/// `SubjectPublicKeyInfo`). Returns a name for what was verified.
pub fn verify(
    spki: &[u8],
    scheme: Scheme,
    digest: Digest,
    message: &[u8],
    signature: &[u8],
) -> Result<String, SigError> {
    use rsa::signature::hazmat::PrehashVerifier as _;

    let (key_alg, curve, key_bytes) = split_spki(spki).map_err(SigError::Malformed)?;
    let prehash = digest.hash(message);
    let invalid = |e: rsa::signature::Error| SigError::Invalid(e.to_string());
    match scheme {
        Scheme::RsaPss { salt_len } => {
            // The key is an RSA key, or one that names itself as a PSS key.
            let key = if key_alg == OID_RSA_ENCRYPTION {
                use rsa::pkcs8::DecodePublicKey as _;
                rsa::PublicKey::from_public_key_der(spki)
                    .map_err(|e| SigError::Malformed(format!("RSA key: {e}")))?
            } else if key_alg == OID_RSASSA_PSS {
                use rsa::pkcs1::DecodeRsaPublicKey as _;
                rsa::PublicKey::from_pkcs1_der(key_bytes)
                    .map_err(|e| SigError::Malformed(format!("RSA key: {e}")))?
            } else {
                return Err(SigError::Invalid(
                    "an RSA signature, but the key is not an RSA key".to_string(),
                ));
            };
            let bits = rsa::traits::PublicKeyParts::size(&key) * 8;
            if bits < MIN_RSA_BITS {
                return Err(SigError::Unsupported(format!(
                    "an RSA key of {bits} bits (at least {MIN_RSA_BITS})"
                )));
            }
            let signature = rsa::pss::Signature::try_from(signature)
                .map_err(|e| SigError::Invalid(e.to_string()))?;
            match digest {
                Digest::Sha256 => {
                    rsa::pss::VerifyingKey::<sha2::Sha256>::new_with_salt_len(key, salt_len)
                        .verify_prehash(&prehash, &signature)
                }
                Digest::Sha384 => {
                    rsa::pss::VerifyingKey::<sha2::Sha384>::new_with_salt_len(key, salt_len)
                        .verify_prehash(&prehash, &signature)
                }
                Digest::Sha512 => {
                    rsa::pss::VerifyingKey::<sha2::Sha512>::new_with_salt_len(key, salt_len)
                        .verify_prehash(&prehash, &signature)
                }
            }
            .map_err(invalid)?;
            Ok(format!("RSASSA-PSS with {}", digest.name()))
        }
        Scheme::RsaPkcs1 => {
            if key_alg != OID_RSA_ENCRYPTION {
                return Err(SigError::Invalid(
                    "an RSA signature, but the key is not an RSA key".to_string(),
                ));
            }
            use rsa::pkcs8::DecodePublicKey as _;
            let key = rsa::PublicKey::from_public_key_der(spki)
                .map_err(|e| SigError::Malformed(format!("RSA key: {e}")))?;
            let bits = rsa::traits::PublicKeyParts::size(&key) * 8;
            if bits < MIN_RSA_BITS {
                return Err(SigError::Unsupported(format!(
                    "an RSA key of {bits} bits (at least {MIN_RSA_BITS})"
                )));
            }
            let signature = rsa::pkcs1v15::Signature::try_from(signature)
                .map_err(|e| SigError::Invalid(e.to_string()))?;
            match digest {
                Digest::Sha256 => rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(key)
                    .verify_prehash(&prehash, &signature),
                Digest::Sha384 => rsa::pkcs1v15::VerifyingKey::<sha2::Sha384>::new(key)
                    .verify_prehash(&prehash, &signature),
                Digest::Sha512 => rsa::pkcs1v15::VerifyingKey::<sha2::Sha512>::new(key)
                    .verify_prehash(&prehash, &signature),
            }
            .map_err(invalid)?;
            Ok(format!("RSA PKCS#1 v1.5 with {}", digest.name()))
        }
        Scheme::EcdsaDer | Scheme::EcdsaRaw => {
            if key_alg != OID_EC_PUBLIC_KEY {
                return Err(SigError::Invalid(
                    "an ECDSA signature, but the key is not an EC key".to_string(),
                ));
            }
            let raw = scheme == Scheme::EcdsaRaw;
            let malformed = |e: rsa::signature::Error| SigError::Invalid(e.to_string());
            match curve.as_deref() {
                Some(OID_CURVE_P256) => {
                    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(key_bytes)
                        .map_err(|e| SigError::Malformed(format!("P-256 key: {e}")))?;
                    let signature = if raw {
                        p256::ecdsa::Signature::from_slice(signature).map_err(malformed)?
                    } else {
                        p256::ecdsa::Signature::from_der(signature).map_err(malformed)?
                    };
                    key.verify_prehash(&prehash, &signature).map_err(invalid)?;
                    Ok(format!("ECDSA P-256 with {}", digest.name()))
                }
                Some(OID_CURVE_P384) => {
                    let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(key_bytes)
                        .map_err(|e| SigError::Malformed(format!("P-384 key: {e}")))?;
                    let signature = if raw {
                        p384::ecdsa::Signature::from_slice(signature).map_err(malformed)?
                    } else {
                        p384::ecdsa::Signature::from_der(signature).map_err(malformed)?
                    };
                    key.verify_prehash(&prehash, &signature).map_err(invalid)?;
                    Ok(format!("ECDSA P-384 with {}", digest.name()))
                }
                Some(other) => Err(SigError::Unsupported(format!("elliptic curve {other}"))),
                None => Err(SigError::Malformed(
                    "an EC key without a named curve".to_string(),
                )),
            }
        }
    }
}
