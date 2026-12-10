// SPDX-License-Identifier: Apache-2.0
//! Describing a CMS `SignedData` (RFC 5652, the PKCS #7 of `.p7m` and `.p7s`
//! files, of the signature inside a PDF and of an RFC 3161 token) that the
//! caller did not ask for and does not trust.
//!
//! [`inspect`] answers three questions about such a file: who signed (the
//! certificate the file carries), with what algorithm, and whether the
//! signature verifies with that certificate. The third answer is one of
//! three, never two: [`SignatureCheck::Verified`], [`SignatureCheck::Failed`]
//! or [`SignatureCheck::NotChecked`] with the reason. A signature this crate
//! has no code for (SHA-1 digests, RSASSA-PSS, EdDSA, DSA, short RSA keys) is
//! *not checked*, and is reported so.
//!
//! What "verified" means here, and nothing more: the signature is the one
//! the key in the carried certificate produces over the content. Nothing is
//! said about who issued that certificate, whether it was valid or revoked
//! when it signed, or whether the signer is who the certificate names: that
//! is the business of a validation service with trust lists. This module
//! exists to *describe* the classical protection of a file before it is
//! renewed (specs/renewal.md), not to validate it.
//!
//! Unlike the token verifier, the reader here accepts BER with indefinite
//! lengths: files signed by streaming tools are written that way.

use std::borrow::Cow;

use crate::der::{
    algorithm_id, generalized_time, integer_magnitude, oid_to_string, unix_seconds, AlgorithmId,
    Reader, Tlv, TAG_CONTEXT_0, TAG_CONTEXT_0_PRIMITIVE, TAG_CONTEXT_1, TAG_GENERALIZED_TIME,
    TAG_INTEGER, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE, TAG_SET,
};
use crate::token::{
    alg_name, digest_alg, hash, hex, malformed, parse_tst_info, sha256, verify_signature, Cert,
    TokenError, OID_ATTR_MESSAGE_DIGEST, OID_CURVE_P256, OID_CURVE_P384, OID_EC_PUBLIC_KEY,
    OID_RSA, OID_SIGNED_DATA, OID_TST_INFO,
};

/// A constructed OCTET STRING (BER): its content is the concatenation of the
/// octet strings inside.
const TAG_OCTET_STRING_CONSTRUCTED: u8 = 0x24;
const TAG_UTC_TIME: u8 = 0x17;

/// PKCS #9 `signingTime` attribute.
const OID_ATTR_SIGNING_TIME: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05];
/// `id-aa-signatureTimeStampToken` (RFC 3161 appendix A): an unsigned
/// attribute holding a time-stamp token over the signature value.
const OID_ATTR_SIGNATURE_TIMESTAMP: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0e,
];
/// PKCS #7 `data` content type.
const OID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];

/// The arc of the PKCS #1 algorithms; the last byte names one.
const ARC_PKCS1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];
/// The arc of the ANSI X9.62 ECDSA signatures with SHA-2; the last byte
/// names the digest.
const ARC_ECDSA_SHA2: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03];
const OID_ECDSA_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01];
/// The arc of the ANSI X9.57 DSA algorithms.
const ARC_DSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04];
/// The NIST arc of signature algorithms: DSA with SHA-2, ML-DSA, SLH-DSA.
const ARC_NIST_SIGNATURES: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
/// The NIST arc of hash algorithms; the last byte names one.
const ARC_NIST_HASHES: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_ED448: &[u8] = &[0x2b, 0x65, 0x71];
const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const OID_MD5: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05];
const OID_CURVE_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];

/// The family a signature algorithm belongs to: what decides whether a
/// quantum computer breaks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmFamily {
    Rsa,
    Ecdsa,
    EdDsa,
    Dsa,
    MlDsa,
    SlhDsa,
    /// An algorithm this module does not know.
    Unknown,
}

impl AlgorithmFamily {
    /// A short name: `RSA`, `ECDSA`, `EdDSA`, `DSA`, `ML-DSA`, `SLH-DSA`,
    /// `unknown`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Rsa => "RSA",
            Self::Ecdsa => "ECDSA",
            Self::EdDsa => "EdDSA",
            Self::Dsa => "DSA",
            Self::MlDsa => "ML-DSA",
            Self::SlhDsa => "SLH-DSA",
            Self::Unknown => "unknown",
        }
    }

    /// Whether Shor's algorithm breaks the family: `Some(true)` for RSA,
    /// ECDSA, EdDSA and DSA (factoring and discrete logarithms),
    /// `Some(false)` for ML-DSA and SLH-DSA, `None` when the algorithm is
    /// not known.
    pub const fn quantum_vulnerable(self) -> Option<bool> {
        match self {
            Self::Rsa | Self::Ecdsa | Self::EdDsa | Self::Dsa => Some(true),
            Self::MlDsa | Self::SlhDsa => Some(false),
            Self::Unknown => None,
        }
    }
}

/// The outcome of checking a signature with the certificate the file
/// carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureCheck {
    /// The signature is the one the carried certificate's key produces over
    /// the content. Says nothing of the certificate itself.
    Verified,
    /// The check was made and the signature (or the digest of the content
    /// it signs) is wrong.
    Failed(String),
    /// No check was made: the reason.
    NotChecked(String),
}

/// What a certificate says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateInfo {
    /// RFC 4514 text.
    pub subject: String,
    pub issuer: String,
    /// Serial number, hex.
    pub serial: String,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    /// For example `RSA 2048`, `EC P-256`, `Ed25519`.
    pub public_key_algorithm: String,
    pub public_key_family: AlgorithmFamily,
    /// The algorithm the issuer signed this certificate with.
    pub signature_algorithm: String,
    pub signature_family: AlgorithmFamily,
    /// SHA-256 of the certificate (DER).
    pub sha256: [u8; 32],
    /// The certificate itself (DER), for a caller that looks it up elsewhere.
    pub der: Vec<u8>,
}

/// The statement of an RFC 3161 `TSTInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampInfo {
    /// `genTime` as the token writes it.
    pub gen_time: String,
    pub gen_time_unix: u64,
    /// The digest algorithm of the imprint, by name.
    pub imprint_algorithm: String,
    /// The digest that was time-stamped.
    pub imprint: Vec<u8>,
    /// Serial number of the token, hex.
    pub serial: String,
    /// Policy of the authority, dotted notation.
    pub policy: String,
}

/// A time-stamp token found among the unsigned attributes of a signer
/// (CAdES-T, PAdES-T).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureTimestamp {
    /// The token, described like any other signed data.
    pub token: SignedDataInfo,
    /// The imprint of the token is the digest of this signer's signature
    /// value: the token is about this signature. `None` when the imprint
    /// algorithm is not one this crate computes.
    pub covers_signature: Option<bool>,
}

/// One `SignerInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerDetails {
    pub digest_algorithm: String,
    /// For example `RSA PKCS#1 v1.5 with SHA-256`.
    pub signature_algorithm: String,
    pub family: AlgorithmFamily,
    /// The `signingTime` signed attribute: the time the signer *claims*, by
    /// the clock of the signer. Not a time-stamp.
    pub signing_time_unix: Option<u64>,
    /// The `messageDigest` signed attribute: the digest of the content the
    /// signer states, in `digest_algorithm`. With a detached signature it is
    /// what tells which file the signature is about.
    pub message_digest: Option<Vec<u8>>,
    /// The certificate of the signer, when the file carries it.
    pub certificate: Option<CertificateInfo>,
    pub check: SignatureCheck,
    pub signature_timestamps: Vec<SignatureTimestamp>,
}

/// A CMS `SignedData`, described.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDataInfo {
    /// The type of the signed content: `data`, `TSTInfo`, or the dotted
    /// object identifier.
    pub content_type: String,
    /// The content is not in the structure (a detached signature).
    pub detached: bool,
    /// Length of the content carried, when it is.
    pub content_len: Option<usize>,
    /// The file is BER with indefinite lengths at its outermost level.
    pub indefinite_length: bool,
    /// Certificates carried that parse as X.509.
    pub certificates: Vec<CertificateInfo>,
    pub signers: Vec<SignerDetails>,
    /// The statement of the token, when the content is a `TSTInfo`.
    pub timestamp: Option<TimestampInfo>,
}

fn digest_name(oid: &[u8]) -> String {
    if let Some(alg) = digest_alg(oid) {
        return alg_name(alg).to_string();
    }
    if oid == OID_SHA1 {
        return "SHA-1".to_string();
    }
    if oid == OID_MD5 {
        return "MD5".to_string();
    }
    if let Some((&last, arc)) = oid.split_last() {
        if arc == ARC_NIST_HASHES {
            match last {
                0x04 => return "SHA-224".to_string(),
                0x07 => return "SHA3-224".to_string(),
                0x08 => return "SHA3-256".to_string(),
                0x09 => return "SHA3-384".to_string(),
                0x0a => return "SHA3-512".to_string(),
                _ => {}
            }
        }
    }
    format!("digest {}", oid_to_string(oid))
}

/// Name and family of a signature algorithm. `digest` names the digest the
/// signer declares, for the algorithms that do not name one.
fn signature_name(oid: &[u8], digest: &str) -> (String, AlgorithmFamily) {
    if let Some((&last, arc)) = oid.split_last() {
        if arc == ARC_PKCS1 {
            let name = match last {
                0x01 => format!("RSA PKCS#1 v1.5 with {digest}"),
                0x04 => "RSA PKCS#1 v1.5 with MD5".to_string(),
                0x05 => "RSA PKCS#1 v1.5 with SHA-1".to_string(),
                0x0a => "RSASSA-PSS".to_string(),
                0x0b => "RSA PKCS#1 v1.5 with SHA-256".to_string(),
                0x0c => "RSA PKCS#1 v1.5 with SHA-384".to_string(),
                0x0d => "RSA PKCS#1 v1.5 with SHA-512".to_string(),
                0x0e => "RSA PKCS#1 v1.5 with SHA-224".to_string(),
                _ => format!("RSA ({})", oid_to_string(oid)),
            };
            return (name, AlgorithmFamily::Rsa);
        }
        if arc == ARC_ECDSA_SHA2 {
            let name = match last {
                0x01 => "ECDSA with SHA-224",
                0x02 => "ECDSA with SHA-256",
                0x03 => "ECDSA with SHA-384",
                0x04 => "ECDSA with SHA-512",
                _ => "ECDSA",
            };
            return (name.to_string(), AlgorithmFamily::Ecdsa);
        }
        if arc == ARC_DSA {
            return (
                if last == 0x03 {
                    "DSA with SHA-1".to_string()
                } else {
                    format!("DSA with {digest}")
                },
                AlgorithmFamily::Dsa,
            );
        }
        if arc == ARC_NIST_SIGNATURES {
            return match last {
                0x01 => ("DSA with SHA-224".to_string(), AlgorithmFamily::Dsa),
                0x02 => ("DSA with SHA-256".to_string(), AlgorithmFamily::Dsa),
                0x11 => ("ML-DSA-44".to_string(), AlgorithmFamily::MlDsa),
                0x12 => ("ML-DSA-65".to_string(), AlgorithmFamily::MlDsa),
                0x13 => ("ML-DSA-87".to_string(), AlgorithmFamily::MlDsa),
                0x14..=0x1f => ("SLH-DSA".to_string(), AlgorithmFamily::SlhDsa),
                _ => (
                    format!("algorithm {}", oid_to_string(oid)),
                    AlgorithmFamily::Unknown,
                ),
            };
        }
    }
    if oid == OID_ECDSA_SHA1 {
        return ("ECDSA with SHA-1".to_string(), AlgorithmFamily::Ecdsa);
    }
    // Some writers name the key type where the signature algorithm goes.
    if oid == OID_EC_PUBLIC_KEY {
        return (format!("ECDSA with {digest}"), AlgorithmFamily::Ecdsa);
    }
    if oid == OID_ED25519 {
        return ("Ed25519".to_string(), AlgorithmFamily::EdDsa);
    }
    if oid == OID_ED448 {
        return ("Ed448".to_string(), AlgorithmFamily::EdDsa);
    }
    (
        format!("algorithm {}", oid_to_string(oid)),
        AlgorithmFamily::Unknown,
    )
}

/// Name and family of the key in a `SubjectPublicKeyInfo`.
fn public_key_name(spki: &[u8]) -> (String, AlgorithmFamily) {
    let unknown = || ("unknown".to_string(), AlgorithmFamily::Unknown);
    let mut outer = Reader::new(spki);
    let Ok(info) = outer.expect(TAG_SEQUENCE, "SubjectPublicKeyInfo") else {
        return unknown();
    };
    let mut r = info.reader();
    let Some(alg) = r
        .expect(TAG_SEQUENCE, "key algorithm")
        .ok()
        .and_then(|tlv| algorithm_id(&tlv, "key algorithm").ok())
    else {
        return unknown();
    };
    if alg.oid == OID_RSA {
        use rsa::pkcs8::DecodePublicKey as _;
        return match rsa::PublicKey::from_public_key_der(spki) {
            Ok(key) => (
                format!("RSA {}", rsa::traits::PublicKeyParts::size(&key) * 8),
                AlgorithmFamily::Rsa,
            ),
            Err(_) => ("RSA".to_string(), AlgorithmFamily::Rsa),
        };
    }
    if alg.oid == OID_EC_PUBLIC_KEY {
        let curve = alg
            .parameters
            .filter(|p| p.tag == TAG_OID)
            .map(|p| p.content);
        let name = match curve {
            Some(c) if c == OID_CURVE_P256 => "EC P-256".to_string(),
            Some(c) if c == OID_CURVE_P384 => "EC P-384".to_string(),
            Some(c) if c == OID_CURVE_P521 => "EC P-521".to_string(),
            Some(c) => format!("EC curve {}", oid_to_string(c)),
            None => "EC".to_string(),
        };
        return (name, AlgorithmFamily::Ecdsa);
    }
    // The remaining key types are named like the signatures they make.
    let (name, family) = signature_name(alg.oid, "");
    if family == AlgorithmFamily::Unknown {
        (format!("key {}", oid_to_string(alg.oid)), family)
    } else if family == AlgorithmFamily::Dsa {
        ("DSA".to_string(), family)
    } else {
        (name, family)
    }
}

fn certificate_info_of(cert: &Cert<'_>) -> CertificateInfo {
    let (not_before_unix, not_after_unix) = cert.validity();
    let (public_key_algorithm, public_key_family) = public_key_name(&cert.spki);
    let (signature_algorithm, signature_family) = signature_name(cert.signature_alg.oid, "");
    CertificateInfo {
        subject: cert.subject_text(),
        issuer: cert.issuer_text(),
        serial: hex(integer_magnitude(
            cert.parsed.tbs_certificate().serial_number().as_bytes(),
        )),
        not_before_unix,
        not_after_unix,
        public_key_algorithm,
        public_key_family,
        signature_algorithm,
        signature_family,
        sha256: sha256(cert.der),
        der: cert.der.to_vec(),
    }
}

/// Describe one X.509 certificate (DER).
pub fn certificate_info(der: &[u8]) -> Result<CertificateInfo, String> {
    Cert::parse(der).map(|cert| certificate_info_of(&cert))
}

/// `YYMMDDhhmm[ss]Z` (UTCTime): Unix seconds. Years 50 to 99 are 19xx
/// (RFC 5280, the rule for UTCTime in a validity).
fn utc_time(content: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(content).ok()?.strip_suffix('Z')?;
    if !(text.len() == 10 || text.len() == 12) || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let field = |at: usize| -> Option<u64> { text.get(at..at + 2)?.parse().ok() };
    let yy = field(0)?;
    let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
    let second = if text.len() == 12 { field(10)? } else { 0 };
    unix_seconds(year, field(2)?, field(4)?, field(6)?, field(8)?, second)
}

/// The content of an OCTET STRING element, primitive or constructed.
fn octet_string<'a>(tlv: &Tlv<'a>, depth: u8) -> Result<Cow<'a, [u8]>, TokenError> {
    match tlv.tag {
        TAG_OCTET_STRING_CONSTRUCTED => {
            if depth > 8 {
                return Err(malformed("octet strings nested too deep"));
            }
            let mut out = Vec::new();
            let mut r = tlv.reader();
            while !r.is_empty() {
                let part = r.any().map_err(malformed)?;
                if part.tag != TAG_OCTET_STRING && part.tag != TAG_OCTET_STRING_CONSTRUCTED {
                    return Err(malformed("a constructed octet string holds something else"));
                }
                out.extend_from_slice(&octet_string(&part, depth + 1)?);
            }
            Ok(Cow::Owned(out))
        }
        // An OCTET STRING, or (PKCS #7 before CMS) any other type, whose
        // content octets are what is signed.
        _ => Ok(Cow::Borrowed(tlv.content)),
    }
}

/// (type, first value) of every attribute in a set of attributes. An
/// attribute that does not parse ends the list: what came before is kept.
fn attributes<'a>(set: &Tlv<'a>) -> Vec<(&'a [u8], Tlv<'a>)> {
    let mut out = Vec::new();
    let mut r = set.reader();
    while !r.is_empty() {
        let Ok(attr) = r.expect(TAG_SEQUENCE, "attribute") else {
            break;
        };
        let mut a = attr.reader();
        let Ok(oid) = a.expect(TAG_OID, "attribute type") else {
            break;
        };
        let Ok(values) = a.expect(TAG_SET, "attribute values") else {
            break;
        };
        if let Ok(first) = values.reader().any() {
            out.push((oid.content, first));
        }
    }
    out
}

enum SignerId<'a> {
    IssuerAndSerial { issuer: &'a [u8], serial: &'a [u8] },
    SubjectKeyId(&'a [u8]),
}

struct RawSigner<'a> {
    sid: SignerId<'a>,
    digest_oid: &'a [u8],
    signed_attrs: Option<Tlv<'a>>,
    signature_alg: AlgorithmId<'a>,
    signature: Cow<'a, [u8]>,
    unsigned_attrs: Option<Tlv<'a>>,
}

fn parse_signer<'a>(tlv: &Tlv<'a>) -> Result<RawSigner<'a>, TokenError> {
    let mut r = tlv.reader();
    r.expect(TAG_INTEGER, "SignerInfo version")
        .map_err(malformed)?;
    let sid = match r.peek_tag() {
        Some(TAG_SEQUENCE) => {
            let ias = r.any().map_err(malformed)?;
            let mut s = ias.reader();
            let issuer = s
                .expect(TAG_SEQUENCE, "signer issuer")
                .map_err(malformed)?
                .raw;
            let serial = s
                .expect(TAG_INTEGER, "signer serial")
                .map_err(malformed)?
                .content;
            SignerId::IssuerAndSerial {
                issuer,
                serial: integer_magnitude(serial),
            }
        }
        Some(TAG_CONTEXT_0_PRIMITIVE) => {
            SignerId::SubjectKeyId(r.any().map_err(malformed)?.content)
        }
        _ => return Err(malformed("SignerInfo: no signer identifier")),
    };
    let digest_oid = algorithm_id(
        &r.expect(TAG_SEQUENCE, "signer digest algorithm")
            .map_err(malformed)?,
        "signer digest algorithm",
    )
    .map_err(malformed)?
    .oid;
    let signed_attrs = r.optional(TAG_CONTEXT_0).map_err(malformed)?;
    let signature_alg = algorithm_id(
        &r.expect(TAG_SEQUENCE, "signature algorithm")
            .map_err(malformed)?,
        "signature algorithm",
    )
    .map_err(malformed)?;
    let signature = match r.peek_tag() {
        Some(TAG_OCTET_STRING | TAG_OCTET_STRING_CONSTRUCTED) => {
            octet_string(&r.any().map_err(malformed)?, 0)?
        }
        _ => return Err(malformed("SignerInfo: no signature")),
    };
    let unsigned_attrs = r.optional(TAG_CONTEXT_1).map_err(malformed)?;
    Ok(RawSigner {
        sid,
        digest_oid,
        signed_attrs,
        signature_alg,
        signature,
        unsigned_attrs,
    })
}

fn check_signer(
    signer: &RawSigner<'_>,
    cert: Option<&Cert<'_>>,
    content: Option<&[u8]>,
) -> SignatureCheck {
    let Some(cert) = cert else {
        return SignatureCheck::NotChecked(
            "the file does not carry the certificate of this signer".to_string(),
        );
    };
    let Some(digest) = digest_alg(signer.digest_oid) else {
        return SignatureCheck::NotChecked(format!(
            "{}: verification not implemented",
            digest_name(signer.digest_oid)
        ));
    };
    let no_content = || {
        SignatureCheck::NotChecked(
            "the signed content is not in the file (detached signature) and was not given"
                .to_string(),
        )
    };
    let message: Cow<'_, [u8]> = match &signer.signed_attrs {
        Some(attrs) => {
            if attrs.is_indefinite() {
                return SignatureCheck::NotChecked(
                    "the signed attributes are not DER: the bytes that were signed cannot be \
                     rebuilt"
                        .to_string(),
                );
            }
            let Some(message_digest) = attributes(attrs)
                .into_iter()
                .find(|(oid, value)| {
                    *oid == OID_ATTR_MESSAGE_DIGEST && value.tag == TAG_OCTET_STRING
                })
                .map(|(_, value)| value.content)
            else {
                return SignatureCheck::Failed(
                    "no messageDigest among the signed attributes".to_string(),
                );
            };
            let Some(content) = content else {
                return no_content();
            };
            if message_digest != hash(digest, content).as_slice() {
                return SignatureCheck::Failed(
                    "the content is not the one that was signed (its digest differs from the \
                     signed messageDigest)"
                        .to_string(),
                );
            }
            // The signature is over the attributes as a SET OF: the bytes
            // received with the `[0]` tag replaced (RFC 5652 section 5.4).
            let mut signed = Vec::with_capacity(attrs.raw.len());
            signed.push(TAG_SET);
            signed.extend_from_slice(attrs.raw.get(1..).unwrap_or(&[]));
            Cow::Owned(signed)
        }
        None => match content {
            Some(content) => Cow::Borrowed(content),
            None => return no_content(),
        },
    };
    match verify_signature(
        &cert.spki,
        &signer.signature_alg,
        Some(digest),
        &message,
        &signer.signature,
    ) {
        Ok(_) => SignatureCheck::Verified,
        Err(TokenError::BadSignature(why)) => SignatureCheck::Failed(why),
        Err(TokenError::Unsupported(what)) => {
            SignatureCheck::NotChecked(format!("{what}: verification not implemented"))
        }
        Err(other) => SignatureCheck::NotChecked(other.to_string()),
    }
}

/// Describe a CMS `SignedData` (a `ContentInfo`, DER or BER). Bytes after
/// the structure are ignored: the signature inside a PDF is padded.
///
/// `detached_content` is the content a detached signature is over, when the
/// caller has it: without it such a signature is reported as not checked.
/// It is ignored when the structure carries its content.
pub fn inspect(
    bytes: &[u8],
    detached_content: Option<&[u8]>,
) -> Result<SignedDataInfo, TokenError> {
    inspect_at(bytes, detached_content, 0)
}

fn inspect_at(
    bytes: &[u8],
    detached_content: Option<&[u8]>,
    depth: u8,
) -> Result<SignedDataInfo, TokenError> {
    // ContentInfo ::= SEQUENCE { contentType, content [0] EXPLICIT SignedData }
    let mut outer = Reader::new_ber(bytes);
    let content_info = outer
        .expect(TAG_SEQUENCE, "ContentInfo")
        .map_err(malformed)?;
    let mut ci = content_info.reader();
    if ci
        .expect(TAG_OID, "content type")
        .map_err(malformed)?
        .content
        != OID_SIGNED_DATA
    {
        return Err(malformed("not CMS signed data"));
    }
    let wrapped = ci.expect(TAG_CONTEXT_0, "signed data").map_err(malformed)?;
    let signed_data = wrapped
        .reader()
        .expect(TAG_SEQUENCE, "SignedData")
        .map_err(malformed)?;
    let mut sd = signed_data.reader();
    sd.expect(TAG_INTEGER, "SignedData version")
        .map_err(malformed)?;
    sd.expect(TAG_SET, "digestAlgorithms").map_err(malformed)?;
    let encap = sd
        .expect(TAG_SEQUENCE, "encapContentInfo")
        .map_err(malformed)?;
    let mut e = encap.reader();
    let content_type = e
        .expect(TAG_OID, "eContentType")
        .map_err(malformed)?
        .content;
    let e_content = match e.optional(TAG_CONTEXT_0).map_err(malformed)? {
        Some(explicit) => {
            let inner = explicit.reader().any().map_err(malformed)?;
            Some(octet_string(&inner, 0)?)
        }
        None => None,
    };
    let certificates = sd.optional(TAG_CONTEXT_0).map_err(malformed)?;
    sd.optional(TAG_CONTEXT_1).map_err(malformed)?;
    let signer_infos = sd.expect(TAG_SET, "signerInfos").map_err(malformed)?;

    let mut certs: Vec<Cert<'_>> = Vec::new();
    if let Some(set) = certificates {
        let mut c = set.reader();
        while !c.is_empty() {
            let element = c.any().map_err(malformed)?;
            // Attribute certificates and certificates that do not parse are
            // skipped: this is a description, not a validation.
            if element.tag == TAG_SEQUENCE {
                if let Ok(cert) = Cert::parse(element.raw) {
                    certs.push(cert);
                }
            }
        }
    }

    let content: Option<&[u8]> = e_content.as_deref().or(detached_content);
    let mut signers = Vec::new();
    let mut si = signer_infos.reader();
    while !si.is_empty() {
        let raw = parse_signer(&si.expect(TAG_SEQUENCE, "SignerInfo").map_err(malformed)?)?;
        let cert = certs.iter().find(|cert| match raw.sid {
            SignerId::IssuerAndSerial { issuer, serial } => {
                cert.issuer == issuer
                    && integer_magnitude(cert.parsed.tbs_certificate().serial_number().as_bytes())
                        == serial
            }
            SignerId::SubjectKeyId(key_id) => cert
                .parsed
                .tbs_certificate()
                .get_extension::<x509_cert::ext::pkix::SubjectKeyIdentifier>()
                .ok()
                .flatten()
                .is_some_and(|(_, ski)| ski.0.as_bytes() == key_id),
        });
        let digest_algorithm = digest_name(raw.digest_oid);
        let (signature_algorithm, mut family) =
            signature_name(raw.signature_alg.oid, &digest_algorithm);
        let certificate = cert.map(certificate_info_of);
        if family == AlgorithmFamily::Unknown {
            if let Some(info) = &certificate {
                family = info.public_key_family;
            }
        }
        let signing_time_unix = raw.signed_attrs.as_ref().and_then(|attrs| {
            attributes(attrs)
                .into_iter()
                .find(|(oid, _)| *oid == OID_ATTR_SIGNING_TIME)
                .and_then(|(_, value)| match value.tag {
                    TAG_UTC_TIME => utc_time(value.content),
                    TAG_GENERALIZED_TIME => generalized_time(value.content).ok().map(|t| t.0),
                    _ => None,
                })
        });
        let message_digest = raw.signed_attrs.as_ref().and_then(|attrs| {
            attributes(attrs)
                .into_iter()
                .find(|(oid, value)| {
                    *oid == OID_ATTR_MESSAGE_DIGEST && value.tag == TAG_OCTET_STRING
                })
                .map(|(_, value)| value.content.to_vec())
        });
        let mut signature_timestamps = Vec::new();
        if let (Some(attrs), true) = (&raw.unsigned_attrs, depth < 2) {
            for (oid, value) in attributes(attrs) {
                if oid != OID_ATTR_SIGNATURE_TIMESTAMP {
                    continue;
                }
                if let Ok(token) = inspect_at(value.raw, None, depth + 1) {
                    let covers_signature = token.timestamp.as_ref().and_then(|t| {
                        let alg = [
                            crate::ImprintAlg::Sha256,
                            crate::ImprintAlg::Sha384,
                            crate::ImprintAlg::Sha512,
                        ]
                        .into_iter()
                        .find(|alg| alg_name(*alg) == t.imprint_algorithm)?;
                        Some(hash(alg, &raw.signature) == t.imprint)
                    });
                    signature_timestamps.push(SignatureTimestamp {
                        token,
                        covers_signature,
                    });
                }
            }
        }
        signers.push(SignerDetails {
            digest_algorithm,
            signature_algorithm,
            family,
            signing_time_unix,
            message_digest,
            certificate,
            check: check_signer(&raw, cert, content),
            signature_timestamps,
        });
    }

    let timestamp = match (&e_content, content_type == OID_TST_INFO) {
        (Some(tst), true) => parse_tst_info(tst).ok().map(|tst| TimestampInfo {
            gen_time: tst.gen_time.clone(),
            gen_time_unix: tst.gen_time_unix,
            imprint_algorithm: digest_name(tst.imprint_alg),
            imprint: tst.imprint.to_vec(),
            serial: hex(integer_magnitude(tst.serial)),
            policy: oid_to_string(tst.policy),
        }),
        _ => None,
    };
    Ok(SignedDataInfo {
        content_type: if content_type == OID_DATA {
            "data".to_string()
        } else if content_type == OID_TST_INFO {
            "TSTInfo".to_string()
        } else {
            oid_to_string(content_type)
        },
        detached: e_content.is_none(),
        content_len: e_content.as_ref().map(|c| c.len()),
        indefinite_length: content_info.is_indefinite(),
        certificates: certs.iter().map(certificate_info_of).collect(),
        signers,
        timestamp,
    })
}

/// The content a `SignedData` carries, when it carries one: the document
/// inside a `.p7m`.
pub fn attached_content(bytes: &[u8]) -> Result<Option<Vec<u8>>, TokenError> {
    let mut outer = Reader::new_ber(bytes);
    let content_info = outer
        .expect(TAG_SEQUENCE, "ContentInfo")
        .map_err(malformed)?;
    let mut ci = content_info.reader();
    ci.expect(TAG_OID, "content type").map_err(malformed)?;
    let wrapped = ci.expect(TAG_CONTEXT_0, "signed data").map_err(malformed)?;
    let signed_data = wrapped
        .reader()
        .expect(TAG_SEQUENCE, "SignedData")
        .map_err(malformed)?;
    let mut sd = signed_data.reader();
    sd.expect(TAG_INTEGER, "SignedData version")
        .map_err(malformed)?;
    sd.expect(TAG_SET, "digestAlgorithms").map_err(malformed)?;
    let encap = sd
        .expect(TAG_SEQUENCE, "encapContentInfo")
        .map_err(malformed)?;
    let mut e = encap.reader();
    e.expect(TAG_OID, "eContentType").map_err(malformed)?;
    match e.optional(TAG_CONTEXT_0).map_err(malformed)? {
        Some(explicit) => {
            let inner = explicit.reader().any().map_err(malformed)?;
            Ok(Some(octet_string(&inner, 0)?.into_owned()))
        }
        None => Ok(None),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    // Made once with OpenSSL 1.1.1 (the key was thrown away):
    //   openssl req -x509 -newkey rsa:2048 -nodes -keyout rsa.key -out rsa.crt \
    //     -days 7300 -sha256 -subj "/C=IT/O=Viper test fixtures/CN=Mario Rossi (RSA test signer)"
    //   openssl cms -sign -binary -nodetach -in cms-content.txt -signer rsa.crt \
    //     -inkey rsa.key -outform DER -md sha256 -out cms-rsa-attached.p7m
    //   ... the same with -stream                  -> cms-rsa-stream.p7m (BER)
    //   ... without -nodetach and with -md sha1    -> cms-rsa-sha1-detached.p7s
    const CONTENT: &[u8] = include_bytes!("../tests/fixtures/cms-content.txt");
    const RSA_ATTACHED: &[u8] = include_bytes!("../tests/fixtures/cms-rsa-attached.p7m");
    const RSA_STREAM: &[u8] = include_bytes!("../tests/fixtures/cms-rsa-stream.p7m");
    const RSA_SHA1_DETACHED: &[u8] = include_bytes!("../tests/fixtures/cms-rsa-sha1-detached.p7s");
    const DIGICERT: &[u8] = include_bytes!("../tests/fixtures/digicert-sha256.tsr");

    #[test]
    fn an_rsa_signed_file_is_described_and_verified() {
        let info = inspect(RSA_ATTACHED, None).unwrap();
        assert_eq!(info.content_type, "data");
        assert!(!info.detached);
        assert!(!info.indefinite_length);
        assert_eq!(info.content_len, Some(CONTENT.len()));
        assert_eq!(info.signers.len(), 1);
        let signer = &info.signers[0];
        assert_eq!(signer.family, AlgorithmFamily::Rsa);
        assert_eq!(signer.family.quantum_vulnerable(), Some(true));
        assert_eq!(signer.signature_algorithm, "RSA PKCS#1 v1.5 with SHA-256");
        assert_eq!(signer.check, SignatureCheck::Verified);
        assert!(signer.signing_time_unix.is_some());
        let cert = signer.certificate.as_ref().unwrap();
        assert!(cert.subject.contains("Mario Rossi (RSA test signer)"));
        assert_eq!(cert.public_key_algorithm, "RSA 2048");
        assert_eq!(cert.signature_algorithm, "RSA PKCS#1 v1.5 with SHA-256");
        assert!(cert.not_after_unix > cert.not_before_unix);
        assert_eq!(
            attached_content(RSA_ATTACHED).unwrap().as_deref(),
            Some(CONTENT)
        );
    }

    #[test]
    fn a_ber_file_with_indefinite_lengths_reads_the_same() {
        let info = inspect(RSA_STREAM, None).unwrap();
        assert!(info.indefinite_length);
        assert_eq!(info.content_len, Some(CONTENT.len()));
        assert_eq!(info.signers[0].check, SignatureCheck::Verified);
        assert_eq!(
            attached_content(RSA_STREAM).unwrap().as_deref(),
            Some(CONTENT)
        );
    }

    #[test]
    fn one_byte_changed_in_the_content_fails_the_check() {
        let at = RSA_ATTACHED
            .windows(9)
            .position(|w| w == b"Contratto")
            .unwrap();
        let mut bytes = RSA_ATTACHED.to_vec();
        bytes[at] ^= 0x20;
        let info = inspect(&bytes, None).unwrap();
        assert!(matches!(info.signers[0].check, SignatureCheck::Failed(_)));
        // A byte of the signature value (the last bytes of the file).
        let mut bytes = RSA_ATTACHED.to_vec();
        let last = bytes.len() - 5;
        bytes[last] ^= 0x01;
        let info = inspect(&bytes, None).unwrap();
        assert!(matches!(info.signers[0].check, SignatureCheck::Failed(_)));
    }

    #[test]
    fn what_cannot_be_checked_is_said_not_to_be() {
        // SHA-1: described, never called valid.
        let info = inspect(RSA_SHA1_DETACHED, Some(CONTENT)).unwrap();
        assert!(info.detached);
        let signer = &info.signers[0];
        assert_eq!(signer.digest_algorithm, "SHA-1");
        assert_eq!(signer.family, AlgorithmFamily::Rsa);
        match &signer.check {
            SignatureCheck::NotChecked(why) => assert!(why.contains("SHA-1"), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_time_stamp_token_is_signed_data_over_a_tst_info() {
        let token = crate::token::token_from_response(DIGICERT).unwrap();
        let info = inspect(token, None).unwrap();
        assert_eq!(info.content_type, "TSTInfo");
        let stamp = info.timestamp.as_ref().unwrap();
        assert_eq!(stamp.imprint_algorithm, "SHA-256");
        assert_eq!(stamp.imprint.len(), 32);
        assert!(stamp.gen_time_unix > 1_600_000_000);
        assert_eq!(info.signers[0].family, AlgorithmFamily::Rsa);
        assert_eq!(info.signers[0].check, SignatureCheck::Verified);
        assert!(info.signers[0]
            .certificate
            .as_ref()
            .unwrap()
            .subject
            .contains("DigiCert"));
    }

    #[test]
    fn not_signed_data_is_refused_and_padding_is_ignored() {
        assert!(inspect(b"%PDF-1.7 not a signature", None).is_err());
        assert!(inspect(&[0x30, 0x03, 0x02, 0x01, 0x01], None).is_err());
        let mut padded = RSA_ATTACHED.to_vec();
        padded.extend_from_slice(&[0u8; 64]);
        assert_eq!(
            inspect(&padded, None).unwrap().signers[0].check,
            SignatureCheck::Verified
        );
    }

    #[cfg(feature = "testing")]
    #[test]
    fn an_ecdsa_signature_attached_and_detached() {
        let signer = crate::testing::TestSigner::new(&[7u8; 32], "Anna Bianchi (test)").unwrap();
        let attached = signer.sign(b"the deed", false, 1_700_000_000);
        let info = inspect(&attached, None).unwrap();
        let s = &info.signers[0];
        assert_eq!(s.family, AlgorithmFamily::Ecdsa);
        assert_eq!(s.signature_algorithm, "ECDSA with SHA-256");
        assert_eq!(s.signing_time_unix, Some(1_700_000_000));
        assert_eq!(s.check, SignatureCheck::Verified);
        let cert = s.certificate.as_ref().unwrap();
        assert_eq!(cert.public_key_algorithm, "EC P-256");
        assert_eq!(cert.subject, "CN=Anna Bianchi (test)");
        assert_eq!(
            certificate_info(signer.certificate_der()).unwrap().sha256,
            cert.sha256
        );

        let detached = signer.sign(b"the deed", true, 1_700_000_000);
        let alone = inspect(&detached, None).unwrap();
        assert!(alone.detached);
        assert_eq!(
            alone.signers[0].message_digest.as_deref(),
            Some(sha256(b"the deed").as_slice())
        );
        assert!(matches!(
            alone.signers[0].check,
            SignatureCheck::NotChecked(_)
        ));
        let with = inspect(&detached, Some(b"the deed")).unwrap();
        assert_eq!(with.signers[0].check, SignatureCheck::Verified);
        let other = inspect(&detached, Some(b"another deed")).unwrap();
        assert!(matches!(other.signers[0].check, SignatureCheck::Failed(_)));
    }

    #[test]
    fn utc_times() {
        assert_eq!(utc_time(b"700101000000Z"), Some(0));
        assert_eq!(utc_time(b"000229000000Z"), Some(951_782_400));
        assert_eq!(utc_time(b"0002290000Z"), Some(951_782_400));
        assert_eq!(utc_time(b"000229000000"), None);
    }

    #[test]
    fn families() {
        assert_eq!(signature_name(OID_ED25519, "").1, AlgorithmFamily::EdDsa);
        let ml_dsa_65 = [ARC_NIST_SIGNATURES, &[0x12]].concat();
        assert_eq!(
            signature_name(&ml_dsa_65, ""),
            ("ML-DSA-65".to_string(), AlgorithmFamily::MlDsa)
        );
        assert_eq!(AlgorithmFamily::MlDsa.quantum_vulnerable(), Some(false));
        assert_eq!(AlgorithmFamily::Unknown.quantum_vulnerable(), None);
        assert_eq!(
            signature_name(&[0x2a, 0x03], "").1,
            AlgorithmFamily::Unknown
        );
    }
}
