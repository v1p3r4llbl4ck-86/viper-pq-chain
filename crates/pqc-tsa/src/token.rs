// SPDX-License-Identifier: Apache-2.0
//! Offline verification of an RFC 3161 time-stamp token.
//!
//! [`verify_timestamp`] takes what a time-stamping authority answered (the
//! whole `TimeStampResp`, or the `TimeStampToken` inside it) and the digest
//! that was sent, and checks, with no network:
//!
//! 1. the answer is `granted` and carries a token (when it is a response);
//! 2. the token is a CMS `SignedData` (RFC 5652) whose content is a
//!    `TSTInfo`, with exactly one signer;
//! 3. the `messageImprint` of the `TSTInfo` is the digest given, under the
//!    algorithm given;
//! 4. the signer certificate is inside the token (the request asks for it
//!    with `certReq`), is the one the signer names, and is the one the signed
//!    `signingCertificate` attribute commits to (RFC 3161 §2.4.2);
//! 5. the signed attributes carry the content type and the digest of the
//!    `TSTInfo`, and the signature over them verifies with the key of that
//!    certificate;
//! 6. the certificate is meant for time-stamping (extended key usage) and
//!    was valid at the time the token states;
//! 7. only when the caller gives certificates it trusts: a chain of
//!    signatures leads from the signer certificate to one of them, through
//!    the certificates inside the token.
//!
//! What it does **not** do: decide that the authority is trustworthy when no
//! trusted certificate is given (the caller prints the fingerprint and the
//! reader decides), check revocation (no CRL, no OCSP: that needs a network
//! or data of its own), or apply the whole of RFC 5280 path validation (name
//! constraints, policies). Signatures: RSA PKCS#1 v1.5 and ECDSA P-256 /
//! P-384, with SHA-256, SHA-384 or SHA-512. RSASSA-PSS is refused by name.
//!
//! The CMS layer is read by hand ([`crate::der`]): the released `cms` crate
//! of the RustCrypto project is on the previous generation of `der`, and the
//! one on the current generation is a release candidate. Certificates are
//! parsed by `x509-cert`; signatures by `rsa`, `p256`, `p384`.

use sha2::Digest as _;
use x509_cert::der::{Decode as _, Encode as _};

use crate::der::{
    algorithm_id, generalized_time, integer_magnitude, integer_u64, oid_to_string, AlgorithmId,
    Reader, Tlv, TAG_BIT_STRING, TAG_CONTEXT_0, TAG_CONTEXT_0_PRIMITIVE, TAG_CONTEXT_1,
    TAG_GENERALIZED_TIME, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE, TAG_SET,
};
use crate::ImprintAlg;

// Object identifiers, as the content bytes of their DER encoding.
/// CMS signed-data content type (PKCS #7).
pub(crate) const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
/// `id-ct-TSTInfo` (S/MIME content types).
pub(crate) const OID_TST_INFO: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
];
/// PKCS #9 `contentType` attribute.
pub(crate) const OID_ATTR_CONTENT_TYPE: &[u8] =
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
/// PKCS #9 `messageDigest` attribute.
pub(crate) const OID_ATTR_MESSAGE_DIGEST: &[u8] =
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
/// `id-aa-signingCertificate` (RFC 2634, SHA-1 certificate hash).
const OID_ATTR_SIGNING_CERT: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0c,
];
/// `id-aa-signingCertificateV2` (RFC 5035).
const OID_ATTR_SIGNING_CERT_V2: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x2f,
];
/// `id-kp-timeStamping` extended key usage.
const OID_KP_TIME_STAMPING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];
pub(crate) const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
pub(crate) const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
pub(crate) const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
/// `rsaEncryption` (PKCS #1): an RSA key, or an RSA PKCS#1 v1.5 signature
/// whose digest is named elsewhere.
pub(crate) const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
pub(crate) const OID_RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
pub(crate) const OID_RSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
pub(crate) const OID_RSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
pub(crate) const OID_RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
/// `id-ecPublicKey` (ANSI X9.62).
pub(crate) const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// The NIST P-256 curve (`prime256v1`).
pub(crate) const OID_CURVE_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// The NIST P-384 curve (`secp384r1`).
pub(crate) const OID_CURVE_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
pub(crate) const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
pub(crate) const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
pub(crate) const OID_ECDSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];

/// A time-stamp answer larger than this is not read.
pub const MAX_TOKEN_BYTES: usize = 64 * 1024;
/// Longest chain of certificates followed towards a trusted one.
const MAX_CHAIN: usize = 8;

/// The shortest RSA modulus a signature is accepted from.
const MIN_RSA_BITS: usize = 2048;

/// Why a token was not accepted. The text of each says what was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    /// The bytes are not a DER time-stamp response or token.
    Malformed(String),
    /// The authority answered, but did not grant a time-stamp.
    NotGranted { status: u64, text: String },
    /// The token stamps another digest, or uses another digest algorithm.
    ImprintMismatch(String),
    /// The certificate of the signer is not usable: absent, not the one the
    /// signed attributes commit to, not for time-stamping, or not valid at
    /// the time of the token.
    SignerCertificate(String),
    /// The digest of the `TSTInfo` is not the one that was signed.
    MessageDigestMismatch,
    /// The signature does not verify.
    BadSignature(String),
    /// An algorithm this verifier does not implement.
    Unsupported(String),
    /// No chain of signatures from the signer to a trusted certificate.
    Untrusted(String),
}

impl core::fmt::Display for TokenError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "not a time-stamp token: {why}"),
            Self::NotGranted { status, text } => write!(
                f,
                "the authority did not grant a time-stamp (status {status}{}{text})",
                if text.is_empty() { "" } else { ": " }
            ),
            Self::ImprintMismatch(why) => write!(f, "the token stamps something else: {why}"),
            Self::SignerCertificate(why) => write!(f, "signer certificate: {why}"),
            Self::MessageDigestMismatch => write!(
                f,
                "the signed message digest is not the digest of the TSTInfo in the token"
            ),
            Self::BadSignature(why) => write!(f, "the signature does not verify: {why}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::Untrusted(why) => write!(f, "not issued under a trusted certificate: {why}"),
        }
    }
}

impl std::error::Error for TokenError {}

pub(crate) fn malformed(why: impl Into<String>) -> TokenError {
    TokenError::Malformed(why.into())
}

/// Whether the signer certificate was tied to a certificate the caller
/// trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    /// No trusted certificate was given: the token is signed by the
    /// certificate it carries, and that is all that was established.
    NotChecked,
    /// A chain of signatures leads to this trusted certificate.
    Anchored {
        /// Subject of the trusted certificate reached.
        subject: String,
        /// SHA-256 of that certificate.
        sha256: [u8; 32],
        /// Certificates from the signer (included) up to the trusted one
        /// (excluded when it is the issuer, included when the signer
        /// certificate itself is trusted).
        chain_len: usize,
    },
}

/// A token whose signature was verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedToken {
    /// `genTime`, Unix seconds (a fraction of a second is dropped).
    pub gen_time_unix: u64,
    /// `genTime` as the token writes it (`YYYYMMDDhhmmss[.s]Z`).
    pub gen_time: String,
    pub imprint_alg: ImprintAlg,
    pub imprint: Vec<u8>,
    /// `serialNumber` of the token, hex.
    pub serial: String,
    /// The policy of the authority, dotted notation.
    pub policy: String,
    /// Subject of the certificate that signed, RFC 4514 text.
    pub signer_subject: String,
    /// Issuer of that certificate.
    pub signer_issuer: String,
    /// SHA-256 of the signer certificate (DER).
    pub signer_cert_sha256: [u8; 32],
    /// The signer certificate, DER.
    pub signer_cert_der: Vec<u8>,
    /// Validity of the signer certificate, Unix seconds.
    pub signer_not_before: u64,
    pub signer_not_after: u64,
    /// For example `RSA PKCS#1 v1.5 with SHA-256`.
    pub signature_algorithm: String,
    /// Certificates carried by the token.
    pub embedded_certificates: usize,
    pub trust: Trust,
}

pub(crate) fn digest_alg(oid: &[u8]) -> Option<ImprintAlg> {
    match oid {
        o if o == OID_SHA256 => Some(ImprintAlg::Sha256),
        o if o == OID_SHA384 => Some(ImprintAlg::Sha384),
        o if o == OID_SHA512 => Some(ImprintAlg::Sha512),
        _ => None,
    }
}

pub(crate) fn alg_name(alg: ImprintAlg) -> &'static str {
    match alg {
        ImprintAlg::Sha256 => "SHA-256",
        ImprintAlg::Sha384 => "SHA-384",
        ImprintAlg::Sha512 => "SHA-512",
    }
}

pub(crate) fn hash(alg: ImprintAlg, data: &[u8]) -> Vec<u8> {
    match alg {
        ImprintAlg::Sha256 => sha2::Sha256::digest(data).to_vec(),
        ImprintAlg::Sha384 => sha2::Sha384::digest(data).to_vec(),
        ImprintAlg::Sha512 => sha2::Sha512::digest(data).to_vec(),
    }
}

/// SHA-256 of a byte string.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(data).into()
}

/// A certificate: the pieces of its DER the checks need, and its parsed form.
pub(crate) struct Cert<'a> {
    pub(crate) der: &'a [u8],
    /// `tbsCertificate`, tag and length included: what the issuer signed.
    tbs: &'a [u8],
    pub(crate) signature_alg: AlgorithmId<'a>,
    signature: &'a [u8],
    pub(crate) issuer: Vec<u8>,
    subject: Vec<u8>,
    pub(crate) spki: Vec<u8>,
    pub(crate) parsed: x509_cert::Certificate,
}

impl<'a> Cert<'a> {
    pub(crate) fn parse(der: &'a [u8]) -> Result<Self, String> {
        let parsed = x509_cert::Certificate::from_der(der)
            .map_err(|e| format!("not an X.509 certificate: {e}"))?;
        let mut outer = Reader::new(der);
        let cert = outer.expect(TAG_SEQUENCE, "certificate")?;
        outer.finish("certificate")?;
        let mut r = cert.reader();
        let tbs = r.expect(TAG_SEQUENCE, "tbsCertificate")?;
        let signature_alg = algorithm_id(
            &r.expect(TAG_SEQUENCE, "certificate signature algorithm")?,
            "certificate signature algorithm",
        )?;
        let bits = r.expect(TAG_BIT_STRING, "certificate signature")?;
        let signature = match bits.content.split_first() {
            Some((0, signature)) => signature,
            _ => return Err("certificate signature: not a whole number of bytes".to_string()),
        };
        let tbs_parsed = parsed.tbs_certificate();
        let encode = |what: &str, r: x509_cert::der::Result<Vec<u8>>| {
            r.map_err(|e| format!("certificate {what}: {e}"))
        };
        Ok(Self {
            der,
            tbs: tbs.raw,
            signature_alg,
            signature,
            issuer: encode("issuer", tbs_parsed.issuer().to_der())?,
            subject: encode("subject", tbs_parsed.subject().to_der())?,
            spki: encode("public key", tbs_parsed.subject_public_key_info().to_der())?,
            parsed,
        })
    }

    pub(crate) fn subject_text(&self) -> String {
        self.parsed.tbs_certificate().subject().to_string()
    }

    pub(crate) fn issuer_text(&self) -> String {
        self.parsed.tbs_certificate().issuer().to_string()
    }

    pub(crate) fn validity(&self) -> (u64, u64) {
        let validity = self.parsed.tbs_certificate().validity();
        (
            validity.not_before.to_unix_duration().as_secs(),
            validity.not_after.to_unix_duration().as_secs(),
        )
    }

    fn valid_at(&self, unix: u64) -> bool {
        let (from, to) = self.validity();
        from <= unix && unix <= to
    }

    fn is_time_stamping(&self) -> Result<bool, String> {
        let eku = self
            .parsed
            .tbs_certificate()
            .get_extension::<x509_cert::ext::pkix::ExtendedKeyUsage>()
            .map_err(|e| format!("extended key usage: {e}"))?;
        Ok(eku.is_some_and(|(_, usages)| {
            usages
                .0
                .iter()
                .any(|oid| oid.as_bytes() == OID_KP_TIME_STAMPING)
        }))
    }

    fn is_ca(&self) -> bool {
        self.parsed
            .tbs_certificate()
            .get_extension::<x509_cert::ext::pkix::BasicConstraints>()
            .ok()
            .flatten()
            .is_some_and(|(_, constraints)| constraints.ca)
    }
}

/// Verify `signature` over `message` with the key in `spki`.
///
/// `signature_alg` is the algorithm the signature names. `rsaEncryption`
/// names no digest: `fallback_digest` (the digest algorithm of the CMS
/// signer) is used then. Returns the digest used and a name for the scheme.
pub(crate) fn verify_signature(
    spki: &[u8],
    signature_alg: &AlgorithmId<'_>,
    fallback_digest: Option<ImprintAlg>,
    message: &[u8],
    signature: &[u8],
) -> Result<(ImprintAlg, String), TokenError> {
    use rsa::signature::hazmat::PrehashVerifier as _;

    enum Scheme {
        Rsa,
        Ecdsa,
    }
    let oid = signature_alg.oid;
    let (scheme, digest) = match oid {
        o if o == OID_RSA => (Scheme::Rsa, fallback_digest),
        o if o == OID_RSA_SHA256 => (Scheme::Rsa, Some(ImprintAlg::Sha256)),
        o if o == OID_RSA_SHA384 => (Scheme::Rsa, Some(ImprintAlg::Sha384)),
        o if o == OID_RSA_SHA512 => (Scheme::Rsa, Some(ImprintAlg::Sha512)),
        o if o == OID_ECDSA_SHA256 => (Scheme::Ecdsa, Some(ImprintAlg::Sha256)),
        o if o == OID_ECDSA_SHA384 => (Scheme::Ecdsa, Some(ImprintAlg::Sha384)),
        o if o == OID_ECDSA_SHA512 => (Scheme::Ecdsa, Some(ImprintAlg::Sha512)),
        o if o == OID_RSA_PSS => {
            return Err(TokenError::Unsupported(
                "RSASSA-PSS signatures are not implemented".to_string(),
            ))
        }
        other => {
            return Err(TokenError::Unsupported(format!(
                "signature algorithm {}",
                oid_to_string(other)
            )))
        }
    };
    let digest = digest.ok_or_else(|| {
        TokenError::Unsupported("an RSA signature that names no digest algorithm".to_string())
    })?;
    if let Some(expected) = fallback_digest {
        if expected != digest {
            return Err(TokenError::BadSignature(format!(
                "the signature is over {}, the signer declares {}",
                alg_name(digest),
                alg_name(expected)
            )));
        }
    }
    let prehash = hash(digest, message);

    // SubjectPublicKeyInfo ::= SEQUENCE { algorithm, subjectPublicKey BIT STRING }
    let bad_key = |why: String| TokenError::SignerCertificate(format!("public key: {why}"));
    let mut outer = Reader::new(spki);
    let info = outer
        .expect(TAG_SEQUENCE, "SubjectPublicKeyInfo")
        .map_err(bad_key)?;
    let mut r = info.reader();
    let key_alg = algorithm_id(
        &r.expect(TAG_SEQUENCE, "key algorithm").map_err(bad_key)?,
        "key algorithm",
    )
    .map_err(bad_key)?;
    let key_bits = r
        .expect(TAG_BIT_STRING, "subjectPublicKey")
        .map_err(bad_key)?;
    let key_bytes = match key_bits.content.split_first() {
        Some((0, bytes)) => bytes,
        _ => return Err(bad_key("not a whole number of bytes".to_string())),
    };
    let failed = |e: rsa::signature::Error| TokenError::BadSignature(e.to_string());

    match scheme {
        Scheme::Rsa => {
            if key_alg.oid != OID_RSA {
                return Err(TokenError::BadSignature(
                    "an RSA signature, but the certificate does not hold an RSA key".to_string(),
                ));
            }
            use rsa::pkcs8::DecodePublicKey as _;
            let key = rsa::PublicKey::from_public_key_der(spki)
                .map_err(|e| bad_key(format!("RSA key: {e}")))?;
            let bits = rsa::traits::PublicKeyParts::size(&key) * 8;
            if bits < MIN_RSA_BITS {
                return Err(TokenError::Unsupported(format!(
                    "an RSA key of {bits} bits (at least {MIN_RSA_BITS})"
                )));
            }
            let signature = rsa::pkcs1v15::Signature::try_from(signature)
                .map_err(|e| TokenError::BadSignature(e.to_string()))?;
            match digest {
                ImprintAlg::Sha256 => rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(key)
                    .verify_prehash(&prehash, &signature),
                ImprintAlg::Sha384 => rsa::pkcs1v15::VerifyingKey::<sha2::Sha384>::new(key)
                    .verify_prehash(&prehash, &signature),
                ImprintAlg::Sha512 => rsa::pkcs1v15::VerifyingKey::<sha2::Sha512>::new(key)
                    .verify_prehash(&prehash, &signature),
            }
            .map_err(failed)?;
            Ok((digest, format!("RSA PKCS#1 v1.5 with {}", alg_name(digest))))
        }
        Scheme::Ecdsa => {
            if key_alg.oid != OID_EC_PUBLIC_KEY {
                return Err(TokenError::BadSignature(
                    "an ECDSA signature, but the certificate does not hold an EC key".to_string(),
                ));
            }
            let curve = key_alg
                .parameters
                .filter(|p| p.tag == TAG_OID)
                .map(|p| p.content)
                .ok_or_else(|| bad_key("an EC key without a named curve".to_string()))?;
            if curve == OID_CURVE_P256 {
                let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(key_bytes)
                    .map_err(|e| bad_key(format!("P-256 key: {e}")))?;
                let signature = p256::ecdsa::DerSignature::from_bytes(signature)
                    .map_err(|e| TokenError::BadSignature(e.to_string()))?;
                key.verify_prehash(&prehash, &signature).map_err(failed)?;
                Ok((digest, format!("ECDSA P-256 with {}", alg_name(digest))))
            } else if curve == OID_CURVE_P384 {
                let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(key_bytes)
                    .map_err(|e| bad_key(format!("P-384 key: {e}")))?;
                let signature = p384::ecdsa::DerSignature::from_bytes(signature)
                    .map_err(|e| TokenError::BadSignature(e.to_string()))?;
                key.verify_prehash(&prehash, &signature).map_err(failed)?;
                Ok((digest, format!("ECDSA P-384 with {}", alg_name(digest))))
            } else {
                Err(TokenError::Unsupported(format!(
                    "elliptic curve {}",
                    oid_to_string(curve)
                )))
            }
        }
    }
}

/// `child` carries a signature of `issuer` over its `tbsCertificate`.
fn signed_by(child: &Cert<'_>, issuer: &Cert<'_>) -> bool {
    child.issuer == issuer.subject
        && verify_signature(
            &issuer.spki,
            &child.signature_alg,
            None,
            child.tbs,
            child.signature,
        )
        .is_ok()
}

/// Follow issuer signatures from `signer` to one of `trusted`, through
/// `embedded`. Every certificate on the way must be valid at `at`, and every
/// issuer must be a certification authority.
fn chain_to_trusted(
    signer: &Cert<'_>,
    embedded: &[Cert<'_>],
    trusted: &[Cert<'_>],
    at: u64,
) -> Result<Trust, TokenError> {
    let anchored = |anchor: &Cert<'_>, chain_len: usize| Trust::Anchored {
        subject: anchor.subject_text(),
        sha256: sha256(anchor.der),
        chain_len,
    };
    let mut current = signer;
    for chain_len in 1..=MAX_CHAIN {
        if let Some(same) = trusted.iter().find(|t| t.der == current.der) {
            return Ok(anchored(same, chain_len));
        }
        if let Some(issuer) = trusted.iter().find(|t| signed_by(current, t)) {
            if !issuer.is_ca() {
                return Err(TokenError::Untrusted(format!(
                    "{} signed {} but is not a certification authority",
                    issuer.subject_text(),
                    current.subject_text()
                )));
            }
            if !issuer.valid_at(at) {
                return Err(TokenError::Untrusted(format!(
                    "the trusted certificate {} was not valid at the time of the token",
                    issuer.subject_text()
                )));
            }
            return Ok(anchored(issuer, chain_len));
        }
        let next = embedded
            .iter()
            .find(|e| e.der != current.der && e.is_ca() && signed_by(current, e))
            .ok_or_else(|| {
                TokenError::Untrusted(format!(
                    "no trusted certificate signed {} (issuer: {}), and the token carries no \
                     certificate that leads further",
                    current.subject_text(),
                    current.issuer_text()
                ))
            })?;
        if !next.valid_at(at) {
            return Err(TokenError::Untrusted(format!(
                "the intermediate certificate {} was not valid at the time of the token",
                next.subject_text()
            )));
        }
        current = next;
    }
    Err(TokenError::Untrusted(format!(
        "no trusted certificate within {MAX_CHAIN} certificates of the signer"
    )))
}

/// The `TimeStampToken` inside a `TimeStampResp` (RFC 3161 §2.4.2), after
/// checking that the status is `granted` (0) or `grantedWithMods` (1). A
/// bare token is returned as it is.
pub fn token_from_response(der: &[u8]) -> Result<&[u8], TokenError> {
    if der.len() > MAX_TOKEN_BYTES {
        return Err(malformed(format!(
            "{} bytes, more than the {MAX_TOKEN_BYTES} accepted",
            der.len()
        )));
    }
    let mut outer = Reader::new(der);
    let top = outer
        .expect(TAG_SEQUENCE, "outer SEQUENCE")
        .map_err(malformed)?;
    outer.finish("outer SEQUENCE").map_err(malformed)?;
    let mut r = top.reader();
    match r.peek_tag() {
        // ContentInfo ::= SEQUENCE { contentType OID, ... }: a bare token.
        Some(TAG_OID) => Ok(der),
        // TimeStampResp ::= SEQUENCE { status PKIStatusInfo, timeStampToken OPTIONAL }
        Some(TAG_SEQUENCE) => {
            let status_info = r.expect(TAG_SEQUENCE, "PKIStatusInfo").map_err(malformed)?;
            let mut s = status_info.reader();
            let status = integer_u64(
                s.expect(TAG_INTEGER, "PKIStatus")
                    .map_err(malformed)?
                    .content,
            )
            .ok_or_else(|| malformed("PKIStatus is not a small number"))?;
            if status > 1 {
                // PKIFreeText ::= SEQUENCE OF UTF8String
                let text = s
                    .optional(TAG_SEQUENCE)
                    .ok()
                    .flatten()
                    .and_then(|free| free.reader().any().ok())
                    .map(|first| String::from_utf8_lossy(first.content).into_owned())
                    .unwrap_or_default();
                return Err(TokenError::NotGranted { status, text });
            }
            let token = r
                .expect(TAG_SEQUENCE, "timeStampToken")
                .map_err(|_| malformed("the response is granted but carries no token"))?;
            r.finish("TimeStampResp").map_err(malformed)?;
            Ok(token.raw)
        }
        _ => Err(malformed(
            "neither a TimeStampResp nor a TimeStampToken".to_string(),
        )),
    }
}

/// Certificates from a file: PEM (`CERTIFICATE` blocks, one or many) or one
/// DER certificate. Each is returned as DER, after checking that it parses.
pub fn parse_certificates(bytes: &[u8]) -> Result<Vec<Vec<u8>>, TokenError> {
    let ders: Vec<Vec<u8>> = if bytes.first() == Some(&TAG_SEQUENCE) {
        vec![bytes.to_vec()]
    } else {
        x509_cert::Certificate::load_pem_chain(bytes)
            .map_err(|e| malformed(format!("not PEM certificates: {e}")))?
            .iter()
            .map(|cert| cert.to_der())
            .collect::<Result<_, _>>()
            .map_err(|e| malformed(format!("certificate: {e}")))?
    };
    if ders.is_empty() {
        return Err(malformed("no certificate in the file"));
    }
    for der in &ders {
        Cert::parse(der).map_err(malformed)?;
    }
    Ok(ders)
}

/// The fields of a `SignerInfo` (RFC 5652 §5.3) the verification uses.
struct SignerInfo<'a> {
    /// `IssuerAndSerialNumber`: the issuer name (whole element) and the
    /// serial magnitude; or the subject key identifier.
    sid: SignerId<'a>,
    digest_alg: ImprintAlg,
    /// `signedAttrs`, whole element, as received (tag `[0]`).
    signed_attrs: Tlv<'a>,
    signature_alg: AlgorithmId<'a>,
    signature: &'a [u8],
}

enum SignerId<'a> {
    IssuerAndSerial { issuer: &'a [u8], serial: &'a [u8] },
    SubjectKeyId(&'a [u8]),
}

fn parse_signer_info<'a>(tlv: &Tlv<'a>) -> Result<SignerInfo<'a>, TokenError> {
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
    let digest = algorithm_id(
        &r.expect(TAG_SEQUENCE, "signer digest algorithm")
            .map_err(malformed)?,
        "signer digest algorithm",
    )
    .map_err(malformed)?;
    let digest_alg = digest_alg(digest.oid).ok_or_else(|| {
        TokenError::Unsupported(format!("digest algorithm {}", oid_to_string(digest.oid)))
    })?;
    let signed_attrs = r
        .optional(TAG_CONTEXT_0)
        .map_err(malformed)?
        .ok_or_else(|| {
            malformed("SignerInfo: no signed attributes (a time-stamp token must have them)")
        })?;
    let signature_alg = algorithm_id(
        &r.expect(TAG_SEQUENCE, "signature algorithm")
            .map_err(malformed)?,
        "signature algorithm",
    )
    .map_err(malformed)?;
    let signature = r
        .expect(TAG_OCTET_STRING, "signature")
        .map_err(malformed)?
        .content;
    Ok(SignerInfo {
        sid,
        digest_alg,
        signed_attrs,
        signature_alg,
        signature,
    })
}

/// The single value of each signed attribute the verification reads.
#[derive(Default)]
struct SignedAttributes<'a> {
    content_type: Option<&'a [u8]>,
    message_digest: Option<&'a [u8]>,
    /// (digest algorithm, hash) of the signer certificate, from
    /// `signingCertificateV2`.
    signing_cert_v2: Option<(ImprintAlg, &'a [u8])>,
    /// SHA-1 of the signer certificate, from `signingCertificate`.
    signing_cert_v1: Option<&'a [u8]>,
}

fn parse_signed_attributes<'a>(attrs: &Tlv<'a>) -> Result<SignedAttributes<'a>, TokenError> {
    let mut out = SignedAttributes::default();
    let mut r = attrs.reader();
    while !r.is_empty() {
        // Attribute ::= SEQUENCE { attrType OID, attrValues SET OF ANY }
        let attr = r
            .expect(TAG_SEQUENCE, "signed attribute")
            .map_err(malformed)?;
        let mut a = attr.reader();
        let oid = a
            .expect(TAG_OID, "attribute type")
            .map_err(malformed)?
            .content;
        let values = a.expect(TAG_SET, "attribute values").map_err(malformed)?;
        let mut v = values.reader();
        let first = v
            .any()
            .map_err(|e| malformed(format!("attribute value: {e}")))?;
        let single = |what: &str| {
            if v.is_empty() {
                Ok(())
            } else {
                Err(malformed(format!(
                    "the {what} attribute has several values"
                )))
            }
        };
        let twice = |what: &str| malformed(format!("the {what} attribute appears twice"));
        if oid == OID_ATTR_CONTENT_TYPE {
            single("contentType")?;
            if first.tag != TAG_OID || out.content_type.replace(first.content).is_some() {
                return Err(twice("contentType"));
            }
        } else if oid == OID_ATTR_MESSAGE_DIGEST {
            single("messageDigest")?;
            if first.tag != TAG_OCTET_STRING || out.message_digest.replace(first.content).is_some()
            {
                return Err(twice("messageDigest"));
            }
        } else if oid == OID_ATTR_SIGNING_CERT_V2 {
            // SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2, ... }
            // ESSCertIDv2 ::= SEQUENCE { hashAlgorithm DEFAULT sha-256, certHash OCTET STRING, ... }
            let mut sc = first.reader();
            let certs = sc
                .expect(TAG_SEQUENCE, "signingCertificateV2")
                .map_err(malformed)?;
            let id = certs
                .reader()
                .expect(TAG_SEQUENCE, "ESSCertIDv2")
                .map_err(malformed)?;
            let mut i = id.reader();
            let alg = match i.optional(TAG_SEQUENCE).map_err(malformed)? {
                Some(alg) => {
                    let alg = algorithm_id(&alg, "ESSCertIDv2 hash").map_err(malformed)?;
                    digest_alg(alg.oid).ok_or_else(|| {
                        TokenError::Unsupported(format!(
                            "certificate hash algorithm {}",
                            oid_to_string(alg.oid)
                        ))
                    })?
                }
                None => ImprintAlg::Sha256,
            };
            let cert_hash = i
                .expect(TAG_OCTET_STRING, "certHash")
                .map_err(malformed)?
                .content;
            if out.signing_cert_v2.replace((alg, cert_hash)).is_some() {
                return Err(twice("signingCertificateV2"));
            }
        } else if oid == OID_ATTR_SIGNING_CERT {
            // SigningCertificate ::= SEQUENCE { certs SEQUENCE OF ESSCertID, ... }
            // ESSCertID ::= SEQUENCE { certHash OCTET STRING (SHA-1), ... }
            let mut sc = first.reader();
            let certs = sc
                .expect(TAG_SEQUENCE, "signingCertificate")
                .map_err(malformed)?;
            let id = certs
                .reader()
                .expect(TAG_SEQUENCE, "ESSCertID")
                .map_err(malformed)?;
            let cert_hash = id
                .reader()
                .expect(TAG_OCTET_STRING, "certHash")
                .map_err(malformed)?
                .content;
            if out.signing_cert_v1.replace(cert_hash).is_some() {
                return Err(twice("signingCertificate"));
            }
        }
    }
    Ok(out)
}

/// What a `TSTInfo` (RFC 3161 §2.4.2) says.
pub(crate) struct TstInfo<'a> {
    pub(crate) policy: &'a [u8],
    pub(crate) imprint_alg: &'a [u8],
    pub(crate) imprint: &'a [u8],
    pub(crate) serial: &'a [u8],
    pub(crate) gen_time_unix: u64,
    pub(crate) gen_time: String,
}

pub(crate) fn parse_tst_info(content: &[u8]) -> Result<TstInfo<'_>, TokenError> {
    let mut outer = Reader::new(content);
    let info = outer.expect(TAG_SEQUENCE, "TSTInfo").map_err(malformed)?;
    outer.finish("TSTInfo").map_err(malformed)?;
    let mut r = info.reader();
    let version = integer_u64(
        r.expect(TAG_INTEGER, "TSTInfo version")
            .map_err(malformed)?
            .content,
    );
    if version != Some(1) {
        return Err(malformed(format!(
            "TSTInfo version {version:?}, expected 1"
        )));
    }
    let policy = r
        .expect(TAG_OID, "TSTInfo policy")
        .map_err(malformed)?
        .content;
    let imprint = r
        .expect(TAG_SEQUENCE, "messageImprint")
        .map_err(malformed)?;
    let mut m = imprint.reader();
    let imprint_alg = algorithm_id(
        &m.expect(TAG_SEQUENCE, "imprint algorithm")
            .map_err(malformed)?,
        "imprint algorithm",
    )
    .map_err(malformed)?
    .oid;
    let hashed = m
        .expect(TAG_OCTET_STRING, "hashedMessage")
        .map_err(malformed)?
        .content;
    m.finish("messageImprint").map_err(malformed)?;
    let serial = r
        .expect(TAG_INTEGER, "serialNumber")
        .map_err(malformed)?
        .content;
    let time = r
        .expect(TAG_GENERALIZED_TIME, "genTime")
        .map_err(malformed)?;
    let (gen_time_unix, gen_time) = generalized_time(time.content).map_err(malformed)?;
    // accuracy, ordering, nonce, tsa, extensions: not used.
    Ok(TstInfo {
        policy,
        imprint_alg,
        imprint: hashed,
        serial,
        gen_time_unix,
        gen_time,
    })
}

/// The certificates a time-stamp answer or token carries, DER, in the order
/// they appear. For a caller that wants to show them or pin one.
pub fn embedded_certificates(der: &[u8]) -> Result<Vec<Vec<u8>>, TokenError> {
    let token = token_from_response(der)?;
    let mut outer = Reader::new(token);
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
    sd.expect(TAG_SEQUENCE, "encapContentInfo")
        .map_err(malformed)?;
    let mut out = Vec::new();
    if let Some(set) = sd.optional(TAG_CONTEXT_0).map_err(malformed)? {
        let mut c = set.reader();
        while !c.is_empty() {
            let element = c.any().map_err(malformed)?;
            if element.tag == TAG_SEQUENCE {
                out.push(element.raw.to_vec());
            }
        }
    }
    Ok(out)
}

/// Verify a time-stamp answer or token against the digest that was stamped.
///
/// `trusted` is a list of DER certificates the caller trusts (the signer
/// certificate itself, or an authority above it). Empty: the signature is
/// checked against the certificate inside the token and [`Trust::NotChecked`]
/// is returned; whether that certificate is the authority's is then for the
/// caller to decide from its subject and fingerprint.
pub fn verify_timestamp(
    der: &[u8],
    expected_alg: ImprintAlg,
    expected_digest: &[u8],
    trusted: &[Vec<u8>],
) -> Result<VerifiedToken, TokenError> {
    let token = token_from_response(der)?;

    // ContentInfo ::= SEQUENCE { contentType, content [0] EXPLICIT SignedData }
    let mut outer = Reader::new(token);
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
        return Err(malformed("the token is not CMS signed data"));
    }
    let wrapped = ci.expect(TAG_CONTEXT_0, "signed data").map_err(malformed)?;
    ci.finish("ContentInfo").map_err(malformed)?;

    // SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo,
    //   certificates [0] IMPLICIT OPTIONAL, crls [1] IMPLICIT OPTIONAL, signerInfos }
    let mut w = wrapped.reader();
    let signed_data = w.expect(TAG_SEQUENCE, "SignedData").map_err(malformed)?;
    w.finish("signed data").map_err(malformed)?;
    let mut sd = signed_data.reader();
    sd.expect(TAG_INTEGER, "SignedData version")
        .map_err(malformed)?;
    sd.expect(TAG_SET, "digestAlgorithms").map_err(malformed)?;
    let encap = sd
        .expect(TAG_SEQUENCE, "encapContentInfo")
        .map_err(malformed)?;
    let mut e = encap.reader();
    if e.expect(TAG_OID, "eContentType")
        .map_err(malformed)?
        .content
        != OID_TST_INFO
    {
        return Err(malformed("the signed content is not a TSTInfo"));
    }
    let e_content = e
        .expect(TAG_CONTEXT_0, "eContent")
        .map_err(malformed)?
        .reader()
        .expect(TAG_OCTET_STRING, "eContent")
        .map_err(malformed)?
        .content;
    let certificates = sd.optional(TAG_CONTEXT_0).map_err(malformed)?;
    sd.optional(TAG_CONTEXT_1).map_err(malformed)?;
    let signer_infos = sd.expect(TAG_SET, "signerInfos").map_err(malformed)?;
    sd.finish("SignedData").map_err(malformed)?;

    // The time-stamp itself.
    let tst = parse_tst_info(e_content)?;
    let imprint_alg = digest_alg(tst.imprint_alg).ok_or_else(|| {
        TokenError::ImprintMismatch(format!(
            "imprint algorithm {}, expected {}",
            oid_to_string(tst.imprint_alg),
            alg_name(expected_alg)
        ))
    })?;
    if imprint_alg != expected_alg {
        return Err(TokenError::ImprintMismatch(format!(
            "the imprint is {}, expected {}",
            alg_name(imprint_alg),
            alg_name(expected_alg)
        )));
    }
    if tst.imprint != expected_digest {
        return Err(TokenError::ImprintMismatch(format!(
            "the token stamps {}, expected {}",
            hex(tst.imprint),
            hex(expected_digest)
        )));
    }

    // Exactly one signer (RFC 3161 §2.4.2).
    let mut si = signer_infos.reader();
    let signer_info = si.expect(TAG_SEQUENCE, "SignerInfo").map_err(malformed)?;
    if !si.is_empty() {
        return Err(malformed("a time-stamp token must have exactly one signer"));
    }
    let signer = parse_signer_info(&signer_info)?;

    // The certificates in the token.
    let mut embedded: Vec<Cert<'_>> = Vec::new();
    if let Some(set) = certificates {
        let mut c = set.reader();
        while !c.is_empty() {
            let element = c.any().map_err(malformed)?;
            // Other CertificateChoices (attribute certificates) are skipped.
            if element.tag == TAG_SEQUENCE {
                embedded.push(Cert::parse(element.raw).map_err(malformed)?);
            }
        }
    }
    let signer_cert = embedded
        .iter()
        .find(|cert| match signer.sid {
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
        })
        .ok_or_else(|| {
            TokenError::SignerCertificate(
                "the token does not carry the certificate of its signer (it must be requested \
                 with certReq)"
                    .to_string(),
            )
        })?;

    // Signed attributes: content type, digest of the TSTInfo, certificate.
    let attrs = parse_signed_attributes(&signer.signed_attrs)?;
    if attrs.content_type != Some(OID_TST_INFO) {
        return Err(malformed(
            "the signed contentType attribute is absent or is not TSTInfo",
        ));
    }
    let message_digest = attrs
        .message_digest
        .ok_or_else(|| malformed("no signed messageDigest attribute"))?;
    if message_digest != hash(signer.digest_alg, e_content).as_slice() {
        return Err(TokenError::MessageDigestMismatch);
    }
    match (attrs.signing_cert_v2, attrs.signing_cert_v1) {
        (Some((alg, cert_hash)), _) => {
            if cert_hash != hash(alg, signer_cert.der).as_slice() {
                return Err(TokenError::SignerCertificate(
                    "the signed signingCertificateV2 attribute names another certificate"
                        .to_string(),
                ));
            }
        }
        (None, Some(cert_hash)) => {
            use sha1::Digest as _;
            if cert_hash != sha1::Sha1::digest(signer_cert.der).as_slice() {
                return Err(TokenError::SignerCertificate(
                    "the signed signingCertificate attribute names another certificate".to_string(),
                ));
            }
        }
        (None, None) => {
            return Err(TokenError::SignerCertificate(
                "the token does not commit to its signer certificate (no signingCertificate \
                 attribute, RFC 3161 section 2.4.2)"
                    .to_string(),
            ))
        }
    }

    // The signature is over the DER of the attributes as a SET OF: the bytes
    // received, with the `[0]` tag replaced by the SET tag (RFC 5652 §5.4).
    let mut signed_bytes = Vec::with_capacity(signer.signed_attrs.raw.len());
    signed_bytes.push(TAG_SET);
    signed_bytes.extend_from_slice(signer.signed_attrs.raw.get(1..).unwrap_or(&[]));
    let (_, signature_algorithm) = verify_signature(
        &signer_cert.spki,
        &signer.signature_alg,
        Some(signer.digest_alg),
        &signed_bytes,
        signer.signature,
    )?;

    // The certificate: meant for time-stamping, valid when the token says.
    if !signer_cert
        .is_time_stamping()
        .map_err(TokenError::SignerCertificate)?
    {
        return Err(TokenError::SignerCertificate(format!(
            "{} is not a time-stamping certificate (no timeStamping extended key usage)",
            signer_cert.subject_text()
        )));
    }
    let (signer_not_before, signer_not_after) = signer_cert.validity();
    if !signer_cert.valid_at(tst.gen_time_unix) {
        return Err(TokenError::SignerCertificate(format!(
            "{} was not valid at the time of the token ({})",
            signer_cert.subject_text(),
            tst.gen_time
        )));
    }

    let trust = if trusted.is_empty() {
        Trust::NotChecked
    } else {
        let trusted: Vec<Cert<'_>> = trusted
            .iter()
            .map(|der| Cert::parse(der))
            .collect::<Result<_, _>>()
            .map_err(|e| {
                TokenError::Untrusted(format!("a trusted certificate is unusable: {e}"))
            })?;
        chain_to_trusted(signer_cert, &embedded, &trusted, tst.gen_time_unix)?
    };

    Ok(VerifiedToken {
        gen_time_unix: tst.gen_time_unix,
        gen_time: tst.gen_time,
        imprint_alg,
        imprint: tst.imprint.to_vec(),
        serial: hex(integer_magnitude(tst.serial)),
        policy: oid_to_string(tst.policy),
        signer_subject: signer_cert.subject_text(),
        signer_issuer: signer_cert.issuer_text(),
        signer_cert_sha256: sha256(signer_cert.der),
        signer_cert_der: signer_cert.der.to_vec(),
        signer_not_before,
        signer_not_after,
        signature_algorithm,
        embedded_certificates: embedded.len(),
        trust,
    })
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    /// A real answer of the public DigiCert time-stamping service
    /// (`http://timestamp.digicert.com`), obtained once on 2026-12-08 with
    /// the request `build_timestamp_request` makes for [`VECTOR_DIGEST`].
    /// RSA-4096 signer, SHA-256, three certificates inside.
    const DIGICERT: &[u8] = include_bytes!("../tests/fixtures/digicert-sha256.tsr");
    /// A real refusal of `https://freetsa.org/tsr` (same day, same request):
    /// status 2, "Error during serial number generation."
    const FREETSA_REJECTED: &[u8] = include_bytes!("../tests/fixtures/freetsa-rejected.tsr");
    /// The anchor digest of the test window of `specs/evidence.md`
    /// (heights 601 to 605 of `viper-testnet-7`, synthetic block hashes).
    const VECTOR_DIGEST: [u8; 32] = [
        0x54, 0x26, 0x11, 0x36, 0x72, 0x15, 0x50, 0x72, 0xce, 0xa6, 0x67, 0xcb, 0x91, 0x77, 0xc1,
        0x0d, 0xc5, 0x4e, 0x6d, 0x7a, 0xb1, 0x85, 0x54, 0x34, 0x08, 0x76, 0x2a, 0x89, 0x9f, 0xad,
        0x28, 0x51,
    ];

    fn find(haystack: &[u8], needle: &[u8]) -> usize {
        haystack
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("needle present")
    }

    fn flipped(bytes: &[u8], at: usize) -> Vec<u8> {
        let mut out = bytes.to_vec();
        out[at] ^= 0x01;
        out
    }

    fn check(der: &[u8]) -> Result<VerifiedToken, TokenError> {
        verify_timestamp(der, ImprintAlg::Sha256, &VECTOR_DIGEST, &[])
    }

    #[test]
    fn real_token_verifies() {
        let token = check(DIGICERT).unwrap();
        assert_eq!(token.gen_time, "20261208074239Z");
        assert_eq!(token.gen_time_unix, 1_796_715_759);
        assert_eq!(token.imprint, VECTOR_DIGEST);
        assert_eq!(token.serial, "e633c96b68f2e8223eac6a02a3eb3ce3");
        assert!(
            token
                .signer_subject
                .contains("DigiCert SHA256 RSA4096 Timestamp Responder 2026 1"),
            "{}",
            token.signer_subject
        );
        assert_eq!(token.signature_algorithm, "RSA PKCS#1 v1.5 with SHA-256");
        assert_eq!(token.embedded_certificates, 3);
        assert_eq!(token.trust, Trust::NotChecked);
        assert_eq!(token.signer_cert_sha256, sha256(&token.signer_cert_der));
        assert!(token.signer_not_before <= token.gen_time_unix);
        assert!(token.gen_time_unix <= token.signer_not_after);
    }

    #[test]
    fn bare_token_verifies_like_the_response() {
        let bare = token_from_response(DIGICERT).unwrap();
        assert!(bare.len() < DIGICERT.len());
        assert_eq!(check(bare).unwrap(), check(DIGICERT).unwrap());
    }

    #[test]
    fn chain_to_a_trusted_certificate() {
        let certs = embedded_certificates(DIGICERT).unwrap();
        assert_eq!(certs.len(), 3);
        let verify = |trusted: &[Vec<u8>]| {
            verify_timestamp(DIGICERT, ImprintAlg::Sha256, &VECTOR_DIGEST, trusted)
        };
        // The signer certificate itself is trusted.
        let signer = check(DIGICERT).unwrap().signer_cert_der;
        match verify(&[signer]).unwrap().trust {
            Trust::Anchored { chain_len, .. } => assert_eq!(chain_len, 1),
            other => panic!("{other:?}"),
        }
        // The root above the intermediate is trusted: signer, intermediate.
        let root = certs
            .iter()
            .find(|der| {
                Cert::parse(der)
                    .unwrap()
                    .subject_text()
                    .contains("DigiCert Trusted Root G4")
            })
            .unwrap()
            .clone();
        match verify(std::slice::from_ref(&root)).unwrap().trust {
            Trust::Anchored {
                subject,
                sha256: fingerprint,
                chain_len,
            } => {
                assert!(subject.contains("DigiCert Trusted Root G4"));
                assert_eq!(fingerprint, sha256(&root));
                assert_eq!(chain_len, 2);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn wrong_digest_or_algorithm_is_an_imprint_mismatch() {
        let mut other = VECTOR_DIGEST;
        other[0] ^= 1;
        assert!(matches!(
            verify_timestamp(DIGICERT, ImprintAlg::Sha256, &other, &[]),
            Err(TokenError::ImprintMismatch(_))
        ));
        assert!(matches!(
            verify_timestamp(DIGICERT, ImprintAlg::Sha384, &[0u8; 48], &[]),
            Err(TokenError::ImprintMismatch(_))
        ));
    }

    #[test]
    fn one_byte_changed_fails_with_the_reason() {
        // In the stamped digest: the token now stamps something else.
        let at = find(DIGICERT, &VECTOR_DIGEST);
        assert!(matches!(
            check(&flipped(DIGICERT, at + 5)),
            Err(TokenError::ImprintMismatch(_))
        ));
        // In the time: the TSTInfo is no longer the one that was signed.
        let at = find(DIGICERT, b"20261208074239Z");
        assert_eq!(
            check(&flipped(DIGICERT, at + 13)),
            Err(TokenError::MessageDigestMismatch)
        );
        // In the signature (the last 512 bytes of the response).
        assert!(matches!(
            check(&flipped(DIGICERT, DIGICERT.len() - 1)),
            Err(TokenError::BadSignature(_))
        ));
        // In the signed attributes (the signing time): the signature breaks.
        let at = find(DIGICERT, b"\x17\x0d261208074239Z");
        assert!(matches!(
            check(&flipped(DIGICERT, at + 13)),
            Err(TokenError::BadSignature(_))
        ));
        // Truncated.
        assert!(matches!(
            check(&DIGICERT[..DIGICERT.len() - 1]),
            Err(TokenError::Malformed(_))
        ));
    }

    #[test]
    fn a_refusal_is_reported_as_such() {
        match check(FREETSA_REJECTED) {
            Err(TokenError::NotGranted { status, text }) => {
                assert_eq!(status, 2);
                assert!(text.contains("serial number"), "{text}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn pem_and_der_certificates_load() {
        let signer = check(DIGICERT).unwrap().signer_cert_der;
        assert_eq!(parse_certificates(&signer).unwrap(), vec![signer]);
        assert!(parse_certificates(b"not a certificate").is_err());
    }

    #[cfg(feature = "testing")]
    mod with_test_authority {
        use super::*;
        use crate::testing::{rejection, TestTsa};

        const SEED: [u8; 32] = [7u8; 32];
        const WHEN: u64 = 1_796_715_759;

        #[test]
        fn test_authority_round_trip() {
            let tsa = TestTsa::new(&SEED, "Viper test TSA").unwrap();
            let response = tsa.stamp(&VECTOR_DIGEST, WHEN);
            let request = crate::build_timestamp_request(&VECTOR_DIGEST);
            assert_eq!(tsa.respond(&request, WHEN).unwrap(), response);

            let token = check(&response).unwrap();
            assert_eq!(token.gen_time, "20261208074239Z");
            assert_eq!(token.gen_time_unix, WHEN);
            assert_eq!(token.signer_subject, "CN=Viper test TSA");
            assert_eq!(token.signature_algorithm, "ECDSA P-256 with SHA-256");
            assert_eq!(token.signer_cert_der, tsa.certificate_der());

            let trusted = vec![tsa.certificate_der().to_vec()];
            let anchored =
                verify_timestamp(&response, ImprintAlg::Sha256, &VECTOR_DIGEST, &trusted).unwrap();
            assert!(matches!(
                anchored.trust,
                Trust::Anchored { chain_len: 1, .. }
            ));
        }

        #[test]
        fn another_authority_is_not_trusted() {
            let tsa = TestTsa::new(&SEED, "Viper test TSA").unwrap();
            let other = TestTsa::new(&[9u8; 32], "Another TSA").unwrap();
            let response = tsa.stamp(&VECTOR_DIGEST, WHEN);
            let trusted = vec![other.certificate_der().to_vec()];
            assert!(matches!(
                verify_timestamp(&response, ImprintAlg::Sha256, &VECTOR_DIGEST, &trusted),
                Err(TokenError::Untrusted(_))
            ));
            // Nor is the real token under the test authority.
            assert!(matches!(
                verify_timestamp(DIGICERT, ImprintAlg::Sha256, &VECTOR_DIGEST, &trusted),
                Err(TokenError::Untrusted(_))
            ));
        }

        #[test]
        fn test_token_tampering() {
            let tsa = TestTsa::new(&SEED, "Viper test TSA").unwrap();
            let response = tsa.stamp(&VECTOR_DIGEST, WHEN);
            let at = find(&response, b"20261208074239Z");
            assert_eq!(
                check(&flipped(&response, at + 13)),
                Err(TokenError::MessageDigestMismatch)
            );
            // In the certificate the token carries (its end of validity):
            // it is no longer the certificate the signed attributes name.
            let at = find(&response, b"491231235959Z");
            assert!(matches!(
                check(&flipped(&response, at + 1)),
                Err(TokenError::SignerCertificate(_))
            ));
            assert!(matches!(
                check(&rejection("no")),
                Err(TokenError::NotGranted { status: 2, .. })
            ));
        }

        #[test]
        fn validity_of_the_certificate_bounds_the_time() {
            let tsa = TestTsa::new(&SEED, "Viper test TSA").unwrap();
            // 2019-12-31: before the certificate starts.
            let response = tsa.stamp(&VECTOR_DIGEST, 1_577_750_400);
            assert!(matches!(
                check(&response),
                Err(TokenError::SignerCertificate(_))
            ));
        }
    }
}
