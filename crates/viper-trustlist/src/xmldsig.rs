// SPDX-License-Identifier: Apache-2.0
//! Verification of the enveloped XML signature of a trusted list (XAdES
//! baseline, as ETSI TS 119 612 section 5.7 asks).
//!
//! Accepted, and nothing else:
//!
//! - one `ds:Signature`, a child of the document element;
//! - `CanonicalizationMethod` exclusive C14N without comments, no
//!   `InclusiveNamespaces`;
//! - `SignatureMethod` RSA PKCS#1 v1.5 or ECDSA (P-256, P-384) with SHA-256,
//!   SHA-384 or SHA-512;
//! - references with `URI=""` (the whole document; needs the
//!   enveloped-signature transform) or `URI="#id"` (the one element with that
//!   `Id`), transforms enveloped-signature and exclusive C14N only, exclusive
//!   C14N last, digests SHA-256, SHA-384, SHA-512;
//! - at least one reference to the whole document, so that nothing outside
//!   the signature is left unsigned;
//! - a signer certificate, carried in `ds:KeyInfo`, that is byte for byte
//!   one of the certificates the caller allows.
//!
//! A list signed in another way is reported as unsupported, not as invalid.

use base64::Engine as _;
use roxmltree::{Document, Node};

use crate::{
    c14n,
    sig::{self, SigError},
    x509::Certificate,
};

pub const NS_DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const ALG_EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ALG_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

/// Why the signature of a document was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlSigError {
    /// No signature, or more than one.
    NoSignature(String),
    /// A construction this verifier does not implement.
    Unsupported(String),
    /// The signature element cannot be read.
    Malformed(String),
    /// None of the certificates in the signature is one the caller allows.
    SignerNotAllowed { certificates_sha256: Vec<String> },
    /// A digest of signed content does not match: the document was changed.
    DigestMismatch(String),
    /// The signature value does not verify.
    BadSignature(String),
}

impl std::fmt::Display for XmlSigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoSignature(why) => write!(f, "no usable signature: {why}"),
            Self::Unsupported(what) => write!(f, "signature not supported: {what}"),
            Self::Malformed(what) => write!(f, "malformed signature: {what}"),
            Self::SignerNotAllowed {
                certificates_sha256,
            } => write!(
                f,
                "signed with a certificate that is not an expected signer (SHA-256 {})",
                certificates_sha256.join(", ")
            ),
            Self::DigestMismatch(what) => write!(f, "content changed after signing: {what}"),
            Self::BadSignature(what) => write!(f, "signature value does not verify: {what}"),
        }
    }
}

impl std::error::Error for XmlSigError {}

/// What a verified signature was made with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlSignature {
    /// DER of the certificate that signed, one of the allowed ones.
    pub signer_certificate: Vec<u8>,
    /// For example `RSA PKCS#1 v1.5 with SHA-512`.
    pub algorithm: String,
    /// Number of references checked.
    pub references: usize,
}

fn dsig_children<'a, 'i>(
    node: Node<'a, 'i>,
    name: &'static str,
) -> impl Iterator<Item = Node<'a, 'i>> {
    node.children().filter(move |n| {
        n.is_element() && n.tag_name().namespace() == Some(NS_DSIG) && n.tag_name().name() == name
    })
}

fn dsig_child<'a, 'i>(node: Node<'a, 'i>, name: &'static str) -> Result<Node<'a, 'i>, XmlSigError> {
    let mut found = dsig_children(node, name);
    match (found.next(), found.next()) {
        (Some(one), None) => Ok(one),
        (None, _) => Err(XmlSigError::Malformed(format!("no {name}"))),
        _ => Err(XmlSigError::Malformed(format!("more than one {name}"))),
    }
}

fn algorithm<'a>(node: Node<'a, '_>) -> Result<&'a str, XmlSigError> {
    node.attribute("Algorithm").ok_or_else(|| {
        XmlSigError::Malformed(format!("{} without Algorithm", node.tag_name().name()))
    })
}

fn decode_base64(text: &str, what: &str) -> Result<Vec<u8>, XmlSigError> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(compact)
        .map_err(|e| XmlSigError::Malformed(format!("{what}: {e}")))
}

fn unsupported(e: SigError) -> XmlSigError {
    match e {
        SigError::Unsupported(what) => XmlSigError::Unsupported(what),
        SigError::Malformed(what) => XmlSigError::Malformed(what),
        SigError::Invalid(what) => XmlSigError::BadSignature(what),
    }
}

fn canonical<'a, 'i: 'a>(
    doc: &'a Document<'i>,
    node: Node<'a, 'i>,
    omit: Option<Node<'a, 'i>>,
) -> Result<Vec<u8>, XmlSigError> {
    c14n::exclusive(doc, node, omit).map_err(|e| XmlSigError::Malformed(e.to_string()))
}

/// Check one `ds:Reference`. Returns whether it covers the whole document.
fn check_reference<'a, 'i: 'a>(
    doc: &'a Document<'i>,
    signature: Node<'a, 'i>,
    reference: Node<'a, 'i>,
) -> Result<bool, XmlSigError> {
    let uri = reference
        .attribute("URI")
        .ok_or_else(|| XmlSigError::Unsupported("a reference without URI".to_string()))?;

    let mut enveloped = false;
    let mut exclusive_last = false;
    if let Some(transforms) = dsig_children(reference, "Transforms").next() {
        for transform in dsig_children(transforms, "Transform") {
            exclusive_last = false;
            match algorithm(transform)? {
                ALG_ENVELOPED => enveloped = true,
                ALG_EXC_C14N => {
                    if transform.children().any(|c| c.is_element()) {
                        return Err(XmlSigError::Unsupported(
                            "exclusive canonicalisation with an InclusiveNamespaces list"
                                .to_string(),
                        ));
                    }
                    exclusive_last = true;
                }
                other => return Err(XmlSigError::Unsupported(format!("transform {other}"))),
            }
        }
    }
    if !exclusive_last {
        return Err(XmlSigError::Unsupported(format!(
            "reference {uri:?} does not end with exclusive canonicalisation"
        )));
    }

    let root = doc.root_element();
    let (target, whole) = if uri.is_empty() {
        if !enveloped {
            return Err(XmlSigError::Malformed(
                "a reference to the whole document without the enveloped-signature transform"
                    .to_string(),
            ));
        }
        (root, true)
    } else if let Some(id) = uri.strip_prefix('#') {
        let mut with_id = doc.descendants().filter(|n| {
            n.is_element()
                && ["Id", "ID", "id"]
                    .iter()
                    .any(|name| n.attribute(*name) == Some(id))
        });
        match (with_id.next(), with_id.next()) {
            (Some(one), None) => (one, false),
            (None, _) => return Err(XmlSigError::Malformed(format!("no element with Id {id:?}"))),
            _ => {
                return Err(XmlSigError::Malformed(format!(
                    "several elements with Id {id:?}"
                )))
            }
        }
    } else {
        return Err(XmlSigError::Unsupported(format!("reference to {uri:?}")));
    };
    // The signature is left out of what it is enveloped in.
    let omit = (enveloped && signature.ancestors().any(|a| a == target)).then_some(signature);
    let bytes = canonical(doc, target, omit)?;

    let digest =
        sig::xml_digest(algorithm(dsig_child(reference, "DigestMethod")?)?).map_err(unsupported)?;
    let expected = decode_base64(
        dsig_child(reference, "DigestValue")?.text().unwrap_or(""),
        "DigestValue",
    )?;
    if digest.hash(&bytes) != expected {
        return Err(XmlSigError::DigestMismatch(if whole {
            "the document".to_string()
        } else {
            format!("the element {uri}")
        }));
    }
    Ok(whole)
}

/// Verify the enveloped signature of `doc` against the certificates in
/// `allowed` (DER). The signature must cover the whole document.
pub fn verify_enveloped(
    doc: &Document<'_>,
    allowed: &[Vec<u8>],
) -> Result<XmlSignature, XmlSigError> {
    let root = doc.root_element();
    let mut signatures = dsig_children(root, "Signature");
    let signature = match (signatures.next(), signatures.next()) {
        (Some(one), None) => one,
        (None, _) => {
            return Err(XmlSigError::NoSignature(
                "the document element has no ds:Signature child".to_string(),
            ))
        }
        _ => {
            return Err(XmlSigError::NoSignature(
                "more than one ds:Signature".to_string(),
            ))
        }
    };
    let signed_info = dsig_child(signature, "SignedInfo")?;

    let c14n_method = dsig_child(signed_info, "CanonicalizationMethod")?;
    if algorithm(c14n_method)? != ALG_EXC_C14N || c14n_method.children().any(|c| c.is_element()) {
        return Err(XmlSigError::Unsupported(format!(
            "canonicalisation method {}",
            algorithm(c14n_method)?
        )));
    }
    let (scheme, digest) =
        sig::xml_algorithm(algorithm(dsig_child(signed_info, "SignatureMethod")?)?)
            .map_err(unsupported)?;

    // The signer: a certificate of the signature that the caller allows.
    let mut seen = Vec::new();
    let mut signer = None;
    for key_info in dsig_children(signature, "KeyInfo") {
        for data in dsig_children(key_info, "X509Data") {
            for cert in dsig_children(data, "X509Certificate") {
                let der = decode_base64(cert.text().unwrap_or(""), "X509Certificate")?;
                if signer.is_none() && allowed.contains(&der) {
                    signer = Some(der);
                } else {
                    seen.push(crate::hex(&sig::Digest::Sha256.hash(&der)));
                }
            }
        }
    }
    let Some(signer) = signer else {
        return Err(XmlSigError::SignerNotAllowed {
            certificates_sha256: seen,
        });
    };
    let certificate = Certificate::parse(&signer)
        .map_err(|e| XmlSigError::Malformed(format!("signer certificate: {e}")))?;

    // References first: a document that was changed is reported as such.
    let mut references = 0;
    let mut covers_document = false;
    for reference in dsig_children(signed_info, "Reference") {
        covers_document |= check_reference(doc, signature, reference)?;
        references += 1;
    }
    if !covers_document {
        return Err(XmlSigError::Unsupported(
            "no reference covers the whole document".to_string(),
        ));
    }

    let value = decode_base64(
        dsig_child(signature, "SignatureValue")?
            .text()
            .unwrap_or(""),
        "SignatureValue",
    )?;
    let signed_bytes = canonical(doc, signed_info, None)?;
    let algorithm = sig::verify(&certificate.spki, scheme, digest, &signed_bytes, &value)
        .map_err(unsupported)?;
    Ok(XmlSignature {
        signer_certificate: signer,
        algorithm,
        references,
    })
}
