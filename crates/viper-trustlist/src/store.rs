// SPDX-License-Identifier: Apache-2.0
//! The lists a validation rests on, each with its signature verified.

use base64::Engine as _;
use roxmltree::Document;

use crate::{
    chain::{self, ChainOutcome},
    sig,
    tsl::{TrustList, TslError},
    xmldsig::{self, XmlSigError},
};

/// Where the European Commission publishes the list of the lists.
pub const EU_LOTL_URL: &str = "https://ec.europa.eu/tools/lotl/eu-lotl.xml";

/// The day the built-in signer certificates of the list of the lists were
/// taken (see [`eu_lotl_pins`]).
pub const EU_LOTL_PINS_DATE: &str = "2026-12-09";

const EU_LOTL_PINS_PEM: &str = include_str!("../pins/eu-lotl-signers.pem");

/// Certificates (DER) in a PEM text; what is not a certificate block is
/// skipped.
pub fn pem_certificates(pem: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut body: Option<String> = None;
    for line in pem.lines() {
        let line = line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            body = Some(String::new());
        } else if line == "-----END CERTIFICATE-----" {
            if let Some(text) = body.take() {
                if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(text) {
                    out.push(der);
                }
            }
        } else if let Some(text) = body.as_mut() {
            text.push_str(line);
        }
    }
    out
}

/// The certificates the signature of the EU list of the lists is accepted
/// from when the caller names none: those the list itself announced, in its
/// pointer to itself, when it was fetched from [`EU_LOTL_URL`] on
/// [`EU_LOTL_PINS_DATE`], and the certificate that list was signed with was
/// one of them.
///
/// This is trust on first use, anchored to one HTTPS fetch. The
/// authoritative source is the notice in the Official Journal of the
/// European Union (C 276, 16.8.2019) and the pivot lists that followed it;
/// a caller who wants that anchor passes its own certificates.
pub fn eu_lotl_pins() -> Vec<Vec<u8>> {
    pem_certificates(EU_LOTL_PINS_PEM)
}

/// Why a list was not taken into the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustError {
    /// Not well-formed XML (or XML with a DTD, which is refused).
    Xml(String),
    Signature(XmlSigError),
    List(TslError),
    /// The list is not the one that was asked for.
    Mismatch(String),
}

impl std::fmt::Display for TrustError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Xml(why) => write!(f, "not readable as XML: {why}"),
            Self::Signature(why) => write!(f, "{why}"),
            Self::List(why) => write!(f, "{why}"),
            Self::Mismatch(why) => write!(f, "{why}"),
        }
    }
}

impl std::error::Error for TrustError {}

/// What was checked about one list: enough to name it again years later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListRecord {
    /// `EU` for the list of the lists.
    pub territory: String,
    pub sequence_number: u64,
    pub issued_unix: i64,
    pub next_update_unix: Option<i64>,
    /// SHA-256 of the file.
    pub sha256: String,
    /// SHA-256 of the certificate that signed it.
    pub signer_sha256: String,
    pub signature_algorithm: String,
}

/// Parse a list and verify its signature against `allowed` (DER).
pub fn verify_list(xml: &[u8], allowed: &[Vec<u8>]) -> Result<(TrustList, ListRecord), TrustError> {
    let text = std::str::from_utf8(xml).map_err(|e| TrustError::Xml(e.to_string()))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let options = roxmltree::ParsingOptions {
        allow_dtd: false,
        ..roxmltree::ParsingOptions::default()
    };
    let doc =
        Document::parse_with_options(text, options).map_err(|e| TrustError::Xml(e.to_string()))?;
    let signature = xmldsig::verify_enveloped(&doc, allowed).map_err(TrustError::Signature)?;
    let list = TrustList::from_document(&doc).map_err(TrustError::List)?;
    let record = ListRecord {
        territory: list.scheme.territory.to_ascii_uppercase(),
        sequence_number: list.scheme.sequence_number,
        issued_unix: list.scheme.issued_unix,
        next_update_unix: list.scheme.next_update_unix,
        sha256: crate::hex(&sig::Digest::Sha256.hash(xml)),
        signer_sha256: crate::hex(&sig::Digest::Sha256.hash(&signature.signer_certificate)),
        signature_algorithm: signature.algorithm,
    };
    Ok((list, record))
}

/// A verified list of the lists, and the member state lists verified
/// against it.
#[derive(Debug, Clone)]
pub struct TrustStore {
    lotl: TrustList,
    lotl_record: ListRecord,
    lists: Vec<(TrustList, ListRecord)>,
}

impl TrustStore {
    /// Open a store on a list of the lists whose signature verifies with one
    /// of `allowed`.
    pub fn open(lotl_xml: &[u8], allowed: &[Vec<u8>]) -> Result<Self, TrustError> {
        let (lotl, lotl_record) = verify_list(lotl_xml, allowed)?;
        if !lotl.is_list_of_lists() {
            return Err(TrustError::Mismatch(format!(
                "not a list of the lists (TSLType {})",
                lotl.scheme.tsl_type
            )));
        }
        Ok(Self {
            lotl,
            lotl_record,
            lists: Vec::new(),
        })
    }

    pub fn lotl(&self) -> &TrustList {
        &self.lotl
    }

    pub fn lotl_record(&self) -> &ListRecord {
        &self.lotl_record
    }

    /// Where the list of `territory` is published, by the list of the lists.
    pub fn location_of(&self, territory: &str) -> Option<&str> {
        self.lotl.pointer_to(territory).map(|p| p.location.as_str())
    }

    /// Add the list of `territory`: its signature must verify with one of
    /// the certificates the list of the lists names for that territory, and
    /// it must say it is the list of that territory.
    pub fn add_list(&mut self, territory: &str, xml: &[u8]) -> Result<&ListRecord, TrustError> {
        let pointer = self.lotl.pointer_to(territory).ok_or_else(|| {
            TrustError::Mismatch(format!(
                "the list of the lists points to no list for {territory}"
            ))
        })?;
        let (list, record) = verify_list(xml, &pointer.certificates)?;
        if !record.territory.eq_ignore_ascii_case(territory) {
            return Err(TrustError::Mismatch(format!(
                "asked for the list of {territory}, this is the list of {}",
                record.territory
            )));
        }
        self.lists
            .retain(|(_, r)| !r.territory.eq_ignore_ascii_case(territory));
        self.lists.push((list, record));
        let (_, record) = self
            .lists
            .last()
            .ok_or_else(|| TrustError::Mismatch("list not stored".to_string()))?;
        Ok(record)
    }

    pub fn has_list(&self, territory: &str) -> bool {
        self.lists
            .iter()
            .any(|(_, r)| r.territory.eq_ignore_ascii_case(territory))
    }

    pub fn list_records(&self) -> impl Iterator<Item = &ListRecord> {
        self.lists.iter().map(|(_, record)| record)
    }

    /// The path of `signer` to a service of the lists in the store, judged
    /// at `unix`. `extra` are the certificates that came with the signature.
    pub fn evaluate(&self, signer: &[u8], extra: &[Vec<u8>], unix: i64) -> ChainOutcome {
        let lists: Vec<&TrustList> = self.lists.iter().map(|(list, _)| list).collect();
        chain::evaluate(signer, extra, &lists, unix)
    }
}
