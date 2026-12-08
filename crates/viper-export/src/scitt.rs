// SPDX-License-Identifier: Apache-2.0
//! An IETF SCITT signed statement about an attested document.
//!
//! # What is standard
//!
//! The file is a Signed Statement of RFC 9943 ("An Architecture for
//! Trustworthy and Transparent Digital Supply Chains"), section 6: a
//! `COSE_Sign1` whose protected header has the CWT Claims parameter (15)
//! with an issuer (1) and a subject (2), and a `kid` (4) since there is no
//! X.509 certificate. Its payload is the hash of the document and the header
//! says so the way RFC 9995 (COSE Hash Envelope) defines: `payload_hash_alg`
//! (258) is SHA-256 (-16), and there is no content type (3). The signature
//! is ML-DSA as RFC 9964 registers it for COSE, by the attester's key.
//!
//! # What is not: there is no Receipt
//!
//! A Receipt (RFC 9943 section 7, RFC 9942) is a `COSE_Sign1` signed by the
//! transparency service over the root of a verifiable data structure that
//! the IANA registry names; the only one registered is the tree of
//! RFC 9162. This chain has neither: no single key speaks for it (a block is
//! final by a quorum of validator signatures, over a message that is not a
//! COSE structure), and a document reaches a block through a batch tree in
//! SHA3-384, a transaction, a flat hash of the transactions of the block and
//! witnesses of the state tree — not an RFC 9162 inclusion proof. The
//! registry has no private-use range either. So no `receipts` parameter
//! (394) is written: a file with one would claim a conformance it does not
//! have.
//!
//! What plays the part of the receipt is the evidence file, carried whole in
//! the **unprotected** header under a private-use label ([`HDR_EVIDENCE`]).
//! It can be taken out or replaced by a later one without touching the
//! signature, as receipts can. A SCITT tool that verifies ML-DSA reads the
//! statement and skips the label; registering the statement with a
//! transparency service adds real receipts beside it.
//!
//! The statement is tied to the chain by a second private-use parameter, in
//! the **protected** header ([`HDR_ATTESTATION`]): the network, the
//! attestation and the fingerprint the chain holds. Both labels are
//! integers below -65536, the range RFC 9052 leaves to private use.

use std::path::Path;

use ciborium::value::Value;
use viper_evidence::VerifyOptions;

use crate::cose::{
    self, COSE_ALG_SHA256, CWT_ISS, CWT_SUB, HDR_ALG, HDR_CWT_CLAIMS, HDR_KID,
    HDR_PAYLOAD_HASH_ALG, HDR_RECEIPTS, HDR_TYP,
};
use crate::{
    cbor, check_key_usable, fail, open_evidence, sha256_file, signer_report, DocumentReport,
    ExportError, ExportReport, Facts, Signer, Source, REPORT_FORMAT,
};

/// Media type of a signed statement (RFC 9943), and the `typ` header.
pub const MEDIA_TYPE: &str = "application/scitt-statement+cose";

/// Private use, protected header: what the statement is about on the chain,
/// a map `{ "format": "viper-attestation-v1", "chain_id": tstr,
/// "fork_digest": bstr, "attestation_id": bstr, "fingerprint_alg": tstr,
/// "fingerprint": bstr }`.
pub const HDR_ATTESTATION: i64 = -70001;
/// Private use, unprotected header: a `viper-evidence-v1` file, as a byte
/// string.
pub const HDR_EVIDENCE: i64 = -70002;
pub const ATTESTATION_FORMAT: &str = "viper-attestation-v1";

/// A statement larger than this is not read.
pub const MAX_BYTES: usize = 16 * 1024 * 1024;

const STANDARDS: &[&str] = &[
    "RFC 9943 (SCITT Signed Statement; no Receipt)",
    "RFC 9995 (COSE Hash Envelope, SHA-256)",
    "RFC 9052 (COSE_Sign1)",
    "RFC 9964 (ML-DSA for COSE)",
];

fn attestation_map(facts: &Facts) -> Result<Value, ExportError> {
    let bytes_of = |hex_text: &str, what: &str| {
        hex::decode(hex_text)
            .map_err(|_| ExportError::new("export.attestation", format!("{what} is not hex")))
    };
    Ok(cbor::map(vec![
        (cbor::text("format"), cbor::text(ATTESTATION_FORMAT)),
        (cbor::text("chain_id"), cbor::text(&facts.chain_id)),
        (
            cbor::text("fork_digest"),
            cbor::bytes(&bytes_of(&facts.fork_digest, "the fork digest")?),
        ),
        (
            cbor::text("attestation_id"),
            cbor::bytes(&bytes_of(&facts.attestation_id, "the attestation id")?),
        ),
        (
            cbor::text("fingerprint_alg"),
            cbor::text(&facts.fingerprint_alg),
        ),
        (
            cbor::text("fingerprint"),
            cbor::bytes(&bytes_of(&facts.fingerprint, "the fingerprint")?),
        ),
    ]))
}

/// The protected header of the statement of a document.
fn protected_header(facts: &Facts, cose_alg: i64, sha256: &[u8; 32]) -> Result<Value, ExportError> {
    let issuer = cose::jwk_thumbprint_uri(cose_alg, &facts.key.public_key)
        .ok_or_else(|| ExportError::new("export.key", "the attester's key is not an ML-DSA key"))?;
    Ok(cbor::map(vec![
        (cbor::int(HDR_ALG), cbor::int(cose_alg)),
        (
            cbor::int(HDR_KID),
            cbor::bytes(&cose::cose_key_thumbprint(cose_alg, &facts.key.public_key)),
        ),
        (
            cbor::int(HDR_CWT_CLAIMS),
            cbor::map(vec![
                (cbor::int(CWT_ISS), cbor::text(&issuer)),
                (cbor::int(CWT_SUB), cbor::text(&cose::ni_sha256(sha256))),
            ]),
        ),
        (cbor::int(HDR_TYP), cbor::text(MEDIA_TYPE)),
        (cbor::int(HDR_PAYLOAD_HASH_ALG), cbor::int(COSE_ALG_SHA256)),
        (cbor::int(HDR_ATTESTATION), attestation_map(facts)?),
    ]))
}

/// Write the signed statement of a document, with the evidence file in the
/// unprotected header.
pub fn export(source: &Source, signer: &dyn Signer) -> Result<Vec<u8>, ExportError> {
    let cose_alg = source.check_signer(signer)?;
    let protected = protected_header(&source.opened.facts, cose_alg, &source.sha256)?;
    cose::sign1(
        signer,
        &protected,
        vec![(cbor::int(HDR_EVIDENCE), cbor::bytes(&source.evidence_bytes))],
        &source.sha256,
    )
}

/// Whether a `COSE_Sign1` says it is a signed statement.
pub fn is_statement(message: &cose::Sign1) -> bool {
    message.protected_text(HDR_TYP) == Some(MEDIA_TYPE)
}

/// Verify a signed statement with no network. The evidence is the one in
/// the unprotected header, or `evidence` when given (a statement whose
/// unprotected header was emptied, or a later evidence file). With
/// `document`, the file must have the SHA-256 of the payload and the
/// fingerprint on the chain.
pub fn verify(
    data: &[u8],
    document: Option<&Path>,
    evidence: Option<&[u8]>,
    options: &VerifyOptions,
) -> Result<ExportReport, ExportError> {
    const HEADER: &str = "cose.header";
    if data.len() > MAX_BYTES {
        return fail(
            "cose.encoding",
            format!("{} bytes, more than the {MAX_BYTES} read", data.len()),
        );
    }
    let message = cose::parse_sign1(data)?;
    message.only_protected(&[
        HDR_ALG,
        HDR_KID,
        HDR_CWT_CLAIMS,
        HDR_TYP,
        HDR_PAYLOAD_HASH_ALG,
        HDR_ATTESTATION,
    ])?;
    if !is_statement(&message) {
        return fail(
            HEADER,
            format!("typ (16) is not {MEDIA_TYPE:?}: not a SCITT signed statement"),
        );
    }
    let cose_alg = message.alg()?;
    if cbor::get(&message.protected, HDR_PAYLOAD_HASH_ALG).and_then(cbor::as_i64)
        != Some(COSE_ALG_SHA256)
    {
        return fail(
            HEADER,
            "payload_hash_alg (258) is not SHA-256 (-16): the payload is not a hash this reads",
        );
    }
    let sha256: [u8; 32] = message.payload.as_slice().try_into().map_err(|_| {
        ExportError::new(
            "cose.payload",
            format!(
                "the payload is {} bytes, a SHA-256 digest is 32",
                message.payload.len()
            ),
        )
    })?;
    if cbor::get(&message.unprotected, HDR_RECEIPTS).is_some() {
        return fail(
            "scitt.receipt",
            "the statement carries receipts (394): this checks the evidence of the chain, not \
             the receipts of a transparency service",
        );
    }
    let carried = cbor::get(&message.unprotected, HDR_EVIDENCE).and_then(|v| v.as_bytes());
    if message
        .unprotected
        .iter()
        .any(|(key, _)| cbor::as_i64(key) != Some(HDR_EVIDENCE))
    {
        return fail(HEADER, "unexpected parameter in the unprotected header");
    }
    let Some(evidence_bytes) = evidence.or(carried.map(Vec::as_slice)) else {
        return fail(
            "scitt.evidence",
            "the statement carries no evidence file and none was given",
        );
    };

    let opened = open_evidence(evidence_bytes, document, options)?;
    let facts = &opened.facts;
    check_key_usable(&facts.key, facts.state_height)?;
    if cose::cose_alg(facts.key.alg_id) != Some(cose_alg) {
        return fail(
            "export.key",
            format!("alg {cose_alg} is not the algorithm of the key that signed the attestation"),
        );
    }
    message.verify(&facts.key.public_key).map_err(|e| {
        if e.check == "cose.key" {
            ExportError::new(
                "export.key",
                "the statement is not signed with the key that signed the attestation: kid is \
                 not the thumbprint of the attester's key in the evidence",
            )
        } else {
            e
        }
    })?;

    // The signature stands: now the header must say what the evidence shows.
    let shown = protected_header(facts, cose_alg, &sha256)?;
    if cbor::encode(&shown) != message.protected_bytes {
        let Value::Map(shown) = shown else {
            return fail("scitt.claims", "the protected header cannot be rebuilt");
        };
        let label = shown
            .iter()
            .find(|(key, value)| {
                cbor::as_i64(key).and_then(|label| cbor::get(&message.protected, label))
                    != Some(value)
            })
            .and_then(|(key, _)| cbor::as_i64(key));
        return fail(
            "scitt.claims",
            match label {
                Some(HDR_ATTESTATION) => format!(
                    "the attestation the statement names ({HDR_ATTESTATION}) is not the one of \
                     the evidence: network, attestation or fingerprint differ"
                ),
                Some(HDR_CWT_CLAIMS) => "the issuer is not the thumbprint URI of the attester's \
                                         key, or the subject is not the ni: URI of the payload"
                    .to_string(),
                _ => "the protected header is not the one the evidence leads to".to_string(),
            },
        );
    }
    if let Some(path) = document {
        let actual = sha256_file(path)
            .map_err(|e| ExportError::new("export.document", format!("{}: {e}", path.display())))?;
        if actual != sha256 {
            return fail(
                "export.document",
                format!(
                    "the SHA-256 of {} is {}, the statement is over {}",
                    path.display(),
                    hex::encode(actual),
                    hex::encode(sha256)
                ),
            );
        }
    }

    let mut notes = vec![
        "No SCITT Receipt: the proof that the chain holds the attestation is the evidence file, \
         not a COSE Receipt of RFC 9942."
            .to_string(),
        "The issuer is the attester's key, named by thumbprint: who is behind that key is for \
         the reader to establish."
            .to_string(),
    ];
    if evidence.is_some() {
        notes.push("The evidence file was given beside the statement.".to_string());
    }
    if document.is_none() {
        notes.push(
            "No document was given: that the SHA-256 and the fingerprint on the chain are of \
             the same bytes is the issuer's statement."
                .to_string(),
        );
    }
    Ok(ExportReport {
        format: REPORT_FORMAT,
        verified: true,
        export: "scitt-statement+cose",
        standards: STANDARDS.to_vec(),
        document: DocumentReport {
            name: facts.document_name.clone(),
            sha256: hex::encode(sha256),
            fingerprint_alg: facts.fingerprint_alg.clone(),
            fingerprint: facts.fingerprint.clone(),
            compared_with_file: document.is_some(),
        },
        signer: Some(signer_report(facts, cose_alg)?),
        time_stamp: None,
        notes,
        evidence: opened.report,
    })
}

/// The same statement with an empty unprotected header, as RFC 9943 wants
/// it before registration with a transparency service.
pub fn without_evidence(data: &[u8]) -> Result<Vec<u8>, ExportError> {
    let message = cose::parse_sign1(data)?;
    Ok(cbor::encode(&Value::Tag(
        cose::TAG_SIGN1,
        Box::new(Value::Array(vec![
            cbor::bytes(&message.protected_bytes),
            Value::Map(Vec::new()),
            cbor::bytes(&message.payload),
            cbor::bytes(&message.signature),
        ])),
    )))
}
