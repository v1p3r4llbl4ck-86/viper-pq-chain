// SPDX-License-Identifier: Apache-2.0
//! An RFC 4998 evidence record over a document and its evidence file.
//!
//! # Why a new time-stamp
//!
//! The evidence file already holds RFC 3161 time-stamps (ADR-081), but an
//! evidence record cannot be made from them. RFC 4998 section 4.3 ties a
//! data object to a time-stamp in one way only: hash the object with the
//! algorithm `H` of the record, find the hash in the first list, hash each
//! list — its values sorted and concatenated, nothing else — into the next,
//! and the last value is what the time-stamp is over. From a document to
//! the time-stamp of a window of blocks there are instead: a batch tree in
//! SHA3-384 whose leaves and nodes are hashed under ASCII tags, in the order
//! of the leaves; a transaction that holds the root among other fields; its
//! hash in SHAKE-256; the hash of the transactions of the block; the block
//! header; a window tree in SHA-256 whose leaves hash a tag and the height,
//! in the order of the heights; a digest over a tag, the network and the
//! bounds of the window. Three hash functions, prefixes and positions: none
//! of it is "the values of a list, sorted, concatenated, hashed with `H`".
//! A record that copied that path would be refused by every RFC 4998
//! verifier, or would have to lie about what its lists are.
//!
//! So the record is made the way the RFC means: at export time a hash tree
//! is built over the data objects and a time-stamping authority is asked for
//! a fresh RFC 3161 time-stamp over its root.
//!
//! # What it covers
//!
//! Each document is a **data object group** of two: the document and its
//! evidence file. The first list of the reduced hash tree holds the two
//! hashes and nothing else, so the record proves, to any RFC 4998 verifier
//! and with no knowledge of the chain, that this document *and this
//! post-quantum proof of it* existed when the authority signed. The chain
//! evidence is not put inside the record (an attribute would need an object
//! identifier of our own, and no verifier would read it): it is the file
//! beside it, covered by it.
//!
//! # What it is worth
//!
//! The time of the record is the time of the export, later than the block
//! of the attestation. Its signature is the authority's: RSA or ECDSA, which
//! a quantum computer breaks. It is a classical proof for systems that read
//! evidence records; the post-quantum proof and the earlier time are in the
//! evidence file it covers.

use std::path::Path;

use pqc_tsa::ers::{self as rfc4998, EvidenceRecord};
use pqc_tsa::token::Trust;
use pqc_tsa::ImprintAlg;
use sha2::{Digest as _, Sha256};
use viper_evidence::VerifyOptions;

use crate::{
    fail, open_evidence, sha256_file, DocumentReport, ExportError, ExportReport, RecordTimeStamp,
    Source, REPORT_FORMAT,
};

const STANDARDS: &[&str] = &[
    "RFC 4998 (Evidence Record Syntax, one ArchiveTimeStamp)",
    "RFC 3161 (time-stamp over the root of the hash tree)",
];

/// The data object group of a document: its SHA-256 and the SHA-256 of its
/// evidence file.
pub fn group(source: &Source) -> Vec<Vec<u8>> {
    vec![
        source.sha256.to_vec(),
        Sha256::digest(&source.evidence_bytes).to_vec(),
    ]
}

/// The hash tree over the groups of several documents: its root is what to
/// ask a time-stamp for (`pqc_tsa::build_timestamp_request`).
pub fn tree(sources: &[Source]) -> Result<rfc4998::HashTree, ExportError> {
    let groups: Vec<_> = sources.iter().map(group).collect();
    rfc4998::build_tree(ImprintAlg::Sha256, &groups)
        .map_err(|e| ExportError::new("ers.tree", e.to_string()))
}

/// The DER of the evidence record of document `index` of a tree, given the
/// answer of the time-stamping authority for its root. The record is
/// verified before it is returned.
pub fn record(
    tree: &rfc4998::HashTree,
    sources: &[Source],
    index: usize,
    time_stamp: &[u8],
) -> Result<Vec<u8>, ExportError> {
    let (Some(source), Some(reduced)) = (sources.get(index), tree.reduced.get(index)) else {
        return fail("ers.tree", format!("the tree has no document {index}"));
    };
    let record = EvidenceRecord::single(tree.alg, reduced.clone(), time_stamp)
        .map_err(|e| ExportError::new("ers.time_stamp", e.to_string()))?;
    rfc4998::verify_record(&record, &group(source), true, &[]).map_err(ers_error)?;
    Ok(record.encode())
}

fn ers_error(error: rfc4998::ErsError) -> ExportError {
    use rfc4998::ErsError;
    let check = match &error {
        ErsError::Malformed(_) => "ers.encoding",
        ErsError::Unsupported(_) => "ers.unsupported",
        ErsError::NotCovered(_) | ErsError::GroupMismatch(_) => "ers.tree",
        ErsError::Token(_) => "ers.time_stamp",
    };
    ExportError::new(check, error.to_string())
}

/// Verify an evidence record with no network: the document and the
/// evidence file are the two data objects of its group, the hash tree leads
/// to what the time-stamp is over, the time-stamp verifies; then the
/// evidence file itself, against the document.
///
/// `ers_trusted` are certificates trusted for the time-stamp of the record
/// (`options.tsa_trusted_certs` are for the time-stamps *inside* the
/// evidence).
pub fn verify(
    data: &[u8],
    document: &Path,
    evidence_bytes: &[u8],
    ers_trusted: &[Vec<u8>],
    options: &VerifyOptions,
) -> Result<ExportReport, ExportError> {
    let record = EvidenceRecord::decode(data).map_err(ers_error)?;
    let alg = rfc4998::record_algorithm(&record).map_err(ers_error)?;
    if alg != ImprintAlg::Sha256 {
        return fail(
            "ers.unsupported",
            "the hash tree is not in SHA-256: this reads the records `pqcd export ers` writes",
        );
    }
    let sha256 = sha256_file(document)
        .map_err(|e| ExportError::new("export.document", format!("{}: {e}", document.display())))?;
    let objects = vec![sha256.to_vec(), Sha256::digest(evidence_bytes).to_vec()];
    let verified =
        rfc4998::verify_record(&record, &objects, true, ers_trusted).map_err(|e| match &e {
            rfc4998::ErsError::NotCovered(why) => ExportError::new(
                "ers.tree",
                format!(
                    "{why} (data object 1 is the document, 2 the evidence file: one of them is \
                     not the file the record was made for)"
                ),
            ),
            _ => ers_error(e),
        })?;

    let opened = open_evidence(evidence_bytes, Some(document), options)?;
    let facts = &opened.facts;
    let token = &verified.token;
    let mut notes = vec![
        "The time of the record is the time of the export; the attestation is older (see the \
         block)."
            .to_string(),
        "The time-stamp of the record is a classical signature. The post-quantum proof is the \
         evidence file the record covers."
            .to_string(),
    ];
    if matches!(token.trust, Trust::NotChecked) {
        notes.push(
            "No trusted certificate was given for the time-stamp of the record: it is signed by \
             the certificate it carries."
                .to_string(),
        );
    }
    if token.gen_time_unix < facts.block_time_unix {
        return fail(
            "ers.time_stamp",
            "the time-stamp of the record is older than the block of the attestation it covers",
        );
    }
    Ok(ExportReport {
        format: REPORT_FORMAT,
        verified: true,
        export: "ers",
        standards: STANDARDS.to_vec(),
        document: DocumentReport {
            name: facts.document_name.clone().or_else(|| {
                document
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
            }),
            sha256: hex::encode(sha256),
            fingerprint_alg: facts.fingerprint_alg.clone(),
            fingerprint: facts.fingerprint.clone(),
            compared_with_file: true,
        },
        signer: None,
        time_stamp: Some(RecordTimeStamp {
            gen_time: token.gen_time.clone(),
            gen_time_unix: token.gen_time_unix,
            hash_algorithm: "SHA-256",
            root: hex::encode(&verified.root),
            tree_lists: verified.lists,
            signature_algorithm: token.signature_algorithm.clone(),
            signer_subject: token.signer_subject.clone(),
            signer_issuer: token.signer_issuer.clone(),
            signer_cert_sha256: hex::encode(token.signer_cert_sha256),
            trusted_by: match &token.trust {
                Trust::Anchored { subject, .. } => Some(subject.clone()),
                Trust::NotChecked => None,
            },
        }),
        notes,
        evidence: opened.report,
    })
}
