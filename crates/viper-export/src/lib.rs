// SPDX-License-Identifier: Apache-2.0
//! Exports of a `viper-evidence-v1` file to formats other systems already
//! read, and their offline verification (`specs/exports.md`, ADR-083).
//!
//! | Module | Format | Standard |
//! |---|---|---|
//! | [`ers`] | `EvidenceRecord`, DER | RFC 4998, time-stamp of RFC 3161 |
//! | [`vc`] | verifiable credential in a `COSE_Sign1` (`application/vc+cose`) | W3C VC Data Model 2.0, W3C "Securing Verifiable Credentials using JOSE and COSE", RFC 9052, RFC 9964 |
//! | [`scitt`] | signed statement (`application/scitt-statement+cose`) | RFC 9943, RFC 9995, RFC 9052, RFC 9964 |
//!
//! None of the three replaces the evidence file: each carries it (the
//! credential and the statement inside, the evidence record as a data object
//! it covers) and each verification here ends with the verification of that
//! file by the `viper-evidence` crate. What a standard tool can check
//! without knowing the chain, and what only this crate checks, is said for
//! each format in its module.
//!
//! Like `viper-evidence`, this crate has no node, no database and no
//! network: it reads bytes and checks them.

pub mod cbor;
pub mod cose;
pub mod ers;
pub mod merkle;
pub mod receipt;
pub mod scitt;
pub mod vc;

use std::path::Path;

use serde::Serialize;
use sha2::{Digest as _, Sha256};
use viper_evidence::{
    parse_evidence, verify, DocumentCheck, Evidence, Report, VerifyError, VerifyOptions,
};

#[cfg(test)]
mod tests;

/// Why an export was not made or not accepted: the check that failed and
/// what was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportError {
    /// A short name: `cose.signature`, `vc.claims`, `ers.tree`,
    /// `evidence.<check of the evidence verifier>`, ...
    pub check: String,
    pub detail: String,
}

impl ExportError {
    pub fn new(check: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            check: check.into(),
            detail: detail.into(),
        }
    }
}

impl core::fmt::Display for ExportError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {}", self.check, self.detail)
    }
}

impl std::error::Error for ExportError {}

impl From<VerifyError> for ExportError {
    fn from(error: VerifyError) -> Self {
        Self::new(format!("evidence.{}", error.check.name()), error.detail)
    }
}

pub(crate) fn fail<T>(check: &str, detail: impl Into<String>) -> Result<T, ExportError> {
    Err(ExportError::new(check, detail))
}

/// Whoever holds the attester's ML-DSA key: a wallet, in `pqcd`.
pub trait Signer {
    /// The key's algorithm in the chain's registry (2: ML-DSA-65).
    fn alg_id(&self) -> u16;
    fn public_key(&self) -> &[u8];
    /// ML-DSA over `message`, empty context, no pre-hash.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String>;
}

/// SHA-256 of a file, read in pieces.
pub fn sha256_file(path: &Path) -> std::io::Result<[u8; 32]> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(buf.get(..n).unwrap_or(&[]));
    }
    Ok(hasher.finalize().into())
}

/// The key that signed the attestation, as the account holds it at the
/// state block of the evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttesterKey {
    pub alg_id: u16,
    pub key_version: u32,
    pub public_key: Vec<u8>,
    /// `active` or `revoked`, as of the state block.
    pub status: &'static str,
}

/// The batch a document is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchFacts {
    pub root: String,
    pub index: usize,
    pub count: usize,
}

/// What a verified evidence file establishes, as the exports state it.
/// Every field is recomputed from the evidence at verification; nothing of
/// it is taken from an export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    pub chain_id: String,
    pub fork_digest: String,
    pub attestation_id: String,
    /// Address of the account that attested.
    pub attester: String,
    /// `active` or `revoked`, as of the state block.
    pub status: &'static str,
    pub block_height: u64,
    pub block_hash: String,
    pub block_time_unix: u64,
    pub state_height: u64,
    pub state_time_unix: u64,
    /// The fingerprint of the document on the chain: the attested one, or
    /// the one of the batch proof.
    pub fingerprint_alg: String,
    pub fingerprint: String,
    /// The name the batch proof gives the document. Informative.
    pub document_name: Option<String>,
    pub batch: Option<BatchFacts>,
    pub key: AttesterKey,
}

impl Facts {
    /// Read the facts of an evidence file that [`verify`] accepted.
    pub fn of(evidence: &Evidence, report: &Report) -> Result<Self, ExportError> {
        const CHECK: &str = "export.attestation";
        let attestation = &report.attestation;
        let (fingerprint_alg, fingerprint, document_name, batch) = match &report.batch {
            Some(batch) => (
                batch.document_fingerprint_alg.clone(),
                batch.document_fingerprint.clone(),
                Some(batch.document_name.clone()),
                Some(BatchFacts {
                    root: batch.root.clone(),
                    index: batch.document_index,
                    count: batch.count,
                }),
            ),
            None => {
                let (Some(alg), Some(fingerprint)) =
                    (attestation.fingerprint_alg, &attestation.fingerprint)
                else {
                    return fail(
                        CHECK,
                        "the attestation carries no document fingerprint: only long-lived \
                         attestations (`attest-lt`) can be exported",
                    );
                };
                if attestation.schema_id == hex::encode(pqc_types::batch::batch_schema_id()) {
                    return fail(
                        CHECK,
                        "the attestation is the root of a batch and the evidence file has no \
                         batch proof: give the proof of the document",
                    );
                }
                (alg.to_string(), fingerprint.clone(), None, None)
            }
        };
        let envelope = report
            .keys
            .iter()
            .find(|key| key.role == "envelope")
            .ok_or_else(|| ExportError::new("export.key", "the evidence names no signing key"))?;
        let account_key = evidence
            .state
            .account
            .record
            .keys
            .iter()
            .find(|key| key.key_version == envelope.key_version && key.alg_id == envelope.alg_id)
            .ok_or_else(|| {
                ExportError::new("export.key", "the account does not hold the signing key")
            })?;
        Ok(Self {
            chain_id: report.network.chain_id.clone(),
            fork_digest: report.network.fork_digest.clone(),
            attestation_id: attestation.attestation_id.clone(),
            attester: attestation.attester.clone(),
            status: attestation.status,
            block_height: report.block.height,
            block_hash: report.block.block_hash.clone(),
            block_time_unix: report.block.timestamp_unix_seconds,
            state_height: report.state_block.height,
            state_time_unix: report.state_block.timestamp_unix_seconds,
            fingerprint_alg,
            fingerprint,
            document_name,
            batch,
            key: AttesterKey {
                alg_id: envelope.alg_id,
                key_version: envelope.key_version,
                public_key: account_key.public_key.0.clone(),
                status: envelope.status_at_state_block,
            },
        })
    }
}

/// An evidence file, verified.
#[derive(Debug, Clone)]
pub struct Opened {
    pub evidence: Evidence,
    pub report: Report,
    pub facts: Facts,
}

/// Parse and verify an evidence file. With `document`, the file is compared
/// with the fingerprint on the chain (whatever `options.document` says).
pub fn open_evidence(
    bytes: &[u8],
    document: Option<&Path>,
    options: &VerifyOptions,
) -> Result<Opened, ExportError> {
    let evidence = parse_evidence(bytes)?;
    let mut options = options.clone();
    if let Some(path) = document {
        options.document = Some(DocumentCheck::File(path.to_path_buf()));
    }
    let report = verify(&evidence, &options)?;
    let facts = Facts::of(&evidence, &report)?;
    Ok(Opened {
        evidence,
        report,
        facts,
    })
}

/// What an export is made from: a verified evidence file, the bytes it was
/// read from, and the document.
#[derive(Debug, Clone)]
pub struct Source {
    pub opened: Opened,
    /// The evidence file, byte for byte.
    pub evidence_bytes: Vec<u8>,
    /// SHA-256 of the document.
    pub sha256: [u8; 32],
    /// The name the exports give the document: the one of the batch proof,
    /// else the file name.
    pub name: Option<String>,
}

impl Source {
    /// Verify `evidence_bytes` against `document` and hash the document.
    /// Refuses a revoked attestation and an attester key revoked since:
    /// nothing should be newly stated about either.
    pub fn open(
        evidence_bytes: Vec<u8>,
        document: &Path,
        options: &VerifyOptions,
    ) -> Result<Self, ExportError> {
        let opened = open_evidence(&evidence_bytes, Some(document), options)?;
        if opened.facts.status != "active" {
            return fail(
                "export.attestation",
                format!(
                    "the attestation is {} as of block {}",
                    opened.facts.status, opened.facts.state_height
                ),
            );
        }
        let sha256 = sha256_file(document).map_err(|e| {
            ExportError::new("export.document", format!("{}: {e}", document.display()))
        })?;
        let name = opened.facts.document_name.clone().or_else(|| {
            document
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        });
        Ok(Self {
            opened,
            evidence_bytes,
            sha256,
            name,
        })
    }

    /// The signer must hold the key that signed the attestation: same
    /// algorithm, same public key, not revoked since.
    pub fn check_signer(&self, signer: &dyn Signer) -> Result<i64, ExportError> {
        let key = &self.opened.facts.key;
        check_key_usable(key, self.opened.facts.state_height)?;
        if signer.alg_id() != key.alg_id || signer.public_key() != key.public_key {
            return fail(
                "export.key",
                format!(
                    "this wallet does not hold the key that signed the attestation (key \
                     version {} of account {})",
                    key.key_version, self.opened.facts.attester
                ),
            );
        }
        cose::cose_alg(key.alg_id).ok_or_else(|| {
            ExportError::new(
                "export.key",
                "the key that signed the attestation is not an ML-DSA key",
            )
        })
    }
}

pub(crate) fn check_key_usable(key: &AttesterKey, state_height: u64) -> Result<(), ExportError> {
    if key.status != "active" {
        return fail(
            "export.key",
            format!(
                "the attester's key (version {}) is {} as of block {state_height}: a statement \
                 signed with it now proves nothing",
                key.key_version, key.status
            ),
        );
    }
    Ok(())
}

/// The document of an export, in a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocumentReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// SHA-256 the export states for the document.
    pub sha256: String,
    /// The fingerprint on the chain.
    pub fingerprint_alg: String,
    pub fingerprint: String,
    /// A file was given and has both digests. Otherwise that the SHA-256
    /// and the fingerprint are of the same bytes is the signer's statement
    /// (credential, statement) or unknown.
    pub compared_with_file: bool,
}

/// Who signed a credential or a statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignerReport {
    /// `ML-DSA-65`.
    pub algorithm: &'static str,
    pub cose_alg: i64,
    /// COSE Key Thumbprint, hex.
    pub kid: String,
    /// JWK Thumbprint URI.
    pub issuer: String,
    /// The account on the chain that holds the key.
    pub account: String,
    pub key_version: u32,
}

/// The time-stamp of an evidence record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordTimeStamp {
    pub gen_time: String,
    pub gen_time_unix: u64,
    pub hash_algorithm: &'static str,
    /// The root of the hash tree: what the authority signed.
    pub root: String,
    /// Lists of the reduced hash tree.
    pub tree_lists: usize,
    pub signature_algorithm: String,
    pub signer_subject: String,
    pub signer_issuer: String,
    pub signer_cert_sha256: String,
    /// The trusted certificate the signer leads to, when one was given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trusted_by: Option<String>,
}

/// The outcome of the verification of an export.
#[derive(Debug, Clone, Serialize)]
pub struct ExportReport {
    /// `viper-export-report-v1`.
    pub format: &'static str,
    /// Always `true`: a failed verification returns an error.
    pub verified: bool,
    /// `ers`, `vc+cose` or `scitt-statement+cose`.
    pub export: &'static str,
    /// The specifications the file follows.
    pub standards: Vec<&'static str>,
    pub document: DocumentReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer: Option<SignerReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_stamp: Option<RecordTimeStamp>,
    /// What a reader should know and the file cannot say for itself.
    pub notes: Vec<String>,
    /// The report of the evidence file the export carries or covers.
    pub evidence: Report,
}

pub const REPORT_FORMAT: &str = "viper-export-report-v1";

impl ExportReport {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{\"verified\": true}".to_string())
    }

    /// A text for a terminal: the export, then the summary of the evidence.
    pub fn render_text(&self) -> String {
        use viper_evidence::report::unix_seconds_utc;
        let mut lines = vec![format!("VERIFIED  {}", self.export)];
        lines.push(format!("  follows       {}", self.standards.join("; ")));
        if let Some(name) = &self.document.name {
            lines.push(format!("  document      {name}"));
        }
        lines.push(format!("  SHA-256       {}", self.document.sha256));
        lines.push(format!(
            "  on the chain  {} {}",
            self.document.fingerprint_alg, self.document.fingerprint
        ));
        lines.push(format!(
            "  file          {}",
            if self.document.compared_with_file {
                "given, and it has both digests"
            } else {
                "not given: the digests were not compared with a document"
            }
        ));
        if let Some(signer) = &self.signer {
            lines.push(format!(
                "  signed by     {} key version {} of account {}",
                signer.algorithm, signer.key_version, signer.account
            ));
            lines.push(format!("  issuer        {}", signer.issuer));
        }
        if let Some(stamp) = &self.time_stamp {
            lines.push(format!(
                "  time-stamp    {} by {} ({})",
                unix_seconds_utc(stamp.gen_time_unix),
                stamp.signer_subject,
                stamp.signature_algorithm
            ));
            lines.push(format!(
                "  certificate   SHA-256 {}{}",
                stamp.signer_cert_sha256,
                match &stamp.trusted_by {
                    Some(subject) => format!(", under the trusted {subject}"),
                    None => " (compare it with what the authority publishes)".to_string(),
                }
            ));
            lines.push(format!(
                "  hash tree     {} lists, {} root {}",
                stamp.tree_lists, stamp.hash_algorithm, stamp.root
            ));
        }
        let evidence = &self.evidence;
        lines.push(format!(
            "  attestation   {} on {} ({}), by {}",
            evidence.attestation.attestation_id,
            evidence.network.chain_id,
            evidence.attestation.status,
            evidence.attestation.attester
        ));
        lines.push(format!(
            "  block         {} at {}, {} of {} validators signed",
            evidence.block.height,
            unix_seconds_utc(evidence.block.timestamp_unix_seconds),
            evidence.block.signed_by.len(),
            evidence.block.validator_set_size
        ));
        lines.push(format!(
            "  status as of  block {} at {}",
            evidence.state_block.height,
            unix_seconds_utc(evidence.state_block.timestamp_unix_seconds)
        ));
        match &evidence.anchors {
            Some(anchors) => lines.push(format!(
                "  anchors       blocks {}..={}: {} time-stamp(s), {} OpenTimestamps proof(s){}",
                anchors.first_height,
                anchors.last_height,
                anchors.tsa.len(),
                anchors.ots.len(),
                anchors
                    .existed_before_unix
                    .map(|t| format!("; the block existed before {}", unix_seconds_utc(t)))
                    .unwrap_or_default()
            )),
            None => lines.push("  anchors       none in the evidence".to_string()),
        }
        for note in &self.notes {
            lines.push(format!("  note          {note}"));
        }
        for warning in &evidence.warnings {
            lines.push(format!("  warning       {warning}"));
        }
        lines.join("\n") + "\n"
    }
}

pub(crate) fn signer_report(facts: &Facts, cose_alg: i64) -> Result<SignerReport, ExportError> {
    let key = &facts.key;
    Ok(SignerReport {
        algorithm: cose::jose_alg(cose_alg)
            .ok_or_else(|| ExportError::new("cose.header", "alg is not an ML-DSA algorithm"))?,
        cose_alg,
        kid: hex::encode(cose::cose_key_thumbprint(cose_alg, &key.public_key)),
        issuer: cose::jwk_thumbprint_uri(cose_alg, &key.public_key).unwrap_or_default(),
        account: facts.attester.clone(),
        key_version: key.key_version,
    })
}

/// The first place two JSON values differ, as a path, with both values cut
/// short: what a claims check prints.
pub(crate) fn json_difference(
    stated: &serde_json::Value,
    shown: &serde_json::Value,
    path: &str,
) -> Option<String> {
    use serde_json::Value;
    fn short(value: Option<&Value>) -> String {
        let Some(value) = value else {
            return "nothing".to_string();
        };
        let text = value.to_string();
        if text.len() > 100 {
            let cut: String = text.chars().take(97).collect();
            format!("{cut}...")
        } else {
            text
        }
    }
    match (stated, shown) {
        (Value::Object(a), Value::Object(b)) => {
            let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
            keys.sort_unstable();
            keys.dedup();
            keys.into_iter().find_map(|key| {
                let at = format!("{path}/{key}");
                match (a.get(key), b.get(key)) {
                    (Some(x), Some(y)) => json_difference(x, y, &at),
                    (x, y) => Some(format!(
                        "{at}: the file states {}, the evidence shows {}",
                        short(x),
                        short(y)
                    )),
                }
            })
        }
        (Value::Array(a), Value::Array(b)) if a.len() == b.len() => a
            .iter()
            .zip(b)
            .enumerate()
            .find_map(|(i, (x, y))| json_difference(x, y, &format!("{path}/{i}"))),
        (a, b) if a == b => None,
        (a, b) => Some(format!(
            "{path}: the file states {}, the evidence shows {}",
            short(Some(a)),
            short(Some(b))
        )),
    }
}

/// What a file given to the verifier is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    EvidenceRecord,
    Credential,
    Statement,
}

/// Tell the three exports apart by their bytes: DER starts with a
/// `SEQUENCE`, a `COSE_Sign1` with the CBOR tag 18 and says what it is in
/// its `typ` header.
pub fn kind(data: &[u8]) -> Result<Kind, ExportError> {
    match data.first() {
        Some(0x30) => Ok(Kind::EvidenceRecord),
        Some(0xd2) => {
            let message = cose::parse_sign1(data)?;
            if vc::is_credential(&message) {
                Ok(Kind::Credential)
            } else if scitt::is_statement(&message) {
                Ok(Kind::Statement)
            } else {
                fail(
                    "export.kind",
                    "a COSE_Sign1 that is neither a credential (typ application/vc+cose) nor a \
                     SCITT signed statement (typ application/scitt-statement+cose)",
                )
            }
        }
        _ => fail(
            "export.kind",
            "neither an RFC 4998 evidence record (DER) nor a COSE_Sign1 (CBOR tag 18)",
        ),
    }
}
