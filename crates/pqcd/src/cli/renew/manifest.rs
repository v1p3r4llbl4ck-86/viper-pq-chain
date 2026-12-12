// SPDX-License-Identifier: BUSL-1.1
//! The `viper-renewal-v1` manifest (specs/renewal.md): the index of a
//! renewal package. It says which files the package renews, where each sits
//! in the batch, and what classical protection the scan found in them.
//!
//! The manifest is an index and a record, not a proof. Nothing that
//! `pqcd renew verify` states is read from it: fingerprints are recomputed
//! from the files, the chain is checked through the evidence files, and the
//! classical protection is detected again in the bytes that were just
//! proven. A manifest becomes proven itself when its package is renewed in
//! turn, as an object of the next one.

use serde::{Deserialize, Serialize};

pub(crate) const MANIFEST_FORMAT: &str = "viper-renewal-v1";
pub(crate) const MANIFEST_FILE: &str = "manifest.json";
pub(crate) const EVIDENCE_DIR: &str = "evidence";
pub(crate) const OBJECTS_DIR: &str = "objects";
pub(crate) const PREVIOUS_DIR: &str = "previous";
pub(crate) const ANCHOR_STATE_FILE: &str = "anchor-state.json";

/// Where the bytes of an object are found.
pub(crate) const LOCATION_ROOT: &str = "root";
pub(crate) const LOCATION_PACKAGE: &str = "package";

pub(crate) const ROLE_DOCUMENT: &str = "document";
pub(crate) const ROLE_DETACHED_SIGNATURE: &str = "detached-signature";
pub(crate) const ROLE_TIMESTAMP: &str = "timestamp";
pub(crate) const ROLE_OTS_PROOF: &str = "ots-proof";
pub(crate) const ROLE_RENEWAL_MANIFEST: &str = "renewal-manifest";
pub(crate) const ROLE_RENEWAL_BATCH: &str = "renewal-batch";
pub(crate) const ROLE_RENEWAL_EVIDENCE: &str = "renewal-evidence";

pub(crate) const CHECK_VERIFIED: &str = "verified";
pub(crate) const CHECK_FAILED: &str = "failed";
pub(crate) const CHECK_NOT_CHECKED: &str = "not-checked";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Manifest {
    pub(crate) format: String,
    /// 1 for a first renewal; one more than the package it renews otherwise.
    pub(crate) generation: u32,
    /// The program that scanned, for example `pqcd 0.13.0`.
    pub(crate) created_by: String,
    /// When the scan ran, by the clock of the machine that ran it. A note,
    /// not a proof of anything.
    pub(crate) scanned_at: String,
    /// The directory the `root` objects were read from, as an absolute path
    /// on the machine that scanned. A hint for `verify`; `--root` replaces it.
    pub(crate) root_hint: String,
    pub(crate) tree_hash: String,
    /// The root of the batch over the objects, hex.
    pub(crate) batch_root: String,
    pub(crate) objects: Vec<ObjectEntry>,
    /// The packages this one renews, oldest first. Empty for generation 1.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) previous: Vec<PreviousRenewal>,
    /// What the scan checked in the EU trusted lists, when it was asked to
    /// (`--eu-trust`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) trust: Option<TrustRecord>,
    /// The DSS instance the scan sent the signed files to, when it was asked
    /// to (`--dss`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dss: Option<DssRecord>,
}

/// The DSS instance a scan asked (specs/renewal.md, "DSS validation
/// reports", ADR-091). What it answered is in the `dss` member of each
/// object and in the report files, which are objects of the package.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct DssRecord {
    /// The address given with `--dss`.
    pub(crate) url: String,
    /// The address the files were posted to.
    pub(crate) endpoint: String,
    /// `https`, `http-loopback` or `http-allowed` (`--dss-insecure-http`).
    pub(crate) transport: String,
    /// The `Server` header of the first answer, as sent. The REST interface
    /// of the DSS states no version of its own (DSS 6.3 sends `ESIG-DSS`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) server: Option<String>,
    /// When the scan began asking, by the clock of the machine that scanned.
    pub(crate) asked_at: String,
    /// Files with a report, files asked without a usable answer, files not
    /// sent.
    pub(crate) reports: usize,
    pub(crate) no_report: usize,
    pub(crate) not_sent: usize,
}

/// What became of one file with `--dss`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct DssEntry {
    /// `report` (the DSS answered and its answer is in the package),
    /// `no-report` (it was asked and gave no usable answer) or `not-sent`
    /// (this program did not send the file). None of them says the
    /// signature is valid: that is in the indications, and they are the
    /// DSS's.
    pub(crate) status: String,
    /// Why, when the status is not `report`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
    /// When the file was sent, by the clock of the machine that scanned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) asked_at: Option<String>,
    /// The name the file was sent under: its file name, without directories.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sent_as: Option<String>,
    /// What was sent, when it was not the file as it is:
    /// `time-stamp-token`, the `TimeStampToken` taken out of an RFC 3161
    /// time-stamp response (a DSS refuses the response and validates the
    /// token). Absent: the file as it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sent: Option<String>,
    /// The files sent with it as the signed data of a detached signature
    /// (paths as the manifest writes them).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) originals: Vec<String>,
    /// The answer of the DSS as received, byte for byte: an object of the
    /// package, path relative to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) report: Option<String>,
    /// SHA3-384 and size of the report, as for every object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) report_sha3_384: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) report_size: Option<u64>,
    /// `PolicyName` of the simple report: the validation policy the DSS
    /// applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) policy: Option<String>,
    /// `ValidationTime` of the simple report: the clock of the DSS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) validation_time: Option<String>,
    /// One per signature in the simple report of the DSS, in its order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) signatures: Vec<DssVerdict>,
    /// One per time-stamp of the simple report, on its own or on a
    /// signature.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) timestamps: Vec<DssVerdict>,
}

/// What the DSS states of one signature or time-stamp, in its own words.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct DssVerdict {
    /// The identifier the DSS gave the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) id: Option<String>,
    /// The signature a time-stamp is on, when it is on one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) parent: Option<String>,
    /// `TOTAL_PASSED`, `INDETERMINATE`, `TOTAL_FAILED` for a signature;
    /// `PASSED`, `INDETERMINATE`, `FAILED` for a time-stamp.
    pub(crate) indication: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sub_indication: Option<String>,
    /// The qualification (`SignatureLevel` or `TimestampLevel`), for
    /// example `QESig` or `N/A`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) level: Option<String>,
    /// The format, for example `PAdES-BASELINE-LT`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) signed_by: Option<String>,
    /// The signing time (a signature) or the production time (a time-stamp).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) time: Option<String>,
}

/// The lists and revocation answers a scan relied on (specs/renewal.md,
/// "EU trusted lists"). The files named here are objects of the package.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct TrustRecord {
    pub(crate) checked_at: String,
    /// `online`, or `offline` (lists from the cache, no revocation asked).
    pub(crate) mode: String,
    pub(crate) lotl_url: String,
    /// Why the signer of the list of the lists was accepted.
    pub(crate) lotl_signer: String,
    pub(crate) lotl: ListEntry,
    /// Every member state list that was read and verified.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) lists: Vec<ListEntry>,
    /// Lists that were wanted and could not be used.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) lists_not_loaded: Vec<ListFailure>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) revocation_files: Vec<RevocationFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) revocation_not_checked: Vec<RevocationGap>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ListEntry {
    pub(crate) territory: String,
    pub(crate) sequence_number: u64,
    pub(crate) issued: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) next_update: Option<String>,
    pub(crate) sha256: String,
    /// SHA-256 of the certificate that signed the list.
    pub(crate) signer_sha256: String,
    pub(crate) signature_algorithm: String,
    /// Where the list is in the package; absent for a list no path ended in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ListFailure {
    pub(crate) territory: String,
    pub(crate) reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct RevocationFile {
    pub(crate) certificate_sha256: String,
    pub(crate) path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct RevocationGap {
    pub(crate) certificate_sha256: String,
    pub(crate) reason: String,
}

/// What the lists say of one signer certificate.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct TrustEntry {
    /// `eu-trusted-qualified`, `eu-trusted`, `chain-not-trusted`,
    /// `service-not-approved`, `certificate-not-valid-at-time`, `revoked`,
    /// `revocation-unchecked`, `signature-invalid`, `not-checked`.
    pub(crate) class: String,
    pub(crate) detail: String,
    /// The time the certificate and the service were judged at.
    pub(crate) reference_time: String,
    /// `signature-timestamp`, `claimed-signing-time` or `validation-time`.
    pub(crate) reference_time_source: String,
    /// The certificate states it is a qualified certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) qualified_certificate_claimed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) service: Option<ServiceEntry>,
    /// SHA-256 of the certificates of the path, signer first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) path: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) revocation: Option<RevocationEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ServiceEntry {
    pub(crate) territory: String,
    pub(crate) list_sequence_number: u64,
    pub(crate) provider: String,
    pub(crate) name: String,
    pub(crate) service_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) status_at_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) status_since: Option<String>,
    /// SHA-256 of the listed certificate the path ended at.
    pub(crate) certificate_sha256: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct RevocationEntry {
    /// `ocsp` or `crl`.
    pub(crate) source: String,
    /// `good`, `revoked` or `unknown`.
    pub(crate) status: String,
    pub(crate) produced_at: String,
    pub(crate) this_update: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) next_update: Option<String>,
    pub(crate) signed_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) revoked_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) path: Option<String>,
}

/// A package renewed by this one. Its files are objects of this package,
/// under `previous/gen-<generation>/`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PreviousRenewal {
    pub(crate) generation: u32,
    /// Directory of its files inside this package.
    pub(crate) path: String,
    pub(crate) manifest_sha3_384: String,
    pub(crate) batch_root: String,
    pub(crate) chain_id: String,
    pub(crate) attestation_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ObjectEntry {
    pub(crate) index: usize,
    /// Path with `/` separators, relative to the root or to the package.
    pub(crate) path: String,
    /// `root` or `package`.
    pub(crate) location: String,
    pub(crate) role: String,
    pub(crate) size: u64,
    pub(crate) sha3_384: String,
    pub(crate) sha256: String,
    /// Index of the object in the batch (`batch.json`). Absent for a file
    /// whose bytes are those of an earlier object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) batch_index: Option<usize>,
    /// The earlier object with the same bytes, which holds the leaf.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) duplicate_of: Option<usize>,
    /// Proof and evidence files of the leaf, relative to the package.
    pub(crate) proof: String,
    pub(crate) evidence: String,
    /// Objects this one protects from outside: the file a detached
    /// signature, a time-stamp token or an OpenTimestamps proof is about.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) protects: Vec<usize>,
    /// Why the content was not looked into, when it was not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) not_inspected: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) protections: Vec<Protection>,
    /// What became of the file with `--dss`; absent when it was not asked,
    /// when the scan found no signature in the file, and on the files of
    /// the package itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dss: Option<DssEntry>,
}

/// One classical protection found in the bytes of an object.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Protection {
    /// `cms`, `pdf-signature`, `pdf-document-timestamp`, `rfc3161`,
    /// `opentimestamps`, `xml-signature`.
    pub(crate) kind: String,
    /// Where in the file, and in what form.
    pub(crate) container: String,
    /// What the protection is over: `content inside the file`, `bytes
    /// 0..N and M..L of this file`, the path of another object, or `not
    /// found among the files scanned`.
    pub(crate) covers: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) signatures: Vec<SignatureEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) timestamp: Option<TimestampEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) opentimestamps: Option<OtsEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) notes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SignatureEntry {
    /// For example `RSA PKCS#1 v1.5 with SHA-256`.
    pub(crate) algorithm: String,
    /// `RSA`, `ECDSA`, `EdDSA`, `DSA`, `ML-DSA`, `SLH-DSA`, `unknown`.
    pub(crate) family: String,
    /// Absent when the algorithm is not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) quantum_vulnerable: Option<bool>,
    pub(crate) digest_algorithm: String,
    /// The time the signer states (its own clock), UTC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) claimed_signing_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) signer: Option<CertificateEntry>,
    /// `verified`, `failed` or `not-checked`: the signature against the
    /// certificate the file carries, and nothing about that certificate.
    pub(crate) check: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) check_detail: Option<String>,
    /// Time-stamps over this signature carried beside it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) signature_timestamps: Vec<TimestampEntry>,
    /// What the EU trusted lists say of the signer certificate; absent when
    /// they were not asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) trust: Option<TrustEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct CertificateEntry {
    pub(crate) subject: String,
    pub(crate) issuer: String,
    pub(crate) serial: String,
    pub(crate) not_before: String,
    pub(crate) not_after: String,
    pub(crate) public_key_algorithm: String,
    pub(crate) signature_algorithm: String,
    pub(crate) sha256: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct TimestampEntry {
    /// `genTime` of the token, UTC.
    pub(crate) gen_time: String,
    pub(crate) imprint_algorithm: String,
    pub(crate) imprint: String,
    pub(crate) serial: String,
    pub(crate) policy: String,
    /// What the imprint is the digest of, when that could be told.
    pub(crate) covers: String,
    /// The signature of the authority on the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) signature: Option<Box<SignatureEntry>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct OtsEntry {
    pub(crate) digest_algorithm: String,
    pub(crate) digest: String,
    /// `complete` (ends in a Bitcoin block) or `pending`.
    pub(crate) status: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) bitcoin_heights: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) pending_calendars: Vec<String>,
}

/// A submission whose block has not been seen yet (`anchor-state.json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct AnchorState {
    pub(crate) chain_id: String,
    pub(crate) attestation_id: String,
    pub(crate) submitted_at: String,
}
