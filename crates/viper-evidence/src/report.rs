// SPDX-License-Identifier: Apache-2.0
//! What a successful verification established, for people and for programs.

use serde::Serialize;

/// A named verification step.
///
/// The names are stable: they appear in the error of a failed verification,
/// in the report, and in `specs/evidence.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Check {
    Format,
    NetworkAnchor,
    NetworkRulesSchedule,
    NetworkKnown,
    NetworkGenesisFile,
    HandoffsOrder,
    HandoffsHeader,
    HandoffsQuorum,
    HandoffsWitness,
    HandoffsRecords,
    HandoffsChange,
    InclusionHeader,
    InclusionQuorum,
    InclusionTxIndex,
    InclusionTxHash,
    TxDecode,
    TxChainId,
    TxMsgType,
    StateHeight,
    StateHeader,
    StateQuorum,
    BlocksConsistent,
    StateValidatorsWitness,
    StateValidatorsRecords,
    StateValidatorSet,
    StateAccountWitness,
    StateAccountLeaf,
    StateAccountSender,
    StateAttestationWitness,
    StateAttestationLeaf,
    StateAttestationMatchesTx,
    SignatureKey,
    SignatureEnvelope,
    CosignatureKey,
    CosignatureSignature,
    BatchProof,
    BatchAnchored,
    ObjectProof,
    ObjectAnchored,
    DocumentFingerprint,
    AnchorsWindow,
    AnchorsOts,
    AnchorsBitcoinHeader,
    AnchorsTsa,
    AnchorsTsaTrust,
    BundleFormat,
    BundleMember,
    BundlePointer,
}

impl Check {
    /// Every check of one evidence file, in the order the verifier runs them.
    pub const ALL: &'static [Check] = &[
        Check::Format,
        Check::NetworkAnchor,
        Check::NetworkRulesSchedule,
        Check::NetworkKnown,
        Check::NetworkGenesisFile,
        Check::HandoffsOrder,
        Check::HandoffsHeader,
        Check::HandoffsQuorum,
        Check::HandoffsWitness,
        Check::HandoffsRecords,
        Check::HandoffsChange,
        Check::InclusionHeader,
        Check::InclusionQuorum,
        Check::InclusionTxIndex,
        Check::InclusionTxHash,
        Check::TxDecode,
        Check::TxChainId,
        Check::TxMsgType,
        Check::StateHeight,
        Check::StateHeader,
        Check::StateQuorum,
        Check::BlocksConsistent,
        Check::StateValidatorsWitness,
        Check::StateValidatorsRecords,
        Check::StateValidatorSet,
        Check::StateAccountWitness,
        Check::StateAccountLeaf,
        Check::StateAccountSender,
        Check::StateAttestationWitness,
        Check::StateAttestationLeaf,
        Check::StateAttestationMatchesTx,
        Check::SignatureKey,
        Check::SignatureEnvelope,
        Check::CosignatureKey,
        Check::CosignatureSignature,
        Check::BatchProof,
        Check::BatchAnchored,
        Check::ObjectProof,
        Check::ObjectAnchored,
        Check::DocumentFingerprint,
        Check::AnchorsWindow,
        Check::AnchorsOts,
        Check::AnchorsBitcoinHeader,
        Check::AnchorsTsa,
        Check::AnchorsTsaTrust,
    ];

    /// The checks of a bundle (`viper-evidence-bundle-v1`), made on top of
    /// [`Check::ALL`] for each evidence file it carries.
    pub const BUNDLE: &'static [Check] = &[
        Check::BundleFormat,
        Check::BundleMember,
        Check::BundlePointer,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Check::Format => "format",
            Check::NetworkAnchor => "network.anchor",
            Check::NetworkRulesSchedule => "network.rules_schedule",
            Check::NetworkKnown => "network.known",
            Check::NetworkGenesisFile => "network.genesis_file",
            Check::HandoffsOrder => "handoffs.order",
            Check::HandoffsHeader => "handoffs.header",
            Check::HandoffsQuorum => "handoffs.quorum",
            Check::HandoffsWitness => "handoffs.witness",
            Check::HandoffsRecords => "handoffs.records",
            Check::HandoffsChange => "handoffs.change",
            Check::InclusionHeader => "inclusion.header",
            Check::InclusionQuorum => "inclusion.quorum",
            Check::InclusionTxIndex => "inclusion.tx_index",
            Check::InclusionTxHash => "inclusion.tx_hash",
            Check::TxDecode => "tx.decode",
            Check::TxChainId => "tx.chain_id",
            Check::TxMsgType => "tx.msg_type",
            Check::StateHeight => "state.height",
            Check::StateHeader => "state.header",
            Check::StateQuorum => "state.quorum",
            Check::BlocksConsistent => "blocks.consistent",
            Check::StateValidatorsWitness => "state.validators.witness",
            Check::StateValidatorsRecords => "state.validators.records",
            Check::StateValidatorSet => "state.validator_set",
            Check::StateAccountWitness => "state.account.witness",
            Check::StateAccountLeaf => "state.account.leaf",
            Check::StateAccountSender => "state.account.sender",
            Check::StateAttestationWitness => "state.attestation.witness",
            Check::StateAttestationLeaf => "state.attestation.leaf",
            Check::StateAttestationMatchesTx => "state.attestation.matches_tx",
            Check::SignatureKey => "signature.key",
            Check::SignatureEnvelope => "signature.envelope",
            Check::CosignatureKey => "cosignature.key",
            Check::CosignatureSignature => "cosignature.signature",
            Check::BatchProof => "batch.proof",
            Check::BatchAnchored => "batch.anchored",
            Check::ObjectProof => "object.proof",
            Check::ObjectAnchored => "object.anchored",
            Check::DocumentFingerprint => "document.fingerprint",
            Check::AnchorsWindow => "anchors.window",
            Check::AnchorsOts => "anchors.ots",
            Check::AnchorsBitcoinHeader => "anchors.bitcoin_header",
            Check::AnchorsTsa => "anchors.tsa",
            Check::AnchorsTsaTrust => "anchors.tsa_trust",
            Check::BundleFormat => "bundle.format",
            Check::BundleMember => "bundle.member",
            Check::BundlePointer => "bundle.pointer",
        }
    }

    /// One line saying what the check establishes.
    pub const fn describes(self) -> &'static str {
        match self {
            Check::Format => "the file is a viper-evidence-v1 file",
            Check::NetworkAnchor => "the genesis validator set is well formed",
            Check::NetworkRulesSchedule => "the rules upgrades are in order",
            Check::NetworkKnown => "the genesis matches the network this build knows by that name",
            Check::NetworkGenesisFile => "the genesis matches the genesis file given",
            Check::HandoffsOrder => "validator-set changes are in ascending block order",
            Check::HandoffsHeader => "each validator-set change block is well formed",
            Check::HandoffsQuorum => {
                "each validator-set change was finalized by the set in force before it"
            }
            Check::HandoffsWitness => "each new validator set is complete in its block's state",
            Check::HandoffsRecords => "each validator record matches its state leaf",
            Check::HandoffsChange => "each listed change does change the active set",
            Check::InclusionHeader => "the block of the transaction is well formed",
            Check::InclusionQuorum => {
                "the block of the transaction was finalized by the set in force"
            }
            Check::InclusionTxIndex => "the block lists the transaction at the stated position",
            Check::InclusionTxHash => "the transaction bytes hash to the attestation id",
            Check::TxDecode => "the transaction is canonically encoded",
            Check::TxChainId => "the transaction was made for this network",
            Check::TxMsgType => "the transaction creates an attestation",
            Check::StateHeight => "the state block is at or after the block of the transaction",
            Check::StateHeader => "the state block is well formed",
            Check::StateQuorum => "the state block was finalized by the set in force",
            Check::BlocksConsistent => "no two blocks in the file claim the same height",
            Check::StateValidatorsWitness => "the validator set of the state block is complete",
            Check::StateValidatorsRecords => "each validator record matches its state leaf",
            Check::StateValidatorSet => {
                "the chain of validator-set changes ends in the set of the state block"
            }
            Check::StateAccountWitness => "the attester's account is in the state",
            Check::StateAccountLeaf => "the account record matches its state leaf",
            Check::StateAccountSender => "the account is the sender of the transaction",
            Check::StateAttestationWitness => "the attestation is in the state",
            Check::StateAttestationLeaf => "the attestation record matches its state leaf",
            Check::StateAttestationMatchesTx => "the attestation is the one the transaction made",
            Check::SignatureKey => "the signing key belongs to the attester and was valid",
            Check::SignatureEnvelope => "the attester's signature on the transaction verifies",
            Check::CosignatureKey => "the co-signing key belongs to the attester and was valid",
            Check::CosignatureSignature => "the hash-based co-signature verifies",
            Check::BatchProof => "the document leads to the batch root",
            Check::BatchAnchored => "the attestation anchors that batch root",
            Check::ObjectProof => "the part leads to the imprint of the object",
            Check::ObjectAnchored => "the attestation anchors that imprint",
            Check::DocumentFingerprint => "the document given is the one attested",
            Check::AnchorsWindow => {
                "the block of the transaction leads to the digest of the anchored window"
            }
            Check::AnchorsOts => "each OpenTimestamps proof is a proof of that digest",
            Check::AnchorsBitcoinHeader => {
                "the Bitcoin block header given holds the Merkle root a proof ends in"
            }
            Check::AnchorsTsa => {
                "each time-stamp is over that digest and is signed by the certificate it carries"
            }
            Check::AnchorsTsaTrust => {
                "each time-stamp certificate leads to a certificate the reader trusts"
            }
            Check::BundleFormat => "the file is a well-formed bundle of evidence files",
            Check::BundleMember => {
                "each evidence file of the bundle verifies, on the network of the first"
            }
            Check::BundlePointer => {
                "each pointer followed lands on the attestation it names, in its line of versions"
            }
        }
    }
}

impl std::fmt::Display for Check {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// A verification that did not go through: the first check that failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("check `{check}` failed: {detail}")]
pub struct VerifyError {
    pub check: Check,
    pub detail: String,
}

impl VerifyError {
    pub fn new(check: Check, detail: impl Into<String>) -> Self {
        Self {
            check,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Passed,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckOutcome {
    pub check: &'static str,
    pub status: CheckStatus,
    /// Why a check was skipped, or a detail worth showing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetworkReport {
    pub chain_id: String,
    pub fork_version: u32,
    pub fork_digest: String,
    pub genesis_validators_root: String,
    pub genesis_validators: usize,
    /// The chain id is one this build knows, and the genesis matches it.
    pub known_network: bool,
    /// SHA-256 of the genesis file the anchor was compared with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub genesis_file_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BlockReport {
    pub height: u64,
    pub block_hash: String,
    /// The header timestamp as written.
    pub timestamp: u64,
    /// `ns` (Unix nanoseconds, rules version 2 and later) or `s`.
    pub timestamp_unit: &'static str,
    pub timestamp_unix_seconds: u64,
    pub rules_version: u16,
    /// Validators whose commit signature on this block was verified.
    pub signed_by: Vec<SignerReport>,
    pub validator_set_size: usize,
    pub quorum: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignerReport {
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyReport {
    /// `envelope` or `cosignature`.
    pub role: &'static str,
    pub algorithm: String,
    pub alg_id: u16,
    pub key_version: u32,
    pub valid_from_height: u64,
    /// `active` or `revoked`, as of the state block.
    pub status_at_state_block: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RevocationReport {
    pub revoked_at_height: u64,
    pub revoker: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation_reason_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttestationReport {
    pub attestation_id: String,
    /// `attestation_create` or `attestation_create_lt`.
    pub kind: &'static str,
    pub attester: String,
    pub subject: String,
    pub attestation_type: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation_type_name: Option<&'static str>,
    pub schema_id: String,
    pub content_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint_alg: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_height: Option<u64>,
    /// `active` or `revoked`, as of the state block.
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation: Option<RevocationReport>,
    /// The state block is at or past `expires_at_height`.
    pub expired_at_state_block: bool,
    /// Versions and links of the object (rules version 9), when the record
    /// has any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relations: Option<RelationsReport>,
}

/// The place of the attestation among the versions of its object, and what
/// it points at, as of the state block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RelationsReport {
    /// The id of the first version: it names the object.
    pub origin: String,
    /// 1 for a first version.
    pub version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    /// The next version, when there is one at the state block.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub successor: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<LinkReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkReport {
    pub relation: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relation_name: Option<&'static str>,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BatchReport {
    pub root: String,
    pub document_index: usize,
    pub document_name: String,
    pub document_fingerprint_alg: String,
    pub document_fingerprint: String,
    pub count: usize,
}

/// The object an attestation anchors by its imprint (`specs/imprint.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObjectReport {
    /// `blob` or `tree`.
    pub kind: String,
    pub imprint: String,
    /// With an object proof: the part it is about, names joined with `/`;
    /// empty when the part is the object itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub part: Option<String>,
    /// With an object proof: kind and imprint of that part.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub part_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub part_imprint: Option<String>,
    /// With a proof that ends at a chunk: its index in the part.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chunk: Option<u64>,
}

/// A Bitcoin attestation at the end of an OpenTimestamps proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BitcoinAttestationReport {
    /// The Bitcoin block the proof ends in.
    pub height: u64,
    /// The Merkle root that block must have, as Bitcoin software shows it.
    pub merkle_root: String,
    /// A block header with that Merkle root was given and carries the
    /// proof of work it states.
    pub header_checked: bool,
    /// Hash of the header given: compare it with the hash of block `height`
    /// on a Bitcoin node or explorer you trust.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<String>,
    /// Time in the header given, Unix seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_time_unix: Option<u64>,
}

/// One OpenTimestamps proof of the window digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OtsReport {
    /// Where the node sent the digest (a label, not authenticated).
    pub calendar: String,
    /// `complete` (the proof ends in a Bitcoin block) or `pending` (the
    /// calendar has not been confirmed by Bitcoin yet: proves nothing).
    pub status: &'static str,
    pub bitcoin: Vec<BitcoinAttestationReport>,
    /// Calendars that still owe a Bitcoin attestation.
    pub pending: Vec<String>,
}

/// One RFC 3161 time-stamp of the window digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TsaReport {
    /// Where the node asked (a label, not authenticated).
    pub url: String,
    /// The time the authority states, UTC.
    pub gen_time: String,
    pub gen_time_unix: u64,
    /// The token is over the window digest and its signature verifies with
    /// the certificate it carries. Always `true` in a report.
    pub signature_valid: bool,
    pub signature_algorithm: String,
    /// Subject and issuer of the certificate that signed.
    pub signer_subject: String,
    pub signer_issuer: String,
    /// SHA-256 of that certificate: what to compare with the authority's
    /// published certificate.
    pub signer_cert_sha256: String,
    pub serial: String,
    pub policy: String,
    /// The trusted certificate the signer leads to, when trusted
    /// certificates were given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trusted_by: Option<String>,
}

/// What ties the block of the transaction to something outside the chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnchorsReport {
    pub first_height: u64,
    pub last_height: u64,
    pub window_root: String,
    /// The SHA-256 digest that was anchored.
    pub digest: String,
    pub ots: Vec<OtsReport>,
    pub tsa: Vec<TsaReport>,
    /// Time-stamps in the file that this build could not check (built
    /// without the `tsa` feature).
    pub tsa_unchecked: usize,
    /// The earliest time by which the block is shown to have existed: the
    /// earliest time-stamp, or the time of a checked Bitcoin header.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existed_before_unix: Option<u64>,
    /// What gives that time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existed_before_source: Option<String>,
}

/// The outcome of a successful verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub format: &'static str,
    /// `true` when every check passed **and** the network was identified: a
    /// network this build knows, or a genesis file given by the caller. A
    /// failed check returns an error, not a report. `false` means the file is
    /// consistent with itself and with nothing else: its signatures were
    /// checked against the validators the file names, and anyone can write
    /// such a file.
    pub verified: bool,
    pub network: NetworkReport,
    pub attestation: AttestationReport,
    /// The block that contains the transaction.
    pub block: BlockReport,
    /// The later block whose state the status is read from.
    pub state_block: BlockReport,
    /// Heights at which the validator set changed, up to the state block.
    pub validator_set_changes: Vec<u64>,
    pub keys: Vec<KeyReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch: Option<BatchReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object: Option<ObjectReport>,
    /// A local document or fingerprint was given and it matched.
    pub document_matched: bool,
    /// External anchors of the block of the transaction; absent when the
    /// file carries none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchors: Option<AnchorsReport>,
    pub checks: Vec<CheckOutcome>,
    /// Things that did not fail the verification but a reader should know.
    pub warnings: Vec<String>,
    /// What this verification does not establish.
    pub trust_limits: Vec<String>,
}

/// What no evidence file can establish by itself, when it carries no
/// external anchor. Shown with every report; with anchors the second entry
/// is replaced by [`long_range_limit`].
pub const TRUST_LIMITS: &[&str] = &[
    "The root of trust is the genesis validator set and the ML-DSA signatures that finalize \
     blocks. Check that the genesis is the right one: a known network name, or a genesis file \
     from a source you trust.",
    "A quorum of the keys of a past validator set could sign an alternative history \
     (long-range attack). Nothing outside the chain anchors this file: it carries no external \
     anchor, and no external anchoring is run on the public test network.",
    "The status (active or revoked) is as of the state block in the file, not as of today.",
    "The testnet is run by a single operator.",
];

/// The long-range limit, as far as the anchors of this file narrow it.
pub fn long_range_limit(anchors: Option<&AnchorsReport>) -> String {
    let Some(anchors) = anchors else {
        return TRUST_LIMITS.get(1).copied().unwrap_or_default().to_string();
    };
    let mut text = String::from(
        "A quorum of the keys of a past validator set could sign an alternative history \
         (long-range attack). ",
    );
    let complete = anchors.ots.iter().any(|o| o.status == "complete");
    let header_checked = anchors
        .ots
        .iter()
        .flat_map(|o| &o.bitcoin)
        .any(|b| b.header_checked);
    match anchors.existed_before_unix {
        Some(unix) => {
            text.push_str(&format!(
                "The anchors bound it: the block of the attestation existed before {} ({}), so \
                 a forged history would have had to be made, and anchored, by then. ",
                unix_seconds_utc(unix),
                anchors.existed_before_source.as_deref().unwrap_or("anchor")
            ));
        }
        None if complete => text.push_str(
            "The OpenTimestamps proof bounds it at the Bitcoin block it names, once you check \
             that block: give its header with --bitcoin-header. ",
        ),
        None => text.push_str(
            "The anchors of this file do not bound it yet: the OpenTimestamps proof is pending \
             (Bitcoin has not confirmed it) and there is no verified time-stamp. Ask for the \
             evidence again in a few hours. ",
        ),
    }
    if !anchors.tsa.is_empty() {
        text.push_str(
            "A time-stamp is worth the trust you put in the certificate that signed it: compare \
             the fingerprint above with the one the authority publishes; revocation of that \
             certificate is not checked. ",
        );
    }
    if complete {
        text.push_str(if header_checked {
            "The Bitcoin header given carries real proof of work, but that it is the block at \
             that height of the Bitcoin chain is for you to check, on a Bitcoin node or with \
             independent explorers."
        } else {
            "The Bitcoin anchor holds once you check that the block at that height has the \
             Merkle root shown above, on a Bitcoin node or with independent explorers."
        });
    }
    text.trim_end().to_string()
}

/// A Unix time as `YYYY-MM-DDThh:mm:ssZ`.
pub fn unix_seconds_utc(seconds: u64) -> String {
    // Civil-from-days (proleptic Gregorian), no time-zone database needed.
    let days = seconds / 86_400;
    let rem = seconds % 86_400;
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

impl Report {
    /// The report as pretty-printed JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| String::from("{}"))
    }

    /// The report as plain text for a terminal.
    pub fn render_text(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        let a = &self.attestation;
        if self.verified {
            let _ = writeln!(out, "VERIFIED: the attestation is on the chain.");
        } else {
            let _ = writeln!(
                out,
                "NOT VERIFIED: signatures consistent, network not recognised. The checks below \
                 were made against the validators written in the file itself; give the genesis \
                 file of the network to verify."
            );
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "network:        {}", self.network.chain_id);
        let _ = writeln!(
            out,
            "fork digest:    {} ({})",
            self.network.fork_digest,
            if self.network.known_network {
                "matches the network this build knows by that name"
            } else if self.network.genesis_file_sha256.is_some() {
                "matches the genesis file given"
            } else {
                "NOT compared with anything: unknown network, no genesis file given"
            }
        );
        if let Some(sha) = &self.network.genesis_file_sha256 {
            let _ = writeln!(out, "genesis file:   sha256 {sha}");
        }
        let _ = writeln!(out, "attestation:    {}", a.attestation_id);
        let _ = writeln!(out, "kind:           {}", a.kind);
        let _ = writeln!(out, "attester:       {}", a.attester);
        match (&a.fingerprint_alg, &a.fingerprint) {
            (Some(alg), Some(fingerprint)) => {
                let _ = writeln!(out, "fingerprint:    {fingerprint} ({alg})");
            }
            _ => {
                let _ = writeln!(out, "content hash:   {}", a.content_hash);
            }
        }
        let _ = writeln!(
            out,
            "type:           {:#06x}{}",
            a.attestation_type,
            a.attestation_type_name
                .map(|n| format!(" ({n})"))
                .unwrap_or_default()
        );
        let _ = writeln!(out, "schema:         {}", a.schema_id);
        let b = &self.block;
        let _ = writeln!(out, "block:          {} ({})", b.height, b.block_hash);
        let _ = writeln!(
            out,
            "block time:     {} (header timestamp {} {})",
            unix_seconds_utc(b.timestamp_unix_seconds),
            b.timestamp,
            b.timestamp_unit
        );
        let _ = writeln!(
            out,
            "signed by:      {} of {} validators (quorum {})",
            b.signed_by.len(),
            b.validator_set_size,
            b.quorum
        );
        for signer in &b.signed_by {
            let _ = writeln!(
                out,
                "                {}{}",
                signer.address,
                signer
                    .node_id
                    .as_ref()
                    .map(|n| format!(" ({n})"))
                    .unwrap_or_default()
            );
        }
        let s = &self.state_block;
        if let Some(r) = &a.relations {
            let _ = writeln!(out, "object:         {} (version {})", r.origin, r.version);
            if let Some(previous) = &r.previous {
                let _ = writeln!(out, "previous:       {previous}");
            }
            if let Some(successor) = &r.successor {
                let _ = writeln!(out, "next version:   {successor}");
            }
            for link in &r.links {
                let _ = writeln!(
                    out,
                    "link:           {} -> {}",
                    link.relation_name
                        .map_or_else(|| link.relation.to_string(), str::to_owned),
                    link.target
                );
            }
        }
        let _ = writeln!(
            out,
            "status:         {} as of block {} ({})",
            a.status,
            s.height,
            unix_seconds_utc(s.timestamp_unix_seconds)
        );
        if let Some(r) = &a.revocation {
            let _ = writeln!(
                out,
                "revoked:        at block {} by {}{}",
                r.revoked_at_height,
                r.revoker,
                r.revocation_reason_hash
                    .as_ref()
                    .map(|h| format!(", reason hash {h}"))
                    .unwrap_or_default()
            );
        }
        if let Some(expires) = a.expires_at_height {
            let _ = writeln!(
                out,
                "expires:        at block {expires}{}",
                if a.expired_at_state_block {
                    " (reached at the state block)"
                } else {
                    ""
                }
            );
        }
        for key in &self.keys {
            let _ = writeln!(
                out,
                "{:<15} {} key version {}, valid from block {}, {} as of block {}",
                format!("{} key:", key.role),
                key.algorithm,
                key.key_version,
                key.valid_from_height,
                key.status_at_state_block,
                s.height
            );
        }
        if !self.validator_set_changes.is_empty() {
            let heights: Vec<String> = self
                .validator_set_changes
                .iter()
                .map(u64::to_string)
                .collect();
            let _ = writeln!(out, "set changes:    at blocks {}", heights.join(", "));
        }
        if let Some(batch) = &self.batch {
            let _ = writeln!(out, "batch root:     {}", batch.root);
            let _ = writeln!(
                out,
                "document:       {} (index {} of {}), {} {}",
                batch.document_name,
                batch.document_index,
                batch.count,
                batch.document_fingerprint_alg,
                batch.document_fingerprint
            );
        }
        if let Some(object) = &self.object {
            let _ = writeln!(out, "object:         {} {}", object.kind, object.imprint);
            if let (Some(part), Some(kind), Some(imprint)) =
                (&object.part, &object.part_kind, &object.part_imprint)
            {
                let shown = if part.is_empty() {
                    "(the object)"
                } else {
                    part
                };
                let _ = writeln!(out, "part:           {shown}, {kind} {imprint}");
            }
            if let Some(chunk) = object.chunk {
                let _ = writeln!(out, "chunk:          {chunk}");
            }
        }
        let _ = writeln!(
            out,
            "local document: {}",
            if self.document_matched {
                "matches"
            } else {
                "not given, not checked"
            }
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "external anchors:");
        match &self.anchors {
            None => {
                let _ = writeln!(
                    out,
                    "  none in this file: the window of block {} is not anchored (yet)",
                    b.height
                );
            }
            Some(anchors) => {
                let _ = writeln!(
                    out,
                    "  window:       blocks {} to {}, root {}",
                    anchors.first_height, anchors.last_height, anchors.window_root
                );
                let _ = writeln!(out, "  digest:       {} (SHA-256)", anchors.digest);
                match (anchors.existed_before_unix, &anchors.existed_before_source) {
                    (Some(unix), Some(source)) => {
                        let _ = writeln!(
                            out,
                            "  proves:       block {} existed before {} ({source}){}",
                            b.height,
                            unix_seconds_utc(unix),
                            match unix.checked_sub(b.timestamp_unix_seconds) {
                                Some(after) =>
                                    format!(", {} after its own block time", duration_text(after)),
                                None => ", which is BEFORE its own block time".to_string(),
                            }
                        );
                    }
                    _ => {
                        let _ =
                            writeln!(out, "  proves:       no time yet (see each anchor below)");
                    }
                }
                for ots in &anchors.ots {
                    let _ = writeln!(
                        out,
                        "  OpenTimestamps ({}): {}",
                        ots.calendar,
                        if ots.status == "complete" {
                            "COMPLETE"
                        } else {
                            "PENDING, proves nothing until Bitcoin confirms it"
                        }
                    );
                    for bitcoin in &ots.bitcoin {
                        let _ = writeln!(
                            out,
                            "    the digest is in Bitcoin block {} if that block has Merkle root",
                            bitcoin.height
                        );
                        let _ = writeln!(out, "    {}", bitcoin.merkle_root);
                        match (&bitcoin.block_hash, bitcoin.block_time_unix) {
                            (Some(hash), Some(time)) if bitcoin.header_checked => {
                                let _ = writeln!(
                                    out,
                                    "    header given: Merkle root matches, proof of work valid, \
                                     time {}",
                                    unix_seconds_utc(time)
                                );
                                let _ = writeln!(
                                    out,
                                    "    check that Bitcoin block {} has hash {hash}",
                                    bitcoin.height
                                );
                            }
                            _ => {
                                let _ = writeln!(
                                    out,
                                    "    not checked against a header (--bitcoin-header <hex>)"
                                );
                            }
                        }
                    }
                    for uri in &ots.pending {
                        let _ = writeln!(out, "    waiting for {uri}");
                    }
                }
                for tsa in &anchors.tsa {
                    let _ = writeln!(
                        out,
                        "  time-stamp ({}): signature valid, {}",
                        tsa.url, tsa.signature_algorithm
                    );
                    let _ = writeln!(
                        out,
                        "    the digest existed before {} (genTime)",
                        unix_seconds_utc(tsa.gen_time_unix)
                    );
                    let _ = writeln!(out, "    signed by:   {}", tsa.signer_subject);
                    let _ = writeln!(out, "    issued by:   {}", tsa.signer_issuer);
                    let _ = writeln!(out, "    certificate: sha256 {}", tsa.signer_cert_sha256);
                    let _ = writeln!(
                        out,
                        "    trust:       {}",
                        match &tsa.trusted_by {
                            Some(anchor) => format!("leads to the trusted certificate {anchor}"),
                            None => "NOT checked: no trusted certificate given (--tsa-cert); \
                                     the certificate above is the one inside the token"
                                .to_string(),
                        }
                    );
                }
                if anchors.tsa_unchecked > 0 {
                    let _ = writeln!(
                        out,
                        "  {} time-stamp(s) NOT checked: this build has no time-stamp verifier",
                        anchors.tsa_unchecked
                    );
                }
            }
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "checks:");
        for check in &self.checks {
            let _ = writeln!(
                out,
                "  [{}] {}{}",
                match check.status {
                    CheckStatus::Passed => "ok",
                    CheckStatus::Skipped => "--",
                },
                check.check,
                check
                    .note
                    .as_ref()
                    .map(|n| format!(": {n}"))
                    .unwrap_or_default()
            );
        }
        if !self.warnings.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "warnings:");
            for warning in &self.warnings {
                let _ = writeln!(out, "  - {warning}");
            }
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "what this does not establish:");
        for limit in &self.trust_limits {
            let _ = writeln!(out, "  - {limit}");
        }
        out
    }
}

/// A span of seconds for a person: `45 s`, `12 min`, `3 h 5 min`, `2 d 4 h`.
fn duration_text(seconds: u64) -> String {
    match seconds {
        0..=119 => format!("{seconds} s"),
        120..=7_199 => format!("{} min", seconds / 60),
        7_200..=172_799 => format!("{} h {} min", seconds / 3_600, seconds % 3_600 / 60),
        _ => format!("{} d {} h", seconds / 86_400, seconds % 86_400 / 3_600),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_rendering_of_known_instants() {
        assert_eq!(unix_seconds_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(unix_seconds_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(unix_seconds_utc(1_796_688_000), "2026-12-08T00:00:00Z");
        assert_eq!(unix_seconds_utc(1_796_774_399), "2026-12-08T23:59:59Z");
    }

    #[test]
    fn check_names_are_unique_and_listed() {
        let names: std::collections::HashSet<&str> = Check::ALL.iter().map(|c| c.name()).collect();
        assert_eq!(names.len(), Check::ALL.len());
        assert_eq!(Check::ALL.len(), 45);
    }
}
