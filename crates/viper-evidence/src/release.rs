// SPDX-License-Identifier: Apache-2.0
//! Is this binary a registered release? (TASK-270, ADR-097)
//!
//! A release publisher of a network attests the folder of a release as an
//! object (`specs/imprint.md`): `pqcd-release-<tag>/linux-x86_64/pqcd`, its
//! sidecar and `SHA256SUMS`. The proof of one binary is an ordinary evidence
//! file with the object proof of that part inside, as `pqcd evidence fetch
//! --object-proof` writes it. Nothing here is a new format.
//!
//! A binary is a registered release when, all at once:
//!
//! 1. the evidence verifies offline ([`crate::verify`], every check) against
//!    a network this build knows, or a genesis file the caller trusts;
//! 2. it carries an object proof that names a part, and the imprint of the
//!    binary is the imprint of that part;
//! 3. the attester is a release publisher of that network
//!    ([`crate::networks::release_publishers`]);
//! 4. the attestation is active, not expired and not followed by a newer
//!    version, as of the state block of the file; and, when the caller asked
//!    a node, as of the node's answer too ([`check_live`]).
//!
//! Where the file came from does not matter: the trust is in the genesis and
//! in the list of publishers compiled into the verifier.

use serde::{Deserialize, Serialize};

use crate::bundle::{is_bundle, parse_bundle, verify_bundle};
use crate::networks::release_publishers;
use crate::report::Report;
use crate::types::Evidence;
use crate::verify::{parse_evidence, verify, DocumentCheck, GenesisFile, VerifyOptions};

/// The binaries a release folder holds, under `linux-x86_64/`.
pub const RELEASE_BINARIES: &[&str] = &["pqcd", "viper-archival-sidecar"];

/// The release binary a file name stands for: the one it starts with
/// (`viper-archival-sidecar`, `viper-archival-sidecar.exe`), `pqcd` for any
/// other name.
pub fn release_binary_name(file_name: &str) -> &'static str {
    RELEASE_BINARIES
        .iter()
        .rev()
        .find(|name| file_name.starts_with(**name))
        .copied()
        .unwrap_or("pqcd")
}

/// `v0.26.1` for `0.26.1` or `v0.26.1`.
pub fn release_tag(version: &str) -> String {
    let version = version.trim();
    if version.starts_with('v') {
        version.to_string()
    } else {
        format!("v{version}")
    }
}

/// The outcome of a release check. `verified` is the only verdict; every
/// other field is shown to the reader and is empty when the check stopped
/// before it was known.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ReleaseReport {
    pub verified: bool,
    /// Why the binary is not a registered release.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The tag the caller looked for (where the proof was taken from). The
    /// chain does not name it: the binary itself is what is attested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation_id: Option<String>,
    /// The block that holds the attestation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_height: Option<u64>,
    /// The block the status in the file is read from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_block_height: Option<u64>,
    /// The payload hash of the attestation (what a node lists for it).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<String>,
    /// The attester. A publisher only when `verified`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// The part of the release folder the binary was compared with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub part: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub part_imprint: Option<String>,
    /// The imprint of the release folder the attestation anchors.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_imprint: Option<String>,
    /// `active` or `revoked`, as of the state block of the file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// The status was also read from a node ([`check_live`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live_status: Option<String>,
}

impl ReleaseReport {
    /// The report of a check that failed, with what was known by then.
    pub fn refuse(mut self, reason: impl Into<String>) -> Self {
        self.verified = false;
        self.reason = Some(reason.into());
        self
    }

    /// The fields an evidence report gives.
    fn from_report(report: &Report) -> Self {
        Self {
            chain_id: Some(report.network.chain_id.clone()),
            attestation_id: Some(report.attestation.attestation_id.clone()),
            block_height: Some(report.block.height),
            state_block_height: Some(report.state_block.height),
            content_hash: Some(report.attestation.content_hash.clone()),
            publisher: Some(report.attestation.attester.clone()),
            part: report.object.as_ref().and_then(|o| o.part.clone()),
            part_imprint: report.object.as_ref().and_then(|o| o.part_imprint.clone()),
            release_imprint: report.object.as_ref().map(|o| o.imprint.clone()),
            status: Some(report.attestation.status.to_string()),
            ..Self::default()
        }
    }

    /// One line per field, for a terminal.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        let mut line = |name: &str, value: &str| {
            out.push_str(&format!("{name:<18}{value}\n"));
        };
        line(
            "result:",
            if self.verified {
                "VERIFIED"
            } else {
                "NOT VERIFIED"
            },
        );
        if let Some(reason) = &self.reason {
            line("reason:", reason);
        }
        let fields: [(&str, Option<String>); 11] = [
            ("tag:", self.tag.clone()),
            ("network:", self.chain_id.clone()),
            ("attestation:", self.attestation_id.clone()),
            ("block height:", self.block_height.map(|h| h.to_string())),
            (
                "state block:",
                self.state_block_height.map(|h| h.to_string()),
            ),
            ("publisher:", self.publisher.clone()),
            ("part:", self.part.clone()),
            ("part imprint:", self.part_imprint.clone()),
            ("release imprint:", self.release_imprint.clone()),
            ("status:", self.status.clone()),
            ("status on node:", self.live_status.clone()),
        ];
        for (name, value) in fields {
            if let Some(value) = value {
                line(name, &value);
            }
        }
        out
    }
}

/// The evidence a release proof holds: a plain evidence file, or the first
/// file of a bundle (whose other files are verified too).
fn verify_proof(proof_json: &[u8], options: &VerifyOptions) -> Result<(Evidence, Report), String> {
    if is_bundle(proof_json) {
        let bundle = parse_bundle(proof_json).map_err(|e| e.to_string())?;
        let report = verify_bundle(&bundle, options).map_err(|e| e.to_string())?;
        let mut first = report.evidence;
        first.verified = report.verified;
        return Ok((bundle.evidence, first));
    }
    let evidence = parse_evidence(proof_json).map_err(|e| e.to_string())?;
    let report = verify(&evidence, options).map_err(|e| e.to_string())?;
    Ok((evidence, report))
}

/// Checks a release proof against a binary (a file, or its imprint as a
/// [`DocumentCheck::Fingerprint`] of 48 bytes) with the publishers this
/// build knows for the network of the proof. Pure: reads the binary when it
/// is a file, nothing else.
pub fn verify_release(
    proof_json: &[u8],
    binary: DocumentCheck,
    genesis: Option<GenesisFile>,
) -> ReleaseReport {
    verify_release_with(proof_json, binary, genesis, release_publishers)
}

/// [`verify_release`] with the publishers of a network given by the caller.
pub fn verify_release_with(
    proof_json: &[u8],
    binary: DocumentCheck,
    genesis: Option<GenesisFile>,
    publishers_of: impl Fn(&str) -> &'static [&'static str],
) -> ReleaseReport {
    let empty = ReleaseReport::default();
    // Read the object proof before verifying: a proof that ends at a chunk,
    // or a file with no object proof, is not the proof of a binary.
    let probe = if is_bundle(proof_json) {
        parse_bundle(proof_json).map(|b| b.evidence)
    } else {
        parse_evidence(proof_json)
    };
    let evidence = match probe {
        Ok(evidence) => evidence,
        Err(err) => return empty.refuse(format!("the proof is not an evidence file: {err}")),
    };
    let Some(object_proof) = &evidence.object_proof else {
        return empty.refuse(
            "the proof carries no object proof: it does not name a part of a release folder",
        );
    };
    match crate::object::parse_object_proof(object_proof) {
        Ok(parsed) if parsed.ends_at_chunk() => {
            return empty.refuse("the object proof ends at a chunk, not at a whole binary")
        }
        Ok(parsed) if parsed.part().is_empty() => {
            return empty.refuse("the object proof names no part of the release folder")
        }
        Ok(_) => {}
        Err(err) => return empty.refuse(format!("the object proof is unreadable: {err}")),
    }
    let options = VerifyOptions {
        genesis,
        document: Some(binary),
        ..VerifyOptions::default()
    };
    let report = match verify_proof(proof_json, &options) {
        Ok((_, report)) => report,
        Err(err) => {
            let mut refused = empty;
            refused.attestation_id = Some(evidence.attestation_id.to_hex());
            refused.chain_id = Some(evidence.network.chain_id.clone());
            return refused.refuse(format!("the proof does not verify: {err}"));
        }
    };
    judge_release(&report, publishers_of(&report.network.chain_id))
}

/// Steps 1 to 4 on a verified evidence report: what makes the attestation it
/// is about the registration of the binary that was compared with it.
pub fn judge_release(report: &Report, publishers: &[&str]) -> ReleaseReport {
    let out = ReleaseReport::from_report(report);
    let chain = &report.network.chain_id;
    if !report.verified {
        return out.refuse(format!(
            "the network {chain:?} is not one this build knows and no genesis file was given"
        ));
    }
    let Some(object) = &report.object else {
        return out.refuse("the attestation does not anchor an object");
    };
    if object.part.as_deref().is_none_or(str::is_empty) || !report.document_matched {
        return out.refuse("the binary was not compared with a part of the release folder");
    }
    if publishers.is_empty() {
        return out.refuse(format!(
            "this build knows no release publisher for the network {chain:?}"
        ));
    }
    let attester = report.attestation.attester.to_ascii_lowercase();
    if !publishers.iter().any(|p| p.eq_ignore_ascii_case(&attester)) {
        return out.refuse(format!(
            "the attester {attester} is not a release publisher of {chain}"
        ));
    }
    if report.attestation.status != "active" {
        return out.refuse(format!(
            "the attestation is {} as of block {}",
            report.attestation.status, report.state_block.height
        ));
    }
    if report.attestation.expired_at_state_block {
        return out.refuse(format!(
            "the attestation expired before block {}",
            report.state_block.height
        ));
    }
    if let Some(successor) = report
        .attestation
        .relations
        .as_ref()
        .and_then(|r| r.successor.as_ref())
    {
        return out.refuse(format!(
            "the release is superseded by attestation {successor} as of block {}",
            report.state_block.height
        ));
    }
    ReleaseReport {
        verified: true,
        ..out
    }
}

/// What a node says about an attestation today (`GET
/// /v1/attestations/<id>`). Not trusted for the verdict on its own: it can
/// only turn a verified release into a refused one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct LiveAttestation {
    pub attestation_id: String,
    pub issuer: String,
    pub issued_at_height: u64,
    pub payload_hash: String,
    #[serde(default)]
    pub revoked_at_height: Option<u64>,
    #[serde(default)]
    pub successor: Option<String>,
}

/// The node's answer must be about the attestation of the report, and say it
/// is neither revoked nor followed by a newer version. On a verified report,
/// returns it with `live_status` set; otherwise refuses it.
pub fn check_live(mut release: ReleaseReport, live: &LiveAttestation) -> ReleaseReport {
    if !release.verified {
        return release;
    }
    let same =
        |a: &Option<String>, b: &str| a.as_deref().is_some_and(|a| a.eq_ignore_ascii_case(b));
    if !same(&release.attestation_id, &live.attestation_id)
        || !same(&release.publisher, &live.issuer)
        || !same(&release.content_hash, &live.payload_hash)
        || release.block_height != Some(live.issued_at_height)
    {
        return release.refuse(
            "the node answered about another attestation (id, issuer, payload or height differ)",
        );
    }
    if let Some(height) = live.revoked_at_height {
        release.live_status = Some(format!("revoked at block {height}"));
        return release.refuse(format!(
            "the node says the attestation was revoked at block {height}"
        ));
    }
    if let Some(successor) = &live.successor {
        release.live_status = Some(format!("superseded by {successor}"));
        return release.refuse(format!(
            "the node says the release is superseded by attestation {successor}"
        ));
    }
    release.live_status = Some("active".to_string());
    release
}
