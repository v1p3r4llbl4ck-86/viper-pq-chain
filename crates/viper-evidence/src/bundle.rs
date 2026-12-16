// SPDX-License-Identifier: Apache-2.0
//! `viper-evidence-bundle-v1`: one evidence file and the evidence of the
//! attestations it points at (`specs/imprint.md`, "Evidence").
//!
//! An attestation of rules version 9 can name a previous version and up to
//! sixteen link targets. Each is an attestation id, and its own evidence
//! file proves it. A bundle carries those files beside the first, to the
//! depth its maker chose, so that a result, the model it came from and the
//! data the model was trained on verify from one file with no network.
//!
//! [`verify_bundle`] verifies every file as [`crate::verify`] does, then
//! follows the pointers inside the bundle: a pointer whose target is in the
//! bundle is checked against it, a pointer whose target is not is reported
//! as not followed. Nothing is ever fetched.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::report::{Check, Report, VerifyError};
use crate::types::Evidence;
use crate::verify::{verify, VerifyOptions};

/// The only `format` this module reads.
pub const BUNDLE_FORMAT: &str = "viper-evidence-bundle-v1";

/// The most evidence files a bundle may carry beside the first.
pub const MAX_BUNDLE_LINKED: usize = 256;

/// The name of the `previous` pointer in a [`PointerReport`].
pub const POINTER_PREVIOUS: &str = "previous";
/// The name of a link pointer in a [`PointerReport`].
pub const POINTER_LINK: &str = "link";

/// One evidence file and the evidence of what it points at.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceBundle {
    /// Always [`BUNDLE_FORMAT`].
    pub format: String,
    /// The evidence the bundle is about. A document given to the verifier is
    /// compared with this one.
    pub evidence: Evidence,
    /// The evidence of attestations reached from `evidence` by its pointers,
    /// in the order the maker followed them. Each must be pointed at by the
    /// first or by another of the list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub linked: Vec<Evidence>,
}

impl EvidenceBundle {
    /// A bundle of `evidence` and the files reached from it.
    pub fn new(evidence: Evidence, linked: Vec<Evidence>) -> Self {
        Self {
            format: BUNDLE_FORMAT.to_string(),
            evidence,
            linked,
        }
    }
}

/// `true` when `json` is an object whose `format` is [`BUNDLE_FORMAT`]. A
/// file that is not JSON, or names another format, is not a bundle: the
/// caller reads it as a plain evidence file and gets that error.
pub fn is_bundle(json: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct Probe {
        format: String,
    }
    serde_json::from_slice::<Probe>(json).is_ok_and(|probe| probe.format == BUNDLE_FORMAT)
}

/// Parse a `viper-evidence-bundle-v1` file.
pub fn parse_bundle(json: &[u8]) -> Result<EvidenceBundle, VerifyError> {
    serde_json::from_slice(json).map_err(|err| {
        VerifyError::new(
            Check::BundleFormat,
            format!("not a bundle of evidence files: {err}"),
        )
    })
}

/// The pointers of one attestation, as its verified report gives them:
/// `(kind, relation, relation name, target id)`.
pub fn pointers_of(
    report: &Report,
) -> Vec<(&'static str, Option<u16>, Option<&'static str>, String)> {
    let mut out = Vec::new();
    if let Some(relations) = &report.attestation.relations {
        if let Some(previous) = &relations.previous {
            out.push((POINTER_PREVIOUS, None, None, previous.clone()));
        }
        for link in &relations.links {
            out.push((
                POINTER_LINK,
                Some(link.relation),
                link.relation_name,
                link.target.clone(),
            ));
        }
    }
    out
}

/// One pointer of an attestation of the bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PointerReport {
    /// The attestation that points.
    pub from: String,
    /// [`POINTER_PREVIOUS`] or [`POINTER_LINK`].
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relation: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relation_name: Option<&'static str>,
    /// The attestation pointed at.
    pub target: String,
    /// The evidence of the target is in the bundle and was checked. `false`
    /// says nothing about the target: its file is not here.
    pub followed: bool,
}

/// The outcome of the verification of a bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BundleReport {
    pub format: &'static str,
    /// Every evidence file of the bundle is verified (see
    /// [`Report::verified`]) and every pointer followed holds.
    pub verified: bool,
    /// The report of the evidence the bundle is about.
    pub evidence: Report,
    /// The reports of the other evidence files, in the order of the bundle.
    pub linked: Vec<Report>,
    /// Every pointer of every attestation of the bundle, the first's first.
    pub pointers: Vec<PointerReport>,
    /// How many of `pointers` have `followed: false`.
    pub pointers_not_followed: usize,
}

fn member_error(index: usize, id: &str, error: &VerifyError) -> VerifyError {
    VerifyError::new(
        Check::BundleMember,
        format!("linked evidence {index} (attestation {id}): {error}"),
    )
}

/// The line of versions a report places its attestation in: `(origin,
/// version)`. A record with no version chunk is the first of its own line.
fn line_of(report: &Report) -> (&str, u64) {
    match &report.attestation.relations {
        Some(relations) => (relations.origin.as_str(), relations.version),
        None => (report.attestation.attestation_id.as_str(), 1),
    }
}

/// Verify a bundle. Pure: a function of the bundle and the options.
///
/// The first evidence is verified with `options` as given. The others are
/// verified against the same genesis file, with no document and no
/// time-stamp requirement: those options are about the first.
///
/// An error is the first check that failed. A pointer whose target is not in
/// the bundle is not an error: it is in the report with `followed: false`.
pub fn verify_bundle(
    bundle: &EvidenceBundle,
    options: &VerifyOptions,
) -> Result<BundleReport, VerifyError> {
    if bundle.format != BUNDLE_FORMAT {
        return Err(VerifyError::new(
            Check::BundleFormat,
            format!(
                "format is {:?}, this version reads {BUNDLE_FORMAT}",
                bundle.format
            ),
        ));
    }
    if bundle.linked.len() > MAX_BUNDLE_LINKED {
        return Err(VerifyError::new(
            Check::BundleFormat,
            format!(
                "{} linked evidence files, at most {MAX_BUNDLE_LINKED}",
                bundle.linked.len()
            ),
        ));
    }

    let first = verify(&bundle.evidence, options)?;
    let linked_options = VerifyOptions {
        genesis: options.genesis.clone(),
        ..VerifyOptions::default()
    };
    let mut linked = Vec::with_capacity(bundle.linked.len());
    // attestation id -> position among the reports (0 = the first).
    let mut position: BTreeMap<String, usize> = BTreeMap::new();
    position.insert(first.attestation.attestation_id.clone(), 0);
    for (index, evidence) in bundle.linked.iter().enumerate() {
        let id = evidence.attestation_id.to_hex();
        let report =
            verify(evidence, &linked_options).map_err(|error| member_error(index, &id, &error))?;
        if report.network.chain_id != first.network.chain_id
            || report.network.fork_digest != first.network.fork_digest
            || report.network.genesis_validators_root != first.network.genesis_validators_root
        {
            return Err(VerifyError::new(
                Check::BundleMember,
                format!(
                    "linked evidence {index} (attestation {id}) is of network {:?} ({}), the \
                     bundle is of {:?} ({})",
                    report.network.chain_id,
                    report.network.fork_digest,
                    first.network.chain_id,
                    first.network.fork_digest
                ),
            ));
        }
        if position
            .insert(report.attestation.attestation_id.clone(), index + 1)
            .is_some()
        {
            return Err(VerifyError::new(
                Check::BundleFormat,
                format!("attestation {id} is in the bundle twice"),
            ));
        }
        linked.push(report);
    }

    let report_at = |at: usize| {
        at.checked_sub(1)
            .and_then(|index| linked.get(index))
            .unwrap_or(&first)
    };
    let mut pointers = Vec::new();
    let mut reached: BTreeSet<usize> = BTreeSet::from([0]);
    let mut queue: VecDeque<usize> = VecDeque::from([0]);
    while let Some(at) = queue.pop_front() {
        let from = report_at(at);
        let from_id = &from.attestation.attestation_id;
        for (kind, relation, relation_name, target) in pointers_of(from) {
            let found = position.get(&target).copied();
            if let Some(to) = found {
                if kind == POINTER_PREVIOUS {
                    check_previous(from, report_at(to))?;
                }
                if reached.insert(to) {
                    queue.push_back(to);
                }
            }
            pointers.push(PointerReport {
                from: from_id.clone(),
                kind,
                relation,
                relation_name,
                target,
                followed: found.is_some(),
            });
        }
    }
    if let Some((index, stray)) = linked
        .iter()
        .enumerate()
        .find(|(index, _)| !reached.contains(&(index + 1)))
    {
        return Err(VerifyError::new(
            Check::BundlePointer,
            format!(
                "linked evidence {} (attestation {}) is not pointed at by anything in the bundle",
                index, stray.attestation.attestation_id
            ),
        ));
    }

    let pointers_not_followed = pointers.iter().filter(|p| !p.followed).count();
    let verified = first.verified && linked.iter().all(|report| report.verified);
    Ok(BundleReport {
        format: BUNDLE_FORMAT,
        verified,
        evidence: first,
        linked,
        pointers,
        pointers_not_followed,
    })
}

/// `from` names `previous` as its previous version, and both files are
/// verified: they must describe one line of versions. The id alone already
/// ties them (it is the hash of the transaction); the rest is what the state
/// said of each, and two true files cannot disagree on it.
pub fn check_previous(from: &Report, previous: &Report) -> Result<(), VerifyError> {
    let fail = |detail: String| Err(VerifyError::new(Check::BundlePointer, detail));
    let from_id = &from.attestation.attestation_id;
    let previous_id = &previous.attestation.attestation_id;
    let (from_origin, from_version) = line_of(from);
    let (previous_origin, previous_version) = line_of(previous);
    if from_origin != previous_origin {
        return fail(format!(
            "{from_id} is a version of object {from_origin}, its previous version \
             {previous_id} is of object {previous_origin}"
        ));
    }
    if previous_version.checked_add(1) != Some(from_version) {
        return fail(format!(
            "{from_id} is version {from_version}, its previous version {previous_id} is \
             version {previous_version}"
        ));
    }
    if from.attestation.attester != previous.attestation.attester {
        return fail(format!(
            "{from_id} and its previous version {previous_id} are of different accounts"
        ));
    }
    // The file of the previous version may be older than the next version;
    // when it is not, it names its successor.
    let successor = previous
        .attestation
        .relations
        .as_ref()
        .and_then(|relations| relations.successor.as_ref());
    match successor {
        Some(successor) if successor != from_id => fail(format!(
            "the state of {previous_id} names {successor} as its next version, not {from_id}"
        )),
        None if previous.state_block.height >= from.block.height => fail(format!(
            "the state of {previous_id} at block {} names no next version, and {from_id} was \
             created in block {}",
            previous.state_block.height, from.block.height
        )),
        _ => Ok(()),
    }
}

impl BundleReport {
    /// The report as pretty-printed JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| String::from("{}"))
    }

    /// The report as plain text for a terminal: the first evidence in full,
    /// then one line for each of the others and for each pointer.
    pub fn render_text(&self) -> String {
        use std::fmt::Write as _;
        let mut out = self.evidence.render_text();
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "bundle:         {} evidence file(s) beside this one, each verified",
            self.linked.len()
        );
        for report in &self.linked {
            let a = &report.attestation;
            let (origin, version) = line_of(report);
            let _ = writeln!(
                out,
                "                {} ({}, block {}, object {} version {})",
                a.attestation_id, a.status, report.block.height, origin, version
            );
        }
        if !self.pointers.is_empty() {
            let _ = writeln!(out, "pointers:");
        }
        for pointer in &self.pointers {
            let name = match (pointer.kind, pointer.relation_name, pointer.relation) {
                (POINTER_PREVIOUS, _, _) => POINTER_PREVIOUS.to_string(),
                (_, Some(name), _) => name.to_string(),
                (_, None, Some(relation)) => format!("relation {relation}"),
                (_, None, None) => POINTER_LINK.to_string(),
            };
            let _ = writeln!(
                out,
                "                {} {} -> {}: {}",
                pointer.from,
                name,
                pointer.target,
                if pointer.followed {
                    "followed, verified"
                } else {
                    "NOT FOLLOWED (its evidence is not in this file)"
                }
            );
        }
        if self.pointers_not_followed > 0 {
            let _ = writeln!(
                out,
                "note: {} pointer(s) were not followed. This file proves that the attestation \
                 names them, not what they are.",
                self.pointers_not_followed
            );
        }
        out
    }
}
