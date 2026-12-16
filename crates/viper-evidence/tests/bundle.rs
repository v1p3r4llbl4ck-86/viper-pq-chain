// SPDX-License-Identifier: Apache-2.0
//! A bundle made on `viper-testnet-7` after rules version 9 came into force
//! (block 22 400): an attestation with two links, the second version of an
//! object it derives from, and the first version of that object.
//!
//! ```text
//! f888ed12… ──derived_from──► c79425c2… (version 2) ──previous──► c27271d8… (version 1)
//!     └────────about──────────────────────────────────────────────────┘
//! ```
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use viper_evidence::bundle::{check_previous, POINTER_LINK, POINTER_PREVIOUS};
use viper_evidence::{
    is_bundle, parse_bundle, verify, verify_bundle, Check, DocumentCheck, DocumentHasher,
    EvidenceBundle, VerifyOptions, BUNDLE_FORMAT,
};

const BUNDLE: &[u8] = include_bytes!("fixtures/testnet7-links.bundle.json");
const DOCUMENT: &[u8] = include_bytes!("fixtures/testnet7-links-document.txt");

const RESULT: &str = "f888ed12dbfaf15cad27eb2c8b8348bd3d51aa07880241bf327ee471670d6c91";
const SECOND: &str = "c79425c2328233e6141eebf79841aec8c5cc6ffffd3e23de39637c1207c410de";
const FIRST: &str = "c27271d847fe249875f4af1789bf8521b9c66c49abbd3877add3fb1a21f619ee";

fn bundle() -> EvidenceBundle {
    parse_bundle(BUNDLE).expect("the fixture is a bundle")
}

fn with_document(bytes: &[u8]) -> VerifyOptions {
    let mut hasher = DocumentHasher::new();
    hasher.update(bytes);
    VerifyOptions {
        document: Some(DocumentCheck::Hashed(hasher.finish())),
        ..VerifyOptions::default()
    }
}

#[test]
fn result_model_and_data_verify_from_one_file() {
    assert!(is_bundle(BUNDLE));
    let report = verify_bundle(&bundle(), &with_document(DOCUMENT)).expect("verifies");
    assert_eq!(report.format, BUNDLE_FORMAT);
    assert!(report.verified);
    assert!(report.evidence.document_matched);
    assert_eq!(report.evidence.attestation.attestation_id, RESULT);
    assert_eq!(report.linked.len(), 2);
    assert!(report
        .linked
        .iter()
        .all(|r| r.verified && !r.document_matched));

    let seen: Vec<(&str, &str, Option<&str>, &str, bool)> = report
        .pointers
        .iter()
        .map(|p| {
            (
                p.from.as_str(),
                p.kind,
                p.relation_name,
                p.target.as_str(),
                p.followed,
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            (RESULT, POINTER_LINK, Some("derived_from"), SECOND, true),
            (RESULT, POINTER_LINK, Some("about"), FIRST, true),
            (SECOND, POINTER_PREVIOUS, None, FIRST, true),
        ]
    );
    assert_eq!(report.pointers_not_followed, 0);

    let text = report.render_text();
    assert!(text.starts_with("VERIFIED"));
    assert!(text.contains("2 evidence file(s) beside this one"));
    assert!(text.contains(&format!("{SECOND} previous -> {FIRST}: followed, verified")));
    assert!(!text.contains("NOT FOLLOWED"));

    let json: serde_json::Value = serde_json::from_str(&report.to_json()).expect("json");
    assert_eq!(json["verified"], true);
    assert_eq!(json["evidence"]["attestation"]["attestation_id"], RESULT);
    assert_eq!(json["pointers"][2]["kind"], "previous");
}

#[test]
fn a_pointer_whose_evidence_is_missing_is_reported_not_failed() {
    let mut partial = bundle();
    partial.linked.truncate(1);
    let report = verify_bundle(&partial, &VerifyOptions::default()).expect("verifies");
    assert!(report.verified);
    assert_eq!(report.pointers.len(), 3);
    assert_eq!(report.pointers_not_followed, 2);
    let missing: Vec<(&str, &str)> = report
        .pointers
        .iter()
        .filter(|p| !p.followed)
        .map(|p| (p.from.as_str(), p.target.as_str()))
        .collect();
    assert_eq!(missing, [(RESULT, FIRST), (SECOND, FIRST)]);
    let text = report.render_text();
    assert!(text.contains("NOT FOLLOWED"));
    assert!(text.contains("2 pointer(s) were not followed"));

    // With nothing beside it the bundle says what the plain file says.
    partial.linked.clear();
    let alone = verify_bundle(&partial, &VerifyOptions::default()).expect("verifies");
    assert_eq!(alone.pointers_not_followed, 2);
    assert_eq!(
        alone.evidence,
        verify(&partial.evidence, &VerifyOptions::default()).expect("verifies")
    );
}

#[test]
fn a_plain_evidence_file_is_not_a_bundle() {
    let plain = serde_json::to_vec(&bundle().evidence).expect("json");
    assert!(!is_bundle(&plain));
    assert!(!is_bundle(b"not json"));
    assert_eq!(
        parse_bundle(&plain).expect_err("not a bundle").check,
        Check::BundleFormat
    );
    let mut renamed = bundle();
    renamed.format = "viper-evidence-bundle-v2".to_string();
    assert_eq!(
        verify_bundle(&renamed, &VerifyOptions::default())
            .expect_err("another format")
            .check,
        Check::BundleFormat
    );
}

#[test]
fn an_altered_linked_evidence_fails_the_bundle() {
    let mut altered: serde_json::Value = serde_json::from_slice(BUNDLE).expect("json");
    let signature = altered["linked"][1]["inclusion"]["block"]["commit_signatures"][0]["signature"]
        .as_str()
        .expect("a commit signature")
        .to_string();
    let flipped = format!(
        "{}{}",
        if signature.starts_with('0') { "1" } else { "0" },
        &signature[1..]
    );
    altered["linked"][1]["inclusion"]["block"]["commit_signatures"][0]["signature"] =
        serde_json::Value::String(flipped);
    let altered: EvidenceBundle = serde_json::from_value(altered).expect("still a bundle");
    let error = verify_bundle(&altered, &VerifyOptions::default()).expect_err("must fail");
    assert_eq!(error.check, Check::BundleMember);
    assert!(error.detail.contains("linked evidence 1"));
    assert!(error.detail.contains(FIRST));
}

#[test]
fn another_document_fails_on_the_first_evidence() {
    let error =
        verify_bundle(&bundle(), &with_document(b"another document")).expect_err("must fail");
    assert_eq!(error.check, Check::DocumentFingerprint);
}

#[test]
fn evidence_nobody_points_at_and_evidence_given_twice_are_refused() {
    // The first version points at nothing: the result beside it is a stray.
    let whole = bundle();
    let stray = EvidenceBundle::new(whole.linked[1].clone(), vec![whole.evidence.clone()]);
    let error = verify_bundle(&stray, &VerifyOptions::default()).expect_err("must fail");
    assert_eq!(error.check, Check::BundlePointer);
    assert!(error.detail.contains("not pointed at"));

    let mut twice = bundle();
    twice.linked.push(twice.linked[0].clone());
    let error = verify_bundle(&twice, &VerifyOptions::default()).expect_err("must fail");
    assert_eq!(error.check, Check::BundleFormat);
    assert!(error.detail.contains("twice"));

    let mut itself = bundle();
    itself.linked.push(itself.evidence.clone());
    let error = verify_bundle(&itself, &VerifyOptions::default()).expect_err("must fail");
    assert_eq!(error.check, Check::BundleFormat);
}

#[test]
fn a_previous_version_must_be_the_one_before_in_the_same_line() {
    let whole = bundle();
    let options = VerifyOptions::default();
    let second = verify(&whole.linked[0], &options).expect("verifies");
    let first = verify(&whole.linked[1], &options).expect("verifies");
    let result = verify(&whole.evidence, &options).expect("verifies");
    check_previous(&second, &first).expect("the real pair holds");

    // Another object.
    let error = check_previous(&second, &result).expect_err("another line");
    assert_eq!(error.check, Check::BundlePointer);

    // The right object, the wrong distance.
    let mut third = second.clone();
    third
        .attestation
        .relations
        .as_mut()
        .expect("relations")
        .version = 3;
    let error = check_previous(&third, &first).expect_err("version 3 after version 1");
    assert!(error.detail.contains("version 3"));

    // Another account.
    let mut other = first.clone();
    other.attestation.attester = result.attestation.subject.clone() + "00";
    assert!(check_previous(&second, &other).is_err());

    // The state of the previous version names another successor.
    let mut forked = first.clone();
    forked
        .attestation
        .relations
        .as_mut()
        .expect("relations")
        .successor = Some(RESULT.to_string());
    let error = check_previous(&second, &forked).expect_err("another successor");
    assert!(error.detail.contains("next version"));

    // A state at or after the next version that names no successor.
    let mut silent = first.clone();
    silent.attestation.relations = None;
    let error = check_previous(&second, &silent).expect_err("no successor");
    assert!(error.detail.contains("names no next version"));
    // An older state cannot know the next version: that is not a failure.
    silent.state_block.height = second.block.height - 1;
    check_previous(&second, &silent).expect("an older file of the previous version");
}
