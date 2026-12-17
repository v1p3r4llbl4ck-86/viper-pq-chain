// SPDX-License-Identifier: Apache-2.0
//! The proof that `pqcd` v0.26.1 is a registered release (TASK-270): the
//! release publisher of `viper-testnet-7` attested the folder
//! `pqcd-release-v0.26.1` as an object at block 24 901, and the file below
//! carries the object proof of `linux-x86_64/pqcd` inside. It is
//! `release-proofs/v0.26.1/pqcd.proof.json`, byte for byte.
//!
//! The binary itself (54 MB) is not a fixture: it is given by its imprint.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use viper_evidence::release::{release_binary_name, release_tag};
use viper_evidence::{
    check_live, judge_release, parse_evidence, release_publishers, verify, verify_release,
    verify_release_with, DocumentCheck, LiveAttestation, ReleaseReport, VerifyOptions,
};

const PROOF: &[u8] = include_bytes!("fixtures/testnet7-release-v0.26.1-pqcd.proof.json");

const ATTESTATION: &str = "36c35e34a5c6056ed6cd260c0228ca31506a986add42d6b5928808393b39c7b2";
const PUBLISHER: &str = "fbad2aa440a691a512daa046bed2cde544be453fb1b82490cdde7fda3e9e80d3";
const CONTENT_HASH: &str = "48ca536c4287732cb1fe6cc68754d87e74243b1a32ea6c4771c92c849ada6bdc";
/// The imprint of the published `pqcd` v0.26.1 Linux binary (a blob).
const PQCD_IMPRINT: &str = "3c7993269475ca5515f9b1a86de280328127bbad88797079072c845d6502b7572711abc6926359a4e06b4ae67151dc95";

fn binary(imprint_hex: &str) -> DocumentCheck {
    DocumentCheck::Fingerprint(hex::decode(imprint_hex).unwrap())
}

fn other_imprint() -> String {
    let mut bytes = hex::decode(PQCD_IMPRINT).unwrap();
    bytes[0] ^= 1;
    hex::encode(bytes)
}

/// The verified report of the fixture, compared with the real binary.
fn report() -> viper_evidence::Report {
    let evidence = parse_evidence(PROOF).unwrap();
    verify(
        &evidence,
        &VerifyOptions {
            document: Some(binary(PQCD_IMPRINT)),
            ..VerifyOptions::default()
        },
    )
    .unwrap()
}

fn live() -> LiveAttestation {
    LiveAttestation {
        attestation_id: ATTESTATION.into(),
        issuer: PUBLISHER.into(),
        issued_at_height: 24_901,
        payload_hash: CONTENT_HASH.into(),
        revoked_at_height: None,
        successor: None,
    }
}

#[test]
fn the_published_binary_is_a_registered_release() {
    let release = verify_release(PROOF, binary(PQCD_IMPRINT), None);
    assert!(release.verified, "{release:?}");
    assert_eq!(release.reason, None);
    assert_eq!(release.chain_id.as_deref(), Some("viper-testnet-7"));
    assert_eq!(release.attestation_id.as_deref(), Some(ATTESTATION));
    assert_eq!(release.block_height, Some(24_901));
    assert_eq!(release.publisher.as_deref(), Some(PUBLISHER));
    assert_eq!(release.part.as_deref(), Some("linux-x86_64/pqcd"));
    assert_eq!(release.part_imprint.as_deref(), Some(PQCD_IMPRINT));
    assert_eq!(release.status.as_deref(), Some("active"));
    assert!(release
        .render_text()
        .starts_with("result:           VERIFIED\n"));
}

#[test]
fn another_binary_is_not() {
    let release = verify_release(PROOF, binary(&other_imprint()), None);
    assert!(!release.verified);
    let reason = release.reason.unwrap();
    assert!(reason.contains("does not verify"), "{reason}");
    assert!(reason.contains("imprint"), "{reason}");
    // A file on disk goes the same way: a binary of one byte is not pqcd.
    let path = std::env::temp_dir().join(format!("viper-release-{}", std::process::id()));
    std::fs::write(&path, b"x").unwrap();
    let release = verify_release(PROOF, DocumentCheck::File(path.clone()), None);
    std::fs::remove_file(&path).unwrap();
    assert!(!release.verified);
}

#[test]
fn an_attester_that_is_not_a_publisher_does_not_register() {
    assert_eq!(release_publishers("viper-testnet-7"), &[PUBLISHER]);
    let release = verify_release_with(PROOF, binary(PQCD_IMPRINT), None, |_| {
        &["0000000000000000000000000000000000000000000000000000000000000001"]
    });
    assert!(!release.verified);
    assert!(
        release
            .reason
            .as_deref()
            .unwrap()
            .contains("is not a release publisher of viper-testnet-7"),
        "{release:?}"
    );
    // The attestation is still shown: the reader sees who attested.
    assert_eq!(release.publisher.as_deref(), Some(PUBLISHER));
}

#[test]
fn a_network_with_no_publisher_registers_nothing() {
    assert!(release_publishers("viper-mainnet-1").is_empty());
    let release = verify_release_with(PROOF, binary(PQCD_IMPRINT), None, |_| &[]);
    assert!(!release.verified);
    assert!(release
        .reason
        .unwrap()
        .contains("knows no release publisher for the network \"viper-testnet-7\""));

    // A network this build does not know, and no genesis: not identified.
    let mut report = report();
    report.network.chain_id = "viper-elsewhere-1".into();
    report.network.known_network = false;
    report.verified = false;
    let release = judge_release(&report, release_publishers("viper-elsewhere-1"));
    assert!(!release.verified);
    assert!(release.reason.unwrap().contains("not one this build knows"));
}

#[test]
fn an_attestation_that_is_not_active_does_not_register() {
    let good = report();
    assert!(judge_release(&good, &[PUBLISHER]).verified);

    let mut revoked = good.clone();
    revoked.attestation.status = "revoked";
    let release = judge_release(&revoked, &[PUBLISHER]);
    assert!(!release.verified);
    assert!(release.reason.unwrap().contains("is revoked as of block"));

    let mut expired = good.clone();
    expired.attestation.expired_at_state_block = true;
    assert!(!judge_release(&expired, &[PUBLISHER]).verified);

    let mut superseded = good.clone();
    superseded.attestation.relations = Some(viper_evidence::report::RelationsReport {
        origin: ATTESTATION.into(),
        version: 1,
        previous: None,
        successor: Some("ab".repeat(32)),
        links: Vec::new(),
    });
    let release = judge_release(&superseded, &[PUBLISHER]);
    assert!(!release.verified);
    assert!(release.reason.unwrap().contains("superseded"));

    // Not compared with a binary: nothing is registered.
    let mut unmatched = good;
    unmatched.document_matched = false;
    assert!(!judge_release(&unmatched, &[PUBLISHER]).verified);
}

#[test]
fn the_node_can_only_take_a_registration_away() {
    let release = verify_release(PROOF, binary(PQCD_IMPRINT), None);
    let checked = check_live(release.clone(), &live());
    assert!(checked.verified);
    assert_eq!(checked.live_status.as_deref(), Some("active"));

    let mut revoked = live();
    revoked.revoked_at_height = Some(25_000);
    let checked = check_live(release.clone(), &revoked);
    assert!(!checked.verified);
    assert!(checked.reason.unwrap().contains("revoked at block 25000"));

    let mut superseded = live();
    superseded.successor = Some("cd".repeat(32));
    assert!(!check_live(release.clone(), &superseded).verified);

    let mut other = live();
    other.payload_hash = "00".repeat(32);
    assert!(!check_live(release.clone(), &other).verified);
    let mut other = live();
    other.issued_at_height = 1;
    assert!(!check_live(release, &other).verified);

    // A refused release stays refused, whatever the node says.
    let refused = ReleaseReport::default().refuse("no");
    assert!(!check_live(refused, &live()).verified);
}

#[test]
fn a_file_that_is_not_the_proof_of_a_binary_is_refused() {
    // No object proof inside.
    let mut evidence = parse_evidence(PROOF).unwrap();
    evidence.object_proof = None;
    let json = serde_json::to_vec(&evidence).unwrap();
    let release = verify_release(&json, binary(PQCD_IMPRINT), None);
    assert!(!release.verified);
    assert!(release.reason.unwrap().contains("no object proof"));

    let release = verify_release(b"{}", binary(PQCD_IMPRINT), None);
    assert!(!release.verified);
    assert!(release.reason.unwrap().contains("not an evidence file"));
}

#[test]
fn names_and_tags() {
    assert_eq!(release_binary_name("pqcd"), "pqcd");
    assert_eq!(release_binary_name("pqcd.exe"), "pqcd");
    assert_eq!(release_binary_name("pqcd-flipped"), "pqcd");
    assert_eq!(
        release_binary_name("viper-archival-sidecar"),
        "viper-archival-sidecar"
    );
    assert_eq!(release_tag("0.26.1"), "v0.26.1");
    assert_eq!(release_tag("v0.26.1"), "v0.26.1");
}
