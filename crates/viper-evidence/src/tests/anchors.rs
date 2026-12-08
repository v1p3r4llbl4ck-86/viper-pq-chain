// SPDX-License-Identifier: Apache-2.0
//! Evidence with external anchors: the default evidence of the parent
//! module, whose block 5 is put in an anchored window of blocks 3 to 9.
//!
//! The time-stamps are real CMS tokens from the toy authority of
//! `pqc-tsa`; the OpenTimestamps proofs are built here with the serializer
//! (a proof that ends in a real Bitcoin block is tested in `crate::ots`,
//! against a published one: proof of work cannot be made up in a test).

use pqc_tsa::testing::TestTsa;
use sha2::{Digest, Sha256};

use super::*;
use crate::anchor;
use crate::ots::{bitcoin_hex, Attestation, BitcoinHeader, DetachedProof, Op, Timestamp};
use crate::report::Check;

const FIRST: u64 = 3;
const LAST: u64 = 9;
/// Ten minutes after the time block 5 states (2026-12-08T00:00:30Z).
const GEN_TIME: u64 = 1_796_688_630;
const TSA_URL: &str = "https://tsa.test/tsr";
const CALENDAR: &str = "https://calendar.test";
/// Header of Bitcoin block 358391: real, and of no proof made here.
const HEADER_358391: &str = "02000000b96394585a281b7e5f438fd1c9ed492645a1fd61cb3802040000000000000000007ee445d23ad061af4a36b809501fab1ac4f2d7e7a739817dd0cbb7ec661b8a1e376755f58616186272def6";

fn tsa() -> TestTsa {
    TestTsa::new(&[7u8; 32], "Viper test TSA").unwrap()
}

fn other_tsa() -> TestTsa {
    TestTsa::new(&[9u8; 32], "Another TSA").unwrap()
}

/// Block hashes of the window: the real one at the block of the
/// transaction, made-up ones around it.
fn window_hashes(evidence: &Evidence) -> Vec<[u8; 32]> {
    (FIRST..=LAST)
        .map(|height| {
            if height == INCLUSION_HEIGHT {
                hashing::block_hash(&evidence.inclusion.block)
            } else {
                Sha256::digest(format!("neighbour block {height}")).into()
            }
        })
        .collect()
}

fn window_digest(evidence: &Evidence) -> [u8; 32] {
    let root = anchor::window_root(FIRST, &window_hashes(evidence)).unwrap();
    anchor::window_digest(&test_fork_digest(), FIRST, LAST, &root)
}

/// A proof the way a calendar leaves it: a nonce, a hash, a promise.
fn pending_proof(digest: &[u8; 32]) -> Vec<u8> {
    let mut timestamp = Timestamp::new(digest.to_vec());
    let appended = Op::Append(vec![0xaa; 16]);
    let mut second = Timestamp::new(appended.apply(digest));
    let mut third = Timestamp::new(Op::Sha256.apply(&second.msg));
    third.attestations.push(Attestation::Pending {
        uri: CALENDAR.to_string(),
    });
    second.ops.push((Op::Sha256, third));
    timestamp.ops.push((appended, second));
    DetachedProof {
        digest: *digest,
        timestamp,
    }
    .serialize()
    .unwrap()
}

/// A proof that ends in a Bitcoin attestation, and the Merkle root it
/// replays to.
fn complete_proof(digest: &[u8; 32], height: u64) -> (Vec<u8>, [u8; 32]) {
    let mut timestamp = Timestamp::new(digest.to_vec());
    let prepended = Op::Prepend(b"transaction bytes before".to_vec());
    let mut second = Timestamp::new(prepended.apply(digest));
    let mut third = Timestamp::new(Op::Sha256.apply(&second.msg));
    let mut fourth = Timestamp::new(Op::Sha256.apply(&third.msg));
    let root: [u8; 32] = fourth.msg.clone().try_into().unwrap();
    fourth.attestations.push(Attestation::Bitcoin { height });
    third.ops.push((Op::Sha256, fourth));
    second.ops.push((Op::Sha256, third));
    timestamp.ops.push((prepended, second));
    let file = DetachedProof {
        digest: *digest,
        timestamp,
    }
    .serialize()
    .unwrap();
    (file, root)
}

fn anchored(ots: Vec<Vec<u8>>, tokens: Vec<Vec<u8>>) -> Evidence {
    let mut evidence = good();
    let path = anchor::merkle_path(FIRST, &window_hashes(&evidence), INCLUSION_HEIGHT).unwrap();
    evidence.anchors = Some(ExternalAnchors {
        first_height: FIRST,
        last_height: LAST,
        path: path.iter().map(HexBytes::from).collect(),
        ots: ots
            .into_iter()
            .map(|proof| OtsAnchor {
                calendar: CALENDAR.to_string(),
                proof: proof.into(),
            })
            .collect(),
        tsa: tokens
            .into_iter()
            .map(|token| TsaAnchor {
                url: TSA_URL.to_string(),
                token: token.into(),
            })
            .collect(),
    });
    evidence
}

/// One pending proof and one time-stamp: what a node hands out minutes
/// after the window closes.
fn fresh() -> Evidence {
    let digest = window_digest(&good());
    anchored(
        vec![pending_proof(&digest)],
        vec![tsa().stamp(&digest, GEN_TIME)],
    )
}

fn anchors_mut(evidence: &mut Evidence) -> &mut ExternalAnchors {
    evidence.anchors.as_mut().unwrap()
}

fn failure(evidence: &Evidence, options: &VerifyOptions) -> (Check, String) {
    let error = verify(evidence, options).expect_err("verification must fail");
    (error.check, error.detail)
}

fn status_of(report: &crate::Report, check: Check) -> CheckStatus {
    report
        .checks
        .iter()
        .find(|c| c.check == check.name())
        .unwrap()
        .status
}

#[test]
fn a_file_without_anchors_says_so() {
    let report = verify(&good(), &options()).unwrap();
    assert!(report.anchors.is_none());
    let text = report.render_text();
    assert!(text.contains("external anchors:"));
    assert!(text.contains("none in this file"));
    assert!(report.trust_limits[1].contains("carries no external anchor"));
    // And it serializes without the field: a 0.11.0 file, byte for byte.
    let json = serde_json::to_value(good()).unwrap();
    assert!(json.get("anchors").is_none());
}

#[test]
fn time_stamp_and_pending_proof() {
    let evidence = fresh();
    let report = verify(&evidence, &options()).unwrap();
    let anchors = report.anchors.as_ref().unwrap();
    assert_eq!((anchors.first_height, anchors.last_height), (FIRST, LAST));
    assert_eq!(anchors.digest, hex::encode(window_digest(&evidence)));

    assert_eq!(anchors.tsa.len(), 1);
    let stamp = &anchors.tsa[0];
    assert!(stamp.signature_valid);
    assert_eq!(stamp.signer_subject, "CN=Viper test TSA");
    assert_eq!(stamp.gen_time, "2026-12-08T00:10:30Z");
    assert_eq!(stamp.gen_time_unix, GEN_TIME);
    assert_eq!(stamp.signature_algorithm, "ECDSA P-256 with SHA-256");
    assert_eq!(
        stamp.signer_cert_sha256,
        hex::encode(Sha256::digest(tsa().certificate_der()))
    );
    assert!(stamp.trusted_by.is_none());

    assert_eq!(anchors.ots.len(), 1);
    assert_eq!(anchors.ots[0].status, "pending");
    assert_eq!(anchors.ots[0].pending, vec![CALENDAR.to_string()]);
    assert!(anchors.ots[0].bitcoin.is_empty());

    // The earliest time is the time-stamp: the pending proof gives none.
    assert_eq!(anchors.existed_before_unix, Some(GEN_TIME));
    assert!(anchors
        .existed_before_source
        .as_ref()
        .unwrap()
        .contains("Viper test TSA"));

    for check in [Check::AnchorsWindow, Check::AnchorsOts, Check::AnchorsTsa] {
        assert_eq!(status_of(&report, check), CheckStatus::Passed, "{check}");
    }
    for check in [Check::AnchorsBitcoinHeader, Check::AnchorsTsaTrust] {
        assert_eq!(status_of(&report, check), CheckStatus::Skipped, "{check}");
    }

    let text = report.render_text();
    assert!(text.contains("PENDING, proves nothing until Bitcoin confirms it"));
    assert!(text.contains("block 5 existed before 2026-12-08T00:10:30Z"));
    assert!(text.contains("10 min after its own block time"));
    assert!(text.contains("NOT checked: no trusted certificate given"));
    let limit = &report.trust_limits[1];
    assert!(
        limit.contains("existed before 2026-12-08T00:10:30Z"),
        "{limit}"
    );
    assert!(
        limit.contains("trust you put in the certificate"),
        "{limit}"
    );
    assert!(!limit.contains("carries no external anchor"));

    let json: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
    assert_eq!(json["anchors"]["tsa"][0]["gen_time_unix"], GEN_TIME);
    assert_eq!(json["anchors"]["ots"][0]["status"], "pending");
}

#[test]
fn anchored_evidence_survives_a_json_round_trip() {
    let evidence = fresh();
    let json = serde_json::to_vec(&evidence).unwrap();
    let back = crate::parse_evidence(&json).unwrap();
    assert_eq!(back, evidence);
    verify(&back, &options()).unwrap();
}

#[test]
fn complete_proof_names_the_bitcoin_block_to_check() {
    let digest = window_digest(&good());
    let (proof, root) = complete_proof(&digest, 900_123);
    let evidence = anchored(vec![proof], Vec::new());
    let report = verify(&evidence, &options()).unwrap();
    let anchors = report.anchors.as_ref().unwrap();
    assert_eq!(anchors.ots[0].status, "complete");
    let bitcoin = &anchors.ots[0].bitcoin[0];
    assert_eq!(bitcoin.height, 900_123);
    assert_eq!(bitcoin.merkle_root, bitcoin_hex(&root));
    assert!(!bitcoin.header_checked);
    // No header was given: the proof names a block, it gives no time.
    assert_eq!(anchors.existed_before_unix, None);
    assert!(report
        .warnings
        .iter()
        .any(|w| w.contains("give no time yet")));
    assert!(report.trust_limits[1].contains("--bitcoin-header"));
    assert_eq!(status_of(&report, Check::AnchorsTsa), CheckStatus::Skipped);
    let text = report.render_text();
    assert!(text.contains("COMPLETE"));
    assert!(text.contains("Bitcoin block 900123"));
    assert!(text.contains(&bitcoin_hex(&root)));
}

#[test]
fn a_header_of_another_block_is_refused() {
    let digest = window_digest(&good());
    let (proof, root) = complete_proof(&digest, 358_391);
    let evidence = anchored(vec![proof], Vec::new());
    let with_header = VerifyOptions {
        bitcoin_headers: vec![BitcoinHeader::from_hex(HEADER_358391).unwrap()],
        ..VerifyOptions::default()
    };
    let (check, detail) = failure(&evidence, &with_header);
    assert_eq!(check, Check::AnchorsBitcoinHeader);
    assert!(detail.contains(&bitcoin_hex(&root)), "{detail}");
    assert!(detail.contains("8a1b66ecb7cbd07d"), "{detail}");

    // Against a pending proof, and against a file with no anchors.
    let (check, detail) = failure(&fresh(), &with_header);
    assert_eq!(check, Check::AnchorsBitcoinHeader);
    assert!(detail.contains("still pending"), "{detail}");
    let (check, detail) = failure(&good(), &with_header);
    assert_eq!(check, Check::AnchorsBitcoinHeader);
    assert!(detail.contains("no external anchor"), "{detail}");
}

#[test]
fn a_trusted_certificate_settles_the_authority() {
    let evidence = fresh();
    let trusting = |cert: &[u8]| VerifyOptions {
        tsa_trusted_certs: vec![cert.to_vec()],
        ..VerifyOptions::default()
    };
    let report = verify(&evidence, &trusting(tsa().certificate_der())).unwrap();
    let anchors = report.anchors.as_ref().unwrap();
    assert!(anchors.tsa[0]
        .trusted_by
        .as_ref()
        .unwrap()
        .contains("CN=Viper test TSA"));
    assert_eq!(
        status_of(&report, Check::AnchorsTsaTrust),
        CheckStatus::Passed
    );
    assert!(report
        .render_text()
        .contains("leads to the trusted certificate CN=Viper test TSA"));

    // Another authority's certificate: nothing in the file leads to it.
    let (check, detail) = failure(&evidence, &trusting(other_tsa().certificate_der()));
    assert_eq!(check, Check::AnchorsTsaTrust);
    assert!(
        detail.contains("no time-stamp leads to a trusted certificate"),
        "{detail}"
    );

    // Trust asked of a file that has no time-stamp, or no anchors at all.
    let digest = window_digest(&good());
    let only_ots = anchored(vec![pending_proof(&digest)], Vec::new());
    assert_eq!(
        failure(&only_ots, &trusting(tsa().certificate_der())).0,
        Check::AnchorsTsaTrust
    );
    assert_eq!(
        failure(&good(), &trusting(tsa().certificate_der())).0,
        Check::AnchorsTsaTrust
    );
}

#[test]
fn only_trusted_time_stamps_count_when_trust_is_asked() {
    let digest = window_digest(&good());
    // The other authority stamped earlier; only ours is trusted.
    let evidence = anchored(
        Vec::new(),
        vec![
            other_tsa().stamp(&digest, GEN_TIME - 300),
            tsa().stamp(&digest, GEN_TIME),
        ],
    );
    let plain = verify(&evidence, &options()).unwrap();
    assert_eq!(
        plain.anchors.as_ref().unwrap().existed_before_unix,
        Some(GEN_TIME - 300)
    );
    let trusting = VerifyOptions {
        tsa_trusted_certs: vec![tsa().certificate_der().to_vec()],
        ..VerifyOptions::default()
    };
    let report = verify(&evidence, &trusting).unwrap();
    let anchors = report.anchors.as_ref().unwrap();
    assert_eq!(anchors.existed_before_unix, Some(GEN_TIME));
    assert!(anchors.tsa[0].trusted_by.is_none());
    assert!(anchors.tsa[1].trusted_by.is_some());
    assert!(report
        .warnings
        .iter()
        .any(|w| w.contains("not under a trusted certificate")));
}

#[test]
fn an_anchor_older_than_the_block_time_is_called_out() {
    let digest = window_digest(&good());
    let evidence = anchored(Vec::new(), vec![tsa().stamp(&digest, GEN_TIME - 3_600)]);
    let report = verify(&evidence, &options()).unwrap();
    assert!(report
        .warnings
        .iter()
        .any(|w| w.contains("BEFORE the time the block states")));
    assert!(report.render_text().contains("BEFORE its own block time"));
}

#[test]
fn a_changed_window_fails_with_the_reason() {
    // A sibling hash of the path: the block no longer leads to the digest
    // the proofs are about.
    let mut evidence = fresh();
    flip(&mut anchors_mut(&mut evidence).path[0]);
    let (check, detail) = failure(&evidence, &options());
    assert_eq!(check, Check::AnchorsOts);
    assert!(detail.contains("the digest of the window is"), "{detail}");

    // The same with only a time-stamp: the token stamps something else.
    let digest = window_digest(&good());
    let mut evidence = anchored(Vec::new(), vec![tsa().stamp(&digest, GEN_TIME)]);
    flip(&mut anchors_mut(&mut evidence).path[1]);
    let (check, detail) = failure(&evidence, &options());
    assert_eq!(check, Check::AnchorsTsa);
    assert!(detail.contains("stamps something else"), "{detail}");

    // Bounds moved by one: another leaf position, or another digest.
    for (first, last) in [(FIRST - 1, LAST), (FIRST, LAST + 1), (FIRST + 1, LAST)] {
        let mut evidence = fresh();
        anchors_mut(&mut evidence).first_height = first;
        anchors_mut(&mut evidence).last_height = last;
        let (check, _) = failure(&evidence, &options());
        assert!(
            matches!(check, Check::AnchorsWindow | Check::AnchorsOts),
            "{first}..={last}: {check}"
        );
    }

    // A window that does not hold the block.
    let mut evidence = fresh();
    anchors_mut(&mut evidence).first_height = INCLUSION_HEIGHT + 1;
    let (check, detail) = failure(&evidence, &options());
    assert_eq!(check, Check::AnchorsWindow);
    assert!(detail.contains("is not in the window"), "{detail}");

    // A path too short, a hash of the wrong size, nothing to anchor with.
    let mut evidence = fresh();
    anchors_mut(&mut evidence).path.pop();
    let (check, detail) = failure(&evidence, &options());
    assert_eq!(check, Check::AnchorsWindow);
    assert!(detail.contains("needs 3"), "{detail}");
    let mut evidence = fresh();
    anchors_mut(&mut evidence).path[0].0.pop();
    assert_eq!(failure(&evidence, &options()).0, Check::AnchorsWindow);
    let evidence = anchored(Vec::new(), Vec::new());
    assert_eq!(failure(&evidence, &options()).0, Check::AnchorsWindow);
}

#[test]
fn a_changed_proof_fails_or_proves_something_else() {
    // The digest inside the proof file.
    let mut evidence = fresh();
    let at = crate::ots::HEADER_MAGIC.len() + 2;
    anchors_mut(&mut evidence).ots[0].proof.0[at] ^= 1;
    let (check, detail) = failure(&evidence, &options());
    assert_eq!(check, Check::AnchorsOts);
    assert!(detail.contains("it is a proof of"), "{detail}");

    // Cut short.
    let mut evidence = fresh();
    anchors_mut(&mut evidence).ots[0].proof.0.pop();
    let (check, detail) = failure(&evidence, &options());
    assert_eq!(check, Check::AnchorsOts);
    assert!(detail.contains("ends early"), "{detail}");

    // Not a proof file.
    let mut evidence = fresh();
    anchors_mut(&mut evidence).ots[0].proof.0[0] = 1;
    let (check, detail) = failure(&evidence, &options());
    assert_eq!(check, Check::AnchorsOts);
    assert!(detail.contains("wrong header"), "{detail}");

    // One byte of an operation: still a well-formed proof of the digest,
    // of another Merkle root. Nothing offline can tell; the block header
    // can, which is why a proof counts only once the block is checked.
    let digest = window_digest(&good());
    let (proof, root) = complete_proof(&digest, 900_123);
    let mut evidence = anchored(vec![proof], Vec::new());
    let last = anchors_mut(&mut evidence).ots[0].proof.0.len() - 30;
    anchors_mut(&mut evidence).ots[0].proof.0[last] ^= 1;
    let report = verify(&evidence, &options()).unwrap();
    let bitcoin = &report.anchors.as_ref().unwrap().ots[0].bitcoin[0];
    assert_ne!(bitcoin.merkle_root, bitcoin_hex(&root));
}

#[test]
fn a_changed_time_stamp_fails_with_the_reason() {
    let find = |haystack: &[u8], needle: &[u8]| {
        haystack
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap()
    };
    // The time in the token.
    let mut evidence = fresh();
    let token = &mut anchors_mut(&mut evidence).tsa[0].token.0;
    let at = find(token, b"20261208001030Z");
    token[at + 13] ^= 1;
    let (check, detail) = failure(&evidence, &options());
    assert_eq!(check, Check::AnchorsTsa);
    assert!(
        detail.contains("is not the digest of the TSTInfo"),
        "{detail}"
    );

    // The signature (the last bytes of the token).
    let mut evidence = fresh();
    let token = &mut anchors_mut(&mut evidence).tsa[0].token.0;
    let last = token.len() - 1;
    token[last] ^= 1;
    let (check, detail) = failure(&evidence, &options());
    assert_eq!(check, Check::AnchorsTsa);
    assert!(detail.contains("signature"), "{detail}");

    // A valid token of another digest.
    let evidence = anchored(Vec::new(), vec![tsa().stamp(&[1u8; 32], GEN_TIME)]);
    let (check, detail) = failure(&evidence, &options());
    assert_eq!(check, Check::AnchorsTsa);
    assert!(detail.contains("stamps something else"), "{detail}");

    // A refusal kept as if it were a token.
    let evidence = anchored(Vec::new(), vec![pqc_tsa::testing::rejection("busy")]);
    let (check, detail) = failure(&evidence, &options());
    assert_eq!(check, Check::AnchorsTsa);
    assert!(detail.contains("did not grant"), "{detail}");
}

#[test]
fn anchors_of_another_network_do_not_carry_over() {
    // The same window and block under another fork digest: another digest.
    let evidence = good();
    let root = anchor::window_root(FIRST, &window_hashes(&evidence)).unwrap();
    let elsewhere = anchor::window_digest(&[0, 0, 0, 0], FIRST, LAST, &root);
    let evidence = anchored(Vec::new(), vec![tsa().stamp(&elsewhere, GEN_TIME)]);
    assert_eq!(failure(&evidence, &options()).0, Check::AnchorsTsa);
}
