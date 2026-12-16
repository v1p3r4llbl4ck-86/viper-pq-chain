// SPDX-License-Identifier: Apache-2.0
//! The verdicts of the module on a real evidence file of `viper-testnet-7`
//! (attestation `fa3af184…`, block 16 614, rules version 7) and through the
//! C-style interface a page uses.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    unsafe_code
)]

use viper_evidence::DocumentHasher;
use viper_evidence_wasm::{ve_alloc, ve_doc_new, ve_doc_update, ve_free, ve_verify, verdict_json};

const EVIDENCE: &[u8] = include_bytes!("testnet7.evidence.json");
const DOCUMENT: &[u8] = include_bytes!("testnet7-document.txt");
/// A folder of three files anchored as one object (attestation `f3a0210b…`,
/// block 21 146, rules version 8), with the proof of one of its files.
const OBJECT_EVIDENCE: &[u8] = include_bytes!("testnet7-object.evidence.json");
const OBJECT_PART: &[u8] = include_bytes!("testnet7-object-part.txt");

fn hasher(bytes: &[u8]) -> DocumentHasher {
    let mut hasher = DocumentHasher::new();
    hasher.update(bytes);
    hasher
}

fn verdict(evidence: &[u8], document: Option<&[u8]>) -> serde_json::Value {
    serde_json::from_str(&verdict_json(evidence, document.map(hasher))).unwrap()
}

#[test]
fn the_sealed_document_is_recognised() {
    let v = verdict(EVIDENCE, Some(DOCUMENT));
    assert_eq!(v["ok"], true);
    assert_eq!(v["report"]["document_matched"], true);
    assert_eq!(v["report"]["network"]["chain_id"], "viper-testnet-7");
    assert_eq!(v["report"]["network"]["known_network"], true);
    assert_eq!(v["report"]["block"]["height"], 16_614);
    assert_eq!(v["report"]["block"]["rules_version"], 7);
}

#[test]
fn without_a_document_the_seal_is_verified_and_nothing_is_compared() {
    let v = verdict(EVIDENCE, None);
    assert_eq!(v["ok"], true);
    assert_eq!(v["report"]["document_matched"], false);
}

#[test]
fn a_file_of_an_anchored_folder_is_recognised() {
    let v = verdict(OBJECT_EVIDENCE, Some(OBJECT_PART));
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["report"]["document_matched"], true);
    assert_eq!(v["report"]["block"]["rules_version"], 8);
    assert_eq!(v["report"]["object"]["kind"], "tree");
    assert_eq!(v["report"]["object"]["part"], "allegati/b.txt");
}

#[test]
fn another_file_is_not_part_of_the_anchored_folder() {
    let v = verdict(OBJECT_EVIDENCE, Some(b"Annex B: other terms.\n"));
    assert_eq!(v["ok"], false);
    assert_eq!(v["check"], "document.fingerprint");
}

#[test]
fn an_altered_object_proof_fails() {
    let text = std::str::from_utf8(OBJECT_EVIDENCE).unwrap();
    let at = text.find("\"siblings\"").unwrap();
    let digit = at
        + text[at..]
            .find(|c: char| c.is_ascii_hexdigit() && c != 'b')
            .unwrap();
    let mut bytes = OBJECT_EVIDENCE.to_vec();
    bytes[digit] = b'b';
    let v = verdict(&bytes, Some(OBJECT_PART));
    assert_eq!(v["ok"], false);
    assert_eq!(v["check"], "object.proof");
}

#[test]
fn another_document_fails_on_the_fingerprint() {
    let v = verdict(EVIDENCE, Some(b"another document"));
    assert_eq!(v["ok"], false);
    assert_eq!(v["check"], "document.fingerprint");
}

#[test]
fn one_flipped_digit_of_a_signature_fails() {
    let text = std::str::from_utf8(EVIDENCE).unwrap();
    // The first hex string of 2 000 characters or more is a signature or a key.
    let mut run = 0usize;
    let mut at = None;
    for (i, c) in text.char_indices() {
        if c.is_ascii_hexdigit() {
            run += 1;
            if run == 2_000 {
                at = Some(i - 1_000);
                break;
            }
        } else {
            run = 0;
        }
    }
    let at = at.expect("a long hex string");
    let mut bytes = EVIDENCE.to_vec();
    bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
    assert_eq!(verdict(&bytes, None)["ok"], false);
}

#[test]
fn what_is_not_an_evidence_file_fails_on_the_format() {
    for bytes in [&b""[..], b"{}", b"not json", &[0xff, 0xfe]] {
        let v = verdict(bytes, None);
        assert_eq!(v["ok"], false);
        assert_eq!(v["check"], "format");
    }
}

/// The path a page takes: memory from `ve_alloc`, the document in pieces,
/// the result behind a four-byte length.
#[test]
fn the_c_interface_gives_the_same_verdict() {
    unsafe {
        let doc = ve_doc_new();
        for piece in DOCUMENT.chunks(5) {
            let ptr = ve_alloc(piece.len());
            std::ptr::copy_nonoverlapping(piece.as_ptr(), ptr, piece.len());
            ve_doc_update(doc, ptr, piece.len());
            ve_free(ptr, piece.len());
        }
        let ev = ve_alloc(EVIDENCE.len());
        std::ptr::copy_nonoverlapping(EVIDENCE.as_ptr(), ev, EVIDENCE.len());
        let out = ve_verify(ev, EVIDENCE.len(), doc);
        ve_free(ev, EVIDENCE.len());
        let mut length = [0u8; 4];
        std::ptr::copy_nonoverlapping(out, length.as_mut_ptr(), 4);
        let length = u32::from_le_bytes(length) as usize;
        let json = std::slice::from_raw_parts(out.add(4), length).to_vec();
        ve_free(out, 4 + length);
        let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(v, verdict(EVIDENCE, Some(DOCUMENT)));

        // No evidence and no document: an answer, not a crash.
        let out = ve_verify(std::ptr::null(), 0, std::ptr::null_mut());
        let mut length = [0u8; 4];
        std::ptr::copy_nonoverlapping(out, length.as_mut_ptr(), 4);
        ve_free(out, 4 + u32::from_le_bytes(length) as usize);
        ve_free(std::ptr::null_mut(), 0);
        assert!(ve_alloc(0).is_null());
    }
}

/// A bundle made on `viper-testnet-7`: a result, the version it derives
/// from, the version before (`viper-evidence/tests/bundle.rs`).
const BUNDLE: &[u8] =
    include_bytes!("../../viper-evidence/tests/fixtures/testnet7-links.bundle.json");
const BUNDLE_DOCUMENT: &[u8] =
    include_bytes!("../../viper-evidence/tests/fixtures/testnet7-links-document.txt");

#[test]
fn a_bundle_gives_the_first_report_and_the_pointers_followed() {
    let verdict = verdict(BUNDLE, Some(BUNDLE_DOCUMENT));
    assert_eq!(verdict["ok"], true, "{verdict}");
    assert_eq!(verdict["report"]["verified"], true);
    assert_eq!(verdict["report"]["document_matched"], true);
    assert_eq!(verdict["bundle"]["verified"], true);
    assert_eq!(
        verdict["bundle"]["linked"].as_array().map(Vec::len),
        Some(2)
    );
    assert_eq!(
        verdict["bundle"]["pointers"].as_array().map(Vec::len),
        Some(3)
    );
    assert_eq!(verdict["bundle"]["pointers_not_followed"], 0);
    assert!(verdict["bundle"].get("evidence").is_none());
    assert_eq!(verdict["bundle"]["pointers"][2]["kind"], "previous");
    assert_eq!(verdict["bundle"]["pointers"][2]["followed"], true);
}

#[test]
fn a_bundle_with_another_document_fails_on_the_fingerprint() {
    let verdict = verdict(BUNDLE, Some(b"another document"));
    assert_eq!(verdict["ok"], false);
    assert_eq!(verdict["check"], "document.fingerprint");
}
