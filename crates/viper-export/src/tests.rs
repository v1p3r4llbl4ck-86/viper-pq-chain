// SPDX-License-Identifier: Apache-2.0
//! The three exports made from synthetic evidence with real signatures
//! (`viper_evidence::testing`), verified, and tampered with.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::path::{Path, PathBuf};

use ciborium::value::Value;
use pqc_crypto::{sign, AlgId};
use pqc_tsa::testing::TestTsa;
use sha2::{Digest as _, Sha256};
use viper_evidence::testing::{
    batch_proof_of, build, good, test_fork_digest, Scenario, ATTESTER_ML_SEED, INCLUSION_HEIGHT,
};
use viper_evidence::{
    anchor, hashing, Evidence, ExternalAnchors, HexBytes, KeyStatusName, TsaAnchor, VerifyOptions,
};

use crate::cose::{self, HDR_ALG, HDR_CONTENT_TYPE, HDR_CWT_CLAIMS, HDR_KID, HDR_TYP};
use crate::{cbor, ers, kind, scitt, vc, ExportError, Kind, Signer, Source};

/// After the block of the attestation in the synthetic chain.
const GEN_TIME: u64 = 1_796_688_630;

struct SeedSigner {
    seed: [u8; 32],
    public_key: Vec<u8>,
}

impl SeedSigner {
    fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            public_key: sign::ml_dsa_public_key_from_seed(AlgId::MlDsa65, &seed).unwrap(),
        }
    }
}

impl Signer for SeedSigner {
    fn alg_id(&self) -> u16 {
        AlgId::MlDsa65.as_u16()
    }
    fn public_key(&self) -> &[u8] {
        &self.public_key
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        sign::ml_dsa_sign_with_seed_hedged(AlgId::MlDsa65, &self.seed, message)
            .map_err(|e| e.to_string())
    }
}

fn attester() -> SeedSigner {
    SeedSigner::new(ATTESTER_ML_SEED)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "viper-export-{label}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    /// The documents of the synthetic batch are the bytes `a`, `b`, `c`.
    fn document(&self, index: usize) -> PathBuf {
        let (name, bytes) = [("a.pdf", b"a"), ("b.pdf", b"b"), ("c.pdf", b"c")][index];
        self.file(name, bytes)
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn json_of(evidence: &Evidence) -> Vec<u8> {
    serde_json::to_vec(evidence).unwrap()
}

fn options() -> VerifyOptions {
    VerifyOptions::default()
}

/// The default evidence with the batch proof of another document.
fn evidence_of(index: usize) -> Evidence {
    let mut evidence = good();
    let id: [u8; 32] = evidence.attestation_id.as_slice().try_into().unwrap();
    evidence.batch_proof = Some(batch_proof_of(id, "viper-evidence-test", index));
    evidence
}

fn source_of(dir: &TempDir, index: usize) -> Source {
    Source::open(
        json_of(&evidence_of(index)),
        &dir.document(index),
        &options(),
    )
    .unwrap()
}

fn tsa() -> TestTsa {
    TestTsa::new(&[7u8; 32], "Viper test TSA").unwrap()
}

/// The default evidence with a time-stamp over a window of blocks.
fn anchored() -> Evidence {
    let (first, last) = (3u64, 9u64);
    let mut evidence = good();
    let hashes: Vec<[u8; 32]> = (first..=last)
        .map(|height| {
            if height == INCLUSION_HEIGHT {
                hashing::block_hash(&evidence.inclusion.block)
            } else {
                Sha256::digest(format!("neighbour block {height}")).into()
            }
        })
        .collect();
    let root = anchor::window_root(first, &hashes).unwrap();
    let digest = anchor::window_digest(&test_fork_digest(), first, last, &root);
    let path = anchor::merkle_path(first, &hashes, INCLUSION_HEIGHT).unwrap();
    evidence.anchors = Some(ExternalAnchors {
        first_height: first,
        last_height: last,
        path: path.iter().map(HexBytes::from).collect(),
        ots: Vec::new(),
        tsa: vec![TsaAnchor {
            url: "https://tsa.test/tsr".into(),
            token: tsa().stamp(&digest, GEN_TIME).into(),
        }],
    });
    evidence
}

fn check_of<T: std::fmt::Debug>(result: Result<T, ExportError>) -> (String, String) {
    let error = result.expect_err("must be refused");
    (error.check, error.detail)
}

fn flipped(data: &[u8], position: usize) -> Vec<u8> {
    let mut bad = data.to_vec();
    bad[position] ^= 0x01;
    bad
}

fn position_of(data: &[u8], needle: &[u8]) -> usize {
    data.windows(needle.len())
        .position(|window| window == needle)
        .expect("the bytes are in the file")
}

// ── COSE, CBOR, thumbprints ─────────────────────────────────────────────────

/// RFC 9964, appendix A: the key whose seed is 32 zero bytes, its two
/// thumbprints, and a `COSE_Sign1` signed with it (figure 7).
#[test]
fn the_ml_dsa_65_example_of_rfc_9964_verifies() {
    let public_key = sign::ml_dsa_public_key_from_seed(AlgId::MlDsa65, &[0u8; 32]).unwrap();
    assert_eq!(
        cose::jwk_thumbprint(-49, &public_key).unwrap(),
        "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM"
    );
    let data =
        hex::decode(include_str!("../tests/fixtures/rfc9964-a2-ml-dsa-65.sign1.hex").trim_end())
            .unwrap();
    let message = cose::parse_sign1(&data).unwrap();
    assert_eq!(message.alg().unwrap(), -49);
    assert_eq!(message.payload, b"hello post quantum signatures");
    assert_eq!(
        message.kid().unwrap(),
        cose::cose_key_thumbprint(-49, &public_key)
    );
    message.verify(&public_key).unwrap();

    let (check, _) = check_of(
        cose::parse_sign1(&flipped(&data, position_of(&data, b"quantum")))
            .and_then(|message| message.verify(&public_key)),
    );
    assert_eq!(check, "cose.signature");
    let other = attester();
    let (check, _) = check_of(message.verify(other.public_key()));
    assert_eq!(check, "cose.key");
}

#[test]
fn algorithms_and_identifiers() {
    assert_eq!(cose::cose_alg(AlgId::MlDsa44.as_u16()), Some(-48));
    assert_eq!(cose::cose_alg(AlgId::MlDsa65.as_u16()), Some(-49));
    assert_eq!(cose::cose_alg(AlgId::MlDsa87.as_u16()), Some(-50));
    assert_eq!(cose::cose_alg(AlgId::SlhDsaShake192s.as_u16()), None);
    for alg in [-48, -49, -50] {
        assert_eq!(cose::cose_alg(cose::alg_id_of(alg).unwrap()), Some(alg));
    }
    assert_eq!(cose::jose_alg(-49), Some("ML-DSA-65"));
    assert_eq!(cose::jwk_thumbprint(-7, b"key"), None);
    // RFC 6920: the digest in base64url without padding.
    assert_eq!(
        cose::ni_sha256(&Sha256::digest(b"Hello World!").into()),
        "ni:///sha-256;f4OxZX_x_FO5LcGBSKHWXfwtSx-j1ncoSt3SABJtkGk"
    );
}

#[test]
fn only_deterministic_cbor_is_read() {
    // {1: 2, 3: 4}
    assert!(cbor::decode(&[0xa2, 0x01, 0x02, 0x03, 0x04], "map").is_ok());
    for (what, bytes) in [
        ("keys out of order", vec![0xa2, 0x03, 0x04, 0x01, 0x02]),
        ("a key twice", vec![0xa2, 0x01, 0x02, 0x01, 0x04]),
        ("an integer on two bytes", vec![0x18, 0x01]),
        ("an indefinite-length array", vec![0x9f, 0x01, 0xff]),
        ("an indefinite-length string", vec![0x5f, 0x41, 0x00, 0xff]),
        ("bytes after the value", vec![0x01, 0x02]),
        ("nothing", vec![]),
    ] {
        assert!(cbor::decode(&bytes, "value").is_err(), "{what}");
    }
    // Keys are ordered by their encoding: 1, 3, then -1 (0x20), then text.
    let ordered = cbor::map(vec![
        (cbor::text("a"), cbor::int(0)),
        (cbor::int(-1), cbor::int(0)),
        (cbor::int(3), cbor::int(0)),
        (cbor::int(1), cbor::int(0)),
    ]);
    assert_eq!(
        cbor::encode(&ordered),
        [0xa4, 0x01, 0x00, 0x03, 0x00, 0x20, 0x00, 0x61, 0x61, 0x00]
    );
    for bytes in [
        vec![0x01],
        vec![0xd2, 0x01],
        vec![0xd2, 0x83, 0x40, 0xa0, 0x40],
    ] {
        let (check, _) = check_of(cose::parse_sign1(&bytes));
        assert_eq!(check, "cose.encoding");
    }
    let (check, _) = check_of(kind(b"{\"format\": \"viper-evidence-v1\"}"));
    assert_eq!(check, "export.kind");
}

// ── Verifiable credential ───────────────────────────────────────────────────

#[test]
fn a_credential_has_the_shape_the_standards_ask_and_verifies() {
    let dir = TempDir::new("vc");
    let document = dir.document(1);
    let source = Source::open(json_of(&anchored()), &document, &options()).unwrap();
    let signer = attester();
    let data = vc::export(&source, &signer).unwrap();
    assert_eq!(kind(&data).unwrap(), Kind::Credential);

    // COSE_Sign1, tagged; the protected header of vc-jose-cose.
    assert_eq!(data[0], 0xd2);
    let message = cose::parse_sign1(&data).unwrap();
    assert_eq!(message.alg().unwrap(), -49);
    assert_eq!(message.protected_text(HDR_TYP), Some("application/vc+cose"));
    assert_eq!(
        message.protected_text(HDR_CONTENT_TYPE),
        Some("application/vc")
    );
    assert_eq!(
        message.kid().unwrap(),
        cose::cose_key_thumbprint(-49, signer.public_key())
    );
    assert_eq!(message.protected.len(), 4);
    assert!(message.unprotected.is_empty());

    // The payload is a credential of the data model 2.0.
    let credential: serde_json::Value = serde_json::from_slice(&message.payload).unwrap();
    assert_eq!(
        credential["@context"][0],
        "https://www.w3.org/ns/credentials/v2"
    );
    assert_eq!(credential["@context"][1]["@vocab"], vc::VOCABULARY);
    assert_eq!(credential["type"][0], "VerifiableCredential");
    assert_eq!(credential["type"][1], "ViperAttestationCredential");
    let issuer = credential["issuer"].as_str().unwrap();
    assert_eq!(
        issuer,
        cose::jwk_thumbprint_uri(-49, signer.public_key()).unwrap()
    );
    assert!(issuer.starts_with("urn:ietf:params:oauth:jwk-thumbprint:sha-256:"));
    assert_eq!(credential["validFrom"], "2026-12-08T00:00:30Z");
    let subject = &credential["credentialSubject"];
    let sha256: [u8; 32] = Sha256::digest(b"b").into();
    assert_eq!(subject["id"], cose::ni_sha256(&sha256));
    assert_eq!(subject["type"], "AttestedDocument");
    assert_eq!(subject["name"], "b.pdf");
    assert_eq!(subject["digest"]["sha-256"], hex::encode(sha256));
    assert_eq!(
        subject["digest"]["sha3-384"],
        hex::encode(pqc_crypto::hash::sha3_384(&[b"b".as_slice()]))
    );
    let attestation = &subject["attestation"];
    let evidence = good();
    assert_eq!(
        attestation["attestationId"],
        hex::encode(&evidence.attestation_id.0)
    );
    assert_eq!(attestation["network"], "viper-evidence-test");
    assert_eq!(attestation["blockHeight"], INCLUSION_HEIGHT);
    assert_eq!(
        attestation["blockHash"],
        hex::encode(hashing::block_hash(&evidence.inclusion.block))
    );
    assert_eq!(attestation["status"], "active");
    assert_eq!(attestation["batch"]["index"], 1);
    assert_eq!(attestation["batch"]["count"], 3);
    let anchors = &subject["externalAnchors"];
    assert_eq!(anchors["windowFirstHeight"], 3);
    assert_eq!(anchors["timestamps"][0]["authority"], "CN=Viper test TSA");
    assert_eq!(anchors["timestamps"][0]["genTime"], "2026-12-08T00:10:30Z");
    let entry = &credential["evidence"][0];
    assert_eq!(entry["type"][0], "ViperEvidence");
    assert_eq!(entry["format"], "viper-evidence-v1");
    assert!(entry["digestSRI"].as_str().unwrap().starts_with("sha384-"));

    // Verified with the document and without.
    let report = vc::verify(&data, Some(&document), &options()).unwrap();
    assert!(report.verified);
    assert_eq!(report.export, "vc+cose");
    assert!(report.document.compared_with_file);
    let signed_by = report.signer.as_ref().unwrap();
    assert_eq!(signed_by.algorithm, "ML-DSA-65");
    assert_eq!(signed_by.issuer, issuer);
    assert_eq!(signed_by.account, hex::encode([0x51u8; 32]));
    assert!(report.render_text().starts_with("VERIFIED  vc+cose"));
    assert!(report.to_json().contains("\"viper-export-report-v1\""));
    let report = vc::verify(&data, None, &options()).unwrap();
    assert!(!report.document.compared_with_file);
    assert!(report
        .notes
        .iter()
        .any(|n| n.contains("issuer's statement")));

    // Another document.
    let (check, _) = check_of(vc::verify(&data, Some(&dir.document(0)), &options()));
    assert!(check.starts_with("evidence."), "{check}");
}

#[test]
fn a_credential_changed_by_one_byte_is_refused_and_the_reason_is_named() {
    let dir = TempDir::new("vc-tamper");
    let source = source_of(&dir, 1);
    let data = vc::export(&source, &attester()).unwrap();
    let message = cose::parse_sign1(&data).unwrap();

    // The signature.
    let (check, _) = check_of(vc::verify(
        &flipped(&data, data.len() - 9),
        None,
        &options(),
    ));
    assert_eq!(check, "cose.signature");
    // A claim: the height of the block.
    let at = position_of(&data, b"\"blockHeight\":5") + 14;
    let (check, _) = check_of(vc::verify(&flipped(&data, at), None, &options()));
    assert_eq!(check, "cose.signature");
    // The key identifier, in the protected header.
    let at = position_of(&data, message.kid().unwrap());
    let (check, detail) = check_of(vc::verify(&flipped(&data, at), None, &options()));
    assert_eq!(check, "export.key");
    assert!(detail.contains("not signed with the key that signed the attestation"));
    // The media type.
    let at = position_of(&data, b"application/vc+cose");
    let (check, _) = check_of(vc::verify(&flipped(&data, at), None, &options()));
    assert_eq!(check, "cose.header");
    // The evidence inside: its digest no longer matches.
    let at = position_of(&data, b"\"content\":\"") + 40;
    let (check, detail) = check_of(vc::verify(&flipped(&data, at), None, &options()));
    assert_eq!(check, "vc.evidence");
    assert!(detail.contains("digestSRI"), "{detail}");
    // The tag, the length of the array, a byte added at the end.
    let (check, _) = check_of(vc::verify(&flipped(&data, 0), None, &options()));
    assert_eq!(check, "cose.encoding");
    let mut longer = data.clone();
    longer.push(0);
    let (check, _) = check_of(vc::verify(&longer, None, &options()));
    assert_eq!(check, "cose.encoding");
}

/// `id` is `@id` under the W3C context, and a bare hex string is no IRI: a
/// strict JSON-LD processor refuses the credential. The attestation is named
/// by `attestationId`; a file written before that still verifies.
#[test]
fn the_attestation_is_named_by_a_plain_member_and_older_credentials_still_verify() {
    let dir = TempDir::new("vc-attestation-id");
    let source = source_of(&dir, 1);
    let data = vc::export(&source, &attester()).unwrap();
    let message = cose::parse_sign1(&data).unwrap();
    let credential: serde_json::Value = serde_json::from_slice(&message.payload).unwrap();
    let attestation = credential["credentialSubject"]["attestation"]
        .as_object()
        .unwrap();
    assert!(attestation.get("id").is_none());
    let id = attestation["attestationId"].clone();
    assert_eq!(id, hex::encode(&good().attestation_id.0));

    // The shape written up to v0.20.0.
    let mut older = credential.clone();
    let object = older["credentialSubject"]["attestation"]
        .as_object_mut()
        .unwrap();
    object.remove("attestationId");
    object.insert("id".into(), id.clone());
    vc::verify(&sign_credential(&attester(), &older), None, &options()).unwrap();

    // Both names at once are neither shape.
    let mut both = credential;
    both["credentialSubject"]["attestation"]["id"] = id;
    let (check, _) = check_of(vc::verify(
        &sign_credential(&attester(), &both),
        None,
        &options(),
    ));
    assert_eq!(check, "vc.claims");
}

/// A credential over `payload`, with the header `vc::export` writes.
fn sign_credential(signer: &SeedSigner, payload: &serde_json::Value) -> Vec<u8> {
    let protected = cbor::map(vec![
        (cbor::int(HDR_ALG), cbor::int(-49)),
        (cbor::int(HDR_CONTENT_TYPE), cbor::text(vc::CONTENT_TYPE)),
        (
            cbor::int(HDR_KID),
            cbor::bytes(&cose::cose_key_thumbprint(-49, signer.public_key())),
        ),
        (cbor::int(HDR_TYP), cbor::text(vc::MEDIA_TYPE)),
    ]);
    cose::sign1(
        signer,
        &protected,
        Vec::new(),
        &serde_json::to_vec(payload).unwrap(),
    )
    .unwrap()
}

#[test]
fn the_key_must_be_the_attesters_and_the_claims_what_the_evidence_shows() {
    let dir = TempDir::new("vc-claims");
    let document = dir.document(1);
    let source = source_of(&dir, 1);
    let facts = &source.opened.facts;

    // Another wallet cannot export.
    let stranger = SeedSigner::new([0x99; 32]);
    let (check, detail) = check_of(vc::export(&source, &stranger));
    assert_eq!(check, "export.key");
    assert!(detail.contains("does not hold the key"), "{detail}");

    // A stranger who signs the same credential under their own key.
    let honest = vc::credential(
        facts,
        &source.opened.report,
        -49,
        &source.sha256,
        Some("b.pdf"),
        &source.evidence_bytes,
    );
    let forged = sign_credential(&stranger, &honest);
    let (check, _) = check_of(vc::verify(&forged, None, &options()));
    assert_eq!(check, "export.key");

    // The attester signs the same thing: it is the export.
    let signed = sign_credential(&attester(), &honest);
    vc::verify(&signed, Some(&document), &options()).unwrap();

    // The attester states a block the evidence does not show.
    let mut lying = honest.clone();
    lying["credentialSubject"]["attestation"]["blockHeight"] = 4.into();
    let (check, detail) = check_of(vc::verify(
        &sign_credential(&attester(), &lying),
        None,
        &options(),
    ));
    assert_eq!(check, "vc.claims");
    assert_eq!(
        detail,
        "/credentialSubject/attestation/blockHeight: the file states 4, the evidence shows 5"
    );
    // A claim more than the evidence gives.
    let mut adding = honest.clone();
    adding["credentialSubject"]["approvedBy"] = "the board".into();
    let (check, detail) = check_of(vc::verify(
        &sign_credential(&attester(), &adding),
        None,
        &options(),
    ));
    assert_eq!(check, "vc.claims");
    assert!(
        detail.starts_with("/credentialSubject/approvedBy"),
        "{detail}"
    );
    // Not a credential of the data model.
    let mut no_context = honest.clone();
    no_context["@context"][0] = "https://www.w3.org/2018/credentials/v1".into();
    let (check, _) = check_of(vc::verify(
        &sign_credential(&attester(), &no_context),
        None,
        &options(),
    ));
    assert_eq!(check, "vc.model");

    // The attester states the SHA-256 of other bytes: nothing in the
    // evidence contradicts it, the document does.
    let other: [u8; 32] = Sha256::digest(b"other bytes").into();
    let wrong_digest = vc::credential(
        facts,
        &source.opened.report,
        -49,
        &other,
        Some("b.pdf"),
        &source.evidence_bytes,
    );
    let wrong_digest = sign_credential(&attester(), &wrong_digest);
    vc::verify(&wrong_digest, None, &options()).unwrap();
    let (check, detail) = check_of(vc::verify(&wrong_digest, Some(&document), &options()));
    assert_eq!(check, "export.document");
    assert!(detail.contains(&hex::encode(other)), "{detail}");
}

#[test]
fn what_cannot_be_exported() {
    let dir = TempDir::new("refused");
    let document = dir.document(1);

    // A key revoked since: the attestation stands, a new statement does not.
    let revoked_key = build(&Scenario {
        envelope_key_status: KeyStatusName::Revoked,
        ..Scenario::default()
    });
    let source = Source::open(json_of(&revoked_key), &document, &options()).unwrap();
    let (check, detail) = check_of(vc::export(&source, &attester()));
    assert_eq!(check, "export.key");
    assert!(detail.contains("is revoked as of block 8"), "{detail}");
    let (check, _) = check_of(scitt::export(&source, &attester()));
    assert_eq!(check, "export.key");
    // Made all the same, it is refused at verification.
    let credential = vc::credential(
        &source.opened.facts,
        &source.opened.report,
        -49,
        &source.sha256,
        Some("b.pdf"),
        &source.evidence_bytes,
    );
    let (check, _) = check_of(vc::verify(
        &sign_credential(&attester(), &credential),
        None,
        &options(),
    ));
    assert_eq!(check, "export.key");

    // A revoked attestation.
    let revoked = build(&Scenario {
        attestation_revoked: true,
        ..Scenario::default()
    });
    let (check, detail) = check_of(Source::open(json_of(&revoked), &document, &options()));
    assert_eq!(check, "export.attestation");
    assert!(detail.contains("revoked"), "{detail}");

    // A batch without the proof of the document.
    let mut no_proof = good();
    no_proof.batch_proof = None;
    let (check, _) = check_of(Source::open(json_of(&no_proof), &document, &options()));
    assert!(
        check == "export.attestation" || check.starts_with("evidence."),
        "{check}"
    );

    // Not the document of the evidence.
    let (check, _) = check_of(Source::open(json_of(&good()), &dir.document(2), &options()));
    assert!(check.starts_with("evidence."), "{check}");
    // Not an evidence file.
    let (check, _) = check_of(Source::open(b"{}".to_vec(), &document, &options()));
    assert_eq!(check, "evidence.format");
}

// ── SCITT signed statement ──────────────────────────────────────────────────

#[test]
fn a_signed_statement_has_the_header_of_the_rfcs_and_verifies() {
    let dir = TempDir::new("scitt");
    let document = dir.document(1);
    let source = source_of(&dir, 1);
    let signer = attester();
    let data = scitt::export(&source, &signer).unwrap();
    assert_eq!(kind(&data).unwrap(), Kind::Statement);
    let message = cose::parse_sign1(&data).unwrap();
    let sha256: [u8; 32] = Sha256::digest(b"b").into();

    // RFC 9943: CWT claims with issuer and subject, kid, no certificate.
    let Some(Value::Map(claims)) = cbor::get(&message.protected, HDR_CWT_CLAIMS) else {
        panic!("no CWT claims");
    };
    assert_eq!(
        cbor::get(claims, 1).and_then(|v| v.as_text()),
        cose::jwk_thumbprint_uri(-49, signer.public_key()).as_deref()
    );
    assert_eq!(
        cbor::get(claims, 2).and_then(|v| v.as_text()),
        Some(cose::ni_sha256(&sha256).as_str())
    );
    assert_eq!(claims.len(), 2);
    assert_eq!(message.kid().unwrap().len(), 32);
    assert_eq!(
        message.protected_text(HDR_TYP),
        Some("application/scitt-statement+cose")
    );
    // RFC 9995: the payload is a SHA-256 digest; no content type.
    assert_eq!(
        cbor::get(&message.protected, 258).and_then(cbor::as_i64),
        Some(-16)
    );
    assert!(cbor::get(&message.protected, 3).is_none());
    assert_eq!(message.payload, sha256);
    // No receipt; the evidence under the private-use label.
    assert!(cbor::get(&message.unprotected, 394).is_none());
    assert_eq!(message.unprotected.len(), 1);
    assert_eq!(
        cbor::get(&message.unprotected, scitt::HDR_EVIDENCE).and_then(|v| v.as_bytes()),
        Some(&source.evidence_bytes)
    );
    // What it is about on the chain, signed.
    let Some(Value::Map(about)) = cbor::get(&message.protected, scitt::HDR_ATTESTATION) else {
        panic!("no attestation parameter");
    };
    assert_eq!(
        cbor::get_text(about, "chain_id").and_then(|v| v.as_text()),
        Some("viper-evidence-test")
    );
    assert_eq!(
        cbor::get_text(about, "attestation_id").and_then(|v| v.as_bytes()),
        Some(&good().attestation_id.0)
    );
    assert_eq!(
        cbor::get_text(about, "fingerprint").and_then(|v| v.as_bytes()),
        Some(&pqc_crypto::hash::sha3_384(&[b"b".as_slice()]).to_vec())
    );

    let report = scitt::verify(&data, Some(&document), None, &options()).unwrap();
    assert_eq!(report.export, "scitt-statement+cose");
    assert!(report.notes.iter().any(|n| n.contains("No SCITT Receipt")));
    assert!(report.standards.iter().any(|s| s.contains("no Receipt")));
    scitt::verify(&data, None, None, &options()).unwrap();

    // The evidence taken out: the statement alone, then with the file.
    let bare = scitt::without_evidence(&data).unwrap();
    assert!(bare.len() < 4000, "{}", bare.len());
    assert!(cose::parse_sign1(&bare).unwrap().unprotected.is_empty());
    let (check, _) = check_of(scitt::verify(&bare, None, None, &options()));
    assert_eq!(check, "scitt.evidence");
    let report = scitt::verify(&bare, None, Some(&source.evidence_bytes), &options()).unwrap();
    assert!(report.notes.iter().any(|n| n.contains("given beside")));
}

#[test]
fn a_statement_tampered_with_is_refused_and_the_reason_is_named() {
    let dir = TempDir::new("scitt-tamper");
    let document = dir.document(1);
    let source = source_of(&dir, 1);
    let data = scitt::export(&source, &attester()).unwrap();
    let bare = scitt::without_evidence(&data).unwrap();
    let evidence = source.evidence_bytes.as_slice();
    let sha256: [u8; 32] = Sha256::digest(b"b").into();

    // The payload (the digest of the document).
    let at = position_of(&bare, &sha256);
    let (check, _) = check_of(scitt::verify(
        &flipped(&bare, at),
        None,
        Some(evidence),
        &options(),
    ));
    assert_eq!(check, "cose.signature");
    // The attestation named in the protected header.
    let at = position_of(&bare, b"viper-evidence-test");
    let (check, _) = check_of(scitt::verify(
        &flipped(&bare, at),
        None,
        Some(evidence),
        &options(),
    ));
    assert_eq!(check, "cose.signature");
    // The signature itself.
    let (check, _) = check_of(scitt::verify(
        &flipped(&bare, bare.len() - 5),
        None,
        Some(evidence),
        &options(),
    ));
    assert_eq!(check, "cose.signature");
    // A byte of the evidence carried in the unprotected header.
    let at = position_of(&data, b"\"commit_signatures\"") + 60;
    let (check, _) = check_of(scitt::verify(&flipped(&data, at), None, None, &options()));
    assert!(check.starts_with("evidence."), "{check}");

    // The evidence of another attestation by the same key: the signature
    // stands, the statement is not about that attestation.
    let mut scenario = Scenario::default();
    scenario.tx.with_batch = false;
    let other = build(&scenario);
    assert_ne!(other.attestation_id, good().attestation_id);
    let (check, detail) = check_of(scitt::verify(
        &bare,
        None,
        Some(&json_of(&other)),
        &options(),
    ));
    assert_eq!(check, "scitt.claims");
    assert!(
        detail.contains("is not the one of the evidence"),
        "{detail}"
    );

    // The statement of a stranger, with the evidence of the attester.
    let stranger = SeedSigner::new([0x99; 32]);
    let (check, _) = check_of(scitt::export(&source, &stranger));
    assert_eq!(check, "export.key");
    let message = cose::parse_sign1(&bare).unwrap();
    let mut header = message.protected.clone();
    for (key, value) in &mut header {
        if cbor::as_i64(key) == Some(HDR_KID) {
            *value = cbor::bytes(&cose::cose_key_thumbprint(-49, stranger.public_key()));
        }
    }
    let forged = cose::sign1(&stranger, &Value::Map(header), Vec::new(), &sha256).unwrap();
    let (check, _) = check_of(scitt::verify(&forged, None, Some(evidence), &options()));
    assert_eq!(check, "export.key");

    // A document with another SHA-256.
    let (check, _) = check_of(scitt::verify(
        &data,
        Some(&dir.document(0)),
        None,
        &options(),
    ));
    assert!(check.starts_with("evidence."), "{check}");
    scitt::verify(&data, Some(&document), None, &options()).unwrap();

    // Something claiming to be a receipt is not passed over in silence.
    let with_receipt = cbor::encode(&Value::Tag(
        18,
        Box::new(Value::Array(vec![
            cbor::bytes(&message.protected_bytes),
            cbor::map(vec![(
                cbor::int(394),
                Value::Array(vec![cbor::bytes(b"r")]),
            )]),
            cbor::bytes(&message.payload),
            cbor::bytes(&message.signature),
        ])),
    ));
    let (check, _) = check_of(scitt::verify(
        &with_receipt,
        None,
        Some(evidence),
        &options(),
    ));
    assert_eq!(check, "scitt.receipt");
}

// ── Evidence record ─────────────────────────────────────────────────────────

#[test]
fn evidence_records_of_a_batch_verify_each_with_its_document_and_its_evidence() {
    let dir = TempDir::new("ers");
    let sources: Vec<Source> = (0..3).map(|index| source_of(&dir, index)).collect();
    let tree = ers::tree(&sources).unwrap();
    assert_eq!(tree.root.len(), 32);
    let answer = tsa()
        .respond(
            &pqc_tsa::build_timestamp_request(&tree.root.clone().try_into().unwrap()),
            GEN_TIME,
        )
        .unwrap();
    let records: Vec<Vec<u8>> = (0..3)
        .map(|index| ers::record(&tree, &sources, index, &answer).unwrap())
        .collect();

    for (index, record) in records.iter().enumerate() {
        assert_eq!(kind(record).unwrap(), Kind::EvidenceRecord);
        // Strict DER: decoding and encoding again gives the same bytes.
        let decoded = pqc_tsa::ers::EvidenceRecord::decode(record).unwrap();
        assert_eq!(&decoded.encode(), record);
        // The first list is the group: the document and its evidence file.
        let first = &decoded.sequence[0][0].reduced_hashtree[0];
        let mut group = ers::group(&sources[index]);
        group.sort();
        assert_eq!(first, &group);

        let report = ers::verify(
            record,
            &dir.document(index),
            &sources[index].evidence_bytes,
            &[],
            &options(),
        )
        .unwrap();
        assert_eq!(report.export, "ers");
        let stamp = report.time_stamp.as_ref().unwrap();
        assert_eq!(stamp.gen_time_unix, GEN_TIME);
        assert_eq!(stamp.root, hex::encode(&tree.root));
        assert_eq!(stamp.signer_subject, "CN=Viper test TSA");
        assert!(stamp.trusted_by.is_none());
        assert!(report
            .render_text()
            .contains("time-stamp    2026-12-08T00:10:30Z"));
    }

    // A certificate trusted for the time-stamp of the record.
    let report = ers::verify(
        &records[1],
        &dir.document(1),
        &sources[1].evidence_bytes,
        &[tsa().certificate_der().to_vec()],
        &options(),
    )
    .unwrap();
    assert_eq!(
        report.time_stamp.unwrap().trusted_by.as_deref(),
        Some("CN=Viper test TSA")
    );
    let other = TestTsa::new(&[9u8; 32], "Another TSA").unwrap();
    let (check, _) = check_of(ers::verify(
        &records[1],
        &dir.document(1),
        &sources[1].evidence_bytes,
        &[other.certificate_der().to_vec()],
        &options(),
    ));
    assert_eq!(check, "ers.time_stamp");

    // The record of one document with another document, or another
    // evidence file.
    let (check, detail) = check_of(ers::verify(
        &records[1],
        &dir.document(0),
        &sources[1].evidence_bytes,
        &[],
        &options(),
    ));
    assert_eq!(check, "ers.tree");
    assert!(detail.contains("data object 1"), "{detail}");
    let (check, detail) = check_of(ers::verify(
        &records[1],
        &dir.document(1),
        &sources[0].evidence_bytes,
        &[],
        &options(),
    ));
    assert_eq!(check, "ers.tree");
    assert!(detail.contains("data object 2"), "{detail}");
    // The evidence file changed by one byte that does not change its
    // meaning: it is no longer the file the record covers.
    let mut spaced = sources[1].evidence_bytes.clone();
    spaced.push(b'\n');
    let (check, _) = check_of(ers::verify(
        &records[1],
        &dir.document(1),
        &spaced,
        &[],
        &options(),
    ));
    assert_eq!(check, "ers.tree");

    // One byte of the record: a hash of the tree, then the encoding.
    let sibling_at = position_of(&records[1], &Sha256::digest(b"b")) + 70;
    let (check, _) = check_of(ers::verify(
        &flipped(&records[1], sibling_at),
        &dir.document(1),
        &sources[1].evidence_bytes,
        &[],
        &options(),
    ));
    assert!(check == "ers.time_stamp" || check == "ers.tree", "{check}");
    let (check, _) = check_of(ers::verify(
        &records[1][..records[1].len() - 1],
        &dir.document(1),
        &sources[1].evidence_bytes,
        &[],
        &options(),
    ));
    assert_eq!(check, "ers.encoding");

    // A time-stamp over something else cannot make a record.
    let stray = tsa().stamp(&[0x42; 32], GEN_TIME);
    let (check, _) = check_of(ers::record(&tree, &sources, 0, &stray));
    assert_eq!(check, "ers.time_stamp");
    // A time-stamp older than the block it is said to cover.
    let early = tsa().stamp(&tree.root.clone().try_into().unwrap(), GEN_TIME - 3600);
    let record = ers::record(&tree, &sources, 0, &early).unwrap();
    let (check, _) = check_of(ers::verify(
        &record,
        &dir.document(0),
        &sources[0].evidence_bytes,
        &[],
        &options(),
    ));
    assert_eq!(check, "ers.time_stamp");
}

#[test]
fn one_document_alone_still_has_its_evidence_in_the_record() {
    let dir = TempDir::new("ers-one");
    let sources = vec![source_of(&dir, 1)];
    let tree = ers::tree(&sources).unwrap();
    assert_eq!(tree.reduced[0].len(), 1);
    assert_eq!(tree.reduced[0][0].len(), 2);
    let answer = tsa().stamp(&tree.root.clone().try_into().unwrap(), GEN_TIME);
    let record = ers::record(&tree, &sources, 0, &answer).unwrap();
    let report = ers::verify(
        &record,
        &dir.document(1),
        &sources[0].evidence_bytes,
        &[],
        &options(),
    )
    .unwrap();
    assert_eq!(report.time_stamp.unwrap().tree_lists, 1);
    assert!(ers::record(&tree, &sources, 1, &answer).is_err());
    assert!(Path::new(&dir.0).exists());
}
