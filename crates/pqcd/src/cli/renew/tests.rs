// SPDX-License-Identifier: BUSL-1.1
//! Scan, manifest and the offline checks that need no chain. The whole
//! flow against a node, with evidence files, is `tests/renew_e2e.rs`.

use std::path::{Path, PathBuf};

use pqc_tsa::testing::{signed_pdf, TestSigner, TestTsa};
use sha2::Digest as _;

use super::manifest::*;
use super::*;

/// An RSA-signed envelope made once with OpenSSL (how: the tests of
/// `pqc_tsa::cms`).
const RSA_P7M: &[u8] = include_bytes!("../../../../pqc-tsa/tests/fixtures/cms-rsa-attached.p7m");
const RSA_SHA1_P7S: &[u8] =
    include_bytes!("../../../../pqc-tsa/tests/fixtures/cms-rsa-sha1-detached.p7s");
const CMS_CONTENT: &[u8] = include_bytes!("../../../../pqc-tsa/tests/fixtures/cms-content.txt");
/// The OpenTimestamps example proof, complete, and the file it is about.
const HELLO_OTS: &[u8] =
    include_bytes!("../../../../viper-evidence/tests/fixtures/hello-world.txt.ots");
const HELLO: &[u8] = b"Hello World!\n";
const INCOMPLETE_OTS: &[u8] =
    include_bytes!("../../../../viper-evidence/tests/fixtures/incomplete.txt.ots");

const SIGNING_TIME: u64 = 1_750_000_000;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "pqcd-renew-{label}-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn signer() -> TestSigner {
    TestSigner::new(&[0x21; 32], "Anna Bianchi (test signer)").unwrap()
}

fn xades(certificate: &[u8]) -> String {
    use base64::Engine as _;
    let certificate = base64::engine::general_purpose::STANDARD.encode(certificate);
    format!(
        r##"<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:example:invoice">
  <Total>100.00</Total>
  <!-- <ds:Signature> in a comment is not a signature -->
  <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="sig-1">
    <ds:SignedInfo>
      <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
      <ds:Reference URI="">
        <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        <ds:DigestValue>AAAA</ds:DigestValue>
      </ds:Reference>
    </ds:SignedInfo>
    <ds:SignatureValue>AAAA</ds:SignatureValue>
    <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{certificate}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
    <ds:Object>
      <xades:QualifyingProperties xmlns:xades="http://uri.etsi.org/01903/v1.3.2#" Target="#sig-1">
        <xades:SignedProperties>
          <xades:SignedSignatureProperties>
            <xades:SigningTime>2025-06-15T17:06:40+02:00</xades:SigningTime>
          </xades:SignedSignatureProperties>
        </xades:SignedProperties>
      </xades:QualifyingProperties>
    </ds:Object>
  </ds:Signature>
</Invoice>
"##
    )
}

/// An archive with one of everything. Returns its directory.
fn archive(dir: &Path) -> PathBuf {
    let root = dir.join("archive");
    std::fs::create_dir_all(root.join("deeds")).unwrap();
    let signer = signer();
    let write = |name: &str, bytes: &[u8]| std::fs::write(root.join(name), bytes).unwrap();
    write(
        "contract.pdf",
        &signed_pdf(&signer, "The rent is 100 a month.", SIGNING_TIME),
    );
    write("contratto.txt.p7m", RSA_P7M);
    let deed = b"I leave the house to my daughter.\n";
    write("deeds/deed.txt", deed);
    write("deeds/deed.txt.p7s", &signer.sign(deed, true, SIGNING_TIME));
    let tsa = TestTsa::new(&[0x22; 32], "Test Time-Stamping Authority").unwrap();
    write(
        "deeds/deed.txt.tsr",
        &tsa.stamp(&sha2::Sha256::digest(deed).into(), SIGNING_TIME + 60),
    );
    write("hello-world.txt", HELLO);
    write("hello-world.txt.ots", HELLO_OTS);
    write("invoice.xml", xades(signer.certificate_der()).as_bytes());
    write("notes.txt", b"nothing signs this\n");
    write("notes-copy.txt", b"nothing signs this\n");
    write("old.txt", CMS_CONTENT);
    write("old.txt.p7s", RSA_SHA1_P7S);
    root
}

fn scan(root: &Path, out: &Path) -> Manifest {
    build_package(plan_fresh(&[root.to_path_buf()], out).unwrap(), out, false).unwrap()
}

fn object<'a>(manifest: &'a Manifest, path: &str) -> &'a ObjectEntry {
    manifest
        .objects
        .iter()
        .find(|o| o.path == path)
        .unwrap_or_else(|| panic!("no object {path}"))
}

#[test]
fn a_scan_finds_and_describes_every_protection() {
    let dir = TempDir::new("scan");
    let root = archive(dir.path());
    let manifest = scan(&root, &dir.path().join("pkg"));
    assert_eq!(manifest.format, MANIFEST_FORMAT);
    assert_eq!(manifest.generation, 1);
    assert_eq!(manifest.objects.len(), 12);
    let index = |path: &str| object(&manifest, path).index;

    // A PDF: one signature dictionary, a detached CMS over the byte range.
    let pdf = object(&manifest, "contract.pdf");
    assert_eq!(pdf.role, ROLE_DOCUMENT);
    assert_eq!(pdf.protections.len(), 1);
    let protection = &pdf.protections[0];
    assert_eq!(protection.kind, "pdf-signature");
    assert!(protection.container.contains("ETSI.CAdES.detached"));
    assert!(protection.covers.starts_with("bytes 0.."));
    assert!(protection.notes.is_empty(), "{:?}", protection.notes);
    let signature = &protection.signatures[0];
    assert_eq!(signature.family, "ECDSA");
    assert_eq!(signature.quantum_vulnerable, Some(true));
    assert_eq!(signature.check, CHECK_VERIFIED);
    assert_eq!(
        signature.claimed_signing_time.as_deref(),
        Some("2025-06-15T15:06:40Z")
    );
    let cert = signature.signer.as_ref().unwrap();
    assert_eq!(cert.subject, "CN=Anna Bianchi (test signer)");
    assert_eq!(cert.public_key_algorithm, "EC P-256");
    assert_eq!(cert.not_after, "2049-12-31T23:59:59Z");

    // An envelope signed with RSA.
    let p7m = object(&manifest, "contratto.txt.p7m");
    assert_eq!(p7m.role, ROLE_DOCUMENT);
    assert_eq!(p7m.protections[0].kind, "cms");
    assert_eq!(p7m.protections[0].covers, "the content inside the file");
    let signature = &p7m.protections[0].signatures[0];
    assert_eq!(signature.algorithm, "RSA PKCS#1 v1.5 with SHA-256");
    assert_eq!(signature.family, "RSA");
    assert_eq!(signature.check, CHECK_VERIFIED);
    assert_eq!(
        signature.signer.as_ref().unwrap().public_key_algorithm,
        "RSA 2048"
    );

    // A detached signature and a time-stamp, tied to the file they are about.
    let p7s = object(&manifest, "deeds/deed.txt.p7s");
    assert_eq!(p7s.role, ROLE_DETACHED_SIGNATURE);
    assert_eq!(p7s.protects, vec![index("deeds/deed.txt")]);
    assert_eq!(p7s.protections[0].covers, "deeds/deed.txt");
    assert_eq!(p7s.protections[0].signatures[0].check, CHECK_VERIFIED);
    let tsr = object(&manifest, "deeds/deed.txt.tsr");
    assert_eq!(tsr.role, ROLE_TIMESTAMP);
    assert_eq!(tsr.protects, vec![index("deeds/deed.txt")]);
    let stamp = tsr.protections[0].timestamp.as_ref().unwrap();
    assert_eq!(stamp.gen_time, "2025-06-15T15:07:40Z");
    assert_eq!(stamp.imprint_algorithm, "SHA-256");
    assert_eq!(stamp.covers, "deeds/deed.txt");
    let authority = stamp.signature.as_deref().unwrap();
    assert_eq!(authority.family, "ECDSA");
    assert_eq!(authority.check, CHECK_VERIFIED);
    assert_eq!(
        authority.signer.as_ref().unwrap().subject,
        "CN=Test Time-Stamping Authority"
    );
    assert!(tsr.protections[0].notes.is_empty());
    assert!(object(&manifest, "deeds/deed.txt").protections.is_empty());

    // An OpenTimestamps proof.
    let ots = object(&manifest, "hello-world.txt.ots");
    assert_eq!(ots.role, ROLE_OTS_PROOF);
    assert_eq!(ots.protects, vec![index("hello-world.txt")]);
    let proof = ots.protections[0].opentimestamps.as_ref().unwrap();
    assert_eq!(proof.status, "complete");
    assert_eq!(proof.bitcoin_heights, vec![358_391]);
    assert_eq!(proof.digest, hex::encode(sha2::Sha256::digest(HELLO)));

    // An XML signature: described, never called valid.
    let xml = object(&manifest, "invoice.xml");
    assert_eq!(xml.protections.len(), 1);
    assert_eq!(xml.protections[0].kind, "xml-signature");
    assert!(xml.protections[0].container.starts_with("XAdES"));
    let signature = &xml.protections[0].signatures[0];
    assert_eq!(signature.family, "RSA");
    assert_eq!(signature.digest_algorithm, "SHA-256");
    assert_eq!(signature.check, CHECK_NOT_CHECKED);
    assert_eq!(
        signature.claimed_signing_time.as_deref(),
        Some("2025-06-15T15:06:40Z")
    );
    assert_eq!(
        signature.signer.as_ref().unwrap().subject,
        "CN=Anna Bianchi (test signer)"
    );

    // SHA-1: found, tied to its file by name, and not checked.
    let old = object(&manifest, "old.txt.p7s");
    assert_eq!(old.protects, vec![index("old.txt")]);
    let signature = &old.protections[0].signatures[0];
    assert_eq!(signature.digest_algorithm, "SHA-1");
    assert_eq!(signature.check, CHECK_NOT_CHECKED);
    assert!(signature.check_detail.as_ref().unwrap().contains("SHA-1"));

    // Two files with the same bytes are one leaf.
    let copy = object(&manifest, "notes-copy.txt");
    let original = object(&manifest, "notes.txt");
    assert_eq!(original.duplicate_of, Some(copy.index));
    assert_eq!(original.batch_index, None);
    assert_eq!(original.evidence, copy.evidence);
    assert!(copy.batch_index.is_some());
    let leaves = manifest
        .objects
        .iter()
        .filter(|o| o.batch_index.is_some())
        .count();
    assert_eq!(leaves, 11);
}

#[test]
fn the_manifest_reads_back_and_matches_the_batch() {
    let dir = TempDir::new("manifest");
    let root = archive(dir.path());
    let out = dir.path().join("pkg");
    let written = scan(&root, &out);
    let package = Package::open(&out, None).unwrap();
    assert_eq!(package.manifest, written);
    assert_eq!(package.manifest.root_hint, root.display().to_string());

    // The batch lists the leaves in the order of the manifest, with the
    // fingerprints the manifest states, and every proof file is there.
    let batch = package.batch().unwrap();
    assert_eq!(batch.root, written.batch_root);
    assert!(batch.anchor.is_none());
    for entry in &written.objects {
        assert!(out.join(&entry.proof).is_file(), "{}", entry.proof);
        if let Some(batch_index) = entry.batch_index {
            let document = &batch.documents[batch_index];
            assert_eq!(document.fingerprint, entry.sha3_384);
            assert_eq!(document.fingerprint_alg, "sha3-384");
        }
    }
    assert_eq!(
        hex::encode(load_batch(&out.join(BATCH_FILE)).unwrap().root),
        written.batch_root
    );

    // A second scan of the same files gives the same root.
    let again = scan(&root, &dir.path().join("pkg2"));
    assert_eq!(again.batch_root, written.batch_root);
    assert_eq!(again.objects, written.objects);
}

#[test]
fn a_manifest_that_points_outside_is_refused() {
    let dir = TempDir::new("traversal");
    let root = archive(dir.path());
    let out = dir.path().join("pkg");
    let mut manifest = scan(&root, &out);
    for bad in ["../secret", "/etc/passwd", "a/../../b", ""] {
        manifest.objects[0].path = bad.to_string();
        write_json(&out.join(MANIFEST_FILE), &manifest).unwrap();
        let error = Package::open(&out, None).err().unwrap().to_string();
        assert!(
            error.contains("not a plain relative path"),
            "{bad}: {error}"
        );
    }
}

#[test]
fn before_anchoring_nothing_is_called_proven() {
    let dir = TempDir::new("unanchored");
    let root = archive(dir.path());
    let out = dir.path().join("pkg");
    scan(&root, &out);
    let package = Package::open(&out, None).unwrap();
    let outcome = verify_package(&package, &VerifyOptions::default(), None).unwrap();
    assert_eq!(outcome.files.len(), 12);
    for file in &outcome.files {
        assert!(!file.verified);
        assert!(file.statement.is_none());
        assert!(
            file.failure.as_ref().unwrap().starts_with("NOT ANCHORED"),
            "{:?}",
            file.failure
        );
    }
}

#[test]
fn a_changed_or_missing_file_is_named() {
    let dir = TempDir::new("tamper");
    let root = archive(dir.path());
    let out = dir.path().join("pkg");
    scan(&root, &out);

    // One byte of the signed PDF.
    let pdf = root.join("contract.pdf");
    let mut bytes = std::fs::read(&pdf).unwrap();
    let at = bytes.windows(4).position(|w| w == b"rent").unwrap();
    bytes[at] ^= 0x20;
    std::fs::write(&pdf, &bytes).unwrap();
    std::fs::remove_file(root.join("notes.txt")).unwrap();

    let package = Package::open(&out, None).unwrap();
    let outcome = verify_package(&package, &VerifyOptions::default(), None).unwrap();
    let failure = |path: &str| {
        outcome
            .files
            .iter()
            .find(|f| f.path == path)
            .and_then(|f| f.failure.clone())
            .unwrap()
    };
    assert!(failure("contract.pdf").starts_with("CHANGED"));
    assert!(failure("contract.pdf").contains(&object(&package.manifest, "contract.pdf").sha3_384));
    assert!(failure("notes.txt").starts_with("MISSING"));
    // A wallet does not sign a root over bytes that are gone.
    let error = check_unchanged(&package).unwrap_err().to_string();
    assert!(error.starts_with("CHANGED: contract.pdf"), "{error}");

    // The changed PDF, scanned again, is a signature that no longer verifies.
    let again = scan(&root, &dir.path().join("pkg2"));
    let signature = &object(&again, "contract.pdf").protections[0].signatures[0];
    assert_eq!(signature.check, CHECK_FAILED);
}

#[test]
fn files_given_one_by_one_and_copies_in_the_package() {
    let dir = TempDir::new("files");
    let root = archive(dir.path());
    let out = dir.path().join("pkg");
    let inputs = [
        root.join("deeds/deed.txt"),
        root.join("deeds/deed.txt.p7s"),
        root.join("contract.pdf"),
    ];
    let manifest = build_package(plan_fresh(&inputs, &out).unwrap(), &out, true).unwrap();
    let paths: Vec<&str> = manifest.objects.iter().map(|o| o.path.as_str()).collect();
    assert_eq!(
        paths,
        ["contract.pdf", "deeds/deed.txt", "deeds/deed.txt.p7s"]
    );
    assert!(out.join("objects/deeds/deed.txt").is_file());

    // With the copies inside, the package does not need the archive.
    std::fs::remove_dir_all(&root).unwrap();
    let package = Package::open(&out, None).unwrap();
    check_unchanged(&package).unwrap();
}

#[test]
fn what_is_not_a_signature_is_a_plain_document() {
    let set = FileSet::default();
    for (name, bytes) in [
        ("a.txt", b"plain text".as_slice()),
        (
            "b.pdf",
            b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n",
        ),
        ("c.der", &[0x30, 0x03, 0x02, 0x01, 0x05]),
        (
            "d.xml",
            b"<?xml version=\"1.0\"?><a><b>no signature</b></a>",
        ),
        ("e.p7m", b"not base64 at all !!!"),
        ("f.bin", &[0u8; 64]),
        ("empty", b""),
    ] {
        let detection = detect(name, bytes, &set);
        assert_eq!(detection.role, ROLE_DOCUMENT, "{name}");
        assert!(detection.protections.is_empty(), "{name}");
    }
}

#[test]
fn damaged_protections_are_described_not_trusted() {
    let set = FileSet::default();
    // A PDF whose signature is not a CMS structure: found, not looked into.
    let head = "%PDF-1.7\n<< /Type /Sig /SubFilter /adbe.x509.rsa_sha1 ";
    let tail = "\n>>\n%%EOF\n";
    let gap_start = head.len() + "/ByteRange [0 0000 0000 0000] /Contents ".len();
    let gap_end = gap_start + "<00ff00ff>".len();
    let pdf = format!(
        "{head}/ByteRange [0 {gap_start:<4} {gap_end:<4} {:<4}] /Contents <00ff00ff>{tail}",
        tail.len()
    );
    let detection = detect("x.pdf", pdf.as_bytes(), &set);
    assert_eq!(detection.protections.len(), 1);
    let protection = &detection.protections[0];
    assert!(protection.container.contains("adbe.x509.rsa_sha1"));
    assert!(protection.signatures.is_empty());
    assert!(protection.notes[0].contains("not a CMS SignedData"));

    // A pending OpenTimestamps proof is said to prove nothing yet.
    let detection = detect("incomplete.txt.ots", INCOMPLETE_OTS, &set);
    assert_eq!(detection.role, ROLE_OTS_PROOF);
    let protection = &detection.protections[0];
    assert_eq!(
        protection.opentimestamps.as_ref().unwrap().status,
        "pending"
    );
    assert_eq!(protection.covers, "not found among the files scanned");
    assert!(protection.notes[0].contains("proves nothing"));

    // A time-stamp over a file that is not there.
    let tsa = TestTsa::new(&[0x22; 32], "Test Time-Stamping Authority").unwrap();
    let detection = detect("lost.tsr", &tsa.stamp(&[7u8; 32], SIGNING_TIME), &set);
    assert_eq!(detection.role, ROLE_TIMESTAMP);
    assert!(detection.protects.is_empty());
    assert_eq!(
        detection.protections[0].covers,
        "not found among the files scanned"
    );

    // A detached signature alone: found, not checked.
    let detection = detect(
        "lost.p7s",
        &signer().sign(b"gone", true, SIGNING_TIME),
        &set,
    );
    assert_eq!(detection.role, ROLE_DETACHED_SIGNATURE);
    assert_eq!(
        detection.protections[0].signatures[0].check,
        CHECK_NOT_CHECKED
    );

    // The same envelope in PEM.
    use base64::Engine as _;
    let pem = format!(
        "-----BEGIN PKCS7-----\n{}\n-----END PKCS7-----\n",
        base64::engine::general_purpose::STANDARD.encode(RSA_P7M)
    );
    let detection = detect("x.pem", pem.as_bytes(), &set);
    assert_eq!(detection.protections[0].signatures[0].check, CHECK_VERIFIED);
    assert!(detection.protections[0].container.contains("base64"));
}

#[test]
fn an_envelope_around_a_signed_pdf_shows_both() {
    let signer = signer();
    let pdf = signed_pdf(&signer, "inner", SIGNING_TIME);
    let envelope = signer.sign(&pdf, false, SIGNING_TIME + 10);
    let detection = detect("inner.pdf.p7m", &envelope, &FileSet::default());
    assert_eq!(detection.role, ROLE_DOCUMENT);
    let kinds: Vec<&str> = detection
        .protections
        .iter()
        .map(|p| p.kind.as_str())
        .collect();
    assert_eq!(kinds, ["cms", "pdf-signature"]);
    assert!(detection.protections[1]
        .container
        .starts_with("inside the signed content: "));
    assert_eq!(detection.protections[1].signatures[0].check, CHECK_VERIFIED);
}

#[test]
fn xml_times_and_methods() {
    assert_eq!(
        detect::xml_time("2025-06-15T17:06:40+02:00"),
        "2025-06-15T15:06:40Z"
    );
    assert_eq!(
        detect::xml_time("2025-06-15T15:06:40.123Z"),
        "2025-06-15T15:06:40Z"
    );
    assert_eq!(detect::xml_time("yesterday"), "yesterday");
    let (algorithm, family, vulnerable, digest) =
        detect::xml_signature_method("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384");
    assert_eq!(family, "ECDSA");
    assert_eq!(vulnerable, Some(true));
    assert_eq!(digest, "SHA-384");
    assert!(algorithm.starts_with("ECDSA with SHA-384"));
    let (_, family, vulnerable, _) =
        detect::xml_signature_method("http://www.w3.org/2000/09/xmldsig#hmac-sha1");
    assert_eq!((family, vulnerable), ("unknown", None));
}

#[test]
fn the_statement_names_what_the_bytes_carry() {
    let dir = TempDir::new("statement");
    let root = archive(dir.path());
    let manifest = scan(&root, &dir.path().join("pkg"));
    let anchored = Anchored {
        generation: 1,
        chain_id: "viper-testnet-7".to_string(),
        attestation_id: "ab".repeat(32),
        block: 1234,
        block_time: "2026-12-08T10:00:00Z".to_string(),
        block_time_unix: 1_796_724_000,
        proven_with: vec!["ML-DSA-65".to_string(), "SLH-DSA-SHAKE-192s".to_string()],
        attestation_status: "active".to_string(),
        external_existed_before: None,
        external_source: None,
        external_timestamps: 0,
        external_opentimestamps: 0,
    };
    let say = |path: &str| {
        let entry = object(&manifest, path);
        statement(&entry.role, &entry.protections, &anchored, &[])
    };
    assert_eq!(
        say("contratto.txt.p7m"),
        "the bytes of this file, including its RSA signature by CN=Mario Rossi (RSA test \
         signer),O=Viper test fixtures,C=IT dated "
            .to_string()
            + object(&manifest, "contratto.txt.p7m").protections[0].signatures[0]
                .claimed_signing_time
                .as_deref()
                .unwrap()
            + " by the signer's own clock, existed no later than 2026-12-08T10:00:00Z (block \
               1234 of viper-testnet-7), proven with ML-DSA-65 + SLH-DSA-SHAKE-192s, independent \
               of RSA."
    );
    assert_eq!(
        say("notes.txt"),
        "the bytes of this file existed no later than 2026-12-08T10:00:00Z (block 1234 of \
         viper-testnet-7), proven with ML-DSA-65 + SLH-DSA-SHAKE-192s."
    );
    let stamp = say("deeds/deed.txt.tsr");
    assert!(
        stamp.starts_with(
            "the bytes of this file, the ECDSA time-stamp by CN=Test Time-Stamping Authority \
             dated 2025-06-15T15:07:40Z over deeds/deed.txt, existed no later than"
        ),
        "{stamp}"
    );
    assert!(stamp.ends_with("independent of ECDSA."));
    let proof = say("hello-world.txt.ots");
    assert!(proof.contains("a complete OpenTimestamps proof over hello-world.txt"));
    assert!(!proof.contains("independent of"));

    // With an earlier generation, the earliest block is the one stated.
    let earlier = Anchored {
        generation: 1,
        block: 77,
        block_time: "2026-01-01T00:00:00Z".to_string(),
        block_time_unix: 1_767_225_600,
        ..anchored.clone()
    };
    let later = Anchored {
        generation: 2,
        proven_with: vec!["ML-DSA-87".to_string(), "SLH-DSA-SHAKE-256s".to_string()],
        ..anchored.clone()
    };
    let entry = object(&manifest, "notes.txt");
    let chained = statement(&entry.role, &entry.protections, &later, &[earlier]);
    assert!(
        chained.contains(
            "existed no later than 2026-01-01T00:00:00Z (block 77 of viper-testnet-7, generation \
             1 of 2 renewals), proven with ML-DSA-65 + SLH-DSA-SHAKE-192s"
        ),
        "{chained}"
    );
}

/// A PDF document time-stamp as PDF writers make it: `/Contents` reserved
/// larger than the token and padded with zeros (found against DSS 6.5.1 on
/// 2026-12-12, with a pyHanko PAdES-BASELINE-T file).
#[test]
fn a_document_time_stamp_padded_with_zeros_is_read_as_its_token() {
    const HOLE: usize = 8192;
    let head = b"%PDF-1.7\n1 0 obj\n<< /Type /DocTimeStamp /Filter /Adobe.PPKLite \
                 /SubFilter /ETSI.RFC3161 /ByteRange [0 0000000000 0000000000 0000000000] \
                 /Contents ";
    let tail = b" >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n";
    let (b, c, d) = (head.len(), head.len() + HOLE + 2, tail.len());
    let head = String::from_utf8(head.to_vec())
        .unwrap()
        .replace(
            "[0 0000000000 0000000000 0000000000]",
            &format!("[0 {b:010} {c:010} {d:010}]"),
        )
        .into_bytes();
    let mut signed = head.clone();
    signed.extend_from_slice(tail);
    let tsa = TestTsa::new(&[0x22; 32], "Test Time-Stamping Authority").unwrap();
    let response = tsa.stamp(&sha2::Sha256::digest(&signed).into(), SIGNING_TIME);
    let token = pqc_tsa::token::token_from_response(&response).unwrap();
    let mut hole = hex::encode(token);
    hole.push_str(&"0".repeat(HOLE - hole.len()));
    let mut pdf = head;
    pdf.push(b'<');
    pdf.extend_from_slice(hole.as_bytes());
    pdf.push(b'>');
    pdf.extend_from_slice(tail);

    let set = FileSet { files: Vec::new() };
    let detection = detect("stamped.pdf", &pdf, &set);
    let protection = &detection.protections[0];
    assert_eq!(protection.kind, "pdf-document-timestamp");
    assert_eq!(
        protection.covers,
        format!("bytes 0..{b} and {c}..{} of this file", c + d)
    );
    assert!(protection.timestamp.is_some());
    assert!(protection.notes.is_empty(), "{:?}", protection.notes);

    assert_eq!(super::detect::der_element(token), token);
    assert_eq!(
        super::detect::der_element(&[0x30, 0x80, 0, 0]),
        [0x30, 0x80, 0, 0]
    );
    assert_eq!(
        super::detect::der_element(&[0x30, 0x05, 1]),
        [0x30, 0x05, 1]
    );
}
