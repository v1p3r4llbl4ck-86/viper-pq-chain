// SPDX-License-Identifier: BUSL-1.1
//! `pqcd renew scan --dss` against a local server that answers as the REST
//! validation service of a DSS web application does. The answers are
//! written from the real ones of DSS 6.3 and 6.5.1 (`tests/fixtures/dss/`,
//! from runs against a DSS container and the demonstration bundle of the
//! Commission on 2026-12-12), whose reading is tested too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    body::Bytes,
    http::{header, StatusCode},
    response::IntoResponse,
    routing::post,
    Router,
};
use base64::Engine as _;
use pqc_tsa::testing::{rejection, signed_pdf, TestSigner, TestTsa};
use serde_json::{json, Value};
use sha2::Digest as _;

use super::dss::{self, DssOptions};
use super::manifest::{DssEntry, Manifest};
use super::*;

/// Real answers of DSS 6.3 (the `medaxtn/dss-api` image of the DSS
/// demonstrations): a CMS envelope of a test signer, and a PDF in which
/// that DSS found no signature.
const REAL_CMS: &[u8] =
    include_bytes!("../../../tests/fixtures/dss/dss-6.3-cms-indeterminate.json");
const REAL_PDF: &[u8] = include_bytes!("../../../tests/fixtures/dss/dss-6.3-pdf-no-signature.json");
/// Real answers of DSS 6.5.1 (the demonstration bundle of the Commission,
/// `dss-demo-bundle-6.5.1`): a PAdES signature made with pyHanko by a
/// throwaway signer, and a bare RFC 3161 token sent with the file it stamps.
const REAL_651_PADES: &[u8] =
    include_bytes!("../../../tests/fixtures/dss/dss-6.5.1-pades-indeterminate.json");
const REAL_651_TOKEN: &[u8] =
    include_bytes!("../../../tests/fixtures/dss/dss-6.5.1-timestamp-token.json");

const SIGNING_TIME: u64 = 1_750_000_000;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "pqcd-renew-dss-{label}-{}-{unique}",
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

/// One signature of a simple report, as DSS 6.3 writes it.
fn signature(id: &str, indication: &str, sub: Option<&str>, level: &str) -> Value {
    json!({
        "Signature": {
            "SigningTime": "2025-06-15T15:06:40Z",
            "BestSignatureTime": "2026-12-12T10:24:35Z",
            "SignedBy": "Anna Bianchi (test signer)",
            "SignatureLevel": { "value": level, "description": "level" },
            "SignatureScope": [],
            "Timestamps": null,
            "EvidenceRecords": null,
            "Filename": null,
            "CertificateChain": { "Certificate": [] },
            "Indication": indication,
            "SubIndication": sub,
            "AdESValidationDetails": { "Error": [], "Warning": [], "Info": [] },
            "QualificationDetails": null,
            "ExtensionPeriodMin": null,
            "ExtensionPeriodMax": null,
            "Id": id,
            "CounterSignature": null,
            "ParentId": null,
            "SignatureFormat": "CAdES-BASELINE-B"
        }
    })
}

fn timestamp(id: &str, indication: &str) -> Value {
    json!({
        "Id": id,
        "Indication": indication,
        "SubIndication": null,
        "ProductionTime": "2025-06-15T15:07:40Z",
        "ProducedBy": "Test Time-Stamping Authority",
        "TimestampLevel": { "value": "TSA", "description": "Time-stamp" }
    })
}

/// A whole answer, with the four members DSS 6.3 sends.
fn answer(document: &str, tokens: Vec<Value>) -> Vec<u8> {
    let count = tokens
        .iter()
        .filter(|t| t.get("Signature").is_some())
        .count();
    serde_json::to_vec_pretty(&json!({
        "validationReportDataHandler": "PD94bWwgdmVyc2lvbj0iMS4wIj8+PFZhbGlkYXRpb25SZXBvcnQvPg==",
        "DiagnosticData": { "DocumentName": document, "ValidationDate": "2026-12-12T10:24:35Z" },
        "SimpleReport": {
            "ValidationPolicy": { "PolicyName": "QES AdESQC TL based", "PolicyDescription": "..." },
            "DocumentName": document,
            "ValidSignaturesCount": 0,
            "SignaturesCount": count,
            "ContainerType": null,
            "PDFAInfo": null,
            "signatureOrTimestampOrEvidenceRecord": tokens,
            "Semantic": null,
            "ValidationTime": "2026-12-12T10:24:35Z"
        },
        "DetailedReport": { "BasicBuildingBlocks": [], "TLAnalysis": [] }
    }))
    .unwrap()
}

/// What the mock answers for a file, by the name it was sent under.
fn answer_for(name: &str) -> (StatusCode, Vec<u8>) {
    let ok = |tokens| (StatusCode::OK, answer(name, tokens));
    match name {
        "one.p7m" => ok(vec![signature("S-ONE", "TOTAL_PASSED", None, "QESig")]),
        "many.p7m" => {
            let mut first = signature(
                "S-FIRST",
                "INDETERMINATE",
                Some("OUT_OF_BOUNDS_NO_POE"),
                "AdESig",
            );
            first["Signature"]["Timestamps"] =
                json!({ "Timestamp": [timestamp("T-ON-FIRST", "PASSED")] });
            ok(vec![
                first,
                signature("S-SECOND", "TOTAL_PASSED", None, "QESig"),
                json!({ "Timestamp": timestamp("T-ALONE", "INDETERMINATE") }),
            ])
        }
        "indeterminate.p7m" => ok(vec![signature(
            "S-IND",
            "INDETERMINATE",
            Some("NO_CERTIFICATE_CHAIN_FOUND"),
            "N/A",
        )]),
        "failed.p7m" => ok(vec![signature(
            "S-FAIL",
            "TOTAL_FAILED",
            Some("HASH_FAILURE"),
            "N/A",
        )]),
        "deed.txt.p7s" => ok(vec![signature("S-DETACHED", "TOTAL_PASSED", None, "AdES")]),
        "deed.txt.tsr" | "deed.txt.tst" | "memo.txt.tsr" => ok(vec![
            json!({ "Timestamp": timestamp(&format!("T-{name}"), "INDETERMINATE") }),
        ]),
        "error.p7m" => (
            StatusCode::INTERNAL_SERVER_ERROR,
            b"A CMS file is expected : Not a valid CAdES file".to_vec(),
        ),
        "garbage.p7m" => (StatusCode::OK, b"<html><body>Login</body></html>".to_vec()),
        "huge.p7m" => (StatusCode::OK, vec![b' '; 64 * 1024]),
        _ => (StatusCode::NOT_FOUND, b"unexpected file".to_vec()),
    }
}

type Seen = Arc<Mutex<Vec<Value>>>;

/// The mock DSS on a local port: its base address and the requests it got.
async fn serve(delay: Duration) -> (String, Seen) {
    let seen: Seen = Arc::default();
    let log = seen.clone();
    let app = Router::new().route(
        "/services/rest/validation/validateSignature",
        post(move |headers: axum::http::HeaderMap, body: Bytes| {
            let log = log.clone();
            async move {
                assert_eq!(
                    headers.get(header::CONTENT_TYPE).unwrap(),
                    "application/json"
                );
                let request: Value = serde_json::from_slice(&body).unwrap();
                let name = request["signedDocument"]["name"]
                    .as_str()
                    .unwrap()
                    .to_string();
                log.lock().unwrap().push(request);
                tokio::time::sleep(delay).await;
                let (status, bytes) = answer_for(&name);
                (
                    status,
                    [
                        (header::CONTENT_TYPE, "application/json"),
                        (header::SERVER, "ESIG-DSS"),
                    ],
                    bytes,
                )
                    .into_response()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{address}"), seen)
}

fn signer() -> TestSigner {
    TestSigner::new(&[0x21; 32], "Anna Bianchi (test signer)").unwrap()
}

/// An encrypted PDF: a signed one whose trailer names an encryption
/// dictionary.
fn encrypted_pdf(signer: &TestSigner) -> Vec<u8> {
    let mut pdf = signed_pdf(signer, "Locked.", SIGNING_TIME);
    pdf.extend_from_slice(b"trailer\n<< /Size 9 /Root 1 0 R /Encrypt 8 0 R >>\n%%EOF\n");
    pdf
}

fn archive(dir: &Path) -> PathBuf {
    let root = dir.join("archive");
    std::fs::create_dir_all(&root).unwrap();
    let signer = signer();
    let write = |name: &str, bytes: &[u8]| std::fs::write(root.join(name), bytes).unwrap();
    for name in [
        "one.p7m",
        "many.p7m",
        "indeterminate.p7m",
        "failed.p7m",
        "error.p7m",
        "garbage.p7m",
        "huge.p7m",
    ] {
        write(
            name,
            &signer.sign(format!("content of {name}").as_bytes(), false, SIGNING_TIME),
        );
    }
    write(
        "zcopy-of-one.p7m",
        &std::fs::read(root.join("one.p7m")).unwrap(),
    );
    let deed = b"I leave the house to my daughter.\n";
    write("deed.txt", deed);
    write("deed.txt.p7s", &signer.sign(deed, true, SIGNING_TIME));
    write("locked.pdf", &encrypted_pdf(&signer));
    write("notes.txt", b"nothing signs this\n");
    root
}

fn options(url: &str) -> DssOptions {
    let mut options = DssOptions::new(url);
    options.max_answer = 1024 * 1024;
    options
}

async fn scan(root: &Path, out: &Path, options: DssOptions) -> Result<Manifest> {
    let mut request = ScanRequest::new(vec![root.to_path_buf()], out.to_path_buf());
    request.dss = Some(options);
    scan_package(request).await
}

fn entry<'a>(manifest: &'a Manifest, path: &str) -> &'a DssEntry {
    manifest
        .objects
        .iter()
        .find(|o| o.path == path)
        .unwrap_or_else(|| panic!("no object {path}"))
        .dss
        .as_ref()
        .unwrap_or_else(|| panic!("{path} has no DSS entry"))
}

fn indications(entry: &DssEntry) -> Vec<(String, Option<String>)> {
    entry
        .signatures
        .iter()
        .map(|v| (v.indication.clone(), v.sub_indication.clone()))
        .collect()
}

#[tokio::test]
async fn answers_are_kept_as_received_and_failures_are_recorded_per_file() {
    let dir = TempDir::new("scan");
    let root = archive(dir.path());
    let out = dir.path().join("package");
    let (url, seen) = serve(Duration::ZERO).await;
    let mut options = options(&url);
    options.max_answer = 32 * 1024;
    let manifest = scan(&root, &out, options).await.unwrap();

    // The record.
    let record = manifest.dss.as_ref().unwrap();
    assert_eq!(record.url, url);
    assert_eq!(
        record.endpoint,
        format!("{url}/services/rest/validation/validateSignature")
    );
    assert_eq!(record.transport, dss::TRANSPORT_HTTP_LOOPBACK);
    assert_eq!(record.server.as_deref(), Some("ESIG-DSS"));
    // one, its copy, many, indeterminate, failed, deed.txt.p7s; error,
    // garbage, huge; locked.pdf.
    assert_eq!(
        (record.reports, record.no_report, record.not_sent),
        (6, 3, 1)
    );
    assert_eq!(dss::DssContext::incomplete(record), 4);

    // What was sent: the files with a signature, once per distinct bytes,
    // under their own names, nothing else.
    let requests = seen.lock().unwrap().clone();
    let mut names: Vec<&str> = requests
        .iter()
        .map(|r| r["signedDocument"]["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "deed.txt.p7s",
            "error.p7m",
            "failed.p7m",
            "garbage.p7m",
            "huge.p7m",
            "indeterminate.p7m",
            "many.p7m",
            "one.p7m"
        ]
    );
    let one = requests
        .iter()
        .find(|r| r["signedDocument"]["name"] == "one.p7m")
        .unwrap();
    let sent = base64::engine::general_purpose::STANDARD
        .decode(one["signedDocument"]["bytes"].as_str().unwrap())
        .unwrap();
    assert_eq!(sent, std::fs::read(root.join("one.p7m")).unwrap());
    assert_eq!(one["originalDocuments"], json!([]));
    assert_eq!(one["tokenExtractionStrategy"], "NONE");
    let detached = requests
        .iter()
        .find(|r| r["signedDocument"]["name"] == "deed.txt.p7s")
        .unwrap();
    assert_eq!(detached["originalDocuments"][0]["name"], "deed.txt");
    assert_eq!(entry(&manifest, "deed.txt.p7s").originals, ["deed.txt"]);

    // One signature.
    let one = entry(&manifest, "one.p7m");
    assert_eq!(one.status, dss::STATUS_REPORT);
    assert_eq!(one.policy.as_deref(), Some("QES AdESQC TL based"));
    assert_eq!(one.validation_time.as_deref(), Some("2026-12-12T10:24:35Z"));
    assert_eq!(one.signatures.len(), 1);
    assert_eq!(one.signatures[0].id.as_deref(), Some("S-ONE"));
    assert_eq!(one.signatures[0].indication, "TOTAL_PASSED");
    assert_eq!(one.signatures[0].level.as_deref(), Some("QESig"));
    assert_eq!(
        one.signatures[0].format.as_deref(),
        Some("CAdES-BASELINE-B")
    );
    // The report is an object of the package, byte for byte the answer.
    let report_path = one.report.clone().unwrap();
    let stored = std::fs::read(out.join(&report_path)).unwrap();
    assert_eq!(stored, answer_for("one.p7m").1);
    let object = manifest
        .objects
        .iter()
        .find(|o| o.path == report_path)
        .unwrap();
    assert_eq!(object.role, dss::ROLE_DSS_REPORT);
    assert_eq!(object.location, LOCATION_PACKAGE);
    assert!(object.batch_index.is_some());
    assert_eq!(
        one.report_sha3_384.as_deref(),
        Some(object.sha3_384.as_str())
    );
    assert_eq!(one.report_size, Some(stored.len() as u64));
    // The same bytes under another name: asked once, the same entry.
    assert_eq!(entry(&manifest, "zcopy-of-one.p7m"), one);

    // Several signatures, and time-stamps on their own and on a signature.
    let many = entry(&manifest, "many.p7m");
    assert_eq!(
        indications(many),
        [
            (
                "INDETERMINATE".to_string(),
                Some("OUT_OF_BOUNDS_NO_POE".to_string())
            ),
            ("TOTAL_PASSED".to_string(), None)
        ]
    );
    assert_eq!(many.timestamps.len(), 2);
    assert_eq!(many.timestamps[0].parent.as_deref(), Some("S-FIRST"));
    assert_eq!(many.timestamps[1].id.as_deref(), Some("T-ALONE"));
    assert_eq!(many.timestamps[1].indication, "INDETERMINATE");
    assert_eq!(
        many.timestamps[1].signed_by.as_deref(),
        Some("Test Time-Stamping Authority")
    );

    // INDETERMINATE and TOTAL_FAILED are recorded as the DSS says them.
    assert_eq!(
        indications(entry(&manifest, "indeterminate.p7m")),
        [(
            "INDETERMINATE".to_string(),
            Some("NO_CERTIFICATE_CHAIN_FOUND".to_string())
        )]
    );
    let failed = entry(&manifest, "failed.p7m");
    assert_eq!(failed.status, dss::STATUS_REPORT);
    assert_eq!(
        indications(failed),
        [("TOTAL_FAILED".to_string(), Some("HASH_FAILURE".to_string()))]
    );

    // Failures: recorded for the file, with the reason, and no report.
    let error = entry(&manifest, "error.p7m");
    assert_eq!(error.status, dss::STATUS_NO_REPORT);
    assert_eq!(
        error.reason.as_deref(),
        Some("HTTP 500: A CMS file is expected : Not a valid CAdES file")
    );
    assert!(error.report.is_none() && error.signatures.is_empty());
    let garbage = entry(&manifest, "garbage.p7m");
    assert_eq!(garbage.status, dss::STATUS_NO_REPORT);
    assert!(garbage
        .reason
        .as_deref()
        .unwrap()
        .starts_with("the answer is not a DSS validation report: not JSON"));
    let huge = entry(&manifest, "huge.p7m");
    assert_eq!(huge.status, dss::STATUS_NO_REPORT);
    assert_eq!(
        huge.reason.as_deref(),
        Some("the answer is larger than 32768 bytes: not kept")
    );
    let reports: Vec<_> = std::fs::read_dir(out.join(dss::DSS_DIR)).unwrap().collect();
    assert_eq!(reports.len(), 5, "one report per distinct file answered");

    // The encrypted PDF was not sent.
    let locked = entry(&manifest, "locked.pdf");
    assert_eq!(locked.status, dss::STATUS_NOT_SENT);
    assert!(locked.reason.as_deref().unwrap().contains("encrypted PDF"));
    assert!(locked.asked_at.is_none());

    // A file with no signature has no entry.
    let notes = manifest
        .objects
        .iter()
        .find(|o| o.path == "notes.txt")
        .unwrap();
    assert!(notes.dss.is_none());

    // The manifest reads back.
    let reread = read_manifest(&out.join(MANIFEST_FILE)).unwrap();
    assert_eq!(reread, manifest);
}

#[tokio::test]
async fn a_dss_that_does_not_answer_in_time_gives_no_report() {
    let dir = TempDir::new("timeout");
    let root = dir.path().join("archive");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        root.join("one.p7m"),
        signer().sign(b"slow", false, SIGNING_TIME),
    )
    .unwrap();
    let (url, seen) = serve(Duration::from_secs(5)).await;
    let mut options = options(&url);
    options.timeout = Duration::from_secs(1);
    let manifest = scan(&root, &dir.path().join("package"), options)
        .await
        .unwrap();
    let one = entry(&manifest, "one.p7m");
    assert_eq!(one.status, dss::STATUS_NO_REPORT);
    assert_eq!(one.reason.as_deref(), Some("no answer within 1 s"));
    assert!(one.asked_at.is_some());
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert_eq!(
        dss::DssContext::incomplete(manifest.dss.as_ref().unwrap()),
        1
    );
}

#[tokio::test]
async fn a_dss_that_cannot_be_reached_gives_no_report() {
    let dir = TempDir::new("unreachable");
    let root = dir.path().join("archive");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        root.join("one.p7m"),
        signer().sign(b"nobody", false, SIGNING_TIME),
    )
    .unwrap();
    // A port that was free a moment ago and has nobody listening.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let manifest = scan(
        &root,
        &dir.path().join("package"),
        options(&format!("http://127.0.0.1:{port}")),
    )
    .await
    .unwrap();
    let one = entry(&manifest, "one.p7m");
    assert_eq!(one.status, dss::STATUS_NO_REPORT);
    assert!(
        one.reason
            .as_deref()
            .unwrap()
            .starts_with("the DSS could not be reached"),
        "{:?}",
        one.reason
    );
}

#[tokio::test]
async fn plain_http_is_refused_to_an_address_that_is_not_loopback() {
    let check = |url: &str, insecure: bool| {
        let mut options = DssOptions::new(url);
        options.insecure_http = insecure;
        dss::target(&options)
    };
    let refused = check("http://192.0.2.10:8080", false).unwrap_err();
    assert!(refused.to_string().contains("loopback"), "{refused}");
    assert!(check("http://dss.example:8080", false).is_err());
    assert!(check("http://localhost:8080", false).is_err());
    assert!(check("ftp://127.0.0.1/", false).is_err());
    assert!(check("https://user:secret@dss.example/", false).is_err());
    let allowed = check("http://192.0.2.10:8080", true).unwrap();
    assert_eq!(allowed.transport, dss::TRANSPORT_HTTP_ALLOWED);
    let loopback = check("http://[::1]:8080/", false).unwrap();
    assert_eq!(loopback.transport, dss::TRANSPORT_HTTP_LOOPBACK);
    assert_eq!(
        loopback.endpoint.as_str(),
        "http://[::1]:8080/services/rest/validation/validateSignature"
    );
    let https = check("https://dss.example/dss", false).unwrap();
    assert_eq!(https.transport, dss::TRANSPORT_HTTPS);
    assert_eq!(
        https.endpoint.as_str(),
        "https://dss.example/dss/services/rest/validation/validateSignature"
    );
    let full = check(
        "https://dss.example/services/rest/validation/validateSignature",
        false,
    )
    .unwrap();
    assert_eq!(
        full.endpoint.as_str(),
        "https://dss.example/services/rest/validation/validateSignature"
    );

    // The scan stops before anything is read or sent, and writes nothing.
    let dir = TempDir::new("refused");
    let root = archive(dir.path());
    let out = dir.path().join("package");
    let err = scan(&root, &out, DssOptions::new("http://192.0.2.10:8080"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("loopback"), "{err}");
    assert!(!out.exists());
}

#[tokio::test]
async fn verify_reads_the_reports_again_and_detects_a_tampered_one() {
    let dir = TempDir::new("verify");
    let root = archive(dir.path());
    let out = dir.path().join("package");
    let (url, _) = serve(Duration::ZERO).await;
    let manifest = scan(&root, &out, options(&url)).await.unwrap();
    let record = manifest.dss.as_ref().unwrap();
    let recorded = entry(&manifest, "many.p7m").clone();

    // Untouched: read again from the package, as the manifest says.
    let outcome = dss::reproduce(&out, &manifest.objects, &recorded, Some(record));
    assert!(
        outcome.reproduced && outcome.failure.is_none(),
        "{outcome:?}"
    );
    assert_eq!(outcome.signatures, recorded.signatures);
    assert_eq!(outcome.timestamps, recorded.timestamps);
    assert_eq!(outcome.dss_url.as_deref(), Some(url.as_str()));

    // A manifest that says something else: the report is what is shown.
    let mut edited = recorded.clone();
    edited.signatures[0].indication = "TOTAL_PASSED".to_string();
    let outcome = dss::reproduce(&out, &manifest.objects, &edited, Some(record));
    assert!(outcome.reproduced);
    assert!(outcome
        .failure
        .as_deref()
        .unwrap()
        .contains("does not repeat"));
    let lines = dss::outcome_lines(&outcome);
    assert!(lines[0].starts_with("    DSS report: the manifest does not repeat"));
    assert!(lines[2].contains("INDETERMINATE"), "{lines:?}");
    assert_eq!(outcome.signatures[0].indication, "INDETERMINATE");

    // A report changed in the package.
    let report = recorded.report.clone().unwrap();
    let path = out.join(&report);
    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replace("INDETERMINATE", "TOTAL_PASSED");
    std::fs::write(&path, text).unwrap();
    let outcome = dss::reproduce(&out, &manifest.objects, &recorded, Some(record));
    assert!(!outcome.reproduced);
    assert!(outcome
        .failure
        .as_deref()
        .unwrap()
        .contains("is not the report that was received and anchored"));
    assert!(outcome.signatures.is_empty());
    let lines = dss::outcome_lines(&outcome);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("report NOT REPRODUCED: "), "{lines:?}");

    // And `verify` fails the report as a changed member of the package.
    let package = Package::open(&out, None).unwrap();
    let checked = verify_package(&package, &VerifyOptions::default(), None).unwrap();
    let file = checked.files.iter().find(|f| f.path == report).unwrap();
    assert!(!file.verified);
    assert!(
        file.failure.as_deref().unwrap().starts_with("CHANGED"),
        "{:?}",
        file.failure
    );
    // The other reports are intact: they fail only for want of evidence.
    let other = entry(&manifest, "one.p7m").report.clone().unwrap();
    let file = checked.files.iter().find(|f| f.path == other).unwrap();
    assert!(file.failure.as_deref().unwrap().starts_with("NOT ANCHORED"));
}

#[test]
fn the_real_answers_of_dss_6_3_are_read() {
    let cms = dss::read_report(REAL_CMS).unwrap();
    assert_eq!(cms.policy.as_deref(), Some("QES AdESQC TL based"));
    assert_eq!(cms.validation_time.as_deref(), Some("2026-12-12T10:24:35Z"));
    assert_eq!(cms.signatures.len(), 1);
    let signature = &cms.signatures[0];
    assert_eq!(signature.indication, "INDETERMINATE");
    assert_eq!(
        signature.sub_indication.as_deref(),
        Some("NO_CERTIFICATE_CHAIN_FOUND")
    );
    assert_eq!(signature.level.as_deref(), Some("N/A"));
    assert_eq!(signature.format.as_deref(), Some("CMS-NOT-ETSI"));
    assert_eq!(
        signature.signed_by.as_deref(),
        Some("Firmatario di Prova (RSA)")
    );
    assert_eq!(signature.time.as_deref(), Some("2026-12-08T13:37:13Z"));
    assert!(signature.id.as_deref().unwrap().starts_with("S-"));

    let pdf = dss::read_report(REAL_PDF).unwrap();
    assert!(pdf.signatures.is_empty() && pdf.timestamps.is_empty());
    assert_eq!(pdf.validation_time.as_deref(), Some("2026-12-12T10:24:26Z"));
}

#[test]
fn the_real_answers_of_dss_6_5_1_are_read() {
    let pades = dss::read_report(REAL_651_PADES).unwrap();
    assert_eq!(pades.policy.as_deref(), Some("QES AES/QC AES TL based"));
    assert_eq!(
        pades.validation_time.as_deref(),
        Some("2026-12-12T11:03:31Z")
    );
    assert!(pades.timestamps.is_empty());
    assert_eq!(pades.signatures.len(), 1);
    let signature = &pades.signatures[0];
    assert_eq!(signature.indication, "INDETERMINATE");
    assert_eq!(
        signature.sub_indication.as_deref(),
        Some("NO_CERTIFICATE_CHAIN_FOUND")
    );
    assert_eq!(signature.level.as_deref(), Some("N/A"));
    assert_eq!(signature.format.as_deref(), Some("PAdES-BASELINE-B"));
    assert_eq!(signature.signed_by.as_deref(), Some("Throwaway signer"));
    assert_eq!(signature.time.as_deref(), Some("2026-12-12T11:02:34Z"));
    assert!(signature.id.as_deref().unwrap().starts_with("S-"));

    // A token on its own is a `Timestamp` of the list, not a signature.
    let token = dss::read_report(REAL_651_TOKEN).unwrap();
    assert_eq!(token.policy.as_deref(), Some("QES AES/QC AES TL based"));
    assert_eq!(
        token.validation_time.as_deref(),
        Some("2026-12-12T11:03:33Z")
    );
    assert!(token.signatures.is_empty());
    assert_eq!(token.timestamps.len(), 1);
    let stamp = &token.timestamps[0];
    assert_eq!(stamp.indication, "INDETERMINATE");
    assert_eq!(
        stamp.sub_indication.as_deref(),
        Some("NO_CERTIFICATE_CHAIN_FOUND")
    );
    assert_eq!(stamp.level.as_deref(), Some("N/A"));
    assert_eq!(stamp.format, None);
    assert_eq!(stamp.signed_by.as_deref(), Some("Throwaway tsa"));
    assert_eq!(stamp.time.as_deref(), Some("2026-12-12T11:02:12Z"));
    assert_eq!(stamp.parent, None);
    assert!(stamp.id.as_deref().unwrap().starts_with("T-"));
}

fn decode(value: &Value) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(value.as_str().unwrap())
        .unwrap()
}

#[tokio::test]
async fn a_time_stamp_response_is_sent_as_its_token_with_the_stamped_file() {
    let dir = TempDir::new("tsr");
    let root = dir.path().join("archive");
    std::fs::create_dir_all(&root).unwrap();
    let write = |name: &str, bytes: &[u8]| std::fs::write(root.join(name), bytes).unwrap();
    let tsa = TestTsa::new(&[0x22; 32], "Test Time-Stamping Authority").unwrap();
    let deed = b"I leave the house to my daughter.\n";
    let response = tsa.stamp(&sha2::Sha256::digest(deed).into(), SIGNING_TIME + 60);
    let token = pqc_tsa::token::token_from_response(&response)
        .unwrap()
        .to_vec();
    assert!(token.len() < response.len());
    write("deed.txt", deed);
    write("deed.txt.tsr", &response);
    // The bare token of the same response: sent as it is.
    write("deed.txt.tst", &token);
    // A response in base64, as detection reads it.
    let memo = b"Call the notary on Monday.\n";
    let memo_response = tsa.stamp(&sha2::Sha256::digest(memo).into(), SIGNING_TIME + 120);
    let memo_token = pqc_tsa::token::token_from_response(&memo_response)
        .unwrap()
        .to_vec();
    write("memo.txt", memo);
    write(
        "memo.txt.tsr",
        base64::engine::general_purpose::STANDARD
            .encode(&memo_response)
            .as_bytes(),
    );
    // A response in which nothing was granted.
    write("refused.tsr", &rejection("the authority is closed"));

    let out = dir.path().join("package");
    let (url, seen) = serve(Duration::ZERO).await;
    let manifest = scan(&root, &out, options(&url)).await.unwrap();
    let record = manifest.dss.as_ref().unwrap();
    assert_eq!(
        (record.reports, record.no_report, record.not_sent),
        (3, 0, 1)
    );

    let requests = seen.lock().unwrap().clone();
    let request = |name: &str| {
        requests
            .iter()
            .find(|r| r["signedDocument"]["name"] == name)
            .unwrap_or_else(|| panic!("{name} was not sent"))
            .clone()
    };
    assert_eq!(requests.len(), 3);

    // The response: its token went, with the file it stamps.
    let tsr = request("deed.txt.tsr");
    assert_eq!(decode(&tsr["signedDocument"]["bytes"]), token);
    assert_eq!(tsr["originalDocuments"][0]["name"], "deed.txt");
    assert_eq!(decode(&tsr["originalDocuments"][0]["bytes"]), deed);
    let entry_tsr = entry(&manifest, "deed.txt.tsr");
    assert_eq!(entry_tsr.status, dss::STATUS_REPORT);
    assert_eq!(entry_tsr.sent.as_deref(), Some(dss::SENT_TIME_STAMP_TOKEN));
    assert_eq!(entry_tsr.sent_as.as_deref(), Some("deed.txt.tsr"));
    assert_eq!(entry_tsr.originals, ["deed.txt"]);
    assert!(entry_tsr.signatures.is_empty());
    assert_eq!(entry_tsr.timestamps.len(), 1);
    assert_eq!(
        entry_tsr.timestamps[0].id.as_deref(),
        Some("T-deed.txt.tsr")
    );
    // The report stays the answer, byte for byte.
    let stored = std::fs::read(out.join(entry_tsr.report.as_deref().unwrap())).unwrap();
    assert_eq!(stored, answer_for("deed.txt.tsr").1);

    // The bare token: the file as it is.
    let tst = request("deed.txt.tst");
    assert_eq!(decode(&tst["signedDocument"]["bytes"]), token);
    assert_eq!(tst["originalDocuments"][0]["name"], "deed.txt");
    let entry_tst = entry(&manifest, "deed.txt.tst");
    assert_eq!(entry_tst.sent, None);
    assert_eq!(entry_tst.originals, ["deed.txt"]);

    // The response in base64: its token, decoded.
    let armoured = request("memo.txt.tsr");
    assert_eq!(decode(&armoured["signedDocument"]["bytes"]), memo_token);
    assert_eq!(armoured["originalDocuments"][0]["name"], "memo.txt");
    assert_eq!(
        entry(&manifest, "memo.txt.tsr").sent.as_deref(),
        Some(dss::SENT_TIME_STAMP_TOKEN)
    );

    // Nothing granted: nothing sent, and why.
    let refused = entry(&manifest, "refused.tsr");
    assert_eq!(refused.status, dss::STATUS_NOT_SENT);
    assert!(
        refused
            .reason
            .as_deref()
            .unwrap()
            .contains("granted no time-stamp"),
        "{:?}",
        refused.reason
    );
    assert!(refused.asked_at.is_none() && refused.sent.is_none());

    // The manifest reads back, and `verify` says what was sent.
    let reread = read_manifest(&out.join(MANIFEST_FILE)).unwrap();
    assert_eq!(reread, manifest);
    let outcome = dss::reproduce(&out, &manifest.objects, entry_tsr, Some(record));
    assert!(outcome.reproduced && outcome.failure.is_none());
    assert_eq!(outcome.sent.as_deref(), Some(dss::SENT_TIME_STAMP_TOKEN));
    assert!(dss::sent_note(outcome.sent.as_deref()).contains("time-stamp token"));
    assert_eq!(dss::sent_note(None), "");
    // What `verify` prints: the DSS's words, what was sent, and whose they are.
    let lines = dss::outcome_lines(&outcome);
    assert!(
        lines[0].contains(&format!("what the DSS at {url} answered on"))
            && lines[0].contains("not a judgement of this program")
            && lines[0].ends_with("[sent: the time-stamp token taken out of the response]:"),
        "{lines:?}"
    );
    assert_eq!(
        lines[1],
        "      time-stamp T-deed.txt.tsr: INDETERMINATE; level TSA; by Test Time-Stamping \
         Authority; dated 2025-06-15T15:07:40Z"
    );
    let plain = dss::reproduce(
        &out,
        &manifest.objects,
        entry(&manifest, "deed.txt.tst"),
        Some(record),
    );
    assert!(!dss::outcome_lines(&plain)[0].contains("[sent:"));
    let refused_lines = dss::outcome_lines(&dss::reproduce(
        &out,
        &manifest.objects,
        refused,
        Some(record),
    ));
    assert!(
        refused_lines[0].starts_with("    NOT SENT to the DSS: a time-stamp response"),
        "{refused_lines:?}"
    );
}

#[test]
fn what_is_sent_for_a_file() {
    let tsa = TestTsa::new(&[0x22; 32], "Test Time-Stamping Authority").unwrap();
    let response = tsa.stamp(&[7u8; 32], SIGNING_TIME);
    let token = pqc_tsa::token::token_from_response(&response)
        .unwrap()
        .to_vec();
    assert_eq!(
        dss::payload("a.tsr", &response),
        dss::Payload::Token(token.clone())
    );
    assert_eq!(dss::payload("a.tst", &token), dss::Payload::File);
    assert!(matches!(
        dss::payload("b.tsr", &rejection("no")),
        dss::Payload::NoToken(_)
    ));
    let signer = signer();
    assert_eq!(
        dss::payload("c.p7m", &signer.sign(b"x", false, SIGNING_TIME)),
        dss::Payload::File
    );
    assert_eq!(dss::payload("d.txt", b"plain"), dss::Payload::File);
    // A manifest written before `sent` existed reads, without it.
    let old: DssEntry = serde_json::from_str(r#"{"status":"report"}"#).unwrap();
    assert_eq!(old.sent, None);
    assert!(!serde_json::to_string(&old).unwrap().contains("sent"));
}

#[test]
fn what_is_not_a_report_is_refused() {
    assert!(dss::read_report(b"").is_err());
    assert!(dss::read_report(b"[1, 2]").is_err());
    assert_eq!(
        dss::read_report(b"{\"diagnosticData\": {}}").unwrap_err(),
        "no simple report"
    );
    // A signature without an indication is not a usable answer.
    let mut token = signature("S-X", "TOTAL_PASSED", None, "QESig");
    token["Signature"]
        .as_object_mut()
        .unwrap()
        .remove("Indication");
    let bytes = answer("x.p7m", vec![token]);
    assert!(dss::read_report(&bytes)
        .unwrap_err()
        .contains("without an indication"));
    // Java names (`simpleReport`, dates in milliseconds) are read too.
    let java = json!({
        "simpleReport": {
            "ValidationTime": 1_765_535_075_000_u64,
            "signatureOrTimestamp": [signature("S-J", "TOTAL_FAILED", Some("SIG_CRYPTO_FAILURE"), "N/A")]
        }
    });
    let reading = dss::read_report(&serde_json::to_vec(&java).unwrap()).unwrap();
    assert_eq!(
        reading.validation_time.as_deref(),
        Some("2025-12-12T10:24:35Z")
    );
    assert_eq!(reading.signatures[0].indication, "TOTAL_FAILED");
}

#[test]
fn encrypted_pdfs_are_recognised() {
    let signer = signer();
    assert!(dss::is_encrypted_pdf(&encrypted_pdf(&signer)));
    assert!(!dss::is_encrypted_pdf(&signed_pdf(
        &signer,
        "Open.",
        SIGNING_TIME
    )));
    assert!(dss::is_encrypted_pdf(
        b"%PDF-1.7\n...trailer<</Encrypt<</Filter/Standard>>>>"
    ));
    // `/Encrypt` outside a PDF, or as the start of another name.
    assert!(!dss::is_encrypted_pdf(b"plain text /Encrypt 1 0 R"));
    assert!(!dss::is_encrypted_pdf(b"%PDF-1.7\n/EncryptedPayload 3 0 R"));
}
