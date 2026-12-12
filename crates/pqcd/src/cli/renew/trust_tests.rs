// SPDX-License-Identifier: BUSL-1.1
//! `pqcd renew scan --eu-trust` on the toy lists of
//! `viper-trustlist/tests/fixtures` (a toy list of the lists, the toy list
//! of the territory XX), served by a local HTTP server. The whole flow with
//! a node and the binary is in `tests/renew_e2e.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::{
    body::Bytes,
    http::StatusCode,
    routing::{get, post},
    Router,
};
use viper_trustlist::{revocation::ocsp_request, x509::Certificate};

use super::detect::{detect, FileSet};
use super::manifest::{Manifest, TrustEntry};
use super::trust::{self, TrustContext, TrustOptions};
use super::*;

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!(
            "../../../../viper-trustlist/tests/fixtures/",
            $name
        ))
        .as_slice()
    };
}

const LOTL: &[u8] = fixture!("lotl.xml");
const LOTL_NEXT: &[u8] = fixture!("lotl-next.xml");
const TSL_XX: &[u8] = fixture!("tsl-xx.xml");
const SIGNED: [(&str, &[u8]); 7] = [
    ("qualified.p7m", fixture!("signed-qualified.p7m")),
    ("direct.p7m", fixture!("signed-direct.p7m")),
    ("revoked.p7m", fixture!("signed-revoked.p7m")),
    ("rogue.p7m", fixture!("signed-rogue.p7m")),
    ("withdrawn.p7m", fixture!("signed-withdrawn.p7m")),
    ("plain.p7m", fixture!("signed-plain.p7m")),
    ("ec.p7m", fixture!("signed-ec.p7m")),
];

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let unique = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "pqcd-renew-trust-{label}-{}-{unique}",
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

fn lotl_pins() -> Vec<Vec<u8>> {
    viper_trustlist::pem_certificates(include_str!(
        "../../../../viper-trustlist/tests/fixtures/lotl-signer.pem"
    ))
}

#[derive(Clone, Copy, Default)]
struct Served {
    /// The list of the lists is the next one.
    next_lotl: bool,
    /// The responder of the qualified CA answers with an expired answer.
    stale_ocsp: bool,
}

/// The lists, the responders and the CRL of the fixtures on a local port.
async fn serve(served: Served) -> String {
    let cert = |der: &[u8]| Certificate::parse(der).unwrap();
    let qca = cert(fixture!("qca.der"));
    let sub = cert(fixture!("qca-sub.der"));
    let for_direct = ocsp_request(&cert(fixture!("signer-direct.der")), &qca).unwrap();
    let for_revoked = ocsp_request(&cert(fixture!("signer-revoked.der")), &qca).unwrap();
    let for_qualified = ocsp_request(&cert(fixture!("signer-qualified.der")), &sub).unwrap();
    let requests = Arc::new((for_direct, for_revoked, for_qualified));
    let qca_requests = requests.clone();
    let app = Router::new()
        .route(
            "/lotl.xml",
            get(move || async move {
                if served.next_lotl {
                    LOTL_NEXT
                } else {
                    LOTL
                }
            }),
        )
        .route("/tsl-xx.xml", get(|| async { TSL_XX }))
        .route("/qca.crl", get(|| async { fixture!("qca.crl") }))
        .route(
            "/qca",
            post(move |body: Bytes| async move {
                if body.as_ref() == qca_requests.0.as_slice() {
                    Ok(if served.stale_ocsp {
                        fixture!("ocsp-direct-stale.der")
                    } else {
                        fixture!("ocsp-direct-good.der")
                    })
                } else if body.as_ref() == qca_requests.1.as_slice() {
                    Ok(fixture!("ocsp-revoked.der"))
                } else {
                    Err(StatusCode::BAD_REQUEST)
                }
            }),
        )
        .route(
            "/sub",
            post(move |body: Bytes| async move {
                if body.as_ref() == requests.2.as_slice() {
                    Ok(fixture!("ocsp-qualified-good.der"))
                } else {
                    Err(StatusCode::BAD_REQUEST)
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{address}/")
}

fn options(cache: &Path, server: Option<&str>) -> TrustOptions {
    TrustOptions {
        offline: server.is_none(),
        cache: cache.to_path_buf(),
        lotl_url: "https://lists.fixtures.invalid/lotl.xml".to_string(),
        lotl_certs: lotl_pins(),
        mirrors: server
            .map(|base| {
                [
                    "https://lists.fixtures.invalid/",
                    "http://ocsp.fixtures.invalid/",
                    "http://crl.fixtures.invalid/",
                ]
                .into_iter()
                .map(|prefix| (prefix.to_string(), base.to_string()))
                .collect()
            })
            .unwrap_or_default(),
    }
}

fn documents(dir: &Path) -> PathBuf {
    let root = dir.join("documents");
    std::fs::create_dir_all(&root).unwrap();
    for (name, bytes) in SIGNED {
        std::fs::write(root.join(name), bytes).unwrap();
    }
    root
}

async fn scan(root: &Path, out: &Path, options: &TrustOptions) -> Result<Manifest> {
    let mut plan = plan_fresh(&[root.to_path_buf()], out)?;
    let context = add_trust(&mut plan, options).await?;
    build_package_with(plan, out, false, Some(&context), None)
}

fn trust_of<'a>(manifest: &'a Manifest, path: &str) -> &'a TrustEntry {
    manifest
        .objects
        .iter()
        .find(|o| o.path == path)
        .unwrap_or_else(|| panic!("no object {path}"))
        .protections[0]
        .signatures[0]
        .trust
        .as_ref()
        .unwrap_or_else(|| panic!("{path} was not judged"))
}

fn classes(manifest: &Manifest) -> Vec<(String, String)> {
    SIGNED
        .iter()
        .map(|(name, _)| (name.to_string(), trust_of(manifest, name).class.clone()))
        .collect()
}

fn expect_classes(manifest: &Manifest, expected: &[(&str, &str)]) {
    let got = classes(manifest);
    let want: Vec<(String, String)> = expected
        .iter()
        .map(|(n, c)| (n.to_string(), c.to_string()))
        .collect();
    assert_eq!(got, want);
}

#[tokio::test]
async fn signers_are_classified_and_the_package_reproduces_it_offline() {
    let dir = TempDir::new("online");
    let root = documents(dir.path());
    let out = dir.path().join("package");
    let server = serve(Served::default()).await;
    let manifest = scan(
        &root,
        &out,
        &options(&dir.path().join("cache"), Some(&server)),
    )
    .await
    .unwrap();

    expect_classes(
        &manifest,
        &[
            ("qualified.p7m", "eu-trusted-qualified"),
            ("direct.p7m", "eu-trusted"),
            ("revoked.p7m", "revoked"),
            ("rogue.p7m", "chain-not-trusted"),
            ("withdrawn.p7m", "service-not-approved"),
            // Listed, and its certificate names no responder and no CRL.
            ("plain.p7m", "revocation-unchecked"),
            ("ec.p7m", "eu-trusted-qualified"),
        ],
    );
    let qualified = trust_of(&manifest, "qualified.p7m");
    assert_eq!(qualified.reference_time_source, "claimed-signing-time");
    assert_eq!(qualified.qualified_certificate_claimed, Some(true));
    assert_eq!(qualified.path.len(), 2);
    let service = qualified.service.as_ref().unwrap();
    assert_eq!(
        (service.territory.as_str(), service.list_sequence_number),
        ("XX", 42)
    );
    assert_eq!(service.name, "Test qualified certificates");
    assert_eq!(service.status_at_time.as_deref(), Some("granted"));
    assert_eq!(
        service.status_since.as_deref(),
        Some("2021-01-01T00:00:00Z")
    );
    let answer = qualified.revocation.as_ref().unwrap();
    assert_eq!(
        (answer.source.as_str(), answer.status.as_str()),
        ("ocsp", "good")
    );
    assert!(answer.signed_by.contains("Test OCSP responder"));
    assert_eq!(answer.this_update, "2026-12-01T12:00:00Z");
    // No responder in the certificate: the CRL answers.
    let ec = trust_of(&manifest, "ec.p7m").revocation.as_ref().unwrap();
    assert_eq!((ec.source.as_str(), ec.status.as_str()), ("crl", "good"));
    let revoked = trust_of(&manifest, "revoked.p7m");
    assert_eq!(
        revoked.revocation.as_ref().unwrap().revoked_at.as_deref(),
        Some("2026-06-01T08:00:00Z")
    );
    assert!(revoked.detail.contains("revoked on 2026-06-01T08:00:00Z"));
    assert!(trust_of(&manifest, "withdrawn.p7m")
        .detail
        .contains("withdrawn"));
    assert!(trust_of(&manifest, "plain.p7m")
        .detail
        .contains("names no OCSP responder and no CRL"));
    assert!(trust_of(&manifest, "rogue.p7m").service.is_none());

    // The record: what was read, what was kept.
    let record = manifest.trust.as_ref().unwrap();
    assert_eq!(record.mode, "online");
    assert_eq!(
        (record.lotl.territory.as_str(), record.lotl.sequence_number),
        ("EU", 1)
    );
    assert!(
        record.lotl_signer.contains("--lotl-cert"),
        "{}",
        record.lotl_signer
    );
    assert_eq!(record.lists.len(), 1);
    assert_eq!(record.lists[0].path.as_deref(), Some("trust/tsl-XX.xml"));
    assert_eq!(record.lists[0].sequence_number, 42);
    // The rogue signer made the scan look in every list; YY is not served.
    assert_eq!(record.lists_not_loaded.len(), 1);
    assert_eq!(record.lists_not_loaded[0].territory, "YY");
    assert_eq!(record.revocation_files.len(), 4);
    assert_eq!(record.revocation_not_checked.len(), 1);

    // The files relied on are objects of the batch, in the package.
    for path in ["trust/eu-lotl.xml", "trust/tsl-XX.xml"] {
        let object = manifest.objects.iter().find(|o| o.path == path).unwrap();
        assert_eq!(
            (object.location.as_str(), object.role.as_str()),
            ("package", "trust-list")
        );
        assert!(object.batch_index.is_some());
        assert!(out.join(path).is_file());
    }
    let answers: Vec<_> = manifest
        .objects
        .iter()
        .filter(|o| o.role == "revocation-answer")
        .collect();
    assert_eq!(answers.len(), 4);
    assert!(answers.iter().all(|o| out.join(&o.path).is_file()));
    assert_eq!(read_manifest(&out.join(MANIFEST_FILE)).unwrap(), manifest);

    // From the package alone, with no server: the same judgement of every
    // signature.
    let context = TrustContext::from_package(&out, record, &lotl_pins()).unwrap();
    for (name, bytes) in SIGNED {
        let detection = detect(name, bytes, &FileSet::default());
        let again = context.judge(
            &detection.protections[0].signatures[0],
            &detection.certificates,
        );
        assert_eq!(&again, trust_of(&manifest, name), "{name}");
    }

    // The toy list of the lists is not signed by the Commission.
    let err = TrustContext::from_package(&out, record, &[]).err().unwrap();
    assert!(err.contains("--lotl-cert"), "{err}");
    // A list changed in the package is not a list any more.
    let list = out.join("trust/tsl-XX.xml");
    let text = std::fs::read_to_string(&list).unwrap();
    std::fs::write(
        &list,
        text.replacen("Svcstatus/withdrawn", "Svcstatus/granted", 1),
    )
    .unwrap();
    let err = TrustContext::from_package(&out, record, &lotl_pins())
        .err()
        .unwrap();
    assert!(err.contains("the list of XX in the package"), "{err}");
    std::fs::write(&list, text).unwrap();
    // A revocation answer swapped for another one is not accepted: the
    // signature is then "revocation unchecked", never "good".
    let of = |name: &str| {
        let sha = &trust_of(&manifest, name).path[0];
        out.join(format!("trust/revocation/{sha}.ocsp"))
    };
    std::fs::copy(of("direct.p7m"), of("revoked.p7m")).unwrap();
    let context = TrustContext::from_package(&out, record, &lotl_pins()).unwrap();
    let detection = detect("revoked.p7m", SIGNED[2].1, &FileSet::default());
    let swapped = context.judge(
        &detection.protections[0].signatures[0],
        &detection.certificates,
    );
    assert_eq!(swapped.class, "revocation-unchecked");
    assert!(
        swapped.detail.contains("not accepted"),
        "{}",
        swapped.detail
    );
}

#[tokio::test]
async fn offline_the_lists_come_from_the_cache_and_revocation_is_not_checked() {
    let dir = TempDir::new("offline");
    let root = documents(dir.path());
    let cache = dir.path().join("cache");

    // Nothing cached: nothing to go on, and the message says what to do.
    let err = scan(&root, &dir.path().join("none"), &options(&cache, None))
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("--offline"), "{err:#}");

    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join("eu-lotl.xml"), LOTL).unwrap();
    std::fs::write(cache.join("tsl-XX.xml"), TSL_XX).unwrap();
    let out = dir.path().join("package");
    let manifest = scan(&root, &out, &options(&cache, None)).await.unwrap();
    expect_classes(
        &manifest,
        &[
            ("qualified.p7m", "revocation-unchecked"),
            ("direct.p7m", "revocation-unchecked"),
            ("revoked.p7m", "revocation-unchecked"),
            ("rogue.p7m", "chain-not-trusted"),
            ("withdrawn.p7m", "service-not-approved"),
            ("plain.p7m", "revocation-unchecked"),
            ("ec.p7m", "revocation-unchecked"),
        ],
    );
    let qualified = trust_of(&manifest, "qualified.p7m");
    assert!(qualified.detail.contains("offline"), "{}", qualified.detail);
    assert!(
        qualified.detail.contains("qualified certificate"),
        "{}",
        qualified.detail
    );
    assert!(qualified.revocation.is_none());
    let record = manifest.trust.as_ref().unwrap();
    assert_eq!(record.mode, "offline");
    assert!(record.revocation_files.is_empty());
    assert_eq!(record.lists_not_loaded[0].territory, "YY");
    assert!(record.lists_not_loaded[0]
        .reason
        .contains("not in the cache"));

    // A cached list that was changed is not used, and says so.
    let text = String::from_utf8(TSL_XX.to_vec()).unwrap();
    std::fs::write(
        cache.join("tsl-XX.xml"),
        text.replacen("Svcstatus/withdrawn", "Svcstatus/granted", 1),
    )
    .unwrap();
    let manifest = scan(&root, &dir.path().join("changed"), &options(&cache, None))
        .await
        .unwrap();
    assert_eq!(
        trust_of(&manifest, "qualified.p7m").class,
        "chain-not-trusted"
    );
    let record = manifest.trust.as_ref().unwrap();
    assert!(record.lists.is_empty());
    assert!(record
        .lists_not_loaded
        .iter()
        .any(|f| f.territory == "XX" && f.reason.contains("changed after signing")));
}

#[tokio::test]
async fn an_expired_answer_is_not_evidence() {
    let dir = TempDir::new("stale");
    let root = documents(dir.path());
    let server = serve(Served {
        stale_ocsp: true,
        ..Served::default()
    })
    .await;
    let manifest = scan(
        &root,
        &dir.path().join("package"),
        &options(&dir.path().join("cache"), Some(&server)),
    )
    .await
    .unwrap();
    // The responder's answer expired in 2026: the CRL is asked instead.
    let direct = trust_of(&manifest, "direct.p7m");
    assert_eq!(direct.class, "eu-trusted");
    assert_eq!(direct.revocation.as_ref().unwrap().source, "crl");
}

#[tokio::test]
async fn a_new_signer_of_the_list_of_the_lists_must_have_been_announced() {
    let dir = TempDir::new("pivot");
    let root = documents(dir.path());
    let cache = dir.path().join("cache");
    let server = serve(Served {
        next_lotl: true,
        ..Served::default()
    })
    .await;

    // Seen for the first time, signed by a certificate nobody named.
    let err = scan(
        &root,
        &dir.path().join("first"),
        &options(&cache, Some(&server)),
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("not expected"), "{err:#}");
    assert!(!cache.join("eu-lotl.xml").exists());

    // After the list that announced it was seen (some time ago).
    std::fs::create_dir_all(&cache).unwrap();
    let cached = cache.join("eu-lotl.xml");
    std::fs::write(&cached, LOTL).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&cached)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(7 * 86_400))
        .unwrap();
    let manifest = scan(
        &root,
        &dir.path().join("second"),
        &options(&cache, Some(&server)),
    )
    .await
    .unwrap();
    let record = manifest.trust.as_ref().unwrap();
    assert_eq!(record.lotl.sequence_number, 2);
    assert!(
        record
            .lotl_signer
            .contains("announced by the list of the lists number 1"),
        "{}",
        record.lotl_signer
    );
    assert_eq!(
        trust_of(&manifest, "qualified.p7m").class,
        "eu-trusted-qualified"
    );
    assert_eq!(std::fs::read(&cached).unwrap(), LOTL_NEXT);
}

#[test]
fn the_time_a_signature_is_judged_at() {
    use super::manifest::{SignatureEntry, TimestampEntry};
    let stamp = |time: &str, covers: &str| TimestampEntry {
        gen_time: time.to_string(),
        covers: covers.to_string(),
        ..TimestampEntry::default()
    };
    let mut signature = SignatureEntry::default();
    assert_eq!(
        trust::reference_time(&signature, 77),
        (77, "validation-time")
    );
    signature.claimed_signing_time = Some("2026-01-01T00:00:00Z".to_string());
    assert_eq!(
        trust::reference_time(&signature, 77),
        (1_767_225_600, "claimed-signing-time")
    );
    // A time-stamp over something else does not date the signature.
    signature.signature_timestamps = vec![stamp("2026-02-01T00:00:00Z", "not determined")];
    assert_eq!(
        trust::reference_time(&signature, 77).1,
        "claimed-signing-time"
    );
    signature.signature_timestamps.push(stamp(
        "2026-03-01T00:00:00Z",
        "the signature value beside it",
    ));
    assert_eq!(
        trust::reference_time(&signature, 77),
        (1_772_323_200, "signature-timestamp")
    );
}
