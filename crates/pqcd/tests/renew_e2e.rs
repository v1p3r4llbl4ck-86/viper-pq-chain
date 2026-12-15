// SPDX-License-Identifier: BUSL-1.1
//! Post-quantum renewal of an archive, end to end, with the `pqcd` binary
//! and a node (specs/renewal.md, ADR-082).
//!
//! A wallet is made with `pqcd wallet create`, funded at genesis and given
//! its SLH-DSA key with `pqcd wallet lt-key-add`. Then, on a small archive
//! (a PDF signed with ECDSA, an envelope signed with RSA, a document with a
//! detached time-stamp):
//!
//! 1. `renew scan` writes the package;
//! 2. `renew anchor` anchors it with one long-lived attestation and fetches
//!    one evidence file per document; run again, it changes nothing;
//! 3. `renew verify` checks it offline and states, for each file, what its
//!    bytes carry and since when they are proven to exist;
//!    Here the package is also exported (`pqcd export`, specs/exports.md,
//!    ADR-083): one RFC 4998 evidence record per document, with one
//!    time-stamp of a local authority; one verifiable credential and one
//!    SCITT signed statement per document, signed by the wallet; all of them
//!    verified offline, changed by one byte, and refused to another wallet;
//! 4. one byte changed in the signed PDF makes `renew verify` fail naming
//!    that file, and makes a renewal of the package refuse to start;
//! 5. `renew scan` on the package makes a second generation, whose objects
//!    include the manifest and the evidence files of the first, and whose
//!    verification states the block of the first generation.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use pqc_crypto::{ml_dsa_public_key_from_seed, AlgId};
use pqc_tsa::testing::{signed_pdf, TestSigner, TestTsa};
use pqc_tx::validate::FeeParams;
use pqc_types::keyset::allowed_tx;
use pqcd::{
    devnet::start_from_config_path,
    node::{
        AnchorsConfig, DevnetConfig, GenesisAccountConfig, GenesisKeyConfig, GenesisKeyStatus,
        NodeConfig, NodeRole, ValidatorConfig,
    },
};
use sha2::Digest as _;
use tokio::time::{self, Duration, Instant};

#[path = "common/ports.rs"]
mod ports;
use ports::reserve_local_addr;

const ANCHOR_PREV_HASH: [u8; 32] = [0x11; 32];
/// A chain id no build knows: the verifier says the network is unknown.
const CHAIN_ID: &[u8] = b"viper-renew-test";
const PASSPHRASE: &str = "a passphrase only this test uses";
const RSA_P7M: &[u8] = include_bytes!("../../pqc-tsa/tests/fixtures/cms-rsa-attached.p7m");
const SIGNING_TIME: u64 = 1_750_000_000;

fn scaled(d: Duration) -> Duration {
    let factor = env::var("PQCD_TEST_TIME_SCALE")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|f| *f > 0.0)
        .unwrap_or(1.0);
    d.mul_f64(factor)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = env::temp_dir().join(format!(
            "pqcd-renew-e2e-{label}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn validator_configs() -> Vec<ValidatorConfig> {
    [
        ("validator-1", [0xA1u8; 32], [0x11u8; 32]),
        ("validator-2", [0xA2; 32], [0x22; 32]),
        ("validator-3", [0xA3; 32], [0x33; 32]),
    ]
    .into_iter()
    .map(|(node_id, address, seed)| ValidatorConfig {
        node_id: node_id.to_owned(),
        address_hex: hex::encode(address),
        sig_alg_id: AlgId::MlDsa65.as_u16(),
        public_key_hex: hex::encode(
            ml_dsa_public_key_from_seed(AlgId::MlDsa65, &seed).expect("public key"),
        ),
        commit_seed_hex: Some(hex::encode(seed)),
        archival_sk_hex: None,
    })
    .collect()
}

fn node_config(data_dir: &Path, account: GenesisAccountConfig) -> NodeConfig {
    NodeConfig {
        node_id: "producer".to_owned(),
        data_dir: data_dir.to_path_buf(),
        chain_id_hex: hex::encode(CHAIN_ID),
        anchor_prev_hash_hex: hex::encode(ANCHOR_PREV_HASH),
        fee_params: FeeParams::default(),
        p2p_listen_addr: Some(reserve_local_addr()),
        api_listen_addr: Some(reserve_local_addr()),
        peers: Vec::new(),
        devnet: DevnetConfig {
            role: NodeRole::Validator,
            sync_interval_ms: 50,
            block_time_ms: 200,
            proposer_address_hex: Some(hex::encode([0x99u8; 32])),
            quorum_threshold: None,
            validators: validator_configs(),
            snapshot_source: None,
            ..Default::default()
        },
        genesis_accounts: vec![account],
        rate_limit: Default::default(),
        libp2p: None,
        anchors: AnchorsConfig::default(),
        sender_budget: Default::default(),
        api: Default::default(),
    }
}

struct CliOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

impl CliOutput {
    fn all(&self) -> String {
        format!("--- stdout\n{}\n--- stderr\n{}", self.stdout, self.stderr)
    }
}

/// Run the `pqcd` binary off the async runtime (the node keeps serving).
async fn pqcd(args: &[&str]) -> CliOutput {
    let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
    tokio::task::spawn_blocking(move || {
        let output = Command::new(env!("CARGO_BIN_EXE_pqcd"))
            .args(&args)
            .env("RUST_LOG", "warn")
            .env("VIPER_PASSPHRASE", PASSPHRASE)
            .output()
            .expect("spawn pqcd");
        CliOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    })
    .await
    .expect("pqcd task")
}

fn text(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

/// The value after `label` on a line of the form `label value`.
fn field(output: &str, label: &str) -> String {
    output
        .lines()
        .find_map(|line| line.trim().strip_prefix(label))
        .unwrap_or_else(|| panic!("no {label:?} in:\n{output}"))
        .trim()
        .to_string()
}

fn write_archive(root: &Path) {
    fs::create_dir_all(root.join("deeds")).unwrap();
    let signer = TestSigner::new(&[0x21; 32], "Anna Bianchi (test signer)").unwrap();
    fs::write(
        root.join("contract.pdf"),
        signed_pdf(&signer, "The rent is 100 a month.", SIGNING_TIME),
    )
    .unwrap();
    fs::write(root.join("contratto.txt.p7m"), RSA_P7M).unwrap();
    let deed = b"I leave the house to my daughter.\n";
    fs::write(root.join("deeds/deed.txt"), deed).unwrap();
    let tsa = TestTsa::new(&[0x22; 32], "Test Time-Stamping Authority").unwrap();
    fs::write(
        root.join("deeds/deed.txt.tsr"),
        tsa.stamp(&sha2::Sha256::digest(deed).into(), SIGNING_TIME + 60),
    )
    .unwrap();
}

/// `renew anchor` with a wallet, retried while the co-signing key of the
/// account is not active yet.
async fn anchor(package: &Path, wallet: &Path, api: &str) -> CliOutput {
    let deadline = Instant::now() + scaled(Duration::from_secs(240));
    loop {
        let out = pqcd(&[
            "renew",
            "anchor",
            text(package),
            "--wallet",
            text(wallet),
            "--node",
            api,
            "--wait-secs",
            "60",
        ])
        .await;
        let not_ready = out.stderr.contains("becomes active at height")
            || out.stderr.contains("has no SLH-DSA-SHAKE-192s key");
        if out.success || !not_ready || Instant::now() >= deadline {
            return out;
        }
        time::sleep(Duration::from_millis(300)).await;
    }
}

/// A time-stamping authority on a local port: `POST /tsr` answers an
/// RFC 3161 request the way a real one does.
async fn local_tsa() -> (String, tokio::task::JoinHandle<()>) {
    async fn tsr(body: axum::body::Bytes) -> Vec<u8> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        TestTsa::new(&[0x23; 32], "Export Test TSA")
            .expect("test authority")
            .respond(&body, now)
            .unwrap_or_else(|_| pqc_tsa::testing::rejection("not a SHA-256 request"))
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}/tsr", listener.local_addr().expect("address"));
    let app = axum::Router::new().route("/tsr", axum::routing::post(tsr));
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (url, server)
}

macro_rules! trust_fixture {
    ($name:literal) => {
        include_bytes!(concat!("../../viper-trustlist/tests/fixtures/", $name)).as_slice()
    };
}

/// The toy trusted lists of `viper-trustlist/tests/fixtures` and the
/// responders of their toy CAs, on a local port.
async fn local_trust_services() -> String {
    use viper_trustlist::{revocation::ocsp_request, x509::Certificate};
    let cert = |der: &[u8]| Certificate::parse(der).expect("certificate");
    let for_revoked = ocsp_request(
        &cert(trust_fixture!("signer-revoked.der")),
        &cert(trust_fixture!("qca.der")),
    )
    .expect("request");
    let for_qualified = ocsp_request(
        &cert(trust_fixture!("signer-qualified.der")),
        &cert(trust_fixture!("qca-sub.der")),
    )
    .expect("request");
    let app = axum::Router::new()
        .route(
            "/lotl.xml",
            axum::routing::get(|| async { trust_fixture!("lotl.xml") }),
        )
        .route(
            "/tsl-xx.xml",
            axum::routing::get(|| async { trust_fixture!("tsl-xx.xml") }),
        )
        .route(
            "/qca",
            axum::routing::post(move |body: axum::body::Bytes| async move {
                if body.as_ref() == for_revoked.as_slice() {
                    Ok(trust_fixture!("ocsp-revoked.der"))
                } else {
                    Err(axum::http::StatusCode::BAD_REQUEST)
                }
            }),
        )
        .route(
            "/sub",
            axum::routing::post(move |body: axum::body::Bytes| async move {
                if body.as_ref() == for_qualified.as_slice() {
                    Ok(trust_fixture!("ocsp-qualified-good.der"))
                } else {
                    Err(axum::http::StatusCode::BAD_REQUEST)
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let base = format!("http://{}/", listener.local_addr().expect("address"));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    base
}

/// `renew scan --eu-trust`: the signers looked up in the (toy) trusted
/// lists, the lists anchored with the documents, the classes shown again by
/// an offline `verify`, and the package renewed.
async fn trusted_lists(dir: &TempDir, wallet: &Path, api: &str) {
    let root = dir.path().join("signed");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("qualified.p7m"),
        trust_fixture!("signed-qualified.p7m"),
    )
    .unwrap();
    fs::write(
        root.join("revoked.p7m"),
        trust_fixture!("signed-revoked.p7m"),
    )
    .unwrap();
    fs::write(root.join("rogue.p7m"), trust_fixture!("signed-rogue.p7m")).unwrap();
    let lotl_cert = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../viper-trustlist/tests/fixtures/lotl-signer.pem"
    );
    let base = local_trust_services().await;
    let cache = dir.path().join("trust-cache");
    let package = dir.path().join("trusted-1");
    let lists = format!("https://lists.fixtures.invalid/={base}");
    let ocsp = format!("http://ocsp.fixtures.invalid/={base}");
    let crl = format!("http://crl.fixtures.invalid/={base}");
    let scan_flags = [
        "--eu-trust",
        "--trust-cache",
        text(&cache),
        "--lotl-url",
        "https://lists.fixtures.invalid/lotl.xml",
        "--lotl-cert",
        lotl_cert,
        "--trust-mirror",
        &lists,
        "--trust-mirror",
        &ocsp,
        "--trust-mirror",
        &crl,
    ];

    // The flags of the lookup mean nothing without it.
    let alone = pqcd(&[
        "renew",
        "scan",
        text(&root),
        "--out",
        text(&package),
        "--offline",
    ])
    .await;
    assert!(!alone.success);
    assert!(
        alone.stderr.contains("go with --eu-trust"),
        "{}",
        alone.all()
    );

    let mut args = vec!["renew", "scan", text(&root), "--out", text(&package)];
    args.extend(scan_flags);
    let scanned = pqcd(&args).await;
    assert!(scanned.success, "{}", scanned.all());
    let out = &scanned.stdout;
    assert!(
        out.contains("EU trusted lists (online): list of the lists number 1"),
        "{out}"
    );
    assert!(
        out.contains("qualified.p7m: EU trusted lists: eu-trusted-qualified"),
        "{out}"
    );
    assert!(
        out.contains("revoked.p7m: EU trusted lists: revoked"),
        "{out}"
    );
    assert!(
        out.contains("rogue.p7m: EU trusted lists: chain-not-trusted"),
        "{out}"
    );
    assert!(out.contains("list of YY NOT USED"), "{out}");
    // 3 documents, the two lists, two answers.
    assert!(out.contains("objects: 7 (7 distinct"), "{out}");
    assert!(package.join("trust/eu-lotl.xml").is_file());
    assert!(package.join("trust/tsl-XX.xml").is_file());

    let anchored = anchor(&package, wallet, api).await;
    assert!(anchored.success, "{}", anchored.all());

    // Offline, from the package. The toy list of the lists is not signed by
    // the Commission: without its certificate the renewal still verifies,
    // and the classes are not shown as reproduced.
    let plain = pqcd(&["renew", "verify", text(&package)]).await;
    assert!(plain.success, "{}", plain.all());
    assert!(plain.stdout.contains("NOT REPRODUCED"), "{}", plain.all());
    assert!(
        !plain.stdout.contains("eu-trusted-qualified"),
        "{}",
        plain.all()
    );

    let verified = pqcd(&["renew", "verify", text(&package), "--lotl-cert", lotl_cert]).await;
    assert!(verified.success, "{}", verified.all());
    let out = &verified.stdout;
    assert!(
        out.contains("checked: 7 file(s), 7 verified, 0 failed"),
        "{out}"
    );
    assert!(out.contains("list of XX: number 42"), "{out}");
    assert!(out.contains("computed again from them, offline"), "{out}");
    assert!(
        out.contains(
            "EU trusted lists: eu-trusted-qualified (service \"Test qualified certificates\""
        ),
        "{out}"
    );
    assert!(out.contains("revocation: good by ocsp of "), "{out}");
    assert!(out.contains("EU trusted lists: revoked"), "{out}");
    assert!(out.contains("[ok] trust/eu-lotl.xml (trust-list)"), "{out}");

    let json = pqcd(&[
        "renew",
        "verify",
        text(&package),
        "--lotl-cert",
        lotl_cert,
        "--json",
    ])
    .await;
    assert!(json.success, "{}", json.all());
    let report: serde_json::Value = serde_json::from_str(&json.stdout).expect("report");
    assert_eq!(report["eu_trust"]["reproduced"], true);
    assert_eq!(report["eu_trust"]["record"]["lotl"]["sequence_number"], 1);
    let class_of = |path: &str| {
        report["files"]
            .as_array()
            .expect("files")
            .iter()
            .find(|f| f["path"] == path)
            .map(|f| f["protections"][0]["signatures"][0]["trust"]["class"].clone())
            .expect("file")
    };
    assert_eq!(class_of("qualified.p7m"), "eu-trusted-qualified");
    assert_eq!(class_of("revoked.p7m"), "revoked");
    assert_eq!(class_of("rogue.p7m"), "chain-not-trusted");

    // A renewal carries the lists forward and does not ask again.
    let next = dir.path().join("trusted-2");
    let mut again = vec!["renew", "scan", text(&package), "--out", text(&next)];
    again.extend(scan_flags);
    let refused = pqcd(&again).await;
    assert!(!refused.success);
    assert!(
        refused.stderr.contains("is for a first scan"),
        "{}",
        refused.all()
    );
    let renewed = pqcd(&["renew", "scan", text(&package), "--out", text(&next)]).await;
    assert!(renewed.success, "{}", renewed.all());
    assert!(next.join("trust/tsl-XX.xml").is_file());
    assert!(next.join("previous/gen-1/manifest.json").is_file());

    // A list changed in the package: the file fails, and nothing is said of
    // the signers on its word.
    flip_byte(&package.join("trust/tsl-XX.xml"), 600);
    let changed = pqcd(&["renew", "verify", text(&package), "--lotl-cert", lotl_cert]).await;
    assert!(!changed.success);
    assert!(
        changed.stdout.contains("[FAILED] trust/tsl-XX.xml"),
        "{}",
        changed.all()
    );
    assert!(
        changed.stdout.contains("NOT REPRODUCED"),
        "{}",
        changed.all()
    );
    assert!(!changed
        .stdout
        .contains("EU trusted lists: eu-trusted-qualified"));
}

/// `pqcd wallet attest` writes the long-lived profile unless it is told
/// `--short-hash`, and says so when it is (`KNOWN-ISSUES.md` R-20).
async fn the_default_attestation_is_long_lived(dir: &TempDir, wallet: &Path, api: &str) {
    let note = dir.path().join("note.txt");
    fs::write(&note, b"a note worth keeping\n").unwrap();
    let record = |id: String| async move {
        let url = format!("{api}/v1/attestations/{id}");
        let body: serde_json::Value = reqwest::get(&url).await.unwrap().json().await.unwrap();
        body
    };

    let attest = [
        "wallet",
        "attest",
        text(wallet),
        "--node",
        api,
        "--file",
        text(&note),
    ];
    let long = pqcd(&attest).await;
    assert!(long.success, "{}", long.all());
    assert!(
        long.stdout.contains("fingerprint (sha3-384):"),
        "{}",
        long.all()
    );
    assert!(!long.stderr.contains("256-bit"), "{}", long.all());
    let long_record = record(field(&long.stdout, "attestation_id:")).await;
    assert_eq!(long_record["long_term"]["fingerprint_alg"], "sha3-384");

    let mut short_args = attest.to_vec();
    short_args.push("--short-hash");
    let short = pqcd(&short_args).await;
    assert!(short.success, "{}", short.all());
    assert!(
        short.stderr.contains("256-bit") && short.stderr.contains("384"),
        "the short profile must come with its warning: {}",
        short.all()
    );
    assert!(short.stdout.contains("profile: short"), "{}", short.all());
    let digest: [u8; 32] = {
        use sha3::Digest as _;
        sha3::Sha3_256::digest(b"a note worth keeping\n").into()
    };
    assert_eq!(
        field(&short.stdout, "content hash (SHA3-256):"),
        hex::encode(digest)
    );
    let short_record = record(field(&short.stdout, "attestation_id:")).await;
    assert!(short_record["long_term"].is_null());
    assert_eq!(short_record["payload_hash"], hex::encode(digest));

    // The short profile has one hash function and no batch.
    let mut refused = short_args.clone();
    refused.extend(["--hash", "sha3-512"]);
    let refused = pqcd(&refused).await;
    assert!(!refused.success);
    assert!(refused.stderr.contains("--short-hash"), "{}", refused.all());
}

fn flip_byte(path: &Path, from_end: usize) {
    let mut bytes = fs::read(path).unwrap();
    let at = bytes.len() - from_end;
    bytes[at] ^= 0x01;
    fs::write(path, bytes).unwrap();
}

/// `pqcd export` on an anchored package and on one evidence file, and
/// `pqcd export verify` on what it wrote.
async fn exports(dir: &TempDir, package: &Path, root: &Path, wallet: &Path, attestation_id: &str) {
    let (tsa_url, tsa_server) = local_tsa().await;
    let out = dir.path().join("exports");

    // One record per document, one time-stamp for all.
    let ers = pqcd(&[
        "export",
        "ers",
        text(package),
        "--out",
        text(&out),
        "--tsa",
        &tsa_url,
    ])
    .await;
    assert!(ers.success, "{}", ers.all());
    assert!(
        ers.stdout
            .contains("4 evidence record(s) (RFC 4998) written to"),
        "{}",
        ers.all()
    );
    assert!(
        ers.stdout.contains("by CN=Export Test TSA"),
        "{}",
        ers.all()
    );
    // A credential and a statement per document, signed by the wallet.
    for (format, what) in [
        ("vc", "4 verifiable credential(s) (application/vc+cose)"),
        (
            "scitt",
            "4 signed statement(s) (application/scitt-statement+cose)",
        ),
    ] {
        let made = pqcd(&[
            "export",
            format,
            text(package),
            "--out",
            text(&out),
            "--wallet",
            text(wallet),
        ])
        .await;
        assert!(made.success, "{}", made.all());
        assert!(made.stdout.contains(what), "{}", made.all());
    }
    for name in [
        "ers.index.json",
        "vc.index.json",
        "scitt.index.json",
        "0-contract.pdf.ers",
        "1-contratto.txt.p7m.vc.cose",
        "3-deed.txt.tsr.scitt.cose",
    ] {
        assert!(out.join(name).is_file(), "{name}");
    }
    // Exporting twice to the same place is refused, not overwritten.
    let twice = pqcd(&[
        "export",
        "ers",
        text(package),
        "--out",
        text(&out),
        "--tsa",
        &tsa_url,
    ])
    .await;
    assert!(!twice.success);
    assert!(twice.stderr.contains("already exported"), "{}", twice.all());

    // All twelve verify offline against the package.
    let checked = pqcd(&["export", "verify", text(&out), "--package", text(package)]).await;
    assert!(checked.success, "{}", checked.all());
    assert!(
        checked.stdout.contains("12 of 12 export(s) verified"),
        "{}",
        checked.all()
    );

    // One file at a time, with the report.
    let evidence = package.join("evidence/0-contract.pdf.evidence.json");
    let document = root.join("contract.pdf");
    let record = out.join("0-contract.pdf.ers");
    let one = pqcd(&[
        "export",
        "verify",
        text(&record),
        "--file",
        text(&document),
        "--evidence",
        text(&evidence),
        "--json",
    ])
    .await;
    assert!(one.success, "{}", one.all());
    let report: serde_json::Value = serde_json::from_str(&one.stdout).unwrap();
    assert_eq!(report["format"], "viper-export-report-v1");
    assert_eq!(report["export"], "ers");
    assert_eq!(report["time_stamp"]["signer_subject"], "CN=Export Test TSA");
    assert_eq!(report["time_stamp"]["tree_lists"], 3);
    assert_eq!(
        report["evidence"]["attestation"]["attestation_id"],
        attestation_id
    );
    // A record needs the two files it covers; with another document it fails.
    let alone = pqcd(&["export", "verify", text(&record)]).await;
    assert!(!alone.success);
    assert!(
        alone.stderr.contains("--file <document> and --evidence"),
        "{}",
        alone.all()
    );
    let wrong = pqcd(&[
        "export",
        "verify",
        text(&record),
        "--file",
        text(&root.join("deeds/deed.txt")),
        "--evidence",
        text(&evidence),
    ])
    .await;
    assert!(!wrong.success);
    assert!(wrong.stderr.contains("NOT VERIFIED"), "{}", wrong.all());
    assert!(wrong.stderr.contains("ers.tree"), "{}", wrong.all());

    let credential = out.join("0-contract.pdf.vc.cose");
    let seen = pqcd(&[
        "export",
        "verify",
        text(&credential),
        "--file",
        text(&document),
    ])
    .await;
    assert!(seen.success, "{}", seen.all());
    assert!(
        seen.stdout.contains("\nVERIFIED  vc+cose\n"),
        "{}",
        seen.all()
    );
    assert!(
        seen.stdout
            .contains("signed by     ML-DSA-65 key version 1"),
        "{}",
        seen.all()
    );
    assert!(seen.stdout.contains(attestation_id), "{}", seen.all());
    // The network is unknown to the build: said, as `evidence verify` says it.
    assert!(seen.stdout.contains("THE NETWORK ANCHOR IS UNVERIFIED"));
    let statement = out.join("0-contract.pdf.scitt.cose");
    let seen = pqcd(&["export", "verify", text(&statement), "--json"]).await;
    assert!(seen.success, "{}", seen.all());
    let report: serde_json::Value = serde_json::from_str(&seen.stdout).unwrap();
    assert_eq!(report["export"], "scitt-statement+cose");
    assert_eq!(report["document"]["compared_with_file"], false);
    assert_eq!(report["signer"]["algorithm"], "ML-DSA-65");

    // One evidence file, without a package.
    let single = dir.path().join("deed.vc.cose");
    let made = pqcd(&[
        "export",
        "vc",
        text(&package.join("evidence/2-deed.txt.evidence.json")),
        "--file",
        text(&root.join("deeds/deed.txt")),
        "--wallet",
        text(wallet),
        "--out",
        text(&single),
    ])
    .await;
    assert!(made.success, "{}", made.all());
    assert!(made
        .stdout
        .contains("verifiable credential (application/vc+cose) written to"));
    let seen = pqcd(&["export", "verify", text(&single)]).await;
    assert!(seen.success, "{}", seen.all());
    // Not the document of that evidence.
    let not_it = pqcd(&[
        "export",
        "scitt",
        text(&package.join("evidence/2-deed.txt.evidence.json")),
        "--file",
        text(&document),
        "--wallet",
        text(wallet),
        "--out",
        text(&dir.path().join("no.scitt.cose")),
    ])
    .await;
    assert!(!not_it.success);
    assert!(!dir.path().join("no.scitt.cose").exists());

    // Another wallet cannot speak for the attester.
    let stranger = dir.path().join("stranger.json");
    let created = pqcd(&[
        "wallet",
        "create",
        "--chain-id",
        &hex::encode(CHAIN_ID),
        "--output",
        text(&stranger),
    ])
    .await;
    assert!(created.success, "{}", created.stderr);
    let refused = pqcd(&[
        "export",
        "vc",
        text(package),
        "--out",
        text(&dir.path().join("stranger-exports")),
        "--wallet",
        text(&stranger),
    ])
    .await;
    assert!(!refused.success);
    assert!(
        refused
            .stderr
            .contains("does not hold the key that signed the attestation"),
        "{}",
        refused.all()
    );
    assert!(!dir.path().join("stranger-exports").exists());

    // One byte changed in a credential, in a statement and in a record:
    // each is named, the other nine still verify.
    flip_byte(&credential, 40);
    flip_byte(&statement, 40);
    flip_byte(&out.join("2-deed.txt.ers"), 40);
    let checked = pqcd(&["export", "verify", text(&out), "--package", text(package)]).await;
    assert!(!checked.success, "{}", checked.all());
    assert!(
        checked.stdout.contains("9 of 12 export(s) verified"),
        "{}",
        checked.all()
    );
    for (format, object, check) in [
        ("vc", "contract.pdf", "cose.signature"),
        ("scitt", "contract.pdf", "cose.signature"),
        ("ers", "deeds/deed.txt", "ers.time_stamp"),
    ] {
        assert!(
            checked
                .stdout
                .lines()
                .any(|line| line.starts_with("NOT VERIFIED")
                    && line.contains(format)
                    && line.contains(object)
                    && line.contains(check)),
            "{format} {object} {check}:\n{}",
            checked.all()
        );
    }
    tsa_server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_archive_is_renewed_verified_tampered_and_renewed_again() -> Result<()> {
    let dir = TempDir::new("flow");
    let wallet = dir.path().join("wallet.json");

    // A wallet of the test chain, made the way a user makes one.
    let created = pqcd(&[
        "wallet",
        "create",
        "--chain-id",
        &hex::encode(CHAIN_ID),
        "--output",
        text(&wallet),
    ])
    .await;
    assert!(created.success, "{}", created.stderr);
    let shown = pqcd(&["wallet", "public-key", text(&wallet)]).await;
    let public_key = field(&shown.stdout, "Public key (hex):");
    let address = field(&created.stdout, "Address (hex):");

    let cfg = dir.path().join("producer.json");
    let account = GenesisAccountConfig {
        address_hex: address.trim_start_matches("0x").to_string(),
        balance: 1_000_000_000_000,
        nonce: 0,
        keys: vec![GenesisKeyConfig {
            alg_id: AlgId::MlDsa65.as_u16(),
            pk_hex: public_key,
            key_version: 1,
            valid_from_height: 0,
            status: GenesisKeyStatus::Active,
            allowed_tx_types: allowed_tx::ALL,
        }],
    };
    fs::write(
        &cfg,
        serde_json::to_vec_pretty(&node_config(&dir.path().join("producer"), account))?,
    )?;
    let node = start_from_config_path(&cfg).await?;
    node.wait_for_height(1, scaled(Duration::from_secs(10)))
        .await?;
    let api = format!("http://{}", node.api_addr.expect("api"));

    let key_added = pqcd(&[
        "wallet",
        "lt-key-add",
        text(&wallet),
        "--node",
        &api,
        // 200 ms blocks: 40 of them left 8 s between reading the height and
        // the block that must take the transaction, and a loaded machine
        // spends longer than that making and signing the SLH-DSA key in a
        // debug build (public CI, 2026-12-12: "past the activation height
        // 41"). 120 blocks are 24 s; `anchor` below waits for the key.
        "--activate-in-blocks",
        "120",
    ])
    .await;
    assert!(key_added.success, "{}", key_added.all());

    // 1. Scan.
    let root = dir.path().join("archive");
    write_archive(&root);
    let package = dir.path().join("renewal-1");
    let scanned = pqcd(&["renew", "scan", text(&root), "--out", text(&package)]).await;
    assert!(scanned.success, "{}", scanned.all());
    assert!(scanned.stdout.contains("objects: 4 (4 distinct"));
    assert!(scanned
        .stdout
        .contains("classical signatures found: 3 (ECDSA, RSA), 3 quantum-vulnerable"));
    assert!(scanned
        .stdout
        .contains("3 verified, 0 failed, 0 not checked"));

    // Not anchored yet: nothing is proven, and verify says so.
    let early = pqcd(&["renew", "verify", text(&package)]).await;
    assert!(!early.success);
    assert!(early.stdout.contains("NOT ANCHORED"), "{}", early.all());

    // 2. Anchor, then again: the second run changes nothing.
    let anchored = anchor(&package, &wallet, &api).await;
    assert!(anchored.success, "{}", anchored.all());
    let attestation_id = field(&anchored.stdout, "attestation_id:");
    assert!(anchored
        .stdout
        .contains("evidence files: 4 written, 0 kept"));
    assert!(!package.join("anchor-state.json").exists());
    for name in [
        "0-contract.pdf",
        "1-contratto.txt.p7m",
        "2-deed.txt",
        "3-deed.txt.tsr",
    ] {
        assert!(package
            .join(format!("evidence/{name}.evidence.json"))
            .is_file());
    }
    let again = pqcd(&["renew", "anchor", text(&package), "--node", &api]).await;
    assert!(again.success, "{}", again.all());
    assert!(again.stdout.contains("already anchored"));
    assert!(again.stdout.contains("evidence files: 0 written, 4 kept"));
    assert_eq!(field(&again.stdout, "attestation_id:"), attestation_id);

    // 3. Verify, offline.
    let verified = pqcd(&["renew", "verify", text(&package)]).await;
    assert!(verified.success, "{}", verified.all());
    let out = &verified.stdout;
    assert!(out.contains("checked: 4 file(s), 4 verified, 0 failed"));
    assert!(out.contains(
        "=> the bytes of this file, including its ECDSA signature by CN=Anna Bianchi (test \
         signer) dated 2025-06-15T15:06:40Z by the signer's own clock, existed no later than "
    ));
    assert!(out.contains(
        "of viper-renew-test), proven with ML-DSA-65 + SLH-DSA-SHAKE-192s, independent of ECDSA."
    ));
    assert!(out.contains("independent of RSA."));
    assert!(out.contains(
        "the ECDSA time-stamp by CN=Test Time-Stamping Authority dated 2025-06-15T15:07:40Z over \
         deeds/deed.txt"
    ));
    assert!(out.contains("protected from outside by: deeds/deed.txt.tsr"));
    assert!(out.contains(&attestation_id));

    let one = pqcd(&[
        "renew",
        "verify",
        text(&package),
        "--file",
        text(&root.join("contract.pdf")),
        "--json",
    ])
    .await;
    assert!(one.success, "{}", one.all());
    let report: serde_json::Value = serde_json::from_str(&one.stdout)?;
    assert_eq!(report["format"], "viper-renewal-report-v1");
    assert_eq!(report["verified"], true);
    assert_eq!(report["files"].as_array().map(Vec::len), Some(1));
    let file = &report["files"][0];
    assert_eq!(file["path"], "contract.pdf");
    assert_eq!(file["anchored"]["attestation_id"], attestation_id.as_str());
    assert_eq!(file["anchored"]["proven_with"][1], "SLH-DSA-SHAKE-192s");
    assert_eq!(file["protections"][0]["signatures"][0]["check"], "verified");

    // 3b. The package in the formats other systems read.
    exports(&dir, &package, &root, &wallet, &attestation_id).await;

    // The package moved with its documents elsewhere still verifies.
    let moved_root = dir.path().join("moved");
    fs::rename(&root, &moved_root)?;
    let moved = pqcd(&["renew", "verify", text(&package)]).await;
    assert!(!moved.success);
    assert!(moved.stdout.contains("MISSING"));
    let moved = pqcd(&[
        "renew",
        "verify",
        text(&package),
        "--root",
        text(&moved_root),
    ])
    .await;
    assert!(moved.success, "{}", moved.all());
    fs::rename(&moved_root, &root)?;

    // 4. One byte of the signed PDF.
    let pdf = root.join("contract.pdf");
    let original = fs::read(&pdf)?;
    let mut changed = original.clone();
    let at = changed.windows(4).position(|w| w == b"rent").unwrap();
    changed[at] ^= 0x20;
    fs::write(&pdf, &changed)?;
    let tampered = pqcd(&["renew", "verify", text(&package)]).await;
    assert!(!tampered.success);
    assert!(tampered.stdout.contains("[FAILED] contract.pdf"));
    assert!(tampered.stdout.contains("CHANGED: the file is not the one"));
    assert!(tampered
        .stdout
        .contains("checked: 4 file(s), 3 verified, 1 failed"));
    assert!(
        tampered
            .stderr
            .contains("NOT VERIFIED: 1 of 4 file(s) failed: contract.pdf"),
        "{}",
        tampered.stderr
    );
    // A package whose files changed is not renewed.
    let refused = pqcd(&[
        "renew",
        "scan",
        text(&package),
        "--out",
        text(&dir.path().join("refused")),
    ])
    .await;
    assert!(!refused.success);
    assert!(
        refused.stderr.contains("does not verify") && refused.stderr.contains("contract.pdf"),
        "{}",
        refused.stderr
    );
    fs::write(&pdf, &original)?;

    // An evidence file from elsewhere does not pass for this document.
    let own = package.join("evidence/0-contract.pdf.evidence.json");
    let own_bytes = fs::read(&own)?;
    fs::copy(package.join("evidence/2-deed.txt.evidence.json"), &own)?;
    let swapped = pqcd(&["renew", "verify", text(&package)]).await;
    assert!(!swapped.success);
    assert!(
        swapped.stdout.contains("[FAILED] contract.pdf") && swapped.stdout.contains("NOT VERIFIED"),
        "{}",
        swapped.all()
    );
    fs::write(&own, own_bytes)?;

    // 5. The package is renewed: a second generation.
    let second = dir.path().join("renewal-2");
    let rescanned = pqcd(&["renew", "scan", text(&package), "--out", text(&second)]).await;
    assert!(rescanned.success, "{}", rescanned.all());
    assert!(rescanned.stdout.contains("generation: 2"));
    // 4 documents, the manifest, the batch and 4 evidence files of the first.
    assert!(rescanned.stdout.contains("objects: 10 (10 distinct"));
    assert!(rescanned.stdout.contains("6 file(s) of earlier renewals"));
    assert_eq!(
        fs::read(second.join("previous/gen-1/manifest.json"))?,
        fs::read(package.join("manifest.json"))?
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(second.join("manifest.json"))?)?;
    assert_eq!(manifest["generation"], 2);
    assert_eq!(
        manifest["previous"][0]["attestation_id"],
        attestation_id.as_str()
    );

    let anchored_again = anchor(&second, &wallet, &api).await;
    assert!(anchored_again.success, "{}", anchored_again.all());
    let second_id = field(&anchored_again.stdout, "attestation_id:");
    assert_ne!(second_id, attestation_id);

    let chained = pqcd(&["renew", "verify", text(&second)]).await;
    assert!(chained.success, "{}", chained.all());
    let out = &chained.stdout;
    assert!(out.contains("checked: 10 file(s), 10 verified, 0 failed"));
    assert!(out.contains("[ok] previous/gen-1/manifest.json (renewal-manifest)"));
    assert!(out.contains("[ok] previous/gen-1/evidence/0-contract.pdf.evidence.json"));
    // Both generations are shown, and the statement rests on the first.
    assert!(out.contains(&format!("attestation {attestation_id}")));
    assert!(out.contains(&format!("attestation {second_id}")));
    assert!(out.contains("generation 1 of 2 renewals), proven with ML-DSA-65"));

    // The second generation stands without the first package on disk.
    fs::remove_dir_all(&package)?;
    let alone = pqcd(&["renew", "verify", text(&second)]).await;
    assert!(alone.success, "{}", alone.all());

    // A third, to see the chain carried along.
    let third = dir.path().join("renewal-3");
    let rescanned = pqcd(&["renew", "scan", text(&second), "--out", text(&third)]).await;
    assert!(rescanned.success, "{}", rescanned.all());
    assert!(rescanned.stdout.contains("generation: 3"));
    assert!(third.join("previous/gen-1/manifest.json").is_file());
    assert!(third.join("previous/gen-2/manifest.json").is_file());

    trusted_lists(&dir, &wallet, &api).await;
    the_default_attestation_is_long_lived(&dir, &wallet, &api).await;

    node.shutdown().await?;
    Ok(())
}
