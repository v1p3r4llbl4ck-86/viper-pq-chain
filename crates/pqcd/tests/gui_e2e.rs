// SPDX-License-Identifier: BUSL-1.1
//! `pqcd gui`, end to end: the binary serving its page, a node, and a client
//! doing what the page does (docs/gui.md, ADR-087).
//!
//! A wallet is made with `pqcd wallet create` and funded at genesis; nothing
//! else is prepared from the command line. Then, through the interface only:
//!
//! 1. the page is served to anyone on this computer and holds no secret;
//!    nothing else answers without the token of the run, and another `Host`
//!    or `Origin` is refused even with it;
//! 2. the status line shows the network, the node, the wallet and its
//!    balance, and that the second signature is missing;
//! 3. a seal is refused in plain words until the second signature is
//!    switched on, which the interface does (a wrong passphrase first);
//! 4. a PDF is sealed: cost shown, wrong passphrase refused, right one
//!    accepted, block awaited, evidence fetched and checked. The chain holds
//!    a long-lived attestation of the SHA3-384 of the file, what `pqcd
//!    wallet attest` writes; `pqcd evidence verify` accepts the evidence
//!    file; the stamped PDF starts with the original and carries the stamp;
//!    the QR comes as SVG and PNG;
//! 5. the file verifies (with its evidence file, by the identifier of the
//!    seal, and alone from the evidence kept), and with one byte changed it
//!    does not;
//! 6. three files make one seal (a batch), each with its own evidence;
//! 7. a folder of signed documents is examined and renewed, and `pqcd renew
//!    verify` accepts the package;
//! 8. the passphrase is in no answer and in nothing the program printed, and
//!    Ctrl-C leaves none of the files the page sent.

use std::{
    env, fs,
    io::{BufRead as _, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use pqc_crypto::{ml_dsa_public_key_from_seed, AlgId};
use pqc_tsa::testing::{signed_pdf, TestSigner};
use pqc_tx::validate::FeeParams;
use pqc_types::keyset::allowed_tx;
use pqcd::{
    devnet::start_from_config_path,
    node::{
        AnchorsConfig, DevnetConfig, GenesisAccountConfig, GenesisKeyConfig, GenesisKeyStatus,
        NodeConfig, NodeRole, ValidatorConfig,
    },
};
use serde_json::{json, Value};
use sha3::Digest as _;
use tokio::time::{self, Duration, Instant};

#[path = "common/ports.rs"]
mod ports;
use ports::reserve_local_addr;

const ANCHOR_PREV_HASH: [u8; 32] = [0x11; 32];
/// A chain id no build knows: the interface is started with its genesis.
const CHAIN_ID: &[u8] = b"viper-gui-test";
const PASSPHRASE: &str = "una frase che conosce solo questa prova 4471";
const WRONG_PASSPHRASE: &str = "not the passphrase of this wallet 9902";
const BASE_URL: &str = "https://verify.example.org";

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
            "pqcd-gui-e2e-{label}-{}-{unique}",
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

/// The genesis file of the test network, as `--genesis` reads it.
fn write_genesis_file(path: &Path) {
    let validators: Vec<Value> = validator_configs()
        .into_iter()
        .map(|v| {
            json!({
                "address": v.address_hex,
                "consensus_alg_id": v.sig_alg_id,
                "consensus_pk": v.public_key_hex,
                "node_id": v.node_id,
            })
        })
        .collect();
    let genesis = json!({
        "chain_id": String::from_utf8_lossy(CHAIN_ID),
        "fork_version": 1,
        "genesis_validators": validators,
    });
    fs::write(path, serde_json::to_vec_pretty(&genesis).unwrap()).unwrap();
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
            // The page switches the second signature on with the default
            // margin of the command, ten blocks after the tip. Opening the
            // keystore and deriving the SLH-DSA key take seconds in a debug
            // build: the blocks are slow enough that the transaction still
            // lands before that height, on a loaded machine too.
            block_time_ms: 2000,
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

/// A one-page PDF that says `text`.
fn sample_pdf(text: &str) -> Vec<u8> {
    use lopdf::{dictionary, Document, Object, Stream};
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Courier",
    });
    let content = format!("BT /F1 18 Tf 72 720 Td ({text}) Tj ET");
    let content_id = doc.add_object(Stream::new(dictionary! {}, content.into_bytes()));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        "Resources" => dictionary! { "Font" => dictionary! { "F1" => font_id } },
        "Contents" => content_id,
    });
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages", "Count" => 1, "Kids" => vec![page_id.into()],
        }),
    );
    let catalog_id = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
    doc.trailer.set("Root", catalog_id);
    let mut out = Vec::new();
    doc.save_to(&mut out).expect("save");
    out
}

/// The interface, running: the child process, what it printed, and a client
/// that sends what the page sends.
struct Gui {
    child: Child,
    port: u16,
    token: String,
    /// Everything the program wrote to its terminal.
    printed: Arc<Mutex<String>>,
    /// Every answer it gave.
    answers: Mutex<String>,
    http: reqwest::Client,
}

impl Gui {
    /// Start `pqcd gui` and read the address it prints.
    async fn start(dir: &TempDir, wallet: Option<&Path>, node: &str) -> Self {
        let port: u16 = reserve_local_addr()
            .rsplit(':')
            .next()
            .and_then(|p| p.parse().ok())
            .expect("port");
        let scratch = dir.path().join("gui-tmp");
        fs::create_dir_all(&scratch).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_pqcd"))
            .arg("gui")
            .args(wallet.map(text))
            .args([
                "--node",
                node,
                "--no-open",
                "--port",
                &port.to_string(),
                "--base-url",
                BASE_URL,
                "--genesis",
                text(&dir.path().join("genesis.json")),
                "--evidence-dir",
                text(&dir.path().join("kept")),
                "--max-upload-mib",
                "1",
                "--wait-secs",
                "120",
            ])
            // The passphrase reaches the program from the page only.
            .env_remove("VIPER_PASSPHRASE")
            .env("RUST_LOG", "debug")
            .env("TMPDIR", &scratch)
            // No wallet of whoever runs the tests is looked for.
            .env("HOME", dir.path())
            .env("VIPER_AUDIT_LOG_DIR", dir.path().join("audit"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn pqcd gui");
        let printed = Arc::new(Mutex::new(String::new()));
        for stream in [
            Box::new(child.stdout.take().expect("stdout")) as Box<dyn std::io::Read + Send>,
            Box::new(child.stderr.take().expect("stderr")),
        ] {
            let printed = printed.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(stream).lines().map_while(Result::ok) {
                    let mut all = printed.lock().unwrap();
                    all.push_str(&line);
                    all.push('\n');
                }
            });
        }
        let deadline = Instant::now() + scaled(Duration::from_secs(30));
        let token = loop {
            let found = printed
                .lock()
                .unwrap()
                .lines()
                .find_map(|line| line.trim().split_once("/#t=").map(|(_, t)| t.to_string()));
            if let Some(token) = found {
                break token;
            }
            assert!(
                Instant::now() < deadline,
                "pqcd gui printed no address:\n{}",
                printed.lock().unwrap()
            );
            time::sleep(Duration::from_millis(100)).await;
        };
        Self {
            child,
            port,
            token,
            printed,
            answers: Mutex::new(String::new()),
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("client"),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn remember(&self, bytes: &[u8]) {
        let mut answers = self.answers.lock().unwrap();
        answers.push_str(&String::from_utf8_lossy(bytes));
        answers.push('\n');
    }

    async fn get(&self, path: &str) -> (u16, Vec<u8>) {
        let response = self
            .http
            .get(self.url(path))
            .bearer_auth(&self.token)
            .send()
            .await
            .expect("request");
        let status = response.status().as_u16();
        let bytes = response.bytes().await.expect("body").to_vec();
        self.remember(&bytes);
        (status, bytes)
    }

    async fn get_json(&self, path: &str) -> Value {
        let (status, bytes) = self.get(path).await;
        let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        assert_eq!(status, 200, "GET {path}: {json}");
        json
    }

    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        let response = self
            .http
            .post(self.url(path))
            .bearer_auth(&self.token)
            .header("Origin", format!("http://127.0.0.1:{}", self.port))
            .json(&body)
            .send()
            .await
            .expect("request");
        let status = response.status().as_u16();
        let bytes = response.bytes().await.expect("body").to_vec();
        self.remember(&bytes);
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn ok(&self, path: &str, body: Value) -> Value {
        let (status, json) = self.post(path, body).await;
        assert_eq!(status, 200, "POST {path}: {json}");
        json
    }

    async fn upload(&self, name: &str, bytes: &[u8]) -> Value {
        let response = self
            .http
            .post(self.url(&format!("/api/upload?name={name}")))
            .bearer_auth(&self.token)
            .body(bytes.to_vec())
            .send()
            .await
            .expect("upload");
        let status = response.status().as_u16();
        let json: Value = response.json().await.expect("json");
        assert_eq!(status, 200, "upload {name}: {json}");
        json
    }

    /// Ask until the seal is in a block and its evidence is kept.
    async fn sealed(&self, job: &Value) -> Value {
        let deadline = Instant::now() + scaled(Duration::from_secs(180));
        loop {
            let state = self.ok("/api/seal/result", json!({ "job": job })).await;
            if state["state"] == "done" {
                return state;
            }
            assert!(
                Instant::now() < deadline,
                "the seal did not finish: {state}"
            );
            time::sleep(Duration::from_millis(400)).await;
        }
    }

    /// Send a signal, and wait for the program to end.
    fn stop(&mut self, signal: libc::c_int) {
        // SAFETY: `kill` with the id of a child this process started and has
        // not waited for yet.
        #[allow(unsafe_code)]
        unsafe {
            libc::kill(self.child.id() as libc::pid_t, signal);
        }
        let _ = self.child.wait();
    }
}

impl Drop for Gui {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Every path under `root`.
fn walk(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(dir) = todo.pop() {
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                todo.push(path.clone());
            }
            found.push(path);
        }
    }
    found
}

fn sha3_384_hex(bytes: &[u8]) -> String {
    hex::encode(sha3::Sha3_384::digest(bytes))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_is_sealed_verified_and_printed_from_the_interface() -> Result<()> {
    let dir = TempDir::new("flow");
    let wallet = dir.path().join("wallet.json");

    // A wallet of the test chain, made the way a user makes one, and funded.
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
    node.wait_for_height(1, scaled(Duration::from_secs(30)))
        .await?;
    let api = format!("http://{}", node.api_addr.expect("api"));

    // The network is one no build knows: its genesis is given, as a user of
    // such a network gives it.
    write_genesis_file(&dir.path().join("genesis.json"));
    let mut gui = Gui::start(&dir, Some(&wallet), &api).await;
    let origin = format!("http://127.0.0.1:{}", gui.port);

    // 1. Who may talk to it.
    let page = gui.http.get(gui.url("/")).send().await?;
    assert_eq!(page.status(), 200);
    assert!(page.headers().get("set-cookie").is_none());
    let csp = page.headers()["content-security-policy"]
        .to_str()?
        .to_string();
    assert!(csp.starts_with("default-src 'none'; script-src 'sha256-"));
    assert_eq!(page.headers()["cache-control"], "no-store");
    let html = page.text().await?;
    assert!(html.contains("Sigilla") && html.contains("Verify"));
    // The page holds no secret; without the token nothing else answers.
    assert!(!html.contains(&gui.token));
    let bare = gui.http.get(gui.url("/api/status")).send().await?;
    assert_eq!(bare.status(), 401);
    let wrong = gui
        .http
        .get(gui.url("/api/status"))
        .bearer_auth("00112233")
        .send()
        .await?;
    assert_eq!(wrong.status(), 401);
    let in_address = gui
        .http
        .get(gui.url(&format!("/api/status?t={}", gui.token)))
        .send()
        .await?;
    assert_eq!(in_address.status(), 401);
    let unasked = gui
        .http
        .post(gui.url("/api/wallet/faucet"))
        .header("Origin", &origin)
        .send()
        .await?;
    assert_eq!(unasked.status(), 401);
    // Another name for this address, another site asking: refused even with
    // the token.
    let rebound = gui
        .http
        .get(gui.url("/api/status"))
        .header("Host", format!("attacker.example:{}", gui.port))
        .bearer_auth(&gui.token)
        .send()
        .await?;
    assert_eq!(rebound.status(), 403);
    let forged = gui
        .http
        .post(gui.url("/api/wallet/faucet"))
        .header("Origin", "https://attacker.example")
        .bearer_auth(&gui.token)
        .send()
        .await?;
    assert_eq!(forged.status(), 403);
    // And it listens on the loopback address only.
    assert!(gui.printed.lock().unwrap().contains("http://127.0.0.1:"));

    // 2. The status line.
    let status = gui.get_json("/api/status").await;
    assert_eq!(status["network"], "viper-gui-test");
    assert_eq!(status["node"]["reachable"], true);
    assert_eq!(status["node"]["same_network"], true);
    assert_eq!(
        status["wallet"]["address"],
        address.trim_start_matches("0x")
    );
    assert_eq!(status["wallet"]["on_chain"], true);
    assert_eq!(status["wallet"]["balance"], "1000000000000");
    assert_eq!(status["wallet"]["second_signature"], "missing");
    assert_eq!(status["qr_available"], true);
    assert_eq!(status["max_upload_bytes"], 1024 * 1024);

    // The upload limit of this run is 1 MiB.
    let too_big = gui
        .http
        .post(gui.url("/api/upload?name=big.bin"))
        .bearer_auth(&gui.token)
        .body(vec![0u8; 1024 * 1024 + 1])
        .send()
        .await;
    // The program refuses on the declared length, before it reads the body:
    // a client still writing may see the connection closed instead of the
    // 413 (the answer itself is pinned in `cli/gui/tests.rs`).
    match too_big {
        Ok(answer) => assert_eq!(answer.status(), 413),
        Err(error) => assert!(error.is_request() || error.is_body(), "{error:?}"),
    }
    // Nothing of it was kept, and the program goes on answering.
    let scratch_files = || -> usize {
        let up = dir.path().join("gui-tmp");
        // The owner file of the run is not something the page sent.
        walk(&up)
            .into_iter()
            .filter(|p| p.is_file() && p.file_name().is_some_and(|n| n != "owner"))
            .count()
    };
    assert_eq!(scratch_files(), 0);
    assert_eq!(
        gui.get_json("/api/status").await["network"],
        "viper-gui-test"
    );

    // 3. Not ready to seal, said in plain words; then made ready.
    let pdf = sample_pdf("The rent is 100 a month.");
    let uploaded = gui.upload("contratto.pdf", &pdf).await;
    assert_eq!(uploaded["digest"], sha3_384_hex(&pdf));
    let (code, refused) = gui
        .post("/api/seal/prepare", json!({ "files": [uploaded["id"]] }))
        .await;
    assert_eq!(code, 409, "{refused}");
    assert_eq!(refused["error"]["code"], "needs_key");
    assert!(refused["error"]["it"]
        .as_str()
        .is_some_and(|t| t.contains("seconda firma")));
    let (code, refused) = gui
        .post(
            "/api/wallet/prepare",
            json!({ "passphrase": WRONG_PASSPHRASE }),
        )
        .await;
    assert_eq!(code, 422, "{refused}");
    assert_eq!(refused["error"]["code"], "wrong_passphrase");
    let deadline = Instant::now() + scaled(Duration::from_secs(480));
    let mut asked: Option<Instant> = None;
    loop {
        let status = gui.get_json("/api/status").await;
        match status["wallet"]["second_signature"].as_str() {
            Some("active") => break,
            // Asked again if the first request did not land in time.
            Some("missing")
                if asked.is_none_or(|at| at.elapsed() > scaled(Duration::from_secs(60))) =>
            {
                let answer = gui
                    .ok("/api/wallet/prepare", json!({ "passphrase": PASSPHRASE }))
                    .await;
                assert!(
                    answer["state"] == "submitted" || answer["state"] == "existing",
                    "{answer}"
                );
                asked = Some(Instant::now());
            }
            _ => {}
        }
        assert!(
            Instant::now() < deadline,
            "the key never became active: {status}\n{}",
            gui.printed.lock().unwrap()
        );
        time::sleep(Duration::from_millis(300)).await;
    }

    // 4. Seal the PDF.
    let prepared = gui
        .ok("/api/seal/prepare", json!({ "files": [uploaded["id"]] }))
        .await;
    assert_eq!(prepared["network"], "viper-gui-test");
    assert_eq!(prepared["fingerprint"], sha3_384_hex(&pdf));
    assert_eq!(prepared["fingerprint_alg"], "sha3-384");
    assert_eq!(prepared["enough"], true);
    assert!(prepared["batch_root"].is_null());
    let fee: u64 = prepared["fee"].as_str().expect("fee").parse()?;
    assert!(fee > 0);
    let job = prepared["job"].clone();
    // Nothing was sent yet: the account has spent only the key registration.
    let (code, early) = gui.post("/api/seal/result", json!({ "job": job })).await;
    assert_eq!(code, 400, "{early}");
    let (code, refused) = gui
        .post(
            "/api/seal/confirm",
            json!({ "job": job, "passphrase": WRONG_PASSPHRASE }),
        )
        .await;
    assert_eq!(code, 422, "{refused}");
    assert_eq!(refused["error"]["code"], "wrong_passphrase");
    let confirmed = gui
        .ok(
            "/api/seal/confirm",
            json!({ "job": job, "passphrase": PASSPHRASE }),
        )
        .await;
    let attestation_id = confirmed["attestation_id"]
        .as_str()
        .expect("id")
        .to_string();
    assert_eq!(attestation_id.len(), 64);
    // A seal is sent once.
    let (code, twice) = gui
        .post(
            "/api/seal/confirm",
            json!({ "job": job, "passphrase": PASSPHRASE }),
        )
        .await;
    assert_eq!(code, 409, "{twice}");
    let done = gui.sealed(&job).await;
    assert_eq!(done["attestation_id"], attestation_id.as_str());
    assert_eq!(done["network"], "viper-gui-test");
    assert!(done["height"].as_u64().is_some_and(|h| h > 0));
    // Checked against the genesis given at start.
    assert_eq!(done["anchor_unverified"], false);
    assert_eq!(done["documents"][0]["name"], "contratto.pdf");
    assert_eq!(done["documents"][0]["pdf"], true);

    // What the chain holds is what `pqcd wallet attest` writes: a long-lived
    // attestation of the SHA3-384 of the file, co-signed.
    let record: Value = reqwest::get(format!("{api}/v1/attestations/{attestation_id}"))
        .await?
        .json()
        .await?;
    assert_eq!(record["long_term"]["fingerprint_alg"], "sha3-384");
    assert_eq!(record["long_term"]["fingerprint"], sha3_384_hex(&pdf));
    assert_eq!(
        record["issuer"].as_str(),
        Some(address.trim_start_matches("0x"))
    );

    // The evidence file, checked by the command with no node.
    let base = format!("/api/seal/{}/0", job.as_str().expect("job"));
    let (code, evidence) = gui.get(&format!("{base}/evidence")).await;
    assert_eq!(code, 200);
    let original = dir.path().join("contratto.pdf");
    let evidence_path = dir.path().join("contratto.pdf.evidence.json");
    fs::write(&original, &pdf)?;
    fs::write(&evidence_path, &evidence)?;
    let checked = pqcd(&[
        "evidence",
        "verify",
        text(&evidence_path),
        "--file",
        text(&original),
        "--genesis",
        text(&dir.path().join("genesis.json")),
    ])
    .await;
    assert!(checked.success, "{}", checked.all());
    assert!(
        checked.stdout.contains(&attestation_id),
        "{}",
        checked.all()
    );
    // A copy was kept outside the files of the run.
    let kept: Vec<PathBuf> = fs::read_dir(dir.path().join("kept"))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(fs::read(&kept[0])?, evidence);

    // The PDF with the QR: the original, byte for byte, and then the stamp.
    let (code, stamped) = gui.get(&format!("{base}/stamped.pdf")).await;
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&stamped));
    assert!(stamped.len() > pdf.len() && stamped.starts_with(&pdf));
    let stamps = pqcd::print::pdf::stamps_of(&stamped)?;
    assert_eq!(stamps.len(), 1);
    // The same QR as an image.
    let (code, svg) = gui.get(&format!("{base}/qr.svg")).await;
    assert_eq!(code, 200);
    let svg = String::from_utf8(svg)?;
    assert!(svg.contains("<svg"));
    // The address the QR carries is the title of the image.
    let qr_address = svg
        .split_once("<title>")
        .and_then(|(_, rest)| rest.split_once("</title>"))
        .map(|(title, _)| title.replace("&amp;", "&"))
        .expect("the address of the QR");
    assert!(
        qr_address.starts_with(&format!("{BASE_URL}/v/{attestation_id}")),
        "{qr_address}"
    );
    let (code, png) = gui.get(&format!("{base}/qr.png")).await;
    assert_eq!(code, 200);
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    let (code, _) = gui.get(&format!("{base}/other")).await;
    assert_eq!(code, 404);

    // 5. Verify: the file, and the file with one byte changed.
    let evidence_upload = gui.upload("contratto.pdf.evidence.json", &evidence).await;
    let mut changed = pdf.clone();
    let middle = changed.len() / 2;
    changed[middle] ^= 0x01;
    let tampered = gui.upload("contratto.pdf", &changed).await;
    let good = gui.upload("contratto.pdf", &pdf).await;

    let verdict = gui
        .ok(
            "/api/verify",
            json!({ "file": good["id"], "evidence": evidence_upload["id"] }),
        )
        .await;
    assert_eq!(verdict["verdict"], "ok", "{verdict}");
    assert_eq!(verdict["source"], "evidence_file");
    assert_eq!(verdict["report"]["document_matched"], true);
    assert_eq!(
        verdict["report"]["attestation"]["attestation_id"],
        attestation_id.as_str()
    );
    assert_eq!(verdict["report"]["block"]["height"], done["height"]);
    assert_eq!(verdict["report"]["keys"].as_array().map(Vec::len), Some(2));
    assert_eq!(verdict["now"]["found"], true);
    let verdict = gui
        .ok(
            "/api/verify",
            json!({ "file": tampered["id"], "evidence": evidence_upload["id"] }),
        )
        .await;
    assert_eq!(verdict["verdict"], "fail", "{verdict}");
    assert_eq!(verdict["failure"]["kind"], "document");

    // By the identifier of the seal: the evidence comes from the node.
    let verdict = gui
        .ok(
            "/api/verify",
            json!({ "file": good["id"], "reference": attestation_id }),
        )
        .await;
    assert_eq!(verdict["verdict"], "ok", "{verdict}");
    assert_eq!(verdict["source"], "node");
    let verdict = gui
        .ok(
            "/api/verify",
            json!({ "file": tampered["id"], "reference": attestation_id }),
        )
        .await;
    assert_eq!(verdict["verdict"], "fail", "{verdict}");
    assert_eq!(verdict["failure"]["kind"], "document");
    // By the address the QR carries, as `pqcd print check` reads it.
    let verdict = gui
        .ok(
            "/api/verify",
            json!({ "file": good["id"], "reference": qr_address.clone() }),
        )
        .await;
    assert_eq!(verdict["verdict"], "ok", "{verdict}");
    assert_eq!(verdict["source"], "qr");
    let verdict = gui
        .ok(
            "/api/verify",
            json!({ "file": tampered["id"], "reference": qr_address }),
        )
        .await;
    assert_eq!(verdict["verdict"], "fail", "{verdict}");
    assert_eq!(verdict["failure"]["kind"], "document", "{verdict}");
    // The file alone: found among the evidence kept on this computer.
    let verdict = gui.ok("/api/verify", json!({ "file": good["id"] })).await;
    assert_eq!(verdict["verdict"], "ok", "{verdict}");
    assert_eq!(verdict["source"], "kept_evidence");
    let verdict = gui
        .ok("/api/verify", json!({ "file": tampered["id"] }))
        .await;
    assert_eq!(verdict["verdict"], "unknown", "{verdict}");
    let (code, missing) = gui
        .post(
            "/api/verify",
            json!({ "file": good["id"], "reference": "ab".repeat(32) }),
        )
        .await;
    assert_eq!(code, 404, "{missing}");
    assert_eq!(missing["error"]["code"], "attestation_not_found");

    // 6. Three files, one seal.
    let texts: [&[u8]; 3] = [b"first deed\n", b"second deed\n", b"third deed\n"];
    let mut ids = Vec::new();
    for (i, content) in texts.iter().enumerate() {
        ids.push(gui.upload(&format!("deed-{i}.txt"), content).await["id"].clone());
    }
    let prepared = gui.ok("/api/seal/prepare", json!({ "files": ids })).await;
    assert!(prepared["batch_root"].is_string(), "{prepared}");
    assert_eq!(prepared["documents"].as_array().map(Vec::len), Some(3));
    let batch_job = prepared["job"].clone();
    let confirmed = gui
        .ok(
            "/api/seal/confirm",
            json!({ "job": batch_job, "passphrase": PASSPHRASE }),
        )
        .await;
    let batch_id = confirmed["attestation_id"]
        .as_str()
        .expect("id")
        .to_string();
    let done = gui.sealed(&batch_job).await;
    assert_eq!(done["documents"].as_array().map(Vec::len), Some(3));
    let record: Value = reqwest::get(format!("{api}/v1/attestations/{batch_id}"))
        .await?
        .json()
        .await?;
    assert_eq!(record["long_term"]["fingerprint"], prepared["batch_root"]);
    for (i, content) in texts.iter().enumerate() {
        let (code, evidence) = gui
            .get(&format!(
                "/api/seal/{}/{i}/evidence",
                batch_job.as_str().expect("job")
            ))
            .await;
        assert_eq!(code, 200);
        let document = dir.path().join(format!("deed-{i}.txt"));
        let evidence_path = dir.path().join(format!("deed-{i}.evidence.json"));
        fs::write(&document, content)?;
        fs::write(&evidence_path, &evidence)?;
        let checked = pqcd(&[
            "evidence",
            "verify",
            text(&evidence_path),
            "--file",
            text(&document),
            "--genesis",
            text(&dir.path().join("genesis.json")),
        ])
        .await;
        assert!(checked.success, "{}", checked.all());
        // The evidence of one document does not cover another.
        let other = dir.path().join(format!("deed-{}.txt", (i + 1) % 3));
        fs::write(&other, texts[(i + 1) % 3])?;
        let crossed = pqcd(&[
            "evidence",
            "verify",
            text(&evidence_path),
            "--file",
            text(&other),
            "--genesis",
            text(&dir.path().join("genesis.json")),
        ])
        .await;
        assert!(!crossed.success, "{}", crossed.all());
    }
    // The QR of a document of a batch carries its path.
    let (code, svg) = gui
        .get(&format!(
            "/api/seal/{}/1/qr.svg",
            batch_job.as_str().expect("job")
        ))
        .await;
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&svg));
    assert!(String::from_utf8_lossy(&svg).contains(&batch_id));
    let second = gui.upload("deed-1.txt", texts[1]).await;
    let verdict = gui.ok("/api/verify", json!({ "file": second["id"] })).await;
    assert_eq!(verdict["verdict"], "ok", "{verdict}");
    assert_eq!(verdict["report"]["batch"]["count"], 3);
    assert_eq!(verdict["report"]["batch"]["document_index"], 1);
    // The same content twice is refused before anything is signed.
    let twin_a = gui.upload("a.txt", b"same bytes").await;
    let twin_b = gui.upload("b.txt", b"same bytes").await;
    let (code, refused) = gui
        .post(
            "/api/seal/prepare",
            json!({ "files": [twin_a["id"], twin_b["id"]] }),
        )
        .await;
    assert_eq!(code, 422, "{refused}");
    assert_eq!(refused["error"]["code"], "duplicate_document");

    // 7. Renew a folder of signed documents.
    let archive = dir.path().join("atti");
    fs::create_dir_all(&archive)?;
    let signer = TestSigner::new(&[0x21; 32], "Anna Bianchi (test signer)").unwrap();
    fs::write(
        archive.join("contract.pdf"),
        signed_pdf(&signer, "The rent is 100 a month.", 1_750_000_000),
    )?;
    fs::write(archive.join("note.txt"), b"a note with no signature\n")?;
    let (code, refused) = gui
        .post("/api/renew/scan", json!({ "folder": "relative/path" }))
        .await;
    assert_eq!(code, 400, "{refused}");
    let scanned = gui
        .ok("/api/renew/scan", json!({ "folder": text(&archive) }))
        .await;
    assert_eq!(scanned["documents"], 2, "{scanned}");
    assert_eq!(scanned["generation"], 1);
    let signatures = scanned["signatures"].as_array().expect("signatures");
    assert_eq!(signatures.len(), 1, "{scanned}");
    assert_eq!(signatures[0]["path"], "contract.pdf");
    assert_eq!(signatures[0]["family"], "ECDSA");
    assert_eq!(signatures[0]["quantum_vulnerable"], true);
    assert_eq!(signatures[0]["check"], "verified");
    let package = PathBuf::from(scanned["package"].as_str().expect("package"));
    assert_eq!(package, dir.path().join("atti-viper-renewal"));
    // A second scan does not write over the first package.
    let (code, refused) = gui
        .post("/api/renew/scan", json!({ "folder": text(&archive) }))
        .await;
    assert_eq!(code, 409, "{refused}");
    assert_eq!(refused["error"]["code"], "output_exists");
    let (code, refused) = gui
        .post(
            "/api/renew/anchor",
            json!({ "package": text(&package), "passphrase": WRONG_PASSPHRASE }),
        )
        .await;
    assert_eq!(code, 422, "{refused}");
    let renewed = gui
        .ok(
            "/api/renew/anchor",
            json!({ "package": text(&package), "passphrase": PASSPHRASE }),
        )
        .await;
    assert_eq!(renewed["evidence_written"], 2, "{renewed}");
    let verified = pqcd(&["renew", "verify", text(&package)]).await;
    assert!(verified.success, "{}", verified.all());
    assert!(
        verified
            .stdout
            .contains("checked: 2 file(s), 2 verified, 0 failed"),
        "{}",
        verified.all()
    );

    // 8. The passphrase: in no answer, in nothing printed; and Ctrl-C leaves
    //    none of the files the page sent.
    let scratch = dir.path().join("gui-tmp");
    assert!(fs::read_dir(&scratch)?.count() > 0);
    gui.stop(libc::SIGINT);
    time::sleep(Duration::from_millis(200)).await;
    let printed = gui.printed.lock().unwrap().clone();
    let answers = gui.answers.lock().unwrap().clone();
    for secret in [PASSPHRASE, WRONG_PASSPHRASE, "solo questa prova"] {
        assert!(!printed.contains(secret), "printed:\n{printed}");
        assert!(!answers.contains(secret));
    }
    assert!(printed.contains("graphical interface"), "{printed}");
    assert_eq!(
        fs::read_dir(&scratch)?.count(),
        0,
        "files of the run were left behind"
    );

    node.shutdown().await?;
    Ok(())
}

/// Closing the terminal (a hang-up) or stopping the service (a termination)
/// ends the program as Ctrl-C does: the files the page sent are removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_files_of_a_run_are_removed_however_it_is_stopped() -> Result<()> {
    for signal in [libc::SIGHUP, libc::SIGTERM] {
        let dir = TempDir::new("stop");
        write_genesis_file(&dir.path().join("genesis.json"));
        // No wallet and no node behind the address: the page still verifies.
        let mut gui = Gui::start(&dir, None, "http://127.0.0.1:9").await;
        let status = gui.get_json("/api/status").await;
        assert!(status["wallet"].is_null(), "{status}");
        gui.upload("atto.txt", b"a file the page sent\n").await;
        let scratch = dir.path().join("gui-tmp");
        assert!(fs::read_dir(&scratch)?.count() > 0);
        gui.stop(signal);
        assert_eq!(
            fs::read_dir(&scratch)?.count(),
            0,
            "files of the run were left behind after signal {signal}"
        );
    }
    Ok(())
}
