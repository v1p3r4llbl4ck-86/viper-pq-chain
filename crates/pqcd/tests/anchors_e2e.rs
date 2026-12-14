// SPDX-License-Identifier: BUSL-1.1
//! External anchors, end to end (ADR-081): a devnet node with
//! `anchors.enabled`, an OpenTimestamps calendar and an RFC 3161 authority
//! that run in the test, and the evidence the node hands out checked by
//! `viper_evidence::verify`, which knows nothing of the node.
//!
//! The calendar and the authority are an HTTP server on the loopback: the
//! test never leaves the machine. The authority signs with the toy key of
//! `pqc_tsa::testing`; the calendar "confirms in Bitcoin" when the test
//! says so, at a block height of its invention (no header exists for it, so
//! the header check is covered in `viper-evidence` with a real proof).

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use axum::{
    body::Bytes,
    extract::{Path as AxumPath, State},
    http::StatusCode,
    routing::{get, post},
    Router,
};
use ciborium::value::Value;
use pqc_crypto::{derive_address, ml_dsa_public_key_from_seed, ml_dsa_sign_with_seed, AlgId};
use pqc_tsa::testing::TestTsa;
use pqc_tx::{codec::encode_tx, compute_tx_hash, preimage::build_preimage, validate::FeeParams};
use pqc_types::{
    account::Address,
    attestation::AttestationId,
    keyset::allowed_tx,
    transaction::{MsgType, Transaction},
};
use pqcd::{
    devnet::start_from_config_path,
    node::{
        AnchorsConfig, DevnetConfig, GenesisAccountConfig, GenesisKeyConfig, GenesisKeyStatus,
        NodeConfig, NodeRole, PeerConfig, ValidatorConfig,
    },
};
use tokio::time::{self, Duration, Instant};
use viper_evidence::{
    ots::{Attestation, Op, Timestamp},
    verify, VerifyOptions,
};

#[path = "common/ports.rs"]
mod ports;
use ports::reserve_local_addr;

const ANCHOR_PREV_HASH: [u8; 32] = [0x11; 32];
const SENDER_SEED: [u8; 32] = [0xAA; 32];
const SENDER_BALANCE: u128 = 10_000_000;
const CHAIN_ID: &[u8] = b"viper-anchors-test";
const WINDOW: u64 = 5;
const BITCOIN_HEIGHT: u64 = 912_345;

/// Deadlines are multiplied by `PQCD_TEST_TIME_SCALE`, as in the other
/// devnet tests.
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
            "pqcd-anchors-e2e-{label}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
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

/// The three genesis validators: (node id, address, commit seed).
fn genesis_validators() -> Vec<(&'static str, [u8; 32], [u8; 32])> {
    vec![
        ("validator-1", [0xA1; 32], [0x11; 32]),
        ("validator-2", [0xA2; 32], [0x22; 32]),
        ("validator-3", [0xA3; 32], [0x33; 32]),
    ]
}

fn validator_configs(include_seeds: bool) -> Vec<ValidatorConfig> {
    genesis_validators()
        .into_iter()
        .map(|(node_id, address, seed)| ValidatorConfig {
            node_id: node_id.to_owned(),
            address_hex: hex::encode(address),
            sig_alg_id: AlgId::MlDsa65.as_u16(),
            public_key_hex: hex::encode(
                ml_dsa_public_key_from_seed(AlgId::MlDsa65, &seed).expect("public key"),
            ),
            commit_seed_hex: include_seeds.then(|| hex::encode(seed)),
            archival_sk_hex: None,
        })
        .collect()
}

fn sender_pk() -> Vec<u8> {
    ml_dsa_public_key_from_seed(AlgId::MlDsa65, &SENDER_SEED).expect("sender public key")
}

fn sender_address() -> Address {
    Address(derive_address(CHAIN_ID, AlgId::MlDsa65, &sender_pk()))
}

fn sender_genesis() -> GenesisAccountConfig {
    GenesisAccountConfig {
        address_hex: hex::encode(sender_address().0),
        balance: SENDER_BALANCE,
        nonce: 0,
        keys: vec![GenesisKeyConfig {
            alg_id: AlgId::MlDsa65.as_u16(),
            pk_hex: hex::encode(sender_pk()),
            key_version: 1,
            valid_from_height: 0,
            status: GenesisKeyStatus::Active,
            allowed_tx_types: allowed_tx::ALL,
        }],
    }
}

fn node_config(
    node_id: &str,
    data_dir: &Path,
    role: NodeRole,
    p2p_addr: &str,
    producer_addr: Option<&str>,
    anchors: AnchorsConfig,
) -> NodeConfig {
    let producer = role == NodeRole::Validator;
    NodeConfig {
        node_id: node_id.to_owned(),
        data_dir: data_dir.to_path_buf(),
        chain_id_hex: hex::encode(CHAIN_ID),
        anchor_prev_hash_hex: hex::encode(ANCHOR_PREV_HASH),
        fee_params: FeeParams::default(),
        p2p_listen_addr: Some(p2p_addr.to_owned()),
        api_listen_addr: Some(reserve_local_addr()),
        peers: producer_addr
            .map(|addr| {
                vec![PeerConfig {
                    node_id: "producer".to_owned(),
                    p2p_addr: addr.to_owned(),
                }]
            })
            .unwrap_or_default(),
        devnet: DevnetConfig {
            role,
            sync_interval_ms: 50,
            block_time_ms: 200,
            proposer_address_hex: producer.then(|| hex::encode([0x99u8; 32])),
            quorum_threshold: None,
            validators: validator_configs(producer),
            snapshot_source: None,
            ..Default::default()
        },
        genesis_accounts: vec![sender_genesis()],
        rate_limit: Default::default(),
        libp2p: None,
        anchors,
        sender_budget: Default::default(),
        api: Default::default(),
    }
}

fn write_config(path: &Path, config: &NodeConfig) {
    fs::write(path, serde_json::to_vec_pretty(config).unwrap()).unwrap();
}

/// A signed transaction of the sender, encoded.
fn signed_tx(msg_type: MsgType, nonce: u64, fee: u64, gas_limit: u64, payload: Vec<u8>) -> Vec<u8> {
    let fork_digest =
        pqcd::node::fork_digest_for_validators(&validator_configs(false)).expect("fork digest");
    let mut tx = Transaction {
        tx_version: 1,
        chain_id: CHAIN_ID.to_vec(),
        msg_type,
        sender: sender_address(),
        nonce,
        fee,
        fee_tip: 0,
        gas_limit,
        payload,
        sig_alg_id: AlgId::MlDsa65,
        sig_key_version: 1,
        signature: vec![],
    };
    let preimage = build_preimage(&fork_digest, &tx).expect("preimage");
    tx.signature =
        ml_dsa_sign_with_seed(AlgId::MlDsa65, &SENDER_SEED, &preimage).expect("signature");
    encode_tx(&tx).expect("encode")
}

fn attestation_create_tx(nonce: u64) -> (Vec<u8>, AttestationId) {
    let entries = vec![
        (Value::Integer(1.into()), Value::Bytes(vec![0x55; 32])), // subject
        (Value::Integer(2.into()), Value::Integer(1.into())),     // attestation_type
        (Value::Integer(3.into()), Value::Bytes(vec![0x22; 32])), // content_hash
        (Value::Integer(4.into()), Value::Bytes(vec![0x33; 32])), // schema_id
    ];
    let mut payload = Vec::new();
    ciborium::into_writer(&Value::Map(entries), &mut payload).unwrap();
    let raw = signed_tx(MsgType::AttestationCreate, nonce, 500, 100_000, payload);
    let id = AttestationId(compute_tx_hash(&raw));
    (raw, id)
}

/// Poll `check` until it holds, or fail with `what`.
async fn wait_until<F, Fut>(what: &str, timeout: Duration, mut check: F) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + scaled(timeout);
    loop {
        if check().await {
            return Ok(());
        }
        if Instant::now() >= deadline {
            anyhow::bail!("timed out waiting for: {what}");
        }
        time::sleep(Duration::from_millis(50)).await;
    }
}

struct CliOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

/// Run the `pqcd` binary off the async runtime (the nodes keep serving).
async fn pqcd(args: Vec<String>) -> CliOutput {
    tokio::task::spawn_blocking(move || {
        let output = Command::new(env!("CARGO_BIN_EXE_pqcd"))
            .args(&args)
            .env("RUST_LOG", "warn")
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

fn path_arg(path: &Path) -> String {
    path.to_str().expect("utf-8 path").to_owned()
}

fn test_tsa() -> TestTsa {
    TestTsa::new(&[9u8; 32], "Viper e2e test TSA").expect("test authority")
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone)]
struct Outside {
    url: String,
    confirmed: Arc<AtomicBool>,
}

async fn calendar_digest(State(ctx): State<Outside>, body: Bytes) -> (StatusCode, Vec<u8>) {
    let append = Op::Append(vec![0xc4; 16]);
    let mut first = Timestamp::new(body.to_vec());
    let mut second = Timestamp::new(append.apply(&body));
    let mut third = Timestamp::new(Op::Sha256.apply(&second.msg));
    third.attestations.push(Attestation::Pending {
        uri: ctx.url.clone(),
    });
    second.ops.push((Op::Sha256, third));
    first.ops.push((append, second));
    (StatusCode::OK, first.serialize().expect("serialize"))
}

async fn calendar_timestamp(
    State(ctx): State<Outside>,
    AxumPath(commitment): AxumPath<String>,
) -> (StatusCode, Vec<u8>) {
    if !ctx.confirmed.load(Ordering::SeqCst) {
        return (StatusCode::NOT_FOUND, b"Pending confirmation".to_vec());
    }
    let Ok(commitment) = hex::decode(commitment) else {
        return (StatusCode::BAD_REQUEST, Vec::new());
    };
    let prepend = Op::Prepend(b"tx".to_vec());
    let mut first = Timestamp::new(commitment.clone());
    let mut second = Timestamp::new(prepend.apply(&commitment));
    let mut third = Timestamp::new(Op::Sha256.apply(&second.msg));
    third.attestations.push(Attestation::Bitcoin {
        height: BITCOIN_HEIGHT,
    });
    second.ops.push((Op::Sha256, third));
    first.ops.push((prepend, second));
    (StatusCode::OK, first.serialize().expect("serialize"))
}

async fn authority(body: Bytes) -> (StatusCode, Vec<u8>) {
    match test_tsa().respond(&body, unix_now()) {
        Ok(response) => (StatusCode::OK, response),
        Err(_) => (StatusCode::BAD_REQUEST, Vec::new()),
    }
}

/// Start the calendar and the authority; returns their base URL and the
/// switch that makes the calendar confirm.
async fn start_outside() -> Result<Outside> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let outside = Outside {
        url: format!("http://{}", listener.local_addr()?),
        confirmed: Arc::new(AtomicBool::new(false)),
    };
    let app = Router::new()
        .route("/digest", post(calendar_digest))
        .route("/timestamp/{commitment}", get(calendar_timestamp))
        .route("/tsr", post(authority))
        .with_state(outside.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(outside)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_anchors_its_windows_and_the_evidence_carries_them() -> Result<()> {
    let outside = start_outside().await?;
    let dir = TempDir::new("flow");
    let cfg = dir.path().join("producer.json");
    let anchors = AnchorsConfig {
        enabled: true,
        window_blocks: WINDOW,
        ots_calendars: vec![outside.url.clone()],
        tsa_urls: vec![format!("{}/tsr", outside.url)],
        poll_interval_secs: 1,
        upgrade_interval_secs: 1,
        request_timeout_secs: 5,
        ..AnchorsConfig::default()
    };
    write_config(
        &cfg,
        &node_config(
            "producer",
            &dir.path().join("producer"),
            NodeRole::Validator,
            &reserve_local_addr(),
            None,
            anchors,
        ),
    );
    let node = start_from_config_path(&cfg).await?;
    node.wait_for_height(1, scaled(Duration::from_secs(10)))
        .await?;
    let api = format!("http://{}", node.api_addr.expect("api"));
    let client = reqwest::Client::new();

    let (raw, id) = attestation_create_tx(0);
    node.inject_tx(raw).await?;
    wait_until("the attestation", Duration::from_secs(20), || async {
        node.attestation_exists(&id).await
    })
    .await?;

    // Before its window closes and is anchored, the evidence has no anchors
    // and says so; afterwards it carries them. Either may be seen first
    // (the chain is fast), so only the final state is required.
    let trusted = VerifyOptions {
        tsa_trusted_certs: vec![test_tsa().certificate_der().to_vec()],
        ..VerifyOptions::default()
    };
    let deadline = Instant::now() + scaled(Duration::from_secs(40));
    let evidence = loop {
        if let Ok(e) = node.evidence(&id).await {
            if e.anchors.is_some() {
                break e;
            }
            let report = verify(&e, &VerifyOptions::default()).expect("verifies");
            assert!(report.anchors.is_none());
            assert!(report.render_text().contains("none in this file"));
        }
        anyhow::ensure!(Instant::now() < deadline, "no evidence with anchors");
        time::sleep(Duration::from_millis(100)).await;
    };
    let report = verify(&evidence, &trusted).map_err(|e| anyhow::anyhow!("{e}"))?;
    let anchors = report.anchors.as_ref().expect("anchors in the report");
    let height = report.block.height;
    assert!(anchors.first_height <= height && height <= anchors.last_height);
    assert_eq!(anchors.last_height - anchors.first_height + 1, WINDOW);
    assert_eq!((anchors.first_height - 1) % WINDOW, 0);
    assert_eq!(anchors.tsa.len(), 1);
    assert_eq!(anchors.tsa[0].signer_subject, "CN=Viper e2e test TSA");
    assert!(anchors.tsa[0].signature_valid);
    assert!(anchors.tsa[0].trusted_by.is_some());
    assert_eq!(anchors.ots.len(), 1);
    assert!(anchors.existed_before_unix.is_some());

    // A time-stamp nobody vouches for fails when trust is asked.
    let stranger = VerifyOptions {
        tsa_trusted_certs: vec![TestTsa::new(&[1u8; 32], "Somebody else")
            .expect("authority")
            .certificate_der()
            .to_vec()],
        ..VerifyOptions::default()
    };
    let error = verify(&evidence, &stranger).expect_err("untrusted");
    assert_eq!(error.check.name(), "anchors.tsa_trust");

    // A window of other blocks: the path no longer leads to the digest the
    // proofs are about.
    let mut tampered = evidence.clone();
    if let Some(section) = tampered.anchors.as_mut() {
        section.first_height += WINDOW;
        section.last_height += WINDOW;
    }
    assert!(verify(&tampered, &VerifyOptions::default()).is_err());

    // The calendar confirms; the node upgrades the proof by itself.
    outside.confirmed.store(true, Ordering::SeqCst);
    let deadline = Instant::now() + scaled(Duration::from_secs(30));
    let report = loop {
        if let Ok(e) = node.evidence(&id).await {
            let report = verify(&e, &trusted).expect("verifies");
            if report
                .anchors
                .as_ref()
                .is_some_and(|a| a.ots.iter().all(|o| o.status == "complete"))
            {
                break report;
            }
        }
        anyhow::ensure!(Instant::now() < deadline, "the proof never became complete");
        time::sleep(Duration::from_millis(100)).await;
    };
    let ots = &report.anchors.as_ref().expect("anchors").ots[0];
    assert_eq!(ots.bitcoin.len(), 1);
    assert_eq!(ots.bitcoin[0].height, BITCOIN_HEIGHT);
    assert!(!ots.bitcoin[0].header_checked);
    assert!(ots.pending.is_empty());

    // /v1/status and the metrics say what is anchored.
    let status: serde_json::Value = client
        .get(format!("{api}/v1/status"))
        .send()
        .await?
        .json()
        .await?;
    let section = &status["anchors"];
    assert_eq!(section["enabled"], true);
    assert_eq!(section["window_blocks"], WINDOW);
    assert!(section["windows"].as_u64().unwrap_or(0) >= 1);
    assert!(section["last_window"]["last_height"].as_u64().unwrap_or(0) >= WINDOW);
    assert!(section["ots_complete"].as_u64().unwrap_or(0) >= 1);
    assert!(section["tsa_tokens"].as_u64().unwrap_or(0) >= 1);
    let metrics = client
        .get(format!("{api}/v1/metrics"))
        .send()
        .await?
        .text()
        .await?;
    assert!(metrics.contains("pqchain_anchor_enabled 1"), "{metrics}");
    assert!(metrics.contains("pqchain_anchor_failures_total{kind=\"tsa\"} 0"));

    // The command line beside the running node: status reads the files.
    let out = pqcd(vec!["anchor".into(), "status".into(), path_arg(&cfg)]).await;
    assert!(out.success, "{}", out.stderr);
    assert!(
        out.stdout.contains("anchoring in the node: on"),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout
            .contains(&format!("complete, Bitcoin block {BITCOIN_HEIGHT}")),
        "{}",
        out.stdout
    );
    // `run` needs the chain store, which the node holds.
    let out = pqcd(vec!["anchor".into(), "run".into(), path_arg(&cfg)]).await;
    assert!(!out.success);
    assert!(out.stderr.contains("is the node running"), "{}", out.stderr);

    // The evidence file, checked by the binary with the trusted certificate.
    let evidence = node
        .evidence(&id)
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let evidence_path = dir.path().join("evidence.json");
    fs::write(&evidence_path, serde_json::to_vec_pretty(&evidence)?)?;
    let cert_path = dir.path().join("tsa.der");
    fs::write(&cert_path, test_tsa().certificate_der())?;
    let out = pqcd(vec![
        "evidence".into(),
        "verify".into(),
        path_arg(&evidence_path),
        "--tsa-cert".into(),
        path_arg(&cert_path),
    ])
    .await;
    // The test network is not one the verifier knows and no genesis file is
    // given: the checks run and are printed, the exit says "not recognised".
    assert!(!out.success);
    assert!(out.stderr.contains("is not recognised"), "{}", out.stderr);
    assert!(out.stdout.contains("external anchors:"), "{}", out.stdout);
    assert!(
        out.stdout.contains("CN=Viper e2e test TSA"),
        "{}",
        out.stdout
    );
    // A header that is not of that block is refused by name.
    let out = pqcd(vec![
        "evidence".into(),
        "verify".into(),
        path_arg(&evidence_path),
        "--bitcoin-header".into(),
        "00".repeat(80),
    ])
    .await;
    assert!(!out.success);
    assert!(
        out.stderr.contains("anchors.bitcoin_header"),
        "{}",
        out.stderr
    );

    // Stopped node: `anchor run` anchors what is left and exits clean.
    node.shutdown().await?;
    let out = pqcd(vec![
        "anchor".into(),
        "run".into(),
        path_arg(&cfg),
        "--max".into(),
        "50".into(),
    ])
    .await;
    assert!(out.success, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("ANCHOR_OK"), "{}", out.stdout);
    let out = pqcd(vec!["anchor".into(), "upgrade".into(), path_arg(&cfg)]).await;
    assert!(out.success, "{}", out.stderr);
    Ok(())
}
