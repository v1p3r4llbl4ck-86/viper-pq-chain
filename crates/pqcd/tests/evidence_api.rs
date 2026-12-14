// SPDX-License-Identifier: BUSL-1.1
//! Offline evidence, node side: the validator-set history index, the evidence
//! builder, `GET /v1/evidence/{attestation_id}` and the `pqcd evidence`
//! command line, on an in-process devnet with real ML-DSA-65 signatures.
//!
//! One producer holds the three genesis validator keys; a follower imports
//! its blocks. The attester creates an attestation, then registers as a
//! fourth validator and exits again, so the chain has two validator-set
//! changes after the attestation. Whatever the nodes hand out must pass
//! `viper_evidence::verify`, which knows nothing of the node.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use ciborium::value::Value;
use pqc_crypto::{derive_address, ml_dsa_public_key_from_seed, ml_dsa_sign_with_seed, AlgId};
use pqc_state::{encode_empty_validator_payload, encode_register_payload};
use pqc_tx::{codec::encode_tx, compute_tx_hash, preimage::build_preimage, validate::FeeParams};
use pqc_types::{
    account::Address,
    attestation::AttestationId,
    keyset::allowed_tx,
    transaction::{MsgType, Transaction},
    validator::ValidatorRegisterPayload,
};
use pqcd::{
    devnet::{start_from_config_path, DevnetNodeHandle},
    evidence::EvidenceError,
    node::{
        DevnetConfig, GenesisAccountConfig, GenesisKeyConfig, GenesisKeyStatus, NodeConfig,
        NodeRole, PeerConfig, RateLimitConfig, ValidatorConfig,
    },
};
use tokio::time::{self, Duration, Instant};
use viper_evidence::{parse_evidence, verify, Evidence, GenesisFile, VerifyOptions};

#[path = "common/ports.rs"]
mod ports;
use ports::reserve_local_addr;

const ANCHOR_PREV_HASH: [u8; 32] = [0x11; 32];
const SENDER_SEED: [u8; 32] = [0xAA; 32];
const SENDER_BALANCE: u128 = 10_000_000;
/// A chain id no build knows: the verifier reports the network as unknown.
const CHAIN_ID: &[u8] = b"viper-evidence-test";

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
            "pqcd-evidence-{label}-{}-{unique}",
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
        anchors: Default::default(),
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

fn validator_register_tx(nonce: u64) -> Vec<u8> {
    let payload = ValidatorRegisterPayload {
        node_id: "validator-4".to_owned(),
        consensus_alg_id: AlgId::MlDsa65.as_u16(),
        consensus_pk: ml_dsa_public_key_from_seed(AlgId::MlDsa65, &[0xD4; 32])
            .expect("consensus key"),
        self_bond: 1_000,
        peer_id: vec![],
    };
    signed_tx(
        MsgType::ValidatorRegister,
        nonce,
        20_000,
        1_000_000,
        encode_register_payload(&payload),
    )
}

fn validator_exit_tx(nonce: u64) -> Vec<u8> {
    signed_tx(
        MsgType::ValidatorExit,
        nonce,
        20_000,
        1_000_000,
        encode_empty_validator_payload(),
    )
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

async fn wait_for_active_validators(nodes: &[&DevnetNodeHandle], count: usize) -> Result<()> {
    wait_until(
        &format!("{count} active validators on every node"),
        Duration::from_secs(20),
        || async {
            for node in nodes {
                if node.active_validator_addresses().await.len() != count {
                    return false;
                }
            }
            true
        },
    )
    .await
}

/// Evidence from `node`, waiting out the moments in which its index is one
/// block behind the question.
async fn evidence_from(node: &DevnetNodeHandle, id: &AttestationId) -> Result<Evidence> {
    let deadline = Instant::now() + scaled(Duration::from_secs(10));
    loop {
        match node.evidence(id).await {
            Ok(evidence) => return Ok(evidence),
            Err(e) if Instant::now() >= deadline => anyhow::bail!("no evidence: {e}"),
            Err(_) => time::sleep(Duration::from_millis(50)).await,
        }
    }
}

/// The genesis file of the test network, as `pqcd evidence verify --genesis`
/// reads it.
fn write_genesis_file(path: &Path) {
    let validators: Vec<serde_json::Value> = validator_configs(false)
        .into_iter()
        .map(|v| {
            serde_json::json!({
                "address": v.address_hex,
                "consensus_alg_id": v.sig_alg_id,
                "consensus_pk": v.public_key_hex,
                "node_id": v.node_id,
            })
        })
        .collect();
    let genesis = serde_json::json!({
        "chain_id": String::from_utf8_lossy(CHAIN_ID),
        "fork_version": 1,
        "genesis_validators": validators,
    });
    fs::write(path, serde_json::to_vec_pretty(&genesis).unwrap()).unwrap();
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evidence_is_built_served_and_verified_offline_across_validator_set_changes() -> Result<()>
{
    let dir = TempDir::new("flow");
    let producer_p2p = reserve_local_addr();
    let follower_p2p = reserve_local_addr();
    let producer_cfg = dir.path().join("producer.json");
    let follower_cfg = dir.path().join("follower.json");
    write_config(
        &producer_cfg,
        &node_config(
            "producer",
            &dir.path().join("producer"),
            NodeRole::Validator,
            &producer_p2p,
            None,
        ),
    );
    write_config(
        &follower_cfg,
        &node_config(
            "follower",
            &dir.path().join("follower"),
            NodeRole::Full,
            &follower_p2p,
            Some(&producer_p2p),
        ),
    );
    let producer = start_from_config_path(&producer_cfg).await?;
    let follower = start_from_config_path(&follower_cfg).await?;
    producer
        .wait_for_height(1, scaled(Duration::from_secs(10)))
        .await?;

    // An attestation that is not there: 404 before anything else.
    assert_eq!(
        producer.evidence(&AttestationId([0x77; 32])).await,
        Err(EvidenceError::NotFound)
    );

    // The attestation, then the attester joins and leaves the validator set.
    let (attestation_raw, attestation_id) = attestation_create_tx(0);
    producer.inject_tx(attestation_raw).await?;
    wait_until(
        "the attestation on both nodes",
        Duration::from_secs(20),
        || async {
            producer.attestation_exists(&attestation_id).await
                && follower.attestation_exists(&attestation_id).await
        },
    )
    .await?;
    producer.inject_tx(validator_register_tx(1)).await?;
    wait_for_active_validators(&[&producer, &follower], 4).await?;
    producer.inject_tx(validator_exit_tx(2)).await?;
    wait_for_active_validators(&[&producer, &follower], 3).await?;
    let height = producer.snapshot().await.height;
    producer
        .wait_for_height(height + 2, scaled(Duration::from_secs(20)))
        .await?;
    follower
        .wait_for_height(height + 2, scaled(Duration::from_secs(20)))
        .await?;

    // ── Builder, on the node that built the blocks ──────────────────────────
    let evidence = evidence_from(&producer, &attestation_id).await?;
    assert_eq!(
        evidence.attestation_id.as_slice(),
        attestation_id.0.as_slice()
    );
    assert_eq!(evidence.handoffs.len(), 2, "join and exit are two changes");
    assert_eq!(evidence.handoffs[0].validators.records.len(), 4);
    assert_eq!(evidence.network.genesis_validators.len(), 3);
    let report = verify(&evidence, &VerifyOptions::default())
        .map_err(|e| anyhow::anyhow!("producer evidence does not verify: {e}"))?;
    // Every check passes; no genesis file was given, so the network is not
    // identified and the report is not "verified".
    assert!(!report.verified);
    assert_eq!(report.validator_set_changes.len(), 2);
    assert!(report.block.height < report.validator_set_changes[0]);
    assert!(report.state_block.height > report.validator_set_changes[1]);
    assert_eq!(report.block.signed_by.len(), 3);
    assert!(!report.network.known_network);

    // What goes over the wire is what was built.
    let wire = serde_json::to_vec(&evidence)?;
    let reparsed = parse_evidence(&wire).map_err(|e| anyhow::anyhow!("{e}"))?;
    assert_eq!(reparsed, evidence);

    // The index of the producer saw every block.
    let coverage = producer.evidence_index_coverage().await;
    assert!(coverage.contiguous_from_genesis);
    assert_eq!(coverage.handoffs, 2);

    // A changed byte is caught by the verifier, not waved through.
    let mut tampered = evidence.clone();
    tampered.state.block.header.state_root.0[0] ^= 1;
    assert!(verify(&tampered, &VerifyOptions::default()).is_err());

    // ── Builder, on the node that imported the blocks ───────────────────────
    let follower_evidence = evidence_from(&follower, &attestation_id).await?;
    assert_eq!(follower_evidence.handoffs, evidence.handoffs);
    assert_eq!(follower_evidence.inclusion, evidence.inclusion);
    verify(&follower_evidence, &VerifyOptions::default())
        .map_err(|e| anyhow::anyhow!("follower evidence does not verify: {e}"))?;

    // ── HTTP ────────────────────────────────────────────────────────────────
    let api = format!("http://{}", producer.api_addr.expect("producer api"));
    let id_hex = hex::encode(attestation_id.0);
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{api}/v1/evidence/{id_hex}"))
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let served = parse_evidence(&resp.bytes().await?).map_err(|e| anyhow::anyhow!("{e}"))?;
    verify(&served, &VerifyOptions::default())
        .map_err(|e| anyhow::anyhow!("served evidence does not verify: {e}"))?;

    let resp = client
        .get(format!("{api}/v1/evidence/{}", "77".repeat(32)))
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
    let body: serde_json::Value = resp.json().await?;
    assert_eq!(body["error"], "NOT_FOUND");

    let resp = client.get(format!("{api}/v1/evidence/abcd")).send().await?;
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // ── Command line: fetch, then verify with no node ───────────────────────
    let evidence_path = dir.path().join("evidence.json");
    let genesis_path = dir.path().join("genesis.json");
    write_genesis_file(&genesis_path);
    let fetched = pqcd(vec![
        "evidence".into(),
        "fetch".into(),
        "--node".into(),
        api.clone(),
        "--attestation".into(),
        id_hex.clone(),
        "--out".into(),
        path_arg(&evidence_path),
    ])
    .await;
    assert!(fetched.success, "fetch failed: {}", fetched.stderr);
    assert!(fetched.stdout.contains("evidence written to"));

    let missing = pqcd(vec![
        "evidence".into(),
        "fetch".into(),
        "--node".into(),
        api.clone(),
        "--attestation".into(),
        "77".repeat(32),
        "--out".into(),
        path_arg(&dir.path().join("none.json")),
    ])
    .await;
    assert!(!missing.success);
    assert!(missing.stderr.contains("NOT FOUND"), "{}", missing.stderr);
    assert!(!dir.path().join("none.json").exists());

    // The follower is stopped from here on: the file is checked offline.
    follower.shutdown().await?;

    // Without the genesis file the network is unknown: every check is
    // printed, the outcome is NOT VERIFIED and the exit is non-zero.
    let plain = pqcd(vec![
        "evidence".into(),
        "verify".into(),
        path_arg(&evidence_path),
    ])
    .await;
    assert!(!plain.success, "an unknown network must not exit 0");
    assert!(
        plain
            .stdout
            .contains("NOT VERIFIED: signatures consistent, network not recognised"),
        "{}",
        plain.stdout
    );
    assert!(
        plain.stderr.contains("is not recognised"),
        "{}",
        plain.stderr
    );
    assert!(plain.stdout.contains("NETWORK ANCHOR IS UNVERIFIED"));
    assert!(plain.stderr.contains("NETWORK ANCHOR IS UNVERIFIED"));

    // With it: verified against the file, no warning, machine-readable.
    let with_genesis = pqcd(vec![
        "evidence".into(),
        "verify".into(),
        path_arg(&evidence_path),
        "--genesis".into(),
        path_arg(&genesis_path),
        "--json".into(),
    ])
    .await;
    assert!(
        with_genesis.success,
        "verify failed: {}",
        with_genesis.stderr
    );
    assert!(!with_genesis.stderr.contains("UNVERIFIED"));
    let json: serde_json::Value = serde_json::from_str(&with_genesis.stdout)?;
    assert_eq!(json["verified"], true);
    assert_eq!(json["attestation"]["attestation_id"], id_hex);

    // A genesis file of another network: non-zero, and the check is named.
    let other_genesis = dir.path().join("other-genesis.json");
    let mut other: serde_json::Value = serde_json::from_slice(&fs::read(&genesis_path)?)?;
    other["genesis_validators"]
        .as_array_mut()
        .expect("validators")
        .pop();
    fs::write(&other_genesis, serde_json::to_vec(&other)?)?;
    let wrong_network = pqcd(vec![
        "evidence".into(),
        "verify".into(),
        path_arg(&evidence_path),
        "--genesis".into(),
        path_arg(&other_genesis),
    ])
    .await;
    assert!(!wrong_network.success);
    assert!(
        wrong_network.stderr.contains("network.genesis_file"),
        "{}",
        wrong_network.stderr
    );

    // A tampered file: non-zero, the check named on stderr and in the JSON.
    let mut tampered_file: serde_json::Value = serde_json::from_slice(&fs::read(&evidence_path)?)?;
    tampered_file["inclusion"]["tx_index"] = serde_json::json!(7);
    let tampered_path = dir.path().join("tampered.json");
    fs::write(&tampered_path, serde_json::to_vec(&tampered_file)?)?;
    let rejected = pqcd(vec![
        "evidence".into(),
        "verify".into(),
        path_arg(&tampered_path),
        "--json".into(),
    ])
    .await;
    assert!(!rejected.success);
    assert!(
        rejected.stderr.contains("NOT VERIFIED"),
        "{}",
        rejected.stderr
    );
    assert!(
        rejected.stderr.contains("inclusion.tx_index"),
        "{}",
        rejected.stderr
    );
    let json: serde_json::Value = serde_json::from_str(&rejected.stdout)?;
    assert_eq!(json["verified"], false);
    assert_eq!(json["check"], "inclusion.tx_index");

    // ── Restart: the index is read back, level with the chain ───────────────
    let follower = start_from_config_path(&follower_cfg).await?;
    let coverage = follower.evidence_index_coverage().await;
    assert!(coverage.contiguous_from_genesis, "{coverage:?}");
    assert_eq!(coverage.handoffs, 2);
    let after_restart = evidence_from(&follower, &attestation_id).await?;
    assert_eq!(after_restart.handoffs, evidence.handoffs);
    verify(&after_restart, &VerifyOptions::default())
        .map_err(|e| anyhow::anyhow!("evidence after restart does not verify: {e}"))?;
    follower.shutdown().await?;

    // ── A node whose chain data has no index: caught up at start ────────────
    // Without a checkpoint the stored blocks replay from genesis, so the
    // index fills by itself.
    let index_dir = dir.path().join("follower").join("evidence-index");
    fs::remove_dir_all(&index_dir)?;
    let follower = start_from_config_path(&follower_cfg).await?;
    let coverage = follower.evidence_index_coverage().await;
    assert!(coverage.contiguous_from_genesis, "{coverage:?}");
    assert_eq!(coverage.handoffs, 2);
    let rebuilt = evidence_from(&follower, &attestation_id).await?;
    assert_eq!(rebuilt.handoffs, evidence.handoffs);
    follower.shutdown().await?;

    // ── An index with a gap: 503 until `pqcd evidence reindex` ──────────────
    let meta_path = index_dir.join("meta.json");
    let mut meta: serde_json::Value = serde_json::from_slice(&fs::read(&meta_path)?)?;
    meta["contiguous_from_genesis"] = serde_json::json!(false);
    meta["gap_reason"] = serde_json::json!("test: a block was missed");
    fs::write(&meta_path, serde_json::to_vec(&meta)?)?;

    let follower = start_from_config_path(&follower_cfg).await?;
    assert!(matches!(
        follower.evidence(&attestation_id).await,
        Err(EvidenceError::Unavailable(_))
    ));
    // Unknown attestation stays a 404 on such a node.
    assert_eq!(
        follower.evidence(&AttestationId([0x77; 32])).await,
        Err(EvidenceError::NotFound)
    );
    let follower_api = format!("http://{}", follower.api_addr.expect("follower api"));
    let resp = client
        .get(format!("{follower_api}/v1/evidence/{id_hex}"))
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    let body: serde_json::Value = resp.json().await?;
    assert_eq!(body["error"], "EVIDENCE_UNAVAILABLE");
    let message = body["message"].as_str().unwrap_or_default();
    assert!(message.contains("pqcd evidence reindex"), "{message}");
    assert!(message.contains("test: a block was missed"), "{message}");
    // The gap is not healed by new blocks.
    let height = follower.snapshot().await.height;
    follower
        .wait_for_height(height + 2, scaled(Duration::from_secs(20)))
        .await?;
    assert!(
        !follower
            .evidence_index_coverage()
            .await
            .contiguous_from_genesis
    );

    // Reindex refuses while the node runs (the chain store is locked)...
    let busy = pqcd(vec![
        "evidence".into(),
        "reindex".into(),
        path_arg(&follower_cfg),
    ])
    .await;
    assert!(!busy.success, "reindex must not run beside the node");
    follower.shutdown().await?;

    // ...and rebuilds the index from the stored blocks once it is stopped.
    let reindexed = pqcd(vec![
        "evidence".into(),
        "reindex".into(),
        path_arg(&follower_cfg),
    ])
    .await;
    assert!(reindexed.success, "reindex failed: {}", reindexed.stderr);
    assert!(
        reindexed.stdout.contains("REINDEX_OK"),
        "{}",
        reindexed.stdout
    );
    assert!(
        reindexed.stdout.contains("validator-set changes: 2"),
        "{}",
        reindexed.stdout
    );

    let follower = start_from_config_path(&follower_cfg).await?;
    let coverage = follower.evidence_index_coverage().await;
    assert!(coverage.contiguous_from_genesis, "{coverage:?}");
    let after_reindex = evidence_from(&follower, &attestation_id).await?;
    assert_eq!(after_reindex.handoffs, evidence.handoffs);
    verify(&after_reindex, &VerifyOptions::default())
        .map_err(|e| anyhow::anyhow!("evidence after reindex does not verify: {e}"))?;

    // The genesis file check, through the library.
    let genesis = GenesisFile::from_path(&genesis_path).map_err(|e| anyhow::anyhow!(e))?;
    let report = verify(
        &after_reindex,
        &VerifyOptions {
            genesis: Some(genesis),
            document: None,
            ..VerifyOptions::default()
        },
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert!(report.network.genesis_file_sha256.is_some());

    follower.shutdown().await?;
    producer.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_evidence_route_shares_the_per_ip_limit() -> Result<()> {
    let dir = TempDir::new("limit");
    let cfg_path = dir.path().join("producer.json");
    let mut config = node_config(
        "producer",
        &dir.path().join("producer"),
        NodeRole::Validator,
        &reserve_local_addr(),
        None,
    );
    config.rate_limit = RateLimitConfig {
        max_requests_per_window: 2,
        window_secs: 3600,
        ..Default::default()
    };
    write_config(&cfg_path, &config);
    let node = start_from_config_path(&cfg_path).await?;
    let api = format!("http://{}", node.api_addr.expect("api"));
    let url = format!("{api}/v1/evidence/{}", "77".repeat(32));
    let client = reqwest::Client::new();
    for _ in 0..2 {
        let resp = client.get(&url).send().await?;
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
    }
    let resp = client.get(&url).send().await?;
    assert_eq!(resp.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
    let body: serde_json::Value = resp.json().await?;
    assert_eq!(body["error"], "RATE_LIMITED");
    node.shutdown().await?;
    Ok(())
}

/// `GET /v/{attestation_id}`: the page a printed QR opens
/// (specs/print-qr.md). One self-contained document under a policy that
/// names its script and its style by hash; pages, not JSON, for a bad id and
/// for an attestation the node does not have; no cookie.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_page_of_a_printed_qr_is_served_under_a_strict_policy() -> Result<()> {
    let dir = TempDir::new("page");
    let cfg_path = dir.path().join("producer.json");
    write_config(
        &cfg_path,
        &node_config(
            "producer",
            &dir.path().join("producer"),
            NodeRole::Validator,
            &reserve_local_addr(),
            None,
        ),
    );
    let node = start_from_config_path(&cfg_path).await?;
    node.wait_for_height(1, scaled(Duration::from_secs(10)))
        .await?;
    let (attestation_raw, attestation_id) = attestation_create_tx(0);
    node.inject_tx(attestation_raw).await?;
    wait_until("the attestation", Duration::from_secs(20), || async {
        node.attestation_exists(&attestation_id).await
    })
    .await?;
    let api = format!("http://{}", node.api_addr.expect("api"));
    let id_hex = hex::encode(attestation_id.0);
    let client = reqwest::Client::new();

    // ── 200: the attestation is in the state ────────────────────────────────
    let resp = client
        .get(format!("{api}/v/{id_hex}?d=AAAA"))
        .header("Accept-Language", "it-IT,it;q=0.9,en;q=0.8")
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let header = |resp: &reqwest::Response, name: &str| {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    };
    assert_eq!(header(&resp, "content-type"), "text/html; charset=utf-8");
    let csp = header(&resp, "content-security-policy");
    assert_eq!(csp, pqcd::print::page::content_security_policy());
    assert!(
        csp.starts_with("default-src 'none'; script-src 'sha256-"),
        "{csp}"
    );
    assert!(!csp.contains("unsafe-inline"), "{csp}");
    assert!(csp.contains("connect-src 'self'"), "{csp}");
    assert_eq!(header(&resp, "x-content-type-options"), "nosniff");
    assert_eq!(header(&resp, "referrer-policy"), "no-referrer");
    assert_eq!(header(&resp, "x-frame-options"), "DENY");
    assert_eq!(header(&resp, "cache-control"), "no-store");
    assert_eq!(header(&resp, "vary"), "Accept-Language");
    assert!(resp.headers().get("set-cookie").is_none());
    let page = resp.text().await?;
    assert!(page.starts_with("<!DOCTYPE html>\n<html lang=\"it\" data-view=\"ok\">"));
    // The policy of the answer is the hash of the script and of the style
    // in the body of that same answer.
    {
        use base64::Engine as _;
        use sha2::Digest as _;
        let part = |open: &str, close: &str| {
            let start = page.find(open).expect("opening tag") + open.len();
            let end = start + page[start..].find(close).expect("closing tag");
            base64::engine::general_purpose::STANDARD
                .encode(sha2::Sha256::digest(&page[start..end]))
        };
        assert!(csp.contains(&format!(
            "script-src 'sha256-{}'",
            part("<script>", "</script>")
        )));
        assert!(csp.contains(&format!(
            "style-src 'sha256-{}'",
            part("<style>", "</style>")
        )));
    }
    // Nothing of another origin but the two links to the browser verifier.
    let bare = pqcd::print::page::without_outbound_links(&page);
    assert!(!bare.contains("https://") && !bare.contains("http://"));

    // The language follows the browser; an upper-case id is the same id.
    let resp = client
        .get(format!("{api}/v/{}", id_hex.to_uppercase()))
        .header("Accept-Language", "en-GB,en;q=0.9")
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert!(resp
        .text()
        .await?
        .contains("<html lang=\"en\" data-view=\"ok\">"));

    // ── 404: a well-formed id the chain does not have ───────────────────────
    let resp = client
        .get(format!("{api}/v/{}", "77".repeat(32)))
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
    assert_eq!(header(&resp, "content-type"), "text/html; charset=utf-8");
    assert_eq!(header(&resp, "content-security-policy"), csp);
    assert!(resp.headers().get("set-cookie").is_none());
    let body = resp.text().await?;
    assert!(body.contains("data-view=\"notfound\""));
    assert!(body.contains("Questa rete non conosce l’attestazione"));

    // ── 400: not an attestation id ──────────────────────────────────────────
    for bad in [
        "abc",
        &"zz".repeat(32),
        &"77".repeat(33),
        &format!("+{}", "7".repeat(63)),
    ] {
        let resp = client.get(format!("{api}/v/{bad}")).send().await?;
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(header(&resp, "content-security-policy"), csp);
        assert!(resp.text().await?.contains("data-view=\"badid\""));
    }

    // The page costs no evidence: it is not under the per-IP limit of
    // `/v1/evidence`, and the routes beside it still answer.
    let resp = client
        .get(format!("{api}/v1/attestations/{id_hex}"))
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // ── What the script shows is what the verifier reports ──────────────────
    evidence_from(&node, &attestation_id).await?;
    let served = client
        .get(format!("{api}/v1/evidence/{id_hex}"))
        .send()
        .await?
        .bytes()
        .await?;
    let report = verify(&parse_evidence(&served)?, &VerifyOptions::default())?;
    assert_eq!(report.attestation.attestation_id, id_hex);
    let node_js = Command::new("node").arg("--version").output();
    if node_js.map(|o| o.status.success()).unwrap_or(false) {
        let evidence_path = dir.path().join("served.evidence.json");
        fs::write(&evidence_path, &served)?;
        let script_path = dir.path().join("verify.js");
        fs::write(&script_path, pqcd::print::page::SCRIPT)?;
        let output = Command::new("node")
            .arg(format!(
                "{}/../../tools/print-qr/test-verify-js.mjs",
                env!("CARGO_MANIFEST_DIR")
            ))
            .arg("--evidence")
            .arg(&evidence_path)
            .env("VIPER_VERIFY_JS", &script_path)
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let summaries: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        let shown = &summaries[0];
        assert_eq!(shown["chainId"], report.network.chain_id);
        assert_eq!(shown["attestationId"], id_hex);
        assert_eq!(shown["attester"], report.attestation.attester);
        assert_eq!(shown["status"], report.attestation.status);
        assert_eq!(shown["blockHeight"], report.block.height);
        assert_eq!(shown["blockSeconds"], report.block.timestamp_unix_seconds);
        assert_eq!(shown["signatures"], report.block.signed_by.len());
        assert_eq!(shown["stateHeight"], report.state_block.height);
        assert_eq!(
            shown["stateSeconds"],
            report.state_block.timestamp_unix_seconds
        );
        assert_eq!(shown["isBatch"], false);
        assert!(shown["anchors"].is_null());
    } else {
        eprintln!(
            "skipped: `node` is not installed, the script was not compared with the verifier"
        );
    }
    node.shutdown().await?;
    Ok(())
}
