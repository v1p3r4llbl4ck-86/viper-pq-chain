// SPDX-License-Identifier: BUSL-1.1
//! The light client (ADR-107) on a network whose validator set changes.
//!
//! Three genesis validators and a fourth node run over libp2p on loopback
//! under rules version 4. `pqcd light sync` follows the chain from the
//! genesis file to the tip while the set is the genesis one; then the fourth
//! registers and becomes active at block 60, and the same light state,
//! synced again, crosses that change: a block signed by the three whose
//! state commits to the four. `pqcd light verify-tx` checks the
//! registration against the light state. A second light state starts from
//! the change itself (`--trust height:hash`), and a forged checkpoint hash
//! is refused.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use pqc_crypto::{derive_address, ml_dsa_public_key_from_seed, ml_dsa_sign_with_seed, AlgId};
use pqc_state::encode_register_payload;
use pqc_tx::{codec::encode_tx, compute_tx_hash, preimage::build_preimage, validate::FeeParams};
use pqc_types::{
    account::Address,
    keyset::allowed_tx,
    transaction::{MsgType, Transaction},
    validator::{ValidatorRegisterPayload, VALIDATOR_MIN_SELF_BOND},
    ForkDigest,
};
use pqcd::{
    devnet::{start_from_config_path, DevnetNodeHandle},
    light::{HandoffsPage, LightTip, TrustedState, HANDOFFS_FORMAT, TIP_FORMAT},
    node::{
        DevnetConfig, GenesisAccountConfig, GenesisKeyConfig, GenesisKeyStatus, Libp2pConfig,
        NodeConfig, NodeRole, ScheduledUpgrade, ValidatorConfig,
    },
};
use tokio::time::{self, Duration, Instant};

#[path = "common/ports.rs"]
mod ports;
use ports::reserve_local_addr;

const ANCHOR_PREV_HASH: [u8; 32] = [0x11; 32];
/// A chain id no build knows: the rules schedule comes from the node.
const CHAIN_ID: &[u8] = b"viper-light-devnet";
const OPERATOR_SEED: [u8; 32] = [0xB1; 32];
const JOINER_CONSENSUS_SEED: [u8; 32] = [0xE4; 32];
const GENESIS_VALIDATORS: usize = 3;
const JOINER: usize = 3;
const NODES: usize = 4;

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
            "pqcd-light-devnet-{label}-{}-{unique}",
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

fn node_id(i: usize) -> String {
    if i < GENESIS_VALIDATORS {
        format!("validator-{}", i + 1)
    } else {
        "joiner".to_owned()
    }
}

fn genesis_validator_address(i: usize) -> [u8; 32] {
    [0xA1 + i as u8; 32]
}

fn genesis_validator_seed(i: usize) -> [u8; 32] {
    [0x21 + i as u8; 32]
}

fn validator_configs(own: Option<usize>) -> Vec<ValidatorConfig> {
    (0..GENESIS_VALIDATORS)
        .map(|i| ValidatorConfig {
            node_id: node_id(i),
            address_hex: hex::encode(genesis_validator_address(i)),
            sig_alg_id: AlgId::MlDsa65.as_u16(),
            public_key_hex: hex::encode(
                ml_dsa_public_key_from_seed(AlgId::MlDsa65, &genesis_validator_seed(i))
                    .expect("public key"),
            ),
            commit_seed_hex: (own == Some(i)).then(|| hex::encode(genesis_validator_seed(i))),
            archival_sk_hex: None,
        })
        .collect()
}

fn fork_digest() -> ForkDigest {
    pqcd::node::fork_digest_for_validators(&validator_configs(None)).expect("fork digest")
}

fn ml_pk(seed: &[u8; 32]) -> Vec<u8> {
    ml_dsa_public_key_from_seed(AlgId::MlDsa65, seed).expect("public key")
}

fn address_of(seed: &[u8; 32]) -> Address {
    Address(derive_address(CHAIN_ID, AlgId::MlDsa65, &ml_pk(seed)))
}

fn genesis_accounts() -> Vec<GenesisAccountConfig> {
    vec![GenesisAccountConfig {
        address_hex: hex::encode(address_of(&OPERATOR_SEED).0),
        balance: VALIDATOR_MIN_SELF_BOND * 2,
        nonce: 0,
        keys: vec![GenesisKeyConfig {
            alg_id: AlgId::MlDsa65.as_u16(),
            pk_hex: hex::encode(ml_pk(&OPERATOR_SEED)),
            key_version: 1,
            valid_from_height: 0,
            status: GenesisKeyStatus::Active,
            allowed_tx_types: allowed_tx::ALL,
        }],
    }]
}

fn upgrades() -> Vec<ScheduledUpgrade> {
    (2..=4)
        .map(|v| ScheduledUpgrade {
            rules_version: v,
            activation_height: u64::from(v),
        })
        .collect()
}

fn validator_register_tx() -> Vec<u8> {
    let payload = ValidatorRegisterPayload {
        node_id: node_id(JOINER),
        consensus_alg_id: AlgId::MlDsa65.as_u16(),
        consensus_pk: ml_pk(&JOINER_CONSENSUS_SEED),
        self_bond: VALIDATOR_MIN_SELF_BOND,
        peer_id: vec![],
    };
    let mut tx = Transaction {
        tx_version: 1,
        chain_id: CHAIN_ID.to_vec(),
        msg_type: MsgType::ValidatorRegister,
        sender: address_of(&OPERATOR_SEED),
        nonce: 0,
        fee: 20_000,
        fee_tip: 0,
        gas_limit: 1_000_000,
        payload: encode_register_payload(&payload),
        sig_alg_id: AlgId::MlDsa65,
        sig_key_version: 1,
        signature: vec![],
    };
    let preimage = build_preimage(&fork_digest(), &tx).expect("preimage");
    tx.signature =
        ml_dsa_sign_with_seed(AlgId::MlDsa65, &OPERATOR_SEED, &preimage).expect("signature");
    encode_tx(&tx).expect("encode")
}

fn write_genesis_file(path: &Path) {
    let validators: Vec<serde_json::Value> = validator_configs(None)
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
        time::sleep(Duration::from_millis(100)).await;
    }
}

async fn min_height(nodes: &[DevnetNodeHandle]) -> u64 {
    let mut min = u64::MAX;
    for node in nodes {
        min = min.min(node.snapshot().await.height);
    }
    min
}

struct CliOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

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

fn s(path: &Path) -> String {
    path.to_str().expect("utf-8 path").to_owned()
}

/// `pqcd light sync`, retried while the node answers 503 (its index one
/// block behind) or the tip moved under the requests.
async fn light_sync(api: &str, trust: Option<String>, state: &Path) -> Result<CliOutput> {
    let deadline = Instant::now() + scaled(Duration::from_secs(60));
    loop {
        let mut args = vec![
            "light".to_string(),
            "sync".into(),
            "--node".into(),
            api.to_string(),
            "--state".into(),
            s(state),
        ];
        if let Some(trust) = &trust {
            args.push("--trust".into());
            args.push(trust.clone());
        }
        let out = pqcd(args).await;
        if out.success || Instant::now() >= deadline {
            return Ok(out);
        }
        eprintln!("light sync failed, retrying: {}", out.stderr);
        time::sleep(Duration::from_millis(500)).await;
    }
}

async fn start_network(dir: &TempDir) -> Result<Vec<DevnetNodeHandle>> {
    let libp2p_addrs: Vec<String> = (0..NODES).map(|_| reserve_local_addr()).collect();
    let multiaddrs: Vec<String> = (0..NODES)
        .map(|i| {
            let port = libp2p_addrs[i].rsplit(':').next().expect("port");
            let peer_id = pqcd::p2p::deterministic_peer_id(&node_id(i), None);
            format!("/ip4/127.0.0.1/tcp/{port}/p2p/{peer_id}")
        })
        .collect();
    let keystore_path = dir.path().join("joiner-keystore.json");
    fs::write(
        &keystore_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "validators": [{
                "address_hex": hex::encode(address_of(&OPERATOR_SEED).0),
                "sig_alg_id": AlgId::MlDsa65.as_u16(),
                "commit_seed_hex": hex::encode(JOINER_CONSENSUS_SEED),
            }]
        }))?,
    )?;
    let mut handles = Vec::with_capacity(NODES);
    for (own, libp2p_addr) in libp2p_addrs.iter().enumerate() {
        let genesis_validator = own < GENESIS_VALIDATORS;
        let proposer = if genesis_validator {
            genesis_validator_address(own)
        } else {
            address_of(&OPERATOR_SEED).0
        };
        let config = NodeConfig {
            node_id: node_id(own),
            data_dir: dir.path().join(node_id(own)),
            chain_id_hex: hex::encode(CHAIN_ID),
            anchor_prev_hash_hex: hex::encode(ANCHOR_PREV_HASH),
            fee_params: FeeParams::default(),
            p2p_listen_addr: Some(reserve_local_addr()),
            api_listen_addr: (own == 0).then(reserve_local_addr),
            peers: Vec::new(),
            devnet: DevnetConfig {
                role: NodeRole::Validator,
                sync_interval_ms: 50,
                block_time_ms: 300,
                proposer_address_hex: Some(hex::encode(proposer)),
                quorum_threshold: None,
                validators: validator_configs(genesis_validator.then_some(own)),
                snapshot_source: None,
                keystore_path: (!genesis_validator).then(|| keystore_path.clone()),
                distributed_signing: true,
                distributed_signing_quorum_wait_ms: 1500,
                upgrades: upgrades(),
                ..Default::default()
            },
            genesis_accounts: genesis_accounts(),
            // The light client asks for the tip once per sync, and the test
            // syncs often.
            rate_limit: pqcd::node::RateLimitConfig {
                max_requests_per_window: 0,
                ..Default::default()
            },
            libp2p: Some(Libp2pConfig {
                enable: true,
                validator_listen: Some(libp2p_addr.clone()),
                vfn_listen: None,
                public_listen: None,
                bootstrap_peers: (0..NODES)
                    .filter(|&i| i != own)
                    .map(|i| multiaddrs[i].clone())
                    .collect(),
                gossip_mesh_n: Some(3),
                gossip_mesh_n_low: Some(2),
                gossip_mesh_n_high: Some(3),
                external_addrs: vec![],
                quic_enabled: Some(false),
                tcp_tls_fallback: Some(true),
                max_peers_per_asn: Some(8),
                validator_peer_ids: Vec::new(),
                identity: Default::default(),
                peering: Default::default(),
            }),
            anchors: Default::default(),
            sender_budget: Default::default(),
            api: Default::default(),
        };
        let path = dir.path().join(format!("{}.json", node_id(own)));
        fs::write(&path, serde_json::to_vec_pretty(&config)?)?;
        handles.push(start_from_config_path(&path).await?);
        time::sleep(Duration::from_millis(300)).await;
    }
    Ok(handles)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_light_client_follows_a_validator_joining() -> Result<()> {
    let dir = TempDir::new("join");
    let nodes = start_network(&dir).await?;
    let api = format!(
        "http://{}",
        nodes[0].api_addr.expect("api of the first node")
    );
    let genesis_path = dir.path().join("genesis.json");
    write_genesis_file(&genesis_path);
    let state_path = dir.path().join("light-state.json");
    let client = reqwest::Client::new();

    wait_until("past the last upgrade", Duration::from_secs(60), || async {
        min_height(&nodes).await >= 6
    })
    .await?;

    // ── Before the change: from the genesis to the tip, no change ───────────
    let out = light_sync(&api, Some(s(&genesis_path)), &state_path).await?;
    assert!(out.success, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("SYNCED"), "{}", out.stdout);
    assert!(
        out.stdout.contains("0 validator-set change(s)"),
        "{}",
        out.stdout
    );
    let first = TrustedState::load(&state_path)?;
    assert!(first.height >= 6);
    assert_eq!(first.rules_version, 4);
    assert_eq!(first.history.len(), 1);
    assert_eq!(first.current_set().unwrap().len(), GENESIS_VALIDATORS);

    // ── The fourth registers and becomes active at block 60 ─────────────────
    let register = validator_register_tx();
    let register_hash = compute_tx_hash(&register);
    nodes[JOINER].inject_tx(register).await?;
    let operator = address_of(&OPERATOR_SEED);
    wait_until(
        "the joiner active on every node",
        Duration::from_secs(240),
        || async {
            for node in &nodes {
                let active = node.active_validator_addresses().await;
                if active.len() != NODES || !active.contains(&operator) {
                    return false;
                }
            }
            true
        },
    )
    .await?;
    let joined_by = min_height(&nodes).await;
    wait_until(
        "a block decided by the four",
        Duration::from_secs(60),
        || async { min_height(&nodes).await > joined_by + 1 },
    )
    .await?;

    // ── The routes ──────────────────────────────────────────────────────────
    let page: HandoffsPage = client
        .get(format!("{api}/v1/light/handoffs?after=0"))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(page.format, HANDOFFS_FORMAT);
    assert_eq!(page.handoffs.len(), 1, "one change: the join");
    assert!(!page.more);
    let join = &page.handoffs[0];
    let join_height = join.block.header.height;
    assert_eq!(join_height % 60, 0);
    let join_hash = viper_evidence::hashing::block_hash(&join.block);
    let empty: HandoffsPage = client
        .get(format!("{api}/v1/light/handoffs?after={join_height}"))
        .send()
        .await?
        .json()
        .await?;
    assert!(empty.handoffs.is_empty());
    let bad = client
        .get(format!("{api}/v1/light/handoffs?limit=0"))
        .send()
        .await?;
    assert_eq!(bad.status(), reqwest::StatusCode::BAD_REQUEST);
    let tip: LightTip = client
        .get(format!("{api}/v1/light/tip"))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(tip.format, TIP_FORMAT);
    assert!(tip.block.header.height > join_height);
    assert!(!tip.block.commit_signatures.is_empty());
    let missing = client
        .get(format!("{api}/v1/light/blocks/{}", u64::MAX))
        .send()
        .await?;
    assert_eq!(missing.status(), reqwest::StatusCode::NOT_FOUND);

    // ── The same light state crosses the change ─────────────────────────────
    let out = light_sync(&api, None, &state_path).await?;
    assert!(out.success, "{}\n{}", out.stdout, out.stderr);
    assert!(
        out.stdout
            .contains(&format!("set change: block {join_height} ")),
        "{}",
        out.stdout
    );
    assert!(out.stdout.contains("3 -> 4 validators"), "{}", out.stdout);
    assert!(
        out.stdout.contains(&hex::encode(operator.0)[..16]),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout.contains("1 validator-set change(s)"),
        "{}",
        out.stdout
    );
    let second = TrustedState::load(&state_path)?;
    assert!(second.height > join_height);
    assert_eq!(second.history.len(), 2);
    assert_eq!(second.history[1].height, join_height);
    assert_eq!(second.current_set().unwrap().len(), NODES);

    // ── The registration, checked against the light state ───────────────────
    let out = pqcd(vec![
        "light".into(),
        "verify-tx".into(),
        hex::encode(register_hash),
        "--node".into(),
        api.clone(),
        "--state".into(),
        s(&state_path),
    ])
    .await;
    assert!(out.success, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("INCLUDED"), "{}", out.stdout);
    assert!(out.stdout.contains("of 3 validators"), "{}", out.stdout);

    // ── A light state from the change itself ────────────────────────────────
    let checkpoint_path = dir.path().join("checkpoint-state.json");
    let out = light_sync(
        &api,
        Some(format!("{join_height}:{}", hex::encode(join_hash))),
        &checkpoint_path,
    )
    .await?;
    assert!(out.success, "{}\n{}", out.stdout, out.stderr);
    let from_checkpoint = TrustedState::load(&checkpoint_path)?;
    assert!(from_checkpoint.height > join_height);
    assert_eq!(from_checkpoint.current_set().unwrap().len(), NODES);

    // A forged hash, or a height where nothing changed, is refused.
    let forged_path = dir.path().join("forged-state.json");
    let out = pqcd(vec![
        "light".into(),
        "sync".into(),
        "--node".into(),
        api.clone(),
        "--trust".into(),
        format!("{join_height}:{}", "00".repeat(32)),
        "--state".into(),
        s(&forged_path),
    ])
    .await;
    assert!(!out.success);
    assert!(out.stderr.contains("CONFLICT"), "{}", out.stderr);
    let out = pqcd(vec![
        "light".into(),
        "sync".into(),
        "--node".into(),
        api.clone(),
        "--trust".into(),
        format!("{}:{}", join_height - 1, hex::encode(join_hash)),
        "--state".into(),
        s(&forged_path),
    ])
    .await;
    assert!(!out.success);
    assert!(
        out.stderr.contains("no validator-set change"),
        "{}",
        out.stderr
    );
    assert!(!forged_path.exists());

    for node in nodes {
        node.shutdown().await?;
    }
    Ok(())
}
