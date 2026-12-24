// SPDX-License-Identifier: BUSL-1.1
//! TASK-280 — throughput and time to finality of a four-validator network
//! on one machine, at a few offered loads (docs/benchmarks.md).
//!
//! Four validators in this process agree over libp2p on loopback, as the
//! public test network does: two voting phases, composite ML-DSA-65 +
//! ECDSA P-384 consensus signatures (rules version 6 from block
//! `HYBRID_FROM`, after every validator registered its classical key),
//! the execution re-checks of version 8, up to rules version 10. Rules 11
//! (declared quorum) and 12 (protected mode) are not scheduled: they need
//! release declarations this harness does not make, and neither changes
//! the work of a block without equivocation evidence.
//!
//! Then, for each offered load (transfers per second), it signs the
//! transfers beforehand (one per sender, ML-DSA-65, as `pqcd wallet send`
//! does), injects them at that rate on the four nodes in turn, and watches
//! validator 1: a transaction is final when a block that lists it is
//! committed there (BFT finality, no confirmations). It waits for every
//! transfer of a level to be final before the next level.
//!
//! Not part of the normal test run (`#[ignore]`). `scripts/bench-all.sh`
//! runs it as:
//!
//! ```text
//! BENCH_OUT=results/devnet-6000.json BENCH_BLOCK_TIME_MS=6000 \
//!   cargo test -p pqcd --release --test bench_devnet -- --ignored --nocapture
//! ```
//!
//! Knobs: `BENCH_BLOCK_TIME_MS` (default 6000, the public network's),
//! `BENCH_LEVELS` (offered transfers per second, comma separated; default
//! `2,5,10,15,20`), `BENCH_LEVEL_SECONDS` (default 60), `BENCH_OUT`
//! (JSON written there).

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use ciborium::value::Value;
use pqc_crypto::{derive_address, ml_dsa_public_key_from_seed, ml_dsa_sign_with_seed, AlgId};
use pqc_tx::{codec::encode_tx, compute_tx_hash, preimage::build_preimage, validate::FeeParams};
use pqc_types::{
    account::Address,
    keyset::allowed_tx,
    transaction::{MsgType, Transaction},
};
use pqcd::{
    devnet::{start_from_config_path, DevnetNodeHandle},
    node::{
        DevnetConfig, GenesisAccountConfig, GenesisKeyConfig, GenesisKeyStatus, Libp2pConfig,
        NodeConfig, NodeRole, RateLimitConfig, ScheduledUpgrade, SenderBudgetConfig,
        ValidatorConfig,
    },
};
use tokio::{
    sync::Mutex,
    time::{self, Duration, Instant},
};

#[path = "common/ports.rs"]
mod ports;
use ports::reserve_local_addr;

const ANCHOR_PREV_HASH: [u8; 32] = [0x11; 32];
const CHAIN_ID: &[u8] = b"viper-bench-devnet";
const N: usize = 4;
const CLASSICAL_KEYS_FROM: u64 = 6;
const HYBRID_FROM: u64 = 14;
const LAST_UPGRADE_AT: u64 = 18;
const TX_FEE: u64 = 100_000;
const GAS_TOKEN_TRANSFER: u64 = 5;

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn levels() -> Vec<u64> {
    std::env::var("BENCH_LEVELS")
        .ok()
        .map(|v| v.split(',').filter_map(|s| s.trim().parse().ok()).collect())
        .filter(|v: &Vec<u64>| !v.is_empty())
        .unwrap_or_else(|| vec![2, 5, 10, 15, 20])
}

fn now_unix_ms() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs_f64()
        * 1000.0
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("pqcd-bench-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&path).expect("temp dir");
        Self(path)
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

fn upgrades() -> Vec<ScheduledUpgrade> {
    [
        (2, 2),
        (3, 3),
        (4, 4),
        (5, CLASSICAL_KEYS_FROM),
        (6, HYBRID_FROM),
        (7, HYBRID_FROM + 1),
        (8, HYBRID_FROM + 2),
        (9, HYBRID_FROM + 3),
        (10, LAST_UPGRADE_AT),
    ]
    .into_iter()
    .map(|(rules_version, activation_height)| ScheduledUpgrade {
        rules_version,
        activation_height,
    })
    .collect()
}

fn validator_address(i: usize) -> [u8; 32] {
    [0xA1 + i as u8; 32]
}

fn validator_seed(i: usize) -> [u8; 32] {
    [0x21 + 0x11 * i as u8; 32]
}

fn sender_seed(i: usize) -> [u8; 32] {
    let mut seed = [0xC5u8; 32];
    seed[..4].copy_from_slice(&(i as u32).to_be_bytes());
    seed
}

struct Sender {
    seed: [u8; 32],
    address: Address,
    nonce: u64,
}

fn senders(count: usize) -> Vec<Sender> {
    (0..count)
        .map(|i| {
            let seed = sender_seed(i);
            let pk = ml_dsa_public_key_from_seed(AlgId::MlDsa65, &seed).expect("pk");
            Sender {
                seed,
                address: Address(derive_address(CHAIN_ID, AlgId::MlDsa65, &pk)),
                nonce: 0,
            }
        })
        .collect()
}

fn account(address: [u8; 32], seed: &[u8; 32], balance: u128) -> GenesisAccountConfig {
    GenesisAccountConfig {
        address_hex: hex::encode(address),
        balance,
        nonce: 0,
        keys: vec![GenesisKeyConfig {
            alg_id: AlgId::MlDsa65.as_u16(),
            pk_hex: hex::encode(ml_dsa_public_key_from_seed(AlgId::MlDsa65, seed).expect("pk")),
            key_version: 1,
            valid_from_height: 0,
            status: GenesisKeyStatus::Active,
            allowed_tx_types: allowed_tx::ALL,
        }],
    }
}

fn genesis_accounts(senders: &[Sender]) -> Vec<GenesisAccountConfig> {
    let mut accounts: Vec<GenesisAccountConfig> = (0..N)
        .map(|i| account(validator_address(i), &validator_seed(i), 1_000_000_000_000))
        .collect();
    accounts.extend(
        senders
            .iter()
            .map(|s| account(s.address.0, &s.seed, 1_000_000_000)),
    );
    accounts
}

fn validators_for(own: Option<usize>) -> Vec<ValidatorConfig> {
    (0..N)
        .map(|i| ValidatorConfig {
            node_id: format!("validator-{}", i + 1),
            address_hex: hex::encode(validator_address(i)),
            sig_alg_id: AlgId::MlDsa65.as_u16(),
            public_key_hex: hex::encode(
                ml_dsa_public_key_from_seed(AlgId::MlDsa65, &validator_seed(i)).expect("pk"),
            ),
            commit_seed_hex: (Some(i) == own).then(|| hex::encode(validator_seed(i))),
            archival_sk_hex: None,
        })
        .collect()
}

/// The fee parameters of `configs/` (calibrated, ADR-042), with the
/// dynamic base fee off so that the load does not change the price.
fn fee_params() -> FeeParams {
    FeeParams {
        base_fee: 500,
        byte_fee: 2,
        sigverify_fee_v_a: 8_800,
        sigverify_fee_v_b: 14_000,
        sigverify_fee_v_c: 810_000,
        exec_fee_per_gas: 43,
        base_fee_dynamic: 0,
    }
}

async fn start(
    dir: &TempDir,
    senders: &[Sender],
    block_time_ms: u64,
) -> Result<Vec<DevnetNodeHandle>> {
    let node_ids: Vec<String> = (1..=N).map(|i| format!("validator-{i}")).collect();
    let libp2p_addrs: Vec<String> = (0..N).map(|_| reserve_local_addr()).collect();
    let multiaddrs: Vec<String> = (0..N)
        .map(|i| {
            let port = libp2p_addrs[i].rsplit(':').next().expect("port");
            let peer_id = pqcd::p2p::deterministic_peer_id(&node_ids[i], None);
            format!("/ip4/127.0.0.1/tcp/{port}/p2p/{peer_id}")
        })
        .collect();
    let accounts = genesis_accounts(senders);
    let mut nodes = Vec::with_capacity(N);
    for own in 0..N {
        let config = NodeConfig {
            node_id: node_ids[own].clone(),
            data_dir: dir.path().join(&node_ids[own]),
            chain_id_hex: hex::encode(CHAIN_ID),
            anchor_prev_hash_hex: hex::encode(ANCHOR_PREV_HASH),
            fee_params: fee_params(),
            p2p_listen_addr: Some(reserve_local_addr()),
            api_listen_addr: None,
            peers: Vec::new(),
            devnet: DevnetConfig {
                role: NodeRole::Validator,
                sync_interval_ms: 50,
                block_time_ms,
                proposer_address_hex: Some(hex::encode(validator_address(own))),
                validators: validators_for(Some(own)),
                distributed_signing: true,
                distributed_signing_quorum_wait_ms: 1500,
                upgrades: upgrades(),
                ..Default::default()
            },
            genesis_accounts: accounts.clone(),
            rate_limit: RateLimitConfig {
                max_requests_per_window: 0,
                window_secs: 60,
                client_ip_header: None,
            },
            libp2p: Some(Libp2pConfig {
                enable: true,
                validator_listen: Some(libp2p_addrs[own].clone()),
                vfn_listen: None,
                public_listen: None,
                bootstrap_peers: (0..N)
                    .filter(|&i| i != own)
                    .map(|i| multiaddrs[i].clone())
                    .collect(),
                gossip_mesh_n: Some(2),
                gossip_mesh_n_low: Some(1),
                gossip_mesh_n_high: Some(2),
                external_addrs: vec![],
                quic_enabled: Some(false),
                tcp_tls_fallback: Some(true),
                max_peers_per_asn: Some(8),
                validator_peer_ids: Vec::new(),
                identity: Default::default(),
                peering: Default::default(),
            }),
            anchors: Default::default(),
            sender_budget: SenderBudgetConfig {
                max_txs_per_window: 0,
                window_secs: 60,
            },
            api: Default::default(),
        };
        let path = dir.path().join(format!("{}.json", node_ids[own]));
        std::fs::write(&path, serde_json::to_vec(&config)?)?;
        nodes.push(start_from_config_path(&path).await?);
        time::sleep(Duration::from_millis(300)).await;
    }
    Ok(nodes)
}

fn fork_digest() -> Result<pqc_types::ForkDigest> {
    pqcd::node::fork_digest_for_validators(&validators_for(None))
}

fn transfer(sender: &mut Sender, fork: &pqc_types::ForkDigest) -> Result<Vec<u8>> {
    let mut payload = Vec::new();
    ciborium::into_writer(
        &Value::Map(vec![
            (Value::Integer(1u64.into()), Value::Bytes(vec![0xE7; 32])),
            (Value::Integer(2u64.into()), Value::Integer(1u64.into())),
        ]),
        &mut payload,
    )?;
    let mut tx = Transaction {
        tx_version: 1,
        chain_id: CHAIN_ID.to_vec(),
        msg_type: MsgType::TokenTransfer,
        sender: sender.address.clone(),
        nonce: sender.nonce,
        fee: TX_FEE,
        fee_tip: 0,
        gas_limit: GAS_TOKEN_TRANSFER,
        payload,
        sig_alg_id: AlgId::MlDsa65,
        sig_key_version: 1,
        signature: Vec::new(),
    };
    let preimage = build_preimage(fork, &tx).map_err(|e| anyhow::anyhow!("preimage: {e}"))?;
    tx.signature = ml_dsa_sign_with_seed(AlgId::MlDsa65, &sender.seed, &preimage)
        .map_err(|e| anyhow::anyhow!("sign: {e}"))?;
    sender.nonce += 1;
    encode_tx(&tx).map_err(|e| anyhow::anyhow!("encode: {e}"))
}

/// What the watcher saw of one committed block on validator 1.
#[derive(Clone)]
struct SeenBlock {
    height: u64,
    seen_ms: f64,
    timestamp_ms: f64,
    tx_hashes: Vec<[u8; 32]>,
}

/// Follows validator 1: every committed block, when it was first seen.
async fn watch(
    node: Arc<DevnetNodeHandle>,
    seen: Arc<Mutex<Vec<SeenBlock>>>,
    stop: Arc<Mutex<bool>>,
) {
    let mut next = node.snapshot().await.height + 1;
    loop {
        if *stop.lock().await {
            return;
        }
        let tip = node.snapshot().await.height;
        while next <= tip {
            let tx_hashes = node.block_tx_hashes_at(next).await.unwrap_or_default();
            let ts = node.block_timestamp_at(next).await.unwrap_or(0);
            seen.lock().await.push(SeenBlock {
                height: next,
                seen_ms: now_unix_ms(),
                // Nanoseconds from rules version 2.
                timestamp_ms: ts as f64 / 1e6,
                tx_hashes,
            });
            next += 1;
        }
        time::sleep(Duration::from_millis(20)).await;
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let k = (sorted.len() - 1) as f64 * p / 100.0;
    let lo = k.floor() as usize;
    let hi = (lo + 1).min(sorted.len() - 1);
    sorted[lo] + (sorted[hi] - sorted[lo]) * (k - lo as f64)
}

fn spread(mut values: Vec<f64>, unit: &str) -> serde_json::Value {
    values.retain(|v| v.is_finite());
    values.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    if values.is_empty() {
        return serde_json::json!({ "n": 0, "unit": unit });
    }
    serde_json::json!({
        "n": values.len(),
        "unit": unit,
        "min": values[0],
        "median": percentile(&values, 50.0),
        "p95": percentile(&values, 95.0),
        "p99": percentile(&values, 99.0),
        "max": values[values.len() - 1],
        "mean": values.iter().sum::<f64>() / values.len() as f64,
    })
}

fn block_intervals(blocks: &[SeenBlock]) -> Vec<f64> {
    blocks
        .windows(2)
        .filter(|w| w[1].height == w[0].height + 1)
        .map(|w| (w[1].timestamp_ms - w[0].timestamp_ms) / 1000.0)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: run by scripts/bench-all.sh (docs/benchmarks.md)"]
async fn bft_load_levels() -> Result<()> {
    let block_time_ms = env_u64("BENCH_BLOCK_TIME_MS", 6000);
    let level_seconds = env_u64("BENCH_LEVEL_SECONDS", 60);
    let levels = levels();
    let max_level = *levels.iter().max().expect("a level");
    let sender_count = (max_level * level_seconds) as usize;

    let setup_started = Instant::now();
    let mut pool = senders(sender_count);
    let dir = TempDir::new();
    let nodes: Vec<Arc<DevnetNodeHandle>> = start(&dir, &pool, block_time_ms)
        .await?
        .into_iter()
        .map(Arc::new)
        .collect();
    let fork = fork_digest()?;
    let block_wait = Duration::from_millis(block_time_ms * 4 + 30_000);

    // Rules version 5: every validator registers its classical key, so
    // that from HYBRID_FROM every commit signature is the composite.
    nodes[0]
        .wait_for_height(CLASSICAL_KEYS_FROM, block_wait * CLASSICAL_KEYS_FROM as u32)
        .await?;
    for (i, node) in nodes.iter().enumerate() {
        let operator = Address(validator_address(i));
        let nonce = node.get_account(&operator).await.context("account")?.nonce;
        let raw = pqcd::hybrid::build_signed_register_classical_key_tx(
            CHAIN_ID,
            &fork,
            operator,
            &validator_seed(i),
            nonce,
            1_000_000,
            1_000,
        )?;
        node.inject_tx(raw).await?;
    }
    for node in &nodes {
        node.wait_for_height(
            LAST_UPGRADE_AT + 1,
            block_wait * (LAST_UPGRADE_AT as u32 + 1),
        )
        .await?;
    }
    let tip = nodes[0].snapshot().await.height;
    let algs = nodes[0]
        .block_commit_algs_at(tip)
        .await
        .context("commit of the tip")?;
    anyhow::ensure!(
        algs.iter()
            .all(|(_, alg, _)| *alg == AlgId::MlDsa65EcdsaP384),
        "the tip is not signed with composite signatures: {algs:?}"
    );
    let commit_signers = algs.len();
    let setup_seconds = setup_started.elapsed().as_secs_f64();

    let seen = Arc::new(Mutex::new(Vec::<SeenBlock>::new()));
    let stop = Arc::new(Mutex::new(false));
    let watcher = tokio::spawn(watch(nodes[0].clone(), seen.clone(), stop.clone()));

    // Idle: ten blocks with nothing to do.
    let idle_from = seen.lock().await.len();
    let idle_target = nodes[0].snapshot().await.height + 10;
    nodes[0]
        .wait_for_height(idle_target, block_wait * 10)
        .await?;
    time::sleep(Duration::from_millis(200)).await;
    let idle_blocks: Vec<SeenBlock> = seen.lock().await[idle_from..].to_vec();
    let idle = serde_json::json!({
        "blocks": idle_blocks.len(),
        "interval_s": spread(block_intervals(&idle_blocks), "s"),
    });

    let mut results = Vec::new();
    for &rate in &levels {
        let count = (rate * level_seconds) as usize;
        // Sign outside the timed part, one transfer per sender.
        let mut batch = Vec::with_capacity(count);
        for sender in pool.iter_mut().take(count) {
            let raw = transfer(sender, &fork)?;
            batch.push((compute_tx_hash(&raw), raw));
        }
        let sizes: HashMap<[u8; 32], usize> =
            batch.iter().map(|(h, raw)| (*h, raw.len())).collect();
        let from_block = seen.lock().await.len();

        let mut submitted: HashMap<[u8; 32], f64> = HashMap::with_capacity(count);
        let mut rejected = 0usize;
        let mut mempool_peak = 0usize;
        let started = Instant::now();
        let first_submit_ms = now_unix_ms();
        for (k, (hash, raw)) in batch.into_iter().enumerate() {
            let due = started + Duration::from_secs_f64(k as f64 / rate as f64);
            time::sleep_until(due).await;
            let at = now_unix_ms();
            match nodes[k % N].inject_tx(raw).await {
                Ok(()) => {
                    submitted.insert(hash, at);
                }
                Err(_) => rejected += 1,
            }
            if k % 50 == 0 {
                mempool_peak = mempool_peak.max(nodes[0].mempool_depth().await);
            }
        }
        let injection_seconds = started.elapsed().as_secs_f64();

        // Wait until every accepted transfer is in a committed block.
        let deadline = Instant::now() + Duration::from_secs(level_seconds * 3 + 120);
        let mut final_at: HashMap<[u8; 32], (f64, u64)> = HashMap::new();
        loop {
            {
                let blocks = seen.lock().await;
                for block in &blocks[from_block..] {
                    for hash in &block.tx_hashes {
                        if submitted.contains_key(hash) {
                            final_at
                                .entry(*hash)
                                .or_insert((block.seen_ms, block.height));
                        }
                    }
                }
            }
            mempool_peak = mempool_peak.max(nodes[0].mempool_depth().await);
            if final_at.len() == submitted.len() || Instant::now() > deadline {
                break;
            }
            time::sleep(Duration::from_millis(200)).await;
        }

        let level_blocks: Vec<SeenBlock> = seen.lock().await[from_block..].to_vec();
        let last_final_ms = final_at
            .values()
            .map(|(ms, _)| *ms)
            .fold(first_submit_ms, f64::max);
        let latencies: Vec<f64> = final_at
            .iter()
            .map(|(hash, (ms, _))| (ms - submitted[hash]) / 1000.0)
            .collect();
        let carrying: Vec<&SeenBlock> = level_blocks
            .iter()
            .filter(|b| b.tx_hashes.iter().any(|h| submitted.contains_key(h)))
            .collect();
        let tx_per_block: Vec<f64> = carrying.iter().map(|b| b.tx_hashes.len() as f64).collect();
        let tx_bytes_per_block: Vec<f64> = carrying
            .iter()
            .map(|b| {
                b.tx_hashes
                    .iter()
                    .map(|h| sizes.get(h).copied().unwrap_or(0))
                    .sum::<usize>() as f64
            })
            .collect();
        let window_s = (last_final_ms - first_submit_ms) / 1000.0;
        let level = serde_json::json!({
            "offered_tps": rate,
            "transfers": count,
            "accepted": submitted.len(),
            "rejected_at_submission": rejected,
            "final": final_at.len(),
            "not_final_at_deadline": submitted.len() - final_at.len(),
            "injection_seconds": injection_seconds,
            "first_submit_to_last_final_s": window_s,
            "achieved_tps": final_at.len() as f64 / window_s.max(1e-9),
            "submit_to_final_s": spread(latencies, "s"),
            "blocks_carrying_load": carrying.len(),
            "tx_per_block": spread(tx_per_block, "tx"),
            "tx_bytes_per_block": spread(tx_bytes_per_block, "B"),
            "block_interval_s": spread(block_intervals(&level_blocks), "s"),
            "mempool_peak_validator_1": mempool_peak,
            "transfer_bytes": spread(sizes.values().map(|v| *v as f64).collect(), "B"),
        });
        println!("bench_devnet level: {level}");
        results.push(level);
    }

    *stop.lock().await = true;
    watcher.await?;
    let report = serde_json::json!({
        "harness": "crates/pqcd/tests/bench_devnet.rs",
        "validators": N,
        "commit_signatures_per_block": commit_signers,
        "consensus_signature": "ML-DSA-65 + ECDSA P-384 (0x0030)",
        "rules_version": 10,
        "block_time_ms": block_time_ms,
        "max_block_tx_bytes": pqc_p2p::MAX_BLOCK_TX_BYTES,
        "level_seconds": level_seconds,
        "setup_seconds": setup_seconds,
        "idle": idle,
        "levels": results,
    });
    println!("bench_devnet report: {report}");
    if let Ok(path) = std::env::var("BENCH_OUT") {
        std::fs::write(&path, serde_json::to_vec_pretty(&report)?)?;
    }
    for node in nodes {
        if let Ok(node) = Arc::try_unwrap(node) {
            node.shutdown().await?;
        }
    }
    Ok(())
}
