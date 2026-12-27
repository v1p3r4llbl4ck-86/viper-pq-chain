// SPDX-License-Identifier: BUSL-1.1
//! Delegation and open entry on a running network (ADR-109, rules version
//! 13). Built with `test-release-publishers`: from rules version 11 only
//! validators with a release declaration vote, and the local network
//! `viper-release-test` has a release publisher whose keys this test holds.
//!
//! Four genesis validators and a fifth node on loopback, rules versions 2
//! to 13 from the first blocks (classical keys under 5, declarations under
//! 10). Under version 13:
//!
//! 1. the fourth registers with the small self-bond of version 13, nobody
//!    admits it, and it stays a candidate;
//! 2. an account delegates the rest of the stake: the candidate enters at
//!    the next activation height, without any operator action, and signs;
//! 3. a fee-paying transaction is shared with the delegator;
//! 4. the light client follows the set from four to five;
//! 5. the delegator undelegates part: the validator leaves at the next
//!    activation height, the undelegation waits for its release height,
//!    and the light client follows the set back to four.
#![cfg(feature = "test-release-publishers")]

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use pqc_crypto::{derive_address, ml_dsa_public_key_from_seed, ml_dsa_sign_with_seed, sign, AlgId};
use pqc_state::encode_register_payload;
use pqc_tx::{codec::encode_tx, compute_tx_hash, preimage::build_preimage, validate::FeeParams};
use pqc_types::{
    account::Address,
    attestation::{AttestationId, FingerprintAlg},
    attestation_lt::AttestationCreateLtPayload,
    imprint::{Blob, Entry, ObjectKind, Tree},
    keyset::allowed_tx,
    staking::{
        DelegationPayload, SetCommissionPayload, VALIDATOR_MIN_POWER, VALIDATOR_MIN_SELF_BOND_V13,
    },
    transaction::{MsgType, Transaction},
    validator::ValidatorRegisterPayload,
    DeclareReleasePayload, TEST_RELEASE_NETWORK, TEST_RELEASE_PUBLISHER,
};
use pqcd::{
    devnet::{start_from_config_path, DevnetNodeHandle},
    light::TrustedState,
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
// Four, so that the quorum (three) survives one slow node on a loaded
// machine: with three, every block needs all of them.
const GENESIS_VALIDATORS: usize = 4;
const JOINER: usize = 4;
const NODES: usize = 5;
/// Account and consensus key of the joining validator.
const JOINER_SEED: [u8; 32] = [0xE4; 32];
/// The account that delegates to it.
const DELEGATOR_SEED: [u8; 32] = [0xD7; 32];
const PUBLISHER_ML_SEED: [u8; 32] = [0xC1; 32];
const PUBLISHER_SLH_SEED: [u8; 32] = [0xC2; 32];

const CLASSICAL_KEYS_FROM: u64 = 8;
const HYBRID_FROM: u64 = 30;
const DECLARATIONS_FROM: u64 = 40;
// Room for the release and the declarations to land before version 11.
const DECLARED_QUORUM_FROM: u64 = 160;
const DELEGATION_FROM: u64 = 162;

/// How the fifth validator leaves the set.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    /// Its delegator withdraws (rules version 13).
    Withdrawn,
    /// It stops working (rules version 14, ADR-110).
    #[cfg_attr(not(feature = "test-short-liveness"), allow(dead_code))]
    Silent,
}

fn scaled(d: Duration) -> Duration {
    let factor = std::env::var("PQCD_TEST_TIME_SCALE")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|f| *f > 0.0)
        .unwrap_or(1.0);
    d.mul_f64(factor)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "pqcd-delegation-{label}-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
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

fn chain_id() -> &'static [u8] {
    TEST_RELEASE_NETWORK.as_bytes()
}

fn upgrades(end: End) -> Vec<ScheduledUpgrade> {
    let mut list = vec![
        (2, 2),
        (3, 3),
        (4, 4),
        (5, CLASSICAL_KEYS_FROM),
        (6, HYBRID_FROM),
        (7, HYBRID_FROM + 1),
        (8, HYBRID_FROM + 2),
        (9, HYBRID_FROM + 3),
        (10, DECLARATIONS_FROM),
        (11, DECLARED_QUORUM_FROM),
        (12, DECLARED_QUORUM_FROM + 1),
        (13, DELEGATION_FROM),
    ];
    if end == End::Silent {
        list.push((14, DELEGATION_FROM + 1));
    }
    list.into_iter()
        .map(|(rules_version, activation_height)| ScheduledUpgrade {
            rules_version,
            activation_height,
        })
        .collect()
}

fn node_id(i: usize) -> String {
    if i < GENESIS_VALIDATORS {
        format!("validator-{}", i + 1)
    } else {
        "joiner".to_owned()
    }
}

fn validator_address(i: usize) -> [u8; 32] {
    [0xA1 + i as u8; 32]
}

fn validator_seed(i: usize) -> [u8; 32] {
    [0x21 + 0x11 * i as u8; 32]
}

fn ml_pk(seed: &[u8; 32]) -> Vec<u8> {
    ml_dsa_public_key_from_seed(AlgId::MlDsa65, seed).expect("pk")
}

fn address_of(seed: &[u8; 32]) -> Address {
    Address(derive_address(chain_id(), AlgId::MlDsa65, &ml_pk(seed)))
}

fn key(alg: AlgId, pk: Vec<u8>, key_version: u32, allowed: u32) -> GenesisKeyConfig {
    GenesisKeyConfig {
        alg_id: alg.as_u16(),
        pk_hex: hex::encode(pk),
        key_version,
        valid_from_height: 0,
        status: GenesisKeyStatus::Active,
        allowed_tx_types: allowed,
    }
}

fn account(address: [u8; 32], balance: u128, keys: Vec<GenesisKeyConfig>) -> GenesisAccountConfig {
    GenesisAccountConfig {
        address_hex: hex::encode(address),
        balance,
        nonce: 0,
        keys,
    }
}

fn genesis_accounts() -> Vec<GenesisAccountConfig> {
    let mut accounts: Vec<GenesisAccountConfig> = (0..GENESIS_VALIDATORS)
        .map(|i| {
            account(
                validator_address(i),
                1_000_000_000,
                vec![key(
                    AlgId::MlDsa65,
                    ml_pk(&validator_seed(i)),
                    1,
                    allowed_tx::ALL,
                )],
            )
        })
        .collect();
    let slh_pk = sign::slh_dsa_shake_192s_keypair_from_seed(&PUBLISHER_SLH_SEED)
        .expect("slh-dsa")
        .0;
    accounts.push(account(
        TEST_RELEASE_PUBLISHER,
        1_000_000_000,
        vec![
            key(
                AlgId::MlDsa65,
                ml_pk(&PUBLISHER_ML_SEED),
                1,
                allowed_tx::ALL,
            ),
            key(AlgId::SlhDsaShake192s, slh_pk, 2, allowed_tx::ATTESTATION),
        ],
    ));
    accounts.push(account(
        address_of(&JOINER_SEED).0,
        2 * VALIDATOR_MIN_SELF_BOND_V13,
        vec![key(AlgId::MlDsa65, ml_pk(&JOINER_SEED), 1, allowed_tx::ALL)],
    ));
    accounts.push(account(
        address_of(&DELEGATOR_SEED).0,
        2 * VALIDATOR_MIN_POWER,
        vec![key(
            AlgId::MlDsa65,
            ml_pk(&DELEGATOR_SEED),
            1,
            allowed_tx::ALL,
        )],
    ));
    accounts
}

fn validator_configs(own: Option<usize>) -> Vec<ValidatorConfig> {
    (0..GENESIS_VALIDATORS)
        .map(|i| ValidatorConfig {
            node_id: node_id(i),
            address_hex: hex::encode(validator_address(i)),
            sig_alg_id: AlgId::MlDsa65.as_u16(),
            public_key_hex: hex::encode(ml_pk(&validator_seed(i))),
            commit_seed_hex: (own == Some(i)).then(|| hex::encode(validator_seed(i))),
            archival_sk_hex: None,
        })
        .collect()
}

fn fork_digest() -> pqc_types::ForkDigest {
    pqcd::node::fork_digest_for_validators(&validator_configs(None)).expect("fork digest")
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
        "chain_id": String::from_utf8_lossy(chain_id()),
        "fork_version": 1,
        "genesis_validators": validators,
    });
    std::fs::write(path, serde_json::to_vec_pretty(&genesis).unwrap()).unwrap();
}

/// A transaction of `seed`'s account, signed.
fn signed(seed: &[u8; 32], msg_type: MsgType, payload: Vec<u8>, nonce: u64) -> Vec<u8> {
    let mut tx = Transaction {
        tx_version: 1,
        chain_id: chain_id().to_vec(),
        msg_type,
        sender: address_of(seed),
        nonce,
        fee: 1_000_000,
        fee_tip: 0,
        gas_limit: 1_000_000,
        payload,
        sig_alg_id: AlgId::MlDsa65,
        sig_key_version: 1,
        signature: vec![],
    };
    let preimage = build_preimage(&fork_digest(), &tx).expect("preimage");
    tx.signature = ml_dsa_sign_with_seed(AlgId::MlDsa65, seed, &preimage).expect("signature");
    encode_tx(&tx).expect("encode")
}

/// A release folder whose `pqcd` is the running binary, and the steps to it.
fn release_folder(pqcd: pqc_types::imprint::Imprint) -> (Tree, Vec<pqc_types::imprint::ProofStep>) {
    let platform = Tree::new(vec![Entry {
        name: "pqcd".into(),
        kind: ObjectKind::Blob,
        imprint: pqcd,
    }])
    .expect("platform folder");
    let folder = Tree::new(vec![
        Entry {
            name: "linux-x86_64".into(),
            kind: ObjectKind::Tree,
            imprint: platform.imprint(),
        },
        Entry {
            name: "SHA256SUMS".into(),
            kind: ObjectKind::Blob,
            imprint: Blob::of(b"sums").imprint(),
        },
    ])
    .expect("release folder");
    let steps = vec![
        folder.entry_step("linux-x86_64").expect("step"),
        platform.entry_step("pqcd").expect("step"),
    ];
    (folder, steps)
}

fn release_attestation(folder: &Tree) -> (Vec<u8>, AttestationId) {
    let (_, slh_sk) =
        sign::slh_dsa_shake_192s_keypair_from_seed(&PUBLISHER_SLH_SEED).expect("slh-dsa");
    let sender = Address(TEST_RELEASE_PUBLISHER);
    let mut payload = AttestationCreateLtPayload {
        subject: sender.0,
        attestation_type: 0x0002,
        fingerprint_alg: FingerprintAlg::Sha3_384,
        fingerprint: folder.imprint().to_vec(),
        schema_id: ObjectKind::Tree.schema_id(),
        metadata_hash: None,
        expires_at_height: None,
        cosig_alg_id: AlgId::SlhDsaShake192s,
        cosig_key_version: 2,
        cosignature: vec![0],
        previous: None,
        links: Vec::new(),
    };
    payload.cosignature =
        sign::slh_dsa_shake_192s_sign(&slh_sk, &payload.cosig_preimage(&fork_digest(), &sender, 0))
            .expect("co-signature");
    let mut tx = Transaction {
        tx_version: 1,
        chain_id: chain_id().to_vec(),
        msg_type: MsgType::AttestationCreateLt,
        sender,
        nonce: 0,
        fee: 50_000_000,
        fee_tip: 0,
        gas_limit: 1_000_000,
        payload: payload.encode(),
        sig_alg_id: AlgId::MlDsa65,
        sig_key_version: 1,
        signature: vec![],
    };
    let preimage = build_preimage(&fork_digest(), &tx).expect("preimage");
    tx.signature =
        ml_dsa_sign_with_seed(AlgId::MlDsa65, &PUBLISHER_ML_SEED, &preimage).expect("signature");
    let raw = encode_tx(&tx).expect("encode");
    let id = AttestationId(compute_tx_hash(&raw));
    (raw, id)
}

async fn start(dir: &TempDir, end: End) -> Result<Vec<DevnetNodeHandle>> {
    let libp2p_addrs: Vec<String> = (0..NODES).map(|_| reserve_local_addr()).collect();
    let multiaddrs: Vec<String> = (0..NODES)
        .map(|i| {
            let port = libp2p_addrs[i].rsplit(':').next().expect("port");
            let peer_id = pqcd::p2p::deterministic_peer_id(&node_id(i), None);
            format!("/ip4/127.0.0.1/tcp/{port}/p2p/{peer_id}")
        })
        .collect();
    let keystore_path = dir.path().join("joiner-keystore.json");
    std::fs::write(
        &keystore_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "validators": [{
                "address_hex": hex::encode(address_of(&JOINER_SEED).0),
                "sig_alg_id": AlgId::MlDsa65.as_u16(),
                "commit_seed_hex": hex::encode(JOINER_SEED),
            }]
        }))?,
    )?;
    let mut handles = Vec::with_capacity(NODES);
    for (own, libp2p_addr) in libp2p_addrs.iter().enumerate() {
        let genesis_validator = own < GENESIS_VALIDATORS;
        let proposer = if genesis_validator {
            validator_address(own)
        } else {
            address_of(&JOINER_SEED).0
        };
        let config = NodeConfig {
            node_id: node_id(own),
            data_dir: dir.path().join(node_id(own)),
            chain_id_hex: hex::encode(chain_id()),
            anchor_prev_hash_hex: hex::encode(ANCHOR_PREV_HASH),
            fee_params: FeeParams::default(),
            p2p_listen_addr: Some(reserve_local_addr()),
            api_listen_addr: (own == 0).then(reserve_local_addr),
            peers: Vec::new(),
            devnet: DevnetConfig {
                role: NodeRole::Validator,
                sync_interval_ms: 50,
                block_time_ms: 400,
                proposer_address_hex: Some(hex::encode(proposer)),
                quorum_threshold: None,
                validators: validator_configs(genesis_validator.then_some(own)),
                snapshot_source: None,
                keystore_path: (!genesis_validator).then(|| keystore_path.clone()),
                distributed_signing: true,
                distributed_signing_quorum_wait_ms: 1500,
                upgrades: upgrades(end),
                ..Default::default()
            },
            genesis_accounts: genesis_accounts(),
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
        std::fs::write(&path, serde_json::to_vec_pretty(&config)?)?;
        handles.push(start_from_config_path(&path).await?);
        time::sleep(Duration::from_millis(300)).await;
    }
    Ok(handles)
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

async fn nonce(node: &DevnetNodeHandle, address: &Address) -> Result<u64> {
    Ok(node.get_account(address).await.context("account")?.nonce)
}

async fn balance(node: &DevnetNodeHandle, address: &Address) -> u128 {
    node.get_account(address).await.map_or(0, |a| a.balance)
}

/// Inject `raw` and wait until every node has executed it (the sender's
/// nonce moved past `nonce`).
async fn include(
    nodes: &[DevnetNodeHandle],
    raw: Vec<u8>,
    sender: &Address,
    nonce_before: u64,
    what: &str,
) -> Result<()> {
    nodes[0].inject_tx(raw).await?;
    wait_until(what, Duration::from_secs(60), || async {
        for node in nodes {
            if node.get_account(sender).await.map_or(0, |a| a.nonce) <= nonce_before {
                return false;
            }
        }
        true
    })
    .await
}

async fn active_everywhere(nodes: &[DevnetNodeHandle], who: &Address, active: bool) -> bool {
    for node in nodes {
        if node.active_validator_addresses().await.contains(who) != active {
            return false;
        }
    }
    true
}

async fn light_sync(state: &Path, trust: Option<&Path>, api: &str) -> Result<String> {
    let deadline = Instant::now() + scaled(Duration::from_secs(60));
    loop {
        let mut args = vec![
            "light".to_string(),
            "sync".into(),
            "--node".into(),
            api.to_string(),
            "--state".into(),
            state.display().to_string(),
        ];
        if let Some(trust) = trust {
            args.push("--trust".into());
            args.push(trust.display().to_string());
        }
        let out = tokio::task::spawn_blocking(move || {
            std::process::Command::new(env!("CARGO_BIN_EXE_pqcd"))
                .args(&args)
                .env("RUST_LOG", "warn")
                .output()
        })
        .await??;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        if out.status.success() {
            return Ok(stdout);
        }
        if Instant::now() >= deadline {
            anyhow::bail!(
                "light sync failed: {stdout}\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        time::sleep(Duration::from_millis(500)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_validator_enters_on_delegated_stake_and_leaves_when_it_is_withdrawn() -> Result<()> {
    run(End::Withdrawn).await
}

/// Rules version 14 (ADR-110), with the window of `test-short-liveness`: the
/// fifth validator stays while it works, for more than a window, and leaves
/// by itself once its node is off. The light client follows.
#[cfg(feature = "test-short-liveness")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_validator_that_stops_leaves_the_set_by_itself() -> Result<()> {
    run(End::Silent).await
}

async fn run(end: End) -> Result<()> {
    // What the nodes say: `RUST_LOG`, else warnings.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_test_writer()
        .try_init();
    let dir = TempDir::new(match end {
        End::Withdrawn => "open-entry",
        End::Silent => "silent-exit",
    });
    let local = tokio::task::spawn_blocking(pqcd::release_identity::local_binary_imprint)
        .await?
        .context("the imprint of the test binary")?;
    let mut nodes = start(&dir, end).await?;
    let api = format!("http://{}", nodes[0].api_addr.expect("api of node 0"));
    let http = reqwest::Client::new();
    let genesis_path = dir.path().join("genesis.json");
    write_genesis_file(&genesis_path);
    let light_state = dir.path().join("light-state.json");
    let joiner = address_of(&JOINER_SEED);
    let delegator = address_of(&DELEGATOR_SEED);

    // ── Rules version 5: classical keys of the genesis validators ────────
    wait_until("rules version 5", Duration::from_secs(60), || async {
        nodes[0].snapshot().await.height >= CLASSICAL_KEYS_FROM
    })
    .await?;
    for v in 0..GENESIS_VALIDATORS {
        let operator = Address(validator_address(v));
        let raw = pqcd::hybrid::build_signed_register_classical_key_tx(
            chain_id(),
            &fork_digest(),
            operator.clone(),
            &validator_seed(v),
            nonce(&nodes[0], &operator).await?,
            1_000_000,
            1_000,
        )?;
        nodes[0].inject_tx(raw).await?;
    }

    // ── Rules version 10: the release, the four declare ────────────────
    wait_until("rules version 10", Duration::from_secs(120), || async {
        nodes[0].snapshot().await.height >= DECLARATIONS_FROM
    })
    .await?;
    let (folder, steps) = release_folder(local);
    let (raw, release) = release_attestation(&folder);
    nodes[0].inject_tx(raw).await?;
    let released = wait_until(
        "the release on the chain",
        Duration::from_secs(60),
        || async { nodes[0].attestation_exists(&release).await },
    )
    .await;
    if released.is_err() {
        for (i, node) in nodes.iter().enumerate() {
            eprintln!(
                "node {i}: height {} mempool {} active {}",
                node.snapshot().await.height,
                node.mempool_depth().await,
                node.active_validator_addresses().await.len()
            );
        }
        released?;
    }
    let declare = DeclareReleasePayload {
        attestation_id: release,
        steps,
    };
    for v in 0..GENESIS_VALIDATORS {
        let operator = Address(validator_address(v));
        let raw = pqcd::release_identity::build_signed_declare_tx(
            chain_id(),
            &fork_digest(),
            operator.clone(),
            &validator_seed(v),
            &declare,
            nonce(&nodes[0], &operator).await?,
            1_000_000,
            pqcd::release_identity::DECLARE_GAS_LIMIT,
        )?;
        nodes[0].inject_tx(raw).await?;
    }

    // ── Before version 13 a delegation is refused at admission ──────────
    let early = signed(
        &DELEGATOR_SEED,
        MsgType::Delegate,
        DelegationPayload {
            validator: validator_address(0),
            amount: 10_000_000,
        }
        .encode(),
        0,
    );
    let refused = nodes[0].inject_tx(early).await;
    assert!(refused.is_err(), "a delegation before rules version 13");

    // ── Rules version 13: the joiner registers with the small bond ───────
    wait_until("rules version 13", Duration::from_secs(360), || async {
        min_height(&nodes).await > DELEGATION_FROM
    })
    .await?;
    let register = ValidatorRegisterPayload {
        node_id: node_id(JOINER),
        consensus_alg_id: AlgId::MlDsa65.as_u16(),
        consensus_pk: ml_pk(&JOINER_SEED),
        self_bond: VALIDATOR_MIN_SELF_BOND_V13,
        peer_id: vec![],
    };
    let raw = signed(
        &JOINER_SEED,
        MsgType::ValidatorRegister,
        encode_register_payload(&register),
        0,
    );
    include(&nodes, raw, &joiner, 0, "the registration").await?;
    let raw = pqcd::hybrid::build_signed_register_classical_key_tx(
        chain_id(),
        &fork_digest(),
        joiner.clone(),
        &JOINER_SEED,
        1,
        1_000_000,
        1_000,
    )?;
    include(&nodes, raw, &joiner, 1, "the joiner's classical key").await?;
    let raw = pqcd::release_identity::build_signed_declare_tx(
        chain_id(),
        &fork_digest(),
        joiner.clone(),
        &JOINER_SEED,
        &declare,
        2,
        1_000_000,
        pqcd::release_identity::DECLARE_GAS_LIMIT,
    )?;
    include(&nodes, raw, &joiner, 2, "the joiner's declaration").await?;

    // Below the stake floor it stays a candidate across an activation height.
    // A wait for a set change may span a whole period of 60 blocks: on a
    // loaded machine a debug build makes about one block every 2-3 s.
    let h = min_height(&nodes).await;
    let past_next_period = (h / 60 + 1) * 60 + 2;
    wait_until("an activation height", Duration::from_secs(240), || async {
        min_height(&nodes).await >= past_next_period
    })
    .await?;
    assert!(active_everywhere(&nodes, &joiner, false).await);

    // The light client, from the genesis, before the change.
    let out = light_sync(&light_state, Some(&genesis_path), &api).await?;
    assert!(out.contains("SYNCED"), "{out}");

    // ── A delegation brings the stake to the floor: it enters ─────────────
    let rest = VALIDATOR_MIN_POWER - VALIDATOR_MIN_SELF_BOND_V13;
    let raw = signed(
        &DELEGATOR_SEED,
        MsgType::Delegate,
        DelegationPayload {
            validator: joiner.0,
            amount: rest,
        }
        .encode(),
        0,
    );
    include(&nodes, raw, &delegator, 0, "the delegation").await?;
    let route: serde_json::Value = http
        .get(format!(
            "{api}/v1/validators/{}/delegations",
            hex::encode(joiner.0)
        ))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(route["data"]["power"], VALIDATOR_MIN_POWER.to_string());
    assert_eq!(route["data"]["status"], "candidate");
    let mine: serde_json::Value = http
        .get(format!(
            "{api}/v1/accounts/{}/delegations",
            hex::encode(delegator.0)
        ))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(mine["data"]["delegations"][0]["amount"], rest.to_string());

    let entered = wait_until(
        "the joiner active on every node",
        Duration::from_secs(240),
        || async { active_everywhere(&nodes, &joiner, true).await },
    )
    .await;
    if entered.is_err() {
        for (i, node) in nodes.iter().enumerate() {
            let snap = node.snapshot().await;
            eprintln!(
                "node {i}: height {} active {} declaration {:?}",
                snap.height,
                node.active_validator_addresses().await.len(),
                node.release_declaration(&joiner).await.map(|(_, v)| v)
            );
        }
        let route: serde_json::Value = http
            .get(format!("{api}/v1/validators/{}", hex::encode(joiner.0)))
            .send()
            .await?
            .json()
            .await?;
        eprintln!("joiner record: {route}");
        entered?;
    }
    let joined_at = min_height(&nodes).await;
    wait_until(
        "the joiner signs a block",
        Duration::from_secs(60),
        || async {
            let tip = nodes[0].snapshot().await.height;
            for height in joined_at..=tip {
                let commits = nodes[0]
                    .block_commit_algs_at(height)
                    .await
                    .unwrap_or_default();
                if commits
                    .iter()
                    .any(|(a, _, _)| a.as_slice() == joiner.0.as_slice())
                {
                    return true;
                }
            }
            false
        },
    )
    .await?;

    // ── Fees are shared with the delegator ────────────────────────────────
    let before = balance(&nodes[0], &delegator).await;
    let raw = signed(
        &JOINER_SEED,
        MsgType::ValidatorSetCommission,
        SetCommissionPayload {
            commission_bps: 1_500,
        }
        .encode(),
        3,
    );
    include(&nodes, raw, &joiner, 3, "the commission").await?;
    assert!(
        balance(&nodes[0], &delegator).await > before,
        "the delegator receives a share of the fee the joiner was paid"
    );

    // ── The light client crosses the change ───────────────────────────────
    let out = light_sync(&light_state, None, &api).await?;
    assert!(out.contains("4 -> 5 validators"), "{out}");
    assert_eq!(
        TrustedState::load(&light_state)?
            .current_set()
            .unwrap()
            .len(),
        5
    );

    if end == End::Silent {
        return leaves_when_silent(&mut nodes, &joiner, &http, &api, &light_state).await;
    }

    // ── The delegator takes back a part: the joiner leaves ───────────────
    let raw = signed(
        &DELEGATOR_SEED,
        MsgType::Undelegate,
        DelegationPayload {
            validator: joiner.0,
            amount: 10_000_000,
        }
        .encode(),
        1,
    );
    include(&nodes, raw, &delegator, 1, "the undelegation").await?;
    wait_until(
        "the joiner out of the set on every node",
        Duration::from_secs(240),
        || async { active_everywhere(&nodes, &joiner, false).await },
    )
    .await?;
    let route: serde_json::Value = http
        .get(format!(
            "{api}/v1/accounts/{}/delegations",
            hex::encode(delegator.0)
        ))
        .send()
        .await?
        .json()
        .await?;
    let pending = &route["data"]["unbonding"][0];
    assert_eq!(pending["amount"], "10000000");
    let start = pending["start_height"].as_u64().unwrap();
    assert_eq!(
        pending["release_height"].as_u64().unwrap(),
        pqc_types::unbonding_release_height(pqc_types::RULES_VERSION_V13, start)
    );
    let out = light_sync(&light_state, None, &api).await?;
    assert!(out.contains("5 -> 4 validators"), "{out}");

    for node in nodes {
        node.shutdown().await?;
    }
    Ok(())
}

/// The end of the rules version 14 run: `nodes` with the joiner, the last
/// one, in the set.
async fn leaves_when_silent(
    nodes: &mut Vec<DevnetNodeHandle>,
    joiner: &Address,
    http: &reqwest::Client,
    api: &str,
    light_state: &Path,
) -> Result<()> {
    use pqc_types::staking::LIVENESS_WINDOW_BLOCKS;
    let url = format!("{api}/v1/validators/{}/delegations", hex::encode(joiner.0));
    let read = || async {
        let v: serde_json::Value = http.get(&url).send().await?.json().await?;
        anyhow::Ok(v["data"].clone())
    };

    // ── Working, it stays past the window ─────────────────────────────────
    let past = min_height(nodes).await + LIVENESS_WINDOW_BLOCKS + 62;
    wait_until(
        "a window and a period",
        Duration::from_secs(480),
        || async { min_height(nodes).await >= past },
    )
    .await?;
    assert!(active_everywhere(nodes, joiner, true).await);
    let working = read().await?;
    let last = working["last_proposed_height"]
        .as_u64()
        .context("a last proposal")?;
    assert!(last + LIVENESS_WINDOW_BLOCKS > past, "{working}");

    // ── Its node stops: it leaves, with its stake ─────────────────────────
    nodes.pop().context("the joiner's node")?.shutdown().await?;
    wait_until(
        "the silent validator out of the set on every node",
        Duration::from_secs(600),
        || async { active_everywhere(nodes, joiner, false).await },
    )
    .await?;
    let gone = read().await?;
    assert_eq!(gone["status"], "unbonding", "{gone}");
    assert_eq!(gone["self_bond"], VALIDATOR_MIN_SELF_BOND_V13.to_string());
    assert_eq!(gone["power"], VALIDATOR_MIN_POWER.to_string());
    assert!(gone["last_proposed_height"].is_null(), "{gone}");

    // ── The four go on, and the light client follows ──────────────────────
    let h = min_height(nodes).await;
    wait_until("blocks of the four", Duration::from_secs(60), || async {
        min_height(nodes).await >= h + 5
    })
    .await?;
    let out = light_sync(light_state, None, api).await?;
    assert!(out.contains("5 -> 4 validators"), "{out}");
    for node in nodes.drain(..) {
        node.shutdown().await?;
    }
    Ok(())
}
