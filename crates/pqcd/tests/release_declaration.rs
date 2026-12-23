// SPDX-License-Identifier: BUSL-1.1
//! Validators declare their release; from rules version 11 only their votes
//! count (ADR-098). Built with `test-release-publishers`: the local network
//! `viper-release-test` has a release publisher whose keys this test holds.
//!
//! Four validators on loopback, rules versions 2 to 11 from the first
//! blocks (version 6, composite signatures, needs each validator's
//! classical key, registered under version 5). Under version 10 the
//! publisher attests a release folder whose `pqcd` is the running binary
//! (the nodes run in this process: their executable is this test), and
//! three validators declare it. Then:
//!
//! 1. from version 11 the chain goes on with the three; the fourth node
//!    stays silent (`CANNOT SIGN`), and no block carries its signature;
//! 2. one of the three stops: three nodes are up, two with a declaration,
//!    and the chain stops — it does not count the undeclared one;
//! 3. the stopped one comes back and the chain goes on.
#![cfg(feature = "test-release-publishers")]

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use pqc_crypto::{ml_dsa_public_key_from_seed, ml_dsa_sign_with_seed, sign, AlgId};
use pqc_tx::{codec::encode_tx, compute_tx_hash, preimage::build_preimage, validate::FeeParams};
use pqc_types::{
    account::Address,
    attestation::{AttestationId, FingerprintAlg},
    attestation_lt::AttestationCreateLtPayload,
    imprint::{Blob, Entry, ObjectKind, Tree},
    keyset::allowed_tx,
    transaction::{MsgType, Transaction},
    DeclareReleasePayload, TEST_RELEASE_NETWORK, TEST_RELEASE_PUBLISHER,
};
use pqcd::{
    devnet::{start_from_config_path, DevnetNodeHandle},
    node::{
        DevnetConfig, GenesisAccountConfig, GenesisKeyConfig, GenesisKeyStatus, Libp2pConfig,
        NodeConfig, NodeRole, ScheduledUpgrade, ValidatorConfig,
    },
};
use tokio::time::{self, Duration, Instant};

#[path = "common/ports.rs"]
mod ports;
use ports::reserve_local_addr;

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
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "pqcd-release-{label}-{}-{unique}",
            std::process::id()
        ));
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

const ANCHOR_PREV_HASH: [u8; 32] = [0x11; 32];
const N: usize = 4;
/// The validator that never declares.
const UNDECLARED: usize = 3;
/// The declared validator that stops for a while.
const STOPS: usize = 2;

/// First block of rules version 5: classical keys can be registered.
const CLASSICAL_KEYS_FROM: u64 = 8;
/// First block of rules version 6: composite consensus signatures.
const HYBRID_FROM: u64 = 30;
/// First block of rules version 10: publishers and declarations.
const DECLARATIONS_FROM: u64 = 40;
/// First block of rules version 11: only declared validators vote.
const DECLARED_QUORUM_FROM: u64 = 110;

/// Keys of the release publisher: ML-DSA-65 (version 1) and SLH-DSA
/// (version 2, the co-signature of a long-term attestation).
const PUBLISHER_ML_SEED: [u8; 32] = [0xC1; 32];
const PUBLISHER_SLH_SEED: [u8; 32] = [0xC2; 32];

fn chain_id() -> &'static [u8] {
    TEST_RELEASE_NETWORK.as_bytes()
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
        (10, DECLARATIONS_FROM),
        (11, DECLARED_QUORUM_FROM),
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

fn ml_pk(seed: &[u8; 32]) -> Vec<u8> {
    ml_dsa_public_key_from_seed(AlgId::MlDsa65, seed).expect("pk")
}

fn publisher_slh_keys() -> (Vec<u8>, Vec<u8>) {
    sign::slh_dsa_shake_192s_keypair_from_seed(&PUBLISHER_SLH_SEED).expect("slh-dsa keypair")
}

fn genesis_accounts() -> Vec<GenesisAccountConfig> {
    let mut accounts: Vec<GenesisAccountConfig> = (0..N)
        .map(|i| GenesisAccountConfig {
            address_hex: hex::encode(validator_address(i)),
            balance: 1_000_000_000,
            nonce: 0,
            keys: vec![key(
                AlgId::MlDsa65,
                ml_pk(&validator_seed(i)),
                1,
                allowed_tx::ALL,
            )],
        })
        .collect();
    accounts.push(GenesisAccountConfig {
        address_hex: hex::encode(TEST_RELEASE_PUBLISHER),
        balance: 1_000_000_000,
        nonce: 0,
        keys: vec![
            key(
                AlgId::MlDsa65,
                ml_pk(&PUBLISHER_ML_SEED),
                1,
                allowed_tx::ALL,
            ),
            key(
                AlgId::SlhDsaShake192s,
                publisher_slh_keys().0,
                2,
                allowed_tx::ATTESTATION,
            ),
        ],
    });
    accounts
}

fn validators_for(own: Option<usize>) -> Vec<ValidatorConfig> {
    (0..N)
        .map(|i| ValidatorConfig {
            node_id: format!("validator-{}", i + 1),
            address_hex: hex::encode(validator_address(i)),
            sig_alg_id: AlgId::MlDsa65.as_u16(),
            public_key_hex: hex::encode(ml_pk(&validator_seed(i))),
            commit_seed_hex: (Some(i) == own).then(|| hex::encode(validator_seed(i))),
            archival_sk_hex: None,
        })
        .collect()
}

struct Network {
    nodes: Vec<Option<DevnetNodeHandle>>,
    config_paths: Vec<PathBuf>,
    fork_digest: pqc_types::ForkDigest,
}

impl Network {
    fn node(&self, i: usize) -> &DevnetNodeHandle {
        self.nodes[i].as_ref().expect("running node")
    }

    fn running(&self) -> Vec<&DevnetNodeHandle> {
        self.nodes.iter().flatten().collect()
    }
}

async fn start(dir: &TempDir) -> Result<Network> {
    let node_ids: Vec<String> = (1..=N).map(|i| format!("validator-{i}")).collect();
    let libp2p_addrs: Vec<String> = (0..N).map(|_| reserve_local_addr()).collect();
    let multiaddrs: Vec<String> = (0..N)
        .map(|i| {
            let port = libp2p_addrs[i].rsplit(':').next().expect("port");
            let peer_id = pqcd::p2p::deterministic_peer_id(&node_ids[i], None);
            format!("/ip4/127.0.0.1/tcp/{port}/p2p/{peer_id}")
        })
        .collect();
    let p2p_http_addrs: Vec<String> = (0..N).map(|_| reserve_local_addr()).collect();

    let config_for = |own: usize| -> NodeConfig {
        NodeConfig {
            node_id: node_ids[own].clone(),
            data_dir: dir.path().join(&node_ids[own]),
            chain_id_hex: hex::encode(chain_id()),
            anchor_prev_hash_hex: hex::encode(ANCHOR_PREV_HASH),
            fee_params: FeeParams::default(),
            p2p_listen_addr: Some(p2p_http_addrs[own].clone()),
            api_listen_addr: None,
            peers: Vec::new(),
            devnet: DevnetConfig {
                role: NodeRole::Validator,
                sync_interval_ms: 50,
                block_time_ms: 400,
                proposer_address_hex: Some(hex::encode(validator_address(own))),
                validators: validators_for(Some(own)),
                distributed_signing: true,
                distributed_signing_quorum_wait_ms: 1500,
                upgrades: upgrades(),
                ..Default::default()
            },
            genesis_accounts: genesis_accounts(),
            rate_limit: Default::default(),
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
            sender_budget: Default::default(),
            api: Default::default(),
        }
    };

    let mut nodes = Vec::with_capacity(N);
    let mut config_paths = Vec::with_capacity(N);
    for (i, node_id) in node_ids.iter().enumerate() {
        let path = dir.path().join(format!("{node_id}.json"));
        std::fs::write(&path, serde_json::to_string_pretty(&config_for(i))?)?;
        nodes.push(Some(start_from_config_path(&path).await?));
        config_paths.push(path);
        time::sleep(Duration::from_millis(300)).await;
    }
    Ok(Network {
        nodes,
        config_paths,
        fork_digest: pqcd::node::fork_digest_for_validators(&validators_for(None))?,
    })
}

async fn wait_until<F, Fut>(what: &str, timeout: Duration, mut condition: F) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + scaled(timeout);
    while !condition().await {
        anyhow::ensure!(Instant::now() < deadline, "timed out waiting for: {what}");
        time::sleep(Duration::from_millis(100)).await;
    }
    Ok(())
}

async fn min_height(nodes: &[&DevnetNodeHandle]) -> u64 {
    let mut lowest = u64::MAX;
    for node in nodes {
        lowest = lowest.min(node.snapshot().await.height);
    }
    lowest
}

async fn max_height(nodes: &[&DevnetNodeHandle]) -> u64 {
    let mut highest = 0;
    for node in nodes {
        highest = highest.max(node.snapshot().await.height);
    }
    highest
}

async fn signed_in(
    node: &DevnetNodeHandle,
    heights: std::ops::RangeInclusive<u64>,
    validator: usize,
) -> bool {
    for height in heights {
        let commits = node.block_commit_algs_at(height).await.unwrap_or_default();
        if commits
            .iter()
            .any(|(address, _, _)| address.as_slice() == validator_address(validator).as_slice())
        {
            return true;
        }
    }
    false
}

/// A release folder as `scripts/attest-release.sh` assembles it, with the
/// running binary as its `pqcd`; and the steps from the folder to it.
fn release_folder(pqcd: pqc_types::imprint::Imprint) -> (Tree, Vec<pqc_types::imprint::ProofStep>) {
    let platform = Tree::new(vec![
        Entry {
            name: "pqcd".into(),
            kind: ObjectKind::Blob,
            imprint: pqcd,
        },
        Entry {
            name: "viper-archival-sidecar".into(),
            kind: ObjectKind::Blob,
            imprint: Blob::of(b"sidecar").imprint(),
        },
    ])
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

/// The publisher's long-term attestation of the release folder.
fn release_attestation(
    fork_digest: &pqc_types::ForkDigest,
    folder: &Tree,
) -> (Vec<u8>, AttestationId) {
    let (_, slh_sk) = publisher_slh_keys();
    let sender = Address(TEST_RELEASE_PUBLISHER);
    let nonce = 0;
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
    payload.cosignature = sign::slh_dsa_shake_192s_sign(
        &slh_sk,
        &payload.cosig_preimage(fork_digest, &sender, nonce),
    )
    .expect("co-signature");
    let mut tx = Transaction {
        tx_version: 1,
        chain_id: chain_id().to_vec(),
        msg_type: MsgType::AttestationCreateLt,
        sender,
        nonce,
        fee: 50_000_000,
        fee_tip: 0,
        gas_limit: 1_000_000,
        payload: payload.encode(),
        sig_alg_id: AlgId::MlDsa65,
        sig_key_version: 1,
        signature: vec![],
    };
    let preimage = build_preimage(fork_digest, &tx).expect("preimage");
    tx.signature =
        ml_dsa_sign_with_seed(AlgId::MlDsa65, &PUBLISHER_ML_SEED, &preimage).expect("signature");
    let raw = encode_tx(&tx).expect("encode");
    let id = AttestationId(compute_tx_hash(&raw));
    (raw, id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_declared_validators_vote_from_rules_version_11() -> Result<()> {
    // What the nodes say: `RUST_LOG`, else warnings.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_test_writer()
        .try_init();
    let dir = TempDir::new("declared-quorum");
    // The nodes run in this process: their binary is this test.
    let local = tokio::task::spawn_blocking(pqcd::release_identity::local_binary_imprint)
        .await?
        .context("the imprint of the test binary")?;
    let mut net = start(&dir).await?;

    // ── Rules version 5: classical keys, for version 6 ───────────────────
    wait_until("rules version 5", Duration::from_secs(60), || async {
        // The node the transactions go to: the others may lag behind.
        net.node(0).snapshot().await.height >= CLASSICAL_KEYS_FROM
    })
    .await?;
    for validator in 0..N {
        let operator = Address(validator_address(validator));
        let nonce = net
            .node(0)
            .get_account(&operator)
            .await
            .context("account")?
            .nonce;
        let raw = pqcd::hybrid::build_signed_register_classical_key_tx(
            chain_id(),
            &net.fork_digest,
            operator,
            &validator_seed(validator),
            nonce,
            1_000_000,
            1_000,
        )?;
        net.node(0).inject_tx(raw).await?;
    }

    // ── Rules version 10: the release, and three declarations ────────────
    wait_until("rules version 10", Duration::from_secs(90), || async {
        net.node(0).snapshot().await.height >= DECLARATIONS_FROM
    })
    .await?;
    let (folder, steps) = release_folder(local);
    let (raw, release) = release_attestation(&net.fork_digest, &folder);
    net.node(0).inject_tx(raw).await?;
    let waited = wait_until(
        "the release on the chain",
        Duration::from_secs(60),
        || async { net.node(0).attestation_exists(&release).await },
    )
    .await;
    if waited.is_err() {
        let mut heights = Vec::new();
        for node in net.running() {
            heights.push(node.snapshot().await.height);
        }
        anyhow::bail!(
            "the release is not on the chain; heights {heights:?}, mempool of node 1: {}",
            net.node(0).mempool_depth().await
        );
    }
    let payload = DeclareReleasePayload {
        attestation_id: release,
        steps,
    };
    for validator in (0..N).filter(|&v| v != UNDECLARED) {
        let operator = Address(validator_address(validator));
        let nonce = net
            .node(0)
            .get_account(&operator)
            .await
            .context("account")?
            .nonce;
        let raw = pqcd::release_identity::build_signed_declare_tx(
            chain_id(),
            &net.fork_digest,
            operator,
            &validator_seed(validator),
            &payload,
            nonce,
            1_000_000,
            pqcd::release_identity::DECLARE_GAS_LIMIT,
        )?;
        net.node(0).inject_tx(raw).await?;
    }
    wait_until("three declarations", Duration::from_secs(30), || async {
        for validator in (0..N).filter(|&v| v != UNDECLARED) {
            match net
                .node(3)
                .release_declaration(&Address(validator_address(validator)))
                .await
            {
                Some((declaration, true)) if declaration.binary_imprint == local => {}
                _ => return false,
            }
        }
        true
    })
    .await?;
    assert!(net
        .node(0)
        .release_declaration(&Address(validator_address(UNDECLARED)))
        .await
        .is_none());
    let declared_by = max_height(&net.running()).await;
    assert!(
        declared_by < DECLARED_QUORUM_FROM - 1,
        "the declarations were to be in before rules version 11 (block {declared_by})"
    );
    // Under version 10 the undeclared validator still signs.
    wait_until(
        "the undeclared validator signs under version 10",
        Duration::from_secs(30),
        || async {
            let tip = net.node(0).snapshot().await.height;
            signed_in(net.node(0), DECLARATIONS_FROM..=tip, UNDECLARED).await
        },
    )
    .await?;

    // ── Rules version 11: the three go on, the fourth is silent ──────────
    let past = DECLARED_QUORUM_FROM + 8;
    wait_until(
        "the chain past rules version 11 with three declared validators",
        Duration::from_secs(90),
        || async { min_height(&net.running()).await >= past },
    )
    .await?;
    for height in DECLARED_QUORUM_FROM..=past {
        let commits = net
            .node(0)
            .block_commit_algs_at(height)
            .await
            .context("a committed block")?;
        assert!(
            commits.len() >= 3,
            "block {height}: three declared signatures are a quorum of four"
        );
        assert!(
            !signed_in(net.node(0), height..=height, UNDECLARED).await,
            "block {height} carries the signature of the undeclared validator"
        );
    }
    assert_eq!(
        net.node(0).block_header_version_at(past).await,
        Some(pqc_types::RULES_VERSION_V11)
    );

    // ── One declared validator stops: two declared and one undeclared up ──
    let stopped = net.nodes[STOPS].take().expect("running");
    stopped.shutdown().await?;
    time::sleep(scaled(Duration::from_secs(3))).await;
    let stalled_at = max_height(&net.running()).await;
    time::sleep(scaled(Duration::from_secs(8))).await;
    let highest = max_height(&net.running()).await;
    assert!(
        highest <= stalled_at + 1,
        "three nodes up, two declared: the chain must stop (it went from {stalled_at} to \
         {highest})"
    );

    // ── It comes back: the chain goes on ──────────────────────────────────
    net.nodes[STOPS] = Some(start_from_config_path(&net.config_paths[STOPS]).await?);
    let target = highest + 4;
    wait_until(
        "the chain going on once the third declared validator is back",
        Duration::from_secs(120),
        || async { min_height(&net.running()).await >= target },
    )
    .await?;
    assert!(!signed_in(net.node(0), DECLARED_QUORUM_FROM..=target, UNDECLARED).await);

    for node in net.nodes.into_iter().flatten() {
        node.shutdown().await?;
    }
    Ok(())
}
