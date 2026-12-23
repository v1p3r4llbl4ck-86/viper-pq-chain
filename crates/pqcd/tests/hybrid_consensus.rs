// SPDX-License-Identifier: BUSL-1.1
//! Hybrid signatures across their two activation heights (ADR-088).
//!
//! Four validators on loopback, each with its own key only, agree in two
//! phases. Rules version 5 comes at block `CLASSICAL_KEYS_FROM`: from
//! there a validator can register the ECDSA P-384 key that stands next to
//! its ML-DSA-65 consensus key, and an account can hold and sign with the
//! composite of the two. Rules version 6 comes at block `HYBRID_FROM`:
//! from there every proposal, vote and commit signature is the composite,
//! and ML-DSA alone finalizes nothing.
//!
//! 1. Everybody registers in time: the chain crosses both heights without
//!    a pause, the blocks before `HYBRID_FROM` carry ML-DSA signatures and
//!    the ones from it composite ones, an account signs a key addition, an
//!    attestation and a transfer with a composite key, a validator
//!    restarted after the height signs again, a node that joins late
//!    replays the chain from block 1 across both heights, and a node that
//!    was not given the schedule stops at the first of them and says why.
//! 2. One validator does not register: it is reported as not ready before
//!    the height, on every node; from the height it takes no part, its own
//!    node says so, no block carries its signature, an ML-DSA vote signed
//!    with its key (or anybody's) is refused; the three others go on. It
//!    registers late and signs again.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ciborium::value::Value;
use pqc_crypto::{
    composite_public_key_from_seed, composite_sign_hedged, derive_address,
    ml_dsa_public_key_from_seed, ml_dsa_sign_with_seed_hedged, AlgId,
};
use pqc_tx::validate::FeeParams;
use pqc_types::{
    account::Address,
    keyset::allowed_tx,
    transaction::{MsgType, Transaction},
};
use pqcd::{
    devnet::{start_from_config_path, DevnetNodeHandle},
    node::{
        DevnetConfig, GenesisAccountConfig, GenesisKeyConfig, GenesisKeyStatus, Libp2pConfig,
        NodeConfig, NodeRole, PeerConfig, ScheduledUpgrade, ValidatorConfig,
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
            "pqcd-hybrid-{label}-{}-{unique}",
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
const CHAIN_ID: &[u8] = b"viper-hybrid-test";
const N: usize = 4;

/// First block of rules version 5: classical keys and composite account
/// keys.
const CLASSICAL_KEYS_FROM: u64 = 12;
/// First block of rules version 6: composite consensus signatures.
const HYBRID_FROM: u64 = 30;

fn upgrades(up_to: u16) -> Vec<ScheduledUpgrade> {
    [
        (2, 2),
        (3, 3),
        (4, 4),
        (5, CLASSICAL_KEYS_FROM),
        (6, HYBRID_FROM),
    ]
    .into_iter()
    .filter(|(version, _)| *version <= up_to)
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

/// An account with one ML-DSA-65 key that may sign everything.
fn genesis_account(address: [u8; 32], seed: &[u8; 32]) -> GenesisAccountConfig {
    GenesisAccountConfig {
        address_hex: hex::encode(address),
        balance: 1_000_000_000,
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

/// The account that adds a composite key to itself and signs with it.
const USER_SEED: [u8; 32] = [0x5A; 32];

fn user_address() -> [u8; 32] {
    derive_address(
        CHAIN_ID,
        AlgId::MlDsa65,
        &ml_dsa_public_key_from_seed(AlgId::MlDsa65, &USER_SEED).expect("pk"),
    )
}

struct Network {
    nodes: Vec<Option<DevnetNodeHandle>>,
    config_paths: Vec<PathBuf>,
    fork_digest: pqc_types::ForkDigest,
    /// HTTP block-sync address of validator 1, for nodes that join later.
    sync_addr: String,
}

impl Network {
    fn node(&self, i: usize) -> &DevnetNodeHandle {
        self.nodes[i].as_ref().expect("running node")
    }

    fn running(&self) -> Vec<&DevnetNodeHandle> {
        self.nodes.iter().flatten().collect()
    }

    async fn shutdown(self) -> Result<()> {
        for node in self.nodes.into_iter().flatten() {
            node.shutdown().await?;
        }
        Ok(())
    }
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

fn genesis_accounts() -> Vec<GenesisAccountConfig> {
    let mut accounts = vec![genesis_account(user_address(), &USER_SEED)];
    accounts.extend((0..N).map(|i| genesis_account(validator_address(i), &validator_seed(i))));
    accounts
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
            chain_id_hex: hex::encode(CHAIN_ID),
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
                upgrades: upgrades(6),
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
        sync_addr: p2p_http_addrs[0].clone(),
    })
}

/// A node that is not a validator and follows validator 1 over block sync,
/// with the rules upgrades up to version `up_to`.
async fn start_follower(
    dir: &TempDir,
    label: &str,
    net: &Network,
    up_to: u16,
) -> Result<DevnetNodeHandle> {
    let config = NodeConfig {
        node_id: label.to_owned(),
        data_dir: dir.path().join(label),
        chain_id_hex: hex::encode(CHAIN_ID),
        anchor_prev_hash_hex: hex::encode(ANCHOR_PREV_HASH),
        fee_params: FeeParams::default(),
        p2p_listen_addr: Some(reserve_local_addr()),
        api_listen_addr: None,
        peers: vec![PeerConfig {
            node_id: "validator-1".to_owned(),
            p2p_addr: net.sync_addr.clone(),
        }],
        devnet: DevnetConfig {
            role: NodeRole::Full,
            sync_interval_ms: 50,
            block_time_ms: 400,
            validators: validators_for(None),
            // What the validators sign is part of the network's rules: a
            // node that follows must be told the same.
            distributed_signing: true,
            distributed_signing_quorum_wait_ms: 1500,
            upgrades: upgrades(up_to),
            ..Default::default()
        },
        genesis_accounts: genesis_accounts(),
        rate_limit: Default::default(),
        libp2p: None,
        anchors: Default::default(),
        sender_budget: Default::default(),
        api: Default::default(),
    };
    let path = dir.path().join(format!("{label}.json"));
    std::fs::write(&path, serde_json::to_string_pretty(&config)?)?;
    start_from_config_path(&path).await
}

async fn wait_all_at(nodes: &[&DevnetNodeHandle], height: u64, timeout: Duration) -> Result<()> {
    for node in nodes {
        node.wait_for_height(height, scaled(timeout)).await?;
    }
    Ok(())
}

async fn assert_one_chain(nodes: &[&DevnetNodeHandle]) -> u64 {
    let mut common = u64::MAX;
    for node in nodes {
        common = common.min(node.snapshot().await.height);
    }
    for height in 1..=common {
        let mut seen = std::collections::BTreeSet::new();
        for node in nodes {
            seen.insert(node.block_hash_at(height).await.expect("a committed block"));
        }
        assert_eq!(seen.len(), 1, "two blocks at height {height}");
    }
    common
}

/// Sign `tx` with ML-DSA-65 (`composite == false`) or with the composite
/// key of `seed`, and encode it.
fn sign(
    mut tx: Transaction,
    fork_digest: &pqc_types::ForkDigest,
    seed: &[u8; 32],
) -> Result<Vec<u8>> {
    let preimage = pqc_tx::preimage::build_preimage(fork_digest, &tx)
        .map_err(|e| anyhow::anyhow!("preimage: {e}"))?;
    tx.signature = if tx.sig_alg_id == AlgId::MlDsa65EcdsaP384 {
        composite_sign_hedged(seed, &preimage)
    } else {
        ml_dsa_sign_with_seed_hedged(tx.sig_alg_id, seed, &preimage)
    }
    .map_err(|e| anyhow::anyhow!("sign: {e}"))?;
    pqc_tx::codec::encode_tx(&tx).map_err(|e| anyhow::anyhow!("encode: {e}"))
}

fn user_tx(msg_type: MsgType, nonce: u64, payload: Vec<u8>, key: (AlgId, u32)) -> Transaction {
    Transaction {
        tx_version: 1,
        chain_id: CHAIN_ID.to_vec(),
        msg_type,
        sender: Address(user_address()),
        nonce,
        fee: 1_000_000,
        fee_tip: 0,
        gas_limit: 1_000,
        payload,
        sig_alg_id: key.0,
        sig_key_version: key.1,
        signature: Vec::new(),
    }
}

fn cbor(pairs: Vec<(u64, Value)>) -> Vec<u8> {
    let map = Value::Map(
        pairs
            .into_iter()
            .map(|(k, v)| (Value::Integer(k.into()), v))
            .collect(),
    );
    let mut out = Vec::new();
    ciborium::into_writer(&map, &mut out).expect("cbor");
    out
}

fn attestation_payload(content: [u8; 32]) -> Vec<u8> {
    pqc_types::attestation_lt::encode_short_attestation_payload(
        &user_address(),
        0x0001,
        &content,
        &[0x07; 32],
        None,
        None,
    )
}

async fn register_classical_key(
    net: &Network,
    via: &DevnetNodeHandle,
    validator: usize,
) -> Result<()> {
    let operator = Address(validator_address(validator));
    let nonce = via.get_account(&operator).await.context("account")?.nonce;
    let raw = pqcd::hybrid::build_signed_register_classical_key_tx(
        CHAIN_ID,
        &net.fork_digest,
        operator,
        &validator_seed(validator),
        nonce,
        1_000_000,
        1_000,
    )?;
    via.inject_tx(raw).await
}

/// Wait until `node` reports `ready` validators ready for rules version 6.
async fn wait_ready(node: &DevnetNodeHandle, ready: u64) -> Result<serde_json::Value> {
    let deadline = Instant::now() + scaled(Duration::from_secs(60));
    loop {
        let status = node.hybrid_status().await;
        if status["ready_validators"].as_u64() == Some(ready) {
            return Ok(status);
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "expected {ready} ready validators, the node reports {status}"
        );
        time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_until<F, Fut>(what: &str, mut condition: F) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + scaled(Duration::from_secs(90));
    while !condition().await {
        anyhow::ensure!(Instant::now() < deadline, "timed out waiting for: {what}");
        time::sleep(Duration::from_millis(100)).await;
    }
    Ok(())
}

/// The latest header `node` serves to light clients with a quorum of its
/// sync committee, above `above`, checked the way a light client would:
/// header, committee and attestation as the node states them, the
/// signatures verified with the library. Returns height, rules version and
/// the algorithm of every committee member.
async fn light_client_quorum(
    node: &DevnetNodeHandle,
    fork_digest: [u8; 4],
    above: u64,
) -> Result<(u64, u16, Vec<u16>)> {
    use pqc_consensus::light_client::{
        quorum_for, verify_quorum, CommitteeMember, CompactHeader, LightClientAttestation,
    };
    let deadline = Instant::now() + scaled(Duration::from_secs(90));
    let served = loop {
        match node.light_client_attestation(None).await {
            Some(served) if served["height"].as_u64().is_some_and(|h| h > above) => break served,
            _ => {}
        }
        if Instant::now() >= deadline {
            let tip = node.snapshot().await.height;
            let mut held = Vec::new();
            for height in tip.saturating_sub(6)..=tip {
                let kept = node.light_client_attestation(Some(height)).await;
                held.push(format!(
                    "{height}: {}",
                    kept.map_or("nothing".to_string(), |k| k["signatures"].to_string())
                ));
            }
            anyhow::bail!(
                "no light-client quorum above block {above}; signatures held near the tip {tip}: {}",
                held.join(", ")
            );
        }
        time::sleep(Duration::from_millis(100)).await;
    };
    let bytes32 = |value: &serde_json::Value| -> Result<[u8; 32]> {
        let bytes = hex::decode(value.as_str().context("a hex string")?)?;
        bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("not 32 bytes"))
    };
    let stated = &served["header"];
    let header = CompactHeader {
        header_version: u16::try_from(stated["header_version"].as_u64().context("version")?)?,
        height: stated["height"].as_u64().context("height")?,
        prev_hash: bytes32(&stated["prev_hash"])?,
        state_root: bytes32(&stated["state_root"])?,
        tx_root: bytes32(&stated["tx_root"])?,
        extension_root: bytes32(&stated["extension_root"])?,
        epoch: stated["epoch"].as_u64().context("epoch")?,
    };
    let committee = served["committee"]
        .as_array()
        .context("committee")?
        .iter()
        .map(|member| {
            let alg = u16::try_from(member["alg_id"].as_u64().context("alg_id")?)?;
            Ok(CommitteeMember {
                alg_id: AlgId::from_u16(alg).context("a known algorithm")?,
                public_key: hex::decode(member["public_key"].as_str().context("key")?)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let attestation = LightClientAttestation::decode(&hex::decode(
        served["attestation"].as_str().context("attestation")?,
    )?)
    .map_err(|reason| anyhow::anyhow!("the served attestation does not decode: {reason}"))?;

    assert_eq!(served["fork_digest"], hex::encode(fork_digest));
    assert_eq!(served["has_quorum"], true);
    assert_eq!(
        served["quorum"].as_u64(),
        Some(quorum_for(committee.len()) as u64)
    );
    let signed = verify_quorum(&header, &committee, &attestation, fork_digest)
        .map_err(|reason| anyhow::anyhow!("block {}: {reason}", header.height))?;
    assert_eq!(served["signatures"].as_u64(), Some(signed as u64));
    // The header is the node's own block, not something else well signed.
    assert_eq!(
        Some(header.prev_hash),
        node.block_hash_at(header.height - 1).await,
        "block {} of the attestation follows the node's block before it",
        header.height
    );
    // The same height asked by number is the same answer or a later one
    // with more signatures; never another header.
    let by_height = node
        .light_client_attestation(Some(header.height))
        .await
        .context("the height served as latest is kept")?;
    assert_eq!(by_height["header_root"], served["header_root"]);
    // One signature less is no longer a quorum; another network's digest
    // is another header.
    let mut short = attestation.clone();
    short.sigs.truncate(quorum_for(committee.len()) - 1);
    assert!(verify_quorum(&header, &committee, &short, fork_digest).is_err());
    assert!(verify_quorum(&header, &committee, &attestation, [0; 4]).is_err());
    Ok((
        header.height,
        header.header_version,
        committee.iter().map(|m| m.alg_id.as_u16()).collect(),
    ))
}

/// Does a block in `heights` carry a commit signature of `validator`?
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_validators_cross_to_composite_signatures() -> Result<()> {
    let dir = TempDir::new("all-ready");
    let mut net = start(&dir).await?;

    // A node that was not given versions 5 and 6 follows from the start.
    let stale = start_follower(&dir, "stale-follower", &net, 4).await?;

    // Before rules version 5 the composite algorithm does not exist: a
    // transaction signed with it is not admitted, and the account could
    // not hold such a key anyway.
    let composite_pk = composite_public_key_from_seed(&USER_SEED).expect("composite pk");
    assert!(net.node(0).snapshot().await.height < CLASSICAL_KEYS_FROM - 1);
    assert_eq!(
        net.node(0).alg_lifecycle(AlgId::MlDsa65EcdsaP384).await,
        None
    );
    let early = sign(
        user_tx(
            MsgType::AttestationCreate,
            0,
            attestation_payload([0xE0; 32]),
            (AlgId::MlDsa65EcdsaP384, 1),
        ),
        &net.fork_digest,
        &USER_SEED,
    )?;
    assert!(
        net.node(0).inject_tx(early).await.is_err(),
        "a composite signature before rules version 5 must be refused"
    );
    let status = net.node(0).hybrid_status().await;
    assert_eq!(status["classical_keys_accepted"], false);
    assert_eq!(status["active"], false);
    assert_eq!(status["activation_height"], HYBRID_FROM);
    assert_eq!(status["ready_validators"], 0);
    assert_eq!(status["quorum_ready"], false);

    // Rules version 5: every validator registers its classical key.
    wait_all_at(
        &net.running(),
        CLASSICAL_KEYS_FROM,
        Duration::from_secs(120),
    )
    .await?;
    assert!(net
        .node(1)
        .alg_lifecycle(AlgId::MlDsa65EcdsaP384)
        .await
        .is_some());
    for validator in 0..N {
        register_classical_key(&net, net.node(validator % 2), validator).await?;
    }
    let status = wait_ready(net.node(3), N as u64).await?;
    assert_eq!(status["quorum_ready"], true);
    assert_eq!(status["classical_keys_accepted"], true);
    assert_eq!(status["refusing_to_sign"], false);
    assert_eq!(status["local"][0]["can_sign"], true);
    assert!(
        net.node(0).snapshot().await.height < HYBRID_FROM - 1,
        "the keys were to be registered before the height"
    );

    // An account adds a composite key next to its ML-DSA one and signs an
    // attestation with it, still under version 5.
    let height = net.node(0).snapshot().await.height;
    let key_add = sign(
        user_tx(
            MsgType::KeyAdd,
            0,
            cbor(vec![
                (
                    1,
                    Value::Integer(u64::from(AlgId::MlDsa65EcdsaP384.as_u16()).into()),
                ),
                (2, Value::Bytes(composite_pk.clone())),
                (3, Value::Integer(2u64.into())),
                (4, Value::Integer((height + 4).into())),
                (5, Value::Integer(u64::from(allowed_tx::ALL).into())),
            ]),
            (AlgId::MlDsa65, 1),
        ),
        &net.fork_digest,
        &USER_SEED,
    )?;
    net.node(1).inject_tx(key_add).await?;
    wait_until("the composite key to be active", || async {
        net.node(2)
            .get_account(&Address(user_address()))
            .await
            .is_some_and(|account| {
                account.keys.0.iter().any(|k| {
                    k.key_version == 2
                        && k.alg_id == AlgId::MlDsa65EcdsaP384
                        && k.status == pqc_types::KeyStatus::Active
                })
            })
    })
    .await?;
    let attestation = sign(
        user_tx(
            MsgType::AttestationCreate,
            1,
            attestation_payload([0xE1; 32]),
            (AlgId::MlDsa65EcdsaP384, 2),
        ),
        &net.fork_digest,
        &USER_SEED,
    )?;
    let attestation_id =
        pqc_types::attestation::AttestationId(pqc_tx::compute_tx_hash(&attestation));
    net.node(2).inject_tx(attestation).await?;
    wait_until("the attestation signed with the composite key", || async {
        net.node(3).attestation_exists(&attestation_id).await
    })
    .await?;
    // A composite signature by another seed for the same account is not
    // the account's: refused at admission.
    let forged = sign(
        user_tx(
            MsgType::AttestationCreate,
            2,
            attestation_payload([0xE2; 32]),
            (AlgId::MlDsa65EcdsaP384, 2),
        ),
        &net.fork_digest,
        &[0x5B; 32],
    )?;
    assert!(net.node(2).inject_tx(forged).await.is_err());

    // Rules version 6.
    let target = HYBRID_FROM + 6;
    wait_all_at(&net.running(), target, Duration::from_secs(240)).await?;
    let common = assert_one_chain(&net.running()).await;
    assert!(common >= target);
    for (height, version) in [
        (CLASSICAL_KEYS_FROM - 1, 4),
        (CLASSICAL_KEYS_FROM, 5),
        (HYBRID_FROM - 1, 5),
        (HYBRID_FROM, 6),
        (target, 6),
    ] {
        assert_eq!(
            net.node(0).block_header_version_at(height).await,
            Some(version),
            "block {height}"
        );
    }
    // Before the height: ML-DSA-65 commit signatures. From it: composite
    // ones, every one of them, and a quorum of them.
    for height in 3..=target {
        let commits = net
            .node(1)
            .block_commit_algs_at(height)
            .await
            .expect("committed block");
        assert!(
            commits.len() >= 3,
            "block {height}: {} signatures",
            commits.len()
        );
        let (alg, len) = if height < HYBRID_FROM {
            (AlgId::MlDsa65, 3_309)
        } else {
            (AlgId::MlDsa65EcdsaP384, 3_405)
        };
        for (signer, sig_alg, sig_len) in &commits {
            assert_eq!(
                (*sig_alg, *sig_len),
                (alg, len),
                "block {height}, signer {}",
                hex::encode(signer)
            );
        }
    }
    let status = net.node(0).hybrid_status().await;
    assert_eq!(status["active"], true);
    assert_eq!(status["since_height"], HYBRID_FROM);
    assert_eq!(status["refusing_to_sign"], false);

    // A transfer signed with the composite key, under version 6.
    #[cfg(feature = "token_economics")]
    {
        let recipient = Address(validator_address(0));
        let before = net
            .node(0)
            .account_balance(&recipient)
            .await
            .context("balance")?;
        let transfer = sign(
            user_tx(
                MsgType::TokenTransfer,
                2,
                cbor(vec![
                    (1, Value::Bytes(recipient.0.to_vec())),
                    (2, Value::Integer(12_345u64.into())),
                ]),
                (AlgId::MlDsa65EcdsaP384, 2),
            ),
            &net.fork_digest,
            &USER_SEED,
        )?;
        net.node(3).inject_tx(transfer).await?;
        wait_until("the transfer signed with the composite key", || async {
            net.node(1)
                .account_balance(&recipient)
                .await
                .is_some_and(|balance| balance >= before + 12_345)
        })
        .await?;
    }

    // The offline evidence of the attestation verifies across the height:
    // the file carries the classical keys, and the tip block is finalized
    // by composite signatures.
    let evidence = net
        .node(0)
        .evidence(&attestation_id)
        .await
        .map_err(|e| anyhow::anyhow!("evidence: {e:?}"))?;
    assert!(evidence.state.block.header.height >= HYBRID_FROM);
    assert!(evidence.state.validators.classical_keys.is_some());
    assert!(
        !evidence.handoffs.is_empty(),
        "a registration of a classical key is a change of the set"
    );
    let report = viper_evidence::verify(&evidence, &Default::default())
        .map_err(|e| anyhow::anyhow!("the evidence must verify: {e}"))?;
    // Every check passes; without a genesis file a devnet is not a network
    // the verifier can identify, and the report says so.
    assert!(!report.verified);
    assert_eq!(report.state_block.rules_version, 6);
    // Without the classical keys the composite signatures cannot be
    // checked, and with ML-DSA keys alone the file proves nothing.
    let mut stripped = evidence.clone();
    stripped.state.validators.classical_keys = None;
    for handoff in &mut stripped.handoffs {
        handoff.validators.classical_keys = None;
    }
    assert!(viper_evidence::verify(&stripped, &Default::default()).is_err());

    // Light clients (SPEC-LIGHT-CLIENT-001): a validator hands out the
    // header of a recent block with the signatures of a quorum of the sync
    // committee, here the four validators, composite like the commits.
    let fork = *net.fork_digest.as_bytes();
    let (lc_height, lc_rules, lc_algs) =
        light_client_quorum(net.node(0), fork, HYBRID_FROM).await?;
    assert!(lc_rules >= 6, "block {lc_height} is under rules {lc_rules}");
    assert_eq!(lc_algs, vec![AlgId::MlDsa65EcdsaP384.as_u16(); 4]);

    // A validator stops and starts again after the height: the three
    // others go on, and when it is back it signs composite again.
    let stopped = 3;
    net.nodes[stopped]
        .take()
        .expect("running")
        .shutdown()
        .await?;
    let at_stop = net.node(0).snapshot().await.height;
    wait_all_at(&net.running(), at_stop + 3, Duration::from_secs(120)).await?;
    net.nodes[stopped] = Some(start_from_config_path(&net.config_paths[stopped]).await?);
    let back_at = net.node(0).snapshot().await.height;
    wait_until("the restarted validator to sign again", || async {
        let tip = net.node(0).snapshot().await.height;
        signed_in(net.node(0), back_at + 1..=tip, stopped).await
    })
    .await?;
    let status = net.node(stopped).hybrid_status().await;
    assert_eq!(status["local"][0]["can_sign"], true);
    assert_eq!(status["refusing_to_sign"], false);

    // A node that joins now replays from block 1 across both heights.
    let late = start_follower(&dir, "late-joiner", &net, 6).await?;
    if let Err(error) = late
        .wait_for_height(target, scaled(Duration::from_secs(120)))
        .await
    {
        anyhow::bail!(
            "{error}; its last sync error: {:?}",
            late.snapshot().await.last_sync_error
        );
    }
    for height in [1, CLASSICAL_KEYS_FROM, HYBRID_FROM, target] {
        assert_eq!(
            late.block_hash_at(height).await,
            net.node(0).block_hash_at(height).await,
            "block {height} on the node that joined late"
        );
    }
    assert_eq!(late.hybrid_status().await["since_height"], HYBRID_FROM);
    // This node follows over block sync alone, with no gossip: the
    // signatures never reach it and it has nothing to hand out.
    assert!(late.light_client_attestation(None).await.is_none());

    // The node without the schedule stopped before the first block of
    // rules it does not know, and says why.
    let snap = stale.snapshot().await;
    assert_eq!(snap.height, CLASSICAL_KEYS_FROM - 1);
    let reason = snap.last_sync_error.context("the stopped node says why")?;
    assert!(reason.contains("rules version"), "{reason}");

    late.shutdown().await?;
    stale.shutdown().await?;
    net.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_validator_without_a_classical_key_is_reported_and_takes_no_part() -> Result<()> {
    let dir = TempDir::new("one-unready");
    let net = start(&dir).await?;
    let unready = 3;

    wait_all_at(
        &net.running(),
        CLASSICAL_KEYS_FROM,
        Duration::from_secs(120),
    )
    .await?;
    for validator in 0..N {
        if validator != unready {
            register_classical_key(&net, net.node(0), validator).await?;
        }
    }

    // Before the height every node reports who is missing; the three that
    // are ready make a quorum.
    for node in net.running() {
        let status = wait_ready(node, 3).await?;
        assert_eq!(status["active"], false);
        assert_eq!(status["active_validators"], 4);
        assert_eq!(status["quorum"], 3);
        assert_eq!(status["quorum_ready"], true);
        let validators = status["validators"].as_array().expect("validators");
        for (i, v) in validators.iter().enumerate() {
            assert_eq!(v["operator"], hex::encode(validator_address(i)));
            assert_eq!(v["ready"], i != unready, "validator {i}");
            assert_eq!(v["classical_key_registered"], i != unready);
        }
    }
    let own = net.node(unready).hybrid_status().await;
    assert_eq!(own["local"][0]["can_sign"], false);
    assert!(own["local"][0]["reason"]
        .as_str()
        .is_some_and(|r| r.contains("register-classical-key")));
    assert_eq!(own["refusing_to_sign"], false, "not in force yet");
    assert!(net.node(0).snapshot().await.height < HYBRID_FROM - 1);
    // Under version 5 its ML-DSA signature still counts.
    let before = net.node(0).snapshot().await.height;
    wait_until("the unready validator to sign under version 5", || async {
        let tip = net.node(0).snapshot().await.height.min(HYBRID_FROM - 1);
        signed_in(net.node(0), before..=tip, unready).await
    })
    .await?;

    // From the height the three go on without it (its turns as proposer
    // cost a round each), and its own node says it cannot sign.
    let target = HYBRID_FROM + 6;
    wait_all_at(&net.running(), target, Duration::from_secs(300)).await?;
    assert_one_chain(&net.running()).await;
    assert!(
        !signed_in(net.node(0), HYBRID_FROM..=target, unready).await,
        "a block under rules version 6 carries a signature of a validator without a classical key"
    );
    for height in HYBRID_FROM..=target {
        assert_ne!(
            net.node(0).block_proposer_at(height).await.expect("block"),
            validator_address(unready).to_vec(),
            "block {height} was proposed by the validator that cannot sign"
        );
        for (_, alg, len) in net
            .node(0)
            .block_commit_algs_at(height)
            .await
            .expect("block")
        {
            assert_eq!((alg, len), (AlgId::MlDsa65EcdsaP384, 3_405));
        }
    }
    let own = net.node(unready).hybrid_status().await;
    assert_eq!(own["active"], true);
    assert_eq!(own["refusing_to_sign"], true);
    assert_eq!(net.node(0).hybrid_status().await["refusing_to_sign"], false);

    // An ML-DSA vote is not a vote any more: signed with the key of the
    // validator that did not register, or with the key of one that did.
    for validator in [unready, 1] {
        let tip = net.node(0).snapshot().await.height;
        for step in [
            pqc_consensus::VoteStep::Prevote,
            pqc_consensus::VoteStep::Precommit,
        ] {
            let vote = pqcd::p2p::build_signed_vote(
                &net.fork_digest,
                AlgId::MlDsa65,
                &validator_seed(validator),
                validator_address(validator),
                tip + 1,
                0,
                step,
                [0x77; 32],
            )
            .map_err(|e| anyhow::anyhow!("vote: {e}"))?;
            assert!(
                !net.node(0).receive_vote(vote).await,
                "an ML-DSA vote of validator {validator} was accepted under rules version 6"
            );
        }
    }

    // It registers late, under version 6, and signs again.
    register_classical_key(&net, net.node(0), unready).await?;
    wait_ready(net.node(unready), 4).await?;
    let registered_at = net.node(0).snapshot().await.height;
    wait_until("the late validator to sign composite", || async {
        let tip = net.node(0).snapshot().await.height;
        signed_in(net.node(0), registered_at + 1..=tip, unready).await
    })
    .await?;
    assert_eq!(
        net.node(unready).hybrid_status().await["refusing_to_sign"],
        false
    );
    assert_one_chain(&net.running()).await;
    net.shutdown().await
}
