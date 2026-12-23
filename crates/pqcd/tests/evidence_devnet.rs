// SPDX-License-Identifier: BUSL-1.1
//! Offline evidence on a network shaped like the live one: independent
//! validators that each hold only their own key, rules version 4 (two voting
//! phases with rounds, validators admitted at heights that are multiples of
//! 60), and a validator that joins after genesis.
//!
//! Three genesis validators and a fourth node run over libp2p on loopback.
//! The fourth registers as a validator and becomes active at block 60. After
//! that an account makes a long-term attestation (`attestation_create_lt`:
//! ML-DSA-65 on the envelope, SLH-DSA-SHAKE-192s as co-signature) of the root
//! of a document batch. The evidence is fetched over HTTP and checked with
//! `viper_evidence::verify`, which knows nothing of the node: the block of
//! the attestation is judged against the set of four, reached from the three
//! of genesis through one handoff.
//!
//! Then the same real file is damaged, one section at a time, and each
//! damage must fail at the check that guards that section. Last, the index
//! of a stopped node is deleted and rebuilt from its stored blocks.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use pqc_crypto::{derive_address, ml_dsa_public_key_from_seed, ml_dsa_sign_with_seed, sign, AlgId};
use pqc_state::encode_register_payload;
use pqc_tx::{codec::encode_tx, compute_tx_hash, preimage::build_preimage, validate::FeeParams};
use pqc_types::{
    account::Address,
    attestation::{AttestationId, FingerprintAlg},
    attestation_lt::AttestationCreateLtPayload,
    batch::{batch_leaf, batch_schema_id, BatchTree},
    keyset::allowed_tx,
    transaction::{MsgType, Transaction},
    validator::{
        ValidatorRegisterPayload, VALIDATOR_ACTIVATION_PERIOD_BLOCKS, VALIDATOR_MIN_SELF_BOND,
    },
    ForkDigest,
};
use pqcd::{
    devnet::{start_from_config_path, DevnetNodeHandle},
    node::{
        DevnetConfig, GenesisAccountConfig, GenesisKeyConfig, GenesisKeyStatus, Libp2pConfig,
        NodeConfig, NodeRole, ScheduledUpgrade, ValidatorConfig,
    },
};
use tokio::time::{self, Duration, Instant};
use viper_evidence::{
    parse_evidence, verify, AttestationStatusName, BatchAnchor, BatchDocument, BatchPathStep,
    BatchProofFile, Check, DocumentCheck, Evidence, GenesisFile, ValidatorStatusName,
    VerifyOptions, BATCH_PROOF_FORMAT, BATCH_TREE_HASH,
};

#[path = "common/ports.rs"]
mod ports;
use ports::reserve_local_addr;

const ANCHOR_PREV_HASH: [u8; 32] = [0x11; 32];
/// A chain id no build knows: the verifier reports the network as unknown.
const CHAIN_ID: &[u8] = b"viper-evidence-devnet";

/// Account that operates the fourth validator.
const OPERATOR_SEED: [u8; 32] = [0xB1; 32];
/// Consensus key of the fourth validator.
const JOINER_CONSENSUS_SEED: [u8; 32] = [0xE4; 32];
/// Account that attests: ML-DSA-65 key (version 1) and SLH-DSA key (version 2).
const ATTESTER_ML_SEED: [u8; 32] = [0xC1; 32];
const ATTESTER_SLH_SEED: [u8; 32] = [0xC2; 32];

const GENESIS_VALIDATORS: usize = 3;
const JOINER: usize = 3;
const NODES: usize = 4;

/// The documents of the batch; the proof is for the second.
const DOCUMENTS: [(&str, &[u8]); 3] = [
    ("contract.pdf", b"the contract, as signed"),
    ("annex-a.pdf", b"annex A: the price list"),
    ("annex-b.pdf", b"annex B: the delivery plan"),
];
const PROVEN_DOCUMENT: usize = 1;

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
            "pqcd-evidence-devnet-{label}-{}-{unique}",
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

/// The genesis validator rows; the seed only on the row of `own`.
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

fn attester_slh_keys() -> (Vec<u8>, Vec<u8>) {
    sign::slh_dsa_shake_192s_keypair_from_seed(&ATTESTER_SLH_SEED).expect("slh-dsa keypair")
}

fn genesis_key(alg: AlgId, pk: &[u8], key_version: u32, allowed: u32) -> GenesisKeyConfig {
    GenesisKeyConfig {
        alg_id: alg.as_u16(),
        pk_hex: hex::encode(pk),
        key_version,
        valid_from_height: 0,
        status: GenesisKeyStatus::Active,
        allowed_tx_types: allowed,
    }
}

fn genesis_accounts() -> Vec<GenesisAccountConfig> {
    let (slh_pk, _) = attester_slh_keys();
    vec![
        GenesisAccountConfig {
            address_hex: hex::encode(address_of(&OPERATOR_SEED).0),
            balance: VALIDATOR_MIN_SELF_BOND * 2,
            nonce: 0,
            keys: vec![genesis_key(
                AlgId::MlDsa65,
                &ml_pk(&OPERATOR_SEED),
                1,
                allowed_tx::ALL,
            )],
        },
        GenesisAccountConfig {
            address_hex: hex::encode(address_of(&ATTESTER_ML_SEED).0),
            balance: 1_000_000_000,
            nonce: 0,
            keys: vec![
                genesis_key(
                    AlgId::MlDsa65,
                    &ml_pk(&ATTESTER_ML_SEED),
                    1,
                    allowed_tx::ALL,
                ),
                genesis_key(AlgId::SlhDsaShake192s, &slh_pk, 2, allowed_tx::ATTESTATION),
            ],
        },
    ]
}

/// The rules of the live network, from the first blocks on.
fn upgrades() -> Vec<ScheduledUpgrade> {
    vec![
        ScheduledUpgrade {
            rules_version: 2,
            activation_height: 2,
        },
        ScheduledUpgrade {
            rules_version: 3,
            activation_height: 3,
        },
        ScheduledUpgrade {
            rules_version: 4,
            activation_height: 4,
        },
    ]
}

fn write_config(path: &Path, config: &NodeConfig) {
    fs::write(path, serde_json::to_vec_pretty(config).unwrap()).unwrap();
}

/// A transaction of the account of `seed`, signed (ML-DSA-65, key version
/// 1) and encoded.
fn signed_tx(
    seed: &[u8; 32],
    msg_type: MsgType,
    nonce: u64,
    fee: u64,
    gas_limit: u64,
    payload: Vec<u8>,
) -> Vec<u8> {
    let mut tx = Transaction {
        tx_version: 1,
        chain_id: CHAIN_ID.to_vec(),
        msg_type,
        sender: address_of(seed),
        nonce,
        fee,
        fee_tip: 0,
        gas_limit,
        payload,
        sig_alg_id: AlgId::MlDsa65,
        sig_key_version: 1,
        signature: vec![],
    };
    let preimage = build_preimage(&fork_digest(), &tx).expect("preimage");
    tx.signature = ml_dsa_sign_with_seed(AlgId::MlDsa65, seed, &preimage).expect("signature");
    encode_tx(&tx).expect("encode")
}

fn validator_register_tx() -> Vec<u8> {
    let payload = ValidatorRegisterPayload {
        node_id: node_id(JOINER),
        consensus_alg_id: AlgId::MlDsa65.as_u16(),
        consensus_pk: ml_pk(&JOINER_CONSENSUS_SEED),
        self_bond: VALIDATOR_MIN_SELF_BOND,
        peer_id: vec![],
    };
    signed_tx(
        &OPERATOR_SEED,
        MsgType::ValidatorRegister,
        0,
        20_000,
        1_000_000,
        encode_register_payload(&payload),
    )
}

fn document_fingerprint(i: usize) -> Vec<u8> {
    pqc_crypto::hash::sha3_384(&[DOCUMENTS[i].1]).to_vec()
}

fn batch_tree() -> BatchTree {
    BatchTree::build(
        (0..DOCUMENTS.len())
            .map(|i| batch_leaf(FingerprintAlg::Sha3_384, &document_fingerprint(i)).expect("leaf"))
            .collect(),
    )
    .expect("batch tree")
}

/// The long-term attestation of the batch root: co-signed with the SLH-DSA
/// key of the attester, enveloped with its ML-DSA key.
fn attestation_lt_tx(nonce: u64) -> (Vec<u8>, AttestationId) {
    attestation_lt_tx_of(nonce, batch_tree().root().to_vec(), batch_schema_id())
}

/// A folder with a file of more than one chunk, to anchor by its imprint
/// (`specs/imprint.md`).
fn write_object(root: &Path) {
    fs::create_dir_all(root.join("model")).expect("object folder");
    fs::write(root.join("card.md"), b"a model card").expect("card");
    let weights: Vec<u8> = (0..(pqc_types::imprint::CHUNK_SIZE + 33))
        .map(|i| (i % 239) as u8)
        .collect();
    fs::write(root.join("model/weights.bin"), weights).expect("weights");
}

/// A long-term attestation of `fingerprint` under `schema_id`.
fn attestation_lt_tx_of(
    nonce: u64,
    fingerprint: Vec<u8>,
    schema_id: [u8; 32],
) -> (Vec<u8>, AttestationId) {
    let (_, slh_sk) = attester_slh_keys();
    let sender = address_of(&ATTESTER_ML_SEED);
    let mut payload = AttestationCreateLtPayload {
        subject: sender.0,
        attestation_type: 0x0002,
        fingerprint_alg: FingerprintAlg::Sha3_384,
        fingerprint,
        schema_id,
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
        &payload.cosig_preimage(&fork_digest(), &sender, nonce),
    )
    .expect("co-signature");
    let raw = signed_tx(
        &ATTESTER_ML_SEED,
        MsgType::AttestationCreateLt,
        nonce,
        50_000_000,
        1_000_000,
        payload.encode(),
    );
    let id = AttestationId(compute_tx_hash(&raw));
    (raw, id)
}

/// The proof file of one document of the batch, as `pqcd batch` writes it.
fn batch_proof(attestation_id: &AttestationId) -> BatchProofFile {
    let tree = batch_tree();
    BatchProofFile {
        format: BATCH_PROOF_FORMAT.into(),
        tree_hash: BATCH_TREE_HASH.into(),
        root: hex::encode(tree.root()),
        schema_id: hex::encode(batch_schema_id()),
        anchor: Some(BatchAnchor {
            chain_id: String::from_utf8_lossy(CHAIN_ID).into_owned(),
            attestation_id: hex::encode(attestation_id.0),
        }),
        count: DOCUMENTS.len(),
        document: BatchDocument {
            index: PROVEN_DOCUMENT,
            name: DOCUMENTS[PROVEN_DOCUMENT].0.into(),
            fingerprint_alg: "sha3-384".into(),
            fingerprint: hex::encode(document_fingerprint(PROVEN_DOCUMENT)),
        },
        path: tree
            .proof(PROVEN_DOCUMENT)
            .expect("proof")
            .iter()
            .map(|step| BatchPathStep {
                side: step.side.name().into(),
                hash: hex::encode(step.sibling),
            })
            .collect(),
    }
}

/// The genesis file of the test network, as `--genesis` reads it.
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

/// Four nodes meshed over libp2p: three genesis validators, each with its
/// own seed only, and the joiner, whose seed is in a keystore file. The
/// first node serves the HTTP API. Returns the nodes and their config files.
async fn start_network(dir: &TempDir) -> Result<(Vec<DevnetNodeHandle>, Vec<PathBuf>)> {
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
    let mut config_paths = Vec::with_capacity(NODES);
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
            rate_limit: Default::default(),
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
        write_config(&path, &config);
        handles.push(start_from_config_path(&path).await?);
        config_paths.push(path);
        // The listener of a node is up before the next one dials it.
        time::sleep(Duration::from_millis(300)).await;
    }
    Ok((handles, config_paths))
}

fn flip(bytes: &mut viper_evidence::HexBytes) {
    let last = bytes.0.len() - 1;
    bytes.0[last] ^= 0x01;
}

fn flip_hex(text: &mut String) {
    let last = text.pop().expect("hex");
    text.push(if last == '0' { '1' } else { '0' });
}

fn flip_first_sibling(witness: &mut viper_evidence::StateWitness) {
    flip(
        witness
            .left
            .first_mut()
            .or(witness.right.first_mut())
            .expect("a witness of a tree with more than one leaf has a sibling"),
    );
}

type Tamper = fn(&mut Evidence);

/// One damaged section each, and the checks allowed to catch it.
fn tamper_cases() -> Vec<(&'static str, Tamper, &'static [Check])> {
    vec![
        // The anchor: a changed genesis moves the fork digest every vote is
        // bound to, so the first signature looked at no longer verifies.
        (
            "network anchor: genesis validator key",
            |e| flip(&mut e.network.genesis_validators[0].consensus_pk),
            &[Check::HandoffsQuorum],
        ),
        (
            "network anchor: genesis validator address",
            |e| flip(&mut e.network.genesis_validators[1].address),
            &[Check::HandoffsQuorum],
        ),
        (
            "network anchor: fork version",
            |e| e.network.fork_version += 1,
            &[Check::HandoffsQuorum],
        ),
        (
            "network anchor: rules schedule moved",
            |e| e.network.rules_schedule[2].activation_height += 1_000_000,
            &[Check::HandoffsHeader],
        ),
        // The handoff.
        (
            "handoff: commit signature",
            |e| flip(&mut e.handoffs[0].block.commit_signatures[0].signature),
            &[Check::HandoffsQuorum],
        ),
        (
            "handoff: header state root",
            |e| flip(&mut e.handoffs[0].block.header.state_root),
            &[Check::HandoffsQuorum],
        ),
        (
            "handoff: validator record, consensus key",
            |e| {
                let last = e.handoffs[0].validators.records.len() - 1;
                flip(&mut e.handoffs[0].validators.records[last].consensus_pk);
            },
            &[Check::HandoffsRecords],
        ),
        (
            "handoff: validator record, status",
            |e| e.handoffs[0].validators.records[0].status = ValidatorStatusName::Jailed,
            &[Check::HandoffsRecords],
        ),
        (
            "handoff: witness sibling",
            |e| flip_first_sibling(&mut e.handoffs[0].validators.witness),
            &[Check::HandoffsWitness],
        ),
        // Without the handoff the blocks after it are judged against the
        // genesis set: a vote of the joiner is then from a stranger, and if
        // none is there the set proven at the state block gives it away.
        (
            "handoff: left out",
            |e| e.handoffs.clear(),
            &[
                Check::InclusionQuorum,
                Check::StateQuorum,
                Check::StateValidatorSet,
            ],
        ),
        // The block of the transaction.
        (
            "inclusion: header prev hash",
            |e| flip(&mut e.inclusion.block.header.prev_hash),
            &[Check::InclusionQuorum],
        ),
        (
            "inclusion: header timestamp",
            |e| e.inclusion.block.header.timestamp += 1,
            &[Check::InclusionQuorum],
        ),
        (
            "inclusion: commit signature",
            |e| flip(&mut e.inclusion.block.commit_signatures[0].signature),
            &[Check::InclusionQuorum],
        ),
        (
            "inclusion: commit round",
            |e| e.inclusion.block.commit_signatures[0].round += 1,
            &[Check::InclusionQuorum],
        ),
        (
            "inclusion: transaction bytes",
            |e| flip(&mut e.inclusion.tx_bytes),
            &[Check::InclusionTxHash],
        ),
        // The state block.
        (
            "state: header state root",
            |e| flip(&mut e.state.block.header.state_root),
            &[Check::StateQuorum],
        ),
        (
            "state: header proposer",
            |e| flip(&mut e.state.block.header.proposer),
            &[Check::StateQuorum],
        ),
        (
            "state: account leaf, balance",
            |e| e.state.account.record.balance += 1,
            &[Check::StateAccountLeaf],
        ),
        (
            "state: account leaf, co-signing key",
            |e| flip(&mut e.state.account.record.keys[1].public_key),
            &[Check::StateAccountLeaf],
        ),
        (
            "state: account witness sibling",
            |e| flip_first_sibling(&mut e.state.account.witness),
            &[Check::StateAccountWitness],
        ),
        (
            "state: attestation leaf, status",
            |e| e.state.attestation.record.status = AttestationStatusName::Revoked,
            &[Check::StateAttestationLeaf],
        ),
        (
            "state: attestation leaf, fingerprint",
            |e| {
                flip(
                    &mut e
                        .state
                        .attestation
                        .record
                        .long_term
                        .as_mut()
                        .expect("long-term record")
                        .fingerprint,
                );
            },
            &[Check::StateAttestationLeaf],
        ),
        (
            "state: attestation witness sibling",
            |e| flip_first_sibling(&mut e.state.attestation.witness),
            &[Check::StateAttestationWitness],
        ),
        (
            "state: validators witness sibling",
            |e| flip_first_sibling(&mut e.state.validators.witness),
            &[Check::StateValidatorsWitness],
        ),
        (
            "state: validator record",
            |e| e.state.validators.records[0].registered_height += 1,
            &[Check::StateValidatorsRecords],
        ),
        // The batch proof.
        (
            "batch proof: path",
            |e| flip_hex(&mut e.batch_proof.as_mut().expect("proof").path[0].hash),
            &[Check::BatchProof],
        ),
        (
            "batch proof: root",
            |e| flip_hex(&mut e.batch_proof.as_mut().expect("proof").root),
            &[Check::BatchProof],
        ),
        (
            "batch proof: document fingerprint",
            |e| {
                flip_hex(&mut e.batch_proof.as_mut().expect("proof").document.fingerprint);
            },
            &[Check::BatchProof],
        ),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evidence_of_a_long_term_attestation_made_after_a_validator_joined() -> Result<()> {
    let dir = TempDir::new("join");
    let started = Instant::now();
    let (nodes, config_paths) = start_network(&dir).await?;
    let operator = address_of(&OPERATOR_SEED);
    // SLH-DSA signing is slow in a debug build: the attestation is signed
    // while the chain runs up to the join (its nonce and the fork digest are
    // known from the start) and sent after it.
    let attestation = tokio::task::spawn_blocking(|| attestation_lt_tx(0));
    // A second attestation anchors a folder by its imprint.
    let object_path = dir.path().join("object");
    write_object(&object_path);
    let (object_kind, object_imprint) =
        viper_evidence::object::imprint_of_path(&object_path).map_err(|e| anyhow::anyhow!(e))?;
    let object_attestation = tokio::task::spawn_blocking(move || {
        attestation_lt_tx_of(1, object_imprint.to_vec(), object_kind.schema_id())
    });

    // ── The network runs under rules version 4 with its three validators ────
    wait_until(
        "the four nodes past the last upgrade",
        Duration::from_secs(60),
        || async { min_height(&nodes).await >= 6 },
    )
    .await?;
    assert_eq!(nodes[0].block_header_version_at(5).await, Some(4));
    assert_eq!(nodes[0].active_validator_addresses().await.len(), 3);

    // ── The fourth registers: a candidate until the next multiple of 60 ─────
    nodes[JOINER].inject_tx(validator_register_tx()).await?;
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
    eprintln!("joined by block {joined_by} after {:?}", started.elapsed());
    assert!(
        joined_by >= VALIDATOR_ACTIVATION_PERIOD_BLOCKS,
        "under rules version 4 nobody becomes active before block \
         {VALIDATOR_ACTIVATION_PERIOD_BLOCKS}: active at {joined_by}"
    );

    // ── After the change: the attestation of the batch root ─────────────────
    wait_until(
        "a block decided by the set of four",
        Duration::from_secs(60),
        || async { min_height(&nodes).await > joined_by },
    )
    .await?;
    let (attestation_raw, attestation_id) = attestation.await?;
    nodes[1].inject_tx(attestation_raw).await?;
    wait_until(
        "the attestation on every node",
        Duration::from_secs(60),
        || async {
            for node in &nodes {
                if !node.attestation_exists(&attestation_id).await {
                    return false;
                }
            }
            true
        },
    )
    .await?;
    let (object_raw, object_id) = object_attestation.await?;
    nodes[2].inject_tx(object_raw).await?;
    wait_until(
        "the attestation of the object on every node",
        Duration::from_secs(60),
        || async {
            for node in &nodes {
                if !node.attestation_exists(&object_id).await {
                    return false;
                }
            }
            true
        },
    )
    .await?;
    let attested_by = min_height(&nodes).await;
    wait_until(
        "a block after the attestation",
        Duration::from_secs(60),
        || async { min_height(&nodes).await > attested_by },
    )
    .await?;

    // ── Fetch over HTTP ─────────────────────────────────────────────────────
    let api = format!(
        "http://{}",
        nodes[0].api_addr.expect("api of the first node")
    );
    let id_hex = hex::encode(attestation_id.0);
    let client = reqwest::Client::new();
    let url = format!("{api}/v1/evidence/{id_hex}");
    let fetch_deadline = Instant::now() + scaled(Duration::from_secs(20));
    let body = loop {
        let resp = client.get(&url).send().await?;
        let status = resp.status();
        if status == reqwest::StatusCode::OK {
            break resp.bytes().await?;
        }
        // 503 while the index is one block behind the tip: ask again.
        assert_eq!(
            status,
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            resp.text().await?
        );
        assert!(
            Instant::now() < fetch_deadline,
            "evidence stays unavailable"
        );
        time::sleep(Duration::from_millis(100)).await;
    };
    eprintln!("evidence fetched after {:?}", started.elapsed());
    let served = parse_evidence(&body).map_err(|e| anyhow::anyhow!("{e}"))?;
    assert!(served.batch_proof.is_none(), "the node knows no batch");

    // ── What the file holds ─────────────────────────────────────────────────
    assert!(
        !served.handoffs.is_empty(),
        "the join is a validator-set change"
    );
    let join = &served.handoffs[0];
    let join_height = join.block.header.height;
    assert_eq!(
        join_height % VALIDATOR_ACTIVATION_PERIOD_BLOCKS,
        0,
        "candidates become active at multiples of {VALIDATOR_ACTIVATION_PERIOD_BLOCKS}"
    );
    assert_eq!(join.block.header.header_version, 4);
    assert_eq!(join.validators.records.len(), NODES);
    let joiner_record = join
        .validators
        .records
        .iter()
        .find(|r| r.operator.as_slice() == operator.0.as_slice())
        .expect("the joiner among the records of the handoff");
    assert_eq!(joiner_record.status, ValidatorStatusName::Active);
    assert_eq!(joiner_record.node_id, node_id(JOINER));
    assert!(joiner_record.registered_height < join_height);
    assert_eq!(served.network.genesis_validators.len(), GENESIS_VALIDATORS);
    assert_eq!(served.network.rules_schedule.len(), 3);
    assert!(served.inclusion.block.header.height > join_height);
    assert!(served.state.block.header.height > served.inclusion.block.header.height);
    assert_eq!(served.state.account.record.keys.len(), 2);

    // ── Verify offline: the file, the batch proof, a local document ─────────
    let mut evidence = served.clone();
    evidence.batch_proof = Some(batch_proof(&attestation_id));
    let document_path = dir.path().join(DOCUMENTS[PROVEN_DOCUMENT].0);
    fs::write(&document_path, DOCUMENTS[PROVEN_DOCUMENT].1)?;
    let genesis_path = dir.path().join("genesis.json");
    write_genesis_file(&genesis_path);
    let options = VerifyOptions {
        genesis: Some(GenesisFile::from_path(&genesis_path).map_err(|e| anyhow::anyhow!(e))?),
        document: Some(DocumentCheck::File(document_path.clone())),
        ..VerifyOptions::default()
    };
    let report =
        verify(&evidence, &options).map_err(|e| anyhow::anyhow!("evidence not verified: {e}"))?;
    assert!(report.verified);
    assert_eq!(report.attestation.kind, "attestation_create_lt");
    assert_eq!(report.attestation.status, "active");
    assert_eq!(
        report.attestation.attester,
        hex::encode(address_of(&ATTESTER_ML_SEED).0)
    );
    assert_eq!(
        report.attestation.fingerprint.as_deref(),
        Some(hex::encode(batch_tree().root()).as_str())
    );
    assert_eq!(report.validator_set_changes[0], join_height);
    assert!(report.network.genesis_file_sha256.is_some());

    // The block of the attestation is judged against the set after the join.
    assert_eq!(report.block.rules_version, 4);
    assert_eq!(report.block.timestamp_unit, "ns");
    assert_eq!(report.block.validator_set_size, NODES);
    assert_eq!(report.block.quorum, 3);
    assert!(report.block.signed_by.len() >= 3);
    let mut post_join_set: Vec<String> = (0..GENESIS_VALIDATORS)
        .map(|i| hex::encode(genesis_validator_address(i)))
        .collect();
    post_join_set.push(hex::encode(operator.0));
    for signer in &report.block.signed_by {
        assert!(
            post_join_set.contains(&signer.address),
            "signer {} is not of the set of four",
            signer.address
        );
    }
    assert_eq!(report.state_block.validator_set_size, NODES);

    // The joiner does vote: between the join and the state block at least
    // one block carries its precommit, verified by the offline verifier
    // when that block is the one of the attestation or the state block, and
    // read from the chain store otherwise.
    let mut joiner_signed = Vec::new();
    for height in join_height + 1..=served.state.block.header.height {
        let commits = nodes[0]
            .block_commit_rounds_at(height)
            .await
            .expect("committed block");
        if commits.iter().any(|(who, _)| who == &operator.0.to_vec()) {
            joiner_signed.push(height);
        }
    }
    assert!(
        !joiner_signed.is_empty(),
        "no block after {join_height} carries a precommit of the joiner"
    );

    // Both signatures of the attestation, with keys from the proven account.
    assert_eq!(report.keys.len(), 2);
    assert_eq!(report.keys[0].role, "envelope");
    assert_eq!(report.keys[0].algorithm, "ML-DSA-65");
    assert_eq!(report.keys[1].role, "cosignature");
    assert_eq!(report.keys[1].algorithm, "SLH-DSA-SHAKE-192s");

    // The batch and the document.
    let batch = report.batch.as_ref().expect("batch report");
    assert_eq!(batch.document_name, DOCUMENTS[PROVEN_DOCUMENT].0);
    assert_eq!(batch.count, DOCUMENTS.len());
    assert!(report.document_matched);
    let skipped: Vec<&str> = report
        .checks
        .iter()
        .filter(|c| c.status == viper_evidence::CheckStatus::Skipped)
        .map(|c| c.check)
        .collect();
    assert_eq!(
        skipped,
        [
            "network.known",
            "object.proof",
            "object.anchored",
            "anchors.window",
            "anchors.ots",
            "anchors.bitcoin_header",
            "anchors.tsa",
            "anchors.tsa_trust"
        ],
        "every check ran but the compiled-in network and, on nodes that do not anchor, the \
         external anchors"
    );
    assert!(report.anchors.is_none());

    // Another document of the batch is not the one the proof is for.
    let other_document = dir.path().join(DOCUMENTS[0].0);
    fs::write(&other_document, DOCUMENTS[0].1)?;
    let error = verify(
        &evidence,
        &VerifyOptions {
            genesis: None,
            document: Some(DocumentCheck::File(other_document)),
            ..VerifyOptions::default()
        },
    )
    .expect_err("a different document");
    assert_eq!(error.check, Check::DocumentFingerprint);

    // ── The same file, damaged one section at a time ────────────────────────
    let plain = VerifyOptions::default();
    let mut wrong = Vec::new();
    for (name, tamper, expected) in tamper_cases() {
        let mut damaged = evidence.clone();
        tamper(&mut damaged);
        assert_ne!(damaged, evidence, "{name}: the tamper changed nothing");
        match verify(&damaged, &plain) {
            Ok(_) => wrong.push(format!("{name}: verified")),
            Err(error) if expected.contains(&error.check) => {
                assert!(error.to_string().contains(error.check.name()), "{name}");
            }
            Err(error) => wrong.push(format!("{name}: {error}")),
        }
    }
    assert!(
        wrong.is_empty(),
        "damage not caught where expected:\n{}",
        wrong.join("\n")
    );

    // A flipped byte of the file as it travels (not of a parsed field): the
    // hex of the transaction, in the JSON text.
    let text = String::from_utf8(body.to_vec())?;
    let tx_hex = served.inclusion.tx_bytes.to_hex();
    let at = text.find(&tx_hex).expect("tx bytes in the file") + 40;
    let mut bytes = text.into_bytes();
    bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
    let damaged = parse_evidence(&bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
    let error = verify(&damaged, &plain).expect_err("a damaged file");
    assert_eq!(error.check, Check::InclusionTxHash);

    eprintln!("verified and damaged after {:?}", started.elapsed());

    // ── The command line: fetch with the proof, verify with no node ─────────
    let proof_path = dir.path().join("proof.json");
    fs::write(
        &proof_path,
        serde_json::to_vec_pretty(&batch_proof(&attestation_id))?,
    )?;
    let evidence_path = dir.path().join("evidence.json");
    let fetched = pqcd(vec![
        "evidence".into(),
        "fetch".into(),
        "--node".into(),
        api.clone(),
        "--batch-proof".into(),
        path_arg(&proof_path),
        "--out".into(),
        path_arg(&evidence_path),
    ])
    .await;
    assert!(fetched.success, "fetch failed: {}", fetched.stderr);

    // ── The object: one file of the folder, then one chunk of that file ─────
    let object_id_hex = hex::encode(object_id.0);
    let file_proof = dir.path().join("file-proof.json");
    let chunk_proof = dir.path().join("chunk-proof.json");
    let chunk_path = dir.path().join("chunk-1");
    for args in [
        vec!["--out".to_string(), path_arg(&file_proof)],
        vec![
            "--chunk".to_string(),
            "1".to_string(),
            "--chunk-out".to_string(),
            path_arg(&chunk_path),
            "--out".to_string(),
            path_arg(&chunk_proof),
        ],
    ] {
        let mut command = vec![
            "imprint".to_string(),
            "prove".to_string(),
            path_arg(&object_path),
            "--part".to_string(),
            "model/weights.bin".to_string(),
        ];
        command.extend(args);
        let proved = pqcd(command).await;
        assert!(proved.success, "imprint prove failed: {}", proved.stderr);
    }
    assert_eq!(fs::read(&chunk_path)?.len(), 33);
    let whole_evidence = dir.path().join("object-evidence.json");
    let file_evidence = dir.path().join("file-evidence.json");
    let chunk_evidence = dir.path().join("chunk-evidence.json");
    for (proof, out) in [
        (None, &whole_evidence),
        (Some(&file_proof), &file_evidence),
        (Some(&chunk_proof), &chunk_evidence),
    ] {
        let mut command = vec![
            "evidence".to_string(),
            "fetch".to_string(),
            "--node".to_string(),
            api.clone(),
            "--attestation".to_string(),
            object_id_hex.clone(),
            "--out".to_string(),
            path_arg(out),
        ];
        if let Some(proof) = proof {
            command.extend(["--object-proof".to_string(), path_arg(proof)]);
        }
        let fetched = pqcd(command).await;
        assert!(
            fetched.success,
            "fetch of the object failed: {}",
            fetched.stderr
        );
    }
    // The proof of a file of this folder does not go into the evidence of
    // the batch: that attestation anchors another root.
    let refused = pqcd(vec![
        "evidence".into(),
        "fetch".into(),
        "--node".into(),
        api.clone(),
        "--attestation".into(),
        hex::encode(attestation_id.0),
        "--object-proof".into(),
        path_arg(&file_proof),
        "--out".into(),
        path_arg(&dir.path().join("never.json")),
    ])
    .await;
    assert!(!refused.success);
    assert!(
        refused.stderr.contains("does not anchor the object"),
        "{}",
        refused.stderr
    );
    assert!(!dir.path().join("never.json").exists());

    // ── Reindex: the index of a stopped node, rebuilt from its blocks ───────
    let coverage = nodes[0].evidence_index_coverage().await;
    assert!(coverage.contiguous_from_genesis, "{coverage:?}");
    let handoffs_indexed = coverage.handoffs;
    for node in nodes {
        node.shutdown().await?;
    }

    let verified = pqcd(vec![
        "evidence".into(),
        "verify".into(),
        path_arg(&evidence_path),
        "--file".into(),
        path_arg(&document_path),
        "--genesis".into(),
        path_arg(&genesis_path),
        "--json".into(),
    ])
    .await;
    assert!(verified.success, "verify failed: {}", verified.stderr);
    let json: serde_json::Value = serde_json::from_str(&verified.stdout)?;
    assert_eq!(json["verified"], true);
    assert_eq!(json["document_matched"], true);
    assert_eq!(json["block"]["validator_set_size"], NODES);

    // The object, with no node: the folder whole, one file, one chunk; and
    // each refused against the wrong thing.
    let weights_path = object_path.join("model/weights.bin");
    let card_path = object_path.join("card.md");
    for (evidence, given, matches) in [
        (&whole_evidence, &object_path, true),
        (&whole_evidence, &weights_path, false),
        (&file_evidence, &weights_path, true),
        (&file_evidence, &card_path, false),
        (&chunk_evidence, &chunk_path, true),
        (&chunk_evidence, &card_path, false),
    ] {
        let verified = pqcd(vec![
            "evidence".into(),
            "verify".into(),
            path_arg(evidence),
            "--file".into(),
            path_arg(given),
            "--genesis".into(),
            path_arg(&genesis_path),
            "--json".into(),
        ])
        .await;
        assert_eq!(
            verified.success,
            matches,
            "{} against {}: {} {}",
            evidence.display(),
            given.display(),
            verified.stdout,
            verified.stderr
        );
        if matches {
            let json: serde_json::Value = serde_json::from_str(&verified.stdout)?;
            assert_eq!(json["verified"], true);
            assert_eq!(json["document_matched"], true);
            assert_eq!(json["object"]["kind"], "tree");
            assert_eq!(json["object"]["imprint"], hex::encode(object_imprint));
        }
    }
    let json: serde_json::Value = serde_json::from_str(&fs::read_to_string(&chunk_evidence)?)?;
    assert_eq!(
        json["object_proof"]["anchor"]["attestation_id"],
        object_id_hex
    );

    let index_dir = dir.path().join(node_id(0)).join("evidence-index");
    assert!(index_dir.join("meta.json").exists());
    fs::remove_dir_all(&index_dir)?;
    let config_path = config_paths[0].clone();
    let rebuilt = tokio::task::spawn_blocking(move || {
        pqcd::evidence::reindex_from_config_path(&config_path, |_| {})
    })
    .await??;
    assert_eq!(rebuilt.validator_set_changes.len(), handoffs_indexed);
    assert_eq!(rebuilt.validator_set_changes[0], join_height);
    assert!(rebuilt.height >= served.state.block.header.height);
    assert!(index_dir.join("meta.json").exists());

    // The node starts on the rebuilt index (alone: it decides no block) and
    // hands out evidence with the same handoffs, which verifies.
    let node = start_from_config_path(&config_paths[0]).await?;
    let coverage = node.evidence_index_coverage().await;
    assert!(coverage.contiguous_from_genesis, "{coverage:?}");
    assert_eq!(coverage.last_height, rebuilt.height);
    let mut after_reindex = node
        .evidence(&attestation_id)
        .await
        .map_err(|e| anyhow::anyhow!("no evidence after reindex: {e}"))?;
    assert_eq!(
        after_reindex.handoffs[..served.handoffs.len()],
        served.handoffs[..]
    );
    assert_eq!(after_reindex.inclusion, served.inclusion);
    after_reindex.batch_proof = Some(batch_proof(&attestation_id));
    let report = verify(&after_reindex, &options)
        .map_err(|e| anyhow::anyhow!("evidence after reindex not verified: {e}"))?;
    assert_eq!(report.validator_set_changes[0], join_height);
    assert!(report.document_matched);
    node.shutdown().await?;
    Ok(())
}
