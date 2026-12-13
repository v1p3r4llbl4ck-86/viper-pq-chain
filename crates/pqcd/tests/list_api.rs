// SPDX-License-Identifier: BUSL-1.1
//! The list endpoints of the read API (ADR-085) on an in-process node with
//! real signatures: `GET /v1/txs`, `GET /v1/attestations`,
//! `GET /v1/anchors/{id}`, `GET /v1/governance/parameters`; the list index
//! across restarts, its rebuild, and what a node that hides token state
//! does not hand out.

use std::{
    env, fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use ciborium::value::Value;
use pqc_crypto::{derive_address, ml_dsa_public_key_from_seed, ml_dsa_sign_with_seed, AlgId};
use pqc_state::encode_register_payload;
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
    node::{
        DevnetConfig, GenesisAccountConfig, GenesisKeyConfig, GenesisKeyStatus, NodeConfig,
        NodeRole, RateLimitConfig, ValidatorConfig,
    },
};
use serde_json::Value as Json;
use tokio::time::{self, Duration, Instant};

#[path = "common/ports.rs"]
mod ports;
use ports::reserve_local_addr;

const ANCHOR_PREV_HASH: [u8; 32] = [0x11; 32];
const SENDER_SEED: [u8; 32] = [0xAA; 32];
const CHAIN_ID: &[u8] = b"viper-list-test";
const ATTESTATIONS: u64 = 5;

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
            "pqcd-lists-{label}-{}-{unique}",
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

fn validator_configs(include_seeds: bool) -> Vec<ValidatorConfig> {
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

fn node_config(data_dir: &Path) -> NodeConfig {
    NodeConfig {
        node_id: "producer".to_owned(),
        data_dir: data_dir.to_path_buf(),
        chain_id_hex: hex::encode(CHAIN_ID),
        anchor_prev_hash_hex: hex::encode(ANCHOR_PREV_HASH),
        fee_params: FeeParams::default(),
        p2p_listen_addr: Some(reserve_local_addr()),
        api_listen_addr: Some(reserve_local_addr()),
        peers: vec![],
        devnet: DevnetConfig {
            role: NodeRole::Validator,
            sync_interval_ms: 50,
            block_time_ms: 200,
            proposer_address_hex: Some(hex::encode([0x99u8; 32])),
            quorum_threshold: None,
            validators: validator_configs(true),
            snapshot_source: None,
            ..Default::default()
        },
        genesis_accounts: vec![GenesisAccountConfig {
            address_hex: hex::encode(sender_address().0),
            balance: 10_000_000,
            nonce: 0,
            keys: vec![GenesisKeyConfig {
                alg_id: AlgId::MlDsa65.as_u16(),
                pk_hex: hex::encode(sender_pk()),
                key_version: 1,
                valid_from_height: 0,
                status: GenesisKeyStatus::Active,
                allowed_tx_types: allowed_tx::ALL,
            }],
        }],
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

/// Attestation `nonce`: subject `0x50` for an even nonce, `0x51` for an odd.
fn attestation_create_tx(nonce: u64) -> (Vec<u8>, AttestationId) {
    let entries = vec![
        (
            Value::Integer(1.into()),
            Value::Bytes(vec![0x50 + (nonce % 2) as u8; 32]),
        ),
        (Value::Integer(2.into()), Value::Integer(1.into())),
        (
            Value::Integer(3.into()),
            Value::Bytes(vec![nonce as u8 + 1; 32]),
        ),
        (Value::Integer(4.into()), Value::Bytes(vec![0x33; 32])),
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

/// GET `path` until the answer is not the 503 of an index one block behind.
async fn get(api: &str, path: &str) -> Result<(reqwest::StatusCode, Json)> {
    let deadline = Instant::now() + scaled(Duration::from_secs(10));
    loop {
        let resp = reqwest::get(format!("{api}{path}")).await?;
        let status = resp.status();
        // A route that is not mounted answers 404 with no body.
        let body: Json = serde_json::from_str(&resp.text().await?).unwrap_or(Json::Null);
        let behind = status == reqwest::StatusCode::SERVICE_UNAVAILABLE
            && body["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("ask again"));
        if !behind || Instant::now() >= deadline {
            return Ok((status, body));
        }
        time::sleep(Duration::from_millis(20)).await;
    }
}

async fn ok(api: &str, path: &str) -> Result<Json> {
    let (status, body) = get(api, path).await?;
    anyhow::ensure!(status == reqwest::StatusCode::OK, "{path}: {status} {body}");
    Ok(body)
}

/// Every item of a list, following `next_cursor` with pages of `limit`.
async fn walk(api: &str, path: &str, limit: usize) -> Result<Vec<Json>> {
    let sep = if path.contains('?') { '&' } else { '?' };
    let mut items = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..200 {
        let url = match &cursor {
            Some(c) => format!("{path}{sep}limit={limit}&cursor={c}"),
            None => format!("{path}{sep}limit={limit}"),
        };
        let body = ok(api, &url).await?;
        let page = body["data"].as_array().expect("data").clone();
        assert!(page.len() <= limit, "{url}");
        items.extend(page);
        let pagination = &body["meta"]["pagination"];
        assert_eq!(
            pagination["has_more"].as_bool(),
            Some(!pagination["next_cursor"].is_null())
        );
        match pagination["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => return Ok(items),
        }
    }
    anyhow::bail!("{path}: the list does not end")
}

fn keys_of(value: &Json, out: &mut Vec<String>) {
    match value {
        Json::Object(map) => {
            for (k, v) in map {
                out.push(k.clone());
                keys_of(v, out);
            }
        }
        Json::Array(items) => items.iter().for_each(|v| keys_of(v, out)),
        _ => {}
    }
}

async fn start(cfg: &Path) -> Result<(DevnetNodeHandle, String)> {
    let node = start_from_config_path(cfg).await?;
    let api = format!("http://{}", node.api_addr.expect("api"));
    Ok((node, api))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lists_are_paged_filtered_and_survive_restart_and_rebuild() -> Result<()> {
    let dir = TempDir::new("flow");
    let cfg = dir.path().join("producer.json");
    let config = node_config(&dir.path().join("producer"));
    write_config(&cfg, &config);
    let (node, api) = start(&cfg).await?;
    node.wait_for_height(1, scaled(Duration::from_secs(10)))
        .await?;

    // An empty chain lists nothing, and says so with 200.
    let body = ok(&api, "/v1/txs").await?;
    assert_eq!(body["data"].as_array().map(Vec::len), Some(0));
    assert!(body["meta"]["pagination"]["next_cursor"].is_null());

    let mut ids = Vec::new();
    for nonce in 0..ATTESTATIONS {
        let (raw, id) = attestation_create_tx(nonce);
        node.inject_tx(raw).await?;
        // One block each, so that the order of the list is the order sent.
        wait_until("the attestation", Duration::from_secs(20), || async {
            node.attestation_exists(&id).await
        })
        .await?;
        let height = node.snapshot().await.height;
        node.wait_for_height(height + 1, scaled(Duration::from_secs(10)))
            .await?;
        ids.push(id.to_hex());
    }
    node.inject_tx(validator_register_tx(ATTESTATIONS)).await?;
    wait_until("the fourth validator", Duration::from_secs(20), || async {
        node.active_validator_addresses().await.len() == 4
    })
    .await?;
    let sender = hex::encode(sender_address().0);

    // ── GET /v1/txs ─────────────────────────────────────────────────────────
    let all = walk(&api, "/v1/txs", 100).await?;
    assert_eq!(all.len() as u64, ATTESTATIONS + 1);
    assert_eq!(all[0]["op_type"], "ValidatorRegister");
    assert_eq!(all[0]["msg_type"], 0x0400);
    let listed: Vec<&str> = all[1..]
        .iter()
        .map(|t| t["tx_hash"].as_str().unwrap())
        .collect();
    let mut newest_first: Vec<&str> = ids.iter().map(String::as_str).collect();
    newest_first.reverse();
    assert_eq!(listed, newest_first);
    for item in &all {
        assert_eq!(item["sender"], sender.as_str());
        assert_eq!(item["status"], "finalized");
        // Every item is a transaction the point lookup knows, in that block.
        let tx = ok(
            &api,
            &format!("/v1/txs/{}", item["tx_hash"].as_str().unwrap()),
        )
        .await?;
        assert_eq!(tx["block_height"], item["block_height"]);
    }
    // Pages of any size give the same list.
    for limit in [1, 2, 4] {
        assert_eq!(walk(&api, "/v1/txs", limit).await?, all, "limit {limit}");
    }
    // The page limit is a ceiling, not an error.
    let body = ok(&api, "/v1/txs?limit=100000").await?;
    assert_eq!(body["meta"]["pagination"]["limit"], 100);
    assert_eq!(body["meta"]["index"]["first_height"], 1);
    // Filters.
    assert_eq!(
        walk(&api, &format!("/v1/txs?sender={sender}"), 2).await?,
        all
    );
    let nobody = "00".repeat(32);
    assert!(walk(&api, &format!("/v1/txs?sender={nobody}"), 2)
        .await?
        .is_empty());
    assert_eq!(
        walk(&api, "/v1/txs?msg_type=256&status=finalized", 2)
            .await?
            .len() as u64,
        ATTESTATIONS
    );
    let height = all[2]["block_height"].as_u64().unwrap();
    let at_height = walk(&api, &format!("/v1/txs?height={height}"), 50).await?;
    assert_eq!(at_height, vec![all[2].clone()]);
    // What is not a list request.
    for bad in [
        "/v1/txs?offset=10",
        "/v1/txs?limit=0",
        "/v1/txs?limit=many",
        "/v1/txs?cursor=17",
        "/v1/txs?sender=abc",
        "/v1/txs?height=-1",
        "/v1/txs?status=pending",
        "/v1/txs?colour=red",
        "/v1/attestations?status=maybe",
        "/v1/attestations?subject=zz",
    ] {
        let (status, body) = get(&api, bad).await?;
        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(body["error"]["code"], "INVALID_QUERY", "{bad}");
    }

    // ── GET /v1/attestations ────────────────────────────────────────────────
    let attestations = walk(&api, "/v1/attestations", 2).await?;
    let listed: Vec<&str> = attestations
        .iter()
        .map(|a| a["attestation_id"].as_str().unwrap())
        .collect();
    assert_eq!(listed, newest_first);
    assert!(attestations
        .windows(2)
        .all(|w| w[0]["anchor_height"].as_u64() > w[1]["anchor_height"].as_u64()));
    assert!(attestations.iter().all(|a| a["status"] == "active"));
    let even = walk(
        &api,
        &format!("/v1/attestations?subject={}", "50".repeat(32)),
        1,
    )
    .await?;
    assert_eq!(even.len(), 3);
    assert!(even.iter().all(|a| a["subject"] == "50".repeat(32)));
    assert_eq!(
        walk(
            &api,
            &format!("/v1/attestations?attester={sender}&attestation_type=1&status=active"),
            50
        )
        .await?,
        attestations
    );
    for none in [
        "/v1/attestations?status=revoked".to_string(),
        "/v1/attestations?attestation_type=999".to_string(),
        format!("/v1/attestations?attester={nobody}"),
    ] {
        assert!(walk(&api, &none, 50).await?.is_empty(), "{none}");
    }

    // ── GET /v1/anchors/{id}, GET /v1/governance/parameters ─────────────────
    let (status, body) = get(&api, &format!("/v1/anchors/{}", ids[0])).await?;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "PROOF_ANCHOR_NOT_FOUND");
    let (status, _) = get(&api, "/v1/anchors/nothex").await?;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
    let params = ok(&api, "/v1/governance/parameters").await?;
    let data = &params["data"];
    assert!(data["rules_version"].is_u64());
    assert!(data["block_gas_limit"].is_string());
    assert!(data["burn_rate_bps"].is_u64());
    assert!(!data["algorithms"].as_array().unwrap().is_empty());
    assert!(!data["hashes"].as_array().unwrap().is_empty());
    assert!(data["last_changed_by"].is_object());

    // ── /v1/status ──────────────────────────────────────────────────────────
    let status = ok(&api, "/v1/status").await?;
    assert_eq!(status["lists"]["first_height"], 1);
    assert_eq!(status["lists"]["transactions"], ATTESTATIONS + 1);
    assert_eq!(status["lists"]["attestations"], ATTESTATIONS);
    assert!(status["lists"]["gap_reason"].is_null());

    // ── Restart: the index is where the chain is ────────────────────────────
    node.shutdown().await?;
    let (node, api) = start(&cfg).await?;
    assert_eq!(walk(&api, "/v1/txs", 3).await?, all);
    assert_eq!(walk(&api, "/v1/attestations", 3).await?, attestations);

    // ── Index deleted (as on a node that ran an older binary): a short
    //    chain is indexed again at start-up ─────────────────────────────────
    node.shutdown().await?;
    let index_dir = config.data_dir.join(pqcd::list_index::INDEX_DIR);
    fs::remove_dir_all(&index_dir)?;
    let (node, api) = start(&cfg).await?;
    assert_eq!(walk(&api, "/v1/txs", 3).await?, all);
    assert_eq!(node.list_index_coverage().await.first_height, 1);

    // ── Index with a gap: 503 with the remedy, until the rebuild ────────────
    node.shutdown().await?;
    let meta_path = index_dir.join("meta.json");
    let mut meta: Json = serde_json::from_slice(&fs::read(&meta_path)?)?;
    meta["complete"] = Json::Bool(false);
    meta["gap_reason"] = Json::String("test gap".into());
    fs::write(&meta_path, serde_json::to_vec(&meta)?)?;
    let (node, api) = start(&cfg).await?;
    for path in ["/v1/txs", "/v1/attestations"] {
        let (status, body) = get(&api, path).await?;
        assert_eq!(status, reqwest::StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert_eq!(body["error"]["code"], "LIST_INDEX_UNAVAILABLE");
        let message = body["error"]["message"].as_str().unwrap();
        assert!(message.contains("pqcd lists reindex"), "{message}");
        assert!(message.contains("test gap"), "{message}");
    }
    // The node goes on, and the other routes with it.
    let status = ok(&api, "/v1/status").await?;
    assert_eq!(status["lists"]["available"], false);
    ok(&api, &format!("/v1/attestations/{}", ids[0])).await?;
    ok(&api, "/v1/governance/parameters").await?;
    let height = node.snapshot().await.height;
    node.wait_for_height(height + 2, scaled(Duration::from_secs(10)))
        .await?;
    node.shutdown().await?;

    let report = pqcd::list_index::reindex_from_config_path(&cfg, |_| {})?;
    assert_eq!(report.first_height, 1);
    assert!(report.last_height >= height + 2);
    assert_eq!(report.transactions, ATTESTATIONS + 1);
    assert_eq!(report.attestations, ATTESTATIONS);
    let (node, api) = start(&cfg).await?;
    assert_eq!(walk(&api, "/v1/txs", 3).await?, all);
    assert_eq!(walk(&api, "/v1/attestations", 3).await?, attestations);
    node.shutdown().await?;
    Ok(())
}

/// A node with `api.expose_token_state` off: no balance and no account nonce
/// leaves it through the lists, the governance parameters or an evidence
/// file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_that_hides_token_state_leaks_none_through_lists_or_evidence() -> Result<()> {
    let dir = TempDir::new("hidden");
    let cfg = dir.path().join("producer.json");
    let mut config = node_config(&dir.path().join("producer"));
    config.api.expose_token_state = false;
    write_config(&cfg, &config);
    let (node, api) = start(&cfg).await?;
    let (raw, id) = attestation_create_tx(0);
    node.inject_tx(raw).await?;
    wait_until("the attestation", Duration::from_secs(20), || async {
        node.attestation_exists(&id).await
    })
    .await?;

    // The evidence file would carry the attester's account leaf.
    let (status, body) = get(&api, &format!("/v1/evidence/{}", id.to_hex())).await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "TOKEN_STATE_HIDDEN");
    // ...and the node can still build it for its operator.
    let deadline = Instant::now() + scaled(Duration::from_secs(10));
    while node.evidence(&id).await.is_err() {
        assert!(Instant::now() < deadline, "no evidence in process");
        time::sleep(Duration::from_millis(50)).await;
    }

    let (status, _) = get(
        &api,
        &format!("/v1/accounts/{}", hex::encode(sender_address().0)),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);

    let mut keys = Vec::new();
    for path in ["/v1/txs", "/v1/attestations", "/v1/governance/parameters"] {
        keys_of(&ok(&api, path).await?, &mut keys);
    }
    assert!(keys.iter().any(|k| k == "tx_hash"));
    for forbidden in [
        "balance",
        "nonce",
        "block_gas_limit",
        "burn_rate_bps",
        "base_fee",
    ] {
        assert!(
            !keys.iter().any(|k| k == forbidden),
            "{forbidden} is exposed"
        );
    }
    node.shutdown().await?;
    Ok(())
}

/// TASK-257: an account says when one of its transactions waits for a block
/// under its current nonce, so that a wallet does not sign a second one with
/// the same nonce (one of the two would be answered as submitted and never
/// reach a block).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_says_when_one_of_its_transactions_waits_for_a_block() -> Result<()> {
    let dir = TempDir::new("pending");
    let cfg = dir.path().join("producer.json");
    let mut config = node_config(&dir.path().join("producer"));
    // Slow blocks: the transaction is still waiting when the account is read.
    config.devnet.block_time_ms = 4_000;
    write_config(&cfg, &config);
    let (node, api) = start(&cfg).await?;
    let path = format!("/v1/accounts/{}", hex::encode(sender_address().0));

    let before = ok(&api, &path).await?;
    assert_eq!(before["nonce"], 0);
    assert_eq!(before["tx_pending"], false);

    let (raw, id) = attestation_create_tx(0);
    node.inject_tx(raw).await?;
    let waiting = ok(&api, &path).await?;
    assert_eq!(waiting["nonce"], 0, "not in a block yet");
    assert_eq!(waiting["tx_pending"], true);

    wait_until("the attestation", Duration::from_secs(30), || async {
        node.attestation_exists(&id).await
    })
    .await?;
    let after = ok(&api, &path).await?;
    assert_eq!(after["nonce"], 1);
    assert_eq!(after["tx_pending"], false);
    node.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_lists_share_the_per_ip_limit() -> Result<()> {
    let dir = TempDir::new("limit");
    let cfg = dir.path().join("producer.json");
    let mut config = node_config(&dir.path().join("producer"));
    config.rate_limit = RateLimitConfig {
        max_requests_per_window: 2,
        window_secs: 3600,
        ..Default::default()
    };
    write_config(&cfg, &config);
    let (node, api) = start(&cfg).await?;
    let client = reqwest::Client::new();
    let mut statuses = Vec::new();
    for path in ["/v1/txs", "/v1/attestations", "/v1/txs"] {
        let resp = client.get(format!("{api}{path}")).send().await?;
        statuses.push(resp.status());
        if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let body: Json = resp.json().await?;
            assert_eq!(body["error"]["code"], "RATE_LIMITED");
        }
    }
    assert_eq!(statuses[2], reqwest::StatusCode::TOO_MANY_REQUESTS);
    assert!(statuses[..2]
        .iter()
        .all(|s| *s != reqwest::StatusCode::TOO_MANY_REQUESTS));
    node.shutdown().await?;
    Ok(())
}
