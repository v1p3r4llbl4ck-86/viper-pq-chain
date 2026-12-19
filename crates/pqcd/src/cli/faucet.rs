// SPDX-License-Identifier: BUSL-1.1
//! `pqcd faucet-serve` — test-network faucet.
//!
//! A test network's coins have no value and cannot be bought: the only way to
//! get some is to ask. This service holds one funded account (a ceremony
//! `--service-account`) and, on request, opens the caller's account and sends
//! it a fixed amount, so that anyone can exercise the whole transaction path —
//! keys, signatures, fees, mempool, inclusion — without knowing an operator.
//!
//! ```text
//! pqcd faucet-serve <keystore> --node <url> [--listen 0.0.0.0:8090]
//!     [--drip <venom>] [--cooldown-secs <n>] [--max-queue <n>]
//!     [--client-ip-header <name>]
//! ```
//!
//! The keystore passphrase comes from `VIPER_PASSPHRASE` (the service is not
//! interactive).
//!
//! HTTP surface:
//! - `GET  /faucet` — chain id, faucet address and balance, drip, cooldown.
//! - `POST /faucet` — `{"public_key_hex": "…"}` (ML-DSA-65 unless `alg_id` is
//!   given) opens the account when it has no key yet (`vault_create`) and
//!   funds it; `{"address": "…"}` (hex or bech32m) only funds it.
//! - `GET  /healthz`
//!
//! Limits: one request per address and one per client address every
//! `--cooldown-secs` (an IPv6 client counts as its whole /64: one host can use
//! any address in it), at most `--max-queue` requests waiting. An account's
//! nonce admits one pending transaction, so requests are served one at a
//! time, each waiting for its transactions to be included.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use pqc_crypto::alg::AlgId;
use pqc_types::account::Address;
use pqc_types::keyset::allowed_tx;
use pqc_types::transaction::{MsgType, Transaction};
use pqcd::wallet::Keystore;
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

/// Enough for a few hundred transfers at the default fee parameters.
const DEFAULT_DRIP_VENOM: u128 = 10_000_000;
const DEFAULT_COOLDOWN_SECS: u64 = 24 * 60 * 60;
const DEFAULT_MAX_QUEUE: usize = 20;
const DEFAULT_LISTEN: &str = "0.0.0.0:8090";
/// How long a submitted transaction may take to be included before the
/// request gives up (several block times).
const INCLUSION_TIMEOUT: Duration = Duration::from_secs(60);
const POLL_INTERVAL: Duration = Duration::from_millis(500);

struct Faucet {
    keystore: Keystore,
    passphrase: Zeroizing<String>,
    node: String,
    client: reqwest::Client,
    chain_id: Vec<u8>,
    /// Signing-domain prefix of the chain, from the node's `/v1/status`.
    fork_digest: pqc_types::ForkDigest,
    address: [u8; 32],
    alg_id: AlgId,
    drip: u128,
    cooldown: Duration,
    client_ip_header: Option<String>,
    /// Bounds the number of requests waiting for their turn.
    queue: tokio::sync::Semaphore,
    /// One request at a time: the faucet account has one nonce.
    turn: tokio::sync::Mutex<()>,
    ledger: Mutex<CooldownLedger>,
}

/// Who was served when. In memory: a restart forgets it, which on a test
/// network costs a few extra drips.
#[derive(Default)]
struct CooldownLedger {
    last: HashMap<String, Instant>,
}

impl CooldownLedger {
    /// Reserve every key or none. Returns the seconds still to wait when one
    /// of them is cooling down.
    fn reserve(&mut self, keys: &[String], cooldown: Duration, now: Instant) -> Result<(), u64> {
        self.last
            .retain(|_, at| now.saturating_duration_since(*at) < cooldown);
        let wait = keys
            .iter()
            .filter_map(|k| self.last.get(k))
            .map(|at| cooldown.saturating_sub(now.saturating_duration_since(*at)))
            .max();
        if let Some(wait) = wait {
            return Err(wait.as_secs().max(1));
        }
        for k in keys {
            self.last.insert(k.clone(), now);
        }
        Ok(())
    }

    /// Give the reservation back when the drip did not happen.
    fn release(&mut self, keys: &[String]) {
        for k in keys {
            self.last.remove(k);
        }
    }
}

#[derive(Deserialize)]
struct DripRequest {
    public_key_hex: Option<String>,
    alg_id: Option<u16>,
    address: Option<String>,
}

struct ApiError(StatusCode, &'static str, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.0,
            Json(json!({ "error": { "code": self.1, "message": self.2 } })),
        )
            .into_response()
    }
}

pub async fn cmd_faucet_serve(args: &[String]) -> Result<()> {
    const USAGE: &str = "Usage: pqcd faucet-serve <keystore> --node <url> [--listen <addr>] \
         [--drip <venom>] [--cooldown-secs <n>] [--max-queue <n>] [--client-ip-header <name>]";
    let ks_path = args.get(2).context(USAGE)?;
    let mut node: Option<String> = None;
    let mut listen = DEFAULT_LISTEN.to_string();
    let mut drip = DEFAULT_DRIP_VENOM;
    let mut cooldown_secs = DEFAULT_COOLDOWN_SECS;
    let mut max_queue = DEFAULT_MAX_QUEUE;
    let mut client_ip_header: Option<String> = None;
    let mut i = 3;
    while i < args.len() {
        let value = || {
            args.get(i + 1)
                .with_context(|| format!("{} requires a value", args[i]))
        };
        match args[i].as_str() {
            "--node" => node = Some(value()?.trim_end_matches('/').to_string()),
            "--listen" => listen = value()?.clone(),
            "--drip" => {
                drip = value()?
                    .replace('_', "")
                    .parse()
                    .context("--drip must be an unsigned integer (venom)")?
            }
            "--cooldown-secs" => {
                cooldown_secs = value()?
                    .parse()
                    .context("--cooldown-secs must be an unsigned integer")?
            }
            "--max-queue" => {
                max_queue = value()?
                    .parse()
                    .context("--max-queue must be an unsigned integer")?
            }
            "--client-ip-header" => client_ip_header = Some(value()?.to_ascii_lowercase()),
            other => bail!("unknown flag: {other}\n{USAGE}"),
        }
        i += 2;
    }
    let node = node.context("--node <url> is required")?;
    if drip == 0 {
        bail!("--drip must be greater than zero");
    }

    let keystore = Keystore::load(std::path::Path::new(ks_path))?;
    let passphrase = Zeroizing::new(
        std::env::var("VIPER_PASSPHRASE")
            .context("VIPER_PASSPHRASE must hold the keystore passphrase")?,
    );
    // Fail at start, not on the first request, if the passphrase is wrong.
    {
        use zeroize::Zeroize;
        let mut seed = keystore
            .decrypt_seed(&passphrase)
            .context("the passphrase does not open the keystore")?;
        seed.zeroize();
    }
    let address = keystore.address()?;
    let alg_id = keystore.parsed_alg_id()?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .context("failed to build the HTTP client")?;

    let chain_id = fetch_chain_id(&client, &node).await?;
    let fork_digest = crate::cli::wallet::fetch_fork_digest(&client, &node).await?;
    let expected = pqc_crypto::derive_address(&chain_id, alg_id, &keystore.public_key_bytes()?);
    if expected != address {
        bail!(
            "the keystore address was derived for another chain: create it with \
             `pqcd wallet create --network {}`",
            String::from_utf8_lossy(&chain_id)
        );
    }

    let faucet = Arc::new(Faucet {
        keystore,
        passphrase,
        node,
        client,
        chain_id,
        fork_digest,
        address,
        alg_id,
        drip,
        cooldown: Duration::from_secs(cooldown_secs),
        client_ip_header,
        queue: tokio::sync::Semaphore::new(max_queue.max(1)),
        turn: tokio::sync::Mutex::new(()),
        ledger: Mutex::new(CooldownLedger::default()),
    });

    match faucet.account(&faucet.address).await? {
        Some(acc) => tracing::info!(
            address = %hex::encode(faucet.address),
            balance = %acc.balance,
            nonce = acc.nonce,
            "faucet account found"
        ),
        None => bail!(
            "the faucet account {} is not on chain {}: it must be funded at genesis \
             (`pqcd ceremony --service-account faucet:<public-key-hex>:<balance>`)",
            hex::encode(faucet.address),
            String::from_utf8_lossy(&faucet.chain_id)
        ),
    }

    let app = Router::new()
        .route("/faucet", get(handle_info).post(handle_drip))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(faucet.clone());
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .with_context(|| format!("failed to bind {listen}"))?;
    tracing::info!(
        %listen,
        drip = %faucet.drip,
        cooldown_secs,
        "faucet listening"
    );
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .context("faucet server failed")
}

async fn fetch_chain_id(client: &reqwest::Client, node: &str) -> Result<Vec<u8>> {
    let status: serde_json::Value = client
        .get(format!("{node}/v1/status"))
        .send()
        .await
        .context("failed to reach the node")?
        .json()
        .await
        .context("failed to parse the node status")?;
    Ok(status["chain_id"]
        .as_str()
        .context("chain_id missing from the node status")?
        .as_bytes()
        .to_vec())
}

struct AccountView {
    nonce: u64,
    balance: String,
    keys: u64,
}

impl Faucet {
    async fn account(&self, address: &[u8; 32]) -> Result<Option<AccountView>> {
        let resp = self
            .client
            .get(format!(
                "{}/v1/accounts/{}",
                self.node,
                hex::encode(address)
            ))
            .send()
            .await
            .context("failed to reach the node")?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            bail!(
                "the node answered HTTP {} to an account lookup",
                resp.status()
            );
        }
        let body: serde_json::Value = resp.json().await.context("bad account response")?;
        Ok(Some(AccountView {
            nonce: body["nonce"].as_u64().unwrap_or(0),
            balance: body["balance"].as_str().unwrap_or("0").to_string(),
            // A node that predates the `keys` field cannot tell a keyless
            // account from a keyed one: assume keyed, so that an existing
            // account is never sent a `vault_create` that must fail.
            keys: body["keys"].as_u64().unwrap_or(1),
        }))
    }

    /// Sign and submit one transaction from the faucet account, then wait for
    /// the account nonce to move past it. Returns the transaction hash.
    async fn send(
        &self,
        msg_type: MsgType,
        payload: Vec<u8>,
        fee: u64,
        gas_limit: u64,
    ) -> Result<String> {
        let nonce = self
            .account(&self.address)
            .await?
            .context("the faucet account disappeared")?
            .nonce;
        let unsigned = Transaction {
            tx_version: 1,
            chain_id: self.chain_id.clone(),
            msg_type,
            sender: Address(self.address),
            nonce,
            fee,
            fee_tip: 0,
            gas_limit,
            payload,
            sig_alg_id: self.alg_id,
            sig_key_version: 1,
            signature: vec![],
        };
        let unsigned_cbor = pqc_tx::codec::encode_tx(&unsigned)
            .map_err(|e| anyhow::anyhow!("failed to encode the transaction: {e}"))?;
        let signed =
            self.keystore
                .sign_transaction(&self.passphrase, &self.fork_digest, &unsigned_cbor)?;
        let tx_hash = hex::encode(pqc_crypto::shake256_32(&signed));
        let tx_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &signed);
        let resp = self
            .client
            .post(format!("{}/v1/txs", self.node))
            .json(&json!({ "encoding": "cbor-base64", "tx_bytes": tx_b64 }))
            .send()
            .await
            .context("failed to submit the transaction")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("the node rejected the transaction (HTTP {status}): {body}");
        }

        let deadline = Instant::now() + INCLUSION_TIMEOUT;
        loop {
            tokio::time::sleep(POLL_INTERVAL).await;
            if let Some(acc) = self.account(&self.address).await? {
                if acc.nonce > nonce {
                    return Ok(tx_hash);
                }
            }
            if Instant::now() >= deadline {
                bail!("transaction {tx_hash} was not included within the timeout");
            }
        }
    }
}

async fn handle_info(State(f): State<Arc<Faucet>>) -> Response {
    let balance = match f.account(&f.address).await {
        Ok(Some(acc)) => acc.balance,
        _ => "unknown".to_string(),
    };
    Json(json!({
        "chain_id": String::from_utf8_lossy(&f.chain_id),
        "address": hex::encode(f.address),
        "balance_venom": balance,
        "drip_venom": f.drip.to_string(),
        "cooldown_secs": f.cooldown.as_secs(),
        "notice": "Test network coins: no value, not for sale.",
    }))
    .into_response()
}

fn client_ip(f: &Faucet, headers: &HeaderMap, peer: SocketAddr) -> String {
    f.client_ip_header
        .as_deref()
        .and_then(|name| headers.get(name))
        .and_then(|v| v.to_str().ok())
        // `X-Forwarded-For` style lists: the last entry is the one the proxy
        // in front of the faucet wrote; the first is whatever the client sent
        // (G-10).
        .and_then(|v| v.rsplit(',').next())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| peer.ip().to_string())
}

/// The client as the cooldown counts it: an IPv4 address, or the /64 of an IPv6
/// one. A single host is routinely given a whole /64, so a limit per IPv6
/// address would be no limit. Anything that is not an address is kept as it is.
fn client_cooldown_key(ip: &str) -> String {
    match ip.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Ok(IpAddr::V6(v6)) => {
            let prefix = Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64));
            format!("{prefix}/64")
        }
        Err(_) => ip.to_string(),
    }
}

/// The account a request asks to fund and, when a public key came with it,
/// the `vault_create` payload that opens it.
struct Target {
    address: [u8; 32],
    vault_payload: Option<Vec<u8>>,
}

/// The public-key size of a signing algorithm the chain knows, from the
/// same registry the state checks keys against.
fn signing_pk_size(alg: AlgId) -> Option<usize> {
    pqc_crypto::registry::phase1_registry()
        .into_iter()
        .chain(std::iter::once(
            pqc_crypto::registry::composite_mldsa65_ecdsa_p384_entry(),
        ))
        .find(|e| e.alg_id == alg && e.sig_class.is_some())
        .map(|e| e.pk_size)
}

fn resolve_target(chain_id: &[u8], req: &DripRequest) -> Result<Target, ApiError> {
    let bad = |m: String| ApiError(StatusCode::BAD_REQUEST, "BAD_REQUEST", m);
    if let Some(pk_hex) = req.public_key_hex.as_deref() {
        let alg_raw = req.alg_id.unwrap_or(AlgId::MlDsa65.as_u16());
        let alg =
            AlgId::from_u16(alg_raw).ok_or_else(|| bad(format!("unknown alg_id {alg_raw}")))?;
        let pk = hex::decode(pk_hex.trim())
            .map_err(|_| bad("public_key_hex is not valid hex".into()))?;
        // The size the chain will check at execution, checked here: a drip
        // built on a key of the wrong size passes the pool, fails in the
        // block and holds the faucet's turn for nothing (G-10).
        let expected = signing_pk_size(alg)
            .ok_or_else(|| bad(format!("alg_id {alg_raw} is not a signing algorithm")))?;
        if pk.len() != expected {
            return Err(bad(format!(
                "public_key_hex is {} bytes, alg_id {alg_raw} keys are {expected}",
                pk.len()
            )));
        }
        let address = pqc_crypto::derive_address(chain_id, alg, &pk);
        if let Some(given) = req.address.as_deref() {
            if parse_address(given).map_err(bad)? != address {
                return Err(bad(
                    "address does not match public_key_hex on this chain (was the wallet \
                     created with this network's chain id?)"
                        .into(),
                ));
            }
        }
        return Ok(Target {
            address,
            vault_payload: Some(vault_create_payload(alg, &pk).map_err(|e| bad(e.to_string()))?),
        });
    }
    let given = req.address.as_deref().ok_or_else(|| {
        bad("send public_key_hex (opens and funds the account) or address".into())
    })?;
    Ok(Target {
        address: parse_address(given).map_err(bad)?,
        vault_payload: None,
    })
}

fn parse_address(s: &str) -> Result<[u8; 32], String> {
    let s = s.trim();
    if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        hex::decode_to_slice(s, &mut out).map_err(|e| e.to_string())?;
        return Ok(out);
    }
    pqc_crypto::bech32m_to_address(s)
        .ok_or_else(|| "invalid address (expected 64 hex characters or bech32m)".to_string())
}

fn cbor(map: Vec<(u64, ciborium::value::Value)>) -> Result<Vec<u8>> {
    use ciborium::value::Value;
    let map = Value::Map(
        map.into_iter()
            .map(|(k, v)| (Value::Integer(k.into()), v))
            .collect(),
    );
    let mut buf = Vec::new();
    ciborium::into_writer(&map, &mut buf).context("failed to encode the payload")?;
    Ok(buf)
}

/// `vault_create` payload — the same the wallet builds
/// (`pqcd wallet vault-create`): the key is active at once and may sign
/// every transaction type.
fn vault_create_payload(alg: AlgId, pk: &[u8]) -> Result<Vec<u8>> {
    use ciborium::value::Value;
    cbor(vec![
        (1, Value::Integer((alg.as_u16() as u64).into())),
        (2, Value::Bytes(pk.to_vec())),
        (3, Value::Integer((allowed_tx::ALL as u64).into())),
        (4, Value::Integer(0u64.into())),
    ])
}

/// `token_transfer` payload — the same the wallet builds (`pqcd wallet send`).
fn transfer_payload(recipient: &[u8; 32], amount: u128) -> Result<Vec<u8>> {
    use ciborium::value::Value;
    let amount = match u64::try_from(amount) {
        Ok(small) => Value::Integer(small.into()),
        Err(_) => Value::Bytes(amount.to_be_bytes().to_vec()),
    };
    cbor(vec![(1, Value::Bytes(recipient.to_vec())), (2, amount)])
}

async fn handle_drip(
    State(f): State<Arc<Faucet>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<DripRequest>,
) -> Response {
    let target = match resolve_target(&f.chain_id, &req) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };
    if target.address == f.address {
        return ApiError(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "that is the faucet's own address".into(),
        )
        .into_response();
    }
    let ip = client_ip(&f, &headers, peer);
    let keys = vec![
        format!("a:{}", hex::encode(target.address)),
        format!("i:{}", client_cooldown_key(&ip)),
    ];

    let Ok(_slot) = f.queue.try_acquire() else {
        return ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "BUSY",
            "too many requests are waiting: try again in a minute".into(),
        )
        .into_response();
    };
    if let Err(wait) = f.ledger.lock().unwrap_or_else(|p| p.into_inner()).reserve(
        &keys,
        f.cooldown,
        Instant::now(),
    ) {
        return ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "COOLDOWN",
            format!("already served: try again in {wait} s"),
        )
        .into_response();
    }

    let _turn = f.turn.lock().await;
    match drip(&f, &target).await {
        Ok(body) => {
            tracing::info!(
                recipient = %hex::encode(target.address),
                amount = %f.drip,
                "faucet drip"
            );
            Json(body).into_response()
        }
        Err(e) => {
            f.ledger
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .release(&keys);
            tracing::warn!(recipient = %hex::encode(target.address), error = %format!("{e:#}"), "faucet drip failed");
            ApiError(StatusCode::BAD_GATEWAY, "DRIP_FAILED", format!("{e:#}")).into_response()
        }
    }
}

async fn drip(f: &Faucet, target: &Target) -> Result<serde_json::Value> {
    let before = f.account(&target.address).await?;
    let needs_key = before.as_ref().is_none_or(|a| a.keys == 0);

    let mut vault_tx: Option<String> = None;
    if needs_key {
        if let Some(payload) = target.vault_payload.clone() {
            // Same fee and gas limit as `pqcd wallet vault-create`.
            vault_tx = Some(f.send(MsgType::VaultCreate, payload, 50_000, 300).await?);
            let opened = f.account(&target.address).await?;
            if opened.is_none_or(|a| a.keys == 0) {
                bail!(
                    "the account was not opened (transaction {}): is the public key valid \
                     for its algorithm?",
                    vault_tx.unwrap_or_default()
                );
            }
        }
    }

    // Same fee and gas limit as `pqcd wallet send`.
    let transfer_tx = f
        .send(
            MsgType::TokenTransfer,
            transfer_payload(&target.address, f.drip)?,
            30_000,
            200,
        )
        .await?;
    let after = f.account(&target.address).await?;
    Ok(json!({
        "address": hex::encode(target.address),
        "address_bech32m": pqc_crypto::address_to_bech32m(&target.address, "vpt").ok(),
        "amount_venom": f.drip.to_string(),
        "vault_create_tx": vault_tx,
        "transfer_tx": transfer_tx,
        "balance_venom": after.as_ref().map(|a| a.balance.clone()),
        "can_sign": after.map(|a| a.keys > 0),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ipv6_client_counts_as_its_whole_64() {
        let key = client_cooldown_key("2001:db8:1:2::1");
        assert_eq!(key, "2001:db8:1:2::/64");
        assert_eq!(client_cooldown_key("2001:DB8:1:2:ffff:ffff:ffff:ffff"), key);
        assert_ne!(client_cooldown_key("2001:db8:1:3::1"), key);

        // IPv4 stays per address, also when written as IPv4-mapped IPv6.
        assert_eq!(client_cooldown_key("192.0.2.7"), "192.0.2.7");
        assert_eq!(client_cooldown_key("::ffff:192.0.2.7"), "192.0.2.7");
        assert_ne!(client_cooldown_key("192.0.2.8"), "192.0.2.7");

        assert_eq!(client_cooldown_key("not-an-address"), "not-an-address");
    }

    #[test]
    fn the_ledger_reserves_all_keys_or_none() {
        let mut ledger = CooldownLedger::default();
        let cooldown = Duration::from_secs(100);
        let t0 = Instant::now();
        let first = vec!["a:1".to_string(), "i:10.0.0.1".to_string()];
        assert!(ledger.reserve(&first, cooldown, t0).is_ok());

        // Same client address, another account: refused, and the new account
        // is not left reserved by the failed attempt.
        let second = vec!["a:2".to_string(), "i:10.0.0.1".to_string()];
        let wait = ledger
            .reserve(&second, cooldown, t0 + Duration::from_secs(40))
            .unwrap_err();
        assert_eq!(wait, 60);
        let third = vec!["a:2".to_string(), "i:10.0.0.2".to_string()];
        assert!(ledger
            .reserve(&third, cooldown, t0 + Duration::from_secs(41))
            .is_ok());
    }

    #[test]
    fn the_ledger_forgets_after_the_cooldown_and_on_release() {
        let mut ledger = CooldownLedger::default();
        let cooldown = Duration::from_secs(100);
        let t0 = Instant::now();
        let keys = vec!["a:1".to_string(), "i:10.0.0.1".to_string()];
        ledger.reserve(&keys, cooldown, t0).unwrap();
        assert!(ledger
            .reserve(&keys, cooldown, t0 + Duration::from_secs(99))
            .is_err());
        assert!(ledger
            .reserve(&keys, cooldown, t0 + Duration::from_secs(100))
            .is_ok());

        // A failed drip gives the reservation back.
        ledger.release(&keys);
        assert!(ledger
            .reserve(&keys, cooldown, t0 + Duration::from_secs(101))
            .is_ok());
    }

    #[test]
    fn a_public_key_selects_the_chain_bound_address_and_opens_the_account() {
        let pk = vec![7u8; 1952];
        let chain = b"viper-faucet-test";
        let expected = pqc_crypto::derive_address(chain, AlgId::MlDsa65, &pk);
        let req = DripRequest {
            public_key_hex: Some(hex::encode(&pk)),
            alg_id: None,
            address: Some(hex::encode(expected)),
        };
        let target = resolve_target(chain, &req).ok().expect("valid request");
        assert_eq!(target.address, expected);
        assert!(target.vault_payload.is_some());

        // The same key on another chain is another address: a wallet created
        // for the wrong network is told so instead of being funded elsewhere.
        assert!(resolve_target(b"another-chain", &req).is_err());
    }

    #[test]
    fn a_key_of_the_wrong_size_is_refused_before_any_drip() {
        let req = DripRequest {
            public_key_hex: Some(hex::encode(vec![7u8; 1_951])),
            alg_id: None,
            address: None,
        };
        let err = resolve_target(b"viper-testnet-7", &req)
            .err()
            .expect("refused");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert_eq!(signing_pk_size(AlgId::MlDsa65), Some(1_952));
        // A key-agreement algorithm is not an account key.
        assert_eq!(signing_pk_size(AlgId::MlKem768), None);
    }

    #[test]
    fn an_address_alone_is_funded_without_opening_it() {
        let req = DripRequest {
            public_key_hex: None,
            alg_id: None,
            address: Some("ab".repeat(32)),
        };
        let target = resolve_target(b"c", &req).ok().expect("valid request");
        assert_eq!(target.address, [0xab; 32]);
        assert!(target.vault_payload.is_none());

        let empty = DripRequest {
            public_key_hex: None,
            alg_id: None,
            address: None,
        };
        assert!(resolve_target(b"c", &empty).is_err());
    }
}
