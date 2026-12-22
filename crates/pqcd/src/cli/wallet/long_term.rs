// SPDX-License-Identifier: BUSL-1.1
//! Wallet commands for the long-lived attestation profile (ADR-074):
//!
//! - `pqcd wallet lt-key-add <keystore> --node <url>` adds the wallet's
//!   co-signing key (SLH-DSA-SHAKE-192s, derived from the wallet seed) to its
//!   account;
//! - `pqcd wallet attest-lt <keystore> --node <url> --file <path>` anchors a
//!   384-bit (or 512-bit) fingerprint signed twice: ML-DSA on the envelope,
//!   SLH-DSA as co-signature;
//! - `pqcd wallet attest` is the same command under the name a user looks
//!   for first, so that the long-lived profile is what one gets by default;
//!   only with `--short-hash` it writes the short `attestation_create`
//!   (a 256-bit hash, one signature).
//!
//! Unlike the older commands in `wallet.rs`, these ask the node for its fee
//! parameters and compute the fee from the encoded transaction: a 16 KB
//! co-signature makes a fixed fee wrong in either direction.

use anyhow::{bail, Context, Result};
use ciborium::value::Value;
use pqc_crypto::alg::AlgId;
use pqc_tx::validate::{required_fee_breakdown, FeeParams};
use pqc_types::{
    account::Address,
    attestation::FingerprintAlg,
    attestation_lt::AttestationCreateLtPayload,
    keyset::allowed_tx,
    transaction::{MsgType, Transaction},
};

const HYBRID_KEY_ADD_USAGE: &str =
    "Usage: pqcd wallet hybrid-key-add <keystore-path> --node <url> \
[--activate-in-blocks <n>] [--fee <venom>] [--wait-secs <n>]";
const LT_KEY_ADD_USAGE: &str = "Usage: pqcd wallet lt-key-add <keystore-path> --node <url> \
[--activate-in-blocks <n>] [--fee <venom>] [--wait-secs <n>]";

const ATTEST_LT_USAGE: &str = "Usage: pqcd wallet attest-lt <keystore-path> --node <url> \
(--file <path> | --fingerprint <hex> | --batch <batch.json> | --object <path>) \
[--hash sha3-384|sha-384|sha3-512|sha-512] \
[--type <name|0xNNNN>] [--subject <hex32>] [--schema <hex32>] [--metadata-hash <hex32>] \
[--expires-at <height>] [--previous <attestation id>] [--link <relation>:<attestation id>]... \
[--fee <venom>] [--wait-secs <n>]";

const SHORT_HASH_FLAG: &str = "--short-hash";

const ATTEST_USAGE: &str = "Usage: pqcd wallet attest <keystore-path> --node <url> \
(--file <path> | --fingerprint <hex> | --batch <batch.json> | --object <path>) \
[--hash sha3-384|sha-384|sha3-512|sha-512] \
[--type <name|0xNNNN>] [--subject <hex32>] [--schema <hex32>] [--metadata-hash <hex32>] \
[--expires-at <height>] [--previous <attestation id>] [--link <relation>:<attestation id>]... \
[--fee <venom>] [--wait-secs <n>] [--short-hash]

Anchors an attestation in the long-lived profile (the same as `attest-lt`): a
384-bit or 512-bit fingerprint, signed with the wallet's ML-DSA key and
co-signed with its SLH-DSA key (`pqcd wallet lt-key-add` once, before).

  --previous    the attestation this one is the next version of: yours, active,
                not yet followed by another (rules version 9)
  --link        <relation>:<attestation id>, repeatable up to 16 times: what this
                object refers to. Relations: derived_from, produced_by, trained_on,
                part_of, about, built_from, or a number (rules version 9)
  --object      anchor the imprint of a file or of a whole folder (`pqcd
                imprint`): one part of it, a file or one chunk of a large
                file, can later be proved alone. Not with --file,
                --fingerprint, --batch, --hash or --schema.

  --short-hash  write the short attestation instead (attestation_create,
                0x0100): the SHA3-256 of the file, or a 32-byte --fingerprint,
                and the ML-DSA signature alone. Smaller and cheaper. NOT for
                evidence that must hold for decades: ETSI TS 119 312 asks for
                384 bits or more there, and a single signature rests on one
                algorithm. Not with --batch or --hash.";

const SHORT_HASH_WARNING: &str = "warning: --short-hash anchors a 256-bit hash with one signature \
(attestation_create, 0x0100). That is not the long-lived profile: for evidence that must hold for \
more than 20 years leave --short-hash out (384 bits or more, ML-DSA and SLH-DSA).";

/// Gas limits: the scheduled gas of each operation (`pqc_state::gas_schedule`)
/// with headroom. Unused gas is refunded.
const GAS_LIMIT_KEY_ADD: u64 = 50;
const GAS_LIMIT_ATTEST_LT: u64 = 50;
pub(crate) const GAS_LIMIT_ATTEST_SHORT: u64 = 20;

/// Headroom added to the computed fee, in percent: the base fee can move
/// between the moment it is read and the block the transaction lands in.
const FEE_MARGIN_PERCENT: u64 = 15;

// ── Node access ─────────────────────────────────────────────────────────────

#[derive(Clone)]
pub(crate) struct Node {
    base: String,
    http: reqwest::Client,
}

pub(crate) struct AccountKey {
    /// Hex of the public key; empty from a node older than v0.16.0.
    pub(crate) public_key: String,
    pub(crate) alg_id: u16,
    pub(crate) key_version: u32,
    pub(crate) status: String,
    allowed_tx_types: u32,
    valid_from_height: u64,
}

pub(crate) struct AccountInfo {
    pub(crate) nonce: u64,
    balance: String,
    pub(crate) keys: Vec<AccountKey>,
}

impl Node {
    pub(crate) fn new(url: &str) -> Self {
        Self {
            base: url.trim_end_matches('/').to_string(),
            http: reqwest::Client::new(),
        }
    }

    pub(crate) async fn get_json(&self, path: &str) -> Result<Option<serde_json::Value>> {
        let url = format!("{}{path}", self.base);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .with_context(|| format!("failed to reach node at {url}"))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            bail!("{url} answered HTTP {}", resp.status());
        }
        Ok(Some(resp.json().await.with_context(|| {
            format!("{url} did not answer with JSON")
        })?))
    }

    /// `(chain_id, height, fork_digest)` from `/v1/status`.
    pub(crate) async fn status(&self) -> Result<(Vec<u8>, u64, pqc_types::ForkDigest)> {
        let body = self
            .get_json("/v1/status")
            .await?
            .context("node has no /v1/status")?;
        let chain_id = body["chain_id"]
            .as_str()
            .context("/v1/status has no chain_id")?
            .as_bytes()
            .to_vec();
        let height = body["height"]
            .as_u64()
            .context("/v1/status has no height")?;
        let fork_digest = body["fork_digest"]
            .as_str()
            .and_then(pqc_types::ForkDigest::from_hex)
            .context("/v1/status publishes no fork_digest: the node is older than v0.4.0")?;
        Ok((chain_id, height, fork_digest))
    }

    /// Wait while the node holds a transaction of the account that has not
    /// reached a block (`tx_pending`, nodes from v0.20.0). The next
    /// transaction is signed with the nonce the node reports: signed while
    /// another one waits under that nonce, it would take its place or lose
    /// to it, and one of the two, answered as submitted, would never be in
    /// a block (TASK-257). A node that does not say is not waited for.
    pub(crate) async fn wait_until_settled(&self, address_hex: &str) -> Result<()> {
        const WAIT_SECS: u64 = 90;
        let path = format!("/v1/accounts/{address_hex}");
        let started = std::time::Instant::now();
        let mut said = false;
        loop {
            let pending = self
                .get_json(&path)
                .await
                .ok()
                .flatten()
                .is_some_and(|body| body["tx_pending"].as_bool() == Some(true));
            if !pending {
                return Ok(());
            }
            if !said {
                eprintln!(
                    "A transaction of this account is waiting for a block: waiting for it, \
                     so that this one does not take its place."
                );
                said = true;
            }
            if started.elapsed() > std::time::Duration::from_secs(WAIT_SECS) {
                bail!(
                    "a transaction of this account has been waiting for a block for more than \
                     {WAIT_SECS} s; try again when it is in a block or has left the node"
                );
            }
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        }
    }

    pub(crate) async fn account(&self, address: &[u8; 32]) -> Result<Option<AccountInfo>> {
        let Some(body) = self
            .get_json(&format!("/v1/accounts/{}", hex::encode(address)))
            .await?
        else {
            return Ok(None);
        };
        // The node publishes the registered keys as `key_list` (`keys` is
        // their count). Without the list the next free key version cannot be
        // known, so its absence is an error, never an empty account.
        let keys = body["key_list"]
            .as_array()
            .or_else(|| body["keys"].as_array())
            .context("/v1/accounts publishes no key_list: the node is older than v0.4.0")?;
        let keys = Some(keys)
            .map(|keys| {
                keys.iter()
                    .map(|k| AccountKey {
                        public_key: k["public_key"].as_str().unwrap_or("").to_string(),
                        alg_id: k["alg_id"].as_u64().unwrap_or(0) as u16,
                        key_version: k["key_version"].as_u64().unwrap_or(0) as u32,
                        status: k["status"].as_str().unwrap_or("").to_string(),
                        allowed_tx_types: k["allowed_tx_types"].as_u64().unwrap_or(0) as u32,
                        valid_from_height: k["valid_from_height"].as_u64().unwrap_or(0),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(Some(AccountInfo {
            nonce: body["nonce"].as_u64().unwrap_or(0),
            balance: body["balance"].as_str().unwrap_or("0").to_string(),
            keys,
        }))
    }

    /// Does the network accept the composite algorithm and classical keys
    /// (rules version 5, ADR-088)? `false` from a node that does not say.
    pub(crate) async fn classical_keys_accepted(&self) -> Result<bool> {
        Ok(self
            .get_json("/v1/status")
            .await?
            .and_then(|body| body["hybrid"]["classical_keys_accepted"].as_bool())
            .unwrap_or(false))
    }

    /// Does the network accept `previous` and `links` in a long-lived
    /// attestation (rules version 9)?
    pub(crate) async fn object_relations_active(&self) -> Result<bool> {
        Ok(self
            .get_json("/v1/status")
            .await?
            .and_then(|body| body["rules_version"].as_u64())
            .is_some_and(|version| version >= u64::from(pqc_types::RULES_VERSION_V9)))
    }

    /// The node's fee parameters (`fee_params` of `/v1/fee-market`), with the
    /// current adaptive base fee filled in.
    pub(crate) async fn fee_params(&self) -> Result<FeeParams> {
        let body = self
            .get_json("/v1/fee-market")
            .await?
            .context("node has no /v1/fee-market")?;
        let raw = body.get("fee_params").cloned().context(
            "this node does not publish its fee parameters (it predates v0.4.0): pass --fee",
        )?;
        let mut params: FeeParams =
            serde_json::from_value(raw).context("unreadable fee_params in /v1/fee-market")?;
        params.base_fee_dynamic = body["base_fee"].as_u64().unwrap_or(0);
        Ok(params)
    }

    pub(crate) async fn submit(&self, signed_cbor: &[u8]) -> Result<[u8; 32]> {
        let url = format!("{}/v1/txs", self.base);
        let tx_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, signed_cbor);
        let resp = self
            .http
            .post(&url)
            .json(&serde_json::json!({ "encoding": "cbor-base64", "tx_bytes": tx_b64 }))
            .send()
            .await
            .with_context(|| format!("failed to reach node at {url}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("transaction rejected by node (HTTP {status}): {body}");
        }
        Ok(pqc_crypto::shake256_32(signed_cbor))
    }

    /// The node's idle heartbeat in seconds (`/v1/status`
    /// `idle_block_interval_ms`), `None` when it builds a block at every tick
    /// or is older than the setting.
    async fn idle_block_interval_secs(&self) -> Result<Option<u64>> {
        Ok(self
            .get_json("/v1/status")
            .await?
            .and_then(|body| body["idle_block_interval_ms"].as_u64())
            .map(|ms| ms.div_ceil(1_000)))
    }

    /// Seconds since the block at `height` was produced, by the local clock.
    /// `None` when the node cannot serve the block.
    async fn block_age_secs(&self, height: u64) -> Result<Option<u64>> {
        let Some(body) = self.get_json(&format!("/v1/blocks/{height}")).await? else {
            return Ok(None);
        };
        let Some(timestamp) = body["timestamp"].as_u64() else {
            return Ok(None);
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Ok(Some(now.saturating_sub(timestamp)))
    }

    /// Poll `/v1/txs/{hash}` until the transaction is in a block.
    pub(crate) async fn wait_for(&self, tx_hash: &[u8; 32], wait_secs: u64) -> Result<bool> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(wait_secs);
        let path = format!("/v1/txs/{}", hex::encode(tx_hash));
        loop {
            if self.get_json(&path).await?.is_some() {
                return Ok(true);
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(false);
            }
            tokio::time::sleep(std::time::Duration::from_millis(1_000)).await;
        }
    }
}

/// The co-signing key (SLH-DSA-SHAKE-192s) of an account, as a wallet sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CosignKey {
    /// The account has none: `lt-key-add` gives it one.
    Missing,
    /// Registered, usable from this height on.
    Pending {
        valid_from_height: u64,
    },
    Active,
}

/// What the chain holds for the account of a wallet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AccountSummary {
    /// In venom, as the node writes it.
    pub(crate) balance: String,
    pub(crate) cosign: CosignKey,
}

impl Node {
    /// Balance and co-signing key of `address` at `height`. `None`: the
    /// account is not on chain yet.
    pub(crate) async fn account_summary(
        &self,
        address: &[u8; 32],
        height: u64,
    ) -> Result<Option<AccountSummary>> {
        let Some(account) = self.account(address).await? else {
            return Ok(None);
        };
        let cosign = account
            .keys
            .iter()
            .filter(|k| k.alg_id == AlgId::SlhDsaShake192s.as_u16() && k.status != "revoked")
            .max_by_key(|k| k.key_version)
            .map_or(CosignKey::Missing, |key| {
                if key.status != "active" && key.valid_from_height > height {
                    CosignKey::Pending {
                        valid_from_height: key.valid_from_height,
                    }
                } else {
                    CosignKey::Active
                }
            });
        Ok(Some(AccountSummary {
            balance: account.balance,
            cosign,
        }))
    }
}

// ── Shared pieces ───────────────────────────────────────────────────────────

/// A tip older than this means the node is behind the chain (or the chain is
/// halted): a height read from it is not the chain's height.
const STALE_TIP_SECS: u64 = 120;

/// Default of `--activate-in-blocks`: how many blocks after the node's tip a
/// new key becomes active. The margin lets the transaction land first.
const ACTIVATE_IN_BLOCKS: u64 = 10;
/// The same on a network with an idle heartbeat.
const ACTIVATE_IN_BLOCKS_IDLE_HEARTBEAT: u64 = 3;

/// What to tell the user when the node's tip block is `age_secs` old, if anything.
/// `idle_secs` is the network's idle heartbeat: a tip that old is normal there.
fn stale_tip_error(height: u64, age_secs: u64, idle_secs: u64) -> Option<String> {
    (age_secs > STALE_TIP_SECS.saturating_add(idle_secs)).then(|| {
        format!(
            "the node's last block (height {height}) is {age_secs}s old: it is still catching \
             up with the chain, or the chain is halted. An activation height counted from it \
             would already be in the past and the transaction would be dropped. Retry when the \
             node has caught up, or use another node"
        )
    })
}

pub(crate) fn read_passphrase() -> Result<String> {
    if let Ok(p) = std::env::var("VIPER_PASSPHRASE") {
        return Ok(p);
    }
    super::prompt_secret("Enter passphrase: ").context("failed to read passphrase")
}

pub(crate) fn flag_value<'a>(args: &'a [String], i: usize, flag: &str) -> Result<&'a str> {
    args.get(i + 1)
        .map(String::as_str)
        .with_context(|| format!("{flag} requires a value"))
}

/// `--link <relation>:<attestation id>`: the relation by name
/// (`derived_from`, `produced_by`, `trained_on`, `part_of`, `about`,
/// `built_from`) or by number.
pub(crate) fn parse_link(value: &str) -> Result<(u16, [u8; 32])> {
    let (relation, target) = value
        .split_once(':')
        .context("--link takes <relation>:<attestation id>, for example trained_on:9f2c…")?;
    let number = pqc_types::attestation_lt::relation_from_text(relation).with_context(|| {
        format!(
            "unknown relation {relation:?}: use {} or a number from 1 to 65535",
            pqc_types::attestation_lt::RELATION_NAMES
                .iter()
                .map(|(_, name)| *name)
                .collect::<Vec<_>>()
                .join(", ")
        )
    })?;
    Ok((number, parse_hex32(target, "--link")?))
}

pub(crate) fn parse_hex32(value: &str, flag: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(value.trim_start_matches("0x"))
        .with_context(|| format!("{flag} must be hex"))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| anyhow::anyhow!("{flag} must be exactly 32 bytes (64 hex characters)"))
}

/// An address is derived from the chain id: a keystore made for one network
/// names an account that does not exist on another.
fn check_same_chain(keystore_chain_id: &[u8], node_chain_id: &[u8]) -> Result<()> {
    if keystore_chain_id != node_chain_id {
        bail!(
            "this keystore belongs to chain {:?}, the node is on {:?}",
            String::from_utf8_lossy(keystore_chain_id),
            String::from_utf8_lossy(node_chain_id)
        );
    }
    Ok(())
}

/// The fee a transaction of `signed_len` bytes needs, with headroom.
pub(crate) fn fee_with_margin(tx: &Transaction, signed_len: usize, params: &FeeParams) -> u64 {
    let required = required_fee_breakdown(tx, signed_len, params, 0).total();
    required.saturating_add(required.saturating_mul(FEE_MARGIN_PERCENT) / 100)
}

/// The key a wallet signs an ordinary transaction with at `height`: its
/// composite key (ADR-088) once the account holds it and it is active,
/// else the keystore's own key, version 1.
pub(crate) fn signing_key_now(
    ks: &pqcd::wallet::Keystore,
    account: &AccountInfo,
    height: u64,
) -> Result<(AlgId, u32)> {
    let (alg_id, key_version) = ks.signing_key()?;
    if ks.hybrid.is_none() {
        return Ok((alg_id, key_version));
    }
    let usable = account.keys.iter().any(|k| {
        k.key_version == key_version
            && k.alg_id == alg_id.as_u16()
            && k.status != "revoked"
            && k.valid_from_height <= height.saturating_add(1)
    });
    if usable {
        Ok((alg_id, key_version))
    } else {
        Ok((ks.parsed_alg_id()?, 1))
    }
}

/// Length in bytes of a signature, to size a transaction before it is
/// signed.
pub(crate) fn ml_dsa_signature_len(alg_id: AlgId) -> usize {
    match alg_id {
        AlgId::MlDsa44 => 2_420,
        AlgId::MlDsa87 => 4_627,
        AlgId::MlDsa65EcdsaP384 => 3_405,
        _ => 3_309,
    }
}

pub(crate) async fn report_inclusion(
    node: &Node,
    tx_hash: &[u8; 32],
    wait_secs: u64,
) -> Result<()> {
    println!("tx_hash: {}", hex::encode(tx_hash));
    if wait_secs == 0 {
        return Ok(());
    }
    if node.wait_for(tx_hash, wait_secs).await? {
        println!("included in a block");
    } else {
        println!("not in a block after {wait_secs}s: it may still land, check /v1/txs/<hash>");
    }
    Ok(())
}

// ── lt-key-add ──────────────────────────────────────────────────────────────

/// What `lt-key-add` is asked to do, after the command line is read.
pub(crate) struct KeyAddRequest {
    pub(crate) keystore: String,
    pub(crate) node_url: String,
    pub(crate) activate_in_blocks: Option<u64>,
    pub(crate) fee_override: Option<u64>,
    /// The passphrase of the keystore, when the caller already holds it (the
    /// graphical interface). `None`: `VIPER_PASSPHRASE`, or the terminal.
    pub(crate) passphrase: Option<zeroize::Zeroizing<String>>,
    /// `false`: the SLH-DSA-SHAKE-192s co-signing key of `lt-key-add`.
    /// `true`: the composite ML-DSA-65 + ECDSA P-384 key of
    /// `hybrid-key-add` (ADR-088), which may sign every transaction type
    /// and which the keystore then records as its signing key.
    pub(crate) hybrid: bool,
}

/// What became of a `lt-key-add` request.
pub(crate) enum KeyAddOutcome {
    /// The account already holds a co-signing key: nothing was sent.
    Existing {
        key_version: u32,
        status: String,
        valid_from_height: u64,
    },
    /// The `key_add` transaction was accepted by the node.
    Submitted {
        node: Node,
        slh_pk: Vec<u8>,
        key_version: u32,
        valid_from_height: u64,
        height: u64,
        fee: u64,
        tx_hash: [u8; 32],
    },
}

/// The passphrase of a request: the one it carries, else the environment or
/// the terminal.
fn passphrase_of(given: Option<zeroize::Zeroizing<String>>) -> Result<zeroize::Zeroizing<String>> {
    match given {
        Some(passphrase) => Ok(passphrase),
        None => read_passphrase().map(zeroize::Zeroizing::new),
    }
}

/// Build, sign and submit the `key_add` that gives the account of a wallet
/// its SLH-DSA-SHAKE-192s co-signing key. Returns as soon as the node has
/// accepted the transaction; prints nothing.
pub(crate) async fn lt_key_add_submit(req: KeyAddRequest) -> Result<KeyAddOutcome> {
    use pqcd::wallet::Keystore;

    let KeyAddRequest {
        keystore: ks_path,
        node_url,
        activate_in_blocks,
        fee_override,
        passphrase,
        hybrid,
    } = req;
    let (new_alg, new_permissions) = if hybrid {
        (AlgId::MlDsa65EcdsaP384, allowed_tx::ALL)
    } else {
        (AlgId::SlhDsaShake192s, allowed_tx::ATTESTATION)
    };
    let node = Node::new(&node_url);
    // On a network with an idle heartbeat this transaction is built into the
    // next block, and every block after it may be a heartbeat away: a short
    // margin is enough and a long one is minutes of waiting.
    let idle_secs = node.idle_block_interval_secs().await?;
    let activate_in_blocks = activate_in_blocks.unwrap_or(if idle_secs.is_some() {
        ACTIVATE_IN_BLOCKS_IDLE_HEARTBEAT
    } else {
        ACTIVATE_IN_BLOCKS
    });
    if activate_in_blocks == 0 {
        bail!("--activate-in-blocks must be at least 1: a key cannot activate in the past");
    }

    let mut ks = Keystore::load(std::path::Path::new(&ks_path))?;
    let sender = ks.address()?;
    let alg_id = ks.parsed_alg_id()?;
    let passphrase = passphrase_of(passphrase)?;

    let (chain_id, height, fork_digest) = node.status().await?;
    check_same_chain(&ks.chain_id_bytes()?, &chain_id)?;
    if hybrid && !node.classical_keys_accepted().await? {
        bail!(
            "this network does not accept the composite ML-DSA-65 + ECDSA P-384 algorithm \
             yet: it comes with rules version 5 (see `rules_version` and `next_upgrade` in \
             /v1/status)"
        );
    }
    // The key activates `activate_in_blocks` after the height read here: a
    // node that is behind would put that height in the chain's past.
    if let Some(age) = node.block_age_secs(height).await? {
        if let Some(msg) = stale_tip_error(height, age, idle_secs.unwrap_or(0)) {
            bail!(msg);
        }
    }
    node.wait_until_settled(&hex::encode(sender)).await?;
    let account = node
        .account(&sender)
        .await?
        .context("this account does not exist on the node yet: fund it first (faucet)")?;

    if let Some(existing) = account
        .keys
        .iter()
        .find(|k| k.alg_id == new_alg.as_u16() && k.status != "revoked")
    {
        // The account has the composite key and the keystore may not know
        // (a copy of the keystore, a run that was interrupted): record it,
        // if it is this wallet's key.
        if hybrid && ks.hybrid.is_none() {
            let pk = ks.hybrid_public_key(&passphrase)?;
            if existing.public_key.eq_ignore_ascii_case(&hex::encode(&pk)) {
                ks.set_hybrid_key(existing.key_version, &pk);
                ks.save(std::path::Path::new(&ks_path))?;
            }
        }
        return Ok(KeyAddOutcome::Existing {
            key_version: existing.key_version,
            status: existing.status.clone(),
            valid_from_height: existing.valid_from_height,
        });
    }

    let slh_pk = if hybrid {
        ks.hybrid_public_key(&passphrase)?
    } else {
        ks.long_term_cosigning_public_key(&passphrase)?
    };
    let key_version = account
        .keys
        .iter()
        .map(|k| k.key_version)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    // Opening the keystore and deriving the key take seconds, on a slow
    // machine more than the margin: the height read at the start may be
    // blocks behind by now, and a key that asks to activate in the past is
    // never included. The margin counts from the tip as it is now.
    let (_, height_now, _) = node.status().await?;
    let height = height.max(height_now);
    let valid_from_height = height.saturating_add(activate_in_blocks);

    let mut payload = Vec::new();
    ciborium::into_writer(
        &Value::Map(vec![
            (
                Value::Integer(1u64.into()),
                Value::Integer(u64::from(new_alg.as_u16()).into()),
            ),
            (Value::Integer(2u64.into()), Value::Bytes(slh_pk.clone())),
            (
                Value::Integer(3u64.into()),
                Value::Integer(u64::from(key_version).into()),
            ),
            (
                Value::Integer(4u64.into()),
                Value::Integer(valid_from_height.into()),
            ),
            (
                Value::Integer(5u64.into()),
                Value::Integer(u64::from(new_permissions).into()),
            ),
        ]),
        &mut payload,
    )
    .context("failed to encode key_add payload")?;

    let mut tx = Transaction {
        tx_version: 1,
        chain_id,
        msg_type: MsgType::KeyAdd,
        sender: Address(sender),
        nonce: account.nonce,
        fee: u64::MAX,
        fee_tip: 0,
        gas_limit: GAS_LIMIT_KEY_ADD,
        payload,
        sig_alg_id: alg_id,
        sig_key_version: 1,
        signature: vec![],
    };
    tx.fee = match fee_override {
        Some(fee) => fee,
        None => {
            let sized = pqc_tx::codec::encode_tx(&tx)
                .map_err(|e| anyhow::anyhow!("failed to encode tx: {e}"))?;
            fee_with_margin(
                &tx,
                sized.len() + ml_dsa_signature_len(alg_id),
                &node.fee_params().await?,
            )
        }
    };

    let unsigned = pqc_tx::codec::encode_tx(&tx)
        .map_err(|e| anyhow::anyhow!("failed to encode unsigned tx: {e}"))?;
    let signed = ks.sign_transaction(&passphrase, &fork_digest, &unsigned)?;
    let tx_hash = node.submit(&signed).await?;
    if hybrid {
        // From here on the wallet signs with the composite key; until the
        // activation height `signing_key_now` keeps to the first key.
        ks.set_hybrid_key(key_version, &slh_pk);
        ks.save(std::path::Path::new(&ks_path))?;
    }
    Ok(KeyAddOutcome::Submitted {
        node,
        slh_pk,
        key_version,
        valid_from_height,
        height,
        fee: tx.fee,
        tx_hash,
    })
}

/// `pqcd wallet lt-key-add` — add the wallet's SLH-DSA-SHAKE-192s co-signing
/// key to its account with a `key_add` transaction.
pub async fn cmd_wallet_lt_key_add(args: &[String]) -> Result<()> {
    key_add_command(args, false).await
}

/// `pqcd wallet hybrid-key-add` — add the wallet's composite ML-DSA-65 +
/// ECDSA P-384 key to its account (ADR-088) and make it the key the wallet
/// signs transfers and attestations with. Both halves come from the seed
/// the keystore already holds.
pub async fn cmd_wallet_hybrid_key_add(args: &[String]) -> Result<()> {
    key_add_command(args, true).await
}

async fn key_add_command(args: &[String], hybrid: bool) -> Result<()> {
    let (what, name) = if hybrid {
        ("composite key: ML-DSA-65 + ECDSA P-384", "hybrid-key-add")
    } else {
        ("co-signing key: SLH-DSA-SHAKE-192s", "lt-key-add")
    };
    let usage = if hybrid {
        HYBRID_KEY_ADD_USAGE
    } else {
        LT_KEY_ADD_USAGE
    };
    let ks_path = args.get(3).context(usage)?;
    let mut node_url: Option<String> = None;
    let mut activate_in_blocks: Option<u64> = None;
    let mut fee_override: Option<u64> = None;
    let mut wait_secs: u64 = 60;
    let mut i = 4;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--node" => node_url = Some(flag_value(args, i, flag)?.to_string()),
            "--activate-in-blocks" => {
                activate_in_blocks = Some(
                    flag_value(args, i, flag)?
                        .parse()
                        .context("--activate-in-blocks must be a number of blocks")?,
                );
            }
            "--fee" => {
                fee_override = Some(
                    flag_value(args, i, flag)?
                        .parse()
                        .context("--fee must be an integer (venom)")?,
                );
            }
            "--wait-secs" => {
                wait_secs = flag_value(args, i, flag)?
                    .parse()
                    .context("--wait-secs must be a number of seconds")?;
            }
            _ => bail!("unknown flag: {flag}\n{usage}"),
        }
        i += 2;
    }
    let outcome = lt_key_add_submit(KeyAddRequest {
        keystore: ks_path.clone(),
        node_url: node_url.context("--node <url> is required")?,
        activate_in_blocks,
        fee_override,
        passphrase: None,
        hybrid,
    })
    .await?;
    let (node, slh_pk, key_version, valid_from_height, height, fee, tx_hash) = match outcome {
        KeyAddOutcome::Existing {
            key_version,
            status,
            valid_from_height,
        } => {
            println!(
                "the account already has this key ({what}): version {key_version}, \
                 {status}, valid from height {valid_from_height}"
            );
            return Ok(());
        }
        KeyAddOutcome::Submitted {
            node,
            slh_pk,
            key_version,
            valid_from_height,
            height,
            fee,
            tx_hash,
        } => (
            node,
            slh_pk,
            key_version,
            valid_from_height,
            height,
            fee,
            tx_hash,
        ),
    };

    println!("{what}, {}", hex::encode(&slh_pk));
    println!("key_version: {key_version}");
    println!("active from height: {valid_from_height} (now {height})");
    println!("fee: {fee}");
    println!("tx_hash: {}", hex::encode(tx_hash));
    if wait_secs == 0 {
        return Ok(());
    }
    if node.wait_for(&tx_hash, wait_secs).await? {
        println!("included in a block");
        return Ok(());
    }
    // A key cannot activate in the past: once the chain is at the activation
    // height the transaction can no longer be applied.
    let (_, now_height, _) = node.status().await?;
    if now_height >= valid_from_height {
        bail!(
            "not in a block, and the chain is now at height {now_height}, past the activation \
             height {valid_from_height}: the transaction can no longer be applied. Run \
             `pqcd wallet {name}` again (a larger --activate-in-blocks leaves more margin)"
        );
    }
    println!("not in a block after {wait_secs}s: it may still land, check /v1/txs/<hash>");
    Ok(())
}

// ── attest-lt ───────────────────────────────────────────────────────────────

pub(crate) fn parse_fingerprint_alg(name: &str) -> Result<FingerprintAlg> {
    match name {
        "sha3-384" => Ok(FingerprintAlg::Sha3_384),
        "sha-384" | "sha384" => Ok(FingerprintAlg::Sha384),
        "sha3-512" => Ok(FingerprintAlg::Sha3_512),
        "sha-512" | "sha512" => Ok(FingerprintAlg::Sha512),
        other => bail!("unknown --hash {other} (sha3-384, sha-384, sha3-512, sha-512)"),
    }
}

pub(crate) fn parse_attestation_type(value: &str) -> Result<u16> {
    if let Some(hexval) = value.strip_prefix("0x") {
        return u16::from_str_radix(hexval, 16).context("--type must be a name or 0xNNNN");
    }
    (0x0001u16..=0x0006)
        .find(|t| pqc_types::attestation_type_name(*t) == Some(value))
        .with_context(|| format!("unknown attestation type {value}"))
}

/// Hash a file with `alg`, streaming: the file may be larger than memory.
pub(crate) fn fingerprint_file(path: &std::path::Path, alg: FingerprintAlg) -> Result<Vec<u8>> {
    use sha2::Digest;
    use std::io::Read;

    enum Hasher {
        Sha3_384(sha3::Sha3_384),
        Sha384(sha2::Sha384),
        Sha3_512(sha3::Sha3_512),
        Sha512(sha2::Sha512),
    }
    let mut hasher = match alg {
        FingerprintAlg::Sha3_384 => Hasher::Sha3_384(sha3::Sha3_384::new()),
        FingerprintAlg::Sha384 => Hasher::Sha384(sha2::Sha384::new()),
        FingerprintAlg::Sha3_512 => Hasher::Sha3_512(sha3::Sha3_512::new()),
        FingerprintAlg::Sha512 => Hasher::Sha512(sha2::Sha512::new()),
    };
    let mut file =
        std::fs::File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("failed to read {}", path.display()))?;
        if n == 0 {
            break;
        }
        let chunk = buf.get(..n).unwrap_or(&[]);
        match &mut hasher {
            Hasher::Sha3_384(h) => h.update(chunk),
            Hasher::Sha384(h) => h.update(chunk),
            Hasher::Sha3_512(h) => h.update(chunk),
            Hasher::Sha512(h) => h.update(chunk),
        }
    }
    Ok(match hasher {
        Hasher::Sha3_384(h) => h.finalize().to_vec(),
        Hasher::Sha384(h) => h.finalize().to_vec(),
        Hasher::Sha3_512(h) => h.finalize().to_vec(),
        Hasher::Sha512(h) => h.finalize().to_vec(),
    })
}

/// A long-lived attestation ready to be signed: the transaction is built and
/// its fee is fixed, nothing was signed and nothing was sent. Holds no secret.
pub(crate) struct PreparedAttestation {
    node: Node,
    ks: pqcd::wallet::Keystore,
    tx: Transaction,
    payload: AttestationCreateLtPayload,
    fork_digest: pqc_types::ForkDigest,
    fingerprint_alg: FingerprintAlg,
    cosig_key_version: u32,
    batch: Option<super::batch::LoadedBatch>,
    /// Balance of the account when the transaction was built, in venom.
    balance: String,
}

impl PreparedAttestation {
    /// The fee the transaction offers, in venom.
    pub(crate) fn fee(&self) -> u64 {
        self.tx.fee
    }

    /// Balance of the account when the transaction was built, in venom.
    pub(crate) fn balance(&self) -> &str {
        &self.balance
    }

    /// What will be anchored: the fingerprint of the file, or the root of
    /// the batch.
    pub(crate) fn fingerprint(&self) -> &[u8] {
        &self.payload.fingerprint
    }

    pub(crate) fn fingerprint_alg(&self) -> FingerprintAlg {
        self.fingerprint_alg
    }

    pub(crate) fn chain_name(&self) -> String {
        String::from_utf8_lossy(&self.tx.chain_id).into_owned()
    }

    /// Sign twice (ML-DSA on the envelope, SLH-DSA as co-signature) and
    /// submit. Returns as soon as the node has accepted the transaction.
    ///
    /// By reference: a wrong passphrase leaves the prepared transaction as
    /// it was, to be signed again with the right one.
    pub(crate) async fn sign_and_submit(&self, passphrase: &str) -> Result<SubmittedAttestation> {
        let unsigned = pqc_tx::codec::encode_tx(&self.tx)
            .map_err(|e| anyhow::anyhow!("failed to encode unsigned tx: {e}"))?;
        let signed = self.ks.sign_long_term_attestation(
            passphrase,
            &self.fork_digest,
            &unsigned,
            self.payload.clone(),
        )?;
        let tx_hash = self.node.submit(&signed).await?;
        Ok(SubmittedAttestation {
            node: self.node.clone(),
            tx_hash,
            chain_name: self.chain_name(),
            batch: self.batch.clone(),
            fee: self.tx.fee,
            fingerprint: self.payload.fingerprint.clone(),
            fingerprint_alg: self.fingerprint_alg,
            envelope_alg_id: self.tx.sig_alg_id,
            cosig_key_version: self.cosig_key_version,
        })
    }
}

/// Build the `attestation_create_lt` of a request and compute its fee: every
/// step of `attest` that needs no secret. Prints nothing.
pub(crate) async fn attest_lt_prepare(req: AttestLtRequest) -> Result<PreparedAttestation> {
    use pqcd::wallet::Keystore;

    let AttestLtRequest {
        keystore: ks_path,
        node_url,
        file,
        fingerprint_hex,
        batch_path,
        object_path,
        previous,
        mut links,
        hash_set,
        schema_set,
        hash_name,
        type_name,
        subject,
        mut schema_id,
        metadata_hash,
        expires_at_height,
        fee_override,
        passphrase: _,
    } = req;
    let ks_path = &ks_path;
    let node = Node::new(&node_url.context("--node <url> is required")?);
    let mut fingerprint_alg = parse_fingerprint_alg(&hash_name)?;
    let attestation_type = parse_attestation_type(&type_name)?;
    // A batch: the fingerprint is the root of the tree over its documents,
    // recomputed here from the batch file, and the schema says so.
    let batch = match &batch_path {
        Some(path) => {
            if file.is_some() || fingerprint_hex.is_some() || hash_set || schema_set {
                bail!("--batch sets the fingerprint, its hash and the schema: do not combine it with --file, --fingerprint, --hash or --schema");
            }
            let loaded = super::batch::load_batch(std::path::Path::new(path))?;
            if let Some(existing) = &loaded.already_anchored {
                bail!("this batch is already anchored: attestation {existing}");
            }
            schema_id = pqc_types::batch::batch_schema_id();
            Some(loaded)
        }
        None => None,
    };
    // An object: the fingerprint is the imprint of the file or folder, and
    // the schema says which of the two it is (`specs/imprint.md`).
    let object = match &object_path {
        Some(path) => {
            if file.is_some()
                || fingerprint_hex.is_some()
                || batch.is_some()
                || hash_set
                || schema_set
            {
                bail!("--object sets the fingerprint, its hash and the schema: do not combine it with --file, --fingerprint, --batch, --hash or --schema");
            }
            let (kind, imprint) =
                viper_evidence::object::imprint_of_path(std::path::Path::new(path))
                    .map_err(|e| anyhow::anyhow!(e))?;
            schema_id = kind.schema_id();
            fingerprint_alg = pqc_types::attestation::FingerprintAlg::Sha3_384;
            Some(imprint)
        }
        None => None,
    };
    let fingerprint = match (&file, &fingerprint_hex) {
        _ if object.is_some() => object.map(|imprint| imprint.to_vec()).unwrap_or_default(),
        _ if batch.is_some() => batch.as_ref().map(|b| b.root.to_vec()).unwrap_or_default(),
        (Some(path), None) => fingerprint_file(std::path::Path::new(path), fingerprint_alg)?,
        (None, Some(hexval)) => {
            let bytes = hex::decode(hexval.trim_start_matches("0x"))
                .context("--fingerprint must be hex")?;
            if bytes.len() != fingerprint_alg.digest_len() {
                bail!(
                    "--fingerprint is {} bytes, {} produces {}",
                    bytes.len(),
                    fingerprint_alg.name(),
                    fingerprint_alg.digest_len()
                );
            }
            bytes
        }
        _ => bail!(
            "give exactly one of --file, --fingerprint, --batch and --object\n{ATTEST_LT_USAGE}"
        ),
    };

    let ks = Keystore::load(std::path::Path::new(ks_path))?;
    let sender = ks.address()?;
    let alg_id = ks.parsed_alg_id()?;
    if !pqc_types::attestation_lt::is_lt_envelope_alg(alg_id) {
        bail!("a long-lived attestation needs an ML-DSA-65 or ML-DSA-87 wallet");
    }

    let (chain_id, height, fork_digest) = node.status().await?;
    check_same_chain(&ks.chain_id_bytes()?, &chain_id)?;
    node.wait_until_settled(&hex::encode(sender)).await?;
    let account = node
        .account(&sender)
        .await?
        .context("this account does not exist on the node yet: fund it first (faucet)")?;

    // The co-signing key the account holds on chain must be this wallet's.
    let cosig_key = account
        .keys
        .iter()
        .filter(|k| k.alg_id == AlgId::SlhDsaShake192s.as_u16() && k.status != "revoked")
        .max_by_key(|k| k.key_version)
        .context("the account has no SLH-DSA-SHAKE-192s key: run `pqcd wallet lt-key-add` first")?;
    if cosig_key.allowed_tx_types & allowed_tx::ATTESTATION == 0 {
        bail!("the account's SLH-DSA key may not sign attestations");
    }
    if cosig_key.status != "active" && cosig_key.valid_from_height > height {
        bail!(
            "the co-signing key becomes active at height {} (now {}): wait and retry",
            cosig_key.valid_from_height,
            height
        );
    }

    let payload = AttestationCreateLtPayload {
        subject: subject.unwrap_or(sender),
        attestation_type,
        fingerprint_alg,
        fingerprint,
        schema_id,
        metadata_hash,
        expires_at_height,
        cosig_alg_id: AlgId::SlhDsaShake192s,
        cosig_key_version: cosig_key.key_version,
        // Placeholder of the final length, so the fee can be computed before
        // the wallet spends a second or two producing the real one.
        cosignature: vec![0u8; 16_224],
        previous,
        links: {
            // One encoding: ascending by (relation, target), no duplicates.
            links.sort_unstable();
            links.dedup();
            if links.len() > pqc_types::attestation_lt::MAX_LINKS {
                bail!(
                    "an attestation carries at most {} links",
                    pqc_types::attestation_lt::MAX_LINKS
                );
            }
            links
        },
    };
    if payload.has_relations() && !node.object_relations_active().await? {
        bail!(
            "this network does not accept --previous and --link yet: they come with rules \
             version 9 (see `rules_version` and `next_upgrade` in /v1/status)"
        );
    }
    // A transaction the chain refuses at execution is dropped without a
    // word: say here what it would refuse.
    if let Some(previous) = payload.previous {
        let id = hex::encode(previous);
        let found = node
            .get_json(&format!("/v1/attestations/{id}"))
            .await?
            .with_context(|| format!("--previous: attestation {id} is not on this chain"))?;
        if found["long_term"].is_null() {
            bail!("--previous: attestation {id} is not a long-lived attestation");
        }
        if found["issuer"].as_str() != Some(hex::encode(sender).as_str()) {
            bail!("--previous: attestation {id} belongs to another account; only its author publishes its next version");
        }
        if !found["revoked_at_height"].is_null() {
            bail!("--previous: attestation {id} is revoked: the object ends there");
        }
        if found["expires_at_height"]
            .as_u64()
            .is_some_and(|expires| expires <= height.saturating_add(1))
        {
            bail!("--previous: attestation {id} has expired");
        }
        if let Some(successor) = found["successor"].as_str() {
            bail!(
                "--previous: attestation {id} already has a next version, {successor}; the last \
                 version of the object is {}",
                found["head"].as_str().unwrap_or(successor)
            );
        }
    }
    for (_, target) in &payload.links {
        let id = hex::encode(target);
        let found = node
            .get_json(&format!("/v1/attestations/{id}"))
            .await?
            .with_context(|| format!("--link: attestation {id} is not on this chain"))?;
        if !found["revoked_at_height"].is_null() {
            bail!("--link: attestation {id} is revoked");
        }
    }
    let mut tx = Transaction {
        tx_version: 1,
        chain_id,
        msg_type: MsgType::AttestationCreateLt,
        sender: Address(sender),
        nonce: account.nonce,
        fee: u64::MAX,
        fee_tip: 0,
        gas_limit: GAS_LIMIT_ATTEST_LT,
        payload: payload.encode(),
        sig_alg_id: alg_id,
        sig_key_version: 1,
        signature: vec![],
    };
    tx.fee = match fee_override {
        Some(fee) => fee,
        None => {
            let sized = pqc_tx::codec::encode_tx(&tx)
                .map_err(|e| anyhow::anyhow!("failed to encode tx: {e}"))?;
            fee_with_margin(
                &tx,
                sized.len() + ml_dsa_signature_len(alg_id),
                &node.fee_params().await?,
            )
        }
    };
    Ok(PreparedAttestation {
        node,
        ks,
        tx,
        payload,
        fork_digest,
        fingerprint_alg,
        cosig_key_version: cosig_key.key_version,
        batch,
        balance: account.balance,
    })
}

/// Build, sign and submit the `attestation_create_lt` of a request. Returns
/// as soon as the node has accepted the transaction: the caller waits for
/// the block. Prints what was signed.
pub(crate) async fn attest_lt_submit(mut req: AttestLtRequest) -> Result<SubmittedAttestation> {
    let given = req.passphrase.take();
    let prepared = attest_lt_prepare(req).await?;
    let passphrase = passphrase_of(given)?;
    let submitted = prepared.sign_and_submit(&passphrase).await?;
    println!(
        "fingerprint ({}): {}",
        submitted.fingerprint_alg.name(),
        hex::encode(&submitted.fingerprint)
    );
    println!(
        "signatures: 0x{:04x} (envelope, key version 1) + SLH-DSA-SHAKE-192s (co-signature, key version {})",
        submitted.envelope_alg_id.as_u16(),
        submitted.cosig_key_version
    );
    println!("fee: {}", submitted.fee);
    println!("attestation_id: {}", hex::encode(submitted.tx_hash));
    Ok(submitted)
}

/// `pqcd wallet attest-lt` — anchor a long-lived attestation: a 384-bit or
/// 512-bit fingerprint, signed with the account's ML-DSA key and co-signed
/// with its SLH-DSA key.
/// What `attest-lt` is asked to anchor, after the command line is read.
pub(crate) struct AttestLtRequest {
    pub(crate) keystore: String,
    pub(crate) node_url: Option<String>,
    pub(crate) file: Option<String>,
    pub(crate) fingerprint_hex: Option<String>,
    pub(crate) batch_path: Option<String>,
    /// A file or a folder to anchor by its imprint.
    pub(crate) object_path: Option<String>,
    /// The attestation this one is the next version of (rules version 9).
    pub(crate) previous: Option<[u8; 32]>,
    /// `(relation, target)`: what this object refers to (rules version 9).
    pub(crate) links: Vec<(u16, [u8; 32])>,
    pub(crate) hash_set: bool,
    pub(crate) schema_set: bool,
    pub(crate) hash_name: String,
    pub(crate) type_name: String,
    pub(crate) subject: Option<[u8; 32]>,
    pub(crate) schema_id: [u8; 32],
    pub(crate) metadata_hash: Option<[u8; 32]>,
    pub(crate) expires_at_height: Option<u64>,
    pub(crate) fee_override: Option<u64>,
    /// The passphrase of the keystore, when the caller already holds it (the
    /// graphical interface). `None`: `VIPER_PASSPHRASE`, or the terminal.
    pub(crate) passphrase: Option<zeroize::Zeroizing<String>>,
}

impl AttestLtRequest {
    pub(crate) fn new(keystore: &str) -> Self {
        Self {
            keystore: keystore.to_string(),
            node_url: None,
            file: None,
            fingerprint_hex: None,
            batch_path: None,
            object_path: None,
            previous: None,
            links: Vec::new(),
            hash_set: false,
            schema_set: false,
            hash_name: "sha3-384".to_string(),
            type_name: "document_notarization".to_string(),
            subject: None,
            schema_id: [0u8; 32],
            metadata_hash: None,
            expires_at_height: None,
            fee_override: None,
            passphrase: None,
        }
    }
}

/// A long-lived attestation the node accepted into its pool.
pub(crate) struct SubmittedAttestation {
    pub(crate) node: Node,
    /// The transaction hash, which is the attestation id.
    pub(crate) tx_hash: [u8; 32],
    pub(crate) chain_name: String,
    /// The batch that was anchored, when the request named one.
    pub(crate) batch: Option<super::batch::LoadedBatch>,
    /// The fee the transaction offered, in venom.
    pub(crate) fee: u64,
    pub(crate) fingerprint: Vec<u8>,
    pub(crate) fingerprint_alg: FingerprintAlg,
    pub(crate) envelope_alg_id: AlgId,
    pub(crate) cosig_key_version: u32,
}

pub async fn cmd_wallet_attest_lt(args: &[String]) -> Result<()> {
    let (req, wait_secs) = parse_attest_args(args, ATTEST_LT_USAGE)?;
    attest_lt_and_report(req, wait_secs).await
}

/// `pqcd wallet attest` — anchor an attestation. Without `--short-hash` this
/// is `attest-lt`: the long-lived profile is what a wallet writes unless it
/// is told otherwise (`KNOWN-ISSUES.md` R-20). With `--short-hash` it writes
/// the short `attestation_create` (`0x0100`): a 256-bit hash, one signature.
pub async fn cmd_wallet_attest(args: &[String]) -> Result<()> {
    let short = args.iter().skip(4).any(|a| a == SHORT_HASH_FLAG);
    let rest: Vec<String> = args
        .iter()
        .enumerate()
        .filter(|(i, a)| *i < 4 || a.as_str() != SHORT_HASH_FLAG)
        .map(|(_, a)| a.clone())
        .collect();
    let (req, wait_secs) = parse_attest_args(&rest, ATTEST_USAGE)?;
    if !short {
        return attest_lt_and_report(req, wait_secs).await;
    }
    eprintln!("{SHORT_HASH_WARNING}");
    let (node, tx_hash) = attest_short_submit(req).await?;
    report_inclusion(&node, &tx_hash, wait_secs).await
}

/// Build, sign and submit the short `attestation_create` (`0x0100`) of a
/// request made with `--short-hash`.
async fn attest_short_submit(req: AttestLtRequest) -> Result<(Node, [u8; 32])> {
    use pqcd::wallet::Keystore;
    use sha3::Digest as _;

    if req.batch_path.is_some() || req.object_path.is_some() || req.hash_set {
        bail!(
            "{SHORT_HASH_FLAG} writes one SHA3-256 hash: it does not go with --batch, --object or --hash. \
             Drop {SHORT_HASH_FLAG} for the long-lived profile\n{ATTEST_USAGE}"
        );
    }
    let node = Node::new(&req.node_url.context("--node <url> is required")?);
    let attestation_type = parse_attestation_type(&req.type_name)?;
    let content_hash: [u8; 32] = match (&req.file, &req.fingerprint_hex) {
        (Some(path), None) => {
            let bytes = std::fs::read(path).with_context(|| format!("failed to read {path}"))?;
            sha3::Sha3_256::digest(&bytes).into()
        }
        (None, Some(hexval)) => parse_hex32(hexval, "--fingerprint")?,
        _ => bail!("give exactly one of --file and --fingerprint\n{ATTEST_USAGE}"),
    };

    let ks = Keystore::load(std::path::Path::new(&req.keystore))?;
    let sender = ks.address()?;
    let passphrase = read_passphrase()?;
    let (chain_id, height, fork_digest) = node.status().await?;
    check_same_chain(&ks.chain_id_bytes()?, &chain_id)?;
    node.wait_until_settled(&hex::encode(sender)).await?;
    let account = node
        .account(&sender)
        .await?
        .context("this account does not exist on the node yet: fund it first (faucet)")?;
    // The composite key when the wallet has one that is active (ADR-088).
    let (alg_id, sig_key_version) = signing_key_now(&ks, &account, height)?;

    let mut tx = Transaction {
        tx_version: 1,
        chain_id,
        msg_type: MsgType::AttestationCreate,
        sender: Address(sender),
        nonce: account.nonce,
        fee: u64::MAX,
        fee_tip: 0,
        gas_limit: GAS_LIMIT_ATTEST_SHORT,
        payload: pqc_types::attestation_lt::encode_short_attestation_payload(
            &req.subject.unwrap_or(sender),
            attestation_type,
            &content_hash,
            &req.schema_id,
            req.metadata_hash.as_ref(),
            req.expires_at_height,
        ),
        sig_alg_id: alg_id,
        sig_key_version,
        signature: vec![],
    };
    tx.fee = match req.fee_override {
        Some(fee) => fee,
        None => {
            let sized = pqc_tx::codec::encode_tx(&tx)
                .map_err(|e| anyhow::anyhow!("failed to encode tx: {e}"))?;
            fee_with_margin(
                &tx,
                sized.len() + ml_dsa_signature_len(alg_id),
                &node.fee_params().await?,
            )
        }
    };
    let unsigned = pqc_tx::codec::encode_tx(&tx)
        .map_err(|e| anyhow::anyhow!("failed to encode unsigned tx: {e}"))?;
    let signed = ks.sign_transaction(&passphrase, &fork_digest, &unsigned)?;
    let tx_hash = node.submit(&signed).await?;

    println!("content hash (SHA3-256): {}", hex::encode(content_hash));
    println!(
        "signatures: 0x{:04x} (envelope, key version 1); no co-signature",
        alg_id.as_u16()
    );
    println!("profile: short (attestation_create, 0x0100), not the long-lived profile");
    println!("fee: {}", tx.fee);
    println!("attestation_id: {}", hex::encode(tx_hash));
    Ok((node, tx_hash))
}

/// The flags `attest-lt` and `attest` share.
fn parse_attest_args(args: &[String], usage: &str) -> Result<(AttestLtRequest, u64)> {
    let mut req = AttestLtRequest::new(args.get(3).context(usage.to_string())?);
    let mut wait_secs: u64 = 60;
    let mut i = 4;
    while i < args.len() {
        let flag = args[i].as_str();
        let value = flag_value(args, i, flag)?;
        match flag {
            "--node" => req.node_url = Some(value.to_string()),
            "--file" => req.file = Some(value.to_string()),
            "--fingerprint" => req.fingerprint_hex = Some(value.to_string()),
            "--batch" => req.batch_path = Some(value.to_string()),
            "--object" => req.object_path = Some(value.to_string()),
            "--previous" => req.previous = Some(parse_hex32(value, "--previous")?),
            "--link" => req.links.push(parse_link(value)?),
            "--hash" => {
                req.hash_set = true;
                req.hash_name = value.to_string();
            }
            "--type" => req.type_name = value.to_string(),
            "--subject" => req.subject = Some(parse_hex32(value, flag)?),
            "--schema" => {
                req.schema_set = true;
                req.schema_id = parse_hex32(value, flag)?;
            }
            "--metadata-hash" => req.metadata_hash = Some(parse_hex32(value, flag)?),
            "--expires-at" => {
                req.expires_at_height = Some(
                    value
                        .parse()
                        .context("--expires-at must be a block height")?,
                );
            }
            "--fee" => req.fee_override = Some(value.parse().context("--fee must be an integer")?),
            "--wait-secs" => {
                wait_secs = value
                    .parse()
                    .context("--wait-secs must be a number of seconds")?;
            }
            _ => bail!("unknown flag: {flag}\n{usage}"),
        }
        i += 2;
    }
    Ok((req, wait_secs))
}

async fn attest_lt_and_report(req: AttestLtRequest, wait_secs: u64) -> Result<()> {
    let batch_path = req.batch_path.clone();
    let SubmittedAttestation {
        node,
        tx_hash,
        chain_name,
        batch,
        ..
    } = attest_lt_submit(req).await?;
    let (Some(batch), Some(batch_path)) = (batch, batch_path) else {
        return report_inclusion(&node, &tx_hash, wait_secs).await;
    };

    // A batch: once the attestation is in a block, name it in every proof,
    // so a document's owner needs nothing but the document and its proof.
    println!("documents in the batch: {}", batch.documents);
    let dir = std::path::Path::new(&batch_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    println!("tx_hash: {}", hex::encode(tx_hash));
    if wait_secs > 0 && node.wait_for(&tx_hash, wait_secs).await? {
        println!("included in a block");
        let stamped = super::batch::stamp_batch(dir, &chain_name, &tx_hash)?;
        println!("stamped: {stamped} proofs under {}", dir.display());
    } else {
        println!(
            "not seen in a block yet. Once /v1/attestations/{} answers, run:\n  pqcd batch stamp {} --attestation {} --chain {chain_name}",
            hex::encode(tx_hash),
            dir.display(),
            hex::encode(tx_hash)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_of_a_file_matches_the_known_vectors() {
        let dir = std::env::temp_dir().join(format!("pqcd-lt-fp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("abc.txt");
        std::fs::write(&path, b"abc").expect("write");

        // FIPS 202 / FIPS 180-4 test vectors for the message "abc".
        let cases = [
            (
                FingerprintAlg::Sha3_384,
                "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25",
            ),
            (
                FingerprintAlg::Sha384,
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
            ),
            (
                FingerprintAlg::Sha3_512,
                "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
            ),
            (
                FingerprintAlg::Sha512,
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            ),
        ];
        for (alg, expected) in cases {
            let got = fingerprint_file(&path, alg).expect("fingerprint");
            assert_eq!(got.len(), alg.digest_len());
            assert_eq!(hex::encode(got), expected, "{}", alg.name());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn names_parse_and_unknown_ones_are_refused() {
        assert_eq!(
            parse_fingerprint_alg("sha3-384").ok(),
            Some(FingerprintAlg::Sha3_384)
        );
        assert!(parse_fingerprint_alg("sha-256").is_err());
        assert_eq!(
            parse_attestation_type("document_notarization").ok(),
            Some(2)
        );
        assert_eq!(parse_attestation_type("0x0004").ok(), Some(4));
        assert!(parse_attestation_type("nonsense").is_err());
        assert!(parse_hex32("00", "--subject").is_err());
        assert_eq!(
            parse_hex32(&"ab".repeat(32), "--subject").ok(),
            Some([0xAB; 32])
        );
    }

    #[test]
    fn the_fee_grows_with_the_co_signature_and_carries_a_margin() {
        let params = FeeParams {
            base_fee: 100,
            byte_fee: 1,
            sigverify_fee_v_b: 1_000,
            sigverify_fee_v_c: 58_000,
            exec_fee_per_gas: 10,
            ..FeeParams::default()
        };
        let tx = Transaction {
            tx_version: 1,
            chain_id: b"t".to_vec(),
            msg_type: MsgType::AttestationCreateLt,
            sender: Address([1; 32]),
            nonce: 0,
            fee: 0,
            fee_tip: 0,
            gas_limit: GAS_LIMIT_ATTEST_LT,
            payload: vec![],
            sig_alg_id: AlgId::MlDsa65,
            sig_key_version: 1,
            signature: vec![],
        };
        let required = required_fee_breakdown(&tx, 20_000, &params, 0).total();
        assert_eq!(
            required,
            100 + 20_000 + 1_000 + 58_000 + 10 * GAS_LIMIT_ATTEST_LT
        );
        let fee = fee_with_margin(&tx, 20_000, &params);
        assert_eq!(fee, required + required * FEE_MARGIN_PERCENT / 100);
    }
    #[test]
    fn a_fresh_tip_is_accepted_and_an_old_one_refused() {
        assert!(stale_tip_error(100, 0, 0).is_none());
        assert!(stale_tip_error(100, STALE_TIP_SECS, 0).is_none());
        // An idle heartbeat of 60 s makes a tip up to 60 s older normal.
        assert!(stale_tip_error(100, STALE_TIP_SECS + 60, 60).is_none());
        assert!(stale_tip_error(100, STALE_TIP_SECS + 61, 60).is_some());
        let msg = stale_tip_error(100, STALE_TIP_SECS + 1, 0).expect("stale");
        assert!(msg.contains("height 100") && msg.contains("121s old"));
    }
}
