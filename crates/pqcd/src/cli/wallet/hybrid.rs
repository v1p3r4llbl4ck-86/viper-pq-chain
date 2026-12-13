// SPDX-License-Identifier: BUSL-1.1
//! `pqcd wallet register-classical-key` and `pqcd wallet hybrid-status`:
//! what a validator operator runs before rules version 6 (ADR-088).
//!
//! From rules version 6 every proposal and vote is a composite signature,
//! ML-DSA-65 and ECDSA P-384. The P-384 key comes from the seed the
//! operator's keystore already holds (the validator's consensus seed), so
//! there is no new secret to generate, store or back up: the command
//! derives the public key, proves possession of both keys and registers it.

use anyhow::{bail, Context, Result};
use pqc_crypto::alg::AlgId;
use pqc_types::{
    account::Address,
    classical_key_registration_preimage,
    transaction::{MsgType, Transaction},
    RegisterClassicalKeyPayload,
};
use zeroize::Zeroize;

use super::long_term::{fee_with_margin, flag_value, ml_dsa_signature_len, read_passphrase, Node};

const REGISTER_USAGE: &str = "Usage: pqcd wallet register-classical-key <validator-keystore> \
--node <url> [--fee <venom>] [--gas-limit <n>] [--wait-secs <n>]";
const STATUS_USAGE: &str = "Usage: pqcd wallet hybrid-status --node <url> [--json]";

/// Gas limit of the registration: it uses 40.
const GAS_LIMIT_REGISTER: u64 = 200;

/// `pqcd wallet register-classical-key` — derive the validator's ECDSA
/// P-384 key from its keystore and register it on chain.
pub async fn cmd_wallet_register_classical_key(args: &[String]) -> Result<()> {
    use pqcd::wallet::Keystore;

    let ks_path = args.get(3).context(REGISTER_USAGE)?;
    let mut node_url: Option<String> = None;
    let mut fee_override: Option<u64> = None;
    let mut gas_limit = GAS_LIMIT_REGISTER;
    let mut wait_secs: u64 = 120;
    let mut i = 4;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--node" => node_url = Some(flag_value(args, i, flag)?.to_string()),
            "--fee" => {
                fee_override = Some(
                    flag_value(args, i, flag)?
                        .parse()
                        .context("--fee must be an integer (venom)")?,
                );
            }
            "--gas-limit" => {
                gas_limit = flag_value(args, i, flag)?
                    .parse()
                    .context("--gas-limit must be an integer")?;
            }
            "--wait-secs" => {
                wait_secs = flag_value(args, i, flag)?
                    .parse()
                    .context("--wait-secs must be a number of seconds")?;
            }
            _ => bail!("unknown flag: {flag}\n{REGISTER_USAGE}"),
        }
        i += 2;
    }
    let node = Node::new(&node_url.context("--node <url> is required")?);

    let ks = Keystore::load(std::path::Path::new(ks_path))?;
    let operator = ks.address()?;
    let alg_id = ks.parsed_alg_id()?;
    if alg_id != AlgId::MlDsa65 {
        bail!(
            "this keystore is {alg_id:?}: composite consensus signatures are defined for an \
             ML-DSA-65 consensus key"
        );
    }
    let consensus_pk = ks.public_key_bytes()?;

    let status = node
        .get_json("/v1/status")
        .await?
        .context("node has no /v1/status")?;
    let (chain_id, _height, fork_digest) = node.status().await?;
    if ks.chain_id_bytes()? != chain_id {
        bail!("this keystore belongs to another network than the node's");
    }
    let hybrid = &status["hybrid"];
    if hybrid.is_null() {
        bail!("this node is older than v0.16.0: it knows nothing of classical keys");
    }
    if hybrid["classical_keys_accepted"].as_bool() != Some(true) {
        bail!(
            "this network does not accept classical keys yet: they come with rules version 5 \
             (now {}, next upgrade {})",
            status["rules_version"],
            status["next_upgrade"]
        );
    }

    // The validator, and the consensus key the chain has for it: the proof
    // is made with that key.
    let validator = node
        .get_json(&format!("/v1/validators/{}", hex::encode(operator)))
        .await?
        .context("this keystore's address is not a validator on this network")?;
    let on_chain_pk = validator["data"]["consensus_pk_hex"].as_str().unwrap_or("");
    if !on_chain_pk.eq_ignore_ascii_case(&hex::encode(&consensus_pk)) {
        bail!(
            "the consensus key the chain has for this validator is not this keystore's key \
             (rotated?): run the command with the keystore of the current consensus key"
        );
    }

    let passphrase = read_passphrase()?;
    let mut seed = ks.decrypt_seed(&passphrase)?;
    let classical_pk = pqc_crypto::ecdsa_p384_public_key_from_seed(&seed);
    let classical_pk = match classical_pk {
        Ok(pk) => pk,
        Err(e) => {
            seed.zeroize();
            bail!("deriving the ECDSA P-384 key: {e}");
        }
    };

    if validator["data"]["classical_pk_hex"]
        .as_str()
        .is_some_and(|pk| pk.eq_ignore_ascii_case(&hex::encode(&classical_pk)))
    {
        seed.zeroize();
        println!(
            "the classical key of this validator is already registered: {}",
            hex::encode(&classical_pk)
        );
        return Ok(());
    }

    // One composite signature by both keys: the consensus key says "this
    // is my classical key", the classical key proves it is held.
    let preimage = classical_key_registration_preimage(
        &fork_digest,
        &Address(operator),
        AlgId::MlDsa65EcdsaP384.as_u16(),
        &consensus_pk,
        &classical_pk,
    );
    let proof = pqc_crypto::composite_sign_hedged_with_seeds(&seed, &seed, &preimage);
    seed.zeroize();
    let proof = proof.map_err(|e| anyhow::anyhow!("signing the registration proof: {e}"))?;

    node.wait_until_settled(&hex::encode(operator)).await?;
    let account = node
        .account(&operator)
        .await?
        .context("the operator account does not exist on the node")?;
    let mut tx = Transaction {
        tx_version: 1,
        chain_id,
        msg_type: MsgType::ValidatorRegisterClassicalKey,
        sender: Address(operator),
        nonce: account.nonce,
        fee: u64::MAX,
        fee_tip: 0,
        gas_limit,
        payload: RegisterClassicalKeyPayload {
            composite_alg_id: AlgId::MlDsa65EcdsaP384.as_u16(),
            classical_pk: classical_pk.clone(),
            proof,
        }
        .encode(),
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

    println!("validator: {}", hex::encode(operator));
    println!(
        "classical key (ECDSA P-384): {}",
        hex::encode(&classical_pk)
    );
    println!("fee: {}", tx.fee);
    println!("tx_hash: {}", hex::encode(tx_hash));
    if wait_secs == 0 {
        return Ok(());
    }
    if !node.wait_for(&tx_hash, wait_secs).await? {
        bail!(
            "not in a block after {wait_secs}s: check /v1/txs/{} and `pqcd wallet \
             hybrid-status`",
            hex::encode(tx_hash)
        );
    }
    println!("included in a block: the validator is ready for rules version 6");
    println!(
        "the node signs with this key by itself: its keystore holds the same seed. Check \
         `pqcd wallet hybrid-status --node <url of the validator's own node>`"
    );
    Ok(())
}

/// `pqcd wallet hybrid-status` — which validators are ready for rules
/// version 6, from `hybrid` of `/v1/status`. Exit code 1 when the ready
/// ones do not make a quorum, or when the node asked cannot sign.
pub async fn cmd_wallet_hybrid_status(args: &[String]) -> Result<()> {
    let mut node_url: Option<String> = None;
    let mut json = false;
    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--node" => {
                node_url = Some(flag_value(args, i, "--node")?.to_string());
                i += 2;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            flag => bail!("unknown flag: {flag}\n{STATUS_USAGE}"),
        }
    }
    let node = Node::new(&node_url.context(STATUS_USAGE)?);
    let status = node
        .get_json("/v1/status")
        .await?
        .context("node has no /v1/status")?;
    let hybrid = &status["hybrid"];
    if hybrid.is_null() {
        bail!("this node is older than v0.16.0: it knows nothing of hybrid signatures");
    }
    if json {
        println!("{}", serde_json::to_string_pretty(hybrid)?);
    } else {
        println!(
            "height {}, rules version {}",
            status["height"], status["rules_version"]
        );
        match (
            hybrid["active"].as_bool().unwrap_or(false),
            hybrid["activation_height"].as_u64(),
        ) {
            (true, _) => println!(
                "hybrid consensus signatures: IN FORCE since height {}",
                hybrid["since_height"]
            ),
            (false, Some(at)) => println!(
                "hybrid consensus signatures: scheduled at height {at} ({} blocks from now)",
                at.saturating_sub(status["height"].as_u64().unwrap_or(0))
            ),
            (false, None) => println!("hybrid consensus signatures: not scheduled on this node"),
        }
        println!(
            "classical keys accepted: {}",
            hybrid["classical_keys_accepted"]
        );
        for v in hybrid["validators"].as_array().into_iter().flatten() {
            println!(
                "  {} {:<24} {}",
                v["operator"].as_str().unwrap_or("?"),
                v["node_id"].as_str().unwrap_or("?"),
                if v["ready"].as_bool() == Some(true) {
                    format!("READY (registered at height {})", v["registered_at_height"])
                } else {
                    "NOT READY: no classical key".to_string()
                }
            );
        }
        println!(
            "ready: {} of {} active validators; quorum {}: {}",
            hybrid["ready_validators"],
            hybrid["active_validators"],
            hybrid["quorum"],
            if hybrid["quorum_ready"].as_bool() == Some(true) {
                "reached"
            } else {
                "NOT REACHED"
            }
        );
        for l in hybrid["local"].as_array().into_iter().flatten() {
            println!(
                "this node, validator {}: {}",
                l["operator"].as_str().unwrap_or("?"),
                match l["reason"].as_str() {
                    None => "can sign".to_string(),
                    Some(reason) => format!("CANNOT SIGN: {reason}"),
                }
            );
        }
    }
    let all_ready = hybrid["ready_validators"] == hybrid["active_validators"];
    if hybrid["refusing_to_sign"].as_bool() == Some(true) {
        bail!("this node's validator cannot sign under the rules in force");
    }
    if hybrid["quorum_ready"].as_bool() != Some(true) {
        bail!("the ready validators do not make a quorum");
    }
    if !all_ready && !json {
        println!("warning: not every active validator is ready");
    }
    Ok(())
}
