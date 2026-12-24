// SPDX-License-Identifier: BUSL-1.1
//! `pqcd wallet delegate | undelegate | set-commission | delegations`:
//! delegation and commission, rules version 13 (ADR-109).
//!
//! The coins are test coins of a test network: delegating bonds them to a
//! validator, where they count towards its admission and earn a share of
//! the fees it is paid; undelegating returns them after the unbonding
//! period. A slash of the validator takes the same fraction of them.

use anyhow::{bail, Context, Result};
use pqc_types::{
    account::Address,
    staking::{DelegationPayload, SetCommissionPayload},
    transaction::{MsgType, Transaction},
};

use super::long_term::{
    fee_with_margin, flag_value, ml_dsa_signature_len, parse_hex32, read_passphrase, Node,
};

const DELEGATE_USAGE: &str = "Usage: pqcd wallet delegate <keystore> --node <url> \
--validator <hex32> --amount <venom> [--fee <venom>] [--gas-limit <n>] [--wait-secs <n>]";
const UNDELEGATE_USAGE: &str = "Usage: pqcd wallet undelegate <keystore> --node <url> \
--validator <hex32> --amount <venom> [--fee <venom>] [--gas-limit <n>] [--wait-secs <n>]";
const COMMISSION_USAGE: &str = "Usage: pqcd wallet set-commission <validator-keystore> \
--node <url> --bps <0..5000> [--fee <venom>] [--gas-limit <n>] [--wait-secs <n>]";
const DELEGATIONS_USAGE: &str = "Usage: pqcd wallet delegations --node <url> \
(--account <hex32> | --validator <hex32>) [--json]";

/// Gas limit of the three transactions: they use 10 at most.
const GAS_LIMIT_STAKING: u64 = 100;

struct TxFlags {
    node: Node,
    fee: Option<u64>,
    gas_limit: u64,
    wait_secs: u64,
    validator: Option<[u8; 32]>,
    amount: Option<u128>,
    bps: Option<u16>,
}

fn parse_tx_flags(args: &[String], usage: &str) -> Result<TxFlags> {
    let mut node_url: Option<String> = None;
    let mut flags = TxFlags {
        node: Node::new(""),
        fee: None,
        gas_limit: GAS_LIMIT_STAKING,
        wait_secs: 60,
        validator: None,
        amount: None,
        bps: None,
    };
    let mut i = 4;
    while i < args.len() {
        let flag = args[i].as_str();
        let value = flag_value(args, i, flag)?;
        match flag {
            "--node" => node_url = Some(value.to_string()),
            "--fee" => flags.fee = Some(value.parse().context("--fee must be venom")?),
            "--gas-limit" => {
                flags.gas_limit = value.parse().context("--gas-limit must be an integer")?;
            }
            "--wait-secs" => {
                flags.wait_secs = value.parse().context("--wait-secs must be seconds")?;
            }
            "--validator" => flags.validator = Some(parse_hex32(value, flag)?),
            "--amount" => {
                flags.amount = Some(value.parse().context("--amount must be venom")?);
            }
            "--bps" => {
                flags.bps = Some(value.parse().context("--bps must be 0 to 5000")?);
            }
            _ => bail!("unknown flag: {flag}\n{usage}"),
        }
        i += 2;
    }
    flags.node = Node::new(&node_url.with_context(|| format!("--node is required\n{usage}"))?);
    Ok(flags)
}

/// Sign, submit and (optionally) wait for a staking transaction.
async fn send(
    ks_path: &str,
    flags: &TxFlags,
    msg_type: MsgType,
    payload: Vec<u8>,
) -> Result<([u8; 32], [u8; 32])> {
    use pqcd::wallet::Keystore;

    let ks = Keystore::load(std::path::Path::new(ks_path))?;
    let sender = ks.address()?;
    let alg_id = ks.parsed_alg_id()?;
    let node = &flags.node;
    let (chain_id, _height, fork_digest) = node.status().await?;
    if ks.chain_id_bytes()? != chain_id {
        bail!("this keystore belongs to another network than the node's");
    }
    let passphrase = read_passphrase()?;
    node.wait_until_settled(&hex::encode(sender)).await?;
    let account = node
        .account(&sender)
        .await?
        .context("the account does not exist on the node")?;
    let mut tx = Transaction {
        tx_version: 1,
        chain_id,
        msg_type,
        sender: Address(sender),
        nonce: account.nonce,
        fee: u64::MAX,
        fee_tip: 0,
        gas_limit: flags.gas_limit,
        payload,
        sig_alg_id: alg_id,
        sig_key_version: 1,
        signature: vec![],
    };
    tx.fee = match flags.fee {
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
    println!("sender: {}", hex::encode(sender));
    println!("fee: {}", tx.fee);
    println!("tx_hash: {}", hex::encode(tx_hash));
    if flags.wait_secs > 0 && !node.wait_for(&tx_hash, flags.wait_secs).await? {
        bail!(
            "not in a block after {}s: check /v1/txs/{}",
            flags.wait_secs,
            hex::encode(tx_hash)
        );
    }
    Ok((sender, tx_hash))
}

/// `pqcd wallet delegate` — bond test coins to a validator.
pub async fn cmd_wallet_delegate(args: &[String]) -> Result<()> {
    let ks_path = args.get(3).context(DELEGATE_USAGE)?;
    let flags = parse_tx_flags(args, DELEGATE_USAGE)?;
    let payload = DelegationPayload {
        validator: flags.validator.context(DELEGATE_USAGE)?,
        amount: flags.amount.context(DELEGATE_USAGE)?,
    };
    send(ks_path, &flags, MsgType::Delegate, payload.encode()).await?;
    if flags.wait_secs > 0 {
        println!(
            "delegated {} venom to {}: see `pqcd wallet delegations --validator {}`",
            payload.amount,
            hex::encode(payload.validator),
            hex::encode(payload.validator)
        );
    }
    Ok(())
}

/// `pqcd wallet undelegate` — start the unbonding of part of a delegation.
pub async fn cmd_wallet_undelegate(args: &[String]) -> Result<()> {
    let ks_path = args.get(3).context(UNDELEGATE_USAGE)?;
    let flags = parse_tx_flags(args, UNDELEGATE_USAGE)?;
    let payload = DelegationPayload {
        validator: flags.validator.context(UNDELEGATE_USAGE)?,
        amount: flags.amount.context(UNDELEGATE_USAGE)?,
    };
    let (sender, _) = send(ks_path, &flags, MsgType::Undelegate, payload.encode()).await?;
    if flags.wait_secs > 0 {
        println!(
            "unbonding: the amount returns to the account at its release height, see \
             `pqcd wallet delegations --account {}`",
            hex::encode(sender)
        );
    }
    Ok(())
}

/// `pqcd wallet set-commission` — the share of its fee earnings a
/// validator keeps.
pub async fn cmd_wallet_set_commission(args: &[String]) -> Result<()> {
    let ks_path = args.get(3).context(COMMISSION_USAGE)?;
    let flags = parse_tx_flags(args, COMMISSION_USAGE)?;
    let payload = SetCommissionPayload {
        commission_bps: flags.bps.context(COMMISSION_USAGE)?,
    };
    send(
        ks_path,
        &flags,
        MsgType::ValidatorSetCommission,
        payload.encode(),
    )
    .await?;
    if flags.wait_secs > 0 {
        println!("commission set to {} bps", payload.commission_bps);
    }
    Ok(())
}

/// `pqcd wallet delegations` — read the delegations of an account or of a
/// validator.
pub async fn cmd_wallet_delegations(args: &[String]) -> Result<()> {
    let mut node_url: Option<String> = None;
    let mut account: Option<[u8; 32]> = None;
    let mut validator: Option<[u8; 32]> = None;
    let mut json = false;
    let mut i = 3;
    while i < args.len() {
        let flag = args[i].as_str();
        if flag == "--json" {
            json = true;
            i += 1;
            continue;
        }
        let value = flag_value(args, i, flag)?;
        match flag {
            "--node" => node_url = Some(value.to_string()),
            "--account" => account = Some(parse_hex32(value, flag)?),
            "--validator" => validator = Some(parse_hex32(value, flag)?),
            _ => bail!("unknown flag: {flag}\n{DELEGATIONS_USAGE}"),
        }
        i += 2;
    }
    let node = Node::new(&node_url.context(DELEGATIONS_USAGE)?);
    let path = match (account, validator) {
        (Some(a), None) => format!("/v1/accounts/{}/delegations", hex::encode(a)),
        (None, Some(v)) => format!("/v1/validators/{}/delegations", hex::encode(v)),
        _ => bail!("give one of --account or --validator\n{DELEGATIONS_USAGE}"),
    };
    let body = node
        .get_json(&path)
        .await?
        .context("not found (no such validator, or a node older than v0.37.0)")?;
    let data = &body["data"];
    if json {
        println!("{}", serde_json::to_string_pretty(data)?);
        return Ok(());
    }
    if validator.is_some() {
        println!("validator: {}", data["validator"].as_str().unwrap_or(""));
        println!("status: {}", data["status"].as_str().unwrap_or(""));
        println!(
            "self-bond: {} venom",
            data["self_bond"].as_str().unwrap_or("0")
        );
        println!(
            "delegated: {} venom",
            data["delegated"].as_str().unwrap_or("0")
        );
        println!("power: {} venom", data["power"].as_str().unwrap_or("0"));
        println!("commission: {} bps", data["commission_bps"]);
        for d in data["delegations"].as_array().into_iter().flatten() {
            println!(
                "  delegation {} {} venom",
                d["delegator"].as_str().unwrap_or(""),
                d["amount"].as_str().unwrap_or("0")
            );
        }
    } else {
        println!("account: {}", data["delegator"].as_str().unwrap_or(""));
        for d in data["delegations"].as_array().into_iter().flatten() {
            println!(
                "  delegation to {} {} venom",
                d["validator"].as_str().unwrap_or(""),
                d["amount"].as_str().unwrap_or("0")
            );
        }
    }
    for e in data["unbonding"].as_array().into_iter().flatten() {
        println!(
            "  unbonding {} venom, released at the end of block {}",
            e["amount"].as_str().unwrap_or("0"),
            e["release_height"]
        );
    }
    Ok(())
}
