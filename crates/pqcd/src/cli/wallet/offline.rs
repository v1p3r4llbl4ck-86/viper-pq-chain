// SPDX-License-Identifier: BUSL-1.1
//! Offline signing commands (ADR-104, `specs/offline-signing.md`):
//!
//! - `pqcd wallet prepare <transfer|attest> --from <address> --node <url> --out <file>`
//!   reads the nonce and the fee from a node and writes an unsigned file; it
//!   needs no key;
//! - `pqcd wallet sign-offline <unsigned file> <keystore> --out <file>` checks
//!   the file, shows what it asks for, asks for confirmation and signs; it
//!   opens no connection;
//! - `pqcd wallet broadcast <signed file> --node <url>` posts the signed file.
//!
//! The checks and the encoding are in `pqcd::offline_tx`; this file only
//! reads flags, talks to the node and writes files.

use anyhow::{bail, Context, Result};
use pqc_crypto::alg::AlgId;
use pqcd::offline_tx::{self, SignedTxFile, TxBody, TxFields, UnsignedTxFile};

use super::long_term::{
    fee_with_margin, flag_value, ml_dsa_signature_len, parse_attestation_type, parse_hex32,
    read_passphrase, report_inclusion, Node, GAS_LIMIT_ATTEST_SHORT,
};

const PREPARE_USAGE: &str = "Usage:\n  \
    pqcd wallet prepare transfer --from <address> --to <address> --amount <venom> --node <url> \
    --out <file> [--fee <venom>] [--alg <name>] [--key-version <n>]\n  \
    pqcd wallet prepare attest --from <address> (--fingerprint <sha3-256 hex> | --file <path>) \
    --node <url> --out <file> [--type <name|0xNNNN>] [--subject <hex>] [--schema <hex>] \
    [--metadata-hash <hex>] [--expires-at <height>] [--fee <venom>] [--alg <name>] \
    [--key-version <n>]";
const SIGN_USAGE: &str =
    "Usage: pqcd wallet sign-offline <unsigned.json> <keystore-path> --out <signed.json> [--yes]";
const BROADCAST_USAGE: &str =
    "Usage: pqcd wallet broadcast <signed.json> --node <url> [--wait-secs <n>]";

/// Gas limit of a transfer, as `pqcd wallet send` sets it.
const GAS_LIMIT_TRANSFER: u64 = 200;

fn parse_address(value: &str, flag: &str) -> Result<[u8; 32]> {
    if value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit()) {
        parse_hex32(value, flag)
    } else {
        pqc_crypto::bech32m_to_address(value)
            .with_context(|| format!("{flag}: expected a 64-character hex or bech32m address"))
    }
}

/// Write `json` to `path`, never over a file that is already there.
fn write_new(path: &str, json: &str) -> Result<()> {
    use std::io::Write as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("cannot create {path} (it must not exist yet)"))?;
    f.write_all(json.as_bytes())
        .and_then(|()| f.write_all(b"\n"))
        .with_context(|| format!("failed to write {path}"))
}

fn read_json<T: serde::de::DeserializeOwned>(path: &str) -> Result<T> {
    let text = std::fs::read_to_string(path).with_context(|| format!("failed to read {path}"))?;
    serde_json::from_str(&text).with_context(|| format!("{path} is not a file of this kind"))
}

/// The flags of `prepare`, read.
#[derive(Default)]
struct PrepareArgs {
    from: Option<[u8; 32]>,
    node: Option<String>,
    out: Option<String>,
    fee: Option<u64>,
    alg: Option<AlgId>,
    key_version: Option<u32>,
    to: Option<[u8; 32]>,
    amount: Option<u128>,
    fingerprint: Option<[u8; 32]>,
    file: Option<String>,
    type_name: Option<String>,
    subject: Option<[u8; 32]>,
    schema: Option<[u8; 32]>,
    metadata_hash: Option<[u8; 32]>,
    expires_at: Option<u64>,
}

fn parse_prepare_args(args: &[String]) -> Result<PrepareArgs> {
    let mut p = PrepareArgs::default();
    let mut i = 4;
    while let Some(flag) = args.get(i).map(String::as_str) {
        let value = flag_value(args, i, flag)?;
        match flag {
            "--from" => p.from = Some(parse_address(value, flag)?),
            "--node" => p.node = Some(value.to_string()),
            "--out" => p.out = Some(value.to_string()),
            "--fee" => p.fee = Some(value.parse().context("--fee must be an integer (venom)")?),
            "--alg" => p.alg = Some(pqcd::wallet::parse_alg_flag(value)?),
            "--key-version" => {
                p.key_version = Some(value.parse().context("--key-version must be an integer")?);
            }
            "--to" => p.to = Some(parse_address(value, flag)?),
            "--amount" => {
                p.amount = Some(
                    value
                        .parse()
                        .context("--amount must be an integer (venom)")?,
                );
            }
            "--fingerprint" => p.fingerprint = Some(parse_hex32(value, flag)?),
            "--file" => p.file = Some(value.to_string()),
            "--type" => p.type_name = Some(value.to_string()),
            "--subject" => p.subject = Some(parse_hex32(value, flag)?),
            "--schema" => p.schema = Some(parse_hex32(value, flag)?),
            "--metadata-hash" => p.metadata_hash = Some(parse_hex32(value, flag)?),
            "--expires-at" => {
                p.expires_at = Some(
                    value
                        .parse()
                        .context("--expires-at must be a block height")?,
                );
            }
            _ => bail!("unknown flag: {flag}\n{PREPARE_USAGE}"),
        }
        i += 2;
    }
    Ok(p)
}

/// The body of the transaction `prepare` is asked for.
fn prepare_body(kind: &str, p: &PrepareArgs, sender: &[u8; 32]) -> Result<(TxBody, u64)> {
    match kind {
        "transfer" => {
            let to = p.to.context("--to <address> is required")?;
            let amount = p.amount.context("--amount <venom> is required")?;
            Ok((
                TxBody::Transfer {
                    recipient: hex::encode(to),
                    amount: amount.to_string(),
                },
                GAS_LIMIT_TRANSFER,
            ))
        }
        "attest" => {
            use sha3::Digest as _;
            let content_hash: [u8; 32] = match (&p.file, &p.fingerprint) {
                (Some(path), None) => {
                    let bytes =
                        std::fs::read(path).with_context(|| format!("failed to read {path}"))?;
                    sha3::Sha3_256::digest(&bytes).into()
                }
                (None, Some(h)) => *h,
                _ => bail!("give exactly one of --file and --fingerprint\n{PREPARE_USAGE}"),
            };
            Ok((
                TxBody::Attest {
                    subject: hex::encode(p.subject.unwrap_or(*sender)),
                    attestation_type: parse_attestation_type(
                        p.type_name.as_deref().unwrap_or("document_notarization"),
                    )?,
                    content_hash: hex::encode(content_hash),
                    schema_id: hex::encode(p.schema.unwrap_or([0u8; 32])),
                    metadata_hash: p.metadata_hash.map(hex::encode),
                    expires_at_height: p.expires_at,
                },
                GAS_LIMIT_ATTEST_SHORT,
            ))
        }
        _ => bail!("prepare makes a transfer or an attest transaction\n{PREPARE_USAGE}"),
    }
}

/// `pqcd wallet prepare <kind> ...`.
pub async fn cmd_wallet_prepare(args: &[String]) -> Result<()> {
    let kind = args.get(3).context(PREPARE_USAGE)?;
    let p = parse_prepare_args(args)?;
    let sender = p.from.context("--from <address> is required")?;
    let node = Node::new(p.node.as_deref().context("--node <url> is required")?);
    let out = p.out.clone().context("--out <file> is required")?;
    let (body, gas_limit) = prepare_body(kind, &p, &sender)?;

    let (chain_id, _height, fork_digest) = node.status().await?;
    let chain_id = String::from_utf8(chain_id).context("the node's chain_id is not text")?;
    node.wait_until_settled(&hex::encode(sender)).await?;
    let account = node.account(&sender).await?;
    if account.is_none() && matches!(body, TxBody::Attest { .. }) {
        bail!("this account does not exist on the node yet: fund it first (faucet)");
    }
    // The key the account holds at version 1, unless the flags name another.
    let account_alg = account
        .as_ref()
        .and_then(|a| a.keys.iter().find(|k| k.key_version == 1))
        .and_then(|k| AlgId::from_u16(k.alg_id));
    let alg = p.alg.or(account_alg).unwrap_or(AlgId::MlDsa65);
    let mut fields = TxFields {
        sender: hex::encode(sender),
        nonce: account.as_ref().map_or(0, |a| a.nonce),
        fee: 0,
        fee_tip: 0,
        gas_limit,
        sig_alg_id: alg.as_u16(),
        sig_key_version: p.key_version.unwrap_or(1),
        body,
    };
    fields.fee = match p.fee {
        Some(fee) => fee,
        None => {
            let tx = offline_tx::build_transaction(&chain_id, &fields)?;
            let sized = offline_tx::encode_unsigned(&tx)?;
            fee_with_margin(
                &tx,
                sized.len() + ml_dsa_signature_len(alg),
                &node.fee_params().await?,
            )
        }
    };
    let file = offline_tx::prepare(&chain_id, &fork_digest, fields)?;
    write_new(&out, &serde_json::to_string_pretty(&file)?)?;
    print!("{}", offline_tx::summary(&file));
    println!("unsigned transaction written to {out}: sign it with `pqcd wallet sign-offline`");
    Ok(())
}

/// `pqcd wallet sign-offline <unsigned.json> <keystore> --out <signed.json> [--yes]`.
pub fn cmd_wallet_sign_offline(args: &[String]) -> Result<()> {
    let unsigned_path = args.get(3).context(SIGN_USAGE)?;
    let ks_path = args.get(4).context(SIGN_USAGE)?;
    let mut out: Option<String> = None;
    let mut yes = false;
    let mut i = 5;
    while let Some(flag) = args.get(i).map(String::as_str) {
        match flag {
            "--yes" => {
                yes = true;
                i += 1;
            }
            "--out" => {
                out = Some(flag_value(args, i, flag)?.to_string());
                i += 2;
            }
            _ => bail!("unknown flag: {flag}\n{SIGN_USAGE}"),
        }
    }
    let out = out.context("--out <file> is required")?;

    let file: UnsignedTxFile = read_json(unsigned_path)?;
    offline_tx::check_unsigned(&file)?;
    let ks = pqcd::wallet::Keystore::load(std::path::Path::new(ks_path))?;
    if hex::encode(ks.address()?) != file.fields.sender.to_ascii_lowercase() {
        bail!(
            "refused: this keystore is {}, the transaction is from {}",
            hex::encode(ks.address()?),
            file.fields.sender
        );
    }
    println!("Transaction to sign:");
    print!("{}", offline_tx::summary(&file));
    if !yes && !confirm()? {
        bail!("not signed");
    }
    let passphrase = zeroize::Zeroizing::new(read_passphrase()?);
    let signed = offline_tx::sign(&file, &ks, &passphrase)?;
    write_new(&out, &serde_json::to_string_pretty(&signed)?)?;
    println!("tx_hash: {}", signed.tx_hash);
    println!("signed transaction written to {out}: send it with `pqcd wallet broadcast`");
    Ok(())
}

fn confirm() -> Result<bool> {
    use std::io::Write as _;
    print!("Sign this transaction? [y/N] ");
    std::io::stdout().flush().ok();
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .context("failed to read the answer")?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "YES"))
}

/// `pqcd wallet broadcast <signed.json> --node <url> [--wait-secs <n>]`.
pub async fn cmd_wallet_broadcast(args: &[String]) -> Result<()> {
    let path = args.get(3).context(BROADCAST_USAGE)?;
    let mut node_url: Option<String> = None;
    let mut wait_secs: u64 = 0;
    let mut i = 4;
    while let Some(flag) = args.get(i).map(String::as_str) {
        let value = flag_value(args, i, flag)?;
        match flag {
            "--node" => node_url = Some(value.to_string()),
            "--wait-secs" => {
                wait_secs = value
                    .parse()
                    .context("--wait-secs must be a number of seconds")?;
            }
            _ => bail!("unknown flag: {flag}\n{BROADCAST_USAGE}"),
        }
        i += 2;
    }
    let node = Node::new(&node_url.context("--node <url> is required")?);
    let file: SignedTxFile = read_json(path)?;
    let bytes = offline_tx::signed_bytes(&file)?;
    let (chain_id, _, _) = node.status().await?;
    if chain_id != file.chain_id.as_bytes() {
        bail!(
            "the transaction is for chain {:?}, the node is on {:?}",
            file.chain_id,
            String::from_utf8_lossy(&chain_id)
        );
    }
    let tx_hash = node.submit(&bytes).await?;
    println!("Transaction submitted.");
    report_inclusion(&node, &tx_hash, wait_secs).await
}
