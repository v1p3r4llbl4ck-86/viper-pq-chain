// SPDX-License-Identifier: BUSL-1.1
//! `pqcd scitt`: an IETF SCITT transparency service beside the chain, and
//! its client (ADR-099).
//!
//! - `pqcd scitt serve <config.json>` keeps an RFC 9162 log of signed
//!   statements, answers the SCITT reference API (SCRAPI) and attests the
//!   root of the log on the chain every few minutes.
//! - `pqcd scitt register <statement.cose> --service <url>` registers a
//!   statement and writes the transparent statement (statement + receipt).
//! - `pqcd scitt verify <transparent.cose> ...` checks the statement and
//!   each receipt, and with `--node` that the receipt's root is the one the
//!   service attested on the chain.

mod client;
pub(crate) mod log;
mod serve;

use anyhow::{bail, Context, Result};
use ciborium::value::Value;
use sha3::{Digest as _, Sha3_384};
use viper_evidence::VerifyOptions;
use viper_export::merkle::Hash;
use viper_export::{cose, receipt, scitt, Signer};

pub(crate) const SCITT_USAGE: &str = "Usage:
  pqcd scitt serve <config.json>
  pqcd scitt register <statement.cose> --service <url> [--out <transparent.cose>]
  pqcd scitt refresh <transparent.cose> --service <url> [--out <file>]
  pqcd scitt verify <transparent.cose> (--service <url> | --service-key <hex>)
                    [--issuer-key <hex>] [--node <url>] [--genesis <genesis.json>]
                    [--write-interop <dir>]

serve     run a transparency service (IETF SCITT, RFC 9943) whose receipts
          (RFC 9942, RFC 9162 tree) are signed with the ML-DSA key of a wallet,
          and whose root is attested on the chain with that wallet. The
          passphrase of the wallet is read from VIPER_PASSPHRASE. config.json:
            listen            address:port, e.g. 127.0.0.1:26690
            issuer            the URL the service is reached at (iss of receipts)
            data_dir          where the log is kept
            wallet            keystore of the service (ML-DSA and SLH-DSA keys)
            node              a node that accepts transactions
            trusted_issuers   [optional] ML-DSA public keys (hex) whose
                              statements are registered without chain evidence
            checkpoint_every_secs [optional, default 300]
            genesis           [optional] genesis file, for networks the build
                              does not know
register  POST the statement to <url>/entries and write the transparent
          statement (default: <statement>.transparent.cose)
refresh   ask the service again for the receipt: after the next checkpoint it
          names the attestation of the root on the chain
verify    check the statement (an export of `pqcd export scitt` against its
          evidence, or a statement of --issuer-key) and every receipt; with
          --node also that the root of a receipt was attested on the chain by
          the account whose key signs the receipt. --write-interop writes the
          files tools/scitt-interop/run.sh checks with other people's code.";

pub(crate) async fn cmd_scitt(args: &[String]) -> Result<()> {
    match args.get(2).map(String::as_str) {
        Some("serve") => serve::cmd_serve(args).await,
        Some("register") => client::cmd_register(args).await,
        Some("refresh") => client::cmd_refresh(args).await,
        Some("verify") => client::cmd_verify(args).await,
        _ => bail!("{SCITT_USAGE}"),
    }
}

/// The format tag of a checkpoint fingerprint.
pub(crate) const CHECKPOINT_FORMAT: &str = "viper-scitt-checkpoint-v1";

/// What the service attests on the chain for a root of its log:
/// `SHA3-384(CBOR [format, iss, tree_size, root])`.
pub(crate) fn checkpoint_fingerprint(issuer: &str, tree_size: u64, root: &Hash) -> [u8; 48] {
    let mut bytes = Vec::new();
    // A Vec cannot fail to be written to.
    let _ = ciborium::ser::into_writer(
        &Value::Array(vec![
            Value::Text(CHECKPOINT_FORMAT.to_string()),
            Value::Text(issuer.to_string()),
            Value::Integer(tree_size.into()),
            Value::Bytes(root.to_vec()),
        ]),
        &mut bytes,
    );
    Sha3_384::digest(&bytes).into()
}

/// Why a statement is not registered.
#[derive(Debug)]
pub(crate) struct Refusal {
    pub(crate) title: &'static str,
    pub(crate) detail: String,
}

fn refuse(title: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal {
        title,
        detail: detail.into(),
    }
}

/// The registration policy (ADR-099 §4).
pub(crate) struct Policy {
    pub(crate) trusted_issuers: Vec<Vec<u8>>,
    pub(crate) options: VerifyOptions,
}

/// The statement without receipts (394) in its unprotected header.
pub(crate) fn without_receipts(statement: &[u8]) -> Result<Vec<u8>, Refusal> {
    let s = cose::parse_sign1(statement)
        .map_err(|e| refuse("Not a signed statement", e.to_string()))?;
    if cbor_get(&s.unprotected, cose::HDR_RECEIPTS).is_none() {
        return Ok(statement.to_vec());
    }
    let unprotected: Vec<(Value, Value)> = s
        .unprotected
        .into_iter()
        .filter(|(k, _)| as_i64(k) != Some(cose::HDR_RECEIPTS))
        .collect();
    let mut out = Vec::new();
    let _ = ciborium::ser::into_writer(
        &Value::Tag(
            cose::TAG_SIGN1,
            Box::new(Value::Array(vec![
                Value::Bytes(s.protected_bytes),
                Value::Map(unprotected),
                Value::Bytes(s.payload),
                Value::Bytes(s.signature),
            ])),
        ),
        &mut out,
    );
    Ok(out)
}

fn as_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Integer(i) => i64::try_from(*i).ok(),
        _ => None,
    }
}

fn cbor_get(entries: &[(Value, Value)], key: i64) -> Option<&Value> {
    entries
        .iter()
        .find(|(k, _)| as_i64(k) == Some(key))
        .map(|(_, v)| v)
}

/// Check a statement against the policy. The entry to append when it
/// passes.
pub(crate) fn admit(statement: &[u8], policy: &Policy) -> Result<Vec<u8>, Refusal> {
    let bare = without_receipts(statement)?;
    let s =
        cose::parse_sign1(&bare).map_err(|e| refuse("Not a signed statement", e.to_string()))?;
    let claims = match cbor_get(&s.protected, cose::HDR_CWT_CLAIMS) {
        Some(Value::Map(c)) => c,
        _ => {
            return Err(refuse(
                "Missing claims",
                "the protected header has no CWT claims (15), RFC 9943 section 6",
            ))
        }
    };
    let has_text = |k| matches!(cbor_get(claims, k), Some(Value::Text(_)));
    if !has_text(cose::CWT_ISS) || !has_text(cose::CWT_SUB) {
        return Err(refuse(
            "Missing claims",
            "the CWT claims have no iss (1) or no sub (2), RFC 9943 section 6",
        ));
    }
    if cbor_get(&s.protected, scitt::HDR_ATTESTATION).is_some() {
        // An export of `pqcd export scitt`: its evidence must verify.
        scitt::verify(&bare, None, None, &policy.options)
            .map_err(|e| refuse("Statement does not verify", e.to_string()))?;
    } else {
        let alg = s
            .alg()
            .map_err(|e| refuse("Unsupported algorithm", e.to_string()))?;
        let kid = s
            .kid()
            .map_err(|e| refuse("Unknown issuer", e.to_string()))?;
        let key = policy
            .trusted_issuers
            .iter()
            .find(|k| cose::cose_key_thumbprint(alg, k).as_slice() == kid)
            .ok_or_else(|| {
                refuse(
                    "Unknown issuer",
                    "the statement names no chain attestation (-70001) and its kid is not the \
                     key of a trusted issuer of this service",
                )
            })?;
        s.verify(key)
            .map_err(|e| refuse("Statement does not verify", e.to_string()))?;
    }
    receipt::statement_entry(&bare).map_err(|e| refuse("Not a signed statement", e.to_string()))
}

/// A receipt for leaf `index`: at the newest checkpoint that holds it
/// (naming its attestation), otherwise at the current size of the log.
pub(crate) fn receipt_for(
    log: &log::Log,
    index: u64,
    signer: &dyn Signer,
    issuer: &str,
    now: u64,
) -> Result<Vec<u8>> {
    let (size, checkpoint) = match log.checkpoint_holding(index) {
        Some(c) => {
            let id: [u8; 32] = hex::decode(&c.attestation_id)
                .ok()
                .and_then(|b| b.try_into().ok())
                .context("a checkpoint with a malformed attestation id")?;
            (c.tree_size, Some(id))
        }
        None => (log.size(), None),
    };
    let root = log.root_at(size).context("tree size past the log")?;
    let path = log.path_at(size, index).context("leaf not in the tree")?;
    let leaf = log.leaf(index).context("leaf not in the log")?;
    receipt::issue(
        signer,
        issuer,
        &hex::encode(leaf),
        now,
        &root,
        &receipt::Inclusion {
            tree_size: size,
            leaf_index: index,
            path,
        },
        checkpoint.as_ref(),
    )
    .map_err(|e| anyhow::anyhow!("signing the receipt: {e}"))
}

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests;
