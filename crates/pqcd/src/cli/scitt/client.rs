// SPDX-License-Identifier: BUSL-1.1
//! `pqcd scitt register | refresh | verify`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use ciborium::value::Value;
use viper_evidence::{DocumentCheck, GenesisFile, VerifyOptions};
use viper_export::{cose, receipt, scitt};

use super::{cbor_get, checkpoint_fingerprint, without_receipts, SCITT_USAGE};
use crate::cli::evidence::fetch_evidence;

/// The largest answer read from a service.
const MAX_ANSWER: usize = 1024 * 1024;

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("pqcd-scitt/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("building the HTTP client")
}

async fn read_answer(resp: reqwest::Response, url: &str) -> Result<Vec<u8>> {
    let status = resp.status();
    let body = resp
        .bytes()
        .await
        .with_context(|| format!("{url}: no full answer"))?;
    if body.len() > MAX_ANSWER {
        bail!("{url}: an answer of {} bytes", body.len());
    }
    if !status.is_success() {
        let detail = ciborium::de::from_reader::<Value, _>(body.as_ref())
            .ok()
            .and_then(|v| match v {
                Value::Map(m) => {
                    let t = |k| {
                        cbor_get(&m, k)
                            .and_then(|v| v.as_text())
                            .unwrap_or("")
                            .to_string()
                    };
                    Some(format!("{}: {}", t(-1), t(-2)))
                }
                _ => None,
            })
            .unwrap_or_default();
        bail!("{url} answered HTTP {} {detail}", status.as_u16());
    }
    Ok(body.to_vec())
}

fn write_out(path: &Path, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))
}

pub(super) async fn cmd_register(args: &[String]) -> Result<()> {
    let input = PathBuf::from(args.get(3).context(SCITT_USAGE)?);
    let service = flag(args, "--service").context(SCITT_USAGE)?;
    let out = flag(args, "--out")
        .map(PathBuf::from)
        .unwrap_or_else(|| input.with_extension("transparent.cose"));
    let statement =
        std::fs::read(&input).with_context(|| format!("reading {}", input.display()))?;
    let url = format!("{}/entries", service.trim_end_matches('/'));
    let resp = client()?
        .post(&url)
        .header("content-type", "application/cose")
        .header("accept", "application/cose")
        .body(statement.clone())
        .send()
        .await
        .with_context(|| format!("POST {url}"))?;
    let location = resp
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let r = read_answer(resp, &url).await?;
    let ts = receipt::attach(
        &without_receipts(&statement).map_err(|e| anyhow!(e.detail))?,
        &r,
    )
    .map_err(|e| anyhow!("{e}"))?;
    write_out(&out, &ts)?;
    println!("registered: {}", location.unwrap_or_default());
    println!("transparent statement: {}", out.display());
    Ok(())
}

pub(super) async fn cmd_refresh(args: &[String]) -> Result<()> {
    let input = PathBuf::from(args.get(3).context(SCITT_USAGE)?);
    let service = flag(args, "--service").context(SCITT_USAGE)?;
    let out = flag(args, "--out").map_or_else(|| input.clone(), PathBuf::from);
    let ts = std::fs::read(&input).with_context(|| format!("reading {}", input.display()))?;
    let bare = without_receipts(&ts).map_err(|e| anyhow!(e.detail))?;
    let leaf = receipt::statement_leaf(&bare).map_err(|e| anyhow!("{e}"))?;
    let url = format!(
        "{}/entries/{}",
        service.trim_end_matches('/'),
        hex::encode(leaf)
    );
    let resp = client()?
        .get(&url)
        .header("accept", "application/cose")
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    let r = read_answer(resp, &url).await?;
    let fresh = receipt::attach(&bare, &r).map_err(|e| anyhow!("{e}"))?;
    write_out(&out, &fresh)?;
    println!("receipt refreshed: {}", out.display());
    Ok(())
}

/// The ML-DSA keys of a service (`/.well-known/scitt-keys`).
async fn service_keys(service: &str) -> Result<Vec<Vec<u8>>> {
    let url = format!("{}/.well-known/scitt-keys", service.trim_end_matches('/'));
    let resp = client()?
        .get(&url)
        .header("accept", "application/cbor")
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    let body = read_answer(resp, &url).await?;
    let Ok(Value::Array(keys)) = ciborium::de::from_reader::<Value, _>(body.as_slice()) else {
        bail!("{url}: not a COSE Key Set");
    };
    Ok(keys
        .iter()
        .filter_map(|k| match k {
            Value::Map(m) => cbor_get(m, -1).and_then(|v| v.as_bytes()).cloned(),
            _ => None,
        })
        .collect())
}

fn verify_options(genesis: Option<&str>) -> Result<VerifyOptions> {
    Ok(VerifyOptions {
        genesis: match genesis {
            Some(path) => Some(
                GenesisFile::from_path(Path::new(path))
                    .map_err(|e| anyhow!("--genesis {path}: {e}"))?,
            ),
            None => None,
        },
        ..VerifyOptions::default()
    })
}

pub(super) async fn cmd_verify(args: &[String]) -> Result<()> {
    let input = PathBuf::from(args.get(3).context(SCITT_USAGE)?);
    let ts = std::fs::read(&input).with_context(|| format!("reading {}", input.display()))?;
    let options = verify_options(flag(args, "--genesis").as_deref())?;
    let bare = without_receipts(&ts).map_err(|e| anyhow!("{}: {}", e.title, e.detail))?;
    let s = cose::parse_sign1(&bare).map_err(|e| anyhow!("{e}"))?;

    // The statement.
    let issuer_key: Vec<u8> = if cbor_get(&s.protected, scitt::HDR_ATTESTATION).is_some() {
        scitt::verify(&bare, None, None, &options).map_err(|e| anyhow!("statement: {e}"))?;
        let carried = cbor_get(&s.unprotected, scitt::HDR_EVIDENCE)
            .and_then(|v| v.as_bytes())
            .context("statement: no evidence")?;
        let opened =
            viper_export::open_evidence(carried, None, &options).map_err(|e| anyhow!("{e}"))?;
        println!(
            "statement: verified against the chain (attestation {})",
            opened.facts.attestation_id
        );
        opened.facts.key.public_key
    } else {
        let key = hex::decode(flag(args, "--issuer-key").context(
            "the statement names no chain attestation: give --issuer-key <hex> to check it",
        )?)
        .context("--issuer-key is not hex")?;
        s.verify(&key).map_err(|e| anyhow!("statement: {e}"))?;
        println!("statement: signature verified under --issuer-key");
        key
    };

    // The receipts.
    let receipts = receipt::receipts_of(&ts).map_err(|e| anyhow!("{e}"))?;
    if receipts.is_empty() {
        bail!("the statement carries no receipt (394): it is not a transparent statement");
    }
    let keys = match (flag(args, "--service-key"), flag(args, "--service")) {
        (Some(k), _) => vec![hex::decode(k).context("--service-key is not hex")?],
        (None, Some(url)) => service_keys(&url).await?,
        (None, None) => bail!("give --service <url> or --service-key <hex>\n{SCITT_USAGE}"),
    };
    let entry = receipt::statement_entry(&bare).map_err(|e| anyhow!("{e}"))?;
    let node = flag(args, "--node");
    for (n, r) in receipts.iter().enumerate() {
        let mut last = None;
        let mut found = None;
        for k in &keys {
            match receipt::verify(r, &entry, k) {
                Ok(v) => {
                    found = Some((v, k.clone()));
                    break;
                }
                Err(e) => last = Some(e),
            }
        }
        let Some((v, key)) = found else {
            bail!(
                "receipt {n}: {}",
                last.map(|e| e.to_string()).unwrap_or_default()
            );
        };
        println!(
            "receipt {n}: verified, entry {} of {} in the log of {} (root {})",
            v.leaf_index,
            v.tree_size,
            v.issuer,
            hex::encode(v.root)
        );
        match (v.checkpoint, node.as_deref()) {
            (Some(id), Some(node)) => {
                let evidence = fetch_evidence(node, &id).await?;
                let bytes = serde_json::to_vec(&evidence)?;
                let mut o = options.clone();
                o.document = Some(DocumentCheck::Fingerprint(
                    checkpoint_fingerprint(&v.issuer, v.tree_size, &v.root).to_vec(),
                ));
                let opened = viper_export::open_evidence(&bytes, None, &o)
                    .map_err(|e| anyhow!("receipt {n}: the checkpoint does not verify on the chain: {e}"))?;
                if opened.facts.key.public_key != key {
                    bail!("receipt {n}: the checkpoint was attested by another key than the receipt's");
                }
                println!(
                    "receipt {n}: root attested on {} by the service's account (attestation {})",
                    opened.facts.chain_id,
                    hex::encode(id)
                );
            }
            (Some(id), None) => println!(
                "receipt {n}: names checkpoint attestation {} (give --node to check it on the chain)",
                hex::encode(id)
            ),
            (None, _) => println!(
                "receipt {n}: not yet anchored on the chain (pqcd scitt refresh after the next checkpoint)"
            ),
        }
        if n == 0 {
            if let Some(dir) = flag(args, "--write-interop") {
                let dir = PathBuf::from(dir);
                std::fs::create_dir_all(&dir)?;
                write_out(&dir.join("statement.cose"), &bare)?;
                write_out(&dir.join("receipt.cose"), r)?;
                write_out(&dir.join("entry.hex"), hex::encode(&entry).as_bytes())?;
                write_out(&dir.join("service.pub.hex"), hex::encode(&key).as_bytes())?;
                write_out(
                    &dir.join("issuer.pub.hex"),
                    hex::encode(&issuer_key).as_bytes(),
                )?;
                println!(
                    "interop files: {} (tools/scitt-interop/run.sh {})",
                    dir.display(),
                    dir.display()
                );
            }
        }
    }
    println!("VERIFIED");
    Ok(())
}
