// SPDX-License-Identifier: BUSL-1.1
//! `pqcd release verify`: is this binary a registered release? (TASK-270,
//! ADR-097)
//! `pqcd release declare`: tell the chain which registered release this
//! validator runs (TASK-271, ADR-098).
//!
//! The matching is `viper_evidence::release`; this module only finds the
//! binary, the proof and the node, and prints the verdict. The proof comes
//! from a file or, by default, from the `release-proofs/` folder of the
//! public repository: GitHub is transport, the verdict rests on the genesis
//! of the network and the release publishers compiled into this build.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use pqc_crypto::AlgId;
use pqcd::release_identity::{download_proof, proof_url};
use viper_evidence::release::{release_binary_name, release_tag};
use viper_evidence::{
    check_live, verify_release, DocumentCheck, GenesisFile, LiveAttestation, ReleaseReport,
};

/// The node asked for the status of the attestation today.
pub const DEFAULT_NODE: &str = "https://pqchain.agwswebconsulting.it";

pub const RELEASE_USAGE: &str = "Usage:
  pqcd release verify [--binary <path>] [--proof <file>] [--node <url>] [--genesis <genesis.json>] \
[--tag <tag>] [--offline] [--json]

verify   checks that a binary is a release registered on the chain: the release
         publisher of the network attested the release folder, the binary is the
         part of it the proof names, and the attestation is active.
         --binary   the binary to check (default: this pqcd)
         --proof    the proof file (release-proofs/<tag>/<binary>.proof.json); default:
                    downloaded from the public repository for the tag
         --tag      the release to look for (default: the version of this pqcd)
         --node     node asked whether the attestation is still active today
                    (default https://pqchain.agwswebconsulting.it)
         --offline  do not ask a node: the status is the one in the proof
         --genesis  genesis of a network this build does not know
         --json     the verdict as JSON
Exits 0 when VERIFIED, 1 otherwise.";

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ReleaseArgs {
    pub(crate) binary: Option<PathBuf>,
    pub(crate) proof: Option<PathBuf>,
    pub(crate) node: Option<String>,
    pub(crate) genesis: Option<PathBuf>,
    pub(crate) tag: Option<String>,
    pub(crate) offline: bool,
    pub(crate) json: bool,
}

/// Arguments of `pqcd release verify` (`args[0..3]` = `pqcd release verify`).
pub(crate) fn parse_release_args(args: &[String]) -> Result<ReleaseArgs> {
    let mut parsed = ReleaseArgs::default();
    let mut i = 3;
    while i < args.len() {
        let flag = args[i].as_str();
        let value = || -> Result<String> {
            args.get(i + 1)
                .cloned()
                .with_context(|| format!("{flag} requires a value\n{RELEASE_USAGE}"))
        };
        match flag {
            "--json" => parsed.json = true,
            "--offline" => parsed.offline = true,
            "--binary" => parsed.binary = Some(PathBuf::from(value()?)),
            "--proof" => parsed.proof = Some(PathBuf::from(value()?)),
            "--node" => parsed.node = Some(value()?),
            "--genesis" => parsed.genesis = Some(PathBuf::from(value()?)),
            "--tag" => parsed.tag = Some(value()?),
            _ => bail!("unknown flag: {flag}\n{RELEASE_USAGE}"),
        }
        i += if matches!(flag, "--json" | "--offline") {
            1
        } else {
            2
        };
    }
    if parsed.offline && parsed.node.is_some() {
        bail!("give --node or --offline, not both\n{RELEASE_USAGE}");
    }
    Ok(parsed)
}

fn client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .context("failed to build the HTTP client")
}

/// `GET <node>/v1/attestations/<id>`.
async fn fetch_live(node: &str, id: &str) -> Result<LiveAttestation> {
    let url = format!("{}/v1/attestations/{id}", node.trim_end_matches('/'));
    let resp = client()?
        .get(&url)
        .send()
        .await
        .with_context(|| format!("failed to reach node at {url}"))?;
    let status = resp.status();
    if !status.is_success() {
        bail!("{url} answered HTTP {status}");
    }
    resp.json::<LiveAttestation>()
        .await
        .with_context(|| format!("{url} did not answer with an attestation"))
}

/// What to check and where to read it from.
pub(crate) struct ReleaseCheck {
    pub(crate) binary: PathBuf,
    pub(crate) tag: String,
    pub(crate) proof: Option<PathBuf>,
    /// `None`: offline.
    pub(crate) node: Option<String>,
    pub(crate) genesis: Option<PathBuf>,
}

/// The verdict on one binary. Every failure is a refused report, never an
/// error: the caller always has something to print.
pub(crate) async fn check_release(check: &ReleaseCheck) -> ReleaseReport {
    let base = ReleaseReport {
        tag: Some(check.tag.clone()),
        ..ReleaseReport::default()
    };
    let refuse = |why: String| base.clone().refuse(why);
    if !check.binary.is_file() {
        return refuse(format!("{}: no such file", check.binary.display()));
    }
    let proof = match &check.proof {
        Some(path) => std::fs::read(path).map_err(|e| anyhow!("{}: {e}", path.display())),
        None => {
            let name = check
                .binary
                .file_name()
                .and_then(|n| n.to_str())
                .map_or("pqcd", release_binary_name);
            download_proof(&proof_url(&check.tag, name)).await
        }
    };
    let proof = match proof {
        Ok(proof) => proof,
        Err(e) => return refuse(format!("{e:#}")),
    };
    let genesis = match &check.genesis {
        Some(path) => match GenesisFile::from_path(path) {
            Ok(genesis) => Some(genesis),
            Err(e) => return refuse(format!("--genesis {}: {e}", path.display())),
        },
        None => None,
    };
    // Hashing the binary is tens of megabytes of SHA3: off the runtime.
    let binary = DocumentCheck::File(check.binary.clone());
    let release =
        match tokio::task::spawn_blocking(move || verify_release(&proof, binary, genesis)).await {
            Ok(release) => release,
            Err(e) => return refuse(format!("the check did not finish: {e}")),
        };
    let mut release = ReleaseReport {
        tag: Some(check.tag.clone()),
        ..release
    };
    let (Some(node), true) = (&check.node, release.verified) else {
        return release;
    };
    let id = release.attestation_id.clone().unwrap_or_default();
    match fetch_live(node, &id).await {
        Ok(live) => check_live(release, &live),
        Err(e) => {
            let block = release.state_block_height.unwrap_or_default();
            release.live_status = Some("unknown".into());
            release.refuse(format!(
                "could not read the status of the attestation from the node ({e:#}); \
                 --offline accepts the status as of block {block}"
            ))
        }
    }
}

pub async fn cmd_release(args: &[String]) -> Result<()> {
    match args.get(2).map(String::as_str) {
        Some("verify") => cmd_release_verify(args).await,
        Some("declare") => cmd_release_declare(args).await,
        _ => bail!("{RELEASE_USAGE}\n\n{DECLARE_USAGE}"),
    }
}

async fn cmd_release_verify(args: &[String]) -> Result<()> {
    let parsed = parse_release_args(args)?;
    let binary = match parsed.binary {
        Some(path) => path,
        None => std::env::current_exe().context("cannot find the running binary: give --binary")?,
    };
    let check = ReleaseCheck {
        binary,
        tag: release_tag(parsed.tag.as_deref().unwrap_or(env!("CARGO_PKG_VERSION"))),
        proof: parsed.proof,
        node: if parsed.offline {
            None
        } else {
            Some(parsed.node.unwrap_or_else(|| DEFAULT_NODE.to_string()))
        },
        genesis: parsed.genesis,
    };
    let release = check_release(&check).await;
    if parsed.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&release).context("failed to encode the verdict")?
        );
    } else {
        println!("binary:           {}", check.binary.display());
        print!("{}", release.render_text());
        if release.verified && check.node.is_none() {
            println!(
                "note: offline, the status is the one at block {}: a later revocation is not seen",
                release.state_block_height.unwrap_or_default()
            );
        }
    }
    if !release.verified {
        bail!(
            "NOT VERIFIED: {} is not a registered release ({})",
            check.binary.display(),
            release.reason.as_deref().unwrap_or("unknown reason")
        );
    }
    Ok(())
}

/// One line in the log of a starting node: is its own binary a registered
/// release? Runs beside the node, bounded in time, and only logs: it never
/// delays the start nor touches consensus. `VIPER_RELEASE_CHECK=off` turns
/// it off (a node with no way out to GitHub). A debug build is never a
/// release and is not checked (nor are the nodes the test suites start).
pub async fn startup_self_check() {
    if cfg!(debug_assertions) {
        return;
    }
    if std::env::var("VIPER_RELEASE_CHECK").is_ok_and(|v| v == "off" || v == "0") {
        return;
    }
    let Ok(binary) = std::env::current_exe() else {
        tracing::warn!(target: "pqcd::release", "release check: cannot find the running binary");
        return;
    };
    let check = ReleaseCheck {
        binary,
        tag: release_tag(env!("CARGO_PKG_VERSION")),
        proof: None,
        node: Some(DEFAULT_NODE.to_string()),
        genesis: None,
    };
    match tokio::time::timeout(Duration::from_secs(90), check_release(&check)).await {
        Ok(release) if release.verified => tracing::info!(
            target: "pqcd::release",
            tag = %check.tag,
            attestation = release.attestation_id.as_deref().unwrap_or_default(),
            height = release.block_height.unwrap_or_default(),
            publisher = release.publisher.as_deref().unwrap_or_default(),
            "this binary is a registered release"
        ),
        Ok(release) => tracing::warn!(
            target: "pqcd::release",
            tag = %check.tag,
            reason = release.reason.as_deref().unwrap_or_default(),
            "this binary is not a registered release (pqcd release verify)"
        ),
        Err(_) => tracing::warn!(
            target: "pqcd::release",
            tag = %check.tag,
            "release check: unknown, no answer within 90 s"
        ),
    }
}

// ── pqcd release declare (ADR-098 §6) ───────────────────────────────────────

pub const DECLARE_USAGE: &str = "Usage:
  pqcd release declare <node.json> [--proof <file>] [--node <url>] [--fee <venom>] \
[--wait-secs <n>] [--dry-run]

declare  tells the chain which registered release this validator runs (ADR-098): a
         ValidatorDeclareRelease transaction, signed with the key of the node keystore
         node.json points at (devnet.keystore_path or $VIPER_KEYSTORE_PATH), with the
         object proof of this pqcd. From rules version 11 only validators with a valid
         declaration vote, and a node signs only with the binary it declared.
         --proof     the proof (release-proofs/<tag>/pqcd.proof.json); default: downloaded
                     from the public repository for the version of this pqcd
         --node      the node the transaction is sent to (default: the API of node.json)
         --fee       fee in venom (default: what the node asks, plus a margin)
         --wait-secs seconds to wait for the block (default 120, 0 = do not wait)
         --dry-run   print what would be declared, send nothing
Prints DECLARE_OK <tx hash> when the node accepts the transaction.";

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct DeclareArgs {
    pub(crate) config: PathBuf,
    pub(crate) proof: Option<PathBuf>,
    pub(crate) node: Option<String>,
    pub(crate) fee: Option<u64>,
    pub(crate) wait_secs: u64,
    pub(crate) dry_run: bool,
}

/// Arguments of `pqcd release declare` (`args[0..3]` = `pqcd release declare`).
pub(crate) fn parse_declare_args(args: &[String]) -> Result<DeclareArgs> {
    let config = args
        .get(3)
        .filter(|a| !a.starts_with("--"))
        .with_context(|| format!("node.json is required\n{DECLARE_USAGE}"))?;
    let mut parsed = DeclareArgs {
        config: PathBuf::from(config),
        wait_secs: 120,
        ..DeclareArgs::default()
    };
    let mut i = 4;
    while i < args.len() {
        let flag = args[i].as_str();
        if flag == "--dry-run" {
            parsed.dry_run = true;
            i += 1;
            continue;
        }
        let value = args
            .get(i + 1)
            .with_context(|| format!("{flag} requires a value\n{DECLARE_USAGE}"))?;
        match flag {
            "--proof" => parsed.proof = Some(PathBuf::from(value)),
            "--node" => parsed.node = Some(value.clone()),
            "--fee" => {
                parsed.fee = Some(value.parse().context("--fee must be an integer (venom)")?)
            }
            "--wait-secs" => {
                parsed.wait_secs = value
                    .parse()
                    .context("--wait-secs must be a number of seconds")?
            }
            _ => bail!("unknown flag: {flag}\n{DECLARE_USAGE}"),
        }
        i += 2;
    }
    Ok(parsed)
}

/// The URL of the node's own API from `api_listen_addr` (a wildcard
/// address is reached on loopback).
pub(crate) fn own_api_url(api_listen_addr: &str) -> String {
    let addr = api_listen_addr.trim();
    let addr = addr
        .strip_prefix("0.0.0.0:")
        .map(|port| format!("127.0.0.1:{port}"))
        .or_else(|| {
            addr.strip_prefix("[::]:")
                .map(|port| format!("[::1]:{port}"))
        })
        .unwrap_or_else(|| addr.to_string());
    format!("http://{addr}")
}

/// What a declaration run ended with.
#[derive(Debug)]
pub(crate) enum DeclareOutcome {
    /// The validator already holds a valid declaration of this binary.
    AlreadyDeclared { attestation_id: String },
    /// `--dry-run`: nothing was sent.
    DryRun,
    /// The node accepted the transaction (and, when waited for, a block
    /// holds it).
    Sent { tx_hash: [u8; 32], included: bool },
}

/// The work of `pqcd release declare`, shared with the node's declaration
/// at start. Prints nothing; every step that can fail says why.
pub(crate) async fn declare_release(args: &DeclareArgs) -> Result<DeclareOutcome> {
    use crate::cli::wallet::long_term::{fee_with_margin, ml_dsa_signature_len, Node};

    let config = pqcd::node::load_node_config(&args.config)?;
    let node_url = match (&args.node, &config.api_listen_addr) {
        (Some(url), _) => url.clone(),
        (None, Some(addr)) => own_api_url(addr),
        (None, None) => bail!(
            "{} has no api_listen_addr: give --node <url> of a node that accepts transactions",
            args.config.display()
        ),
    };
    let node = Node::new(&node_url);

    // The keystore the node signs with: the seeds of devnet.validators and
    // the file of devnet.keystore_path, as the node merges them.
    let mut keystore = pqcd::keystore::Keystore::from_validators(&config.devnet.validators, true)
        .context("failed to load the keys of devnet.validators[]")?;
    if let Some(path) = config.devnet.keystore_path.as_ref() {
        keystore
            .reload_if_changed(path)
            .with_context(|| format!("failed to load the node keystore {}", path.display()))?;
    }
    if keystore.is_empty() {
        bail!(
            "{} points at no validator key (devnet.keystore_path): only a validator declares",
            args.config.display()
        );
    }

    let binary = std::env::current_exe().context("cannot find the running binary")?;
    let local = {
        let path = binary.clone();
        tokio::task::spawn_blocking(move || pqcd::release_identity::imprint_of_file(&path))
            .await
            .context("hashing this binary did not finish")?
            .with_context(|| format!("cannot read {}", binary.display()))?
    };

    let tag = release_tag(env!("CARGO_PKG_VERSION"));
    let proof = match &args.proof {
        Some(path) => std::fs::read(path).with_context(|| format!("{}", path.display()))?,
        None => download_proof(&proof_url(&tag, pqc_types::RELEASE_BINARY_NAME)).await?,
    };
    let declaration = pqcd::release_identity::declaration_from_proof(&proof)?;
    if declaration.binary_imprint != local {
        bail!(
            "the proof is about another binary: {} in the release has the imprint {}, this \
             pqcd ({}) has {}. A validator declares only the binary it runs: install the \
             release, or give the proof of this one",
            declaration.part,
            hex::encode(declaration.binary_imprint),
            binary.display(),
            hex::encode(local)
        );
    }

    let (chain_id, height, fork_digest) = node.status().await?;
    if chain_id != declaration.chain_id.as_bytes() {
        bail!(
            "the proof is of the network {}, the node is on {}",
            declaration.chain_id,
            String::from_utf8_lossy(&chain_id)
        );
    }

    // The validator this keystore signs for, and its account key: the
    // consensus key is the operator account's key.
    let mut found = None;
    for address in keystore
        .iter_entries()
        .map(|(a, _)| a)
        .collect::<std::collections::BTreeSet<_>>()
    {
        let Some(validator) = node
            .get_json(&format!("/v1/validators/{}", hex::encode(address)))
            .await?
        else {
            continue;
        };
        found = Some((address, validator["data"].clone()));
        break;
    }
    let (operator, validator) = found.context(
        "no key of the node keystore belongs to a validator on this network: register the \
         validator first",
    )?;
    if validator["release_valid"].as_bool() == Some(true)
        && validator["release_binary_imprint"]
            .as_str()
            .is_some_and(|i| i.eq_ignore_ascii_case(&hex::encode(local)))
    {
        return Ok(DeclareOutcome::AlreadyDeclared {
            attestation_id: validator["release_attestation_id"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        });
    }

    node.wait_until_settled(&hex::encode(operator)).await?;
    let account = node
        .account(&operator)
        .await?
        .context("the operator account does not exist on the node")?;
    let (key_version, alg_id, seed) = account
        .keys
        .iter()
        .filter(|k| k.status != "revoked")
        .find_map(|k| {
            let pk = hex::decode(&k.public_key).ok()?;
            let entry = keystore.get_for_pk(&operator, &pk)?;
            let alg_id = AlgId::from_u16(k.alg_id)?;
            matches!(alg_id, AlgId::MlDsa65 | AlgId::MlDsa44).then_some((
                k.key_version,
                alg_id,
                entry.commit_seed,
            ))
        })
        .context(
            "the operator account holds no key of the node keystore: declare from a node whose \
             keystore holds the operator's key",
        )?;

    let payload = declaration.payload();
    let mut tx = pqcd::release_identity::declare_tx(
        &chain_id,
        pqc_types::Address(operator),
        alg_id,
        key_version,
        &payload,
        account.nonce,
        u64::MAX,
        pqcd::release_identity::DECLARE_GAS_LIMIT,
    )?;
    tx.fee = match args.fee {
        Some(fee) => fee,
        None => {
            let sized = pqc_tx::codec::encode_tx(&tx)
                .map_err(|e| anyhow!("failed to encode the transaction: {e}"))?;
            fee_with_margin(
                &tx,
                sized.len() + ml_dsa_signature_len(alg_id),
                &node.fee_params().await?,
            )
        }
    };

    if args.dry_run {
        println!("validator:      {}", hex::encode(operator));
        println!("network:        {}", declaration.chain_id);
        println!("attestation:    {}", declaration.attestation_id.to_hex());
        println!(
            "binary:         {} ({})",
            declaration.part,
            binary.display()
        );
        println!("imprint:        {}", hex::encode(local));
        println!("steps:          {}", declaration.steps.len());
        println!("node height:    {height}");
        println!("fee:            {}", tx.fee);
        println!("dry run: nothing sent");
        return Ok(DeclareOutcome::DryRun);
    }

    let signed = pqcd::release_identity::sign_declare_tx(tx, &fork_digest, &seed)?;
    let tx_hash = node.submit(&signed).await.context(
        "a validator's own API usually refuses transactions (api.public_tx_submission = false): \
         give --node <url> of a node that accepts them",
    )?;
    let included = args.wait_secs > 0 && node.wait_for(&tx_hash, args.wait_secs).await?;
    if args.wait_secs > 0 && !included {
        bail!(
            "DECLARE_OK {} but not in a block after {}s: check /v1/txs/{} and /v1/validators/{}",
            hex::encode(tx_hash),
            args.wait_secs,
            hex::encode(tx_hash),
            hex::encode(operator)
        );
    }
    Ok(DeclareOutcome::Sent { tx_hash, included })
}

async fn cmd_release_declare(args: &[String]) -> Result<()> {
    let parsed = parse_declare_args(args)?;
    match declare_release(&parsed).await? {
        DeclareOutcome::AlreadyDeclared { attestation_id } => {
            println!("already declared: this binary, release attestation {attestation_id}")
        }
        DeclareOutcome::DryRun => {}
        DeclareOutcome::Sent { tx_hash, included } => {
            println!("DECLARE_OK {}", hex::encode(tx_hash));
            if included {
                println!(
                    "in a block: from the next one the validator's votes count under rules \
                     version 11"
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::path::Path;

    fn args(rest: &[&str]) -> Vec<String> {
        ["pqcd", "release", "verify"]
            .iter()
            .chain(rest)
            .map(|s| s.to_string())
            .collect()
    }

    #[test]
    fn flags_are_parsed() {
        let parsed = parse_release_args(&args(&[
            "--binary",
            "/tmp/pqcd",
            "--proof",
            "p.json",
            "--tag",
            "0.26.1",
            "--json",
        ]))
        .unwrap();
        assert_eq!(parsed.binary.as_deref(), Some(Path::new("/tmp/pqcd")));
        assert_eq!(parsed.proof.as_deref(), Some(Path::new("p.json")));
        assert_eq!(parsed.tag.as_deref(), Some("0.26.1"));
        assert!(parsed.json && !parsed.offline);
        assert_eq!(
            parse_release_args(&args(&[])).unwrap(),
            ReleaseArgs::default()
        );
        assert!(parse_release_args(&args(&["--offline", "--node", "x"])).is_err());
        assert!(parse_release_args(&args(&["--binary"])).is_err());
        assert!(parse_release_args(&args(&["--nope"])).is_err());
    }

    #[test]
    fn the_proof_url_is_under_release_proofs() {
        assert_eq!(
            proof_url("v0.26.1", "pqcd"),
            "https://raw.githubusercontent.com/v1p3r4llbl4ck-86/viper-pq-chain/main/\
             release-proofs/v0.26.1/pqcd.proof.json"
        );
    }

    #[tokio::test]
    async fn a_missing_binary_or_proof_is_not_verified() {
        let check = ReleaseCheck {
            binary: PathBuf::from("/nonexistent/pqcd"),
            tag: "v0.26.1".into(),
            proof: None,
            node: None,
            genesis: None,
        };
        let release = check_release(&check).await;
        assert!(!release.verified);
        assert!(release.reason.unwrap().contains("no such file"));

        let check = ReleaseCheck {
            binary: std::env::current_exe().unwrap(),
            proof: Some(PathBuf::from("/nonexistent/pqcd.proof.json")),
            ..check
        };
        let release = check_release(&check).await;
        assert!(!release.verified);
        assert_eq!(release.tag.as_deref(), Some("v0.26.1"));
    }

    fn declare_args(rest: &[&str]) -> Vec<String> {
        ["pqcd", "release", "declare"]
            .iter()
            .chain(rest)
            .map(|s| s.to_string())
            .collect()
    }

    #[test]
    fn declare_flags_are_parsed() {
        let parsed = parse_declare_args(&declare_args(&[
            "/etc/pqchain/node.json",
            "--proof",
            "pqcd.proof.json",
            "--node",
            "http://192.0.2.10:8080",
            "--fee",
            "5000",
            "--wait-secs",
            "0",
            "--dry-run",
        ]))
        .unwrap();
        assert_eq!(
            parsed,
            DeclareArgs {
                config: PathBuf::from("/etc/pqchain/node.json"),
                proof: Some(PathBuf::from("pqcd.proof.json")),
                node: Some("http://192.0.2.10:8080".into()),
                fee: Some(5_000),
                wait_secs: 0,
                dry_run: true,
            }
        );
        let defaults = parse_declare_args(&declare_args(&["node.json"])).unwrap();
        assert_eq!(defaults.wait_secs, 120);
        assert!(!defaults.dry_run);
        assert!(parse_declare_args(&declare_args(&[])).is_err());
        assert!(parse_declare_args(&declare_args(&["--dry-run"])).is_err());
        assert!(parse_declare_args(&declare_args(&["node.json", "--fee", "x"])).is_err());
        assert!(parse_declare_args(&declare_args(&["node.json", "--what"])).is_err());
    }

    #[test]
    fn the_own_api_is_reached_on_loopback() {
        assert_eq!(own_api_url("0.0.0.0:8080"), "http://127.0.0.1:8080");
        assert_eq!(own_api_url("[::]:8080"), "http://[::1]:8080");
        assert_eq!(own_api_url("192.0.2.7:8080"), "http://192.0.2.7:8080");
    }
}
