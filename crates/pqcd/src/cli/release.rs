// SPDX-License-Identifier: BUSL-1.1
//! `pqcd release verify`: is this binary a registered release? (TASK-270,
//! ADR-097)
//!
//! The matching is `viper_evidence::release`; this module only finds the
//! binary, the proof and the node, and prints the verdict. The proof comes
//! from a file or, by default, from the `release-proofs/` folder of the
//! public repository: GitHub is transport, the verdict rests on the genesis
//! of the network and the release publishers compiled into this build.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use viper_evidence::release::{release_binary_name, release_tag};
use viper_evidence::{
    check_live, verify_release, DocumentCheck, GenesisFile, LiveAttestation, ReleaseReport,
};

/// The node asked for the status of the attestation today.
pub const DEFAULT_NODE: &str = "https://pqchain.agwswebconsulting.it";

/// Where the proofs of the releases are published (`release-proofs/<tag>/`
/// of the public repository).
pub const PROOFS_BASE_URL: &str =
    "https://raw.githubusercontent.com/v1p3r4llbl4ck-86/viper-pq-chain/main/release-proofs";

/// A proof is an evidence file of a few hundred kilobytes; refuse to read
/// more than this from the network.
const MAX_PROOF_BYTES: usize = 16 * 1024 * 1024;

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

/// The URL of the published proof of `binary_name` for `tag`.
pub(crate) fn proof_url(tag: &str, binary_name: &str) -> String {
    format!("{PROOFS_BASE_URL}/{tag}/{binary_name}.proof.json")
}

fn client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .context("failed to build the HTTP client")
}

/// The published proof. A 404 means no proof was published for that tag.
async fn download_proof(url: &str) -> Result<Vec<u8>> {
    let resp = client()?
        .get(url)
        .send()
        .await
        .with_context(|| format!("failed to reach {url}"))?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        bail!("no proof is published at {url}: not a registered release, or give --proof <file>");
    }
    if !status.is_success() {
        bail!("{url} answered HTTP {status}");
    }
    let body = resp
        .bytes()
        .await
        .with_context(|| format!("{url} did not answer in full"))?;
    if body.len() > MAX_PROOF_BYTES {
        bail!("{url} is larger than a proof can be");
    }
    Ok(body.to_vec())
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
        _ => bail!("{RELEASE_USAGE}"),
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
}
