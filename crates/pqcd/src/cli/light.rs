// SPDX-License-Identifier: BUSL-1.1
//! `pqcd light` — a light client that follows the validator set (ADR-107).

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use pqcd::light::{LightClient, NodeApi, TrustRoot, TrustedState};
use viper_evidence::GenesisFile;

pub const LIGHT_USAGE: &str = "Usage:
  pqcd light sync --node <url> [--trust <genesis.json | height:hash>] [--state <file>]
  pqcd light verify-tx <tx-hash> --node <url> [--state <file>]
  pqcd light show [--state <file>]

sync       follows the chain from the trusted point to the node's tip: every
           validator-set change is a block signed by more than two thirds of
           the set before it, whose state commits to the new set. Prints each
           change it crosses and saves the light state (default
           light-state.json). --trust is needed the first time: the network's
           genesis file, or height:hash of a block after which the set changed.
verify-tx  checks that a transaction is listed in a block finalized by the set
           the light state holds for that block (sync first).
show       prints the light state.";

const DEFAULT_STATE: &str = "light-state.json";

#[derive(Debug, PartialEq, Eq)]
enum Trust {
    Genesis(PathBuf),
    Checkpoint(u64, [u8; 32]),
}

fn parse_trust(value: &str) -> Result<Trust> {
    if let Some((height, hash)) = value.split_once(':') {
        if let Ok(height) = height.parse::<u64>() {
            let bytes = hex::decode(hash.trim_start_matches("0x"))
                .context("the hash of --trust height:hash must be hex")?;
            let hash = <[u8; 32]>::try_from(bytes.as_slice())
                .map_err(|_| anyhow!("the hash of --trust height:hash must be 32 bytes"))?;
            if height == 0 {
                bail!("block 0 is the genesis: give the genesis file to --trust");
            }
            return Ok(Trust::Checkpoint(height, hash));
        }
    }
    Ok(Trust::Genesis(PathBuf::from(value)))
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Args {
    node: Option<String>,
    trust: Option<String>,
    state: Option<PathBuf>,
    positional: Vec<String>,
}

fn parse_args(args: &[String]) -> Result<Args> {
    let mut out = Args::default();
    let mut i = 3;
    while i < args.len() {
        let value = |i: usize| {
            args.get(i + 1)
                .cloned()
                .with_context(|| format!("{} requires a value\n{LIGHT_USAGE}", args[i]))
        };
        match args[i].as_str() {
            "--node" => {
                out.node = Some(value(i)?);
                i += 2;
            }
            "--trust" => {
                out.trust = Some(value(i)?);
                i += 2;
            }
            "--state" => {
                out.state = Some(PathBuf::from(value(i)?));
                i += 2;
            }
            flag if flag.starts_with("--") => bail!("unknown flag {flag}\n{LIGHT_USAGE}"),
            other => {
                out.positional.push(other.to_string());
                i += 1;
            }
        }
    }
    Ok(out)
}

pub async fn cmd_light(args: &[String]) -> Result<()> {
    match args.get(2).map(String::as_str) {
        Some("sync") => cmd_sync(parse_args(args)?).await,
        Some("verify-tx") => cmd_verify_tx(parse_args(args)?).await,
        Some("show") => cmd_show(parse_args(args)?),
        _ => bail!("{LIGHT_USAGE}"),
    }
}

fn state_path(args: &Args) -> PathBuf {
    args.state
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STATE))
}

/// The saved state, checked against `--trust` when both are there; or a new
/// one from `--trust`.
async fn initial_state(
    client: &LightClient,
    path: &Path,
    trust: Option<&str>,
) -> Result<TrustedState> {
    let trust = trust.map(parse_trust).transpose()?;
    if path.exists() {
        let state = TrustedState::load(path)?;
        match (&trust, &state.trusted_from) {
            (None, _) => {}
            (Some(Trust::Genesis(file)), TrustRoot::Genesis { genesis_sha256 }) => {
                let genesis = GenesisFile::from_path(file).map_err(|e| anyhow!(e))?;
                if genesis.sha256.as_slice() != genesis_sha256.as_slice() {
                    bail!(
                        "{} was started from another genesis file than {}: use another --state",
                        path.display(),
                        file.display()
                    );
                }
            }
            (
                Some(Trust::Checkpoint(height, hash)),
                TrustRoot::Checkpoint {
                    height: h,
                    block_hash,
                },
            ) if height == h && hash.as_slice() == block_hash.as_slice() => {}
            (Some(_), _) => bail!(
                "{} was started from another trust point: use another --state, or leave \
                 --trust out to continue it",
                path.display()
            ),
        }
        return Ok(state);
    }
    match trust {
        None => bail!(
            "no light state at {}: give --trust <genesis.json | height:hash> the first time",
            path.display()
        ),
        Some(Trust::Genesis(file)) => {
            let genesis = GenesisFile::from_path(&file).map_err(|e| anyhow!(e))?;
            let anchor = client.anchor().await?;
            Ok(TrustedState::from_genesis(&genesis, anchor.as_ref())?)
        }
        Some(Trust::Checkpoint(height, hash)) => client.checkpoint(height, &hash).await,
    }
}

async fn cmd_sync(args: Args) -> Result<()> {
    let node = args
        .node
        .clone()
        .with_context(|| format!("--node is required\n{LIGHT_USAGE}"))?;
    let path = state_path(&args);
    let client = LightClient::new(&node)?;
    let mut state = initial_state(&client, &path, args.trust.as_deref()).await?;
    println!(
        "light state: {} from block {} ({} validators)",
        state.chain_id,
        state.height,
        state.current_set()?.len()
    );
    let result = client
        .sync(&mut state, |change| println!("set change: {change}"))
        .await;
    // Whatever was verified before an error is kept.
    state.save(&path)?;
    let report = result?;
    let api = match report.api {
        NodeApi::Light => "light-client routes",
        NodeApi::Evidence => "evidence file (node before 0.36)",
    };
    println!(
        "SYNCED: block {} -> {} ({}), {} validator-set change(s) crossed, tip {}…{}; {} \
         validators in force; via {api}; state saved to {}",
        report.from_height,
        report.to_height,
        state.chain_id,
        report.changes.len(),
        report.tip_hash.chars().take(16).collect::<String>(),
        report
            .tip_signed_by
            .map(|n| format!(" signed by {n}"))
            .unwrap_or_default(),
        report.validators,
        path.display()
    );
    Ok(())
}

async fn cmd_verify_tx(args: Args) -> Result<()> {
    let node = args
        .node
        .clone()
        .with_context(|| format!("--node is required\n{LIGHT_USAGE}"))?;
    let hash_hex = args
        .positional
        .first()
        .with_context(|| format!("the transaction hash is required\n{LIGHT_USAGE}"))?;
    let bytes = hex::decode(hash_hex.trim_start_matches("0x")).context("the hash must be hex")?;
    let hash = <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| anyhow!("the hash must be 32 bytes (64 hex characters)"))?;
    let path = state_path(&args);
    let state = TrustedState::load(&path)?;
    let client = LightClient::new(&node)?;
    let inclusion = client.verify_tx(&state, &hash).await?;
    println!(
        "INCLUDED: transaction {} is number {} of block {} ({}…), finalized by {} of {} \
         validators of the set the light state holds for that block. Inclusion only: this does \
         not say what executing it did.",
        hex::encode(inclusion.tx_hash),
        inclusion.tx_index,
        inclusion.height,
        &hex::encode(inclusion.block_hash)[..16],
        inclusion.signed_by,
        inclusion.validators
    );
    Ok(())
}

fn cmd_show(args: Args) -> Result<()> {
    let path = state_path(&args);
    let state = TrustedState::load(&path)?;
    println!("{}", serde_json::to_string_pretty(&state)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_is_a_checkpoint_or_a_file() {
        let hash = "ab".repeat(32);
        assert_eq!(
            parse_trust(&format!("120:{hash}")).unwrap(),
            Trust::Checkpoint(120, [0xab; 32])
        );
        assert_eq!(
            parse_trust("genesis/viper-testnet-7/genesis.json").unwrap(),
            Trust::Genesis(PathBuf::from("genesis/viper-testnet-7/genesis.json"))
        );
        assert!(parse_trust("120:abcd").is_err());
        assert!(parse_trust(&format!("0:{hash}")).is_err());
    }

    #[test]
    fn args_are_parsed() {
        let args: Vec<String> = [
            "pqcd",
            "light",
            "sync",
            "--node",
            "http://127.0.0.1:1",
            "--state",
            "s.json",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let parsed = parse_args(&args).unwrap();
        assert_eq!(parsed.node.as_deref(), Some("http://127.0.0.1:1"));
        assert_eq!(parsed.state, Some(PathBuf::from("s.json")));
        assert!(parse_args(&[args, vec!["--bogus".into()]].concat()).is_err());
    }
}
