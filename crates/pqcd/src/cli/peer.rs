// SPDX-License-Identifier: BUSL-1.1
//! `pqcd peer-id <node_id> [--salt <hex>]` — derive the deterministic
//! libp2p PeerId for a node identity, optionally bound to a 32-byte
//! `libp2p_seed_salt_hex` (per the rotation guardrail scoped in
//! the private design notes).
//!
//! Two forms:
//!
//! - `pqcd peer-id validator-1` — legacy `node_id`-only path. Reproduces
//!   the PeerId of a peer running with no `devnet.libp2p_seed_salt_hex`
//!   in its `node.json` (the pre-Stage-A.1 deployment state).
//!
//! - `pqcd peer-id validator-1 --salt <64-hex-chars>` — salted path.
//!   Reproduces the PeerId of a peer running with the matching salt set
//!   in its `node.json`. Used by the rotation cron to compute the
//!   `new_peer_id` field of a `ValidatorRotatePeerId` tx BEFORE
//!   restarting pqcd, so the on-chain binding and the live identity
//!   agree the moment the swarm reinit completes.
//!
//! - `--alg ml-dsa-65` (with `--salt`) — the PeerId of the node's post-quantum
//!   identity instead of the Ed25519 one (ADR-079).
//!
//! - `pqcd peer-id --node-config <node.json>` — both PeerIds of that node, read
//!   from its configuration, so that the salt never goes on a command line.

use anyhow::{bail, Context, Result};

const USAGE: &str =
    "Usage: pqcd peer-id <node_id> [--salt <hex64>] [--alg ed25519|ml-dsa-65]\n       \
                     pqcd peer-id --node-config <node.json>";

pub fn cmd_peer_id(args: &[String]) -> Result<()> {
    let node_id = args.get(2).context(USAGE)?;
    if node_id == "--node-config" {
        let path = args.get(3).context(USAGE)?;
        let (ed25519, ml_dsa) = pqcd::p2p::peer_ids_from_config_path(std::path::Path::new(path))?;
        println!("ed25519    {ed25519}");
        if let Some(ml_dsa) = ml_dsa {
            println!("ml-dsa-65  {ml_dsa}");
        }
        return Ok(());
    }

    let mut ml_dsa = false;
    let mut salt_hex: Option<String> = None;
    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--salt" => {
                salt_hex = Some(
                    args.get(i + 1)
                        .context("--salt requires a 64-char hex value")?
                        .clone(),
                );
                i += 2;
            }
            "--alg" => {
                ml_dsa = match args.get(i + 1).map(String::as_str) {
                    Some("ed25519") => false,
                    Some("ml-dsa-65") => true,
                    _ => bail!("--alg is ed25519 or ml-dsa-65"),
                };
                i += 2;
            }
            _ => bail!("unknown flag: {}", args[i]),
        }
    }

    let salt = salt_hex.as_deref().map(parse_salt).transpose()?;
    let peer_id = match (ml_dsa, &salt) {
        (false, salt) => pqcd::p2p::deterministic_peer_id(node_id, salt.as_ref()),
        (true, Some(salt)) => pqcd::p2p::deterministic_ml_dsa65_peer_id(node_id, salt),
        (true, None) => bail!("--alg ml-dsa-65 needs --salt"),
    };
    println!("{peer_id}");
    Ok(())
}

fn parse_salt(hex_str: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim()).context("the salt is not valid hex")?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| anyhow::anyhow!("the salt is {} bytes; expected 32", v.len()))
}
