// SPDX-License-Identifier: BUSL-1.1
//! `pqcd lists reindex <node-config.json>` — rebuild, with the node stopped,
//! the list index behind `GET /v1/txs` and `GET /v1/attestations`
//! (`pqcd::list_index`, ADR-085).

use std::path::Path;

use anyhow::{bail, Context, Result};

const LISTS_USAGE: &str = "Usage:
  pqcd lists reindex <node-config.json>

reindex  rebuilds the list index (GET /v1/txs, GET /v1/attestations) of a
         stopped node from the blocks in its chain store. A node that starts
         this version on existing chain data needs it once; no block is
         executed, and the chain data is only read.";

fn cmd_lists_reindex(args: &[String]) -> Result<()> {
    let config_path = args
        .get(3)
        .with_context(|| format!("no node configuration given\n{LISTS_USAGE}"))?;
    if args.len() > 4 {
        bail!("{LISTS_USAGE}");
    }
    eprintln!("reading the stored blocks (the node must be stopped)...");
    let report = pqcd::list_index::reindex_from_config_path(Path::new(config_path), |height| {
        if height.is_multiple_of(100_000) {
            eprintln!("  block {height}");
        }
    })?;
    println!("REINDEX_OK");
    println!(
        "indexed heights: {}..={}",
        report.first_height, report.last_height
    );
    println!("transactions: {}", report.transactions);
    println!("attestations: {}", report.attestations);
    if report.first_height > 1 {
        println!(
            "note: the chain store of this node does not hold the blocks below {} \
             (snapshot or pruning): its lists start there.",
            report.first_height
        );
    }
    println!("Start the node again: it serves GET /v1/txs and GET /v1/attestations.");
    Ok(())
}

/// `pqcd lists <reindex>`.
pub fn cmd_lists(args: &[String]) -> Result<()> {
    match args.get(2).map(String::as_str) {
        Some("reindex") => cmd_lists_reindex(args),
        _ => bail!("{LISTS_USAGE}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_argument_prints_the_usage() {
        let args: Vec<String> = ["pqcd", "lists", "reindex"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let err = cmd_lists(&args).expect_err("usage");
        assert!(err.to_string().contains("pqcd lists reindex"), "{err}");
        let err = cmd_lists(&args[..2]).expect_err("usage");
        assert!(err.to_string().contains("Usage"), "{err}");
    }
}
