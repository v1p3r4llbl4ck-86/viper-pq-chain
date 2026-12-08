// SPDX-License-Identifier: BUSL-1.1
//! `pqcd anchor`: the external anchors of a node (ADR-081), by hand.
//!
//! A node with `anchors.enabled` does all of this by itself. These commands
//! are for a node that does not, and for looking at what is there.
//!
//! - `pqcd anchor run <node.json> [--max <windows>]` — the node must be
//!   **stopped** (the chain store is opened to read the block hashes).
//!   Anchors the closed windows that have no anchor yet, newest first, then
//!   asks the calendars about the pending proofs.
//! - `pqcd anchor upgrade <node.json>` — node running or stopped: asks the
//!   calendars for the Bitcoin attestation of every pending proof.
//! - `pqcd anchor status <node.json> [--json]` — node running or stopped:
//!   what is anchored, what is pending.

use std::path::Path;

use anyhow::{bail, Context, Result};
use pqcd::anchors::{
    records_from_config_path, run_from_config_path, upgrade_from_config_path, AnchorRecord,
    UpgradeSummary,
};

pub const ANCHOR_USAGE: &str = "Usage:
  pqcd anchor run <node-config.json> [--max <windows>]
  pqcd anchor upgrade <node-config.json>
  pqcd anchor status <node-config.json> [--json]

run      anchors the block windows of a STOPPED node that have no anchor yet (newest
         first, --max at a time; default: anchors.max_windows_per_run), then does what
         `upgrade` does. A running node anchors by itself when anchors.enabled is true.
upgrade  asks the OpenTimestamps calendars for the Bitcoin attestation of the pending
         proofs. Works beside a running node.
status   lists the anchored windows. Works beside a running node.

The services are those of the `anchors` section of the node configuration.";

fn config_path(args: &[String]) -> Result<&Path> {
    args.get(3)
        .filter(|arg| !arg.starts_with("--"))
        .map(|arg| Path::new(arg.as_str()))
        .with_context(|| format!("no node configuration given\n{ANCHOR_USAGE}"))
}

fn utc(unix: u64) -> String {
    viper_evidence::report::unix_seconds_utc(unix)
}

fn print_record(record: &AnchorRecord) {
    println!(
        "window {}..={}  digest {}",
        record.first_height,
        record.last_height,
        record.digest.to_hex()
    );
    for stamp in &record.tsa {
        println!(
            "  time-stamp      {}  {}  ({})",
            utc(stamp.gen_time_unix),
            stamp.signer_subject,
            stamp.url
        );
    }
    for proof in &record.ots {
        match (proof.complete, proof.bitcoin_height) {
            (true, Some(height)) => println!(
                "  OpenTimestamps  complete, Bitcoin block {height}  ({})",
                proof.calendar
            ),
            _ => println!(
                "  OpenTimestamps  pending since {}  ({})",
                utc(proof.submitted_unix),
                proof.calendar
            ),
        }
    }
}

fn print_upgrade(summary: &UpgradeSummary) {
    println!(
        "pending proofs asked about: {}; complete now: {}; still pending: {}; failed: {}",
        summary.asked, summary.upgraded, summary.still_pending, summary.failed
    );
}

async fn cmd_anchor_run(args: &[String]) -> Result<()> {
    let path = config_path(args)?;
    let max = match args.get(4).map(String::as_str) {
        None => None,
        Some("--max") => Some(
            args.get(5)
                .and_then(|value| value.parse::<u32>().ok())
                .filter(|max| *max > 0)
                .with_context(|| format!("--max needs a number above 0\n{ANCHOR_USAGE}"))?,
        ),
        Some(_) => bail!("{ANCHOR_USAGE}"),
    };
    if args.len() > 6 {
        bail!("{ANCHOR_USAGE}");
    }
    let report = run_from_config_path(path, max).await?;
    println!("chain tip: {}", report.tip);
    for record in &report.anchored {
        print_record(record);
    }
    for (first, last) in &report.not_anchored {
        println!("window {first}..={last}  NOT anchored");
    }
    if report.anchored.is_empty() && report.not_anchored.is_empty() {
        println!("no window is due");
    }
    print_upgrade(&report.upgrade);
    let failures = report.failures.ots_submit + report.failures.tsa + report.failures.ots_upgrade;
    if failures > 0 {
        println!(
            "requests that failed: {failures}{}",
            report
                .last_error
                .as_ref()
                .map(|e| format!(" (last: {e})"))
                .unwrap_or_default()
        );
    }
    if !report.not_anchored.is_empty() {
        bail!(
            "{} window(s) could not be anchored; run again later",
            report.not_anchored.len()
        );
    }
    println!("ANCHOR_OK");
    Ok(())
}

async fn cmd_anchor_upgrade(args: &[String]) -> Result<()> {
    let path = config_path(args)?;
    if args.len() > 4 {
        bail!("{ANCHOR_USAGE}");
    }
    let (summary, last_error) = upgrade_from_config_path(path).await?;
    print_upgrade(&summary);
    if let Some(error) = last_error {
        println!("last error: {error}");
    }
    Ok(())
}

fn cmd_anchor_status(args: &[String]) -> Result<()> {
    let path = config_path(args)?;
    let json = match args.get(4).map(String::as_str) {
        None => false,
        Some("--json") if args.len() == 5 => true,
        Some(_) => bail!("{ANCHOR_USAGE}"),
    };
    let (config, records) = records_from_config_path(path)?;
    let pending: usize = records
        .iter()
        .map(|r| r.ots.iter().filter(|o| !o.complete).count())
        .sum();
    let complete: usize = records
        .iter()
        .map(|r| r.ots.iter().filter(|o| o.complete).count())
        .sum();
    let stamps: usize = records.iter().map(|r| r.tsa.len()).sum();
    if json {
        let value = serde_json::json!({
            "enabled": config.anchors.enabled,
            "window_blocks": config.anchors.window_blocks,
            "windows": records.len(),
            "ots_pending": pending,
            "ots_complete": complete,
            "tsa_tokens": stamps,
            "records": records,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&value).context("encoding the status")?
        );
        return Ok(());
    }
    println!(
        "anchoring in the node: {}",
        if config.anchors.enabled { "on" } else { "off" }
    );
    println!("window: {} blocks", config.anchors.window_blocks);
    println!(
        "anchored windows: {} ({stamps} time-stamp(s); OpenTimestamps: {complete} complete, \
         {pending} pending)",
        records.len()
    );
    for record in &records {
        print_record(record);
    }
    Ok(())
}

/// `pqcd anchor <run|upgrade|status>`.
pub async fn cmd_anchor(args: &[String]) -> Result<()> {
    match args.get(2).map(String::as_str) {
        Some("run") => cmd_anchor_run(args).await,
        Some("upgrade") => cmd_anchor_upgrade(args).await,
        Some("status") => cmd_anchor_status(args),
        _ => bail!("{ANCHOR_USAGE}"),
    }
}
