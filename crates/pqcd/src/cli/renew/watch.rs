// SPDX-License-Identifier: BUSL-1.1
//! `pqcd renew watch` — a folder that seals and renews itself (TASK-264).
//!
//! The pieces exist and are started by hand: `renew scan`, `renew anchor`,
//! `renew verify`. This command is the hand. At every round it:
//!
//! 1. finishes what an earlier round left half done (a package scanned and
//!    not anchored, because the node was away);
//! 2. looks for files that are new in the folder, or changed, and that
//!    nobody has written to for a while, and seals them together: one
//!    package, one attestation;
//! 3. renews the newest package of every batch when the network's algorithm
//!    registry no longer lists as `active` an algorithm its attestation was
//!    signed with, or when `--renew-every` says it is time;
//! 4. checks offline every package it made, and writes what is provable.
//!
//! The archive directory holds the packages (`b0001-g1`, then `b0001-g2` when
//! the first is renewed, and so on), `watch.json` (what was sealed, to tell a
//! new file from a known one) and `report.json`. A package is a
//! `viper-renewal-v1` package like any other: `pqcd renew verify` reads it
//! with no help from this command.
//!
//! What it does not know: a date on which an algorithm falls. The registry
//! gives a state, not a calendar, so the report says which algorithms each
//! proof rests on and what the network says of them today.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use viper_evidence::report::unix_seconds_utc;
use viper_evidence::{GenesisFile, VerifyOptions};

use super::{
    anchor_package, flag_value, hash_file, read_bitcoin_headers, read_json, read_tsa_certs,
    relative_text, scan_package, unix_now, verify_package, walk, write_json, AnchorArgs, Node,
    Package, ScanRequest,
};

pub(crate) const WATCH_USAGE: &str = "Usage:
  pqcd renew watch <folder> --archive <dir> --node <url> --wallet <keystore>
                   [--once] [--every <span>] [--settle <span>] [--renew-every <span>]
                   [--genesis <genesis.json>] [--no-copy] [--wait-secs <n>] [--fee <venom>]

watch    keeps <folder> sealed without a hand. At every round: the files that
         are new or changed, and that nobody wrote to for --settle, are sealed
         together (one package, one attestation); the newest package of every
         batch is renewed when the network no longer lists as active an
         algorithm its attestation was signed with, or when --renew-every says
         so; every package made is checked offline. The packages, watch.json
         and report.json go into --archive, which must not be the folder.
         The passphrase of the wallet is read from VIPER_PASSPHRASE.
         --once         one round, then exit: non-zero when something failed
         --every        time between rounds (default 5m)
         --settle       how long a file must have been left alone (default 30s)
         --renew-every  also renew a package this long after it was anchored
         --genesis      check the packages against this genesis
         --no-copy      do not keep a copy of the documents in the packages:
                        a document changed or moved after it was sealed then
                        stops the renewal of its batch
         A span is a number and s, m, h or d: 90s, 5m, 12h, 180d.";

const STATE_FILE: &str = "watch.json";
const REPORT_FILE: &str = "report.json";
const STATE_FORMAT: &str = "viper-watch-v1";
const REPORT_FORMAT: &str = "viper-watch-report-v1";
const LIFECYCLE_ACTIVE: &str = "active";

const REASON_NEW: &str = "new-files";
const REASON_INTERVAL: &str = "interval";
const REASON_REGISTRY: &str = "registry";

/// What was sealed and where, kept between rounds.
#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    format: String,
    folder: String,
    next_batch: u32,
    batches: Vec<Batch>,
}

/// Files sealed together, and the packages that prove them: the first, then
/// one for every renewal. The last is the one to hand out.
#[derive(Debug, Serialize, Deserialize)]
struct Batch {
    id: u32,
    files: Vec<Sealed>,
    generations: Vec<Generation>,
    /// Why the last round could not go on with this batch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trouble: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Sealed {
    /// Relative to the folder, `/` between the parts.
    path: String,
    sha256: String,
    size: u64,
    /// Seconds since 1970 of the last write, as the file system gave it.
    modified: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Generation {
    /// The package, a directory of the archive.
    dir: String,
    generation: u32,
    reason: String,
    scanned_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    anchored_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attestation_id: Option<String>,
    /// The algorithms the attestation was signed with.
    #[serde(default)]
    algorithms: Vec<Algorithm>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Algorithm {
    alg_id: u16,
    name: String,
}

struct Config {
    folder: PathBuf,
    archive: PathBuf,
    node_url: String,
    wallet: String,
    once: bool,
    every: u64,
    settle: u64,
    renew_every: Option<u64>,
    genesis: Option<PathBuf>,
    copy: bool,
    wait_secs: u64,
    fee: Option<u64>,
}

/// `90s`, `5m`, `12h`, `180d` → seconds.
fn parse_span(text: &str, flag: &str) -> Result<u64> {
    let (digits, unit) = text.split_at(text.len().saturating_sub(1));
    let each = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => bail!("{flag} {text}: a span is a number and s, m, h or d (90s, 5m, 12h, 180d)"),
    };
    let count: u64 = digits
        .parse()
        .with_context(|| format!("{flag} {text}: not a number before the unit"))?;
    if count == 0 {
        bail!("{flag} {text}: must be more than zero");
    }
    count
        .checked_mul(each)
        .with_context(|| format!("{flag} {text}: too long"))
}

fn parse_args(args: &[String]) -> Result<Config> {
    let folder = PathBuf::from(args.get(3).context(WATCH_USAGE)?);
    let mut archive = None;
    let mut node_url = None;
    let mut wallet = None;
    let mut config = Config {
        folder,
        archive: PathBuf::new(),
        node_url: String::new(),
        wallet: String::new(),
        once: false,
        every: 300,
        settle: 30,
        renew_every: None,
        genesis: None,
        copy: true,
        wait_secs: 120,
        fee: None,
    };
    let mut i = 4;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--once" => {
                config.once = true;
                i += 1;
                continue;
            }
            "--no-copy" => {
                config.copy = false;
                i += 1;
                continue;
            }
            _ => {}
        }
        let value = flag_value(args, i, flag)?;
        match flag {
            "--archive" => archive = Some(PathBuf::from(value)),
            "--node" => node_url = Some(value.to_string()),
            "--wallet" => wallet = Some(value.to_string()),
            "--every" => config.every = parse_span(value, flag)?,
            "--settle" => config.settle = parse_span(value, flag)?,
            "--renew-every" => config.renew_every = Some(parse_span(value, flag)?),
            "--genesis" => config.genesis = Some(PathBuf::from(value)),
            "--wait-secs" => {
                config.wait_secs = value.parse().context("--wait-secs must be a number")?;
            }
            "--fee" => config.fee = Some(value.parse().context("--fee must be a number")?),
            _ => bail!("unknown flag: {flag}\n{WATCH_USAGE}"),
        }
        i += 2;
    }
    config.archive = archive.with_context(|| format!("--archive is required\n{WATCH_USAGE}"))?;
    config.node_url = node_url.with_context(|| format!("--node is required\n{WATCH_USAGE}"))?;
    config.wallet = wallet.with_context(|| format!("--wallet is required\n{WATCH_USAGE}"))?;
    Ok(config)
}

/// The folder and the archive as the file system names them. The archive is
/// made when missing; it may be inside the folder (it is then not watched),
/// never the folder itself.
fn settle_places(config: &mut Config) -> Result<()> {
    config.folder = config
        .folder
        .canonicalize()
        .with_context(|| format!("{}: no such folder", config.folder.display()))?;
    if !config.folder.is_dir() {
        bail!("{} is not a folder", config.folder.display());
    }
    std::fs::create_dir_all(&config.archive)
        .with_context(|| format!("failed to create {}", config.archive.display()))?;
    config.archive = config
        .archive
        .canonicalize()
        .with_context(|| format!("{}: no such directory", config.archive.display()))?;
    if config.archive == config.folder || config.folder.starts_with(&config.archive) {
        bail!("--archive must not be the watched folder, nor a directory that holds it");
    }
    Ok(())
}

fn load_state(config: &Config) -> Result<State> {
    let path = config.archive.join(STATE_FILE);
    let folder = config.folder.display().to_string();
    if !path.is_file() {
        return Ok(State {
            format: STATE_FORMAT.to_string(),
            folder,
            next_batch: 1,
            batches: Vec::new(),
        });
    }
    let state: State = read_json(&path)?;
    if state.format != STATE_FORMAT {
        bail!(
            "{}: format {:?}, expected {STATE_FORMAT}",
            path.display(),
            state.format
        );
    }
    if state.folder != folder {
        bail!(
            "{} is the archive of {}, not of {folder}: one archive, one folder",
            config.archive.display(),
            state.folder
        );
    }
    Ok(state)
}

/// Written beside and renamed over: a round that dies while writing leaves
/// the earlier state, not half of the new one.
fn save_state(config: &Config, state: &State) -> Result<()> {
    let path = config.archive.join(STATE_FILE);
    let tmp = config.archive.join(format!("{STATE_FILE}.tmp"));
    write_json(&tmp, state)?;
    std::fs::rename(&tmp, &path).with_context(|| format!("failed to write {}", path.display()))
}

/// Names a program writes while it is still at work, and hidden files.
fn is_passing_name(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    name.starts_with('.')
        || name.starts_with("~$")
        || name.ends_with('~')
        || [".tmp", ".part", ".partial", ".crdownload", ".download"]
            .iter()
            .any(|end| name.to_ascii_lowercase().ends_with(end))
}

fn modified_secs(meta: &std::fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

/// What a round found in the folder.
#[derive(Debug, Default)]
struct Arrivals {
    /// New or changed, and left alone for `settle`: to seal now.
    ready: Vec<(PathBuf, Sealed)>,
    /// Written to less than `settle` ago: the next round looks again.
    waiting: usize,
    /// Symbolic links, never followed.
    links: usize,
}

fn arrivals(config: &Config, state: &State, now: u64) -> Result<Arrivals> {
    // The newest record of every path: a file sealed twice is known by its
    // last content.
    let mut known: HashMap<&str, &Sealed> = HashMap::new();
    for batch in &state.batches {
        for file in &batch.files {
            known.insert(file.path.as_str(), file);
        }
    }
    let mut found = Arrivals::default();
    let mut files = Vec::new();
    walk(
        &config.folder,
        &config.archive,
        &mut files,
        &mut found.links,
    )?;
    for path in files {
        if is_passing_name(&path) {
            continue;
        }
        let meta = match std::fs::metadata(&path) {
            Ok(meta) => meta,
            // Gone between the walk and now: a file on its way somewhere.
            Err(_) => continue,
        };
        let modified = modified_secs(&meta);
        // One file with a name that is not text must not stop the round for
        // every other file: it is named and left where it is.
        let relative = match relative_text(&config.folder, &path) {
            Ok(relative) => relative,
            Err(e) => {
                eprintln!("renew watch: leaving {} alone: {e:#}", path.display());
                continue;
            }
        };
        let before = known.get(relative.as_str());
        if before.is_some_and(|b| b.size == meta.len() && b.modified == modified) {
            continue;
        }
        if now.saturating_sub(modified) < config.settle {
            found.waiting += 1;
            continue;
        }
        let hashes = match hash_file(&path) {
            Ok(hashes) => hashes,
            // Unreadable, or gone since the walk: counted as still arriving.
            Err(e) => {
                eprintln!("renew watch: cannot read {} yet: {e:#}", path.display());
                found.waiting += 1;
                continue;
            }
        };
        let sha256 = hex::encode(hashes.sha256);
        if before.is_some_and(|b| b.sha256 == sha256) {
            // Touched, not changed.
            continue;
        }
        found.ready.push((
            path,
            Sealed {
                path: relative,
                sha256,
                size: hashes.size,
                modified,
            },
        ));
    }
    Ok(found)
}

/// Whether the newest package of a batch is to be renewed now.
#[derive(Debug, PartialEq, Eq)]
enum Due {
    No,
    /// `--renew-every` has passed since it was anchored.
    Interval,
    /// The registry no longer lists this algorithm as active.
    Registry(String),
    /// The same, and the package was already renewed for that reason: the
    /// wallet still signs with it. Renewing again would change nothing.
    Stuck(String),
}

fn due(
    head: &Generation,
    now: u64,
    renew_every: Option<u64>,
    registry: Option<&BTreeMap<u16, String>>,
) -> Due {
    let Some(anchored_at) = head.anchored_at else {
        return Due::No;
    };
    let weak = registry.and_then(|registry| {
        head.algorithms.iter().find(|algorithm| {
            registry
                .get(&algorithm.alg_id)
                .is_some_and(|state| state != LIFECYCLE_ACTIVE)
        })
    });
    if let Some(algorithm) = weak {
        return if head.reason == REASON_REGISTRY {
            Due::Stuck(algorithm.name.clone())
        } else {
            Due::Registry(algorithm.name.clone())
        };
    }
    if renew_every.is_some_and(|every| now.saturating_sub(anchored_at) >= every) {
        return Due::Interval;
    }
    Due::No
}

/// `alg_id` → lifecycle, from `GET /v1/algorithms`.
async fn fetch_registry(node: &Node) -> Result<BTreeMap<u16, String>> {
    let answer = node
        .get_json("/v1/algorithms")
        .await?
        .context("the node has no algorithm registry (GET /v1/algorithms)")?;
    let entries = answer
        .get("data")
        .and_then(|data| data.as_array())
        .context("GET /v1/algorithms: no list in the answer")?;
    let mut registry = BTreeMap::new();
    for entry in entries {
        let id = entry.get("alg_id").and_then(serde_json::Value::as_u64);
        let state = entry.get("lifecycle").and_then(serde_json::Value::as_str);
        if let (Some(id), Some(state)) = (id, state) {
            if let Ok(id) = u16::try_from(id) {
                registry.insert(id, state.to_string());
            }
        }
    }
    Ok(registry)
}

fn verify_options(config: &Config) -> Result<VerifyOptions> {
    Ok(VerifyOptions {
        genesis: match &config.genesis {
            Some(path) => Some(
                GenesisFile::from_path(path)
                    .map_err(|e| anyhow::anyhow!("--genesis {}: {e}", path.display()))?,
            ),
            None => None,
        },
        document: None,
        bitcoin_headers: read_bitcoin_headers(&[])?,
        tsa_trusted_certs: read_tsa_certs(&[])?,
    })
}

/// Anchor the package (or go on from where an earlier round stopped), then
/// check it offline as `renew verify` would. Fills in what the generation
/// did not know yet.
async fn anchor_and_check(config: &Config, generation: &mut Generation) -> Result<()> {
    let dir = config.archive.join(&generation.dir);
    let outcome = anchor_package(&AnchorArgs {
        package: dir.clone(),
        node_url: config.node_url.clone(),
        wallet: Some(config.wallet.clone()),
        root: None,
        wait_secs: config.wait_secs,
        fee: config.fee,
        resubmit: false,
        refresh: false,
        passphrase: None,
    })
    .await?;
    let package = Package::open(&dir, None)?;
    let checked = verify_package(&package, &verify_options(config)?, None)?;
    let failed: Vec<&str> = checked
        .files
        .iter()
        .filter(|file| !file.verified)
        .map(|file| file.path.as_str())
        .collect();
    if !failed.is_empty() {
        bail!(
            "{} was anchored and does not verify offline: {}",
            dir.display(),
            failed.join(", ")
        );
    }
    generation.attestation_id = Some(outcome.attestation_id);
    generation.algorithms = outcome
        .report
        .keys
        .iter()
        .map(|key| Algorithm {
            alg_id: key.alg_id,
            name: key.algorithm.clone(),
        })
        .collect();
    generation.algorithms.dedup();
    generation.anchored_at = Some(unix_now());
    Ok(())
}

/// Scan into a directory of the archive that does not exist yet. When the
/// scan fails, what it wrote there is removed: the next round starts clean.
async fn scan_into(config: &Config, inputs: Vec<PathBuf>, name: &str) -> Result<u32> {
    let out = config.archive.join(name);
    if out.exists() {
        bail!(
            "{} is already there and is not in {STATE_FILE}: move it away",
            out.display()
        );
    }
    let mut request = ScanRequest::new(inputs, out.clone());
    request.copy = config.copy;
    match scan_package(request).await {
        Ok(manifest) => Ok(manifest.generation),
        Err(e) => {
            if out.is_dir() {
                let _ = std::fs::remove_dir_all(&out);
            }
            Err(e)
        }
    }
}

/// What one round did.
#[derive(Debug, Default)]
struct Round {
    sealed: usize,
    renewed: usize,
    waiting: usize,
    failures: Vec<String>,
}

async fn round(config: &Config, state: &mut State) -> Result<Round> {
    let mut done = Round::default();

    // 1. What an earlier round scanned and could not anchor.
    for index in 0..state.batches.len() {
        let pending = state.batches[index]
            .generations
            .last()
            .is_some_and(|g| g.anchored_at.is_none());
        if !pending {
            continue;
        }
        let Some(mut generation) = state.batches[index].generations.pop() else {
            continue;
        };
        let result = anchor_and_check(config, &mut generation).await;
        let batch = &mut state.batches[index];
        let first = generation.generation == 1 || batch.generations.is_empty();
        batch.generations.push(generation);
        match result {
            Ok(()) => {
                batch.trouble = None;
                if first {
                    done.sealed += batch.files.len();
                } else {
                    done.renewed += 1;
                }
            }
            Err(e) => {
                let text = format!("batch {}: {e:#}", batch.id);
                batch.trouble = Some(format!("{e:#}"));
                done.failures.push(text);
            }
        }
        save_state(config, state)?;
    }

    // 2. What arrived.
    let now = unix_now();
    let found = arrivals(config, state, now)?;
    done.waiting = found.waiting;
    if found.links > 0 {
        tracing::warn!(
            "{} symbolic link(s) in {} were not followed",
            found.links,
            config.folder.display()
        );
    }
    if !found.ready.is_empty() {
        let id = state.next_batch;
        let name = format!("b{id:04}-g1");
        let (paths, files): (Vec<PathBuf>, Vec<Sealed>) = found.ready.into_iter().unzip();
        match scan_into(config, paths, &name).await {
            Ok(generation) => {
                state.next_batch = id + 1;
                state.batches.push(Batch {
                    id,
                    files,
                    generations: vec![Generation {
                        dir: name,
                        generation,
                        reason: REASON_NEW.to_string(),
                        scanned_at: now,
                        anchored_at: None,
                        attestation_id: None,
                        algorithms: Vec::new(),
                    }],
                    trouble: None,
                });
                save_state(config, state)?;
                let last = state.batches.len() - 1;
                let mut generation = state.batches[last].generations.remove(0);
                let result = anchor_and_check(config, &mut generation).await;
                let batch = &mut state.batches[last];
                batch.generations.push(generation);
                match result {
                    Ok(()) => done.sealed += batch.files.len(),
                    Err(e) => {
                        batch.trouble = Some(format!("{e:#}"));
                        done.failures.push(format!("batch {id}: {e:#}"));
                    }
                }
                save_state(config, state)?;
            }
            Err(e) => done.failures.push(format!("new files: {e:#}")),
        }
    }

    // 3. What is to be renewed.
    let node = Node::new(&config.node_url);
    let registry = match fetch_registry(&node).await {
        Ok(registry) => Some(registry),
        Err(e) => {
            done.failures.push(format!("algorithm registry: {e:#}"));
            None
        }
    };
    for index in 0..state.batches.len() {
        let batch = &state.batches[index];
        let Some(head) = batch.generations.last() else {
            continue;
        };
        let reason = match due(head, unix_now(), config.renew_every, registry.as_ref()) {
            Due::No => continue,
            Due::Interval => REASON_INTERVAL,
            Due::Registry(_) => REASON_REGISTRY,
            Due::Stuck(name) => {
                let text = format!(
                    "batch {}: renewed because the network no longer lists {name} as active, \
                     and the wallet still signs with it. Give the wallet a key of an algorithm \
                     the network lists as active, then renew by hand.",
                    batch.id
                );
                state.batches[index].trouble = Some(text.clone());
                done.failures.push(text);
                continue;
            }
        };
        let id = batch.id;
        let old = config.archive.join(&head.dir);
        let name = format!("b{id:04}-g{}", head.generation + 1);
        let scanned_at = unix_now();
        let mut generation = match scan_into(config, vec![old], &name).await {
            Ok(generation) => Generation {
                dir: name,
                generation,
                reason: reason.to_string(),
                scanned_at,
                anchored_at: None,
                attestation_id: None,
                algorithms: Vec::new(),
            },
            Err(e) => {
                state.batches[index].trouble = Some(format!("{e:#}"));
                done.failures.push(format!("batch {id}: {e:#}"));
                continue;
            }
        };
        // Recorded before the network is touched: a round that stops here
        // is finished by the next one.
        state.batches[index].generations.push(generation.clone());
        save_state(config, state)?;
        let result = anchor_and_check(config, &mut generation).await;
        let batch = &mut state.batches[index];
        batch.generations.pop();
        batch.generations.push(generation);
        match result {
            Ok(()) => {
                batch.trouble = None;
                done.renewed += 1;
            }
            Err(e) => {
                batch.trouble = Some(format!("{e:#}"));
                done.failures.push(format!("batch {id}: {e:#}"));
            }
        }
        save_state(config, state)?;
    }

    write_report(config, state, registry.as_ref(), &done)?;
    Ok(done)
}

fn write_report(
    config: &Config,
    state: &State,
    registry: Option<&BTreeMap<u16, String>>,
    done: &Round,
) -> Result<()> {
    let batches: Vec<serde_json::Value> = state
        .batches
        .iter()
        .map(|batch| {
            // The newest package that is anchored is the proof to hand out.
            let proof = batch
                .generations
                .iter()
                .rev()
                .find(|g| g.anchored_at.is_some());
            let algorithms: Vec<serde_json::Value> = proof
                .map(|g| {
                    g.algorithms
                        .iter()
                        .map(|a| {
                            serde_json::json!({
                                "alg_id": a.alg_id,
                                "name": a.name,
                                "lifecycle": registry.and_then(|r| r.get(&a.alg_id)),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let next =
                proof.and_then(|g| Some(unix_seconds_utc(g.anchored_at? + config.renew_every?)));
            serde_json::json!({
                "batch": batch.id,
                "files": batch.files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(),
                "provable": proof.is_some(),
                "package": proof.map(|g| g.dir.as_str()),
                "generation": proof.map(|g| g.generation),
                "anchored_at": proof.and_then(|g| g.anchored_at).map(unix_seconds_utc),
                "attestation_id": proof.and_then(|g| g.attestation_id.as_deref()),
                "algorithms": algorithms,
                "renewal_by_calendar": next,
                "trouble": batch.trouble,
            })
        })
        .collect();
    let provable: usize = state
        .batches
        .iter()
        .filter(|b| b.generations.iter().any(|g| g.anchored_at.is_some()))
        .map(|b| b.files.len())
        .sum();
    let report = serde_json::json!({
        "format": REPORT_FORMAT,
        "written_at": unix_seconds_utc(unix_now()),
        "folder": state.folder,
        "documents_provable": provable,
        "documents_waiting": done.waiting,
        "registry_read": registry.is_some(),
        "renewal_rule": "a package is renewed when the network no longer lists as active an \
                         algorithm its attestation was signed with, and by calendar when \
                         --renew-every is given; the registry gives a state, not a date",
        "batches": batches,
        "failures": done.failures,
    });
    let path = config.archive.join(REPORT_FILE);
    let tmp = config.archive.join(format!("{REPORT_FILE}.tmp"));
    write_json(&tmp, &report)?;
    std::fs::rename(&tmp, &path).with_context(|| format!("failed to write {}", path.display()))
}

fn print_round(config: &Config, state: &State, done: &Round) {
    let provable: usize = state
        .batches
        .iter()
        .filter(|b| b.generations.iter().any(|g| g.anchored_at.is_some()))
        .map(|b| b.files.len())
        .sum();
    println!(
        "{}  sealed {}, renewed {} package(s), waiting {} — {} document(s) provable in {} batch(es)",
        unix_seconds_utc(unix_now()),
        done.sealed,
        done.renewed,
        done.waiting,
        provable,
        state.batches.len()
    );
    for failure in &done.failures {
        eprintln!("  failed: {failure}");
    }
    println!("  report: {}", config.archive.join(REPORT_FILE).display());
}

pub(crate) async fn cmd_watch(args: &[String]) -> Result<()> {
    let mut config = parse_args(args)?;
    settle_places(&mut config)?;
    let mut state = load_state(&config)?;
    loop {
        match round(&config, &mut state).await {
            Ok(done) => {
                print_round(&config, &state, &done);
                if config.once {
                    if !done.failures.is_empty() {
                        bail!("{} thing(s) failed in this round", done.failures.len());
                    }
                    return Ok(());
                }
            }
            Err(e) if config.once => return Err(e),
            // A folder that lives changes under the reader: a round that could
            // not be finished is tried again, it does not end the watch.
            Err(e) => eprintln!(
                "renew watch: this round could not be finished, trying again in {} s: {e:#}",
                config.every
            ),
        }
        tokio::select! {
            () = tokio::time::sleep(std::time::Duration::from_secs(config.every)) => {}
            _ = tokio::signal::ctrl_c() => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let unique = std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path =
                std::env::temp_dir().join(format!("pqcd-{label}-{}-{unique}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path.canonicalize().unwrap())
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn generation(reason: &str, anchored_at: Option<u64>, alg_ids: &[u16]) -> Generation {
        Generation {
            dir: "b0001-g1".to_string(),
            generation: 1,
            reason: reason.to_string(),
            scanned_at: 0,
            anchored_at,
            attestation_id: None,
            algorithms: alg_ids
                .iter()
                .map(|id| Algorithm {
                    alg_id: *id,
                    name: format!("alg-{id}"),
                })
                .collect(),
        }
    }

    fn registry(states: &[(u16, &str)]) -> BTreeMap<u16, String> {
        states
            .iter()
            .map(|(id, s)| (*id, (*s).to_string()))
            .collect()
    }

    fn config(folder: &Path, archive: &Path, settle: u64) -> Config {
        Config {
            folder: folder.to_path_buf(),
            archive: archive.to_path_buf(),
            node_url: String::new(),
            wallet: String::new(),
            once: true,
            every: 300,
            settle,
            renew_every: None,
            genesis: None,
            copy: false,
            wait_secs: 1,
            fee: None,
        }
    }

    #[test]
    fn a_span_is_a_number_and_a_unit() {
        assert_eq!(parse_span("90s", "--every").unwrap(), 90);
        assert_eq!(parse_span("5m", "--every").unwrap(), 300);
        assert_eq!(parse_span("12h", "--every").unwrap(), 43_200);
        assert_eq!(parse_span("180d", "--every").unwrap(), 15_552_000);
        for wrong in [
            "",
            "5",
            "m",
            "0s",
            "-3m",
            "1.5h",
            "3w",
            "99999999999999999999d",
        ] {
            assert!(
                parse_span(wrong, "--every").is_err(),
                "{wrong:?} was accepted"
            );
        }
    }

    #[test]
    fn nothing_is_due_before_the_package_is_anchored() {
        let all_banned = registry(&[(2, "banned")]);
        let head = generation(REASON_NEW, None, &[2]);
        assert_eq!(due(&head, 10_000, Some(1), Some(&all_banned)), Due::No);
    }

    #[test]
    fn the_calendar_renews_only_when_asked_and_only_when_it_is_time() {
        let active = registry(&[(2, "active"), (32, "active")]);
        let head = generation(REASON_NEW, Some(1_000), &[2, 32]);
        assert_eq!(due(&head, 9_999_999, None, Some(&active)), Due::No);
        assert_eq!(due(&head, 1_099, Some(100), Some(&active)), Due::No);
        assert_eq!(due(&head, 1_100, Some(100), Some(&active)), Due::Interval);
        // With no registry to read, the calendar still counts.
        assert_eq!(due(&head, 1_100, Some(100), None), Due::Interval);
    }

    #[test]
    fn an_algorithm_the_network_no_longer_lists_as_active_renews_once() {
        let weak = registry(&[(2, "active"), (32, "discouraged")]);
        let head = generation(REASON_NEW, Some(1_000), &[2, 32]);
        assert_eq!(
            due(&head, 1_001, None, Some(&weak)),
            Due::Registry("alg-32".to_string())
        );
        // Renewed for that reason, and the wallet signed with it again:
        // renewing at every round would change nothing.
        let again = generation(REASON_REGISTRY, Some(2_000), &[2, 32]);
        assert_eq!(
            due(&again, 2_001, Some(1), Some(&weak)),
            Due::Stuck("alg-32".to_string())
        );
        // An algorithm the registry does not name is not a reason.
        let unknown = generation(REASON_NEW, Some(1_000), &[77]);
        assert_eq!(due(&unknown, 1_001, None, Some(&weak)), Due::No);
    }

    #[test]
    fn a_file_is_sealed_when_new_or_changed_and_left_alone() {
        let tmp = TempDir::new("watch-arrivals");
        let folder = tmp.path().join("in");
        let archive = folder.join("archive");
        std::fs::create_dir_all(folder.join("sub")).unwrap();
        std::fs::create_dir_all(&archive).unwrap();
        std::fs::write(folder.join("a.pdf"), b"one").unwrap();
        std::fs::write(folder.join("sub/b.p7m"), b"two").unwrap();
        std::fs::write(folder.join(".hidden"), b"x").unwrap();
        std::fs::write(folder.join("c.pdf.part"), b"x").unwrap();
        std::fs::write(archive.join("watch.json"), b"{}").unwrap();
        let folder = folder.canonicalize().unwrap();
        let archive = archive.canonicalize().unwrap();
        let cfg = config(&folder, &archive, 30);
        let mut state = State::default();
        let now = unix_now();

        // Just written: nobody seals a file that may still be growing.
        let found = arrivals(&cfg, &state, now).unwrap();
        assert!(found.ready.is_empty());
        assert_eq!(found.waiting, 2);

        // Left alone long enough: both, and nothing of the archive, nothing
        // hidden, nothing half downloaded.
        let found = arrivals(&cfg, &state, now + 60).unwrap();
        let mut names: Vec<&str> = found.ready.iter().map(|(_, s)| s.path.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["a.pdf", "sub/b.p7m"]);

        // Sealed: the next round finds nothing.
        state.batches.push(Batch {
            id: 1,
            files: found.ready.into_iter().map(|(_, sealed)| sealed).collect(),
            generations: Vec::new(),
            trouble: None,
        });
        assert!(arrivals(&cfg, &state, now + 60).unwrap().ready.is_empty());

        // Changed: it is sealed again, alone.
        std::fs::write(folder.join("a.pdf"), b"one, corrected").unwrap();
        let found = arrivals(&cfg, &state, now + 120).unwrap();
        assert_eq!(found.ready.len(), 1);
        assert_eq!(found.ready[0].1.path, "a.pdf");
    }

    #[test]
    fn the_archive_is_never_the_folder() {
        let tmp = TempDir::new("watch-places");
        let folder = tmp.path().join("in");
        std::fs::create_dir_all(&folder).unwrap();
        let mut same = config(&folder, &folder, 30);
        assert!(settle_places(&mut same).is_err());
        let mut above = config(&folder, tmp.path(), 30);
        assert!(settle_places(&mut above).is_err());
        let mut inside = config(&folder, &folder.join("archive"), 30);
        settle_places(&mut inside).unwrap();
        let mut beside = config(&folder, &tmp.path().join("archive"), 30);
        settle_places(&mut beside).unwrap();
    }

    #[test]
    fn one_archive_serves_one_folder() {
        let tmp = TempDir::new("watch-one-folder");
        let folder = tmp.path().join("in");
        let other = tmp.path().join("other");
        let archive = tmp.path().join("archive");
        for dir in [&folder, &other, &archive] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let mut cfg = config(&folder, &archive, 30);
        settle_places(&mut cfg).unwrap();
        let state = load_state(&cfg).unwrap();
        assert_eq!(state.next_batch, 1);
        save_state(&cfg, &state).unwrap();
        load_state(&cfg).unwrap();
        let mut stranger = config(&other, &archive, 30);
        settle_places(&mut stranger).unwrap();
        assert!(load_state(&stranger).is_err());
    }
}
