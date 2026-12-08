// SPDX-License-Identifier: BUSL-1.1
//! External anchors (ADR-081): the hashes of the chain's blocks, committed
//! to outside the chain.
//!
//! Every `window_blocks` blocks the node folds the hashes of the window into
//! one SHA-256 digest (`viper_evidence::anchor`) and gives it to two kinds of
//! witness that do not depend on this network:
//!
//! - **OpenTimestamps calendars**, which commit it to a Bitcoin block within
//!   hours. The calendar answers at once with a *pending* proof; the node
//!   asks again later and stores the *complete* one.
//! - **RFC 3161 time-stamping authorities**, which sign it with the time, at
//!   once.
//!
//! Each window is one JSON file under `<data_dir>/anchors/`. The evidence
//! builder reads it to add an `anchors` section to an evidence file: the
//! Merkle path from the block of the attestation to the window digest, and
//! the proofs.
//!
//! Nothing here can stall or fail the node: this module is driven by a task
//! of its own (`devnet::anchor_task`) or by `pqcd anchor`, every request has
//! a timeout, a service that fails is left alone for a while, and what a
//! service answers is checked before it is stored (a calendar answer must
//! parse as a proof of the digest; a time-stamp must verify against it).
//!
//! Not to be confused with the *proof anchors* of the chain itself
//! (`GET /v1/proofs/{anchor_id}`), which are records in the state.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use viper_evidence::anchor;
use viper_evidence::ots::{Attestation, DetachedProof, Timestamp};
use viper_evidence::{ExternalAnchors, HexBytes, OtsAnchor, TsaAnchor};

use crate::node::{
    chain_fork_digest, decode_hex_array, decode_hex_bytes, load_node_config,
    open_disk_store_from_config, AnchorsConfig, NodeConfig,
};

/// `format` of a window file.
pub const RECORD_FORMAT: &str = "viper-anchor-window-v1";
/// Directory of the window files, under the node's data directory.
pub const ANCHORS_DIR: &str = "anchors";
/// A window whose file lacks a configured service is tried again for this
/// long after the file was made, then left as it is.
const RETRY_HORIZON_SECS: u64 = 86_400;
/// Only the newest windows are looked at for missing services.
const RECHECK_WINDOWS: usize = 16;
/// A pending proof is asked about for this long, then given up on: a
/// calendar that has not reached Bitcoin in two weeks will not.
const UPGRADE_HORIZON_SECS: u64 = 14 * 86_400;
/// Largest calendar answer read.
const MAX_CALENDAR_RESPONSE: usize = 16 * 1024;
/// Longest wait after repeated failures of one service.
const MAX_BACKOFF_SECS: u64 = 3_600;
const OTS_ACCEPT: &str = "application/vnd.opentimestamps.v1";

/// Seconds since the Unix epoch.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// One OpenTimestamps proof of a window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtsEntry {
    /// The calendar the digest was sent to.
    pub calendar: String,
    /// A detached proof file (what `ots verify` reads).
    pub proof: HexBytes,
    /// The proof ends in a Bitcoin block.
    pub complete: bool,
    pub submitted_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgraded_unix: Option<u64>,
    /// The Bitcoin block of a complete proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitcoin_height: Option<u64>,
}

/// One RFC 3161 time-stamp of a window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsaEntry {
    pub url: String,
    /// The `TimeStampResp` as the authority sent it (DER).
    pub token: HexBytes,
    pub gen_time_unix: u64,
    pub signer_subject: String,
    pub signer_cert_sha256: String,
}

/// The anchors of one window: a file `window-<first>-<last>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorRecord {
    pub format: String,
    pub chain_id: String,
    pub fork_digest: HexBytes,
    pub first_height: u64,
    pub last_height: u64,
    /// Root of the window tree and the digest that was anchored.
    pub root: HexBytes,
    pub digest: HexBytes,
    pub created_unix: u64,
    #[serde(default)]
    pub ots: Vec<OtsEntry>,
    #[serde(default)]
    pub tsa: Vec<TsaEntry>,
}

impl AnchorRecord {
    fn pending_ots(&self) -> usize {
        self.ots.iter().filter(|o| !o.complete).count()
    }

    fn complete_ots(&self) -> usize {
        self.ots.iter().filter(|o| o.complete).count()
    }
}

/// The window files of a node.
#[derive(Debug, Clone)]
pub struct AnchorStore {
    dir: PathBuf,
}

fn file_name(first: u64, last: u64) -> String {
    format!("window-{first:012}-{last:012}.json")
}

fn parse_file_name(name: &str) -> Option<(u64, u64)> {
    let (first, last) = name
        .strip_prefix("window-")?
        .strip_suffix(".json")?
        .split_once('-')?;
    let first: u64 = first.parse().ok()?;
    let last: u64 = last.parse().ok()?;
    (first >= 1 && last >= first).then_some((first, last))
}

impl AnchorStore {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            dir: data_dir.join(ANCHORS_DIR),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Bounds of every window that has a file, ascending.
    pub fn windows(&self) -> Result<Vec<(u64, u64)>> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e).with_context(|| format!("reading {}", self.dir.display())),
        };
        let mut windows: Vec<(u64, u64)> = entries
            .filter_map(|entry| parse_file_name(entry.ok()?.file_name().to_str()?))
            .collect();
        windows.sort_unstable();
        Ok(windows)
    }

    pub fn load(&self, first: u64, last: u64) -> Result<Option<AnchorRecord>> {
        let path = self.dir.join(file_name(first, last));
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let record: AnchorRecord = serde_json::from_slice(&bytes)
            .with_context(|| format!("{} is not an anchor file", path.display()))?;
        if record.format != RECORD_FORMAT
            || record.first_height != first
            || record.last_height != last
        {
            bail!(
                "{} is not the {RECORD_FORMAT} file of window {first}..={last}",
                path.display()
            );
        }
        Ok(Some(record))
    }

    /// Write the file of a window: whole, or not at all (a temporary file
    /// in the same directory, synced, then renamed over the old one).
    pub fn save(&self, record: &AnchorRecord) -> Result<()> {
        std::fs::create_dir_all(&self.dir)
            .with_context(|| format!("creating {}", self.dir.display()))?;
        let name = file_name(record.first_height, record.last_height);
        let path = self.dir.join(&name);
        let tmp = self.dir.join(format!(".{name}.{}.tmp", std::process::id()));
        let json = serde_json::to_vec_pretty(record).context("encoding an anchor file")?;
        let write = || -> std::io::Result<()> {
            use std::io::Write as _;
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(&json)?;
            file.sync_all()?;
            std::fs::rename(&tmp, &path)
        };
        write().with_context(|| format!("writing {}", path.display()))
    }
}

/// Which window holds a height, without reading the directory at every
/// question: the list of windows is kept and read again when the directory
/// changes (the node's own task, or `pqcd anchor` beside a running node).
#[derive(Debug)]
pub struct AnchorIndex {
    store: AnchorStore,
    cache: Mutex<IndexCache>,
    /// Block hashes of anchored windows already read for an evidence file.
    /// A closed window's blocks are final, so they never change; without
    /// this, every evidence request read a whole window of blocks from disk
    /// under the state lock.
    window_hashes: Mutex<WindowHashes>,
}

/// first and last height of a window → the hashes of its blocks.
type WindowHashes = HashMap<(u64, u64), Arc<Vec<[u8; 32]>>>;

/// Windows whose hashes are kept in memory (32 bytes per block each).
const WINDOW_HASHES_CACHED: usize = 64;

#[derive(Debug, Default)]
struct IndexCache {
    /// Modification time of the directory when it was listed.
    listed_at: Option<SystemTime>,
    /// When the listing was made (a coarse clock on the file system can
    /// hide a change: the list is never trusted for long).
    checked: Option<std::time::Instant>,
    /// first height → last height.
    windows: BTreeMap<u64, u64>,
}

/// The listing is read again at least this often.
const INDEX_MAX_AGE: Duration = Duration::from_secs(30);

impl AnchorIndex {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            store: AnchorStore::new(data_dir),
            cache: Mutex::new(IndexCache::default()),
            window_hashes: Mutex::new(HashMap::new()),
        }
    }

    pub fn store(&self) -> &AnchorStore {
        &self.store
    }

    fn with_fresh<T>(&self, read: impl FnOnce(&BTreeMap<u64, u64>) -> T) -> T {
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let modified = std::fs::metadata(self.store.dir())
            .and_then(|m| m.modified())
            .ok();
        let stale = cache.listed_at != modified
            || cache.checked.is_none_or(|at| at.elapsed() > INDEX_MAX_AGE);
        if stale {
            cache.windows = self
                .store
                .windows()
                .unwrap_or_default()
                .into_iter()
                .collect();
            cache.listed_at = modified;
            cache.checked = Some(std::time::Instant::now());
        }
        read(&cache.windows)
    }

    /// Bounds of the anchored window that holds `height`.
    pub fn window_of(&self, height: u64) -> Option<(u64, u64)> {
        self.with_fresh(|windows| {
            windows
                .range(..=height)
                .next_back()
                .filter(|(_, &last)| last >= height)
                .map(|(&first, &last)| (first, last))
        })
    }

    /// Number of anchored windows and the bounds of the last one.
    pub fn coverage(&self) -> (usize, Option<(u64, u64)>) {
        self.with_fresh(|windows| {
            (
                windows.len(),
                windows
                    .iter()
                    .next_back()
                    .map(|(&first, &last)| (first, last)),
            )
        })
    }
}

/// The `anchors` section of an evidence file for the block at `height`, or
/// `None` when its window is not anchored, or its anchor does not match the
/// chain this node holds. Never an error: evidence without anchors is still
/// evidence.
pub fn evidence_anchors(
    index: &AnchorIndex,
    fork_digest: &[u8; 4],
    height: u64,
    block_hash_at: impl Fn(u64) -> Option<[u8; 32]>,
) -> Option<ExternalAnchors> {
    let (first, last) = index.window_of(height)?;
    let record = match index.store().load(first, last) {
        Ok(record) => record?,
        Err(e) => {
            tracing::warn!(first, last, error = %format!("{e:#}"), "anchors: unreadable window file");
            return None;
        }
    };
    if record.ots.is_empty() && record.tsa.is_empty() {
        return None;
    }
    let cached = index
        .window_hashes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&(first, last))
        .cloned();
    let hashes = match cached {
        Some(hashes) => hashes,
        None => {
            let hashes: Arc<Vec<[u8; 32]>> =
                Arc::new((first..=last).map(&block_hash_at).collect::<Option<_>>()?);
            let mut cache = index
                .window_hashes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cache.len() >= WINDOW_HASHES_CACHED {
                cache.clear();
            }
            cache.insert((first, last), Arc::clone(&hashes));
            hashes
        }
    };
    let root = anchor::window_root(first, &hashes)?;
    let digest = anchor::window_digest(fork_digest, first, last, &root);
    if record.digest.as_slice() != digest {
        tracing::error!(
            first,
            last,
            stored = %record.digest.to_hex(),
            computed = %hex::encode(digest),
            "anchors: the stored anchor of this window is not of the blocks this node holds; \
             left out of the evidence"
        );
        return None;
    }
    let path = anchor::merkle_path(first, &hashes, height)?;
    Some(ExternalAnchors {
        first_height: first,
        last_height: last,
        path: path.iter().map(HexBytes::from).collect(),
        ots: record
            .ots
            .into_iter()
            .map(|entry| OtsAnchor {
                calendar: entry.calendar,
                proof: entry.proof,
            })
            .collect(),
        tsa: record
            .tsa
            .into_iter()
            .map(|entry| TsaAnchor {
                url: entry.url,
                token: entry.token,
            })
            .collect(),
    })
}

/// What `/v1/status` and the metrics say about the anchors.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AnchorStatus {
    /// The anchoring task runs in this node.
    pub enabled: bool,
    pub window_blocks: u64,
    /// Windows that have a file.
    pub windows: u64,
    /// Bounds of the last anchored window.
    pub last_window: Option<(u64, u64)>,
    /// OpenTimestamps proofs still waiting for Bitcoin.
    pub ots_pending: u64,
    pub ots_complete: u64,
    pub tsa_tokens: u64,
    /// Failed requests since the node started, by kind.
    pub ots_submit_failures: u64,
    pub ots_upgrade_failures: u64,
    pub tsa_failures: u64,
    pub last_error: Option<String>,
    /// When the task last looked for work, Unix seconds.
    pub last_run_unix: Option<u64>,
}

pub type SharedAnchorStatus = Arc<Mutex<AnchorStatus>>;

/// The network a node anchors for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorNetwork {
    pub chain_id: String,
    pub fork_digest: [u8; 4],
}

/// Failed requests, by kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FailureCounters {
    pub ots_submit: u64,
    pub ots_upgrade: u64,
    pub tsa: u64,
}

/// What one pass over the pending proofs did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UpgradeSummary {
    /// Pending proofs asked about.
    pub asked: usize,
    /// Proofs that are complete now.
    pub upgraded: usize,
    /// Proofs the calendar has not attested yet.
    pub still_pending: usize,
    /// Requests that failed.
    pub failed: usize,
}

#[derive(Debug, Clone, Copy, Default)]
struct WindowCounts {
    created_unix: u64,
    pending: usize,
    complete: usize,
    tsa: usize,
}

impl From<&AnchorRecord> for WindowCounts {
    fn from(record: &AnchorRecord) -> Self {
        Self {
            created_unix: record.created_unix,
            pending: record.pending_ots(),
            complete: record.complete_ots(),
            tsa: record.tsa.len(),
        }
    }
}

/// A pending attestation's URL may be asked for the rest of the proof: one
/// of the configured calendars, or an `https` URL on a host the
/// configuration allows. Anything else is a URL chosen by whoever answered
/// the submission, and is not followed.
pub fn upgrade_url_allowed(config: &AnchorsConfig, uri: &str) -> bool {
    let uri = uri.trim_end_matches('/');
    if config
        .ots_calendars
        .iter()
        .any(|calendar| calendar.trim_end_matches('/') == uri)
    {
        return true;
    }
    let Some(rest) = uri.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(['/', ':']).next().unwrap_or_default();
    config.ots_upgrade_hosts.iter().any(|ending| {
        let ending = ending.trim_start_matches('.');
        !ending.is_empty()
            && (host == ending
                || host
                    .strip_suffix(ending)
                    .is_some_and(|prefix| prefix.ends_with('.')))
    })
}

/// Bounds of window `k` for windows of `window_blocks` blocks.
pub fn window_bounds(k: u64, window_blocks: u64) -> Option<(u64, u64)> {
    let first = k.checked_mul(window_blocks)?.checked_add(1)?;
    let last = first.checked_add(window_blocks.checked_sub(1)?)?;
    Some((first, last))
}

/// Submits windows and completes proofs. One per node (the task) or per
/// command (`pqcd anchor`).
pub struct Anchorer {
    config: AnchorsConfig,
    network: AnchorNetwork,
    store: AnchorStore,
    client: reqwest::Client,
    /// Service URL → (consecutive failures, do not ask before, Unix seconds).
    backoff: HashMap<String, (u32, u64)>,
    /// Whether failures make a service rest (the task) or not (a command
    /// run by hand, once).
    use_backoff: bool,
    /// Counts per window, read from the files once and kept in step.
    counts: Option<BTreeMap<(u64, u64), WindowCounts>>,
    pub failures: FailureCounters,
    pub last_error: Option<String>,
}

impl Anchorer {
    pub fn new(
        config: AnchorsConfig,
        network: AnchorNetwork,
        data_dir: &Path,
        use_backoff: bool,
    ) -> Result<Self> {
        if config.window_blocks == 0 || config.window_blocks > anchor::MAX_WINDOW_BLOCKS {
            bail!(
                "anchors.window_blocks must be between 1 and {}",
                anchor::MAX_WINDOW_BLOCKS
            );
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.request_timeout_secs.max(1)))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("pqcd-anchor/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("building the HTTP client of the anchors")?;
        Ok(Self {
            config,
            network,
            store: AnchorStore::new(data_dir),
            client,
            backoff: HashMap::new(),
            use_backoff,
            counts: None,
            failures: FailureCounters::default(),
            last_error: None,
        })
    }

    pub fn config(&self) -> &AnchorsConfig {
        &self.config
    }

    pub fn store(&self) -> &AnchorStore {
        &self.store
    }

    fn counts(&mut self) -> &mut BTreeMap<(u64, u64), WindowCounts> {
        let store = &self.store;
        self.counts.get_or_insert_with(|| {
            let mut counts = BTreeMap::new();
            for (first, last) in store.windows().unwrap_or_default() {
                if let Ok(Some(record)) = store.load(first, last) {
                    counts.insert((first, last), WindowCounts::from(&record));
                }
            }
            counts
        })
    }

    fn save(&mut self, record: &AnchorRecord) -> Result<()> {
        self.store.save(record)?;
        self.counts().insert(
            (record.first_height, record.last_height),
            WindowCounts::from(record),
        );
        Ok(())
    }

    /// The counts of [`AnchorStatus`] that come from the files.
    pub fn fill_status(&mut self, status: &mut AnchorStatus) {
        let failures = self.failures;
        let last_error = self.last_error.clone();
        let counts = self.counts();
        status.windows = counts.len() as u64;
        status.last_window = counts.keys().max_by_key(|(_, last)| *last).copied();
        status.ots_pending = counts.values().map(|c| c.pending as u64).sum();
        status.ots_complete = counts.values().map(|c| c.complete as u64).sum();
        status.tsa_tokens = counts.values().map(|c| c.tsa as u64).sum();
        status.ots_submit_failures = failures.ots_submit;
        status.ots_upgrade_failures = failures.ots_upgrade;
        status.tsa_failures = failures.tsa;
        status.last_error = last_error;
    }

    fn resting(&self, service: &str, now: u64) -> bool {
        self.use_backoff
            && self
                .backoff
                .get(service)
                .is_some_and(|(_, not_before)| now < *not_before)
    }

    fn note_failure(&mut self, service: &str, now: u64, what: &str, error: &anyhow::Error) {
        let entry = self.backoff.entry(service.to_string()).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        let wait = self
            .config
            .poll_interval_secs
            .max(1)
            .saturating_mul(1u64 << entry.0.min(12))
            .min(MAX_BACKOFF_SECS);
        entry.1 = now.saturating_add(wait);
        let message = format!("{what} {service}: {error:#}");
        tracing::warn!(service, retry_in_secs = wait, error = %format!("{error:#}"), "anchors: {what} failed");
        self.last_error = Some(message);
    }

    fn note_success(&mut self, service: &str) {
        self.backoff.remove(service);
    }

    /// The windows to work on now: closed windows (their last block is at or
    /// below `tip`) that have no file, newest first, then recent ones whose
    /// file lacks a configured service.
    pub fn due_windows(&mut self, tip: u64, now: u64) -> Vec<(u64, u64)> {
        let window_blocks = self.config.window_blocks;
        let limit = self.config.max_windows_per_run.max(1) as usize;
        let start_height = self.config.start_height;
        let calendars = self.config.ots_calendars.len();
        let authorities = self.config.tsa_urls.len();
        if calendars + authorities == 0 {
            return Vec::new();
        }
        let store = self.store.clone();
        let counts = self.counts().clone();
        let mut due = Vec::new();
        let mut retry = Vec::new();
        let closed = tip / window_blocks;
        for (age, k) in (0..closed).rev().enumerate() {
            let Some((first, last)) = window_bounds(k, window_blocks) else {
                continue;
            };
            if last < start_height {
                break;
            }
            let wanted = match counts.get(&(first, last)) {
                None => true,
                Some(c) if age < RECHECK_WINDOWS => {
                    now < c.created_unix.saturating_add(RETRY_HORIZON_SECS)
                        && (c.pending + c.complete < calendars || c.tsa < authorities)
                        // Counts alone cannot tell which service is missing
                        // after a change of configuration: read the file.
                        && store.load(first, last).ok().flatten().is_none_or(|record| {
                            self.config.ots_calendars.iter().any(|calendar| {
                                !record.ots.iter().any(|o| &o.calendar == calendar)
                            }) || self
                                .config
                                .tsa_urls
                                .iter()
                                .any(|url| !record.tsa.iter().any(|t| &t.url == url))
                        })
                }
                Some(_) => false,
            };
            if wanted {
                if counts.contains_key(&(first, last)) {
                    retry.push((first, last));
                } else {
                    due.push((first, last));
                }
            }
        }
        // Windows never anchored come first: a service that keeps failing
        // must not hold the same recent windows in every pass while older
        // ones wait for its retry horizon to run out.
        due.extend(retry);
        due.truncate(limit);
        due
    }

    /// The body of an answer, read piece by piece and given up as soon as
    /// it passes `max`: a service cannot make the node hold more than that.
    async fn read_body(mut response: reqwest::Response, max: usize) -> Result<Vec<u8>> {
        if response
            .content_length()
            .is_some_and(|len| len > max as u64)
        {
            bail!("the answer is larger than {max} bytes");
        }
        let mut body = Vec::new();
        while let Some(piece) = response.chunk().await.context("reading the answer")? {
            if body.len() + piece.len() > max {
                bail!("the answer is larger than {max} bytes");
            }
            body.extend_from_slice(&piece);
        }
        Ok(body)
    }

    /// `POST <calendar>/digest`: a pending proof of `digest`.
    async fn submit_to_calendar(&self, calendar: &str, digest: &[u8; 32]) -> Result<DetachedProof> {
        let url = format!("{}/digest", calendar.trim_end_matches('/'));
        let response = self
            .client
            .post(&url)
            .header("accept", OTS_ACCEPT)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(digest.to_vec())
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        if !response.status().is_success() {
            bail!("HTTP {}", response.status().as_u16());
        }
        let body = Self::read_body(response, MAX_CALENDAR_RESPONSE).await?;
        let proof = DetachedProof::from_calendar_response(digest, &body)
            .map_err(|e| anyhow!("the answer is not a proof of the digest: {e}"))?;
        if proof.timestamp.pending().is_empty() && !proof.timestamp.is_complete() {
            bail!("the answer holds neither a pending nor a Bitcoin attestation");
        }
        Ok(proof)
    }

    /// `POST <url>` with an RFC 3161 request: the answer, verified.
    async fn submit_to_tsa(&self, url: &str, digest: &[u8; 32]) -> Result<TsaEntry> {
        let response = self
            .client
            .post(url)
            .header("content-type", "application/timestamp-query")
            .header("accept", "application/timestamp-reply")
            .body(pqc_tsa::build_timestamp_request(digest))
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        if !response.status().is_success() {
            bail!("HTTP {}", response.status().as_u16());
        }
        let body = Self::read_body(response, pqc_tsa::token::MAX_TOKEN_BYTES).await?;
        let token =
            pqc_tsa::token::verify_timestamp(&body, pqc_tsa::ImprintAlg::Sha256, digest, &[])
                .map_err(|e| anyhow!("{e}"))?;
        Ok(TsaEntry {
            url: url.to_string(),
            token: body.into(),
            gen_time_unix: token.gen_time_unix,
            signer_subject: token.signer_subject,
            signer_cert_sha256: pqc_tsa::token::hex(&token.signer_cert_sha256),
        })
    }

    /// Anchor the window `first..=last`, whose block hashes are given in
    /// height order: every configured service that the file of the window
    /// does not have yet is asked. The file is written when something was
    /// obtained. Returns the record as it stands, `None` when no service
    /// answered and the window has no file.
    pub async fn anchor_window(
        &mut self,
        first: u64,
        last: u64,
        block_hashes: &[[u8; 32]],
        now: u64,
    ) -> Result<Option<AnchorRecord>> {
        if last < first || block_hashes.len() as u64 != last - first + 1 {
            bail!(
                "window {first}..={last} needs {} block hashes, got {}",
                last.saturating_sub(first).saturating_add(1),
                block_hashes.len()
            );
        }
        let root = anchor::window_root(first, block_hashes)
            .ok_or_else(|| anyhow!("an empty window cannot be anchored"))?;
        let digest = anchor::window_digest(&self.network.fork_digest, first, last, &root);
        let existing = self.store.load(first, last)?;
        if let Some(record) = &existing {
            if record.digest.as_slice() != digest {
                bail!(
                    "the anchor file of window {first}..={last} is of digest {}, the blocks of \
                     this node give {}: not touched",
                    record.digest.to_hex(),
                    hex::encode(digest)
                );
            }
        }
        let is_new = existing.is_none();
        let mut record = existing.unwrap_or_else(|| AnchorRecord {
            format: RECORD_FORMAT.to_string(),
            chain_id: self.network.chain_id.clone(),
            fork_digest: self.network.fork_digest.into(),
            first_height: first,
            last_height: last,
            root: root.into(),
            digest: digest.into(),
            created_unix: now,
            ots: Vec::new(),
            tsa: Vec::new(),
        });
        let mut changed = false;

        for calendar in self.config.ots_calendars.clone() {
            if record.ots.iter().any(|o| o.calendar == calendar) || self.resting(&calendar, now) {
                continue;
            }
            match self.submit_to_calendar(&calendar, &digest).await {
                Ok(proof) => {
                    self.note_success(&calendar);
                    let complete = proof.timestamp.is_complete();
                    let Some(file) = proof.serialize() else {
                        continue;
                    };
                    record.ots.push(OtsEntry {
                        calendar,
                        proof: file.into(),
                        complete,
                        submitted_unix: now,
                        upgraded_unix: None,
                        bitcoin_height: bitcoin_height(&proof.timestamp),
                    });
                    changed = true;
                }
                Err(e) => {
                    self.failures.ots_submit += 1;
                    self.note_failure(&calendar, now, "calendar", &e);
                }
            }
        }
        for url in self.config.tsa_urls.clone() {
            if record.tsa.iter().any(|t| t.url == url) || self.resting(&url, now) {
                continue;
            }
            match self.submit_to_tsa(&url, &digest).await {
                Ok(entry) => {
                    self.note_success(&url);
                    record.tsa.push(entry);
                    changed = true;
                }
                Err(e) => {
                    self.failures.tsa += 1;
                    self.note_failure(&url, now, "time-stamping authority", &e);
                }
            }
        }

        if changed {
            self.save(&record)?;
            tracing::info!(
                first,
                last,
                digest = %hex::encode(digest),
                ots = record.ots.len(),
                tsa = record.tsa.len(),
                "anchors: window anchored"
            );
        }
        Ok((changed || !is_new).then_some(record))
    }

    /// `GET <uri>/timestamp/<hex(commitment)>`: the rest of a pending proof,
    /// `None` while the calendar has nothing more (HTTP 404).
    async fn fetch_upgrade(&self, uri: &str, commitment: &[u8]) -> Result<Option<Timestamp>> {
        let url = format!(
            "{}/timestamp/{}",
            uri.trim_end_matches('/'),
            hex::encode(commitment)
        );
        let response = self
            .client
            .get(&url)
            .header("accept", OTS_ACCEPT)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            bail!("HTTP {}", response.status().as_u16());
        }
        let body = Self::read_body(response, MAX_CALENDAR_RESPONSE).await?;
        let timestamp = Timestamp::parse(commitment, &body)
            .map_err(|e| anyhow!("the answer is not a timestamp of the commitment: {e}"))?;
        Ok(Some(timestamp))
    }

    /// Ask the calendars for the Bitcoin attestation of every pending proof
    /// that is not too old, and store the proofs that are complete now.
    pub async fn upgrade_pending(&mut self, now: u64) -> UpgradeSummary {
        let mut summary = UpgradeSummary::default();
        let pending: Vec<(u64, u64)> = self
            .counts()
            .iter()
            .filter(|(_, c)| {
                c.pending > 0 && now < c.created_unix.saturating_add(UPGRADE_HORIZON_SECS)
            })
            .map(|(bounds, _)| *bounds)
            .collect();
        for (first, last) in pending {
            let mut record = match self.store.load(first, last) {
                Ok(Some(record)) => record,
                Ok(None) => {
                    self.counts().remove(&(first, last));
                    continue;
                }
                Err(e) => {
                    tracing::warn!(first, last, error = %format!("{e:#}"), "anchors: unreadable window file");
                    continue;
                }
            };
            let mut changed = false;
            for entry in record.ots.iter_mut().filter(|o| !o.complete) {
                let Ok(mut proof) = DetachedProof::parse(entry.proof.as_slice()) else {
                    continue;
                };
                for (commitment, uri) in proof.timestamp.pending() {
                    if !upgrade_url_allowed(&self.config, &uri) {
                        tracing::debug!(uri, "anchors: pending attestation on a host not allowed");
                        continue;
                    }
                    if self.resting(&uri, now) {
                        continue;
                    }
                    summary.asked += 1;
                    match self.fetch_upgrade(&uri, &commitment).await {
                        Ok(Some(rest)) => {
                            self.note_success(&uri);
                            if !rest.is_complete() {
                                summary.still_pending += 1;
                                continue;
                            }
                            if let Some(node) = proof.timestamp.find_mut(&commitment) {
                                if node.merge(rest).is_ok() {
                                    // The promise is kept: drop it.
                                    node.attestations.retain(|a| {
                                        !matches!(a, Attestation::Pending { uri: u } if *u == uri)
                                    });
                                }
                            }
                        }
                        Ok(None) => {
                            self.note_success(&uri);
                            summary.still_pending += 1;
                        }
                        Err(e) => {
                            summary.failed += 1;
                            self.failures.ots_upgrade += 1;
                            self.note_failure(&uri, now, "calendar upgrade", &e);
                        }
                    }
                }
                if proof.timestamp.is_complete() {
                    if let Some(file) = proof.serialize() {
                        entry.proof = file.into();
                        entry.complete = true;
                        entry.upgraded_unix = Some(now);
                        entry.bitcoin_height = bitcoin_height(&proof.timestamp);
                        changed = true;
                        summary.upgraded += 1;
                        tracing::info!(
                            first,
                            last,
                            calendar = %entry.calendar,
                            bitcoin_height = ?entry.bitcoin_height,
                            "anchors: OpenTimestamps proof complete"
                        );
                    }
                }
            }
            if changed {
                if let Err(e) = self.save(&record) {
                    tracing::warn!(first, last, error = %format!("{e:#}"), "anchors: window file not written");
                    self.last_error = Some(format!("{e:#}"));
                }
            }
        }
        summary
    }
}

/// The lowest Bitcoin block a proof ends in.
fn bitcoin_height(timestamp: &Timestamp) -> Option<u64> {
    timestamp
        .all_attestations()
        .into_iter()
        .filter_map(|(_, a)| match a {
            Attestation::Bitcoin { height } => Some(*height),
            _ => None,
        })
        .min()
}

fn network_of(config: &NodeConfig) -> Result<AnchorNetwork> {
    let chain_id = decode_hex_bytes(&config.chain_id_hex, "chain_id_hex")?;
    Ok(AnchorNetwork {
        chain_id: String::from_utf8_lossy(&chain_id).into_owned(),
        fork_digest: *chain_fork_digest(config)?.as_bytes(),
    })
}

/// What `pqcd anchor run` did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunReport {
    pub tip: u64,
    /// Windows that have a file now, as they stand.
    pub anchored: Vec<AnchorRecord>,
    /// Windows that were due and got nothing: no service answered, or this
    /// node does not hold all their blocks.
    pub not_anchored: Vec<(u64, u64)>,
    pub upgrade: UpgradeSummary,
    pub failures: FailureCounters,
    pub last_error: Option<String>,
}

/// One pass on a **stopped** node: anchor the windows that are due (up to
/// `max_windows`, newest first), then ask about the pending proofs. The
/// chain store is opened only to read the block hashes and is closed before
/// any request is made. A running node holds the store: it anchors by
/// itself when `anchors.enabled` is true.
pub async fn run_from_config_path(
    config_path: &Path,
    max_windows: Option<u32>,
) -> Result<RunReport> {
    let config = load_node_config(config_path)?;
    let network = network_of(&config)?;
    let mut settings = config.anchors.clone();
    if let Some(max) = max_windows {
        settings.max_windows_per_run = max;
    }
    let mut anchorer = Anchorer::new(settings, network, &config.data_dir, false)?;
    let now = unix_now();

    let mut report = RunReport::default();
    let mut work: Vec<(u64, u64, Vec<[u8; 32]>)> = Vec::new();
    {
        let anchor_prev_hash = pqc_types::block::BlockHash(decode_hex_array::<32>(
            &config.anchor_prev_hash_hex,
            "anchor_prev_hash_hex",
        )?);
        let disk = open_disk_store_from_config(&config, anchor_prev_hash).context(
            "opening the chain store (is the node running? A running node anchors by itself \
             when anchors.enabled is true; `pqcd anchor upgrade` and `pqcd anchor status` work \
             beside it)",
        )?;
        report.tip = disk.height();
        for (first, last) in anchorer.due_windows(report.tip, now) {
            let hashes: Option<Vec<[u8; 32]>> = (first..=last)
                .map(|height| block_hash_at(&disk, height))
                .collect::<Result<_>>()?;
            match hashes {
                Some(hashes) => work.push((first, last, hashes)),
                None => report.not_anchored.push((first, last)),
            }
        }
    }
    for (first, last, hashes) in work {
        match anchorer.anchor_window(first, last, &hashes, now).await {
            Ok(Some(record)) => report.anchored.push(record),
            Ok(None) => report.not_anchored.push((first, last)),
            Err(e) => {
                anchorer.last_error = Some(format!("{e:#}"));
                report.not_anchored.push((first, last));
            }
        }
    }
    report.upgrade = anchorer.upgrade_pending(now).await;
    report.failures = anchorer.failures;
    report.last_error = anchorer.last_error.clone();
    Ok(report)
}

/// Ask the calendars about the pending proofs of a node's window files.
/// Touches only `<data_dir>/anchors/`: works whether the node runs or not.
pub async fn upgrade_from_config_path(
    config_path: &Path,
) -> Result<(UpgradeSummary, Option<String>)> {
    let config = load_node_config(config_path)?;
    let network = network_of(&config)?;
    let mut anchorer = Anchorer::new(config.anchors.clone(), network, &config.data_dir, false)?;
    let summary = anchorer.upgrade_pending(unix_now()).await;
    Ok((summary, anchorer.last_error.clone()))
}

/// The window files of a node, read from disk. Works whether the node runs
/// or not.
pub fn records_from_config_path(config_path: &Path) -> Result<(NodeConfig, Vec<AnchorRecord>)> {
    let config = load_node_config(config_path)?;
    let store = AnchorStore::new(&config.data_dir);
    let mut records = Vec::new();
    for (first, last) in store.windows()? {
        if let Some(record) = store.load(first, last)? {
            records.push(record);
        }
    }
    Ok((config, records))
}

#[cfg(test)]
mod tests;

/// The hash of the block at `height`: from the in-memory tail of the chain
/// when it is there, else from the chain store on disk. The in-memory index
/// holds only the most recent blocks, so a window older than that tail must
/// be read from disk. `None` when the node does not hold the block at all
/// (pruned, or started from a snapshot).
pub(crate) fn block_hash_at(
    disk: &pqc_consensus::RocksDbChainStore,
    height: u64,
) -> Result<Option<[u8; 32]>> {
    if let Some(metadata) = disk.chain().get_metadata_by_height(height) {
        return Ok(Some(metadata.block_hash.0));
    }
    Ok(disk
        .read_stored_block_at_height(height)
        .with_context(|| format!("reading block {height}"))?
        .map(|stored| stored.metadata.block_hash.0))
}
