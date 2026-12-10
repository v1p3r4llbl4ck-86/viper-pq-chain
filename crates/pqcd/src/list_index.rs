// SPDX-License-Identifier: BUSL-1.1
//! List index: the transactions of every committed block, in chain order,
//! behind `GET /v1/txs` and `GET /v1/attestations` (ADR-085).
//!
//! The chain store answers "which block holds this transaction"; it cannot
//! answer "the latest transactions" or "the transactions of this sender"
//! without walking every block, most of them empty. This index is the list
//! the chain store lacks: one fixed-size record per transaction, appended in
//! the order the chain commits them.
//!
//! # Storage
//!
//! A directory of its own next to the chain store, `<data_dir>/list-index/`:
//!
//! - `txs.log` — one record per transaction;
//! - `attestations.log` — the records of the transactions that create an
//!   attestation (`attestation_create`, `attestation_create_lt`), again, so
//!   that listing attestations does not scan every transfer;
//! - `meta.json` — the heights covered and the number of records in each
//!   log, rewritten (write, rename) after every block.
//!
//! Like the evidence index, and for the same reason, it is not a column
//! family of the chain store: a RocksDB database refuses to open when it
//! holds a column family the opening binary does not name, so a new one
//! would make a downgrade impossible. A binary that predates the index
//! ignores the directory; the blocks it commits meanwhile are caught up at
//! the next start of a binary that knows it.
//!
//! A record is [`RECORD_LEN`] bytes, big-endian: height (8), position of the
//! transaction in its block (4), message type (2), two reserved zero bytes,
//! transaction hash (32), sender (32). Records are in ascending height, so a
//! height is found by bisection and a cursor is a record number.
//!
//! The index holds no state: whether an attestation is active or revoked is
//! read from the state when a list is served.
//!
//! # Crashes
//!
//! Records are appended first, the metadata after. Records beyond the counts
//! in the metadata are dropped at open (a block half written). A log shorter
//! than its count (data that never reached the disk before a power loss)
//! steps the whole index back to the last height that is whole in every log;
//! the start-up then reads the missing blocks from the chain store again.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use anyhow::{anyhow, bail, Context, Result};
use pqc_consensus::{RocksDbChainStore, StoredBlock};
use pqc_tx::{codec::encode_tx, compute_tx_hash};
use pqc_types::{block::BlockHash, transaction::MsgType};
use serde::{Deserialize, Serialize};

use crate::node::{decode_hex_array, load_node_config, open_disk_store_from_config};

/// Directory of the index under the node's data directory.
pub const INDEX_DIR: &str = "list-index";
const META_FILE: &str = "meta.json";
const TXS_FILE: &str = "txs.log";
const ATTESTATIONS_FILE: &str = "attestations.log";
const META_FORMAT: &str = "viper-list-index-v1";

/// Bytes of one record.
pub const RECORD_LEN: usize = 80;

/// A node that starts with an index more than this many blocks behind its
/// chain store does not catch up at start-up (it would delay the start by
/// the time it takes to read them): the operator runs `pqcd lists reindex`.
pub const AUTO_CATCH_UP_MAX_BLOCKS: u64 = 50_000;

/// In a bulk rebuild the metadata is written every this many blocks.
const BULK_PERSIST_INTERVAL: u64 = 10_000;

/// One indexed transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListRecord {
    pub height: u64,
    /// Position of the transaction in its block.
    pub tx_index: u32,
    /// Raw message type (`MsgType as u16`).
    pub msg_type: u16,
    pub tx_hash: [u8; 32],
    pub sender: [u8; 32],
}

impl ListRecord {
    fn encode(&self) -> [u8; RECORD_LEN] {
        let mut out = [0u8; RECORD_LEN];
        out[0..8].copy_from_slice(&self.height.to_be_bytes());
        out[8..12].copy_from_slice(&self.tx_index.to_be_bytes());
        out[12..14].copy_from_slice(&self.msg_type.to_be_bytes());
        out[16..48].copy_from_slice(&self.tx_hash);
        out[48..80].copy_from_slice(&self.sender);
        out
    }

    fn decode(raw: &[u8]) -> Self {
        let mut height = [0u8; 8];
        height.copy_from_slice(&raw[0..8]);
        let mut tx_index = [0u8; 4];
        tx_index.copy_from_slice(&raw[8..12]);
        let mut tx_hash = [0u8; 32];
        tx_hash.copy_from_slice(&raw[16..48]);
        let mut sender = [0u8; 32];
        sender.copy_from_slice(&raw[48..80]);
        Self {
            height: u64::from_be_bytes(height),
            tx_index: u32::from_be_bytes(tx_index),
            msg_type: u16::from_be_bytes([raw[12], raw[13]]),
            tx_hash,
            sender,
        }
    }
}

/// Which of the two logs a query reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListKind {
    Transactions,
    Attestations,
}

/// True for the message types whose transaction creates an attestation.
fn creates_attestation(msg_type: MsgType) -> bool {
    matches!(
        msg_type,
        MsgType::AttestationCreate | MsgType::AttestationCreateLt
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IndexMeta {
    format: String,
    /// First height indexed; 0 while the index is empty. Above 1 on a node
    /// whose chain store does not hold the first blocks (snapshot, pruning).
    first_height: u64,
    /// Last height indexed; 0 while the index is empty.
    last_height: u64,
    /// Hash (hex) of the block at `last_height`.
    last_block_hash: String,
    tx_records: u64,
    attestation_records: u64,
    /// False once a block was missed: nothing is served until a rebuild.
    complete: bool,
    #[serde(default)]
    gap_reason: Option<String>,
}

impl IndexMeta {
    fn fresh() -> Self {
        Self {
            format: META_FORMAT.to_string(),
            first_height: 0,
            last_height: 0,
            last_block_hash: String::new(),
            tx_records: 0,
            attestation_records: 0,
            complete: true,
            gap_reason: None,
        }
    }
}

/// What the index covers, for `/v1/status` and for the lists' `meta`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListCoverage {
    pub complete: bool,
    pub first_height: u64,
    pub last_height: u64,
    pub transactions: u64,
    pub attestations: u64,
    pub gap_reason: Option<String>,
}

/// One page of a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// Matching records, latest first.
    pub records: Vec<ListRecord>,
    /// Where the next page starts; `None` at the end of the list. A page can
    /// hold fewer records than asked, or none, and still have a next page:
    /// the scan of one request is bounded.
    pub next: Option<u64>,
}

/// The list index of one node. See the module documentation.
pub struct ListIndex {
    dir: PathBuf,
    meta: IndexMeta,
    txs: File,
    attestations: File,
}

fn write_atomic(path: &Path, bytes: &[u8], durable: bool) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut file = File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        file.write_all(bytes)?;
        if durable {
            file.sync_all()?;
        }
    }
    fs::rename(&tmp, path).with_context(|| format!("renaming to {}", path.display()))?;
    Ok(())
}

fn open_log(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))
}

fn read_record(mut file: &File, ordinal: u64) -> Result<ListRecord> {
    let mut raw = [0u8; RECORD_LEN];
    file.seek(SeekFrom::Start(ordinal * RECORD_LEN as u64))?;
    file.read_exact(&mut raw)?;
    Ok(ListRecord::decode(&raw))
}

/// Number of records among the first `count` whose height is at most
/// `height` (they are in ascending height).
fn count_up_to_height(file: &File, count: u64, height: u64) -> Result<u64> {
    let (mut low, mut high) = (0u64, count);
    while low < high {
        let mid = low + (high - low) / 2;
        if read_record(file, mid)?.height <= height {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    Ok(low)
}

impl ListIndex {
    /// Open (or create) the index under `data_dir`.
    pub fn open(data_dir: &Path) -> Result<Self> {
        let dir = data_dir.join(INDEX_DIR);
        fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let meta_path = dir.join(META_FILE);
        let meta = match fs::read(&meta_path) {
            Ok(bytes) => match serde_json::from_slice::<IndexMeta>(&bytes) {
                Ok(meta) if meta.format == META_FORMAT => Some(meta),
                _ => None,
            },
            Err(_) => None,
        };
        let known = meta.is_some();
        let mut index = Self {
            txs: open_log(&dir.join(TXS_FILE))?,
            attestations: open_log(&dir.join(ATTESTATIONS_FILE))?,
            dir,
            meta: meta.unwrap_or_else(IndexMeta::fresh),
        };
        if known {
            index.reconcile_logs()?;
        } else {
            // No metadata, or metadata this build cannot read: whatever the
            // logs hold cannot be trusted.
            index.reset()?;
        }
        Ok(index)
    }

    /// Make the logs agree with the metadata after a crash.
    fn reconcile_logs(&mut self) -> Result<()> {
        let tx_len = self.txs.metadata()?.len() / RECORD_LEN as u64;
        let att_len = self.attestations.metadata()?.len() / RECORD_LEN as u64;
        if tx_len < self.meta.tx_records || att_len < self.meta.attestation_records {
            // Records the metadata counts never reached the disk. The last
            // surviving record of a short log may belong to a block that is
            // only partly there: step back to the height before it.
            let mut whole = self.meta.last_height;
            if tx_len < self.meta.tx_records {
                whole = match tx_len {
                    0 => 0,
                    n => read_record(&self.txs, n - 1)?.height.saturating_sub(1),
                };
            }
            if att_len < self.meta.attestation_records {
                let h = match att_len {
                    0 => 0,
                    n => read_record(&self.attestations, n - 1)?
                        .height
                        .saturating_sub(1),
                };
                whole = whole.min(h);
            }
            self.meta.tx_records = self.meta.tx_records.min(tx_len);
            self.meta.attestation_records = self.meta.attestation_records.min(att_len);
            if whole < self.meta.first_height {
                return self.reset();
            }
            self.truncate_above(whole)?;
            // The hash of that block is not known here: the start-up takes
            // it from the chain store.
            self.meta.last_block_hash.clear();
            return self.persist(true);
        }
        self.txs.set_len(self.meta.tx_records * RECORD_LEN as u64)?;
        self.attestations
            .set_len(self.meta.attestation_records * RECORD_LEN as u64)?;
        Ok(())
    }

    /// Drop every record above `height` and make it the last height.
    fn truncate_above(&mut self, height: u64) -> Result<()> {
        let txs = count_up_to_height(&self.txs, self.meta.tx_records, height)?;
        let attestations =
            count_up_to_height(&self.attestations, self.meta.attestation_records, height)?;
        self.txs.set_len(txs * RECORD_LEN as u64)?;
        self.attestations
            .set_len(attestations * RECORD_LEN as u64)?;
        self.meta.tx_records = txs;
        self.meta.attestation_records = attestations;
        self.meta.last_height = height;
        Ok(())
    }

    /// Empty the index: the next block recorded is its first.
    pub fn reset(&mut self) -> Result<()> {
        self.txs.set_len(0)?;
        self.attestations.set_len(0)?;
        self.meta = IndexMeta::fresh();
        self.persist(true)
    }

    /// Write the metadata; `durable` also syncs the logs and the metadata.
    pub fn persist(&self, durable: bool) -> Result<()> {
        if durable {
            self.txs.sync_data()?;
            self.attestations.sync_data()?;
        }
        let bytes = serde_json::to_vec_pretty(&self.meta)?;
        write_atomic(&self.dir.join(META_FILE), &bytes, durable)
    }

    pub fn coverage(&self) -> ListCoverage {
        ListCoverage {
            complete: self.meta.complete,
            first_height: self.meta.first_height,
            last_height: self.meta.last_height,
            transactions: self.meta.tx_records,
            attestations: self.meta.attestation_records,
            gap_reason: self.meta.gap_reason.clone(),
        }
    }

    pub fn last_height(&self) -> u64 {
        self.meta.last_height
    }

    pub fn is_complete(&self) -> bool {
        self.meta.complete
    }

    /// `Ok` when the lists can be served for a chain whose tip is
    /// `tip_height`; otherwise the reason, for the 503 body.
    pub fn covers(&self, tip_height: u64) -> std::result::Result<(), String> {
        if !self.meta.complete {
            return Err(format!(
                "the list index of this node is not built ({}). Stop the node and run \
                 `pqcd lists reindex <node-config.json>`.",
                self.meta
                    .gap_reason
                    .as_deref()
                    .unwrap_or("no reason recorded")
            ));
        }
        if self.meta.last_height != tip_height {
            return Err(format!(
                "the list index is at height {} and the chain at {tip_height}: ask again",
                self.meta.last_height
            ));
        }
        Ok(())
    }

    /// Record that the index has a gap. Nothing is served, and nothing more
    /// is recorded, until `pqcd lists reindex`.
    pub fn mark_incomplete(&mut self, reason: String) {
        if !self.meta.complete {
            return;
        }
        tracing::warn!(reason = %reason, "list index: INCOMPLETE — the list endpoints answer 503");
        self.meta.complete = false;
        self.meta.gap_reason = Some(reason);
        if let Err(e) = self.persist(true) {
            tracing::error!(error = %format!("{e:#}"), "list index: metadata not written");
        }
    }

    /// Append the transactions of a committed block. The block must be the
    /// one after the last recorded, or the first of an empty index; anything
    /// else is a gap. The metadata is not written: see [`Self::persist`].
    pub fn record_block(&mut self, stored: &StoredBlock) -> bool {
        if !self.meta.complete {
            return false;
        }
        let height = stored.metadata.height;
        let empty = self.meta.last_height == 0 && self.meta.first_height == 0;
        if !empty && height != self.meta.last_height.saturating_add(1) {
            self.mark_incomplete(format!(
                "block {height} was committed after block {}",
                self.meta.last_height
            ));
            return false;
        }
        match self.append(stored) {
            Ok(()) => {
                if empty {
                    self.meta.first_height = height;
                }
                self.meta.last_height = height;
                self.meta.last_block_hash = hex::encode(stored.metadata.block_hash.0);
                true
            }
            Err(e) => {
                self.mark_incomplete(format!("block {height} could not be indexed: {e:#}"));
                false
            }
        }
    }

    fn append(&mut self, stored: &StoredBlock) -> Result<()> {
        let mut txs = Vec::with_capacity(stored.included_transactions.len() * RECORD_LEN);
        let mut attestations = Vec::new();
        let (mut tx_count, mut att_count) = (0u64, 0u64);
        for (position, tx) in stored.included_transactions.iter().enumerate() {
            let raw = encode_tx(tx).map_err(|e| anyhow!("transaction {position}: {e}"))?;
            let record = ListRecord {
                height: stored.metadata.height,
                tx_index: u32::try_from(position).context("too many transactions")?,
                msg_type: tx.msg_type as u16,
                tx_hash: compute_tx_hash(&raw),
                sender: tx.sender.0,
            }
            .encode();
            txs.extend_from_slice(&record);
            tx_count += 1;
            if creates_attestation(tx.msg_type) {
                attestations.extend_from_slice(&record);
                att_count += 1;
            }
        }
        if !txs.is_empty() {
            self.txs
                .seek(SeekFrom::Start(self.meta.tx_records * RECORD_LEN as u64))?;
            self.txs.write_all(&txs)?;
        }
        if !attestations.is_empty() {
            self.attestations.seek(SeekFrom::Start(
                self.meta.attestation_records * RECORD_LEN as u64,
            ))?;
            self.attestations.write_all(&attestations)?;
        }
        self.meta.tx_records += tx_count;
        self.meta.attestation_records += att_count;
        Ok(())
    }

    /// The tip block was replaced by a sibling with the same transactions
    /// (ADR-054): only the hash the index is level with changes.
    pub fn note_tip_replaced(&mut self, height: u64, block_hash: &[u8; 32]) {
        if self.meta.complete && self.meta.last_height == height {
            self.meta.last_block_hash = hex::encode(block_hash);
        }
    }

    fn log(&self, kind: ListKind) -> (&File, u64) {
        match kind {
            ListKind::Transactions => (&self.txs, self.meta.tx_records),
            ListKind::Attestations => (&self.attestations, self.meta.attestation_records),
        }
    }

    /// One page, latest first.
    ///
    /// - `cursor`: where a previous page stopped (its `next`), or `None` for
    ///   the first page;
    /// - `height`: only the records of that block;
    /// - `keep`: the filter; it may look the record up elsewhere;
    /// - `limit`: records in the page;
    /// - `scan_budget`: records read at most, matching or not.
    pub fn page(
        &self,
        kind: ListKind,
        cursor: Option<u64>,
        height: Option<u64>,
        limit: usize,
        scan_budget: usize,
        mut keep: impl FnMut(&ListRecord) -> bool,
    ) -> Result<Page> {
        let (file, count) = self.log(kind);
        let (floor, ceiling) = match height {
            Some(0) => (0, 0),
            Some(h) => (
                count_up_to_height(file, count, h - 1)?,
                count_up_to_height(file, count, h)?,
            ),
            None => (0, count),
        };
        let mut position = cursor.map_or(ceiling, |c| c.min(ceiling));
        let mut records = Vec::new();
        let mut scanned = 0usize;
        while position > floor && records.len() < limit && scanned < scan_budget {
            // Read a run of records ending at `position`, newest last.
            let want = (scan_budget - scanned).min(256) as u64;
            let start = position.saturating_sub(want).max(floor);
            let mut raw = vec![0u8; ((position - start) as usize) * RECORD_LEN];
            let mut reader = file;
            reader.seek(SeekFrom::Start(start * RECORD_LEN as u64))?;
            reader.read_exact(&mut raw)?;
            for chunk in raw.chunks_exact(RECORD_LEN).rev() {
                position -= 1;
                scanned += 1;
                let record = ListRecord::decode(chunk);
                if keep(&record) {
                    records.push(record);
                    if records.len() == limit {
                        break;
                    }
                }
            }
        }
        Ok(Page {
            records,
            next: (position > floor).then_some(position),
        })
    }
}

/// Bring the index level with the chain store of a starting node. Never
/// fails the start-up: every problem ends in an incomplete index, and the
/// list endpoints answer 503 with the reason.
///
/// - Index at the tip: nothing to do.
/// - Index ahead of the chain store (the store lost its last blocks in a
///   power loss): the records above the store's tip are dropped.
/// - Index that does not belong to this chain store (the hash at its last
///   height differs): started over.
/// - Index behind the tip by at most [`AUTO_CATCH_UP_MAX_BLOCKS`] (a crash
///   between a block and its records, blocks committed by a binary without
///   the index, a new node): the blocks in between are read and indexed.
/// - Index further behind (an existing node that starts a binary with the
///   index for the first time): marked incomplete; `pqcd lists reindex`
///   builds it with the node stopped.
pub fn sync_list_index_at_startup(index: &mut ListIndex, disk: &RocksDbChainStore) {
    if let Err(e) = sync_at_startup(index, disk) {
        index.mark_incomplete(format!("{e:#}"));
    }
    match index.covers(disk.height()) {
        Ok(()) => tracing::info!(
            height = disk.height(),
            first_height = index.meta.first_height,
            transactions = index.meta.tx_records,
            "list index: level with the chain store"
        ),
        Err(reason) => tracing::warn!(reason = %reason, "list index: not available"),
    }
}

fn sync_at_startup(index: &mut ListIndex, disk: &RocksDbChainStore) -> Result<()> {
    if !index.meta.complete {
        return Ok(());
    }
    let tip = disk.height();
    if index.meta.last_height > tip {
        tracing::warn!(
            index_height = index.meta.last_height,
            chain_height = tip,
            "list index: the chain store is behind the index, stepping back to it"
        );
        if tip < index.meta.first_height {
            index.reset()?;
        } else {
            index.truncate_above(tip)?;
            index.meta.last_block_hash.clear();
        }
    }
    let last = index.meta.last_height;
    if last > 0 {
        let stored = disk
            .read_stored_block_at_height(last)
            .with_context(|| format!("reading block {last}"))?;
        let hash = stored.map(|b| hex::encode(b.metadata.block_hash.0));
        if index.meta.last_block_hash.is_empty() {
            index.meta.last_block_hash =
                hash.ok_or_else(|| anyhow!("block {last} is not in the chain store"))?;
        } else if hash.as_deref() != Some(index.meta.last_block_hash.as_str()) {
            tracing::warn!(
                index_height = last,
                "list index: it does not belong to this chain store, starting it over"
            );
            index.reset()?;
        }
    }
    let last = index.meta.last_height;
    if last == tip {
        return index.persist(true);
    }
    if tip - last > AUTO_CATCH_UP_MAX_BLOCKS {
        bail!(
            "the chain store is at height {tip} and the list index at height {last}: this \
             node's chain data predates the index"
        );
    }
    tracing::info!(from = last + 1, to = tip, "list index: catching up");
    for height in last + 1..=tip {
        match disk
            .read_stored_block_at_height(height)
            .with_context(|| format!("reading block {height}"))?
        {
            Some(stored) => {
                if !index.record_block(&stored) {
                    return Ok(());
                }
            }
            // An empty index may start at the first block the store holds.
            None if index.meta.first_height == 0 => {}
            None => bail!("block {height} is not in the chain store"),
        }
    }
    if index.meta.last_height != tip {
        bail!("the chain store holds no block up to its tip {tip}");
    }
    index.persist(true)
}

/// Outcome of `pqcd lists reindex`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListReindexReport {
    pub first_height: u64,
    pub last_height: u64,
    pub transactions: u64,
    pub attestations: u64,
}

/// Rebuild the list index of a stopped node from the blocks in its chain
/// store. No block is executed: the index needs the transactions only.
///
/// On a node whose store does not hold the first blocks (bootstrapped from a
/// snapshot, or pruned) the index starts at the first block from which the
/// store is whole up to the tip, and the lists say so (`first_height`).
pub fn reindex_from_config_path(
    config_path: &Path,
    mut progress: impl FnMut(u64),
) -> Result<ListReindexReport> {
    let config = load_node_config(config_path)?;
    let anchor_prev_hash = BlockHash(decode_hex_array::<32>(
        &config.anchor_prev_hash_hex,
        "anchor_prev_hash_hex",
    )?);
    let disk = open_disk_store_from_config(&config, anchor_prev_hash)
        .context("opening the chain store (is the node still running?)")?;
    let mut index = ListIndex::open(&config.data_dir)?;
    rebuild(&mut index, &disk, &mut progress)?;
    let coverage = index.coverage();
    Ok(ListReindexReport {
        first_height: coverage.first_height,
        last_height: coverage.last_height,
        transactions: coverage.transactions,
        attestations: coverage.attestations,
    })
}

/// Rebuild `index` from every block `disk` holds. See
/// [`reindex_from_config_path`].
pub fn rebuild(
    index: &mut ListIndex,
    disk: &RocksDbChainStore,
    progress: &mut impl FnMut(u64),
) -> Result<()> {
    index.reset()?;
    let tip = disk.height();
    for height in 1..=tip {
        match disk
            .read_stored_block_at_height(height)
            .with_context(|| format!("reading block {height}"))?
        {
            Some(stored) => {
                if !index.record_block(&stored) {
                    bail!(
                        "block {height} could not be indexed: {}",
                        index
                            .meta
                            .gap_reason
                            .clone()
                            .unwrap_or_else(|| "no reason recorded".to_string())
                    );
                }
            }
            // A hole: what was indexed below it cannot be listed as one
            // sequence with what follows.
            None if index.meta.first_height != 0 => index.reset()?,
            None => {}
        }
        if height.is_multiple_of(BULK_PERSIST_INTERVAL) {
            index.persist(false)?;
            progress(height);
        }
    }
    if tip > 0 && index.meta.last_height != tip {
        index.mark_incomplete(format!("the chain store holds no block at its tip {tip}"));
        bail!("the chain store holds no block at its tip {tip}");
    }
    index.persist(true)
}

#[cfg(test)]
mod tests;
