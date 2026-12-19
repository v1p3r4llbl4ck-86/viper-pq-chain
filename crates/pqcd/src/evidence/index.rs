// SPDX-License-Identifier: BUSL-1.1
//! Validator-set history index: every block after which the set of ACTIVE
//! validators differs from the one before it, with all validator records of
//! that block's state and the witness that ties them to its `state_root`.
//!
//! An evidence file (`viper-evidence-v1`) walks from the genesis validator
//! set to the set that signed a block through these changes, so the index is
//! only useful when it has seen every block since height 1. That is what the
//! coverage metadata says: `contiguous_from_genesis` plus the last height
//! indexed. Any gap flips the flag to `false`, for good, until
//! `pqcd evidence reindex` rebuilds the index; an incomplete index never
//! yields evidence.
//!
//! # Storage
//!
//! A directory of its own next to the chain store,
//! `<data_dir>/evidence-index/`:
//!
//! - `meta.json` — coverage metadata, rewritten (write, rename) after every
//!   block on a running node;
//! - `meta.durable.json` — the same, written and fsynced when a change is
//!   recorded and at every height a checkpoint can be written at, so that a
//!   power loss never leaves the index behind the checkpoint the node
//!   restarts from. Read when `meta.json` is unreadable;
//! - `handoff-<height, 20 digits>.json` — one file per change, fsynced,
//!   written before the metadata that covers it.
//!
//! It deliberately is not a column family of the chain store: a RocksDB
//! database refuses to open when it holds a column family the opening binary
//! does not name, so a new column family would make a downgrade impossible.
//! A binary that predates the index simply ignores the directory; the blocks
//! it commits meanwhile are caught up (or reported as a gap) at the next
//! start of a binary that knows it.
//!
//! The index holds no block data: an entry is a height, the validator
//! records and their witness. The block at that height is read from the
//! chain store when evidence is built, so a state-equivalent replacement of
//! the tip block (ADR-054 sibling swap, same `state_root`) needs no update
//! here.

use std::{
    collections::BTreeSet,
    fs,
    io::Write as _,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use pqc_state::{verify_state_category_witness, StateCategory, StateRangeWitness, StateStore};
use serde::{Deserialize, Serialize};
use viper_evidence::{StateWitness, ValidatorEntry, ValidatorSetProof};

/// Directory of the index under the node's `data_dir`.
pub const INDEX_DIR: &str = "evidence-index";
const META_FILE: &str = "meta.json";
const META_DURABLE_FILE: &str = "meta.durable.json";
/// How many of the latest block hashes the metadata remembers: how far back
/// the index can follow a chain store that lost its last blocks.
const RECENT_BLOCKS: usize = 32;
const META_FORMAT: &str = "viper-evidence-index-v1";
/// The block of the height an index was seeded at, when the seeding proof
/// carried it (G-09): a node that started from a snapshot has no such block
/// in its chain store, and needs it to prove that snapshot to others.
const SEED_BLOCK_FILE: &str = "seed-block.json";
const HANDOFF_PREFIX: &str = "handoff-";
const HANDOFF_SUFFIX: &str = ".json";

/// The part of a validator record a commit signature is checked against.
/// Operator, consensus algorithm, consensus key and, once registered, the
/// classical key (ADR-088): what a commit signature is verified against.
type ActiveMember = ([u8; 32], u16, Vec<u8>, Option<Vec<u8>>);

/// Coverage metadata, as persisted in `meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct IndexMeta {
    format: String,
    /// `true` while the index has seen every block from height 1 to
    /// `last_height`.
    contiguous_from_genesis: bool,
    /// Why `contiguous_from_genesis` is `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gap_reason: Option<String>,
    /// Last block indexed; 0 before the first one.
    last_height: u64,
    /// Hash of that block (hex), empty at height 0. Lets a start-up notice a
    /// chain store that was replaced under the index.
    last_block_hash: String,
    /// Hashes of the latest blocks indexed, oldest first, `last_height`
    /// included.
    #[serde(default)]
    recent_blocks: Vec<RecentBlock>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RecentBlock {
    height: u64,
    block_hash: String,
}

impl IndexMeta {
    fn fresh() -> Self {
        Self {
            format: META_FORMAT.to_string(),
            contiguous_from_genesis: true,
            gap_reason: None,
            last_height: 0,
            last_block_hash: String::new(),
            recent_blocks: Vec::new(),
        }
    }

    fn read(path: &Path) -> Result<Option<Self>> {
        match fs::read(path) {
            Ok(bytes) => match serde_json::from_slice::<IndexMeta>(&bytes) {
                Ok(meta) if meta.format == META_FORMAT => Ok(Some(meta)),
                Ok(meta) => {
                    tracing::warn!(
                        file = %path.display(),
                        format = %meta.format,
                        "evidence index: unknown metadata format"
                    );
                    Ok(None)
                }
                Err(e) => {
                    tracing::warn!(
                        file = %path.display(),
                        error = %e,
                        "evidence index: unreadable metadata"
                    );
                    Ok(None)
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }
}

/// One validator-set change, as persisted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredHandoff {
    /// Height of the block whose post-state holds the new set.
    pub height: u64,
    /// `state_root` of that block (hex): the root the witness folds to.
    pub state_root: String,
    /// All validator records of that state and the completeness witness.
    pub validators: ValidatorSetProof,
    /// The block itself, for a change this node took from a verified
    /// snapshot proof (G-09) and whose block is not in its chain store.
    /// `None` for a change the node indexed from its own blocks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block: Option<viper_evidence::EvidenceBlock>,
}

/// What the index covers right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexCoverage {
    pub contiguous_from_genesis: bool,
    pub gap_reason: Option<String>,
    pub last_height: u64,
    pub last_block_hash: String,
    pub handoffs: usize,
}

/// Outcome of indexing one block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    /// The active set is the one of the block before.
    NoChange,
    /// The active set changed: a handoff was written.
    Handoff,
    /// The index is incomplete (now or since earlier): nothing was written.
    Incomplete,
}

#[derive(Debug)]
pub struct ValidatorSetIndex {
    dir: PathBuf,
    meta: IndexMeta,
    /// Active set of the state at `meta.last_height`. `None` until
    /// [`Self::prime`] is given that state; blocks cannot be indexed before.
    current: Option<Vec<ActiveMember>>,
    heights: BTreeSet<u64>,
}

/// Active validators of `state` as commit signatures see them, ascending by
/// operator address.
fn active_set(state: &StateStore) -> Vec<ActiveMember> {
    let mut set: Vec<ActiveMember> = state
        .active_validators()
        .into_iter()
        .map(|v| {
            (
                v.operator.0,
                v.consensus_alg_id.as_u16(),
                v.consensus_pk.clone(),
                state
                    .get_classical_key(&v.operator)
                    .map(|k| k.classical_pk.clone()),
            )
        })
        .collect();
    set.sort();
    set
}

/// The witness in the form evidence files carry.
pub fn witness_to_evidence(witness: &StateRangeWitness) -> StateWitness {
    StateWitness::from_parts(
        witness.leaf_count,
        witness.first_index,
        witness
            .leaves
            .iter()
            .map(|l| (l.category, l.sort_key.clone(), l.leaf_hash.clone())),
        &witness.left,
        &witness.right,
    )
}

/// All validator records of `state` with their completeness witness, checked
/// against `state_root` before it is returned.
pub fn validator_set_proof(state: &StateStore, state_root: &[u8; 32]) -> Result<ValidatorSetProof> {
    let witness = state.state_category_witness(StateCategory::Validator);
    verify_state_category_witness(&witness, StateCategory::Validator as u8, state_root)
        .map_err(|e| anyhow::anyhow!("validator witness does not fold to the state root: {e}"))?;
    Ok(ValidatorSetProof {
        records: state
            .validators_in_order()
            .into_iter()
            .map(ValidatorEntry::from)
            .collect(),
        witness: witness_to_evidence(&witness),
        classical_keys: classical_keys_proof(state, state_root)?,
    })
}

/// The classical keys of the validators with their completeness witness,
/// or `None` for a state that has none.
fn classical_keys_proof(
    state: &StateStore,
    state_root: &[u8; 32],
) -> Result<Option<viper_evidence::types::ClassicalKeysProof>> {
    let keys = state.classical_keys_in_order();
    if keys.is_empty() {
        return Ok(None);
    }
    let witness = state.state_category_witness(StateCategory::ClassicalKey);
    verify_state_category_witness(&witness, StateCategory::ClassicalKey as u8, state_root)
        .map_err(|e| {
            anyhow::anyhow!("classical-key witness does not fold to the state root: {e}")
        })?;
    Ok(Some(viper_evidence::types::ClassicalKeysProof {
        records: keys
            .into_iter()
            .map(viper_evidence::types::ClassicalKeyEntry::from)
            .collect(),
        witness: witness_to_evidence(&witness),
    }))
}

fn handoff_file_name(height: u64) -> String {
    format!("{HANDOFF_PREFIX}{height:020}{HANDOFF_SUFFIX}")
}

fn parse_handoff_file_name(name: &str) -> Option<u64> {
    name.strip_prefix(HANDOFF_PREFIX)?
        .strip_suffix(HANDOFF_SUFFIX)?
        .parse()
        .ok()
}

/// Write `bytes` to `path` through a temporary file and a rename, so that a
/// crash of the process leaves either the old file or the new one. With
/// `durable` the file and its directory are fsynced too, so the same holds
/// across a power loss.
fn write_atomic(path: &Path, bytes: &[u8], durable: bool) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut file =
            fs::File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("writing {}", tmp.display()))?;
        if durable {
            file.sync_all()
                .with_context(|| format!("syncing {}", tmp.display()))?;
        }
    }
    fs::rename(&tmp, path).with_context(|| format!("renaming to {}", path.display()))?;
    if durable {
        if let Some(parent) = path.parent() {
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }
    Ok(())
}

impl ValidatorSetIndex {
    /// Open (or create) the index under `data_dir`.
    ///
    /// Of `meta.json` and its durable copy the one that is further along is
    /// used (after a power loss the former can be unreadable or stale), and
    /// an incomplete flag in either wins. With neither readable the index
    /// starts over empty, and the caller's start-up catch-up decides whether
    /// it can be complete. Handoff files above the recorded height (a crash
    /// between the two writes) are removed.
    pub fn open(data_dir: &Path) -> Result<Self> {
        let dir = data_dir.join(INDEX_DIR);
        fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let live = IndexMeta::read(&dir.join(META_FILE))?;
        let durable = IndexMeta::read(&dir.join(META_DURABLE_FILE))?;
        let meta = match (live, durable) {
            (Some(live), Some(durable)) => {
                let prefer_durable = live.contiguous_from_genesis
                    && (!durable.contiguous_from_genesis || durable.last_height > live.last_height);
                Some(if prefer_durable { durable } else { live })
            }
            (live, durable) => live.or(durable),
        };
        let mut index = Self {
            dir,
            meta: IndexMeta::fresh(),
            current: None,
            heights: BTreeSet::new(),
        };
        match meta {
            Some(meta) => {
                index.meta = meta;
                index.load_heights()?;
                let stale: Vec<u64> = index
                    .heights
                    .range(index.meta.last_height.saturating_add(1)..)
                    .copied()
                    .collect();
                for height in stale {
                    index.remove_handoff(height)?;
                }
            }
            None => index.reset()?,
        }
        Ok(index)
    }

    fn load_heights(&mut self) -> Result<()> {
        self.heights.clear();
        for entry in
            fs::read_dir(&self.dir).with_context(|| format!("listing {}", self.dir.display()))?
        {
            let entry = entry?;
            if let Some(height) = entry.file_name().to_str().and_then(parse_handoff_file_name) {
                self.heights.insert(height);
            }
        }
        Ok(())
    }

    fn remove_handoff(&mut self, height: u64) -> Result<()> {
        let path = self.dir.join(handoff_file_name(height));
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("removing {}", path.display())),
        }
        self.heights.remove(&height);
        Ok(())
    }

    /// Start the index over at `height` from history this node did not
    /// index itself: `handoffs` are every validator-set change up to and
    /// including `height`, each with its block, taken from a snapshot proof
    /// that `crate::evidence::seed_index_from_proof` verified against the
    /// genesis. The index is complete from genesis again, and waits for
    /// [`Self::prime`] with the state at `height` before the next block.
    pub fn seed(
        &mut self,
        height: u64,
        block_hash: &[u8; 32],
        handoffs: &[StoredHandoff],
        block: Option<&viper_evidence::EvidenceBlock>,
    ) -> Result<()> {
        if block.is_some_and(|b| b.header.height != height) {
            bail!("the seed block is not the block at height {height}");
        }
        if let Some(stray) = handoffs
            .iter()
            .find(|h| h.height > height || h.block.is_none())
        {
            bail!(
                "a seeded change must come with its block and be at most at height {height} \
                 (change at {})",
                stray.height
            );
        }
        self.reset()?;
        for handoff in handoffs {
            self.write_handoff(handoff)?;
        }
        if let Some(block) = block {
            let mut bytes = serde_json::to_vec_pretty(block).context("encoding the seed block")?;
            bytes.push(b'\n');
            write_atomic(&self.dir.join(SEED_BLOCK_FILE), &bytes, true)?;
        }
        self.meta.last_height = height;
        self.meta.last_block_hash = hex::encode(block_hash);
        self.meta.recent_blocks = vec![RecentBlock {
            height,
            block_hash: self.meta.last_block_hash.clone(),
        }];
        self.persist_meta(true)
    }

    /// Forget everything: an empty index that has seen no block. It is
    /// complete again once every block from height 1 has gone through
    /// [`Self::record_block`].
    pub fn reset(&mut self) -> Result<()> {
        self.load_heights()?;
        let all: Vec<u64> = self.heights.iter().copied().collect();
        for height in all {
            self.remove_handoff(height)?;
        }
        match fs::remove_file(self.dir.join(SEED_BLOCK_FILE)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).context("removing the seed block"),
        }
        self.meta = IndexMeta::fresh();
        self.current = None;
        self.persist_meta(true)
    }

    /// The block at `height` kept by [`Self::seed`], if the index was seeded
    /// at that height with it.
    pub fn seeded_block(&self, height: u64) -> Option<viper_evidence::EvidenceBlock> {
        let bytes = fs::read(self.dir.join(SEED_BLOCK_FILE)).ok()?;
        let block: viper_evidence::EvidenceBlock = serde_json::from_slice(&bytes).ok()?;
        (block.header.height == height).then_some(block)
    }

    /// Write the coverage metadata to disk. `durable` also fsyncs it and
    /// refreshes the durable copy: required whenever a change was recorded
    /// and before a checkpoint of the same height is written; between those
    /// a plain rename is enough (a start-up replays from the checkpoint).
    pub fn persist_meta(&self, durable: bool) -> Result<()> {
        let mut bytes = serde_json::to_vec_pretty(&self.meta).context("encoding index metadata")?;
        bytes.push(b'\n');
        if durable {
            write_atomic(&self.dir.join(META_DURABLE_FILE), &bytes, true)?;
        }
        write_atomic(&self.dir.join(META_FILE), &bytes, durable)
    }

    /// The chain store is at `height`, below the index: it lost its last
    /// blocks (power loss), or it is another store. When the index remembers
    /// indexing the block `block_hash` at `height`, it steps back to it and
    /// returns `true`: changes recorded above are dropped, everything up to
    /// `height` stands. Height 0 is an empty chain store: the index starts
    /// over. Otherwise nothing is touched and `false` is returned.
    ///
    /// The index must be primed again afterwards.
    pub fn rewind_to(&mut self, height: u64, block_hash: &[u8; 32]) -> Result<bool> {
        if height == 0 {
            self.reset()?;
            return Ok(true);
        }
        let hash_hex = hex::encode(block_hash);
        let known = self
            .meta
            .recent_blocks
            .iter()
            .any(|b| b.height == height && b.block_hash == hash_hex);
        if !known {
            return Ok(false);
        }
        let above: Vec<u64> = self
            .heights
            .range(height.saturating_add(1)..)
            .copied()
            .collect();
        for h in above {
            self.remove_handoff(h)?;
        }
        self.meta.recent_blocks.retain(|b| b.height <= height);
        self.meta.last_height = height;
        self.meta.last_block_hash = hash_hex;
        self.current = None;
        self.persist_meta(true)?;
        Ok(true)
    }

    pub fn coverage(&self) -> IndexCoverage {
        IndexCoverage {
            contiguous_from_genesis: self.meta.contiguous_from_genesis,
            gap_reason: self.meta.gap_reason.clone(),
            last_height: self.meta.last_height,
            last_block_hash: self.meta.last_block_hash.clone(),
            handoffs: self.heights.len(),
        }
    }

    pub fn last_height(&self) -> u64 {
        self.meta.last_height
    }

    pub fn last_block_hash(&self) -> &str {
        &self.meta.last_block_hash
    }

    pub fn is_contiguous(&self) -> bool {
        self.meta.contiguous_from_genesis
    }

    /// `true` when the index can index the block after `last_height`.
    pub fn is_primed(&self) -> bool {
        self.current.is_some()
    }

    /// `Ok` when the index covers every block from height 1 to `tip_height`;
    /// otherwise the reason, in words an operator can act on.
    pub fn covers(&self, tip_height: u64) -> std::result::Result<(), String> {
        if !self.meta.contiguous_from_genesis {
            return Err(format!(
                "the validator-set history index of this node does not reach back to genesis \
                 ({}); stop the node and run `pqcd evidence reindex <node.json>`",
                self.meta
                    .gap_reason
                    .as_deref()
                    .unwrap_or("no reason recorded")
            ));
        }
        if self.meta.last_height != tip_height || self.current.is_none() {
            return Err(format!(
                "the validator-set history index is at height {}, the chain at {tip_height}; \
                 try again shortly",
                self.meta.last_height
            ));
        }
        Ok(())
    }

    /// Tell the index the state at `last_height`, from which the next block
    /// is compared. A state of another height is a gap.
    pub fn prime(&mut self, state_at_last_height: &StateStore) {
        if state_at_last_height.block_height() != self.meta.last_height {
            self.mark_incomplete(format!(
                "primed with the state of height {} while the index is at height {}",
                state_at_last_height.block_height(),
                self.meta.last_height
            ));
            return;
        }
        self.current = Some(active_set(state_at_last_height));
    }

    /// Record a gap: the index stops yielding evidence until it is rebuilt.
    pub fn mark_incomplete(&mut self, reason: String) {
        if !self.meta.contiguous_from_genesis {
            return;
        }
        tracing::warn!(
            reason = %reason,
            last_height = self.meta.last_height,
            "evidence index: INCOMPLETE — this node cannot serve offline evidence \
             (GET /v1/evidence answers 503) until `pqcd evidence reindex <node.json>` \
             is run with the node stopped"
        );
        self.meta.contiguous_from_genesis = false;
        self.meta.gap_reason = Some(reason);
        self.current = None;
        if let Err(e) = self.persist_meta(true) {
            tracing::warn!(error = %e, "evidence index: could not persist the incomplete flag");
        }
    }

    /// Index the block at `height` whose post-state is `post_state`.
    ///
    /// The block must be the one right after the last indexed; anything else
    /// is a gap and makes the index incomplete. When the active set differs
    /// from the previous block's, the validator records and their witness
    /// (checked against `state_root`, the root in the block header) are
    /// written. The metadata is updated in memory only: call
    /// [`Self::persist_meta`] (every block on a running node, every so often
    /// in a bulk replay), durably after a [`Recorded::Handoff`].
    ///
    /// Never fails: a problem makes the index incomplete instead, so that a
    /// block commit cannot be broken by its index.
    pub fn record_block(
        &mut self,
        height: u64,
        block_hash: &[u8; 32],
        state_root: &[u8; 32],
        post_state: &StateStore,
    ) -> Recorded {
        if !self.meta.contiguous_from_genesis {
            return Recorded::Incomplete;
        }
        let expected = self.meta.last_height.saturating_add(1);
        if height != expected {
            self.mark_incomplete(format!(
                "block {height} was committed while the index expected block {expected}"
            ));
            return Recorded::Incomplete;
        }
        if post_state.block_height() != height {
            self.mark_incomplete(format!(
                "block {height} was committed with a state at height {}",
                post_state.block_height()
            ));
            return Recorded::Incomplete;
        }
        let Some(previous) = self.current.as_ref() else {
            self.mark_incomplete(format!(
                "block {height} was committed before the index knew the validator set of \
                 block {}",
                self.meta.last_height
            ));
            return Recorded::Incomplete;
        };
        let now = active_set(post_state);
        let changed = &now != previous;
        if changed {
            let stored = validator_set_proof(post_state, state_root).and_then(|validators| {
                self.write_handoff(&StoredHandoff {
                    height,
                    state_root: hex::encode(state_root),
                    validators,
                    block: None,
                })
            });
            if let Err(e) = stored {
                self.mark_incomplete(format!(
                    "the validator-set change of block {height} could not be recorded: {e:#}"
                ));
                return Recorded::Incomplete;
            }
        }
        self.current = Some(now);
        self.meta.last_height = height;
        self.meta.last_block_hash = hex::encode(block_hash);
        self.meta.recent_blocks.push(RecentBlock {
            height,
            block_hash: self.meta.last_block_hash.clone(),
        });
        let excess = self.meta.recent_blocks.len().saturating_sub(RECENT_BLOCKS);
        self.meta.recent_blocks.drain(..excess);
        if changed {
            Recorded::Handoff
        } else {
            Recorded::NoChange
        }
    }

    /// The block at the index's last height was replaced by a sibling with
    /// the same `state_root` (ADR-054 sibling swap): the state, and so every
    /// entry, stays as it is; only the hash that identifies the tip moves.
    pub fn note_tip_replaced(&mut self, height: u64, block_hash: &[u8; 32]) {
        if !self.meta.contiguous_from_genesis || height != self.meta.last_height {
            return;
        }
        self.meta.last_block_hash = hex::encode(block_hash);
        if let Some(last) = self.meta.recent_blocks.last_mut() {
            if last.height == height {
                last.block_hash = self.meta.last_block_hash.clone();
            }
        }
        if let Err(e) = self.persist_meta(true) {
            self.mark_incomplete(format!("the index metadata could not be written: {e:#}"));
        }
    }

    fn write_handoff(&mut self, handoff: &StoredHandoff) -> Result<()> {
        let mut bytes = serde_json::to_vec_pretty(handoff).context("encoding handoff")?;
        bytes.push(b'\n');
        write_atomic(
            &self.dir.join(handoff_file_name(handoff.height)),
            &bytes,
            true,
        )?;
        self.heights.insert(handoff.height);
        Ok(())
    }

    /// Heights of the recorded validator-set changes, ascending.
    pub fn handoff_heights(&self) -> Vec<u64> {
        self.heights.iter().copied().collect()
    }

    /// The recorded validator-set changes, ascending by height.
    pub fn handoffs(&self) -> Result<Vec<StoredHandoff>> {
        self.heights
            .iter()
            .map(|height| {
                let path = self.dir.join(handoff_file_name(*height));
                let bytes =
                    fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
                let handoff: StoredHandoff = serde_json::from_slice(&bytes)
                    .with_context(|| format!("{} is not valid", path.display()))?;
                if handoff.height != *height {
                    bail!(
                        "{} holds the change of block {}, not of block {height}",
                        path.display(),
                        handoff.height
                    );
                }
                Ok(handoff)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqc_crypto::AlgId;
    use pqc_types::{
        account::Address,
        validator::{ValidatorRecord, ValidatorStatus},
    };

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "pqcd-evidence-index-{tag}-{}-{unique}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn validator(tag: u8, status: ValidatorStatus) -> ValidatorRecord {
        ValidatorRecord {
            operator: Address([tag; 32]),
            node_id: format!("validator-{tag}"),
            consensus_alg_id: AlgId::MlDsa65,
            consensus_pk: vec![tag; 48],
            self_bond: 1_000,
            status,
            registered_height: 0,
            tombstoned: false,
        }
    }

    fn genesis(tags: &[u8]) -> StateStore {
        let mut state = StateStore::from_snapshot_accounts(Vec::new(), 0, b"index-test".to_vec());
        for tag in tags {
            state.insert_validator(validator(*tag, ValidatorStatus::Active));
        }
        state
    }

    /// Commit an empty block on `state` and index it. Returns the outcome.
    fn commit(index: &mut ValidatorSetIndex, state: &mut StateStore) -> Recorded {
        state.advance_height();
        let height = state.block_height();
        let root = state.state_root();
        let hash = [height as u8; 32];
        let outcome = index.record_block(height, &hash, &root, state);
        index
            .persist_meta(outcome == Recorded::Handoff)
            .expect("persist");
        outcome
    }

    fn primed(dir: &TempDir, state: &StateStore) -> ValidatorSetIndex {
        let mut index = ValidatorSetIndex::open(&dir.0).expect("open");
        index.prime(state);
        index
    }

    #[test]
    fn blocks_that_leave_the_set_alone_write_no_handoff() {
        let dir = TempDir::new("no-change");
        let mut state = genesis(&[1, 2, 3]);
        let mut index = primed(&dir, &state);
        for _ in 0..5 {
            assert_eq!(commit(&mut index, &mut state), Recorded::NoChange);
        }
        assert!(index.handoff_heights().is_empty());
        assert_eq!(index.covers(5), Ok(()));
        assert_eq!(index.coverage().last_height, 5);
    }

    #[test]
    fn a_validator_that_joins_is_a_handoff_with_all_records_and_a_witness() {
        let dir = TempDir::new("join");
        let mut state = genesis(&[1, 2, 3]);
        let mut index = primed(&dir, &state);
        assert_eq!(commit(&mut index, &mut state), Recorded::NoChange);
        state.insert_validator(validator(4, ValidatorStatus::Active));
        assert_eq!(commit(&mut index, &mut state), Recorded::Handoff);
        assert_eq!(commit(&mut index, &mut state), Recorded::NoChange);

        assert_eq!(index.handoff_heights(), vec![2]);
        let handoffs = index.handoffs().expect("handoffs");
        assert_eq!(handoffs.len(), 1);
        assert_eq!(handoffs[0].height, 2);
        assert_eq!(handoffs[0].validators.records.len(), 4);
        // The witness is the one the offline verifier accepts for that root.
        let root: [u8; 32] = hex::decode(&handoffs[0].state_root)
            .expect("hex")
            .try_into()
            .expect("32 bytes");
        viper_evidence::witness::verify_category_witness(
            &handoffs[0].validators.witness,
            viper_evidence::hashing::CATEGORY_VALIDATOR,
            &root,
        )
        .expect("witness verifies");
    }

    #[test]
    fn a_candidate_is_no_handoff_until_it_becomes_active() {
        let dir = TempDir::new("candidate");
        let mut state = genesis(&[1, 2, 3]);
        let mut index = primed(&dir, &state);
        state.insert_validator(validator(4, ValidatorStatus::Candidate));
        assert_eq!(commit(&mut index, &mut state), Recorded::NoChange);
        state.insert_validator(validator(4, ValidatorStatus::Active));
        assert_eq!(commit(&mut index, &mut state), Recorded::Handoff);
        assert_eq!(index.handoff_heights(), vec![2]);
    }

    #[test]
    fn a_jailed_and_an_exited_validator_are_handoffs() {
        let dir = TempDir::new("jail-exit");
        let mut state = genesis(&[1, 2, 3, 4]);
        let mut index = primed(&dir, &state);
        state.insert_validator(validator(4, ValidatorStatus::Jailed));
        assert_eq!(commit(&mut index, &mut state), Recorded::Handoff);
        // Jailed to exited: the active set does not move.
        state.insert_validator(validator(4, ValidatorStatus::Exited));
        assert_eq!(commit(&mut index, &mut state), Recorded::NoChange);
        state.insert_validator(validator(3, ValidatorStatus::Exited));
        assert_eq!(commit(&mut index, &mut state), Recorded::Handoff);
        assert_eq!(index.handoff_heights(), vec![1, 3]);
        // Every record is kept, whatever its status.
        let handoffs = index.handoffs().expect("handoffs");
        assert_eq!(handoffs[1].validators.records.len(), 4);
    }

    #[test]
    fn a_consensus_key_rotation_is_a_handoff() {
        let dir = TempDir::new("rotation");
        let mut state = genesis(&[1, 2, 3]);
        let mut index = primed(&dir, &state);
        let mut rotated = validator(2, ValidatorStatus::Active);
        rotated.consensus_pk = vec![0xEE; 48];
        state.insert_validator(rotated);
        assert_eq!(commit(&mut index, &mut state), Recorded::Handoff);
        // A field commit signatures do not depend on is no change.
        let mut renamed = validator(1, ValidatorStatus::Active);
        renamed.self_bond = 5;
        state.insert_validator(renamed);
        assert_eq!(commit(&mut index, &mut state), Recorded::NoChange);
        assert_eq!(index.handoff_heights(), vec![1]);
    }

    #[test]
    fn a_skipped_block_makes_the_index_incomplete_for_good() {
        let dir = TempDir::new("gap");
        let mut state = genesis(&[1, 2, 3]);
        let mut index = primed(&dir, &state);
        assert_eq!(commit(&mut index, &mut state), Recorded::NoChange);
        // Block 2 is committed behind the index's back.
        state.advance_height();
        assert_eq!(commit(&mut index, &mut state), Recorded::Incomplete);
        assert!(!index.is_contiguous());
        let reason = index.covers(3).expect_err("incomplete");
        assert!(reason.contains("pqcd evidence reindex"), "{reason}");
        // Later blocks do not heal it, and a join is not recorded.
        state.insert_validator(validator(4, ValidatorStatus::Active));
        assert_eq!(commit(&mut index, &mut state), Recorded::Incomplete);
        assert!(index.handoff_heights().is_empty());
        // The flag survives a reopen.
        drop(index);
        let reopened = ValidatorSetIndex::open(&dir.0).expect("reopen");
        assert!(!reopened.is_contiguous());
        assert!(reopened.coverage().gap_reason.is_some());
    }

    fn evidence_block(height: u64, state_root: [u8; 32]) -> viper_evidence::EvidenceBlock {
        viper_evidence::EvidenceBlock {
            header: viper_evidence::types::EvidenceHeader {
                header_version: 1,
                height,
                prev_hash: [0u8; 32].into(),
                state_root: state_root.into(),
                tx_root: [0u8; 32].into(),
                timestamp: 0,
                proposer: [0u8; 32].into(),
                extension_root: [0u8; 32].into(),
            },
            tx_hashes: Vec::new(),
            commit_signatures: Vec::new(),
        }
    }

    #[test]
    fn a_seeded_index_is_complete_from_genesis_and_goes_on_from_the_seed() {
        let dir = TempDir::new("seed");
        // History this node never indexed: a change at block 3 (validator 2
        // joins), taken from a verified proof with its block.
        let mut state = genesis(&[1, 2]);
        for _ in 0..5 {
            state.advance_height();
        }
        let root = state.state_root();
        let at_3 = StoredHandoff {
            height: 3,
            state_root: hex::encode(root),
            validators: validator_set_proof(&state, &root).expect("proof"),
            block: Some(evidence_block(3, root)),
        };
        let mut index = ValidatorSetIndex::open(&dir.0).expect("open");
        index.mark_incomplete("came from a snapshot".to_string());
        index
            .seed(
                5,
                &[5u8; 32],
                std::slice::from_ref(&at_3),
                Some(&evidence_block(5, root)),
            )
            .expect("seed");
        assert_eq!(index.seeded_block(5), Some(evidence_block(5, root)));
        assert_eq!(index.seeded_block(4), None);
        assert!(index.is_contiguous());
        assert_eq!(index.last_height(), 5);
        assert_eq!(index.handoff_heights(), vec![3]);
        assert_eq!(index.handoffs().expect("handoffs"), vec![at_3.clone()]);
        // Primed with the state at the seed, it indexes the next blocks.
        index.prime(&state);
        state.insert_validator(validator(3, ValidatorStatus::Active));
        assert_eq!(commit(&mut index, &mut state), Recorded::Handoff);
        assert_eq!(index.handoff_heights(), vec![3, 6]);
        assert!(index.covers(6).is_ok());
        // It survives a reopen, the seeded block with it.
        drop(index);
        let reopened = ValidatorSetIndex::open(&dir.0).expect("reopen");
        assert!(reopened.is_contiguous());
        assert_eq!(reopened.handoffs().expect("handoffs")[0], at_3);
    }

    #[test]
    fn a_seed_without_blocks_or_past_its_height_is_refused() {
        let dir = TempDir::new("seed-refused");
        let state = genesis(&[1]);
        let root = state.state_root();
        let without_block = StoredHandoff {
            height: 1,
            state_root: hex::encode(root),
            validators: validator_set_proof(&state, &root).expect("proof"),
            block: None,
        };
        let mut index = ValidatorSetIndex::open(&dir.0).expect("open");
        assert!(index
            .seed(5, &[5u8; 32], std::slice::from_ref(&without_block), None)
            .is_err());
        let past = StoredHandoff {
            height: 6,
            block: Some(evidence_block(6, root)),
            ..without_block
        };
        assert!(index.seed(5, &[5u8; 32], &[past], None).is_err());
        assert_eq!(index.last_height(), 0);
    }

    #[test]
    fn a_block_before_the_index_is_primed_is_a_gap() {
        let dir = TempDir::new("unprimed");
        let mut state = genesis(&[1]);
        let mut index = ValidatorSetIndex::open(&dir.0).expect("open");
        assert_eq!(commit(&mut index, &mut state), Recorded::Incomplete);
        assert!(!index.is_contiguous());
    }

    #[test]
    fn priming_with_the_state_of_another_height_is_a_gap() {
        let dir = TempDir::new("prime-mismatch");
        let mut state = genesis(&[1]);
        state.advance_height();
        let mut index = ValidatorSetIndex::open(&dir.0).expect("open");
        index.prime(&state);
        assert!(!index.is_contiguous());
    }

    #[test]
    fn a_state_that_does_not_match_the_header_root_is_a_gap_not_a_wrong_handoff() {
        let dir = TempDir::new("root-mismatch");
        let mut state = genesis(&[1, 2, 3]);
        let mut index = primed(&dir, &state);
        state.insert_validator(validator(4, ValidatorStatus::Active));
        state.advance_height();
        let outcome = index.record_block(1, &[1; 32], &[0xFF; 32], &state);
        assert_eq!(outcome, Recorded::Incomplete);
        assert!(index.handoff_heights().is_empty());
    }

    #[test]
    fn the_index_survives_a_reopen() {
        let dir = TempDir::new("reopen");
        let mut state = genesis(&[1, 2, 3]);
        let mut index = primed(&dir, &state);
        state.insert_validator(validator(4, ValidatorStatus::Active));
        assert_eq!(commit(&mut index, &mut state), Recorded::Handoff);
        assert_eq!(commit(&mut index, &mut state), Recorded::NoChange);
        let before = index.handoffs().expect("handoffs");
        drop(index);

        let mut reopened = ValidatorSetIndex::open(&dir.0).expect("reopen");
        assert!(reopened.is_contiguous());
        assert_eq!(reopened.last_height(), 2);
        assert_eq!(reopened.last_block_hash(), hex::encode([2u8; 32]));
        assert_eq!(reopened.handoffs().expect("handoffs"), before);
        // Not usable before it is told the state at its height.
        assert!(reopened.covers(2).is_err());
        reopened.prime(&state);
        assert_eq!(reopened.covers(2), Ok(()));
        state.insert_validator(validator(4, ValidatorStatus::Jailed));
        assert_eq!(commit(&mut reopened, &mut state), Recorded::Handoff);
        assert_eq!(reopened.handoff_heights(), vec![1, 3]);
    }

    #[test]
    fn a_handoff_above_the_recorded_height_is_dropped_at_open() {
        let dir = TempDir::new("stale-handoff");
        let mut state = genesis(&[1, 2, 3]);
        let mut index = primed(&dir, &state);
        assert_eq!(commit(&mut index, &mut state), Recorded::NoChange);
        // The handoff of block 2 reaches the disk, its metadata does not.
        state.insert_validator(validator(4, ValidatorStatus::Active));
        state.advance_height();
        let root = state.state_root();
        assert_eq!(
            index.record_block(2, &[2; 32], &root, &state),
            Recorded::Handoff
        );
        drop(index);

        let reopened = ValidatorSetIndex::open(&dir.0).expect("reopen");
        assert_eq!(reopened.last_height(), 1);
        assert!(reopened.handoff_heights().is_empty());
    }

    #[test]
    fn unreadable_metadata_starts_the_index_over() {
        let dir = TempDir::new("corrupt-meta");
        let mut state = genesis(&[1, 2, 3]);
        let mut index = primed(&dir, &state);
        state.insert_validator(validator(4, ValidatorStatus::Active));
        assert_eq!(commit(&mut index, &mut state), Recorded::Handoff);
        drop(index);
        fs::write(dir.0.join(INDEX_DIR).join(META_FILE), b"{ not json").expect("corrupt");
        fs::write(dir.0.join(INDEX_DIR).join(META_DURABLE_FILE), b"").expect("corrupt");

        let reopened = ValidatorSetIndex::open(&dir.0).expect("reopen");
        assert_eq!(reopened.last_height(), 0);
        assert!(reopened.is_contiguous());
        assert!(reopened.handoff_heights().is_empty());
    }

    #[test]
    fn the_durable_copy_is_used_when_the_live_metadata_is_unreadable() {
        let dir = TempDir::new("durable-copy");
        let mut state = genesis(&[1, 2, 3]);
        let mut index = primed(&dir, &state);
        state.insert_validator(validator(4, ValidatorStatus::Active));
        assert_eq!(commit(&mut index, &mut state), Recorded::Handoff);
        // Two blocks whose metadata is written without fsync.
        assert_eq!(commit(&mut index, &mut state), Recorded::NoChange);
        assert_eq!(commit(&mut index, &mut state), Recorded::NoChange);
        drop(index);
        fs::write(dir.0.join(INDEX_DIR).join(META_FILE), b"").expect("truncate");

        let reopened = ValidatorSetIndex::open(&dir.0).expect("reopen");
        assert!(reopened.is_contiguous());
        assert_eq!(reopened.last_height(), 1, "the height of the durable copy");
        assert_eq!(reopened.handoff_heights(), vec![1]);
    }

    #[test]
    fn a_chain_store_that_lost_its_last_blocks_is_followed_back() {
        let dir = TempDir::new("rewind");
        let mut state = genesis(&[1, 2, 3]);
        let mut index = primed(&dir, &state);
        assert_eq!(commit(&mut index, &mut state), Recorded::NoChange);
        assert_eq!(commit(&mut index, &mut state), Recorded::NoChange);
        let state_at_2 = state.clone();
        state.insert_validator(validator(4, ValidatorStatus::Active));
        assert_eq!(commit(&mut index, &mut state), Recorded::Handoff);
        assert_eq!(commit(&mut index, &mut state), Recorded::NoChange);

        // A block the index never indexed at that height: not followed.
        assert!(!index.rewind_to(2, &[0xEE; 32]).expect("rewind"));
        assert_eq!(index.last_height(), 4);
        // The block it did index: back to it, the later change dropped.
        assert!(index.rewind_to(2, &[2; 32]).expect("rewind"));
        assert_eq!(index.last_height(), 2);
        assert!(index.handoff_heights().is_empty());
        assert!(index.is_contiguous());
        assert!(!index.is_primed());

        // It goes on from there, and finds the change again.
        index.prime(&state_at_2);
        let mut state = state_at_2;
        state.insert_validator(validator(4, ValidatorStatus::Active));
        assert_eq!(commit(&mut index, &mut state), Recorded::Handoff);
        assert_eq!(index.handoff_heights(), vec![3]);

        // An empty chain store: the index starts over.
        assert!(index.rewind_to(0, &[0; 32]).expect("rewind"));
        assert_eq!(index.last_height(), 0);
        assert!(index.handoff_heights().is_empty());
    }

    #[test]
    fn only_the_latest_blocks_are_remembered_for_stepping_back() {
        let dir = TempDir::new("recent-window");
        let mut state = genesis(&[1]);
        let mut index = primed(&dir, &state);
        for _ in 0..(RECENT_BLOCKS as u64 + 8) {
            commit(&mut index, &mut state);
        }
        assert_eq!(index.meta.recent_blocks.len(), RECENT_BLOCKS);
        assert!(!index.rewind_to(3, &[3; 32]).expect("rewind"));
        let near = RECENT_BLOCKS as u64;
        assert!(index.rewind_to(near, &[near as u8; 32]).expect("rewind"));
    }

    #[test]
    fn reset_empties_an_incomplete_index() {
        let dir = TempDir::new("reset");
        let mut state = genesis(&[1, 2, 3]);
        let mut index = primed(&dir, &state);
        state.insert_validator(validator(4, ValidatorStatus::Active));
        assert_eq!(commit(&mut index, &mut state), Recorded::Handoff);
        index.mark_incomplete("test".to_string());
        index.reset().expect("reset");
        assert!(index.is_contiguous());
        assert_eq!(index.last_height(), 0);
        assert!(index.handoff_heights().is_empty());
        assert!(!index.is_primed());
    }
}
