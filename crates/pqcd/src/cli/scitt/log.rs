// SPDX-License-Identifier: BUSL-1.1
//! The append-only log of a transparency service on disk (ADR-099).
//!
//! ```text
//! <dir>/entries.bin           [u32 big-endian length][entry bytes] ...
//! <dir>/statements/<n>.cose   the statement as it was registered
//! <dir>/checkpoints.json      the roots attested on the chain
//! <dir>/checkpoints/<size>.evidence.json
//! ```
//!
//! An entry is written and flushed to disk before its receipt is given. A
//! record cut short by a crash is dropped at the next start.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use viper_export::merkle::{self, Hash};

/// The largest entry written or read.
pub(crate) const MAX_ENTRY: usize = 1024 * 1024;

/// A root of the log attested on the chain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Checkpoint {
    pub(crate) tree_size: u64,
    pub(crate) root: String,
    pub(crate) attestation_id: String,
    pub(crate) attested_at: u64,
}

pub(crate) struct Log {
    dir: PathBuf,
    file: File,
    leaves: Vec<Hash>,
    index_of: HashMap<Hash, u64>,
    checkpoints: Vec<Checkpoint>,
}

impl Log {
    /// Open the log in `dir`, creating it when absent.
    pub(crate) fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir.join("statements"))
            .with_context(|| format!("creating {}", dir.display()))?;
        std::fs::create_dir_all(dir.join("checkpoints"))?;
        let path = dir.join("entries.bin");
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(&path)
            .with_context(|| format!("opening {}", path.display()))?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;
        let mut leaves = Vec::new();
        let mut index_of = HashMap::new();
        let mut at = 0usize;
        while let Some(len_bytes) = data.get(at..at + 4) {
            let len = u32::from_be_bytes(len_bytes.try_into().unwrap_or_default()) as usize;
            let Some(entry) = data.get(at + 4..at + 4 + len) else {
                break;
            };
            if len > MAX_ENTRY {
                bail!("{}: an entry of {len} bytes at offset {at}", path.display());
            }
            let leaf = merkle::leaf_hash(entry);
            index_of.entry(leaf).or_insert(leaves.len() as u64);
            leaves.push(leaf);
            at += 4 + len;
        }
        if at < data.len() {
            tracing::warn!(
                target: "pqcd::scitt",
                bytes = data.len() - at,
                "the last record of the log was cut short: dropped"
            );
            file.set_len(at as u64)?;
            file.seek(SeekFrom::End(0))?;
        }
        let checkpoints_path = dir.join("checkpoints.json");
        let checkpoints = if checkpoints_path.is_file() {
            serde_json::from_slice(&std::fs::read(&checkpoints_path)?)
                .with_context(|| format!("reading {}", checkpoints_path.display()))?
        } else {
            Vec::new()
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            file,
            leaves,
            index_of,
            checkpoints,
        })
    }

    pub(crate) fn size(&self) -> u64 {
        self.leaves.len() as u64
    }

    pub(crate) fn index_of(&self, leaf: &Hash) -> Option<u64> {
        self.index_of.get(leaf).copied()
    }

    pub(crate) fn leaf(&self, index: u64) -> Option<Hash> {
        self.leaves.get(usize::try_from(index).ok()?).copied()
    }

    /// Append `entry` (and keep `statement`, the bytes as registered).
    /// The index, and whether it is new; an entry already in the log keeps
    /// its index.
    pub(crate) fn append(&mut self, entry: &[u8], statement: &[u8]) -> Result<(u64, bool)> {
        if entry.len() > MAX_ENTRY {
            bail!("an entry of {} bytes, more than {MAX_ENTRY}", entry.len());
        }
        let leaf = merkle::leaf_hash(entry);
        if let Some(index) = self.index_of(&leaf) {
            return Ok((index, false));
        }
        let index = self.size();
        std::fs::write(self.statement_path(index), statement)?;
        let mut record = Vec::with_capacity(entry.len() + 4);
        record.extend_from_slice(&(entry.len() as u32).to_be_bytes());
        record.extend_from_slice(entry);
        self.file.write_all(&record)?;
        self.file.sync_data()?;
        self.leaves.push(leaf);
        self.index_of.insert(leaf, index);
        Ok((index, true))
    }

    pub(crate) fn statement_path(&self, index: u64) -> PathBuf {
        self.dir.join("statements").join(format!("{index}.cose"))
    }

    /// The root of the first `size` leaves.
    pub(crate) fn root_at(&self, size: u64) -> Option<Hash> {
        let leaves = self.leaves.get(..usize::try_from(size).ok()?)?;
        Some(merkle::root(leaves))
    }

    /// The inclusion path of `index` in the tree of the first `size` leaves.
    pub(crate) fn path_at(&self, size: u64, index: u64) -> Option<Vec<Hash>> {
        let leaves = self.leaves.get(..usize::try_from(size).ok()?)?;
        merkle::inclusion_proof(leaves, index)
    }

    pub(crate) fn checkpoints(&self) -> &[Checkpoint] {
        &self.checkpoints
    }

    /// The newest checkpoint that holds leaf `index`.
    pub(crate) fn checkpoint_holding(&self, index: u64) -> Option<&Checkpoint> {
        self.checkpoints.iter().rev().find(|c| c.tree_size > index)
    }

    pub(crate) fn evidence_path(&self, tree_size: u64) -> PathBuf {
        self.dir
            .join("checkpoints")
            .join(format!("{tree_size}.evidence.json"))
    }

    /// Record a checkpoint (written to a temporary file, then renamed).
    pub(crate) fn add_checkpoint(&mut self, checkpoint: Checkpoint, evidence: &[u8]) -> Result<()> {
        std::fs::write(self.evidence_path(checkpoint.tree_size), evidence)?;
        let mut all = self.checkpoints.clone();
        all.push(checkpoint);
        let path = self.dir.join("checkpoints.json");
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&all)?)?;
        std::fs::rename(&tmp, &path)?;
        self.checkpoints = all;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn temp(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("pqcd-scitt-log-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn entries_survive_a_restart_and_a_cut_record_is_dropped() {
        let dir = temp("restart");
        {
            let mut log = Log::open(&dir).unwrap();
            assert_eq!(log.append(b"one", b"s1").unwrap(), (0, true));
            assert_eq!(log.append(b"two", b"s2").unwrap(), (1, true));
            assert_eq!(log.append(b"one", b"s1").unwrap(), (0, false));
        }
        // A crash in the middle of a record.
        let mut f = OpenOptions::new()
            .append(true)
            .open(dir.join("entries.bin"))
            .unwrap();
        f.write_all(&[0, 0, 0, 9, b'x']).unwrap();
        drop(f);
        let mut log = Log::open(&dir).unwrap();
        assert_eq!(log.size(), 2);
        assert_eq!(
            log.root_at(2).unwrap(),
            merkle::root(&[merkle::leaf_hash(b"one"), merkle::leaf_hash(b"two")])
        );
        assert_eq!(log.append(b"three", b"s3").unwrap(), (2, true));
        drop(log);
        let log = Log::open(&dir).unwrap();
        assert_eq!(log.size(), 3);
        assert_eq!(std::fs::read(log.statement_path(2)).unwrap(), b"s3");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn checkpoints_are_kept_and_the_newest_holding_an_entry_is_found() {
        let dir = temp("checkpoints");
        let mut log = Log::open(&dir).unwrap();
        for i in 0..5u8 {
            log.append(&[i], &[i]).unwrap();
        }
        let cp = |size| Checkpoint {
            tree_size: size,
            root: hex::encode(log.root_at(size).unwrap()),
            attestation_id: format!("{size:064x}"),
            attested_at: 1,
        };
        let (c2, c4) = (cp(2), cp(4));
        log.add_checkpoint(c2.clone(), b"{}").unwrap();
        log.add_checkpoint(c4.clone(), b"{}").unwrap();
        drop(log);
        let log = Log::open(&dir).unwrap();
        assert_eq!(log.checkpoints(), &[c2.clone(), c4.clone()]);
        assert_eq!(log.checkpoint_holding(1), Some(&c4));
        assert_eq!(log.checkpoint_holding(3), Some(&c4));
        assert_eq!(log.checkpoint_holding(4), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
