// SPDX-License-Identifier: Apache-2.0
//! The imprint: one fingerprint for any digital object (ADR-096,
//! `specs/imprint.md`, part 1).
//!
//! An object is a **blob** (a sequence of bytes, cut into chunks of 1 MiB) or
//! a **tree** (named entries, each a blob or a tree). Either reduces to 48
//! bytes of SHA3-384, and a part of it (one chunk of a blob, one entry of a
//! tree, a chunk of a file three folders down) is proved with a path of
//! siblings.
//!
//! Nothing here is a consensus rule. To the chain an imprint is a SHA3-384
//! fingerprint like any other; the attestation's `schema_id`
//! ([`ObjectKind::schema_id`]) says which kind of root it is.
//!
//! # Hashes
//!
//! - chunk leaf: `SHA3-384("VIPER-OBJ-CHUNK-V1" || chunk)`;
//! - entry leaf: `SHA3-384("VIPER-OBJ-ENTRY-V1" || kind || u16be(len(name)) || name || imprint)`;
//! - internal node: `SHA3-384("VIPER-OBJ-NODE-V1" || left || right)`;
//! - blob: `SHA3-384("VIPER-OBJ-BLOB-V1" || u64be(size) || merkle_root)`;
//! - tree: `SHA3-384("VIPER-OBJ-TREE-V1" || u64be(count) || merkle_root)`,
//!   where an empty tree uses `SHA3-384("VIPER-OBJ-EMPTY-V1")` as root.
//!
//! A level with an odd number of nodes carries its last node up unchanged, as
//! in the batch tree. The position of a leaf follows from its index and the
//! number of leaves, so a proof lists siblings without sides.

use pqc_crypto::hash::sha3_384;

/// Domain of a chunk leaf.
pub const CHUNK_DOMAIN: &[u8] = b"VIPER-OBJ-CHUNK-V1";
/// Domain of an entry leaf.
pub const ENTRY_DOMAIN: &[u8] = b"VIPER-OBJ-ENTRY-V1";
/// Domain of an internal node.
pub const NODE_DOMAIN: &[u8] = b"VIPER-OBJ-NODE-V1";
/// Domain of a blob imprint.
pub const BLOB_DOMAIN: &[u8] = b"VIPER-OBJ-BLOB-V1";
/// Domain of a tree imprint.
pub const TREE_DOMAIN: &[u8] = b"VIPER-OBJ-TREE-V1";
/// Preimage of the value that stands for the Merkle root of an empty tree.
pub const EMPTY_DOMAIN: &[u8] = b"VIPER-OBJ-EMPTY-V1";
/// Preimage of the `schema_id` of an attestation whose fingerprint is a blob imprint.
pub const BLOB_SCHEMA_TAG: &[u8] = b"VIPER-OBJECT-BLOB-SHA3-384-V1";
/// Preimage of the `schema_id` of an attestation whose fingerprint is a tree imprint.
pub const TREE_SCHEMA_TAG: &[u8] = b"VIPER-OBJECT-TREE-SHA3-384-V1";

/// Bytes in a chunk. The last chunk of a blob may be shorter.
pub const CHUNK_SIZE: usize = 1 << 20;
/// Longest name of an entry, in bytes.
pub const MAX_NAME_BYTES: usize = 255;
/// Most steps a proof may have: how deep an entry may sit, plus the chunk.
pub const MAX_PROOF_STEPS: usize = 64;
/// Most siblings one step may list.
pub const MAX_STEP_SIBLINGS: usize = 64;

/// A SHA3-384 digest: a node of a Merkle tree or an imprint.
pub type Imprint = [u8; 48];

/// What an imprint is the root of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObjectKind {
    Blob,
    Tree,
}

impl ObjectKind {
    /// The byte that stands for the kind inside an entry leaf.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Blob => 0x01,
            Self::Tree => 0x02,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Tree => "tree",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "blob" => Some(Self::Blob),
            "tree" => Some(Self::Tree),
            _ => None,
        }
    }

    /// The `schema_id` an attestation carries when its fingerprint is an
    /// imprint of this kind.
    pub fn schema_id(self) -> [u8; 32] {
        pqc_crypto::hash::shake256_32(match self {
            Self::Blob => BLOB_SCHEMA_TAG,
            Self::Tree => TREE_SCHEMA_TAG,
        })
    }

    /// The kind a `schema_id` declares, `None` when it is not an imprint's.
    pub fn from_schema_id(schema_id: &[u8; 32]) -> Option<Self> {
        [Self::Blob, Self::Tree]
            .into_iter()
            .find(|kind| &kind.schema_id() == schema_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImprintError {
    #[error("a name is 1 to {MAX_NAME_BYTES} bytes, got {0}")]
    NameLength(usize),
    #[error("name {0:?} is not allowed: no '/', no NUL, not '.' or '..'")]
    NameForbidden(String),
    #[error("two entries are named {0:?}")]
    DuplicateName(String),
    #[error("index {index} is outside a tree of {count} leaves")]
    IndexOutOfRange { index: u64, count: u64 },
    #[error("a leaf at index {index} of {count} needs {expected} siblings, got {got}")]
    SiblingCount {
        index: u64,
        count: u64,
        expected: usize,
        got: usize,
    },
    #[error("a proof has at most {MAX_PROOF_STEPS} steps, got {0}")]
    TooManySteps(usize),
    #[error("step {0} is about a tree but the object reached is a blob")]
    NotATree(usize),
    #[error("step {0} is about a chunk but the object reached is a tree")]
    NotABlob(usize),
    #[error("step {0} is a chunk step and is not the last")]
    ChunkNotLast(usize),
    #[error("step {0} does not lead to the imprint of the object above it")]
    StepMismatch(usize),
    #[error("the proof ends with a chunk step and no chunk was given")]
    ChunkMissing,
    #[error("chunk {index} of a blob of {size} bytes is {expected} bytes, got {got}")]
    ChunkLength {
        size: u64,
        index: u64,
        expected: u64,
        got: u64,
    },
}

fn node(left: &Imprint, right: &Imprint) -> Imprint {
    sha3_384(&[NODE_DOMAIN, left, right])
}

/// Root of the Merkle tree over `leaves`, `None` when there are none.
pub fn merkle_root(leaves: &[Imprint]) -> Option<Imprint> {
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = next_level(&level);
    }
    level.first().copied()
}

fn next_level(level: &[Imprint]) -> Vec<Imprint> {
    level
        .chunks(2)
        .map(|pair| match pair {
            [left, right] => node(left, right),
            [lone] => *lone,
            _ => unreachable!("chunks(2) yields one or two items"),
        })
        .collect()
}

/// Siblings of the leaf at `index`, from the leaf up. `None` when `index` is
/// out of range.
pub fn merkle_proof(leaves: &[Imprint], index: usize) -> Option<Vec<Imprint>> {
    if index >= leaves.len() {
        return None;
    }
    let mut siblings = Vec::new();
    let mut level = leaves.to_vec();
    let mut position = index;
    while level.len() > 1 {
        if let Some(sibling) = level.get(position ^ 1) {
            siblings.push(*sibling);
        }
        level = next_level(&level);
        position /= 2;
    }
    Some(siblings)
}

/// The root that `siblings` lead to from `leaf`, the leaf at `index` of a
/// tree of `count` leaves. The number of siblings must be exactly the one
/// that position needs.
pub fn merkle_root_from_proof(
    leaf: Imprint,
    index: u64,
    count: u64,
    siblings: &[Imprint],
) -> Result<Imprint, ImprintError> {
    if index >= count {
        return Err(ImprintError::IndexOutOfRange { index, count });
    }
    let mut running = leaf;
    let mut position = index;
    let mut width = count;
    let mut used = 0usize;
    let mut rest = siblings.iter();
    while width > 1 {
        let last_and_alone = position == width - 1 && width % 2 == 1;
        if !last_and_alone {
            used += 1;
            if let Some(sibling) = rest.next() {
                running = if position % 2 == 1 {
                    node(sibling, &running)
                } else {
                    node(&running, sibling)
                };
            }
        }
        position /= 2;
        width = width.div_ceil(2);
    }
    if used != siblings.len() {
        return Err(ImprintError::SiblingCount {
            index,
            count,
            expected: used,
            got: siblings.len(),
        });
    }
    Ok(running)
}

// ---------------------------------------------------------------- blob

/// Leaf of one chunk.
pub fn chunk_leaf(chunk: &[u8]) -> Imprint {
    sha3_384(&[CHUNK_DOMAIN, chunk])
}

/// Number of chunks of a blob of `size` bytes. An empty blob has one, empty.
pub const fn chunk_count(size: u64) -> u64 {
    if size == 0 {
        1
    } else {
        size.div_ceil(CHUNK_SIZE as u64)
    }
}

/// Length of chunk `index` of a blob of `size` bytes, `None` out of range.
pub const fn chunk_len(size: u64, index: u64) -> Option<u64> {
    let count = chunk_count(size);
    if index >= count {
        None
    } else if index + 1 < count {
        Some(CHUNK_SIZE as u64)
    } else {
        Some(size - index * CHUNK_SIZE as u64)
    }
}

/// Imprint of a blob of `size` bytes whose chunk leaves have `merkle_root`.
pub fn blob_imprint_from_root(size: u64, merkle_root: &Imprint) -> Imprint {
    sha3_384(&[BLOB_DOMAIN, &size.to_be_bytes(), merkle_root])
}

/// A blob read to the end: its size and the leaf of each chunk. 48 bytes per
/// MiB of content, so a 40 GB file keeps under 2 MB here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blob {
    size: u64,
    leaves: Vec<Imprint>,
}

impl Blob {
    /// The blob made of `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        let mut hasher = BlobHasher::new();
        hasher.update(bytes);
        hasher.finish()
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn chunks(&self) -> u64 {
        self.leaves.len() as u64
    }

    pub fn imprint(&self) -> Imprint {
        let root = merkle_root(&self.leaves).unwrap_or_else(|| chunk_leaf(&[]));
        blob_imprint_from_root(self.size, &root)
    }

    /// Siblings of chunk `index`, `None` out of range.
    pub fn chunk_proof(&self, index: u64) -> Option<Vec<Imprint>> {
        merkle_proof(&self.leaves, usize::try_from(index).ok()?)
    }
}

/// Reads a blob piece by piece, so a file never has to be in memory whole.
#[derive(Debug, Clone)]
pub struct BlobHasher {
    size: u64,
    pending: Vec<u8>,
    leaves: Vec<Imprint>,
}

impl Default for BlobHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl BlobHasher {
    pub fn new() -> Self {
        Self {
            size: 0,
            pending: Vec::new(),
            leaves: Vec::new(),
        }
    }

    pub fn update(&mut self, mut bytes: &[u8]) {
        self.size += bytes.len() as u64;
        while !bytes.is_empty() {
            let room = CHUNK_SIZE - self.pending.len();
            let (now, later) = bytes.split_at(room.min(bytes.len()));
            if self.pending.is_empty() && now.len() == CHUNK_SIZE {
                self.leaves.push(chunk_leaf(now));
            } else {
                self.pending.extend_from_slice(now);
                if self.pending.len() == CHUNK_SIZE {
                    self.leaves.push(chunk_leaf(&self.pending));
                    self.pending.clear();
                }
            }
            bytes = later;
        }
    }

    pub fn finish(mut self) -> Blob {
        if !self.pending.is_empty() || self.leaves.is_empty() {
            self.leaves.push(chunk_leaf(&self.pending));
        }
        Blob {
            size: self.size,
            leaves: self.leaves,
        }
    }
}

// ---------------------------------------------------------------- tree

/// One named object inside a tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub kind: ObjectKind,
    pub imprint: Imprint,
}

/// Checks a name against the rules of `specs/imprint.md`.
pub fn check_name(name: &str) -> Result<(), ImprintError> {
    if name.is_empty() || name.len() > MAX_NAME_BYTES {
        return Err(ImprintError::NameLength(name.len()));
    }
    if name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(ImprintError::NameForbidden(name.to_owned()));
    }
    Ok(())
}

/// Leaf of an entry. The name must have passed [`check_name`].
pub fn entry_leaf(
    name: &str,
    kind: ObjectKind,
    imprint: &Imprint,
) -> Result<Imprint, ImprintError> {
    check_name(name)?;
    let len = u16::try_from(name.len()).map_err(|_| ImprintError::NameLength(name.len()))?;
    Ok(sha3_384(&[
        ENTRY_DOMAIN,
        &[kind.as_u8()],
        &len.to_be_bytes(),
        name.as_bytes(),
        imprint,
    ]))
}

/// Imprint of a tree of `count` entries whose leaves have `merkle_root`.
/// For an empty tree pass [`empty_root`].
pub fn tree_imprint_from_root(count: u64, merkle_root: &Imprint) -> Imprint {
    sha3_384(&[TREE_DOMAIN, &count.to_be_bytes(), merkle_root])
}

/// What stands for the Merkle root of a tree with no entries.
pub fn empty_root() -> Imprint {
    sha3_384(&[EMPTY_DOMAIN])
}

/// A tree: its entries in the order of their names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    entries: Vec<Entry>,
    leaves: Vec<Imprint>,
}

impl Tree {
    /// Orders `entries` by name and refuses a bad or repeated name.
    pub fn new(mut entries: Vec<Entry>) -> Result<Self, ImprintError> {
        entries.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        if let Some(pair) = entries.windows(2).find(|pair| match pair {
            [a, b] => a.name == b.name,
            _ => false,
        }) {
            let name = pair.first().map(|e| e.name.clone()).unwrap_or_default();
            return Err(ImprintError::DuplicateName(name));
        }
        let leaves = entries
            .iter()
            .map(|e| entry_leaf(&e.name, e.kind, &e.imprint))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { entries, leaves })
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn imprint(&self) -> Imprint {
        let root = merkle_root(&self.leaves).unwrap_or_else(empty_root);
        tree_imprint_from_root(self.entries.len() as u64, &root)
    }

    /// Position of the entry called `name`.
    pub fn index_of(&self, name: &str) -> Option<usize> {
        self.entries
            .binary_search_by(|e| e.name.as_bytes().cmp(name.as_bytes()))
            .ok()
    }

    /// The step that proves the entry called `name` is in this tree.
    pub fn entry_step(&self, name: &str) -> Option<ProofStep> {
        let index = self.index_of(name)?;
        let entry = self.entries.get(index)?;
        Some(ProofStep::Tree {
            count: self.entries.len() as u64,
            index: index as u64,
            name: entry.name.clone(),
            kind: entry.kind,
            imprint: entry.imprint,
            siblings: merkle_proof(&self.leaves, index)?,
        })
    }
}

// ---------------------------------------------------------------- proof

/// One step of the proof of a part, from the root down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofStep {
    /// The tree reached so far has this entry.
    Tree {
        count: u64,
        index: u64,
        name: String,
        kind: ObjectKind,
        imprint: Imprint,
        siblings: Vec<Imprint>,
    },
    /// The blob reached so far, of `size` bytes, has the chunk the verifier
    /// was given at `index`. Always the last step.
    Chunk {
        size: u64,
        index: u64,
        siblings: Vec<Imprint>,
    },
}

/// Where a proof ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proved {
    /// The proof ends at an object with this kind and imprint. The caller
    /// holds that object (a file, a folder) and compares its imprint.
    Object { kind: ObjectKind, imprint: Imprint },
    /// The proof ends at the chunk the caller gave: those bytes are chunk
    /// `index` of the blob.
    Chunk { index: u64 },
}

/// Walks `steps` down from the object `root`. `chunk` is the content the
/// last step is about, when that step is a chunk step.
pub fn follow_proof(
    root_kind: ObjectKind,
    root: &Imprint,
    steps: &[ProofStep],
    chunk: Option<&[u8]>,
) -> Result<Proved, ImprintError> {
    if steps.len() > MAX_PROOF_STEPS {
        return Err(ImprintError::TooManySteps(steps.len()));
    }
    let mut kind = root_kind;
    let mut current = *root;
    for (position, step) in steps.iter().enumerate() {
        match step {
            ProofStep::Tree {
                count,
                index,
                name,
                kind: entry_kind,
                imprint,
                siblings,
            } => {
                if kind != ObjectKind::Tree {
                    return Err(ImprintError::NotATree(position));
                }
                let leaf = entry_leaf(name, *entry_kind, imprint)?;
                let root = merkle_root_from_proof(leaf, *index, *count, siblings)?;
                if tree_imprint_from_root(*count, &root) != current {
                    return Err(ImprintError::StepMismatch(position));
                }
                kind = *entry_kind;
                current = *imprint;
            }
            ProofStep::Chunk {
                size,
                index,
                siblings,
            } => {
                if kind != ObjectKind::Blob {
                    return Err(ImprintError::NotABlob(position));
                }
                if position + 1 != steps.len() {
                    return Err(ImprintError::ChunkNotLast(position));
                }
                let chunk = chunk.ok_or(ImprintError::ChunkMissing)?;
                let count = chunk_count(*size);
                let expected = chunk_len(*size, *index).ok_or(ImprintError::IndexOutOfRange {
                    index: *index,
                    count,
                })?;
                if chunk.len() as u64 != expected {
                    return Err(ImprintError::ChunkLength {
                        size: *size,
                        index: *index,
                        expected,
                        got: chunk.len() as u64,
                    });
                }
                let root = merkle_root_from_proof(chunk_leaf(chunk), *index, count, siblings)?;
                if blob_imprint_from_root(*size, &root) != current {
                    return Err(ImprintError::StepMismatch(position));
                }
                return Ok(Proved::Chunk { index: *index });
            }
        }
    }
    Ok(Proved::Object {
        kind,
        imprint: current,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Imprint> {
        (0..n).map(|i| chunk_leaf(&[i as u8])).collect()
    }

    #[test]
    fn every_leaf_of_every_small_tree_proves_and_only_at_its_place() {
        for n in 1..=33usize {
            let all = leaves(n);
            let root = merkle_root(&all).unwrap();
            for i in 0..n {
                let proof = merkle_proof(&all, i).unwrap();
                assert_eq!(
                    merkle_root_from_proof(all[i], i as u64, n as u64, &proof).unwrap(),
                    root,
                    "n={n} i={i}"
                );
                for j in (0..n).filter(|j| *j != i) {
                    let moved = merkle_root_from_proof(all[i], j as u64, n as u64, &proof);
                    assert_ne!(moved.ok(), Some(root), "n={n} i={i} read as {j}");
                }
            }
        }
    }

    #[test]
    fn a_proof_with_a_sibling_too_many_or_too_few_is_refused() {
        let all = leaves(5);
        let mut proof = merkle_proof(&all, 1).unwrap();
        proof.push([0u8; 48]);
        assert!(matches!(
            merkle_root_from_proof(all[1], 1, 5, &proof),
            Err(ImprintError::SiblingCount { .. })
        ));
        proof.truncate(1);
        assert!(matches!(
            merkle_root_from_proof(all[1], 1, 5, &proof),
            Err(ImprintError::SiblingCount { .. })
        ));
        assert!(matches!(
            merkle_root_from_proof(all[1], 5, 5, &[]),
            Err(ImprintError::IndexOutOfRange { .. })
        ));
    }

    #[test]
    fn a_blob_is_the_same_however_it_is_fed() {
        let bytes: Vec<u8> = (0..(2 * CHUNK_SIZE + 12_345))
            .map(|i| (i % 251) as u8)
            .collect();
        let whole = Blob::of(&bytes);
        assert_eq!(whole.chunks(), 3);
        assert_eq!(whole.size(), bytes.len() as u64);
        for piece in [1usize, 7, 4096, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1] {
            let mut hasher = BlobHasher::new();
            for part in bytes.chunks(piece.max(4096)) {
                hasher.update(part);
            }
            assert_eq!(hasher.finish(), whole, "piece {piece}");
        }
    }

    #[test]
    fn size_is_part_of_a_blob() {
        // Same single chunk leaf, different declared size: different imprint.
        let leaf = chunk_leaf(b"x");
        assert_ne!(
            blob_imprint_from_root(1, &leaf),
            blob_imprint_from_root(2, &leaf)
        );
        assert_eq!(Blob::of(b"").chunks(), 1);
        assert_ne!(Blob::of(b"").imprint(), Blob::of(b"\0").imprint());
        // A blob of exactly one chunk has one chunk, not an empty second one.
        assert_eq!(Blob::of(&vec![7u8; CHUNK_SIZE]).chunks(), 1);
        assert_eq!(chunk_len(CHUNK_SIZE as u64 + 1, 1), Some(1));
        assert_eq!(chunk_len(CHUNK_SIZE as u64, 1), None);
        assert_eq!(chunk_len(0, 0), Some(0));
    }

    fn sample_tree() -> (Tree, Blob, Tree) {
        let big: Vec<u8> = (0..(CHUNK_SIZE + 10)).map(|i| (i % 7) as u8).collect();
        let weights = Blob::of(&big);
        let inner = Tree::new(vec![Entry {
            name: "weights.bin".into(),
            kind: ObjectKind::Blob,
            imprint: weights.imprint(),
        }])
        .unwrap();
        let outer = Tree::new(vec![
            Entry {
                name: "model".into(),
                kind: ObjectKind::Tree,
                imprint: inner.imprint(),
            },
            Entry {
                name: "README.md".into(),
                kind: ObjectKind::Blob,
                imprint: Blob::of(b"hello").imprint(),
            },
            Entry {
                name: "empty".into(),
                kind: ObjectKind::Tree,
                imprint: Tree::new(vec![]).unwrap().imprint(),
            },
        ])
        .unwrap();
        (outer, weights, inner)
    }

    #[test]
    fn entries_are_ordered_by_name_bytes_and_names_are_checked() {
        let (outer, _, _) = sample_tree();
        let names: Vec<&str> = outer.entries().iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["README.md", "empty", "model"]);
        let entry = |name: &str| Entry {
            name: name.into(),
            kind: ObjectKind::Blob,
            imprint: [0; 48],
        };
        for bad in ["", ".", "..", "a/b", "a\0b"] {
            assert!(Tree::new(vec![entry(bad)]).is_err(), "{bad:?}");
        }
        assert!(Tree::new(vec![entry(&"n".repeat(256))]).is_err());
        assert!(Tree::new(vec![entry(&"n".repeat(255))]).is_ok());
        assert_eq!(
            Tree::new(vec![entry("a"), entry("a")]),
            Err(ImprintError::DuplicateName("a".into()))
        );
    }

    #[test]
    fn a_chunk_three_levels_down_is_proved_from_the_root() {
        let (outer, weights, inner) = sample_tree();
        let big: Vec<u8> = (0..(CHUNK_SIZE + 10)).map(|i| (i % 7) as u8).collect();
        let steps = vec![
            outer.entry_step("model").unwrap(),
            inner.entry_step("weights.bin").unwrap(),
            ProofStep::Chunk {
                size: weights.size(),
                index: 1,
                siblings: weights.chunk_proof(1).unwrap(),
            },
        ];
        let root = outer.imprint();
        assert_eq!(
            follow_proof(ObjectKind::Tree, &root, &steps, Some(&big[CHUNK_SIZE..])),
            Ok(Proved::Chunk { index: 1 })
        );
        // The other chunk, a changed chunk, a missing chunk.
        assert!(follow_proof(ObjectKind::Tree, &root, &steps, Some(&big[..CHUNK_SIZE])).is_err());
        let mut changed = big[CHUNK_SIZE..].to_vec();
        changed[0] ^= 1;
        assert_eq!(
            follow_proof(ObjectKind::Tree, &root, &steps, Some(&changed)),
            Err(ImprintError::StepMismatch(2))
        );
        assert_eq!(
            follow_proof(ObjectKind::Tree, &root, &steps, None),
            Err(ImprintError::ChunkMissing)
        );
        // Without the chunk step the proof ends at the file.
        assert_eq!(
            follow_proof(ObjectKind::Tree, &root, &steps[..2], None),
            Ok(Proved::Object {
                kind: ObjectKind::Blob,
                imprint: weights.imprint()
            })
        );
        // A root of the wrong kind, a renamed entry, a step out of place.
        assert_eq!(
            follow_proof(ObjectKind::Blob, &root, &steps, Some(&big[CHUNK_SIZE..])),
            Err(ImprintError::NotATree(0))
        );
        let mut renamed = steps.clone();
        if let ProofStep::Tree { name, .. } = &mut renamed[0] {
            *name = "modem".into();
        }
        assert_eq!(
            follow_proof(ObjectKind::Tree, &root, &renamed, Some(&big[CHUNK_SIZE..])),
            Err(ImprintError::StepMismatch(0))
        );
        let swapped = vec![steps[2].clone(), steps[0].clone()];
        assert!(follow_proof(ObjectKind::Tree, &root, &swapped, Some(&big)).is_err());
    }

    #[test]
    fn a_sub_tree_has_the_imprint_it_has_alone() {
        let (outer, _, inner) = sample_tree();
        let step = outer.entry_step("model").unwrap();
        let ProofStep::Tree { imprint, kind, .. } = step else {
            panic!("tree step");
        };
        assert_eq!(kind, ObjectKind::Tree);
        assert_eq!(imprint, inner.imprint());
    }

    #[test]
    fn schema_ids_differ_from_each_other_and_from_the_batch() {
        let blob = ObjectKind::Blob.schema_id();
        let tree = ObjectKind::Tree.schema_id();
        assert_ne!(blob, tree);
        assert_ne!(blob, crate::batch::batch_schema_id());
        assert_ne!(tree, crate::batch::batch_schema_id());
        assert_eq!(ObjectKind::from_schema_id(&blob), Some(ObjectKind::Blob));
        assert_eq!(ObjectKind::from_schema_id(&tree), Some(ObjectKind::Tree));
        assert_eq!(ObjectKind::from_schema_id(&[0; 32]), None);
    }

    /// Values computed with an independent implementation (Python `hashlib`),
    /// `specs/imprint.md` "Test vectors".
    #[test]
    fn test_vectors() {
        assert_eq!(hex::encode(Blob::of(b"").imprint()), VECTOR_EMPTY_BLOB);
        assert_eq!(hex::encode(Blob::of(b"abc").imprint()), VECTOR_ABC_BLOB);
        let three: Vec<u8> = (0..(2 * CHUNK_SIZE + 1)).map(|i| (i % 256) as u8).collect();
        assert_eq!(hex::encode(Blob::of(&three).imprint()), VECTOR_THREE_CHUNKS);
        assert_eq!(
            hex::encode(Tree::new(vec![]).unwrap().imprint()),
            VECTOR_EMPTY_TREE
        );
        let tree = Tree::new(vec![
            Entry {
                name: "b".into(),
                kind: ObjectKind::Blob,
                imprint: Blob::of(b"abc").imprint(),
            },
            Entry {
                name: "a".into(),
                kind: ObjectKind::Tree,
                imprint: Tree::new(vec![]).unwrap().imprint(),
            },
            Entry {
                name: "c".into(),
                kind: ObjectKind::Blob,
                imprint: Blob::of(b"").imprint(),
            },
        ])
        .unwrap();
        assert_eq!(hex::encode(tree.imprint()), VECTOR_TREE);
        assert_eq!(
            hex::encode(ObjectKind::Blob.schema_id()),
            VECTOR_BLOB_SCHEMA
        );
        assert_eq!(
            hex::encode(ObjectKind::Tree.schema_id()),
            VECTOR_TREE_SCHEMA
        );
    }

    const VECTOR_EMPTY_BLOB: &str = "4184f79fc4972b563078b1cc415a7432b947d796322167fb2a211143f89acacd709d752d2934c0ea2670c368728ea4cf";
    const VECTOR_ABC_BLOB: &str = "bf54550b3f604d18ebffcc610bb5d224d3706fa39cb378e5d65a051f761e7bc1e71974554cd411819462ce2224953d34";
    const VECTOR_THREE_CHUNKS: &str = "35f37b45da1d2f2172b3ee6ffc7b9a10e998ad7b6d12074b40ab814d6bc2b0a2e905a412c0c7b46d282b3af5dfb63457";
    const VECTOR_EMPTY_TREE: &str = "609b8dc0d565960fa81dd9e246ed2f994594cdaf54dbf7e6e016220dd62e856bc6c70eed4d4ac41b9865a2d3c3b2e643";
    const VECTOR_TREE: &str = "5981042743c2097f8f637621ac93ff6af1f89c1d201f7963a2bf8578858add86efaf0b956b5b90221ccf30f1bb925186";
    const VECTOR_BLOB_SCHEMA: &str =
        "8266bf66a5d5dd4b99bb9c817a4c21711273f848cc3e19c6cfd90d79e7632ee4";
    const VECTOR_TREE_SCHEMA: &str =
        "67225c710c66da06f5e85ec4d67d0e93f00067e485295511eff695ae2fc50357";
}
