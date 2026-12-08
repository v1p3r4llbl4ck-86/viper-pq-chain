// SPDX-License-Identifier: Apache-2.0
//! The window of blocks an external anchor commits to, and the path from
//! one block of it to the anchored digest (`specs/evidence.md`, "External
//! anchors").
//!
//! A node anchors **windows** of consecutive blocks, not single blocks: one
//! digest per window is sent to the OpenTimestamps calendars and to the
//! time-stamping authorities. The digest is the root of a binary Merkle tree
//! over the block hashes of the window, bound to the network and to the
//! bounds of the window:
//!
//! ```text
//! leaf(h)     = SHA-256("VIPER-ANCHOR-LEAF-V1" || u64be(h) || block_hash(h))
//! node(l, r)  = SHA-256("VIPER-ANCHOR-NODE-V1" || l || r)
//! root        = fold of the leaves of heights a..=b, pairing from the left;
//!               the last node of a level with an odd count moves up unchanged
//! digest      = SHA-256("VIPER-ANCHOR-WINDOW-V1" || fork_digest || u64be(a) || u64be(b) || root)
//! ```
//!
//! SHA-256 all the way, on purpose. An OpenTimestamps proof continues the
//! digest with SHA-256 operations up to a Bitcoin block header, and an RFC
//! 3161 authority signs a SHA-2 imprint: the anchor is as strong as SHA-256
//! whatever is underneath, so a wider tree here would add a second hash
//! function to every verifier and no strength. What an anchor needs is
//! second-preimage resistance (the digest is computed by an honest node; a
//! forger must hit it), which SHA-256 keeps at 128 bits against Grover.
//!
//! The shape of the tree is fixed by the bounds, which the digest commits
//! to: a path is a plain list of sibling hashes, with no direction bits to
//! get wrong, and the same node can never be read at two positions (an odd
//! node is promoted, not paired with itself).

use sha2::{Digest, Sha256};

pub const ANCHOR_LEAF_DOMAIN: &[u8] = b"VIPER-ANCHOR-LEAF-V1";
pub const ANCHOR_NODE_DOMAIN: &[u8] = b"VIPER-ANCHOR-NODE-V1";
pub const ANCHOR_WINDOW_DOMAIN: &[u8] = b"VIPER-ANCHOR-WINDOW-V1";

/// Largest window a verifier accepts (blocks).
pub const MAX_WINDOW_BLOCKS: u64 = 1 << 20;

/// Leaf of the block at `height`.
pub fn leaf(height: u64, block_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(ANCHOR_LEAF_DOMAIN);
    h.update(height.to_be_bytes());
    h.update(block_hash);
    h.finalize().into()
}

/// Node above two children.
pub fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(ANCHOR_NODE_DOMAIN);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn level_up(level: &[[u8; 32]]) -> Vec<[u8; 32]> {
    level
        .chunks(2)
        .map(|pair| match pair {
            [left, right] => node(left, right),
            [odd] => *odd,
            _ => [0u8; 32],
        })
        .collect()
}

fn leaves(first_height: u64, block_hashes: &[[u8; 32]]) -> Vec<[u8; 32]> {
    block_hashes
        .iter()
        .zip(first_height..)
        .map(|(hash, height)| leaf(height, hash))
        .collect()
}

/// Root of the window that starts at `first_height` and holds these block
/// hashes, in height order. `None` for an empty window.
pub fn window_root(first_height: u64, block_hashes: &[[u8; 32]]) -> Option<[u8; 32]> {
    let mut level = leaves(first_height, block_hashes);
    while level.len() > 1 {
        level = level_up(&level);
    }
    level.first().copied()
}

/// The digest that is anchored: the root, bound to the network (its fork
/// digest) and to the bounds of the window.
pub fn window_digest(
    fork_digest: &[u8; 4],
    first_height: u64,
    last_height: u64,
    root: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(ANCHOR_WINDOW_DOMAIN);
    h.update(fork_digest);
    h.update(first_height.to_be_bytes());
    h.update(last_height.to_be_bytes());
    h.update(root);
    h.finalize().into()
}

/// Sibling hashes from the leaf of `height` up to the root, lowest first.
/// `None` when `height` is not in the window.
pub fn merkle_path(
    first_height: u64,
    block_hashes: &[[u8; 32]],
    height: u64,
) -> Option<Vec<[u8; 32]>> {
    let mut index = usize::try_from(height.checked_sub(first_height)?).ok()?;
    if index >= block_hashes.len() {
        return None;
    }
    let mut level = leaves(first_height, block_hashes);
    let mut path = Vec::new();
    while level.len() > 1 {
        // The sibling, unless this is the odd node at the end of the level.
        if let Some(sibling) = level.get(index ^ 1) {
            path.push(*sibling);
        }
        level = level_up(&level);
        index /= 2;
    }
    Some(path)
}

/// Number of sibling hashes on the path of position `index` in a window of
/// `count` blocks.
pub fn path_len(mut index: u64, mut count: u64) -> usize {
    let mut len = 0;
    while count > 1 {
        if index ^ 1 < count {
            len += 1;
        }
        index /= 2;
        count = count.div_ceil(2);
    }
    len
}

/// Fold the block hash at `height` with its path to the root of the window
/// `first_height..=last_height`. The bounds decide, level by level, whether
/// the sibling is on the left, on the right, or absent; the path must hold
/// exactly the hashes that shape asks for.
pub fn root_from_path(
    first_height: u64,
    last_height: u64,
    height: u64,
    block_hash: &[u8; 32],
    path: &[[u8; 32]],
) -> Result<[u8; 32], String> {
    if first_height == 0 || last_height < first_height {
        return Err(format!(
            "the window {first_height}..={last_height} is not a range of block heights"
        ));
    }
    let mut count = last_height - first_height + 1;
    if count > MAX_WINDOW_BLOCKS {
        return Err(format!(
            "a window of {count} blocks is larger than the {MAX_WINDOW_BLOCKS} accepted"
        ));
    }
    if height < first_height || height > last_height {
        return Err(format!(
            "block {height} is not in the window {first_height}..={last_height}"
        ));
    }
    let mut index = height - first_height;
    let expected = path_len(index, count);
    if path.len() != expected {
        return Err(format!(
            "the path has {} hashes, block {height} in the window {first_height}..={last_height} \
             needs {expected}",
            path.len()
        ));
    }
    let mut current = leaf(height, block_hash);
    let mut siblings = path.iter();
    while count > 1 {
        if index ^ 1 < count {
            let sibling = siblings
                .next()
                .ok_or_else(|| "the path is too short".to_string())?;
            current = if index & 1 == 1 {
                node(sibling, &current)
            } else {
                node(&current, sibling)
            };
        }
        index /= 2;
        count = count.div_ceil(2);
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    /// Block hash of the published test vector: SHA-256 of the ASCII text
    /// `viper-anchor-test-vector` followed by the height on 8 bytes.
    pub(crate) fn vector_block_hash(height: u64) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"viper-anchor-test-vector");
        h.update(height.to_be_bytes());
        h.finalize().into()
    }

    #[test]
    fn published_vector() {
        // specs/evidence.md: fork digest of viper-testnet-7, heights 601..=605.
        let hashes: Vec<[u8; 32]> = (601..=605).map(vector_block_hash).collect();
        let root = window_root(601, &hashes).unwrap();
        assert_eq!(
            hex::encode(root),
            "483e8685d9382e094cd32e82916a9a4b7ef8f67c663ac4f703bdd5e92cb0d8cd"
        );
        assert_eq!(
            hex::encode(window_digest(&[0x49, 0xa4, 0x3d, 0xb8], 601, 605, &root)),
            "5426113672155072cea667cb9177c10dc54e6d7ab185543408762a899fad2851"
        );
    }

    #[test]
    fn every_path_of_every_small_window_folds_to_the_root() {
        for count in 1..=33u64 {
            let first = 1000;
            let hashes: Vec<[u8; 32]> = (first..first + count).map(vector_block_hash).collect();
            let root = window_root(first, &hashes).unwrap();
            for height in first..first + count {
                let path = merkle_path(first, &hashes, height).unwrap();
                assert_eq!(path.len(), path_len(height - first, count));
                let folded = root_from_path(
                    first,
                    first + count - 1,
                    height,
                    &hashes[(height - first) as usize],
                    &path,
                )
                .unwrap();
                assert_eq!(folded, root, "count {count}, height {height}");
            }
            assert!(merkle_path(first, &hashes, first + count).is_none());
            assert!(merkle_path(first, &hashes, first - 1).is_none());
        }
        assert!(window_root(1, &[]).is_none());
    }

    #[test]
    fn a_single_block_window_is_its_leaf() {
        let hash = vector_block_hash(7);
        assert_eq!(window_root(7, &[hash]).unwrap(), leaf(7, &hash));
        assert_eq!(root_from_path(7, 7, 7, &hash, &[]).unwrap(), leaf(7, &hash));
    }

    #[test]
    fn anything_changed_gives_another_root_or_an_error() {
        let first = 601;
        let hashes: Vec<[u8; 32]> = (601..=605).map(vector_block_hash).collect();
        let root = window_root(first, &hashes).unwrap();
        let path = merkle_path(first, &hashes, 603).unwrap();
        let fold = |a, b, h, hash: &[u8; 32], p: &[[u8; 32]]| root_from_path(a, b, h, hash, p);
        assert_eq!(fold(601, 605, 603, &hashes[2], &path).unwrap(), root);
        // Another block hash, another height, another sibling.
        assert_ne!(fold(601, 605, 603, &hashes[3], &path).unwrap(), root);
        assert_ne!(fold(601, 605, 602, &hashes[2], &path).unwrap(), root);
        let mut bad = path.clone();
        bad[0][0] ^= 1;
        assert_ne!(fold(601, 605, 603, &hashes[2], &bad).unwrap(), root);
        // Shifted bounds change the leaf index or the shape.
        assert_ne!(fold(600, 604, 603, &hashes[2], &path).ok(), Some(root));
        // A path of the wrong length, a height outside, a window too large.
        assert!(fold(601, 605, 603, &hashes[2], &path[..1]).is_err());
        assert!(fold(601, 605, 606, &hashes[2], &path).is_err());
        assert!(fold(605, 601, 603, &hashes[2], &path).is_err());
        assert!(fold(0, 5, 3, &hashes[2], &path).is_err());
        assert!(fold(1, MAX_WINDOW_BLOCKS + 1, 3, &hashes[2], &path).is_err());
        // The digest binds the network and the bounds.
        let digest = window_digest(&[1, 2, 3, 4], 601, 605, &root);
        assert_ne!(digest, window_digest(&[1, 2, 3, 5], 601, 605, &root));
        assert_ne!(digest, window_digest(&[1, 2, 3, 4], 600, 605, &root));
        assert_ne!(digest, window_digest(&[1, 2, 3, 4], 601, 606, &root));
    }

    #[test]
    fn the_odd_node_is_promoted_not_duplicated() {
        // Five leaves: the fifth climbs two levels alone and meets the rest
        // at the top; its path is one hash.
        let hashes: Vec<[u8; 32]> = (1..=5).map(vector_block_hash).collect();
        let l: Vec<[u8; 32]> = (1..=5)
            .map(|h| leaf(h, &hashes[(h - 1) as usize]))
            .collect();
        let left = node(&node(&l[0], &l[1]), &node(&l[2], &l[3]));
        assert_eq!(window_root(1, &hashes).unwrap(), node(&left, &l[4]));
        assert_eq!(merkle_path(1, &hashes, 5).unwrap(), vec![left]);
    }
}
