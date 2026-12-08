// SPDX-License-Identifier: Apache-2.0
//! Verification of state witnesses.
//!
//! The state tree is a binary Merkle tree over leaves sorted by
//! `(category, sort_key)`. A layer with an odd number of nodes pairs its last
//! node with itself. A witness reveals the leaves at indices
//! `first_index ..= first_index + leaves.len() - 1` and the sibling hashes on
//! both edges of that range, bottom layer first.

use std::collections::VecDeque;

use crate::hashing::{state_branch, state_leaf};
use crate::types::StateWitness;

/// Why a witness was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WitnessError {
    #[error("witness is malformed: {0}")]
    Malformed(&'static str),
    #[error("witness folds to {computed}, the block's state root is {expected}")]
    RootMismatch { computed: String, expected: String },
    #[error("revealed leaves are not strictly increasing by (category, sort_key)")]
    NotStrictlyIncreasing,
    #[error("witness does not show the whole category: {0}")]
    Incomplete(&'static str),
}

fn node32(bytes: &[u8]) -> Result<[u8; 32], WitnessError> {
    <[u8; 32]>::try_from(bytes).map_err(|_| WitnessError::Malformed("sibling hash is not 32 bytes"))
}

/// Fold a witness up to the root it implies.
///
/// Algorithm: the layer starts as the tagged hashes of the revealed leaves,
/// at indices `lo ..= hi` of a layer `width` nodes wide. While `width > 1`:
/// if `lo` is odd, prepend the next `left` hash and decrement `lo`; if `hi`
/// is even, append a copy of the last node when `hi` is the last index of
/// the layer, otherwise the next `right` hash, and increment `hi`; hash the
/// pairs; halve `lo` and `hi`; `width = ceil(width / 2)`. All sibling hashes
/// must be used.
pub fn witness_root(witness: &StateWitness) -> Result<[u8; 32], WitnessError> {
    if witness.leaf_count == 0 {
        return Err(WitnessError::Malformed("leaf_count is zero"));
    }
    let revealed = u64::try_from(witness.leaves.len())
        .map_err(|_| WitnessError::Malformed("too many leaves"))?;
    if revealed == 0 {
        return Err(WitnessError::Malformed("no leaves revealed"));
    }
    let mut lo = witness.first_index;
    let mut hi = lo
        .checked_add(revealed - 1)
        .ok_or(WitnessError::Malformed("index overflow"))?;
    if hi >= witness.leaf_count {
        return Err(WitnessError::Malformed("range past leaf_count"));
    }
    let mut width = witness.leaf_count;
    let mut layer: VecDeque<[u8; 32]> = witness
        .leaves
        .iter()
        .map(|l| state_leaf(l.category, l.sort_key.as_slice(), l.leaf_hash.as_slice()))
        .collect();
    let mut left = witness.left.iter();
    let mut right = witness.right.iter();
    while width > 1 {
        if lo % 2 == 1 {
            let sibling = left
                .next()
                .ok_or(WitnessError::Malformed("missing left sibling"))?;
            layer.push_front(node32(sibling.as_slice())?);
            lo -= 1;
        }
        if hi % 2 == 0 {
            let sibling = if hi == width - 1 {
                *layer.back().ok_or(WitnessError::Malformed("empty layer"))?
            } else {
                let sibling = right
                    .next()
                    .ok_or(WitnessError::Malformed("missing right sibling"))?;
                node32(sibling.as_slice())?
            };
            layer.push_back(sibling);
            hi += 1;
        }
        let mut next = VecDeque::with_capacity(layer.len() / 2);
        let mut nodes = layer.into_iter();
        while let Some(l) = nodes.next() {
            let r = nodes
                .next()
                .ok_or(WitnessError::Malformed("unpaired node"))?;
            next.push_back(state_branch(&l, &r));
        }
        layer = next;
        lo /= 2;
        hi /= 2;
        width = width.div_ceil(2);
    }
    if left.next().is_some() || right.next().is_some() {
        return Err(WitnessError::Malformed("unused sibling hashes"));
    }
    match (layer.pop_front(), layer.is_empty()) {
        (Some(root), true) => Ok(root),
        _ => Err(WitnessError::Malformed("range does not fold to one node")),
    }
}

/// Check that a witness folds to `state_root`.
pub fn verify_witness(witness: &StateWitness, state_root: &[u8; 32]) -> Result<(), WitnessError> {
    let computed = witness_root(witness)?;
    if &computed != state_root {
        return Err(WitnessError::RootMismatch {
            computed: hex::encode(computed),
            expected: hex::encode(state_root),
        });
    }
    Ok(())
}

/// Check that a witness folds to `state_root` and reveals every leaf of
/// `category`.
///
/// On top of the fold:
///
/// * `(category, sort_key)` strictly increases across the revealed leaves.
///   Because an odd layer pairs its last node with itself, the tail of the
///   tree is also reachable at indices past the end; a strictly increasing
///   run cannot include such a copy, and cannot hide a real leaf behind a
///   false `leaf_count`.
/// * the first revealed leaf is of a lower category, or the range starts at
///   index 0;
/// * the last revealed leaf is of a higher category, or the range ends at
///   index `leaf_count - 1`.
pub fn verify_category_witness(
    witness: &StateWitness,
    category: u8,
    state_root: &[u8; 32],
) -> Result<(), WitnessError> {
    verify_witness(witness, state_root)?;
    let mut previous: Option<(u8, &[u8])> = None;
    for leaf in &witness.leaves {
        let key = (leaf.category, leaf.sort_key.as_slice());
        if previous.is_some_and(|p| p >= key) {
            return Err(WitnessError::NotStrictlyIncreasing);
        }
        previous = Some(key);
    }
    let (Some(first), Some(last)) = (witness.leaves.first(), witness.leaves.last()) else {
        return Err(WitnessError::Malformed("no leaves revealed"));
    };
    if first.category >= category && witness.first_index != 0 {
        return Err(WitnessError::Incomplete(
            "no leaf of a lower category before the range",
        ));
    }
    let last_index = witness
        .first_index
        .saturating_add(witness.leaves.len() as u64)
        .saturating_sub(1);
    if last.category <= category && last_index != witness.leaf_count - 1 {
        return Err(WitnessError::Incomplete(
            "no leaf of a higher category after the range",
        ));
    }
    Ok(())
}
