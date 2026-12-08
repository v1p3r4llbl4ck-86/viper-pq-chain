// SPDX-License-Identifier: BUSL-1.1
//! Witnesses against the state Merkle tree (`StateStore::state_root`).
//!
//! One format covers both uses: a *contiguous range witness*. It reveals the
//! leaves at indices `first_index ..= first_index + leaves.len() - 1` and the
//! sibling hashes needed to fold them up to the root. A single-leaf Merkle
//! path is a range of one.
//!
//! A range witness can also prove that a whole category is revealed
//! (*category completeness*): the range holds every leaf of the category plus
//! one neighbour on each side, and because the tree is sorted by
//! `(category, sort_key)` the neighbours show nothing of that category sits
//! outside the range. See [`verify_state_category_witness`].
//!
//! The leaf list comes from `StateStore::for_each_state_leaf`, the same
//! enumerator `state_root()` folds, so a witness cannot drift from the root.

use super::*;

/// One revealed leaf of the state Merkle tree.
///
/// The tree leaf is `tagged_hash(STATE_LEAF_DOMAIN, category || sort_key ||
/// leaf_hash)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateLeaf {
    /// Category discriminant ([`StateCategory`] as `u8`).
    pub category: u8,
    /// Sort key inside the category (e.g. the 32-byte address of an account).
    pub sort_key: Vec<u8>,
    /// Category leaf payload: the 32-byte category leaf hash, or the 8-byte
    /// big-endian height for the block-height leaf.
    pub leaf_hash: Vec<u8>,
}

/// Contiguous range witness against a state root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateRangeWitness {
    /// Number of leaves in the whole tree.
    pub leaf_count: u64,
    /// Index of the first revealed leaf.
    pub first_index: u64,
    /// Revealed leaves, in tree order.
    pub leaves: Vec<StateLeaf>,
    /// Sibling hashes on the left edge of the range, bottom layer first.
    pub left: Vec<[u8; 32]>,
    /// Sibling hashes on the right edge of the range, bottom layer first.
    pub right: Vec<[u8; 32]>,
}

/// Why a state witness was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StateWitnessError {
    #[error("witness is malformed: {0}")]
    Malformed(&'static str),
    #[error("witness does not fold to the expected state root")]
    RootMismatch,
    #[error("revealed leaves are not strictly increasing by (category, sort_key)")]
    NotStrictlyIncreasing,
    #[error("witness does not prove that the category is complete: {0}")]
    Incomplete(&'static str),
}

fn leaf_node(leaf: &StateLeaf) -> [u8; 32] {
    let mut payload = Vec::with_capacity(1 + leaf.sort_key.len() + leaf.leaf_hash.len());
    payload.push(leaf.category);
    payload.extend_from_slice(&leaf.sort_key);
    payload.extend_from_slice(&leaf.leaf_hash);
    tagged_hash(STATE_LEAF_DOMAIN, &payload)
}

fn branch_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    tagged_hash(STATE_BRANCH_DOMAIN, &buf)
}

/// Build the range witness for leaves `first ..= last` of `leaves`.
///
/// Panics if the range is empty or out of bounds (callers pass indices they
/// computed from the same list).
pub(super) fn build_range_witness(
    leaves: &[StateLeaf],
    first: usize,
    last: usize,
) -> StateRangeWitness {
    assert!(first <= last && last < leaves.len(), "range out of bounds");
    let mut layer: Vec<[u8; 32]> = leaves.iter().map(leaf_node).collect();
    let (mut lo, mut hi) = (first, last);
    let mut left = Vec::new();
    let mut right = Vec::new();
    while layer.len() > 1 {
        if lo % 2 == 1 {
            left.push(layer[lo - 1]);
        }
        // An even `hi` on the last node of an odd layer is paired with
        // itself by the tree; the verifier does the same, no hash is sent.
        if hi % 2 == 0 && hi + 1 < layer.len() {
            right.push(layer[hi + 1]);
        }
        layer = layer
            .chunks(2)
            .map(|pair| branch_node(&pair[0], pair.get(1).unwrap_or(&pair[0])))
            .collect();
        lo /= 2;
        hi /= 2;
    }
    StateRangeWitness {
        leaf_count: leaves.len() as u64,
        first_index: first as u64,
        leaves: leaves[first..=last].to_vec(),
        left,
        right,
    }
}

/// Check that `witness` folds to `state_root`.
///
/// Proves that every revealed leaf is in the tree at the stated position.
/// It does not by itself prove that nothing else is in the tree: use
/// [`verify_state_category_witness`] for that.
pub fn verify_state_range_witness(
    witness: &StateRangeWitness,
    state_root: &[u8; 32],
) -> Result<(), StateWitnessError> {
    if witness.leaf_count == 0 {
        return Err(StateWitnessError::Malformed("leaf_count is zero"));
    }
    if witness.leaves.is_empty() {
        return Err(StateWitnessError::Malformed("no leaves revealed"));
    }
    let mut lo = witness.first_index;
    let mut hi = lo
        .checked_add(witness.leaves.len() as u64 - 1)
        .ok_or(StateWitnessError::Malformed("index overflow"))?;
    if hi >= witness.leaf_count {
        return Err(StateWitnessError::Malformed("range past leaf_count"));
    }
    let mut width = witness.leaf_count;
    let mut layer: std::collections::VecDeque<[u8; 32]> =
        witness.leaves.iter().map(leaf_node).collect();
    let mut left = witness.left.iter();
    let mut right = witness.right.iter();
    while width > 1 {
        if lo % 2 == 1 {
            let sibling = left
                .next()
                .ok_or(StateWitnessError::Malformed("missing left sibling"))?;
            layer.push_front(*sibling);
            lo -= 1;
        }
        if hi % 2 == 0 {
            let sibling = if hi == width - 1 {
                // Last node of an odd layer: paired with itself.
                *layer.back().expect("layer is never empty")
            } else {
                *right
                    .next()
                    .ok_or(StateWitnessError::Malformed("missing right sibling"))?
            };
            layer.push_back(sibling);
            hi += 1;
        }
        let nodes = layer.make_contiguous();
        let next: std::collections::VecDeque<[u8; 32]> = nodes
            .chunks(2)
            .map(|pair| branch_node(&pair[0], &pair[1]))
            .collect();
        layer = next;
        lo /= 2;
        hi /= 2;
        width = width.div_ceil(2);
    }
    if left.next().is_some() || right.next().is_some() {
        return Err(StateWitnessError::Malformed("unused sibling hashes"));
    }
    if layer.len() != 1 || &layer[0] != state_root {
        return Err(StateWitnessError::RootMismatch);
    }
    Ok(())
}

/// Check that `witness` folds to `state_root` AND reveals every leaf of
/// `category`.
///
/// Rules, on top of [`verify_state_range_witness`]:
///
/// * `(category, sort_key)` strictly increases across the revealed leaves.
///   The tree pairs the last node of an odd layer with itself, so a prover
///   could otherwise present a copy of the tail as extra leaves (the
///   CVE-2012-2459 shape) or lie about `leaf_count`; a strictly increasing
///   run cannot cross such a copy.
/// * Left edge: the first revealed leaf has a category below `category`, or
///   the range starts at index 0.
/// * Right edge: the last revealed leaf has a category above `category`, or
///   the range ends at index `leaf_count - 1`.
///
/// On success the leaves of `category` inside the witness are the complete
/// category; there may be none.
pub fn verify_state_category_witness(
    witness: &StateRangeWitness,
    category: u8,
    state_root: &[u8; 32],
) -> Result<(), StateWitnessError> {
    verify_state_range_witness(witness, state_root)?;
    let key = |l: &StateLeaf| (l.category, l.sort_key.clone());
    if witness.leaves.windows(2).any(|w| key(&w[0]) >= key(&w[1])) {
        return Err(StateWitnessError::NotStrictlyIncreasing);
    }
    let first = witness.leaves.first().expect("checked non-empty");
    let last = witness.leaves.last().expect("checked non-empty");
    if first.category >= category && witness.first_index != 0 {
        return Err(StateWitnessError::Incomplete(
            "no leaf of a lower category before the range",
        ));
    }
    let last_index = witness.first_index + witness.leaves.len() as u64 - 1;
    if last.category <= category && last_index != witness.leaf_count - 1 {
        return Err(StateWitnessError::Incomplete(
            "no leaf of a higher category after the range",
        ));
    }
    Ok(())
}

impl StateStore {
    /// Every leaf of the state Merkle tree, in tree order.
    fn state_leaves(&self) -> Vec<StateLeaf> {
        let mut leaves = Vec::new();
        self.for_each_state_leaf(|category, sort_key, leaf_hash| {
            leaves.push(StateLeaf {
                category: category as u8,
                sort_key: sort_key.to_vec(),
                leaf_hash: leaf_hash.to_vec(),
            });
        });
        leaves
    }

    /// Witness for the single leaf `(category, sort_key)` against the
    /// current [`Self::state_root`], or `None` if there is no such leaf.
    ///
    /// Cost: one full pass over the state, like `state_root()`.
    pub fn state_leaf_witness(
        &self,
        category: StateCategory,
        sort_key: &[u8],
    ) -> Option<StateRangeWitness> {
        let leaves = self.state_leaves();
        let index = leaves
            .iter()
            .position(|l| l.category == category as u8 && l.sort_key == sort_key)?;
        Some(build_range_witness(&leaves, index, index))
    }

    /// Witness revealing every leaf of `category` against the current
    /// [`Self::state_root`], with one neighbour leaf on each side (where one
    /// exists) so that [`verify_state_category_witness`] can tell the
    /// category is complete. Works for an empty category too.
    ///
    /// Cost: one full pass over the state, like `state_root()`.
    pub fn state_category_witness(&self, category: StateCategory) -> StateRangeWitness {
        let leaves = self.state_leaves();
        let (first, last) = category_range(&leaves, category as u8);
        build_range_witness(&leaves, first, last)
    }
}

/// Index range covering every leaf of `category` plus one neighbour on each
/// side where it exists. `leaves` must be non-empty and sorted.
pub(super) fn category_range(leaves: &[StateLeaf], category: u8) -> (usize, usize) {
    // `start` = first leaf with category >= C, `end` = first with category > C.
    let start = leaves.partition_point(|l| l.category < category);
    let end = leaves.partition_point(|l| l.category <= category);
    let first = start.saturating_sub(1);
    let last = end.min(leaves.len() - 1);
    (first, last)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `n` synthetic leaves spread over three categories so that every
    /// category boundary case shows up as `n` grows.
    fn synthetic(n: usize) -> Vec<StateLeaf> {
        (0..n)
            .map(|i| StateLeaf {
                category: match i * 3 / n.max(1) {
                    0 => 0x01,
                    1 => 0x07,
                    _ => 0x0A,
                },
                sort_key: vec![i as u8; 4],
                leaf_hash: vec![0xA0 ^ i as u8; 32],
            })
            .collect()
    }

    fn root_of(leaves: &[StateLeaf]) -> [u8; 32] {
        let nodes: Vec<[u8; 32]> = leaves.iter().map(leaf_node).collect();
        binary_merkle_root(&nodes, STATE_BRANCH_DOMAIN)
    }

    #[test]
    fn every_range_of_every_size_verifies() {
        for n in 1..=9usize {
            let leaves = synthetic(n);
            let root = root_of(&leaves);
            for first in 0..n {
                for last in first..n {
                    let w = build_range_witness(&leaves, first, last);
                    assert_eq!(w.leaf_count, n as u64);
                    assert_eq!(
                        verify_state_range_witness(&w, &root),
                        Ok(()),
                        "n={n} range {first}..={last}"
                    );
                }
            }
        }
    }

    #[test]
    fn single_leaf_tree_has_no_siblings() {
        let leaves = synthetic(1);
        let w = build_range_witness(&leaves, 0, 0);
        assert!(w.left.is_empty() && w.right.is_empty());
        assert_eq!(
            verify_state_range_witness(&w, &leaf_node(&leaves[0])),
            Ok(())
        );
    }

    #[test]
    fn tampering_is_rejected() {
        for n in 2..=9usize {
            let leaves = synthetic(n);
            let root = root_of(&leaves);
            for index in 0..n {
                let good = build_range_witness(&leaves, index, index);

                let mut w = good.clone();
                w.leaves[0].leaf_hash[0] ^= 1;
                assert_eq!(
                    verify_state_range_witness(&w, &root),
                    Err(StateWitnessError::RootMismatch)
                );

                let mut w = good.clone();
                w.leaves[0].sort_key[0] ^= 1;
                assert_eq!(
                    verify_state_range_witness(&w, &root),
                    Err(StateWitnessError::RootMismatch)
                );

                let mut w = good.clone();
                w.leaves[0].category ^= 1;
                assert_eq!(
                    verify_state_range_witness(&w, &root),
                    Err(StateWitnessError::RootMismatch)
                );

                let mut w = good.clone();
                if let Some(h) = w.left.first_mut().or(w.right.first_mut()) {
                    h[31] ^= 1;
                    assert_eq!(
                        verify_state_range_witness(&w, &root),
                        Err(StateWitnessError::RootMismatch)
                    );
                }

                // A different index or a different leaf count never verifies.
                for other in 0..n {
                    if other == index {
                        continue;
                    }
                    let mut w = good.clone();
                    w.first_index = other as u64;
                    assert!(
                        verify_state_range_witness(&w, &root).is_err(),
                        "n={n} index {index} moved to {other}"
                    );
                }
                for count in [n - 1, n + 1, 2 * n] {
                    let mut w = good.clone();
                    w.leaf_count = count as u64;
                    let moved = verify_state_range_witness(&w, &root);
                    // A larger count can only pass where it leaves the path
                    // shape unchanged; the leaf is in the tree either way.
                    // A smaller count must fail whenever it changes a pairing.
                    if count < n && index == n - 1 {
                        assert!(moved.is_err(), "n={n} count {count}");
                    }
                }

                let mut w = good.clone();
                w.left.push([0u8; 32]);
                assert!(verify_state_range_witness(&w, &root).is_err());
                let mut w = good.clone();
                w.right.push([0u8; 32]);
                assert!(verify_state_range_witness(&w, &root).is_err());
            }
        }
    }

    #[test]
    fn malformed_witnesses_are_rejected() {
        let leaves = synthetic(4);
        let root = root_of(&leaves);
        let good = build_range_witness(&leaves, 1, 2);

        let mut w = good.clone();
        w.leaf_count = 0;
        assert!(matches!(
            verify_state_range_witness(&w, &root),
            Err(StateWitnessError::Malformed(_))
        ));
        let mut w = good.clone();
        w.leaves.clear();
        assert!(matches!(
            verify_state_range_witness(&w, &root),
            Err(StateWitnessError::Malformed(_))
        ));
        let mut w = good.clone();
        w.first_index = 3;
        assert!(matches!(
            verify_state_range_witness(&w, &root),
            Err(StateWitnessError::Malformed(_))
        ));
        let mut w = good.clone();
        w.first_index = u64::MAX;
        assert!(matches!(
            verify_state_range_witness(&w, &root),
            Err(StateWitnessError::Malformed(_))
        ));
        let mut w = good;
        w.left.clear();
        assert!(verify_state_range_witness(&w, &root).is_err());
    }

    #[test]
    fn category_witness_of_every_size_is_complete() {
        for n in 1..=9usize {
            let leaves = synthetic(n);
            let root = root_of(&leaves);
            for category in [0x00u8, 0x01, 0x05, 0x07, 0x09, 0x0A, 0x11] {
                let (first, last) = category_range(&leaves, category);
                let w = build_range_witness(&leaves, first, last);
                assert_eq!(
                    verify_state_category_witness(&w, category, &root),
                    Ok(()),
                    "n={n} category {category:#x}"
                );
                let revealed = w.leaves.iter().filter(|l| l.category == category).count();
                let actual = leaves.iter().filter(|l| l.category == category).count();
                assert_eq!(revealed, actual, "n={n} category {category:#x}");
            }
        }
    }

    #[test]
    fn category_witness_missing_a_member_is_rejected() {
        for n in 4..=9usize {
            let leaves = synthetic(n);
            let root = root_of(&leaves);
            let members: Vec<usize> = (0..n).filter(|i| leaves[*i].category == 0x07).collect();
            let (first, last) = category_range(&leaves, 0x07);
            // Drop the left neighbour, the right neighbour, or a member at
            // either end: the range still folds to the root, but it no
            // longer proves completeness.
            for (f, l) in [(first + 1, last), (first, last - 1)] {
                if f > l {
                    continue;
                }
                let w = build_range_witness(&leaves, f, l);
                assert_eq!(verify_state_range_witness(&w, &root), Ok(()));
                assert!(
                    matches!(
                        verify_state_category_witness(&w, 0x07, &root),
                        Err(StateWitnessError::Incomplete(_))
                    ),
                    "n={n} members {members:?} range {f}..={l}"
                );
            }
        }
    }

    /// With an odd layer the tree hashes the last node with itself, so the
    /// tail of the tree also sits at "virtual" indices past the end. A
    /// prover must not be able to use those copies.
    #[test]
    fn duplicated_tail_is_rejected() {
        // Three leaves: root = H(H(a,b), H(c,c)). Claim four leaves a,b,c,c.
        let leaves = synthetic(3);
        let root = root_of(&leaves);
        let forged = StateRangeWitness {
            leaf_count: 4,
            first_index: 0,
            leaves: vec![
                leaves[0].clone(),
                leaves[1].clone(),
                leaves[2].clone(),
                leaves[2].clone(),
            ],
            left: vec![],
            right: vec![],
        };
        // The fold itself goes through: this is the known weakness.
        assert_eq!(verify_state_range_witness(&forged, &root), Ok(()));
        assert_eq!(
            verify_state_category_witness(&forged, leaves[2].category, &root),
            Err(StateWitnessError::NotStrictlyIncreasing)
        );

        // Six leaves: the last pair is copied at virtual indices 6 and 7.
        // Presenting leaf 5 followed by the copy of leaf 4 runs backwards.
        let leaves = synthetic(6);
        let root = root_of(&leaves);
        let nodes: Vec<[u8; 32]> = leaves.iter().map(leaf_node).collect();
        let forged = StateRangeWitness {
            leaf_count: 8,
            first_index: 5,
            leaves: vec![leaves[5].clone(), leaves[4].clone()],
            left: vec![
                nodes[4],
                branch_node(
                    &branch_node(&nodes[0], &nodes[1]),
                    &branch_node(&nodes[2], &nodes[3]),
                ),
            ],
            right: vec![nodes[5]],
        };
        assert_eq!(verify_state_range_witness(&forged, &root), Ok(()));
        assert_eq!(
            verify_state_category_witness(&forged, leaves[5].category, &root),
            Err(StateWitnessError::NotStrictlyIncreasing)
        );
    }

    #[test]
    fn understated_leaf_count_cannot_hide_the_tail() {
        // Hide the last validator-like leaf by claiming the tree is shorter.
        for n in 2..=9usize {
            let leaves = synthetic(n);
            let root = root_of(&leaves);
            for claimed in 1..n {
                let honest = build_range_witness(&leaves, 0, claimed - 1);
                let mut w = honest.clone();
                w.leaf_count = claimed as u64;
                // Keep only as many right siblings as the shorter tree needs.
                let shorter = build_range_witness(&leaves[..claimed], 0, claimed - 1);
                w.right.truncate(shorter.right.len());
                assert!(
                    verify_state_range_witness(&w, &root).is_err(),
                    "n={n} claimed {claimed}"
                );
            }
        }
    }

    // ── Against a real StateStore ───────────────────────────────────────────

    use crate::store::tests::state_root_pin_tests::populated_store;

    #[test]
    fn enumerated_leaves_are_strictly_increasing_and_fold_to_state_root() {
        for store in [StateStore::new(), populated_store()] {
            let leaves = store.state_leaves();
            assert!(leaves
                .windows(2)
                .all(|w| (w[0].category, &w[0].sort_key) < (w[1].category, &w[1].sort_key)));
            assert_eq!(root_of(&leaves), store.state_root());
        }
    }

    #[test]
    fn every_leaf_of_a_store_has_a_witness() {
        let store = populated_store();
        let root = store.state_root();
        let leaves = store.state_leaves();
        for (index, leaf) in leaves.iter().enumerate() {
            let w = build_range_witness(&leaves, index, index);
            assert_eq!(w.leaves, vec![leaf.clone()]);
            assert_eq!(verify_state_range_witness(&w, &root), Ok(()));
        }
    }

    #[test]
    fn account_and_attestation_leaf_witnesses() {
        let store = populated_store();
        let root = store.state_root();

        let w = store
            .state_leaf_witness(StateCategory::Account, &[0x22; 32])
            .expect("account exists");
        assert_eq!(verify_state_range_witness(&w, &root), Ok(()));
        let account = store.get_account(&Address([0x22; 32])).expect("account");
        assert_eq!(w.leaves[0].leaf_hash, compute_account_leaf_hash(account));

        let w = store
            .state_leaf_witness(StateCategory::Attestation, &[0x41; 32])
            .expect("attestation exists");
        assert_eq!(verify_state_range_witness(&w, &root), Ok(()));
        let attestation = store
            .get_attestation(&AttestationId([0x41; 32]))
            .expect("attestation");
        assert_eq!(
            w.leaves[0].leaf_hash,
            compute_attestation_leaf_hash(attestation)
        );

        assert!(store
            .state_leaf_witness(StateCategory::Account, &[0x99; 32])
            .is_none());

        // The witness is bound to the state it was taken from.
        let mut later = store.clone();
        later.advance_height();
        assert_eq!(
            verify_state_range_witness(&w, &later.state_root()),
            Err(StateWitnessError::RootMismatch)
        );
    }

    #[test]
    fn validator_category_witness_is_complete() {
        let store = populated_store();
        let root = store.state_root();
        let w = store.state_category_witness(StateCategory::Validator);
        assert_eq!(
            verify_state_category_witness(&w, StateCategory::Validator as u8, &root),
            Ok(())
        );
        let operators: Vec<&[u8]> = w
            .leaves
            .iter()
            .filter(|l| l.category == StateCategory::Validator as u8)
            .map(|l| l.sort_key.as_slice())
            .collect();
        assert_eq!(operators.len(), 6);
        assert_eq!(w.leaves.len(), 8, "six validators and two neighbours");
        for operator in operators {
            let record = store
                .get_validator(&Address(operator.try_into().expect("32 bytes")))
                .expect("validator");
            let leaf = w
                .leaves
                .iter()
                .find(|l| l.sort_key == operator)
                .expect("revealed");
            assert_eq!(leaf.leaf_hash, compute_validator_leaf_hash(record));
        }

        // Hiding one validator breaks either the fold or the completeness rule.
        let mut hidden = w.clone();
        hidden.leaves.remove(3);
        assert!(
            verify_state_category_witness(&hidden, StateCategory::Validator as u8, &root).is_err()
        );
    }

    #[test]
    fn empty_category_witness_shows_two_neighbours() {
        // A fresh store has no validators: the witness shows the leaf before
        // and the leaf after the place where they would be.
        let store = StateStore::new();
        let root = store.state_root();
        let w = store.state_category_witness(StateCategory::Validator);
        assert_eq!(w.leaves.len(), 2);
        assert!(w.leaves[0].category < StateCategory::Validator as u8);
        assert!(w.leaves[1].category > StateCategory::Validator as u8);
        assert_eq!(
            verify_state_category_witness(&w, StateCategory::Validator as u8, &root),
            Ok(())
        );
        // The block-height category sits at index 0: no left neighbour.
        let w = store.state_category_witness(StateCategory::BlockHeight);
        assert_eq!(w.first_index, 0);
        assert_eq!(
            verify_state_category_witness(&w, StateCategory::BlockHeight as u8, &root),
            Ok(())
        );
        // The last category of the tree (archival keys, empty here).
        let w = store.state_category_witness(StateCategory::ArchivalKey);
        assert_eq!(
            verify_state_category_witness(&w, StateCategory::ArchivalKey as u8, &root),
            Ok(())
        );
    }
}
