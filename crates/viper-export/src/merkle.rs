// SPDX-License-Identifier: Apache-2.0
//! The Merkle tree of RFC 9162 (Certificate Transparency 2.0, section 2.1)
//! with SHA-256: the verifiable data structure `RFC9162_SHA256` of COSE
//! Receipts (RFC 9942).
//!
//! ```text
//! MTH({})       = SHA-256()
//! MTH({d(0)})   = SHA-256(0x00 || d(0))
//! MTH(D[n])     = SHA-256(0x01 || MTH(D[0:k]) || MTH(D[k:n]))
//!                 k = the largest power of two smaller than n
//! ```
//!
//! An inclusion proof of leaf `m` in a tree of `n` leaves is the list of
//! the sibling hashes on its path, from the leaf up (section 2.1.3, part one); it
//! is checked with the algorithm of section 2.1.3.2.

use sha2::{Digest as _, Sha256};

/// A SHA-256 output.
pub type Hash = [u8; 32];

/// The longest inclusion proof read: a tree of 2^64 leaves has paths of
/// 64 hashes.
pub const MAX_PROOF_HASHES: usize = 64;

/// The leaf hash of `data` (prefix 0x00).
pub fn leaf_hash(data: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(data);
    h.finalize().into()
}

/// The hash of an interior node (prefix 0x01).
pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// The largest power of two strictly smaller than `n` (n >= 2).
fn split(n: u64) -> u64 {
    debug_assert!(n >= 2);
    1u64 << (63 - (n - 1).leading_zeros())
}

/// The root of the tree whose leaf hashes are `leaves`.
pub fn root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => Sha256::digest([]).into(),
        1 => leaves.first().copied().unwrap_or_default(),
        n => {
            let (left, right) = leaves.split_at(split(n as u64) as usize);
            node_hash(&root(left), &root(right))
        }
    }
}

/// The inclusion proof of leaf `index` in the tree of `leaves`
/// (RFC 9162 section 2.1.3, part one), from the leaf up. `None` when `index` is
/// not a leaf of the tree.
pub fn inclusion_proof(leaves: &[Hash], index: u64) -> Option<Vec<Hash>> {
    if index >= leaves.len() as u64 {
        return None;
    }
    let mut out = Vec::new();
    path(leaves, index as usize, &mut out);
    Some(out)
}

fn path(leaves: &[Hash], m: usize, out: &mut Vec<Hash>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = split(n as u64) as usize;
    let (left, right) = leaves.split_at(k);
    if m < k {
        path(left, m, out);
        out.push(root(right));
    } else {
        path(right, m - k, out);
        out.push(root(left));
    }
}

/// The root an inclusion proof leads to (RFC 9162 section 2.1.3, part two), or
/// `None` when the proof does not fit a tree of `tree_size` leaves (index
/// out of range, too few or too many hashes).
pub fn root_from_inclusion_proof(
    leaf_index: u64,
    tree_size: u64,
    leaf: &Hash,
    proof: &[Hash],
) -> Option<Hash> {
    if leaf_index >= tree_size || proof.len() > MAX_PROOF_HASHES {
        return None;
    }
    let mut fn_ = leaf_index;
    let mut sn = tree_size - 1;
    let mut r = *leaf;
    for p in proof {
        if sn == 0 {
            return None;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node_hash(p, &r);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    (sn == 0).then_some(r)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Hash> {
        (0..n)
            .map(|i| leaf_hash(&(i as u32).to_be_bytes()))
            .collect()
    }

    #[test]
    fn empty_and_single_trees() {
        assert_eq!(
            hex::encode(root(&[])),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let one = leaves(1);
        assert_eq!(root(&one), one[0]);
        assert_eq!(inclusion_proof(&one, 0), Some(vec![]));
        assert_eq!(root_from_inclusion_proof(0, 1, &one[0], &[]), Some(one[0]));
    }

    /// The tree of section 2.1.5 of RFC 9162 (seven leaves): the proof of
    /// leaf d0 is [b, h, l], of d3 is [c, g, l], of d4 is [f, j, k] and of
    /// d6 is [i, k].
    #[test]
    fn the_seven_leaf_example_of_rfc_9162() {
        let l = leaves(7);
        let (a, b, c, d, e, f) = (l[0], l[1], l[2], l[3], l[4], l[5]);
        let j = l[6];
        let g = node_hash(&a, &b);
        let h = node_hash(&c, &d);
        let i = node_hash(&e, &f);
        let k = node_hash(&g, &h);
        let ll = node_hash(&i, &j);
        let root7 = node_hash(&k, &ll);
        assert_eq!(root(&l), root7);
        assert_eq!(inclusion_proof(&l, 0).unwrap(), vec![b, h, ll]);
        assert_eq!(inclusion_proof(&l, 3).unwrap(), vec![c, g, ll]);
        assert_eq!(inclusion_proof(&l, 4).unwrap(), vec![f, j, k]);
        assert_eq!(inclusion_proof(&l, 6).unwrap(), vec![i, k]);
    }

    #[test]
    fn every_proof_of_every_tree_up_to_70_leaves_leads_to_its_root() {
        for n in 1..=70usize {
            let l = leaves(n);
            let r = root(&l);
            for m in 0..n {
                let p = inclusion_proof(&l, m as u64).unwrap();
                assert_eq!(
                    root_from_inclusion_proof(m as u64, n as u64, &l[m], &p),
                    Some(r),
                    "n={n} m={m}"
                );
                // The same proof for another leaf, another size, or with a
                // hash changed, does not lead to the root.
                let other = leaf_hash(b"other");
                assert_ne!(
                    root_from_inclusion_proof(m as u64, n as u64, &other, &p),
                    Some(r)
                );
                if !p.is_empty() {
                    let mut bad = p.clone();
                    bad[0][0] ^= 1;
                    assert_ne!(
                        root_from_inclusion_proof(m as u64, n as u64, &l[m], &bad),
                        Some(r)
                    );
                    assert_eq!(
                        root_from_inclusion_proof(m as u64, n as u64, &l[m], &p[1..])
                            .filter(|x| *x == r),
                        None
                    );
                }
                let mut long = p.clone();
                long.push(r);
                assert_eq!(
                    root_from_inclusion_proof(m as u64, n as u64, &l[m], &long),
                    None
                );
            }
            assert_eq!(inclusion_proof(&l, n as u64), None);
            assert_eq!(
                root_from_inclusion_proof(n as u64, n as u64, &l[0], &[]),
                None
            );
        }
    }
}
