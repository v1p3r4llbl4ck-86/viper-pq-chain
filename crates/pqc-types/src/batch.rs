// SPDX-License-Identifier: Apache-2.0
//! Document batches: many documents under one attestation.
//!
//! A long-lived attestation carries two post-quantum signatures, about 20 kB
//! in all. Anchoring a thousand documents one by one stores that a thousand
//! times. A batch anchors them together: the attester builds a Merkle tree
//! over the documents' fingerprints, anchors its 48-byte root as the
//! fingerprint of one ordinary `attestation_create_lt`, and hands each
//! document's owner an inclusion proof. The chain stores one attestation;
//! the proofs live off chain, with the documents.
//!
//! Nothing here is a consensus rule. To the chain a batch root is a SHA3-384
//! fingerprint like any other. What tells a reader that the fingerprint is a
//! batch root, and how to check a document against it, is the attestation's
//! `schema_id`, which is [`batch_schema_id`].
//!
//! # Tree
//!
//! - leaf: `SHA3-384("VIPER-BATCH-LEAF-V1" || alg || fingerprint)`, where
//!   `alg` is the one-byte [`FingerprintAlg`] of the document's fingerprint;
//! - internal node: `SHA3-384("VIPER-BATCH-BRANCH-V1" || left || right)`;
//! - a level with an odd number of nodes promotes the last one unchanged
//!   (it is never paired with itself);
//! - a batch of one document has that document's leaf as root.
//!
//! The two domains differ, so no leaf can be read as an internal node or the
//! other way round. A proof is the list of siblings from the leaf up, each
//! with the side it sits on.

use crate::attestation::FingerprintAlg;

/// Domain of a leaf hash.
pub const BATCH_LEAF_DOMAIN: &[u8] = b"VIPER-BATCH-LEAF-V1";
/// Domain of an internal node hash.
pub const BATCH_BRANCH_DOMAIN: &[u8] = b"VIPER-BATCH-BRANCH-V1";
/// Preimage of [`batch_schema_id`].
pub const BATCH_SCHEMA_TAG: &[u8] = b"VIPER-BATCH-ROOT-SHA3-384-V1";

/// Largest batch this implementation builds.
pub const MAX_BATCH_DOCUMENTS: usize = 1 << 20;
/// Longest proof this implementation accepts: the depth of a tree of
/// [`MAX_BATCH_DOCUMENTS`] leaves.
pub const MAX_BATCH_PROOF_DEPTH: usize = 20;

/// A node of the tree: a SHA3-384 digest.
pub type BatchNode = [u8; 48];

/// The `schema_id` an attestation carries when its fingerprint is the root of
/// a batch tree built by the rules of this module.
pub fn batch_schema_id() -> [u8; 32] {
    pqc_crypto::hash::shake256_32(BATCH_SCHEMA_TAG)
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BatchError {
    #[error("a batch needs at least one document")]
    Empty,
    #[error("a batch holds at most {MAX_BATCH_DOCUMENTS} documents, got {0}")]
    TooManyDocuments(usize),
    #[error("documents {0} and {1} are the same document")]
    DuplicateDocument(usize, usize),
    #[error("a {alg} fingerprint is {expected} bytes, got {got}")]
    FingerprintLength {
        alg: &'static str,
        expected: usize,
        got: usize,
    },
    #[error("a proof has at most {MAX_BATCH_PROOF_DEPTH} steps, got {0}")]
    ProofTooLong(usize),
}

/// Leaf of a document whose fingerprint is `fingerprint` under `alg`.
pub fn batch_leaf(alg: FingerprintAlg, fingerprint: &[u8]) -> Result<BatchNode, BatchError> {
    if fingerprint.len() != alg.digest_len() {
        return Err(BatchError::FingerprintLength {
            alg: alg.name(),
            expected: alg.digest_len(),
            got: fingerprint.len(),
        });
    }
    Ok(pqc_crypto::hash::sha3_384(&[
        BATCH_LEAF_DOMAIN,
        &[alg.as_u8()],
        fingerprint,
    ]))
}

fn branch(left: &BatchNode, right: &BatchNode) -> BatchNode {
    pqc_crypto::hash::sha3_384(&[BATCH_BRANCH_DOMAIN, left, right])
}

/// Which side of the running hash a proof step's sibling sits on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiblingSide {
    Left,
    Right,
}

impl SiblingSide {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Left => "left",
            Self::Right => "right",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "left" => Some(Self::Left),
            "right" => Some(Self::Right),
            _ => None,
        }
    }
}

/// One step of an inclusion proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchProofStep {
    pub side: SiblingSide,
    pub sibling: BatchNode,
}

/// A batch tree, kept whole so every document's proof can be read off it.
#[derive(Debug, Clone)]
pub struct BatchTree {
    /// `levels[0]` are the leaves, the last level is the root alone.
    levels: Vec<Vec<BatchNode>>,
}

impl BatchTree {
    /// Build the tree over `leaves`, in the order given. The same document
    /// twice is refused: it would be a mistake of whoever assembled the batch.
    pub fn build(leaves: Vec<BatchNode>) -> Result<Self, BatchError> {
        if leaves.is_empty() {
            return Err(BatchError::Empty);
        }
        if leaves.len() > MAX_BATCH_DOCUMENTS {
            return Err(BatchError::TooManyDocuments(leaves.len()));
        }
        let mut seen = std::collections::HashMap::with_capacity(leaves.len());
        for (index, leaf) in leaves.iter().enumerate() {
            if let Some(first) = seen.insert(*leaf, index) {
                return Err(BatchError::DuplicateDocument(first, index));
            }
        }
        let mut levels = vec![leaves];
        while let Some(level) = levels.last().filter(|l| l.len() > 1) {
            let next = level
                .chunks(2)
                .map(|pair| match pair {
                    [left, right] => branch(left, right),
                    [lone] => *lone,
                    _ => unreachable!("chunks(2) yields one or two items"),
                })
                .collect();
            levels.push(next);
        }
        Ok(Self { levels })
    }

    /// Number of documents.
    pub fn len(&self) -> usize {
        self.levels.first().map_or(0, Vec::len)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn root(&self) -> BatchNode {
        self.levels
            .last()
            .and_then(|level| level.first())
            .copied()
            .unwrap_or([0u8; 48])
    }

    /// Inclusion proof of the document at `index`, `None` when out of range.
    pub fn proof(&self, index: usize) -> Option<Vec<BatchProofStep>> {
        if index >= self.len() {
            return None;
        }
        let mut steps = Vec::new();
        let mut position = index;
        for level in self.levels.iter().take(self.levels.len().saturating_sub(1)) {
            let sibling_position = position ^ 1;
            if let Some(sibling) = level.get(sibling_position) {
                steps.push(BatchProofStep {
                    side: if sibling_position < position {
                        SiblingSide::Left
                    } else {
                        SiblingSide::Right
                    },
                    sibling: *sibling,
                });
            }
            position /= 2;
        }
        Some(steps)
    }
}

/// The root a proof leads to from `leaf`. The document is in the batch when
/// this equals the root the attestation anchors.
pub fn batch_root_from_proof(
    leaf: BatchNode,
    proof: &[BatchProofStep],
) -> Result<BatchNode, BatchError> {
    if proof.len() > MAX_BATCH_PROOF_DEPTH {
        return Err(BatchError::ProofTooLong(proof.len()));
    }
    Ok(proof.iter().fold(leaf, |node, step| match step.side {
        SiblingSide::Left => branch(&step.sibling, &node),
        SiblingSide::Right => branch(&node, &step.sibling),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<BatchNode> {
        (0..n)
            .map(|i| {
                let fp = pqc_crypto::hash::sha3_384(&[b"doc", &(i as u64).to_le_bytes()]);
                batch_leaf(FingerprintAlg::Sha3_384, &fp).unwrap()
            })
            .collect()
    }

    #[test]
    fn every_document_of_every_small_batch_proves_into_the_root() {
        for n in (1..=17).chain([31, 32, 33, 100]) {
            let l = leaves(n);
            let tree = BatchTree::build(l.clone()).unwrap();
            assert_eq!(tree.len(), n);
            for (i, leaf) in l.iter().enumerate() {
                let proof = tree.proof(i).unwrap();
                assert_eq!(
                    batch_root_from_proof(*leaf, &proof).unwrap(),
                    tree.root(),
                    "n={n} i={i}"
                );
            }
            assert!(tree.proof(n).is_none());
        }
    }

    #[test]
    fn a_batch_of_one_has_the_leaf_as_root_and_an_empty_proof() {
        let l = leaves(1);
        let tree = BatchTree::build(l.clone()).unwrap();
        assert_eq!(tree.root(), l[0]);
        assert!(tree.proof(0).unwrap().is_empty());
    }

    #[test]
    fn a_document_outside_the_batch_does_not_prove_in() {
        let l = leaves(8);
        let tree = BatchTree::build(l).unwrap();
        let stranger = batch_leaf(FingerprintAlg::Sha3_384, &[7u8; 48]).unwrap();
        for i in 0..8 {
            let proof = tree.proof(i).unwrap();
            assert_ne!(
                batch_root_from_proof(stranger, &proof).unwrap(),
                tree.root()
            );
        }
    }

    #[test]
    fn a_proof_with_a_flipped_side_or_bit_fails() {
        let l = leaves(6);
        let tree = BatchTree::build(l.clone()).unwrap();
        let proof = tree.proof(2).unwrap();
        let mut flipped = proof.clone();
        flipped[0].side = SiblingSide::Left;
        assert_ne!(batch_root_from_proof(l[2], &flipped).unwrap(), tree.root());
        let mut bit = proof;
        bit[1].sibling[0] ^= 1;
        assert_ne!(batch_root_from_proof(l[2], &bit).unwrap(), tree.root());
    }

    #[test]
    fn the_same_fingerprint_under_two_algorithms_is_two_leaves() {
        // 48 bytes are a valid SHA3-384 and a valid SHA-384 digest.
        let fp = [9u8; 48];
        assert_ne!(
            batch_leaf(FingerprintAlg::Sha3_384, &fp).unwrap(),
            batch_leaf(FingerprintAlg::Sha384, &fp).unwrap()
        );
    }

    #[test]
    fn a_leaf_is_never_an_internal_node() {
        // An internal node hashes 96 bytes of children under the branch
        // domain; a SHA3-512 or SHA-512 leaf hashes 65 bytes under the leaf
        // domain. Same children bytes, different results.
        let l = leaves(2);
        let tree = BatchTree::build(l.clone()).unwrap();
        let mut both = Vec::new();
        both.extend_from_slice(&l[0]);
        both.extend_from_slice(&l[1]);
        let as_leaf = pqc_crypto::hash::sha3_384(&[BATCH_LEAF_DOMAIN, &both]);
        assert_ne!(tree.root(), as_leaf);
    }

    #[test]
    fn bad_input_is_refused() {
        assert_eq!(BatchTree::build(vec![]).unwrap_err(), BatchError::Empty);
        let mut l = leaves(3);
        l.push(l[1]);
        assert_eq!(
            BatchTree::build(l).unwrap_err(),
            BatchError::DuplicateDocument(1, 3)
        );
        assert!(matches!(
            batch_leaf(FingerprintAlg::Sha3_512, &[0u8; 48]),
            Err(BatchError::FingerprintLength {
                expected: 64,
                got: 48,
                ..
            })
        ));
        let long = vec![
            BatchProofStep {
                side: SiblingSide::Right,
                sibling: [0u8; 48]
            };
            MAX_BATCH_PROOF_DEPTH + 1
        ];
        assert_eq!(
            batch_root_from_proof([0u8; 48], &long).unwrap_err(),
            BatchError::ProofTooLong(MAX_BATCH_PROOF_DEPTH + 1)
        );
    }

    /// Fixed vector: another implementation of the tree must reach the same
    /// values. Three documents whose SHA3-384 fingerprints are the digests of
    /// the ASCII strings "a", "b" and "c".
    #[test]
    fn known_answer() {
        let l: Vec<BatchNode> = [b"a", b"b", b"c"]
            .iter()
            .map(|doc| {
                let fp = pqc_crypto::hash::sha3_384(&[doc.as_slice()]);
                batch_leaf(FingerprintAlg::Sha3_384, &fp).unwrap()
            })
            .collect();
        let tree = BatchTree::build(l).unwrap();
        assert_eq!(hex::encode(tree.root()), KNOWN_ROOT);
        assert_eq!(hex::encode(batch_schema_id()), KNOWN_SCHEMA_ID);
    }

    const KNOWN_ROOT: &str = "11dc8b8119eb8008a844dcb7ae8af6a7848c4acf7e47f4379c7cbb90895399b99dfe2492678d155f7920adf2196891ca";
    const KNOWN_SCHEMA_ID: &str =
        "ba4727529c8f59ed433fdf9326ab3499f510bb0a16837d9f9c59e0ba9a3cdcd3";
}
