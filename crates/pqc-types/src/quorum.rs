// SPDX-License-Identifier: Apache-2.0
//! The quorums of the chain, in one place (ADR-101 K1-K2).
//!
//! A block needs the votes of more than two thirds of the active
//! validators ([`bft_quorum`]); a governance proposal needs at least two
//! thirds of them ([`governance_quorum`]). Every other quorum of the code
//! (`pqc-consensus`, `viper-evidence`, `pqc-state` governance) calls these
//! functions; the light client keeps its own `const fn` and the proof
//! `light_client_quorum_is_the_bft_quorum` in `pqc-consensus` shows it is
//! the same function.
//!
//! The properties below are proved by Kani for every `n` up to
//! [`PROVED_UP_TO`] (`scripts/formal.sh`, `specs/formal-verification.md`).
//! The active set is capped at
//! [`crate::VALIDATOR_MAX_ACTIVE_SET_SIZE`], far below that bound.

/// The largest validator count the Kani proofs of this module cover.
pub const PROVED_UP_TO: usize = 4096;

/// Votes that finalize a block among `n` equal validators: more than two
/// thirds, `⌊2n/3⌋ + 1`.
#[must_use]
pub const fn bft_quorum(n: usize) -> usize {
    n * 2 / 3 + 1
}

/// The most Byzantine validators `n` validators tolerate: `f = ⌊(n - 1)/3⌋`,
/// so that `n ≥ 3f + 1`.
#[must_use]
pub const fn max_faulty(n: usize) -> usize {
    n.saturating_sub(1) / 3
}

/// Votes that prove at least one honest validator among `n`: `f + 1`.
#[must_use]
pub const fn one_honest(n: usize) -> usize {
    max_faulty(n) + 1
}

/// Yes votes a governance proposal needs among `n` active validators:
/// `⌈2n/3⌉`, at least one. This is two thirds, not more than two thirds as
/// for a block: for `n` a multiple of three it is one vote fewer than
/// [`bft_quorum`]. Kani proves that it is still enough: the Byzantine
/// validators alone never reach it, and whatever reaches it holds a
/// majority of the honest validators (ADR-101 K2).
#[must_use]
pub const fn governance_quorum(n: usize) -> usize {
    if n == 0 {
        1
    } else {
        (2 * n).div_ceil(3)
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    fn any_validator_count() -> usize {
        let n: usize = kani::any();
        kani::assume(n >= 1 && n <= PROVED_UP_TO);
        n
    }

    /// K1: the honest validators alone reach the quorum of a block, so the
    /// Byzantine ones cannot stop the chain by staying silent.
    #[kani::proof]
    fn honest_validators_reach_the_block_quorum() {
        let n = any_validator_count();
        assert!(bft_quorum(n) <= n - max_faulty(n));
    }

    /// K1: two quorums of a block share at least `f + 1` validators, so at
    /// least one honest validator voted in both: two conflicting blocks
    /// cannot both be final unless more than `f` validators signed twice.
    #[kani::proof]
    fn two_block_quorums_share_an_honest_validator() {
        let n = any_validator_count();
        let q = bft_quorum(n);
        assert!(q <= n);
        assert!(2 * q - n >= one_honest(n));
    }

    /// K1: the Byzantine validators alone never make a quorum.
    #[kani::proof]
    fn byzantine_validators_alone_never_make_a_block_quorum() {
        let n = any_validator_count();
        assert!(max_faulty(n) < bft_quorum(n));
        assert!(n >= 3 * max_faulty(n) + 1);
    }

    /// K2: the Byzantine validators alone never pass a proposal, and any
    /// set of yes votes that reaches the governance quorum holds a strict
    /// majority of the honest validators.
    #[kani::proof]
    fn a_passed_proposal_has_a_majority_of_the_honest_validators() {
        let n = any_validator_count();
        let f = max_faulty(n);
        let g = governance_quorum(n);
        assert!(g <= n);
        assert!(f < g);
        // At most f of the g yes votes are Byzantine.
        let honest_yes = g - f;
        let honest = n - f;
        assert!(2 * honest_yes > honest);
    }

    /// K2: the governance quorum is never above the block quorum and is at
    /// most one vote below it.
    #[kani::proof]
    fn the_governance_quorum_is_the_block_quorum_or_one_less() {
        let n = any_validator_count();
        let b = bft_quorum(n);
        let g = governance_quorum(n);
        assert!(g <= b && b <= g + 1);
        assert!((b == g + 1) == (n % 3 == 0));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_quorums_of_small_sets() {
        let table = [
            // n, block, faulty, governance
            (1, 1, 0, 1),
            (2, 2, 0, 2),
            (3, 3, 0, 2),
            (4, 3, 1, 3),
            (6, 5, 1, 4),
            (7, 5, 2, 5),
            (24, 17, 7, 16),
        ];
        for (n, block, faulty, governance) in table {
            assert_eq!(bft_quorum(n), block, "block quorum of {n}");
            assert_eq!(max_faulty(n), faulty, "faulty of {n}");
            assert_eq!(governance_quorum(n), governance, "governance quorum of {n}");
        }
        assert_eq!(governance_quorum(0), 1);
    }
}
