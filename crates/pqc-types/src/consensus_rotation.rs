// SPDX-License-Identifier: Apache-2.0
//! Consensus key rotation record — SPEC-OPS-001 §7.4.

use crate::account::Address;
use pqc_crypto::AlgId;

/// An on-chain record of a pending consensus key rotation for a validator.
///
/// Indexed by operator address in `StateStore`.  When the same operator
/// submits a second `consensus_key_rotate` the existing record is replaced,
/// so only the most recent (or in-progress) rotation is tracked per operator.
///
/// **Phase 4 status (2026-05-09):** runtime activation is **SHIPPED**.
/// `StateStore::activate_pending_consensus_key_rotations` is wired into
/// the live block-production path (`engine.rs:259`) and the cold-sync
/// replay path (`recovery.rs:272`); the verifier reads `consensus_pk`
/// fresh from state per block. The producer-side keystore lookup uses
/// `Keystore::get_for_pk(addr, expected_pk)` which matches the rotated
/// pk by `key_version` (`pqcd::devnet::snapshot_block_signers`). Operator
/// CLI: `pqcd wallet rotate-consensus-key --in-place` stages the new
/// seed in `keystore.json` and submits the `ConsensusKeyRotate` tx in
/// one call. See the private design notes
/// and the private design notes §"Phase 4 keystore
/// versioning landed".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusKeyRotation {
    /// Operator address that submitted the rotation request.
    pub operator: Address,
    /// Algorithm for the new consensus key.
    pub new_alg_id: AlgId,
    /// Raw public key bytes for the new consensus key.
    pub new_pk_bytes: Vec<u8>,
    /// Block height at which the new key becomes the sole valid consensus key.
    pub rotation_start_height: u64,
    /// Block height at which this record was written to state.
    pub recorded_at_height: u64,
}

/// A consensus key a validator replaced, with the heights whose votes it
/// signed: `valid_from..=valid_until` (ADR-090, rules version 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredConsensusKey {
    pub alg_id: AlgId,
    pub pk: Vec<u8>,
    /// First height whose votes this key signed (a lower bound when the
    /// key was the one the validator registered with: its registration
    /// height).
    pub valid_from: u64,
    /// Last height whose votes this key signed: the height of the block at
    /// whose end the rotation took effect.
    pub valid_until: u64,
}

/// The consensus keys a validator replaced from rules version 7 on, kept
/// for at least the equivocation evidence window so that a double vote
/// signed before a rotation can still be proven (ADR-090, W-2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusKeyHistory {
    /// Operator address of the validator.
    pub operator: [u8; 32],
    /// First height whose votes the current consensus key signs.
    pub current_since: u64,
    /// Replaced keys, oldest first.
    pub retired: Vec<RetiredConsensusKey>,
}
