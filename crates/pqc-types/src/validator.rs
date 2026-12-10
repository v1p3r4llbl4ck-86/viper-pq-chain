// SPDX-License-Identifier: Apache-2.0
//! Validator lifecycle types — SPEC-VAL-001 + ADR-047.

use crate::account::Address;
use pqc_crypto::AlgId;

/// Maximum number of validators in the active set (ADR-013: 24 prototype).
pub const VALIDATOR_MAX_ACTIVE_SET_SIZE: usize = 24;

/// Smallest self-bond of a `ValidatorRegister` from rules version 4
/// (ADR-078), in venom. It is the admission gate of a network whose
/// validators are counted one each: far more than a faucet gives, so that
/// who registers a validator was given the coins for it by who holds
/// them. A validator that registers and never votes weighs on the quorum
/// like one that does; without a floor, two of them stop a network of
/// four.
pub const VALIDATOR_MIN_SELF_BOND: u128 = 1_000_000_000_000;

/// From rules version 4 candidates become active at heights that are
/// multiples of this many blocks (ADR-078).
pub const VALIDATOR_ACTIVATION_PERIOD_BLOCKS: u64 = 60;

/// Unbonding period in blocks — devnet default. The period up to rules
/// version 6.
pub const VALIDATOR_UNBONDING_PERIOD: u64 = 120;

/// Unbonding period from rules version 7 (ADR-090): 14 days of 6-second
/// blocks, 201 600 blocks. It is counted in blocks, so on a chain that
/// makes fewer blocks while idle it lasts longer in time, never shorter.
/// The equivocation evidence window of version 7 is the same number of
/// blocks and must never exceed it: a bond stays slashable for as long as
/// evidence of a vote signed while it was bonded can still be submitted.
pub const VALIDATOR_UNBONDING_PERIOD_V7: u64 = 201_600;

/// The unbonding period under `rules_version`: [`VALIDATOR_UNBONDING_PERIOD`]
/// up to version 6, [`VALIDATOR_UNBONDING_PERIOD_V7`] from version 7.
pub fn validator_unbonding_period(rules_version: u16) -> u64 {
    if crate::upgrade::bonded_accountability(rules_version) {
        VALIDATOR_UNBONDING_PERIOD_V7
    } else {
        VALIDATOR_UNBONDING_PERIOD
    }
}

/// The block at whose end an `Unbonding { start_height }` record is
/// released under `rules_version`.
///
/// Up to version 6: `start_height + 120`.
///
/// From version 7 (ADR-090): `start_height + 201 600 + 2`, the first block
/// after which no evidence of a vote signed while bonded can be included.
/// `start_height` is the state height the exit was applied to, so the exit
/// is in block `start_height + 1`, the last height the validator voted at
/// as a member of the set. Evidence is judged against the state height of
/// the block that includes it, so evidence of that last vote can be
/// included up to block `start_height + 1 + window + 1`; that block's
/// transactions come before its end-of-block releases.
pub fn unbonding_release_height(rules_version: u16, start_height: u64) -> u64 {
    let end = start_height.saturating_add(validator_unbonding_period(rules_version));
    if crate::upgrade::bonded_accountability(rules_version) {
        end.saturating_add(2)
    } else {
        end
    }
}

/// Epoch duration for devnet in blocks — ADR-042 documentation reference.
pub const VALIDATOR_EPOCH_DURATION_DEVNET: u64 = 60;

/// Upper bound for an on-chain libp2p PeerId multihash — ADR-047, D-03, TASK-159.
///
/// libp2p PeerIds are multihash-encoded. We clamp at 64 bytes per ADR-047 to
/// exclude pathological very-large digests while admitting the identity hash
/// (~38 bytes), SHA-256 (34 bytes), and Keccak-256 (34 bytes) PeerIds.
/// Apply-time enforcement rejects oversized bindings with
/// `ApplyError::ValidatorPeerIdTooLarge`.
pub const VALIDATOR_PEER_ID_MAX_LEN: usize = 64;

/// Lifecycle state of a validator — SPEC-VAL-001 §5.1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatorStatus {
    Candidate,
    Active,
    Jailed,
    Unbonding { start_height: u64 },
    Exited,
}

/// On-chain record for a registered validator — SPEC-VAL-001 §4–§5.
#[derive(Debug, Clone)]
pub struct ValidatorRecord {
    pub operator: Address,
    pub node_id: String,
    pub consensus_alg_id: AlgId,
    pub consensus_pk: Vec<u8>,
    pub self_bond: u128,
    pub status: ValidatorStatus,
    pub registered_height: u64,
    pub tombstoned: bool,
}

/// Decoded payload for a `ValidatorRegister` transaction — SPEC-VAL-001 §4 + ADR-047.
///
/// CBOR map fields (ADR-047):
/// - 1: node_id (bstr — UTF-8 encoded)
/// - 2: consensus_alg_id (u16)
/// - 3: consensus_pk (bstr)
/// - 4: self_bond (bstr, 16-byte big-endian u128)
/// - 5: peer_id (bstr — libp2p PeerId multihash, ≤ 64 bytes; optional for legacy txs)
pub struct ValidatorRegisterPayload {
    pub node_id: String,
    pub consensus_alg_id: u16,
    pub consensus_pk: Vec<u8>,
    pub self_bond: u128,
    pub peer_id: Vec<u8>,
}

/// Decoded payload for a `ValidatorRotatePeerId` transaction — ADR-047, TASK-159.
pub struct ValidatorRotatePeerIdPayload {
    pub new_peer_id: Vec<u8>,
}
