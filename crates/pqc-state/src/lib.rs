// SPDX-License-Identifier: BUSL-1.1
//! pqc-state — State machine and operation execution.
//!
//! Applies validated transactions to chain state.
//! Operation implementations follow SPEC-OPS-001.

pub mod apply;
pub mod error;
pub mod gas_schedule;
#[cfg(feature = "token_economics")]
pub mod storage_fund;
pub mod store;
pub mod upgrade;

pub use apply::release::declaration_valid_at;
pub use apply::slashing::evidence_validity_window;
pub use apply::validator::{
    encode_empty_validator_payload, encode_register_payload, encode_rotate_peer_id_payload,
};
pub use apply::{
    check_pending_upgrades, distribute_block_fees, process_governance_tallies, ExecutionContext,
    ExecutionResult, ExecutionStatus, FeeDistributionParams,
};
pub use error::ApplyError;
pub use gas_schedule::{
    relations_gas, scheduled_gas_for_msg_type, scheduled_gas_for_tx, GAS_ATTESTATION_CREATE,
    GAS_ATTESTATION_CREATE_LT, GAS_GOVERNANCE_PROPOSAL, GAS_KEY_ADD, GAS_KEY_REVOKE,
    GAS_KEY_ROTATE, GAS_TOKEN_TRANSFER, GAS_VAULT_CREATE,
};
#[cfg(feature = "token_economics")]
pub use storage_fund::{
    StorageFundState, DEFAULT_PERPETUAL_COST_PER_BYTE, DEFAULT_REBATE_FRACTION_BPS,
    REBATE_BPS_DENOM,
};
pub use store::ConsensusKeyError;
pub use store::{
    fake_exponential, FeeMarketDimension, FeeMarketState, ProtectedMode, StateStore,
    VerifierRegistryEntry, BASE_FEE_MAX, BASE_FEE_MIN, COMPUTE_FEE_UPDATE_FRACTION,
    COMPUTE_RESERVE_FLOOR, DEFAULT_BASE_FEE, DEFAULT_BLOCK_GAS_LIMIT, DEFAULT_COMPUTE_TARGET,
};
pub use store::{
    verify_state_category_witness, verify_state_range_witness, StateCategory, StateLeaf,
    StateRangeWitness, StateWitnessError,
};
pub use upgrade::{global_registry, UpgradeHandler, UpgradeRegistry};

#[cfg(test)]
mod tests;

/// `true` when the state transitions that carry signatures of their own
/// (`SubmitEquivocationEvidence`, `ArchivalRecordSubmit`) verify them for real.
/// `false` means the build uses a passthrough verifier that accepts any
/// signature: acceptable for this crate's unit tests, never for a node. The node
/// binary asserts this constant at compile time.
pub const PQ_VERIFIER_ENABLED: bool = cfg!(feature = "pq-verifier");
