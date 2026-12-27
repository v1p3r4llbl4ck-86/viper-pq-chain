// SPDX-License-Identifier: Apache-2.0
//! pqc-types — Core protocol types.
//!
//! Shared data structures derived from the protocol specs. No business logic here —
//! only type definitions and their invariants.

pub mod account;
pub mod archival;
pub mod attestation;
pub mod attestation_lt;
pub mod batch;
pub mod block;
#[cfg(feature = "serde")]
pub mod cbor_bytes;
pub mod churn;
pub mod consensus_msg;
pub mod consensus_rotation;
pub mod fork;
pub mod governance;
pub mod hybrid;
pub mod imprint;
pub mod keyset;
pub mod multisig;
pub mod proof_anchor;
pub mod quorum;
pub mod receipt;
pub mod release;
pub mod slashing;
pub mod staking;
pub mod transaction;
pub mod upgrade;
pub mod validator;

pub use account::{Account, Address};
pub use archival::{
    decode_archival_record, decode_timestamp_anchor, decode_tsa_ref, decode_validator_archival_key,
    encode_archival_record, encode_timestamp_anchor, encode_tsa_ref, encode_validator_archival_key,
    AnchorKind, ArchivalDecodeError, ArchivalRecord, EpochNumber, TimestampAnchor, TsaRef,
    ValidatorArchivalKey, ARCHIVAL_ALG_ID_SLH_DSA_SHAKE_256S, SLH_DSA_SHAKE_256S_PK_LEN,
    SLH_DSA_SHAKE_256S_SIG_LEN, SLH_DSA_SHAKE_256S_SK_LEN, TIMESTAMP_ANCHOR_EXTERNAL_HASH_MAX_LEN,
};
pub use attestation::{
    attestation_type_name, is_supported_attestation_type, Attestation, AttestationId,
    AttestationRevocation, AttestationStatus, FingerprintAlg, LongTermEvidence, Relations,
    VersionOf,
};
pub use churn::{stake_weighted_activation_limit, stake_weighted_exit_limit, ChurnConfig};
pub use consensus_msg::{
    decode_signed_proposal, decode_signed_vote, encode_signed_proposal_bytes, encode_signed_vote,
    encode_signed_vote_bytes, SignedProposal, SignedProposalDecodeError, SignedVote,
    SignedVoteDecodeError, MSG_TYPE_PRECOMMIT, MSG_TYPE_PREVOTE, MSG_TYPE_PROPOSAL,
};
pub use consensus_rotation::{ConsensusKeyHistory, ConsensusKeyRotation, RetiredConsensusKey};
pub use fork::{ForkDigest, FORK_DIGEST_DOMAIN, VIPER_FORK_VERSION_V1};
pub use governance::{AddHashProposal, GovernanceProposalType, GovernanceReceipt, PendingUpgrade};
pub use hybrid::{
    classical_key_registration_preimage, RegisterClassicalKeyPayload, ValidatorClassicalKey,
    CLASSICAL_KEY_REGISTRATION_DOMAIN, MAX_RETIRED_CLASSICAL_KEYS,
};
pub use keyset::{KeyEntry, KeySet, KeyStatus};
pub use multisig::{
    MultisigAccountState, MultisigDecodeError, MultisigMember, MultisigPolicy, MultisigWitness,
};
pub use proof_anchor::{claim_type_name, is_supported_claim_type, AnchorId, ProofAnchor};
pub use receipt::{compute_receipts_root, receipt_hash, Receipt};
pub use release::{
    DeclareReleasePayload, ReleaseDeclaration, RELEASE_BINARY_NAME, RELEASE_GRACE_BLOCKS,
};
pub use transaction::{MsgType, Transaction, TxHash};
pub use upgrade::{
    bonded_accountability, builtin_release_publishers, builtin_schedule, declared_quorum,
    delegation, execution_rechecks_tx, hybrid_consensus, liveness_exit, object_relations,
    protected_mode, release_declarations, HeaderVersionError, ScheduleError, Upgrade,
    UpgradeSchedule, MAX_SUPPORTED_RULES_VERSION, PROTECTED_MODE_BLOCKS, RULES_VERSION_V1,
    RULES_VERSION_V10, RULES_VERSION_V11, RULES_VERSION_V12, RULES_VERSION_V13, RULES_VERSION_V14,
    RULES_VERSION_V2, RULES_VERSION_V3, RULES_VERSION_V4, RULES_VERSION_V5, RULES_VERSION_V6,
    RULES_VERSION_V7, RULES_VERSION_V8, RULES_VERSION_V9,
};
#[cfg(feature = "test-release-publishers")]
pub use upgrade::{TEST_RELEASE_NETWORK, TEST_RELEASE_PUBLISHER};
pub use validator::{
    unbonding_release_height, validator_unbonding_period, ValidatorRecord,
    ValidatorRegisterPayload, ValidatorStatus, VALIDATOR_ACTIVATION_PERIOD_BLOCKS,
    VALIDATOR_MAX_ACTIVE_SET_SIZE, VALIDATOR_MIN_SELF_BOND, VALIDATOR_UNBONDING_PERIOD,
    VALIDATOR_UNBONDING_PERIOD_V7,
};
