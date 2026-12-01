// SPDX-License-Identifier: BUSL-1.1
//! Relay verdicts on gossiped transactions and blocks (R-14 follow-up):
//! what a node tells GossipSub after it has checked the signature inside
//! the frame. Pure functions, no network.
use super::*;
use crate::p2p::BlockInboundClass;
use pqc_consensus::CommitValidationError as CommitErr;
use pqc_p2p::GossipVerdict;
use pqc_tx::TxError;

fn tx(err: TxError) -> Result<(), MempoolError> {
    Err(MempoolError::ValidationFailed(err))
}

#[test]
fn an_admitted_transaction_is_relayed() {
    assert_eq!(gossip_tx_verdict(&Ok(())), GossipVerdict::Accept);
}

#[test]
fn a_forged_or_malformed_transaction_is_refused_with_a_penalty() {
    for err in [
        TxError::SignatureInvalid,
        TxError::CosignatureInvalid,
        TxError::EncodingInvalid,
        TxError::ChainIdMismatch,
        TxError::LongTermEnvelopeAlg(0x0001),
        TxError::LongTermCosigAlg(0x0001),
    ] {
        assert_eq!(gossip_tx_verdict(&tx(err)), GossipVerdict::Reject);
    }
}

#[test]
fn a_transaction_this_node_merely_cannot_take_is_dropped_without_a_penalty() {
    // State-dependent or build-dependent: another node may see it differently.
    for err in [
        TxError::SenderNotFound,
        TxError::NonceInvalid {
            expected: 1,
            got: 7,
        },
        TxError::BalanceInsufficient { balance: 0, fee: 1 },
        TxError::GasLimitTooLow(1),
        TxError::VersionUnsupported(9),
        TxError::MsgTypeUnknown(0x7777),
        TxError::AlgorithmNotFound(0x7777),
        TxError::AlgorithmBanned(0x7777),
        TxError::VerifyBudgetExceeded,
    ] {
        assert_eq!(gossip_tx_verdict(&tx(err)), GossipVerdict::Ignore);
    }
    for err in [
        MempoolError::Duplicate,
        MempoolError::AlreadyIncluded,
        MempoolError::RateLimited,
        MempoolError::VcCapReached,
    ] {
        assert_eq!(gossip_tx_verdict::<()>(&Err(err)), GossipVerdict::Ignore);
    }
}

fn bad_signature() -> CommitErr {
    CommitErr::InvalidSignature {
        validator_address_hex: "a1".into(),
        detail: "does not verify".into(),
    }
}

fn stranger() -> CommitErr {
    CommitErr::UnauthorizedSigner {
        validator_address_hex: "ff".into(),
    }
}

fn below_quorum() -> CommitErr {
    CommitErr::InsufficientQuorum {
        required: 2,
        got: 1,
    }
}

const NEXT: BlockInboundClass = BlockInboundClass::Next;
const GAP: BlockInboundClass = BlockInboundClass::Gap { ahead_by: 3 };

#[test]
fn a_block_with_a_valid_quorum_is_relayed() {
    for class in [NEXT, GAP] {
        for distributed in [false, true] {
            assert_eq!(
                gossip_block_verdict(class, Some(Ok(())), distributed),
                GossipVerdict::Accept
            );
        }
    }
}

#[test]
fn the_next_block_with_a_forged_missing_or_foreign_signature_is_refused() {
    for distributed in [false, true] {
        for err in [
            bad_signature(),
            stranger(),
            CommitErr::MissingCommitSignatures,
            CommitErr::DuplicateSigner {
                validator_address_hex: "a1".into(),
            },
        ] {
            assert_eq!(
                gossip_block_verdict(NEXT, Some(Err(err)), distributed),
                GossipVerdict::Reject
            );
        }
    }
}

#[test]
fn a_proposal_below_quorum_is_relayed_only_under_distributed_signing() {
    // Every signature it carries is valid; it is collecting the others.
    assert_eq!(
        gossip_block_verdict(NEXT, Some(Err(below_quorum())), true),
        GossipVerdict::Accept
    );
    assert_eq!(
        gossip_block_verdict(GAP, Some(Err(below_quorum())), true),
        GossipVerdict::Accept
    );
    // With a single signer every gossiped block is final: one below quorum
    // is not relayed, and not held against the peer either.
    assert_eq!(
        gossip_block_verdict(NEXT, Some(Err(below_quorum())), false),
        GossipVerdict::Ignore
    );
}

#[test]
fn a_block_far_ahead_that_does_not_verify_costs_nobody_score() {
    // The validator set may have changed between the tip and that height.
    for distributed in [false, true] {
        for err in [
            bad_signature(),
            stranger(),
            CommitErr::MissingCommitSignatures,
        ] {
            assert_eq!(
                gossip_block_verdict(GAP, Some(Err(err)), distributed),
                GossipVerdict::Ignore
            );
        }
    }
}

#[test]
fn a_block_at_or_below_the_tip_is_not_relayed_again() {
    assert_eq!(
        gossip_block_verdict(BlockInboundClass::Behind, None, true),
        GossipVerdict::Ignore
    );
    assert_eq!(
        gossip_block_verdict(BlockInboundClass::Behind, Some(Err(bad_signature())), false),
        GossipVerdict::Ignore
    );
}

#[test]
fn with_no_validator_set_yet_a_block_is_relayed_as_before() {
    assert_eq!(
        gossip_block_verdict(NEXT, None, false),
        GossipVerdict::Accept
    );
}
