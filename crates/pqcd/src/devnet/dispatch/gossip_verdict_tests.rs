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
        MempoolError::TransferExceedsBalance {
            balance: 1,
            amount: 2,
            fees: 1,
        },
        MempoolError::KeyPayloadInvalid("UNSUPPORTED_ALGORITHM".into()),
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

// ── Light-client attestations ────────────────────────────────────────────────

use pqc_consensus::light_client::{CompactHeader, LightClientAttestation};

const LC_FORK_DIGEST: [u8; 4] = [0x49, 0xa4, 0x3d, 0xb8];
const LC_SEEDS: [[u8; 32]; 3] = [[0x11; 32], [0x22; 32], [0x33; 32]];

fn lc_header() -> CompactHeader {
    CompactHeader {
        header_version: 1,
        height: 42,
        prev_hash: [0x01; 32],
        state_root: [0x02; 32],
        tx_root: [0x03; 32],
        extension_root: [0x04; 32],
        epoch: 0,
    }
}

fn lc_committee() -> Vec<CommitteeKey> {
    LC_SEEDS
        .iter()
        .map(|seed| CommitteeKey {
            alg_id: pqc_crypto::AlgId::MlDsa65,
            public_key: pqc_crypto::ml_dsa_public_key_from_seed(pqc_crypto::AlgId::MlDsa65, seed)
                .expect("public key"),
        })
        .collect()
}

/// An attestation of `header` signed by committee member `index` with `seed`.
fn lc_attestation(header: &CompactHeader, index: u8, seed: &[u8; 32]) -> LightClientAttestation {
    let signature = pqc_crypto::ml_dsa_sign_with_seed(
        pqc_crypto::AlgId::MlDsa65,
        seed,
        &header.preimage(LC_FORK_DIGEST),
    )
    .expect("sign");
    LightClientAttestation {
        epoch: header.epoch,
        header_root: header.header_root(LC_FORK_DIGEST),
        sigs: vec![(index, signature)],
        agg_proof: None,
    }
}

fn lc_verdict(attestation: &LightClientAttestation, at_tip: bool) -> GossipVerdict {
    let header = lc_header();
    let committee = lc_committee();
    light_client_attestation_verdict(
        attestation,
        Some((&header, &committee)),
        LC_FORK_DIGEST,
        at_tip,
    )
}

#[test]
fn an_attestation_signed_by_its_committee_member_is_relayed() {
    let header = lc_header();
    for (index, seed) in LC_SEEDS.iter().enumerate() {
        let attestation = lc_attestation(&header, index as u8, seed);
        assert_eq!(lc_verdict(&attestation, true), GossipVerdict::Accept);
        assert_eq!(lc_verdict(&attestation, false), GossipVerdict::Accept);
    }
}

#[test]
fn an_attestation_for_a_header_this_node_does_not_hold_is_dropped_without_a_penalty() {
    let attestation = lc_attestation(&lc_header(), 0, &LC_SEEDS[0]);
    assert_eq!(
        light_client_attestation_verdict(&attestation, None, LC_FORK_DIGEST, false),
        GossipVerdict::Ignore
    );
}

#[test]
fn a_forged_attestation_on_the_tip_is_refused_with_a_penalty() {
    let header = lc_header();

    // Signed with another member's key: the signature does not match the
    // committee member at that index.
    let wrong_signer = lc_attestation(&header, 0, &LC_SEEDS[1]);
    // One bit of a good signature flipped.
    let mut tampered = lc_attestation(&header, 1, &LC_SEEDS[1]);
    tampered.sigs[0].1[200] ^= 0x01;
    // An index past the end of the committee.
    let outside = lc_attestation(&header, 9, &LC_SEEDS[0]);
    // The same member listed twice.
    let mut twice = lc_attestation(&header, 2, &LC_SEEDS[2]);
    twice.sigs.push(twice.sigs[0].clone());
    // Another epoch than the header's.
    let mut other_epoch = lc_attestation(&header, 0, &LC_SEEDS[0]);
    other_epoch.epoch = 7;
    // An aggregation proof this build does not know.
    let mut aggregated = lc_attestation(&header, 0, &LC_SEEDS[0]);
    aggregated.agg_proof = Some(vec![1, 2, 3]);
    // No signature at all.
    let mut empty = lc_attestation(&header, 0, &LC_SEEDS[0]);
    empty.sigs.clear();
    // Signed for another chain.
    let mut other_chain = lc_attestation(&header, 0, &LC_SEEDS[0]);
    other_chain.sigs[0].1 = pqc_crypto::ml_dsa_sign_with_seed(
        pqc_crypto::AlgId::MlDsa65,
        &LC_SEEDS[0],
        &header.preimage([0xde, 0xad, 0xbe, 0xef]),
    )
    .expect("sign");

    for forged in [wrong_signer, tampered, outside, other_chain] {
        assert_eq!(lc_verdict(&forged, true), GossipVerdict::Reject);
        // Behind the tip the active set may have changed: no penalty by
        // itself (the handler charges a peer that keeps sending them).
        assert_eq!(lc_verdict(&forged, false), GossipVerdict::Ignore);
    }
    // Faults of the frame itself cost the sender at any height (G-11).
    for forged in [twice, other_epoch, aggregated, empty] {
        assert_eq!(lc_verdict(&forged, true), GossipVerdict::Reject);
        assert_eq!(lc_verdict(&forged, false), GossipVerdict::Reject);
    }
}
