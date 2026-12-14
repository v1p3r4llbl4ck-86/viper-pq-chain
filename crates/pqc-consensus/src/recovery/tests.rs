// SPDX-License-Identifier: BUSL-1.1
//! Tests for `recovery`.
//!
//! Extracted from `recovery.rs` 2026-05-10. `use super::*;`
//! brings every private item from the parent module into scope.

use pqc_crypto::AlgId;
use pqc_crypto::Lifecycle;
use pqc_mempool::Mempool;
use pqc_state::StateStore;
use pqc_tx::validate::FeeParams;
use pqc_types::{account::Address, block::BlockHash};

use crate::test_support::{
    admit, attestation_create_tx, cbor_map, signer_account, transfer_tx, CborVal,
};
use crate::{AssemblyConfig, ChainStore, LocalProposer, LocalProposerConfig};

use super::{recover_tip, replay_blocks_from_genesis, verify_chain_consistency, ReplayError};

fn proposer() -> LocalProposer {
    LocalProposer::new(
        [0x99; 32],
        LocalProposerConfig {
            assembly: AssemblyConfig::default(),
            initial_prev_hash: BlockHash([0x11; 32]),
        },
    )
}

fn build_chain() -> (StateStore, ChainStore, StateStore) {
    let sender = Address([0xA1; 32]);
    let recipient = Address([0x11; 32]);

    let mut genesis_state = StateStore::new();
    genesis_state.insert_account(signer_account(sender.clone(), 10_000, 0, AlgId::MlDsa65));

    let mut live_state = genesis_state.clone();
    let mut pool = Mempool::new();
    let mut proposer = proposer();
    let mut chain = ChainStore::new(BlockHash([0x11; 32]));

    let first = transfer_tx(
        sender.clone(),
        recipient.clone(),
        0,
        100,
        0,
        0x01,
        AlgId::MlDsa65,
    );
    admit(&mut pool, &live_state, &first);
    let result_1 = proposer
        .run_once(&mut live_state, &mut pool, 1_710_000_000)
        .expect("first run_once must succeed");
    chain
        .append_block(&result_1)
        .expect("first append must succeed");

    let second = transfer_tx(sender, recipient, 1, 100, 0, 0x02, AlgId::MlDsa65);
    admit(&mut pool, &live_state, &second);
    let result_2 = proposer
        .run_once(&mut live_state, &mut pool, 1_710_000_001)
        .expect("second run_once must succeed");
    chain
        .append_block(&result_2)
        .expect("second append must succeed");

    (genesis_state, chain, live_state)
}

fn governance_registry_update_tx(
    sender: Address,
    nonce: u64,
    signature_fill: u8,
) -> pqc_types::transaction::Transaction {
    let payload = cbor_map(vec![
        (1, CborVal::Int(1)),
        (2, CborVal::Int(AlgId::MlDsa65.as_u16() as u64)),
        (3, CborVal::Int(1)),
        (4, CborVal::Int(500)),
        (6, CborVal::Bytes(vec![0xAB; 32])),
        (100, CborVal::Int(1)),
        (101, CborVal::Int(1)),
        (102, CborVal::Int(1)),
    ]);

    pqc_types::transaction::Transaction {
        tx_version: 1,
        chain_id: Vec::new(),
        msg_type: pqc_types::transaction::MsgType::GovernanceProposal,
        sender,
        nonce,
        fee: 500,
        fee_tip: 0,
        gas_limit: 100_000,
        payload,
        sig_alg_id: AlgId::MlDsa65,
        sig_key_version: 1,
        signature: vec![signature_fill; 3_309],
    }
}

#[test]
fn replay_from_genesis_reconstructs_same_tip_and_state_root() {
    let (genesis_state, chain, live_state) = build_chain();

    let replay = recover_tip(
        &chain,
        &genesis_state,
        FeeParams::default(),
        Default::default(),
        vec![],
    )
    .expect("recovery must succeed");

    assert_eq!(replay.height, live_state.block_height());
    assert_eq!(replay.tip_hash, chain.tip_hash().unwrap().clone());
    assert_eq!(replay.state_root, chain.tip().unwrap().metadata.state_root);

    let sender = Address([0xA1; 32]);
    let recipient = Address([0x11; 32]);
    assert_eq!(
        replay.state.get_account(&sender).unwrap().balance,
        live_state.get_account(&sender).unwrap().balance
    );
    assert_eq!(
        replay.state.get_account(&recipient).unwrap().balance,
        live_state.get_account(&recipient).unwrap().balance
    );
}

#[test]
fn replay_same_sequence_twice_is_identical() {
    let (genesis_state, chain, _) = build_chain();

    let replay_a = recover_tip(
        &chain,
        &genesis_state,
        FeeParams::default(),
        Default::default(),
        vec![],
    )
    .expect("first recovery must succeed");
    let replay_b = recover_tip(
        &chain,
        &genesis_state,
        FeeParams::default(),
        Default::default(),
        vec![],
    )
    .expect("second recovery must succeed");

    assert_eq!(replay_a.height, replay_b.height);
    assert_eq!(replay_a.tip_hash, replay_b.tip_hash);
    assert_eq!(replay_a.state_root, replay_b.state_root);

    let sender = Address([0xA1; 32]);
    assert_eq!(
        replay_a.state.get_account(&sender).unwrap().balance,
        replay_b.state.get_account(&sender).unwrap().balance
    );
}

#[test]
fn replay_rejects_corrupted_block_body() {
    let (genesis_state, chain, _) = build_chain();
    let mut blocks: Vec<_> = chain.blocks_in_order().into_iter().cloned().collect();
    blocks[0].included_transactions[0].nonce = 99;

    let err = replay_blocks_from_genesis(
        &genesis_state,
        chain.anchor_prev_hash(),
        &blocks,
        FeeParams::default(),
        Default::default(),
        vec![],
    )
    .unwrap_err();

    assert!(matches!(
        err,
        ReplayError::TxHashMismatch {
            height: 1,
            tx_index: 0,
            ..
        }
    ));
}

#[test]
fn replay_rejects_gap_in_height_sequence() {
    let (genesis_state, chain, _) = build_chain();
    let mut blocks: Vec<_> = chain.blocks_in_order().into_iter().cloned().collect();
    blocks[1].block.header.height = 3;
    blocks[1].metadata.height = 3;

    let err = replay_blocks_from_genesis(
        &genesis_state,
        chain.anchor_prev_hash(),
        &blocks,
        FeeParams::default(),
        Default::default(),
        vec![],
    )
    .unwrap_err();

    assert!(matches!(
        err,
        ReplayError::HeightGap {
            expected: 2,
            got: 3
        }
    ));
}

#[test]
fn replay_reconstructs_attestation_state_from_history() {
    let sender = Address([0xA1; 32]);
    let subject = [0x77; 32];

    let mut genesis_state = StateStore::new();
    genesis_state.insert_account(signer_account(sender.clone(), 10_000, 0, AlgId::MlDsa65));

    let mut live_state = genesis_state.clone();
    let mut pool = Mempool::new();
    let mut proposer = proposer();
    let mut chain = ChainStore::new(BlockHash([0x11; 32]));

    let tx = attestation_create_tx(sender.clone(), 0, 100, 0x01, subject, 0x0002);
    admit(&mut pool, &live_state, &tx);
    let result = proposer
        .run_once(&mut live_state, &mut pool, 1_710_000_000)
        .expect("run_once must succeed");
    chain.append_block(&result).expect("append must succeed");

    let replay = recover_tip(
        &chain,
        &genesis_state,
        FeeParams::default(),
        Default::default(),
        vec![],
    )
    .expect("recovery must succeed");

    let expected_id = result.included[0].clone();
    let attestation = replay
        .state
        .get_attestation(&pqc_types::attestation::AttestationId(expected_id.0))
        .expect("replayed state must contain attestation");

    assert_eq!(attestation.subject, subject);
    assert_eq!(attestation.anchor_height, 1);
    assert_eq!(replay.state_root, chain.tip().unwrap().metadata.state_root);
    assert_eq!(replay.tip_hash, chain.tip_hash().unwrap().clone());
}

#[test]
fn replay_reconstructs_governance_registry_update_and_receipt() {
    // TASK-100: GovernanceProposal now registers a PendingProposal in Voting
    // status instead of executing immediately.  The registry is NOT modified
    // at proposal-inclusion time; it is only modified after the voting period
    // closes and `process_governance_tallies` finds quorum.
    //
    // This test verifies that after replay:
    // - the proposal is present as a pending proposal in Voting status
    // - the registry was NOT changed (no immediate execution)
    // - the state root derived from replay matches the live-assembled root
    let sender = Address([0xA1; 32]);

    let mut genesis_state = StateStore::new();
    genesis_state.insert_account(signer_account(sender.clone(), 10_000, 0, AlgId::MlDsa65));

    let mut live_state = genesis_state.clone();
    let mut pool = Mempool::new();
    let mut proposer = proposer();
    let mut chain = ChainStore::new(BlockHash([0x11; 32]));

    let tx = governance_registry_update_tx(sender.clone(), 0, 0x33);
    admit(&mut pool, &live_state, &tx);
    let result = proposer
        .run_once(&mut live_state, &mut pool, 1_710_000_000)
        .expect("run_once must succeed");
    chain.append_block(&result).expect("append must succeed");

    let replay = recover_tip(
        &chain,
        &genesis_state,
        FeeParams::default(),
        Default::default(),
        vec![],
    )
    .expect("recovery must succeed");

    // Registry must NOT be updated — the proposal is still in Voting status.
    let entry = replay
        .state
        .alg_entry(AlgId::MlDsa65)
        .expect("registry entry must exist");
    assert_eq!(
        entry.lifecycle,
        Lifecycle::Active,
        "lifecycle must remain Active — proposal is in Voting, not yet executed"
    );

    // A pending proposal must exist in Voting status.
    let proposals = replay.state.pending_proposals_in_order();
    assert_eq!(
        proposals.len(),
        1,
        "one pending proposal must exist after replay"
    );
    assert_eq!(
        proposals[0].status,
        pqc_types::governance::ProposalStatus::Voting,
        "proposal must be in Voting status"
    );
    assert_eq!(proposals[0].proposer, sender);

    // State root derived from replay must match the live-assembled root.
    assert_eq!(replay.state_root, chain.tip().unwrap().metadata.state_root);
    assert_eq!(replay.tip_hash, chain.tip_hash().unwrap().clone());
}

#[test]
fn verify_chain_consistency_accepts_valid_active_chain() {
    let (_, chain, _) = build_chain();
    verify_chain_consistency(&chain).expect("valid chain must verify");
}

// ── Blocks from the network: authorization is checked before execution ─────

/// A verifier that refuses every signature: stands in for "the signature in
/// this transaction does not verify".
struct RefuseAll;

impl pqc_crypto::SignatureVerifier for RefuseAll {
    fn verify(
        &self,
        _public_key: &pqc_crypto::PublicKey,
        _preimage: &[u8],
        signature: &pqc_crypto::Signature,
    ) -> Result<(), pqc_crypto::CryptoError> {
        Err(pqc_crypto::CryptoError::NotASigningAlgorithm(
            signature.alg_id,
        ))
    }
}

#[test]
fn remote_replay_accepts_blocks_whose_transactions_are_authorized() {
    let (genesis_state, chain, live_state) = build_chain();
    let blocks: Vec<_> = chain.blocks_in_order().into_iter().cloned().collect();

    let replay = super::replay_remote_blocks_from_state(
        &genesis_state,
        chain.anchor_prev_hash(),
        &blocks,
        FeeParams::default(),
        Default::default(),
        vec![],
        &pqc_crypto::sign::StubVerifier,
    )
    .expect("authorized transactions must replay");

    assert_eq!(replay.height, live_state.block_height());
    assert_eq!(replay.state_root, chain.tip().unwrap().metadata.state_root);
}

#[test]
fn remote_replay_rejects_a_block_with_a_signature_that_does_not_verify() {
    let (genesis_state, chain, _) = build_chain();
    let blocks: Vec<_> = chain.blocks_in_order().into_iter().cloned().collect();

    let err = super::replay_remote_blocks_from_state(
        &genesis_state,
        chain.anchor_prev_hash(),
        &blocks,
        FeeParams::default(),
        Default::default(),
        vec![],
        &RefuseAll,
    )
    .unwrap_err();

    assert!(matches!(
        err,
        ReplayError::TxNotAuthorized {
            height: 1,
            tx_index: 0,
            source: pqc_tx::TxError::SignatureInvalid,
        }
    ));
}

#[test]
fn remote_replay_rejects_a_block_signed_with_a_key_the_sender_does_not_have() {
    let (genesis_state, chain, _) = build_chain();
    let blocks: Vec<_> = chain.blocks_in_order().into_iter().cloned().collect();

    // Same history, but the sender's only key is a different version than the
    // one the transactions name: a block like this can only come from a
    // producer that did not check.
    let mut tampered_genesis = genesis_state.clone();
    let sender = Address([0xA1; 32]);
    let mut account = signer_account(sender, 10_000, 0, AlgId::MlDsa65);
    account.keys.0[0].key_version = 7;
    tampered_genesis.insert_account(account);

    let err = super::replay_remote_blocks_from_state(
        &tampered_genesis,
        chain.anchor_prev_hash(),
        &blocks,
        FeeParams::default(),
        Default::default(),
        vec![],
        &pqc_crypto::sign::StubVerifier,
    )
    .unwrap_err();

    assert!(matches!(
        err,
        ReplayError::TxNotAuthorized {
            height: 1,
            tx_index: 0,
            source: pqc_tx::TxError::KeyLookupFailed(_),
        }
    ));
}

// ── Rules version 8: a block cannot carry a transaction twice (G-08) ─────

/// The second block of `build_chain`, rewritten by a dishonest proposer to
/// carry the transaction of the first block again.
fn chain_with_a_replayed_transaction(
    header_version: u16,
) -> (StateStore, ChainStore, Vec<crate::StoredBlock>) {
    let (genesis_state, chain, _) = build_chain();
    let mut blocks: Vec<_> = chain.blocks_in_order().into_iter().cloned().collect();
    blocks[1].included_transactions = blocks[0].included_transactions.clone();
    blocks[1].block.tx_hashes = blocks[0].block.tx_hashes.clone();
    blocks[1].block.header.header_version = header_version;
    // A proposer that does this also writes roots and hash that agree with
    // what it put in the block.
    let tx_root = BlockHash(crate::engine::compute_tx_root(&blocks[1].block.tx_hashes));
    blocks[1].block.header.tx_root = tx_root.clone();
    blocks[1].metadata.tx_root = tx_root;
    blocks[1].metadata.block_hash = crate::engine::compute_block_hash(&blocks[1].block);
    (genesis_state, chain, blocks)
}

#[test]
fn v8_replay_refuses_a_block_that_carries_an_executed_transaction() {
    let (genesis_state, chain, blocks) =
        chain_with_a_replayed_transaction(pqc_types::RULES_VERSION_V8);

    let err = replay_blocks_from_genesis(
        &genesis_state,
        chain.anchor_prev_hash(),
        &blocks,
        FeeParams::default(),
        Default::default(),
        vec![],
    )
    .unwrap_err();

    assert!(
        matches!(
            err,
            ReplayError::ApplyFailed {
                height: 2,
                tx_index: 0,
                source: pqc_state::ApplyError::NonceMismatch {
                    expected: 1,
                    got: 0
                },
            }
        ),
        "got {err:?}"
    );
}

#[test]
fn before_v8_the_same_block_is_not_refused_for_its_nonce() {
    // What the rule closes: up to version 7 the execution does not look at
    // the nonce, so the transaction is applied a second time.
    let (genesis_state, chain, blocks) =
        chain_with_a_replayed_transaction(pqc_types::RULES_VERSION_V7);

    let outcome = replay_blocks_from_genesis(
        &genesis_state,
        chain.anchor_prev_hash(),
        &blocks,
        FeeParams::default(),
        Default::default(),
        vec![],
    );

    assert!(
        !matches!(
            outcome,
            Err(ReplayError::ApplyFailed { .. } | ReplayError::BlockHashMismatch { .. })
        ),
        "got {outcome:?}"
    );
}

#[test]
fn v8_proposer_leaves_out_a_transaction_already_executed() {
    use pqc_types::{Upgrade, UpgradeSchedule};

    const NS: u64 = 1_710_000_000 * 1_000_000_000;
    let sender = Address([0xA1; 32]);
    let recipient = Address([0x11; 32]);
    let mut genesis_state = StateStore::new();
    genesis_state.insert_account(signer_account(sender.clone(), 10_000, 0, AlgId::MlDsa65));

    // Versions 2 to 8 at heights 1 to 7: block 8 is built under version 8.
    let upgrades = UpgradeSchedule::new(
        (2..=8u16)
            .map(|v| Upgrade {
                rules_version: v,
                activation_height: u64::from(v) - 1,
            })
            .collect(),
    )
    .expect("schedule");
    let mut proposer = LocalProposer::new(
        [0x99; 32],
        LocalProposerConfig {
            assembly: AssemblyConfig {
                upgrades,
                ..AssemblyConfig::default()
            },
            initial_prev_hash: BlockHash([0x11; 32]),
        },
    );

    let tx = transfer_tx(sender.clone(), recipient, 0, 100, 0, 0x01, AlgId::MlDsa65);
    // The same transaction sits in a second pool, as it would on a node
    // that admitted it before the block that executed it arrived.
    let mut stale_pool = Mempool::new();
    admit(&mut stale_pool, &genesis_state, &tx);

    let mut state = genesis_state.clone();
    let mut pool = Mempool::new();
    admit(&mut pool, &state, &tx);
    proposer
        .run_once(&mut state, &mut pool, NS)
        .expect("block 1 with the transfer");
    for height in 2..=7u64 {
        proposer
            .run_once(&mut state, &mut pool, NS + height)
            .expect("empty block");
    }
    let before = state.get_account(&sender).unwrap().clone();
    assert_eq!(before.nonce, 1);

    let block_8 = proposer
        .run_once(&mut state, &mut stale_pool, NS + 8)
        .expect("block 8");

    assert_eq!(
        block_8.block.header.header_version,
        pqc_types::RULES_VERSION_V8
    );
    assert!(block_8.block.tx_hashes.is_empty(), "the replay is left out");
    let after = state.get_account(&sender).unwrap();
    assert_eq!((after.nonce, after.balance), (before.nonce, before.balance));
    assert_eq!(stale_pool.len(), 0, "and dropped from the pool");
}
