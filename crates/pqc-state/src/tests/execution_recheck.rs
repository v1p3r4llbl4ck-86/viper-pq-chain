// SPDX-License-Identifier: BUSL-1.1
//! Rules version 8: nonce and signed fee are checked again at execution
//! (KNOWN-ISSUES G-08 and G-12).

use super::*;
use crate::apply::ExecutionResult;
use crate::error::ApplyError;
use pqc_types::{RULES_VERSION_V7, RULES_VERSION_V8};

const SENDER: Address = Address([0xAA; 32]);
const RECIPIENT: Address = Address([0xBB; 32]);

fn transfer(nonce: u64, fee: u64) -> Transaction {
    Transaction {
        tx_version: 1,
        chain_id: CHAIN_ID.to_vec(),
        msg_type: MsgType::TokenTransfer,
        sender: SENDER,
        nonce,
        fee,
        fee_tip: 0,
        gas_limit: 100_000,
        payload: transfer_payload(&RECIPIENT, 500),
        sig_alg_id: AlgId::MlDsa65,
        sig_key_version: 1,
        signature: vec![0u8; 3_309],
    }
}

fn store_with_sender(rules_version: u16) -> StateStore {
    let mut store = StateStore::new();
    store.set_rules_version(rules_version);
    let mut sender = creator_account(SENDER, 0);
    sender.balance = 10_000;
    store.insert_account(sender);
    store
}

fn apply(
    store: &mut StateStore,
    tx: &Transaction,
    base_fee: u64,
) -> Result<ExecutionResult, ApplyError> {
    apply_tx(
        store,
        tx,
        ExecutionContext {
            tx_bytes_len: encode_tx(tx).unwrap().len(),
            fee_params: FeeParams {
                base_fee,
                ..FeeParams::default()
            },
        },
    )
}

#[test]
fn v8_refuses_a_transaction_already_executed() {
    let mut store = store_with_sender(RULES_VERSION_V8);
    let tx = transfer(0, 100);
    apply(&mut store, &tx, 100).expect("first execution");
    let root_after_first = store.state_root();

    let err = apply(&mut store, &tx, 100).expect_err("the same transaction again");
    assert_eq!(
        err,
        ApplyError::NonceMismatch {
            expected: 1,
            got: 0
        }
    );
    assert_eq!(
        store.state_root(),
        root_after_first,
        "a refused transaction changes nothing"
    );
    assert_eq!(store.get_account(&SENDER).unwrap().balance, 9_400);
}

#[test]
fn v7_still_executes_it_twice() {
    // The behaviour the rule closes; blocks before the activation height
    // must replay exactly as they were executed.
    let mut store = store_with_sender(RULES_VERSION_V7);
    let tx = transfer(0, 100);
    apply(&mut store, &tx, 100).expect("first execution");
    apply(&mut store, &tx, 100).expect("version 7 does not look at the nonce");
    assert_eq!(store.get_account(&SENDER).unwrap().balance, 8_800);
    assert_eq!(store.get_account(&SENDER).unwrap().nonce, 2);
}

#[test]
fn v8_refuses_a_nonce_from_the_future() {
    let mut store = store_with_sender(RULES_VERSION_V8);
    let err = apply(&mut store, &transfer(3, 100), 100).expect_err("nonce 3 on a fresh account");
    assert_eq!(
        err,
        ApplyError::NonceMismatch {
            expected: 0,
            got: 3
        }
    );
}

#[test]
fn v8_refuses_out_of_gas_replay_too() {
    // The out-of-gas path charges the whole fee and advances the nonce: it
    // must sit behind the nonce check as well.
    let mut store = store_with_sender(RULES_VERSION_V8);
    let mut tx = transfer(0, 100);
    tx.gas_limit = 1;
    let first = apply(&mut store, &tx, 100).expect("reverted, charged");
    assert_eq!(first.status, ExecutionStatus::RevertedOutOfGas);
    let err = apply(&mut store, &tx, 100).expect_err("again");
    assert_eq!(
        err,
        ApplyError::NonceMismatch {
            expected: 1,
            got: 0
        }
    );
    assert_eq!(store.get_account(&SENDER).unwrap().balance, 9_900);
}

#[test]
fn v8_does_not_charge_more_than_the_fee_signed() {
    let mut store = store_with_sender(RULES_VERSION_V8);
    let root_before = store.state_root();
    // Signed when the base fee was 100; executed when it is 150.
    let tx = transfer(0, 100);
    let err = apply(&mut store, &tx, 150).expect_err("cost above the signed fee");
    assert_eq!(
        err,
        ApplyError::FeeExceedsSigned {
            signed: 100,
            cost: 150
        }
    );
    assert_eq!(store.state_root(), root_before);
    let sender = store.get_account(&SENDER).unwrap();
    assert_eq!((sender.balance, sender.nonce), (10_000, 0));

    // The same transaction once the base fee is back.
    let result = apply(&mut store, &tx, 100).expect("covered again");
    assert_eq!(result.fee_charged, 100);
}

#[test]
fn v7_charges_above_the_signed_fee() {
    let mut store = store_with_sender(RULES_VERSION_V7);
    let result = apply(&mut store, &transfer(0, 100), 150).expect("version 7 does not compare");
    assert_eq!(result.fee_charged, 150);
}

#[test]
fn v8_still_refunds_a_fee_above_the_cost() {
    let mut store = store_with_sender(RULES_VERSION_V8);
    let result = apply(&mut store, &transfer(0, 500), 100).expect("applies");
    assert_eq!((result.fee_charged, result.fee_refund), (100, 400));
}
