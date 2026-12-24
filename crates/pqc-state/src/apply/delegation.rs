// SPDX-License-Identifier: BUSL-1.1
//! Delegation and commission — rules version 13, ADR-109.
//!
//! - `Delegate`               — bond part of the sender's balance to a validator
//! - `Undelegate`             — start the unbonding of part of a delegation
//! - `ValidatorSetCommission` — the share of its fee earnings a validator keeps
//!
//! The checks are in [`check_delegate`], [`check_undelegate`] and
//! [`check_set_commission`], which mempool admission calls too: a
//! transaction execution would refuse is refused before it holds a nonce.

use crate::{error::ApplyError, store::StateStore};
use pqc_types::{
    account::Address,
    staking::{
        commission_change_allowed, DelegationPayload, PendingUndelegation, SetCommissionPayload,
        MAX_DELEGATORS_PER_VALIDATOR, MAX_UNBONDING_PER_DELEGATION, MAX_UNBONDING_PER_VALIDATOR,
        MIN_DELEGATION,
    },
    transaction::{MsgType, Transaction},
    validator::{unbonding_release_height, ValidatorStatus},
};

fn require_active(store: &StateStore) -> Result<(), ApplyError> {
    if pqc_types::delegation(store.rules_version()) {
        Ok(())
    } else {
        Err(ApplyError::DelegationNotActive)
    }
}

fn decode_delegation(payload: &[u8]) -> Result<DelegationPayload, ApplyError> {
    DelegationPayload::decode(payload).map_err(ApplyError::PayloadDecode)
}

/// Would execution accept this `Delegate` of `sender` against `store`?
pub fn check_delegate(
    store: &StateStore,
    sender: &Address,
    payload: &DelegationPayload,
) -> Result<(), ApplyError> {
    require_active(store)?;
    if payload.amount == 0 {
        return Err(ApplyError::DelegationAmountZero);
    }
    let validator = Address(payload.validator);
    if *sender == validator {
        return Err(ApplyError::DelegationToSelf);
    }
    let record = store
        .get_validator(&validator)
        .ok_or(ApplyError::DelegationValidatorNotFound)?;
    if record.tombstoned
        || !matches!(
            record.status,
            ValidatorStatus::Candidate | ValidatorStatus::Active
        )
    {
        return Err(ApplyError::DelegationValidatorNotOpen);
    }
    let staking = store.validator_staking(&validator);
    let existing = staking
        .and_then(|s| s.delegations.get(&sender.0).copied())
        .unwrap_or(0);
    if existing == 0 {
        if payload.amount < MIN_DELEGATION {
            return Err(ApplyError::DelegationTooSmall {
                minimum: MIN_DELEGATION,
            });
        }
        if staking.map_or(0, |s| s.delegations.len()) >= MAX_DELEGATORS_PER_VALIDATOR {
            return Err(ApplyError::DelegatorsFull {
                max: MAX_DELEGATORS_PER_VALIDATOR,
            });
        }
    }
    let balance = store.get_account(sender).map_or(0, |a| a.balance);
    if balance < payload.amount {
        return Err(ApplyError::InsufficientFunds);
    }
    Ok(())
}

/// Would execution accept this `Undelegate` of `sender` against `store`?
pub fn check_undelegate(
    store: &StateStore,
    sender: &Address,
    payload: &DelegationPayload,
) -> Result<(), ApplyError> {
    require_active(store)?;
    if payload.amount == 0 {
        return Err(ApplyError::DelegationAmountZero);
    }
    let validator = Address(payload.validator);
    let staking = store.validator_staking(&validator);
    let delegated = staking
        .and_then(|s| s.delegations.get(&sender.0).copied())
        .unwrap_or(0);
    if delegated < payload.amount {
        return Err(ApplyError::DelegationNotFound { delegated });
    }
    let left = delegated - payload.amount;
    if left != 0 && left < MIN_DELEGATION {
        return Err(ApplyError::DelegationTooSmall {
            minimum: MIN_DELEGATION,
        });
    }
    let pending = staking.map_or(&[][..], |s| s.unbonding.as_slice());
    if pending.len() >= MAX_UNBONDING_PER_VALIDATOR {
        return Err(ApplyError::UnbondingFull(format!(
            "{MAX_UNBONDING_PER_VALIDATOR} undelegations from this validator are pending"
        )));
    }
    if pending.iter().filter(|e| e.delegator == sender.0).count() >= MAX_UNBONDING_PER_DELEGATION {
        return Err(ApplyError::UnbondingFull(format!(
            "{MAX_UNBONDING_PER_DELEGATION} undelegations of this account from this validator \
             are pending; wait for the first to be released"
        )));
    }
    Ok(())
}

/// Would execution accept this `ValidatorSetCommission` of `sender`?
pub fn check_set_commission(
    store: &StateStore,
    sender: &Address,
    payload: &SetCommissionPayload,
) -> Result<(), ApplyError> {
    require_active(store)?;
    let record = store
        .get_validator(sender)
        .ok_or(ApplyError::CommissionValidatorNotEligible)?;
    if record.tombstoned || record.status == ValidatorStatus::Exited {
        return Err(ApplyError::CommissionValidatorNotEligible);
    }
    let staking = store.validator_staking(sender);
    let current = staking.map_or(pqc_types::staking::DEFAULT_COMMISSION_BPS, |s| {
        s.commission()
    });
    let changed_at = staking.and_then(|s| s.commission_changed_at);
    commission_change_allowed(
        current,
        changed_at,
        payload.commission_bps,
        store.block_height(),
    )
    .map_err(ApplyError::CommissionRefused)
}

/// Apply a `Delegate` transaction.
pub fn apply_delegate(store: &mut StateStore, tx: &Transaction) -> Result<(), ApplyError> {
    require_active(store)?;
    let payload = decode_delegation(&tx.payload)?;
    check_delegate(store, &tx.sender, &payload)?;
    {
        let sender = store
            .get_account_mut(&tx.sender)
            .ok_or(ApplyError::InsufficientFunds)?;
        sender.balance -= payload.amount;
    }
    store.commit_account_mutation(&tx.sender);
    let validator = Address(payload.validator);
    let mut staking = store
        .validator_staking(&validator)
        .cloned()
        .unwrap_or_default();
    let entry = staking.delegations.entry(tx.sender.0).or_insert(0);
    *entry = entry.saturating_add(payload.amount);
    store.set_validator_staking(&validator, staking);
    Ok(())
}

/// Apply an `Undelegate` transaction: the amount leaves the delegation and
/// returns to the sender at the end of the block of
/// [`unbonding_release_height`], counted from the state height.
pub fn apply_undelegate(store: &mut StateStore, tx: &Transaction) -> Result<(), ApplyError> {
    require_active(store)?;
    let payload = decode_delegation(&tx.payload)?;
    check_undelegate(store, &tx.sender, &payload)?;
    let validator = Address(payload.validator);
    let mut staking = store
        .validator_staking(&validator)
        .cloned()
        .unwrap_or_default();
    let left = staking
        .delegations
        .get(&tx.sender.0)
        .copied()
        .unwrap_or(0)
        .saturating_sub(payload.amount);
    if left == 0 {
        staking.delegations.remove(&tx.sender.0);
    } else {
        staking.delegations.insert(tx.sender.0, left);
    }
    let start_height = store.block_height();
    staking.push_unbonding(PendingUndelegation {
        delegator: tx.sender.0,
        amount: payload.amount,
        start_height,
        release_height: unbonding_release_height(store.rules_version(), start_height),
    });
    store.set_validator_staking(&validator, staking);
    Ok(())
}

/// Apply a `ValidatorSetCommission` transaction.
pub fn apply_set_commission(store: &mut StateStore, tx: &Transaction) -> Result<(), ApplyError> {
    require_active(store)?;
    let payload = SetCommissionPayload::decode(&tx.payload).map_err(ApplyError::PayloadDecode)?;
    check_set_commission(store, &tx.sender, &payload)?;
    let mut staking = store
        .validator_staking(&tx.sender)
        .cloned()
        .unwrap_or_default();
    staking.commission_bps = Some(payload.commission_bps);
    staking.commission_changed_at = Some(store.block_height());
    store.set_validator_staking(&tx.sender, staking);
    Ok(())
}

/// The check mempool admission runs for a staking transaction, `None` for
/// any other message type.
pub fn admission_check(store: &StateStore, tx: &Transaction) -> Option<Result<(), ApplyError>> {
    let run = || -> Result<(), ApplyError> {
        require_active(store)?;
        match tx.msg_type {
            MsgType::Delegate => {
                let payload = decode_delegation(&tx.payload)?;
                check_delegate(store, &tx.sender, &payload)?;
                // Admission also counts the fees the sender signed.
                let balance = store.get_account(&tx.sender).map_or(0, |a| a.balance);
                let fees = u128::from(tx.fee).saturating_add(u128::from(tx.fee_tip));
                if balance < payload.amount.saturating_add(fees) {
                    return Err(ApplyError::InsufficientFunds);
                }
                Ok(())
            }
            MsgType::Undelegate => {
                check_undelegate(store, &tx.sender, &decode_delegation(&tx.payload)?)
            }
            _ => check_set_commission(
                store,
                &tx.sender,
                &SetCommissionPayload::decode(&tx.payload).map_err(ApplyError::PayloadDecode)?,
            ),
        }
    };
    matches!(
        tx.msg_type,
        MsgType::Delegate | MsgType::Undelegate | MsgType::ValidatorSetCommission
    )
    .then(run)
}

/// Credit `amount` a validator earned from the fees of a block (ADR-109
/// §5): from rules version 13, shared with its delegators by
/// [`pqc_types::staking::split_earning`]; before, or without delegations,
/// all to the validator.
pub(crate) fn credit_earning(
    store: &mut StateStore,
    validator: &Address,
    amount: u128,
    credit: fn(&mut StateStore, &Address, u128),
) {
    let shared = pqc_types::delegation(store.rules_version())
        .then(|| store.validator_staking(validator))
        .flatten()
        .filter(|s| !s.delegations.is_empty())
        .map(|s| (s.commission(), s.delegations.clone()));
    let Some((commission, delegations)) = shared else {
        credit(store, validator, amount);
        return;
    };
    let self_bond = store.get_validator(validator).map_or(0, |v| v.self_bond);
    let (own, parts) =
        pqc_types::staking::split_earning(amount, self_bond, commission, &delegations);
    credit(store, validator, own);
    for (delegator, part) in parts {
        credit(store, &Address(delegator), part);
    }
}

/// Rules version 13 (ADR-109 §7): a slash of `fraction_bps` on `validator`
/// for evidence of height `evidence_height` also takes that fraction of
/// every bonded delegation to it and of every pending undelegation from it
/// that started at or after `evidence_height`. Returns the total taken.
pub(crate) fn slash_delegations(
    store: &mut StateStore,
    validator: &Address,
    fraction_bps: u128,
    evidence_height: u64,
) -> u128 {
    if !pqc_types::delegation(store.rules_version()) {
        return 0;
    }
    let Some(mut staking) = store.validator_staking(validator).cloned() else {
        return 0;
    };
    let take = |amount: u128| {
        pqc_types::staking::mul_div(amount, fraction_bps.min(10_000), 10_000).min(amount)
    };
    let mut total: u128 = 0;
    for amount in staking.delegations.values_mut() {
        let t = take(*amount);
        *amount -= t;
        total = total.saturating_add(t);
    }
    staking.delegations.retain(|_, a| *a > 0);
    for entry in staking
        .unbonding
        .iter_mut()
        .filter(|e| e.start_height >= evidence_height)
    {
        let t = take(entry.amount);
        entry.amount -= t;
        total = total.saturating_add(t);
    }
    staking.unbonding.retain(|e| e.amount > 0);
    store.set_validator_staking(validator, staking);
    total
}
