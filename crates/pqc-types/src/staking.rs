// SPDX-License-Identifier: Apache-2.0
//! Delegation and open validator entry — rules version 13, ADR-109.
//!
//! The payloads of `Delegate` (`0x0408`), `Undelegate` (`0x0409`) and
//! `ValidatorSetCommission` (`0x040A`), the per-validator staking record
//! that state category `0x19` commits to, the parameters the rules fix, and
//! the split of a validator's fee earnings between it and its delegators.
//!
//! Votes still count one per validator: stake decides admission, removal
//! of a validator that entered on stake, and how fees are shared. Every
//! amount is in venom of a test network: no value, no issuance.

use std::collections::BTreeMap;

use ciborium::value::Value;

/// Smallest self-bond of a `ValidatorRegister` from rules version 13: one
/// hundredth of [`crate::validator::VALIDATOR_MIN_SELF_BOND`]. The rest of
/// the stake a validator needs to enter can come from delegators.
pub const VALIDATOR_MIN_SELF_BOND_V13: u128 = 10_000_000_000;

/// Stake (self-bond plus delegations) a candidate needs to become active
/// from rules version 13, and that a validator which entered under version
/// 13 must keep to stay active. The floor of rules version 4.
pub const VALIDATOR_MIN_POWER: u128 = 1_000_000_000_000;

/// Smallest new delegation, and smallest amount a delegation may keep
/// after an undelegation that does not empty it: one faucet drip.
pub const MIN_DELEGATION: u128 = 10_000_000;

/// Most delegators bonded to one validator at once.
pub const MAX_DELEGATORS_PER_VALIDATOR: usize = 64;

/// Most pending undelegations of one delegator from one validator.
pub const MAX_UNBONDING_PER_DELEGATION: usize = 4;

/// Most pending undelegations from one validator, all delegators together.
pub const MAX_UNBONDING_PER_VALIDATOR: usize = 256;

/// Commission of a validator that never set one, in basis points (10 %).
pub const DEFAULT_COMMISSION_BPS: u16 = 1_000;

/// Highest commission, in basis points (50 %).
pub const MAX_COMMISSION_BPS: u16 = 5_000;

/// Largest change of the commission in one `ValidatorSetCommission`, in
/// basis points.
pub const MAX_COMMISSION_STEP_BPS: u16 = 500;

/// Blocks between two commission changes: one day of six-second blocks.
pub const COMMISSION_CHANGE_INTERVAL_BLOCKS: u64 = 14_400;

/// Most candidates that become active at one activation height under rules
/// version 13.
pub const ACTIVATIONS_PER_PERIOD_V13: usize = 1;

/// From rules version 14, blocks a validator that entered on stake may go
/// without being the proposer of one before it leaves the set (ADR-110):
/// half a day of six-second blocks, 300 turns in a set of 24.
#[cfg(not(feature = "test-short-liveness"))]
pub const LIVENESS_WINDOW_BLOCKS: u64 = 7_200;
/// Test builds only.
#[cfg(feature = "test-short-liveness")]
pub const LIVENESS_WINDOW_BLOCKS: u64 = 60;

const BPS: u128 = 10_000;

/// Payload of `Delegate` and `Undelegate`. CBOR map, both keys, in this
/// order, nothing else:
/// - 1: `validator` (bstr, 32 bytes — the validator's operator address)
/// - 2: `amount` (bstr, 16 bytes, big-endian u128)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationPayload {
    pub validator: [u8; 32],
    pub amount: u128,
}

/// Payload of `ValidatorSetCommission`. CBOR map with the single key
/// 1: `commission_bps` (uint, at most [`MAX_COMMISSION_BPS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetCommissionPayload {
    pub commission_bps: u16,
}

fn encode_value(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    // Writing to a `Vec` cannot fail.
    let _ = ciborium::ser::into_writer(value, &mut out);
    out
}

fn key_is(k: &Value, n: i64) -> bool {
    matches!(k, Value::Integer(i) if *i == n.into())
}

impl DelegationPayload {
    /// Deterministic CBOR encoding.
    pub fn encode(&self) -> Vec<u8> {
        encode_value(&Value::Map(vec![
            (
                Value::Integer(1i64.into()),
                Value::Bytes(self.validator.to_vec()),
            ),
            (
                Value::Integer(2i64.into()),
                Value::Bytes(self.amount.to_be_bytes().to_vec()),
            ),
        ]))
    }

    /// Strict decoding: the two fields in order, nothing else, and the
    /// bytes are the canonical encoding.
    pub fn decode(payload: &[u8]) -> Result<Self, String> {
        let value: Value =
            ciborium::de::from_reader(payload).map_err(|e| format!("CBOR parse error: {e}"))?;
        let Value::Map(entries) = value else {
            return Err("payload must be a CBOR map".into());
        };
        let [(k1, v1), (k2, v2)] = entries.as_slice() else {
            return Err("payload must have exactly the fields 1, 2".into());
        };
        if !(key_is(k1, 1) && key_is(k2, 2)) {
            return Err("payload fields must be 1, 2 in this order".into());
        }
        let validator = match v1 {
            Value::Bytes(b) => <[u8; 32]>::try_from(b.as_slice())
                .map_err(|_| "validator must be 32 bytes".to_string())?,
            _ => return Err("validator must be a byte string".into()),
        };
        let amount = match v2 {
            Value::Bytes(b) => u128::from_be_bytes(
                <[u8; 16]>::try_from(b.as_slice())
                    .map_err(|_| "amount must be 16 bytes".to_string())?,
            ),
            _ => return Err("amount must be a byte string".into()),
        };
        let decoded = Self { validator, amount };
        if decoded.encode() != payload {
            return Err("payload is not in the canonical encoding".into());
        }
        Ok(decoded)
    }
}

impl SetCommissionPayload {
    /// Deterministic CBOR encoding.
    pub fn encode(&self) -> Vec<u8> {
        encode_value(&Value::Map(vec![(
            Value::Integer(1i64.into()),
            Value::Integer(self.commission_bps.into()),
        )]))
    }

    /// Strict decoding: the one field, nothing else, canonical bytes.
    pub fn decode(payload: &[u8]) -> Result<Self, String> {
        let value: Value =
            ciborium::de::from_reader(payload).map_err(|e| format!("CBOR parse error: {e}"))?;
        let Value::Map(entries) = value else {
            return Err("payload must be a CBOR map".into());
        };
        let [(k1, v1)] = entries.as_slice() else {
            return Err("payload must have exactly the field 1".into());
        };
        if !key_is(k1, 1) {
            return Err("payload field must be 1".into());
        }
        let commission_bps = match v1 {
            Value::Integer(i) => u16::try_from(i128::from(*i))
                .map_err(|_| "commission_bps must fit in 16 bits".to_string())?,
            _ => return Err("commission_bps must be an integer".into()),
        };
        let decoded = Self { commission_bps };
        if decoded.encode() != payload {
            return Err("payload is not in the canonical encoding".into());
        }
        Ok(decoded)
    }
}

/// An undelegation waiting for the unbonding period.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingUndelegation {
    pub delegator: [u8; 32],
    pub amount: u128,
    /// State height the undelegation was applied to.
    pub start_height: u64,
    /// The block at whose end the amount returns to the delegator.
    pub release_height: u64,
}

/// What category `0x19` holds for one validator.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidatorStaking {
    /// `None`: never set, [`DEFAULT_COMMISSION_BPS`] applies.
    pub commission_bps: Option<u16>,
    /// Height of the block that last changed the commission.
    pub commission_changed_at: Option<u64>,
    /// The validator became active under rules version 13 and must keep
    /// [`VALIDATOR_MIN_POWER`] to stay active.
    pub entered_on_stake: bool,
    /// Rules version 14: height of the last block this validator proposed,
    /// or from which its silence counts (it entered, or version 14 began).
    /// Written only for an active validator that entered on stake, and
    /// meaningful only while it is active.
    pub last_proposed_height: Option<u64>,
    /// Bonded delegations by delegator address; no zero amounts.
    pub delegations: BTreeMap<[u8; 32], u128>,
    /// Pending undelegations, in (release height, delegator, start height)
    /// order.
    pub unbonding: Vec<PendingUndelegation>,
}

impl ValidatorStaking {
    /// The commission in force.
    pub fn commission(&self) -> u16 {
        self.commission_bps.unwrap_or(DEFAULT_COMMISSION_BPS)
    }

    /// Sum of the bonded delegations.
    pub fn delegated(&self) -> u128 {
        self.delegations
            .values()
            .fold(0u128, |acc, d| acc.saturating_add(*d))
    }

    /// Nothing worth a leaf: the record can be dropped from the state.
    pub fn is_empty(&self) -> bool {
        self.commission_bps.is_none()
            && !self.entered_on_stake
            && self.delegations.is_empty()
            && self.unbonding.is_empty()
    }

    /// Insert a pending undelegation at its place in the order.
    pub fn push_unbonding(&mut self, entry: PendingUndelegation) {
        let key = |e: &PendingUndelegation| (e.release_height, e.delegator, e.start_height);
        let at = self.unbonding.partition_point(|e| key(e) <= key(&entry));
        self.unbonding.insert(at, entry);
    }

    /// The canonical bytes the leaf of category `0x19` hashes.
    pub fn leaf_payload(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self.commission_bps {
            Some(c) => {
                out.push(1);
                out.extend_from_slice(&c.to_be_bytes());
            }
            None => out.push(0),
        }
        match self.commission_changed_at {
            Some(h) => {
                out.push(1);
                out.extend_from_slice(&h.to_be_bytes());
            }
            None => out.push(0),
        }
        out.push(u8::from(self.entered_on_stake));
        out.extend_from_slice(&(self.delegations.len() as u64).to_be_bytes());
        for (delegator, amount) in &self.delegations {
            out.extend_from_slice(delegator);
            out.extend_from_slice(&amount.to_be_bytes());
        }
        out.extend_from_slice(&(self.unbonding.len() as u64).to_be_bytes());
        for e in &self.unbonding {
            out.extend_from_slice(&e.delegator);
            out.extend_from_slice(&e.amount.to_be_bytes());
            out.extend_from_slice(&e.start_height.to_be_bytes());
            out.extend_from_slice(&e.release_height.to_be_bytes());
        }
        // Appended from rules version 14 only: a record without it has the
        // bytes it had under version 13.
        if let Some(h) = self.last_proposed_height {
            out.push(1);
            out.extend_from_slice(&h.to_be_bytes());
        }
        out
    }

    /// Has this validator been silent for the whole window at the end of
    /// block `height`?
    pub fn silent_at(&self, height: u64) -> bool {
        self.last_proposed_height
            .is_some_and(|last| height.saturating_sub(last) >= LIVENESS_WINDOW_BLOCKS)
    }

    /// The activation height at which it leaves if it proposes nothing
    /// more.
    pub fn silent_exit_height(&self) -> Option<u64> {
        let period = crate::VALIDATOR_ACTIVATION_PERIOD_BLOCKS;
        self.last_proposed_height
            .and_then(|last| last.checked_add(LIVENESS_WINDOW_BLOCKS))
            .and_then(|h| h.checked_next_multiple_of(period))
    }
}

/// Is `next` a commission a validator may set now, from `current` last
/// changed at `changed_at`, at state height `height`?
pub fn commission_change_allowed(
    current: u16,
    changed_at: Option<u64>,
    next: u16,
    height: u64,
) -> Result<(), String> {
    if next > MAX_COMMISSION_BPS {
        return Err(format!(
            "commission {next} bps is above the maximum {MAX_COMMISSION_BPS}"
        ));
    }
    if current.abs_diff(next) > MAX_COMMISSION_STEP_BPS {
        return Err(format!(
            "commission may change by at most {MAX_COMMISSION_STEP_BPS} bps at once \
             ({current} -> {next})"
        ));
    }
    if let Some(at) = changed_at {
        let next_allowed = at.saturating_add(COMMISSION_CHANGE_INTERVAL_BLOCKS);
        if height < next_allowed {
            return Err(format!(
                "commission changed at height {at}: next change from height {next_allowed}"
            ));
        }
    }
    Ok(())
}

/// `⌊a × b / d⌋` with an exact 256-bit product. `d` must not be zero; the
/// result must fit in 128 bits (it does whenever `b <= d`), otherwise it
/// saturates.
pub fn mul_div(a: u128, b: u128, d: u128) -> u128 {
    if d == 0 {
        return 0;
    }
    // 256-bit product as (hi, lo) from 64-bit limbs.
    let mask = u128::from(u64::MAX);
    let (a1, a0) = (a >> 64, a & mask);
    let (b1, b0) = (b >> 64, b & mask);
    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;
    let mid = (p00 >> 64) + (p01 & mask) + (p10 & mask);
    let lo = (p00 & mask) | (mid << 64);
    let hi = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    if hi == 0 {
        return lo / d;
    }
    if hi >= d {
        return u128::MAX;
    }
    // Long division of (hi, lo) by d, one bit at a time; the remainder
    // stays below d, so with the carry bit it never loses a bit.
    let mut rem = hi;
    let mut q: u128 = 0;
    for i in (0..128).rev() {
        let carry = rem >> 127;
        rem = (rem << 1) | ((lo >> i) & 1);
        q <<= 1;
        if carry == 1 || rem >= d {
            rem = rem.wrapping_sub(d);
            q |= 1;
        }
    }
    q
}

/// How a validator's earning `amount` is shared (ADR-109 §5): the
/// commission and the remainder of the floors stay with the validator, the
/// rest goes to the delegators in proportion to their delegation over the
/// validator's power `self_bond + Σ delegations`. Returns the validator's
/// part and the delegators' parts in address order (zero parts left out).
/// The parts add up to `amount`.
pub fn split_earning(
    amount: u128,
    self_bond: u128,
    commission_bps: u16,
    delegations: &BTreeMap<[u8; 32], u128>,
) -> (u128, Vec<([u8; 32], u128)>) {
    let delegated = delegations
        .values()
        .fold(0u128, |acc, d| acc.saturating_add(*d));
    let power = self_bond.saturating_add(delegated);
    if amount == 0 || delegated == 0 || power == 0 {
        return (amount, Vec::new());
    }
    let commission = mul_div(amount, u128::from(commission_bps.min(10_000)), BPS);
    let shared = amount - commission;
    let mut paid: u128 = 0;
    let mut parts = Vec::with_capacity(delegations.len());
    for (delegator, d) in delegations {
        let part = mul_div(shared, *d, power);
        if part > 0 {
            paid += part;
            parts.push((*delegator, part));
        }
    }
    (amount - paid, parts)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn mul_div_is_exact() {
        assert_eq!(mul_div(10, 3, 4), 7);
        assert_eq!(mul_div(0, u128::MAX, 1), 0);
        assert_eq!(mul_div(u128::MAX, u128::MAX, u128::MAX), u128::MAX);
        assert_eq!(mul_div(u128::MAX, 7, 7), u128::MAX);
        assert_eq!(mul_div(u128::MAX, 1, 2), u128::MAX / 2);
        let big = 1u128 << 100;
        assert_eq!(mul_div(big, big, big), big);
        assert_eq!(mul_div(big, (1 << 90) + 3, 1 << 95), (1u128 << 95) + 96);
        assert_eq!(mul_div(u128::MAX, u128::MAX - 1, u128::MAX), u128::MAX - 1);
        assert_eq!(mul_div(5, 5, 0), 0);
        // Results above 128 bits saturate.
        assert_eq!(mul_div(u128::MAX, 2, 1), u128::MAX);
        // Against the naive product where it fits.
        for (a, b, d) in [
            (123_456_789u128, 987_654_321u128, 1_000_007u128),
            (1 << 63, 1 << 63, 3),
        ] {
            assert_eq!(mul_div(a, b, d), a * b / d);
        }
    }

    #[test]
    fn the_split_adds_up_and_follows_the_stake() {
        let mut delegations = BTreeMap::new();
        delegations.insert([1u8; 32], 300u128);
        delegations.insert([2u8; 32], 100u128);
        // power 1 000, commission 10 %: of 1 000, 100 stays; 900 shared:
        // 270 and 90 to the delegators, 540 + 100 to the validator.
        let (own, parts) = split_earning(1_000, 600, 1_000, &delegations);
        assert_eq!(parts, vec![([1u8; 32], 270), ([2u8; 32], 90)]);
        assert_eq!(own, 640);
        // Rounding goes to the validator; nothing is created or lost.
        let (own, parts) = split_earning(7, 1, 0, &delegations);
        let total: u128 = own + parts.iter().map(|(_, p)| p).sum::<u128>();
        assert_eq!(total, 7);
        // No delegation: everything to the validator.
        assert_eq!(split_earning(9, 5, 1_000, &BTreeMap::new()), (9, vec![]));
        // Huge figures do not overflow.
        let mut huge = BTreeMap::new();
        huge.insert([3u8; 32], u128::MAX / 2);
        let (own, parts) = split_earning(u128::MAX / 4, u128::MAX / 2, 0, &huge);
        assert_eq!(own + parts[0].1, u128::MAX / 4);
    }

    #[test]
    fn commission_changes_are_bounded_and_spaced() {
        assert!(commission_change_allowed(1_000, None, 1_500, 0).is_ok());
        assert!(commission_change_allowed(1_000, None, 1_501, 0).is_err());
        assert!(commission_change_allowed(1_000, None, 499, 0).is_err());
        assert!(commission_change_allowed(4_800, None, 5_001, 0).is_err());
        assert!(commission_change_allowed(1_000, Some(100), 1_100, 14_499).is_err());
        assert!(commission_change_allowed(1_000, Some(100), 1_100, 14_500).is_ok());
    }

    #[test]
    fn payloads_have_one_encoding() {
        let p = DelegationPayload {
            validator: [7u8; 32],
            amount: 12_345,
        };
        assert_eq!(DelegationPayload::decode(&p.encode()).unwrap(), p);
        let c = SetCommissionPayload {
            commission_bps: 1_200,
        };
        assert_eq!(SetCommissionPayload::decode(&c.encode()).unwrap(), c);
        // A short amount, a missing field, an extra field are refused.
        let short = encode_value(&Value::Map(vec![
            (Value::Integer(1i64.into()), Value::Bytes(vec![7u8; 32])),
            (Value::Integer(2i64.into()), Value::Bytes(vec![1u8; 8])),
        ]));
        assert!(DelegationPayload::decode(&short).is_err());
        let one = encode_value(&Value::Map(vec![(
            Value::Integer(1i64.into()),
            Value::Bytes(vec![7u8; 32]),
        )]));
        assert!(DelegationPayload::decode(&one).is_err());
        let extra = encode_value(&Value::Map(vec![
            (Value::Integer(1i64.into()), Value::Integer(5i64.into())),
            (Value::Integer(2i64.into()), Value::Integer(5i64.into())),
        ]));
        assert!(SetCommissionPayload::decode(&extra).is_err());
    }

    #[test]
    fn unbonding_entries_stay_in_order() {
        let mut s = ValidatorStaking::default();
        for (d, h) in [(3u8, 50u64), (1, 70), (2, 50), (1, 10)] {
            s.push_unbonding(PendingUndelegation {
                delegator: [d; 32],
                amount: 1,
                start_height: h,
                release_height: h + 5,
            });
        }
        let order: Vec<(u64, u8)> = s
            .unbonding
            .iter()
            .map(|e| (e.release_height, e.delegator[0]))
            .collect();
        assert_eq!(order, vec![(15, 1), (55, 2), (55, 3), (75, 1)]);
        assert!(!s.is_empty());
        assert!(ValidatorStaking::default().is_empty());
    }
}
