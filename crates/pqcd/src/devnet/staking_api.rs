// SPDX-License-Identifier: BUSL-1.1
//! Read routes for delegation (ADR-109, rules version 13).
//!
//! - `GET /v1/validators/{address}/delegations` — a validator's stake:
//!   self-bond, delegations, pending undelegations, commission.
//! - `GET /v1/accounts/{address}/delegations` — an account's delegations
//!   and pending undelegations, across validators.
//!
//! Amounts are decimal strings of venom (test coins). Both routes answer
//! with empty lists before rules version 13.

use axum::{
    extract::{Path as AxumPath, State},
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use pqc_types::staking::{ValidatorStaking, DEFAULT_COMMISSION_BPS};

use super::{read_api::parse_address_hex, SharedLiveNodeState};

fn bad_address(raw: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": { "code": "INVALID_ADDRESS",
                       "message": format!("address must be 64-char hex; got {raw:?}") }
        })),
    )
        .into_response()
}

fn unbonding_json(st: &ValidatorStaking, only: Option<[u8; 32]>) -> Vec<serde_json::Value> {
    st.unbonding
        .iter()
        .filter(|e| only.is_none_or(|d| d == e.delegator))
        .map(|e| {
            serde_json::json!({
                "delegator": hex::encode(e.delegator),
                "amount": e.amount.to_string(),
                "start_height": e.start_height,
                "release_height": e.release_height,
            })
        })
        .collect()
}

/// `GET /v1/validators/{address}/delegations`.
pub(super) async fn handle_validator_delegations(
    AxumPath(addr_hex): AxumPath<String>,
    State(state): State<SharedLiveNodeState>,
) -> Response {
    let Some(addr) = parse_address_hex(&addr_hex) else {
        return bad_address(&addr_hex);
    };
    let guard = state.lock().await;
    let Some(validator) = guard.state.get_validator(&addr) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": { "code": "NOT_FOUND", "message": "no validator at this address" }
            })),
        )
            .into_response();
    };
    let empty = ValidatorStaking::default();
    let st = guard.state.validator_staking(&addr).unwrap_or(&empty);
    let active = validator.status == pqc_types::validator::ValidatorStatus::Active;
    let delegations: Vec<serde_json::Value> = st
        .delegations
        .iter()
        .map(|(d, a)| serde_json::json!({ "delegator": hex::encode(d), "amount": a.to_string() }))
        .collect();
    Json(serde_json::json!({
        "data": {
            "validator": hex::encode(addr.0),
            "status": super::read_api::validator_status_str(&validator.status),
            "self_bond": validator.self_bond.to_string(),
            "delegated": st.delegated().to_string(),
            "power": guard.state.validator_power(&addr).to_string(),
            "commission_bps": st.commission_bps.unwrap_or(DEFAULT_COMMISSION_BPS),
            "commission_changed_at": st.commission_changed_at,
            "entered_on_stake": st.entered_on_stake,
            "last_proposed_height": st.last_proposed_height.filter(|_| active),
            "silent_exit_height": st.silent_exit_height().filter(|_| active),
            "delegations": delegations,
            "unbonding": unbonding_json(st, None),
        }
    }))
    .into_response()
}

/// `GET /v1/accounts/{address}/delegations`.
pub(super) async fn handle_account_delegations(
    AxumPath(addr_hex): AxumPath<String>,
    State(state): State<SharedLiveNodeState>,
) -> Response {
    let Some(addr) = parse_address_hex(&addr_hex) else {
        return bad_address(&addr_hex);
    };
    let guard = state.lock().await;
    let mut delegations = Vec::new();
    let mut unbonding = Vec::new();
    for (validator, st) in guard.state.staking_in_order() {
        if let Some(amount) = st.delegations.get(&addr.0) {
            delegations.push(serde_json::json!({
                "validator": hex::encode(validator.0),
                "amount": amount.to_string(),
            }));
        }
        for mut e in unbonding_json(st, Some(addr.0)) {
            if let Some(obj) = e.as_object_mut() {
                obj.remove("delegator");
                obj.insert(
                    "validator".into(),
                    serde_json::Value::String(hex::encode(validator.0)),
                );
            }
            unbonding.push(e);
        }
    }
    Json(serde_json::json!({
        "data": {
            "delegator": hex::encode(addr.0),
            "delegations": delegations,
            "unbonding": unbonding,
        }
    }))
    .into_response()
}
