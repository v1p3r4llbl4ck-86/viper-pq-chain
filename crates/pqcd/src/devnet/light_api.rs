// SPDX-License-Identifier: BUSL-1.1
//! Routes a light client follows the validator set with (ADR-107,
//! `specs/light-client.md`). Read-only; every answer is checked by the
//! client against what it already trusts, so nothing here is trusted.
//!
//! - `GET /v1/light/network` — the network anchor: chain id, fork version,
//!   genesis validators, rules schedule.
//! - `GET /v1/light/handoffs?after=H&limit=N` — the validator-set changes
//!   above `H`, oldest first (at most 32 a page), each with its block and
//!   the validator records of its state.
//! - `GET /v1/light/tip` — the tip block and the validator records of its
//!   state, one view under the state lock. Limited per IP like evidence: it
//!   walks the state.
//! - `GET /v1/light/blocks/{height}` — a block with its commit signatures.

use std::collections::HashMap;

use axum::{
    extract::{Path as AxumPath, Query, State},
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};

use super::SharedLiveNodeState;
use crate::evidence::EvidenceError;
use crate::light::{HandoffsPage, LightTip, HANDOFFS_FORMAT, MAX_HANDOFFS_PER_PAGE, TIP_FORMAT};

fn error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(serde_json::json!({"error": code, "message": message.into()})),
    )
        .into_response()
}

fn evidence_error(e: EvidenceError) -> Response {
    match e {
        EvidenceError::NotFound => error(StatusCode::NOT_FOUND, "NOT_FOUND", "not found"),
        EvidenceError::Unavailable(m) => {
            error(StatusCode::SERVICE_UNAVAILABLE, "LIGHT_UNAVAILABLE", m)
        }
        EvidenceError::Inconsistent(m) => {
            tracing::error!(reason = %m, "light-client route: state, chain store and index disagree");
            error(StatusCode::INTERNAL_SERVER_ERROR, "LIGHT_INCONSISTENT", m)
        }
    }
}

/// GET /v1/light/network
pub(super) async fn handle_light_network(State(state): State<SharedLiveNodeState>) -> Response {
    let guard = state.lock().await;
    match crate::evidence::network_anchor_for(&guard.config, guard.state.chain_id()) {
        Ok(anchor) => (StatusCode::OK, Json(anchor)).into_response(),
        Err(e) => evidence_error(e),
    }
}

/// GET /v1/light/handoffs?after=H&limit=N
pub(super) async fn handle_light_handoffs(
    Query(query): Query<HashMap<String, String>>,
    State(state): State<SharedLiveNodeState>,
) -> Response {
    let after = match query.get("after").map(|v| v.parse::<u64>()) {
        None => 0,
        Some(Ok(after)) => after,
        Some(Err(_)) => {
            return error(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "after must be a height",
            )
        }
    };
    let limit = match query.get("limit").map(|v| v.parse::<usize>()) {
        None => MAX_HANDOFFS_PER_PAGE,
        Some(Ok(limit)) if (1..=MAX_HANDOFFS_PER_PAGE).contains(&limit) => limit,
        Some(_) => {
            return error(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                format!("limit must be from 1 to {MAX_HANDOFFS_PER_PAGE}"),
            )
        }
    };
    let guard = state.lock().await;
    let index_height = guard.evidence_index.last_height();
    let built = crate::evidence::handoffs_after(&guard.disk, &guard.evidence_index, after, limit);
    drop(guard);
    match built {
        Ok((handoffs, more)) => (
            StatusCode::OK,
            Json(HandoffsPage {
                format: HANDOFFS_FORMAT.to_string(),
                index_height,
                handoffs,
                more,
            }),
        )
            .into_response(),
        Err(e) => evidence_error(e),
    }
}

/// GET /v1/light/tip
pub(super) async fn handle_light_tip(
    State(state): State<SharedLiveNodeState>,
    axum::extract::ConnectInfo(peer_addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    headers: axum::http::HeaderMap,
) -> Response {
    let mut guard = state.lock().await;
    let client_ip = super::tx_submit::client_ip(
        guard.rate_limit.client_ip_header.as_deref(),
        &headers,
        peer_addr.ip(),
    );
    if guard.check_and_record_ip_request(client_ip) {
        let window_secs = guard.rate_limit.window_secs;
        let max = guard.rate_limit.max_requests_per_window;
        return error(
            StatusCode::TOO_MANY_REQUESTS,
            "RATE_LIMITED",
            format!("rate limit exceeded: max {max} requests per {window_secs}s per IP"),
        );
    }
    let built = crate::evidence::light_tip(&guard.state, &guard.disk);
    drop(guard);
    match built {
        Ok((block, validators)) => (
            StatusCode::OK,
            Json(LightTip {
                format: TIP_FORMAT.to_string(),
                block,
                validators,
            }),
        )
            .into_response(),
        Err(e) => evidence_error(e),
    }
}

/// GET /v1/light/blocks/{height}
pub(super) async fn handle_light_block(
    AxumPath(height): AxumPath<u64>,
    State(state): State<SharedLiveNodeState>,
) -> Response {
    let guard = state.lock().await;
    let built = crate::evidence::light_block(&guard.disk, height);
    drop(guard);
    match built {
        Ok(block) => (StatusCode::OK, Json(block)).into_response(),
        Err(e) => evidence_error(e),
    }
}
