// SPDX-License-Identifier: BUSL-1.1
//! List endpoints of the read API (ADR-085): `GET /v1/txs`,
//! `GET /v1/attestations` and `GET /v1/governance/parameters`.
//!
//! The two lists are served from the list index (`crate::list_index`),
//! latest first, one page at a time: `limit` (default 50, at most 100) and
//! an opaque `cursor` taken from the `next_cursor` of the previous page.
//! A request reads a bounded number of index records, so a page of a
//! filtered list can be short, or empty, and still carry a `next_cursor`:
//! the list ends where `next_cursor` is null. They share the per-IP limit
//! of `POST /v1/txs` and answer 503 `LIST_INDEX_UNAVAILABLE` while the
//! index is not level with the chain.
//!
//! No balance and no account nonce is in any of them.

use std::collections::HashMap;

use axum::{
    extract::{ConnectInfo, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
};
use pqc_types::{
    attestation::{Attestation, AttestationId, AttestationStatus},
    transaction::MsgType,
};

use super::{
    read_api::{alg_entry_to_json, lifecycle_str, parse_address_hex},
    LiveNodeState, SharedLiveNodeState,
};
use crate::list_index::{ListKind, ListRecord, Page};

/// Records in a page when `limit` is not given.
pub(super) const DEFAULT_PAGE_LIMIT: usize = 50;
/// Hard ceiling of `limit`; a larger value is lowered to it.
pub(super) const MAX_PAGE_LIMIT: usize = 100;
/// Index records one request of `GET /v1/txs` reads at most.
const TX_SCAN_BUDGET: usize = 20_000;
/// Index records one request of `GET /v1/attestations` reads at most (each
/// may cost a lookup in the state).
const ATTESTATION_SCAN_BUDGET: usize = 5_000;

const CURSOR_PREFIX: &str = "c1-";

fn error(status: StatusCode, code: &str, message: String) -> Response {
    (
        status,
        Json(serde_json::json!({ "error": { "code": code, "message": message } })),
    )
        .into_response()
}

fn bad_request(message: String) -> Response {
    error(StatusCode::BAD_REQUEST, "INVALID_QUERY", message)
}

/// `limit` and `cursor` of a list request; every other key must be in
/// `filters`.
fn parse_paging(
    query: &HashMap<String, String>,
    filters: &[&str],
) -> Result<(usize, Option<u64>), Box<Response>> {
    for key in query.keys() {
        if key == "offset" {
            return Err(Box::new(bad_request(
                "offset is not supported: follow next_cursor with ?cursor=".to_string(),
            )));
        }
        if key != "limit" && key != "cursor" && !filters.contains(&key.as_str()) {
            return Err(Box::new(bad_request(format!(
                "unknown parameter {key:?}; known: limit, cursor, {}",
                filters.join(", ")
            ))));
        }
    }
    let limit = match query.get("limit") {
        None => DEFAULT_PAGE_LIMIT,
        Some(raw) => match raw.parse::<usize>() {
            Ok(n) if n >= 1 => n.min(MAX_PAGE_LIMIT),
            _ => {
                return Err(Box::new(bad_request(format!(
                    "limit must be a number from 1 to {MAX_PAGE_LIMIT}"
                ))))
            }
        },
    };
    let cursor = match query.get("cursor") {
        None => None,
        Some(raw) => Some(
            raw.strip_prefix(CURSOR_PREFIX)
                .and_then(|n| n.parse::<u64>().ok())
                .ok_or_else(|| {
                    Box::new(bad_request(
                        "cursor must be the next_cursor of a previous page".to_string(),
                    ))
                })?,
        ),
    };
    Ok((limit, cursor))
}

/// The per-IP limit of `POST /v1/txs`, and whether the index can be read.
fn admit(
    guard: &mut LiveNodeState,
    headers: &HeaderMap,
    peer: std::net::SocketAddr,
) -> Result<(), Box<Response>> {
    let client_ip = super::tx_submit::client_ip(
        guard.rate_limit.client_ip_header.as_deref(),
        headers,
        peer.ip(),
    );
    if guard.check_and_record_ip_request(client_ip) {
        let window_secs = guard.rate_limit.window_secs;
        let max = guard.rate_limit.max_requests_per_window;
        return Err(Box::new(error(
            StatusCode::TOO_MANY_REQUESTS,
            "RATE_LIMITED",
            format!("rate limit exceeded: max {max} requests per {window_secs}s per IP"),
        )));
    }
    guard
        .list_index
        .covers(guard.state.block_height())
        .map_err(|reason| {
            Box::new(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "LIST_INDEX_UNAVAILABLE",
                reason,
            ))
        })
}

fn page_response(
    guard: &LiveNodeState,
    limit: usize,
    page: &Page,
    data: Vec<serde_json::Value>,
) -> Response {
    let coverage = guard.list_index.coverage();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "data": data,
            "meta": {
                "pagination": {
                    "limit": limit,
                    "next_cursor": page.next.map(|n| format!("{CURSOR_PREFIX}{n}")),
                    "has_more": page.next.is_some(),
                },
                // What the list is drawn from: a node that does not hold
                // the first blocks lists from `first_height` on.
                "index": {
                    "first_height": coverage.first_height,
                    "height": coverage.last_height,
                },
            },
        })),
    )
        .into_response()
}

fn scan_failed(e: anyhow::Error) -> Response {
    tracing::error!(error = %format!("{e:#}"), "list index: read failed");
    error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "LIST_INDEX_ERROR",
        "the list index could not be read".to_string(),
    )
}

fn tx_json(record: &ListRecord) -> serde_json::Value {
    serde_json::json!({
        "tx_hash": hex::encode(record.tx_hash),
        "block_height": record.height,
        "tx_index": record.tx_index,
        "sender": hex::encode(record.sender),
        "msg_type": record.msg_type,
        "op_type": MsgType::from_u16(record.msg_type).map(|m| format!("{m:?}")),
        "status": "finalized",
    })
}

/// GET /v1/txs — finalized transactions, latest first.
///
/// Filters: `sender=<address>`, `height=<block height>`,
/// `msg_type=<number>`, `status=finalized` (the only status a list has:
/// a block holds no failed transaction, and the mempool is not listed).
/// An item names the transaction; `GET /v1/txs/{hash}` has the rest.
pub(super) async fn handle_txs_list(
    Query(query): Query<HashMap<String, String>>,
    State(state): State<SharedLiveNodeState>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let (limit, cursor) = match parse_paging(&query, &["sender", "height", "msg_type", "status"]) {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let sender = match query.get("sender") {
        None => None,
        Some(raw) => match parse_address_hex(raw) {
            Some(a) => Some(a.0),
            None => return bad_request("sender must be a 64-char hex address".to_string()),
        },
    };
    let height = match query.get("height").map(|h| h.parse::<u64>()) {
        None => None,
        Some(Ok(h)) => Some(h),
        Some(Err(_)) => return bad_request("height must be a block height".to_string()),
    };
    let msg_type = match query.get("msg_type").map(|m| m.parse::<u16>()) {
        None => None,
        Some(Ok(m)) => Some(m),
        Some(Err(_)) => return bad_request("msg_type must be a number".to_string()),
    };
    if query.get("status").is_some_and(|s| s != "finalized") {
        return bad_request("status: only \"finalized\" transactions are listed".to_string());
    }

    let mut guard = state.lock().await;
    if let Err(r) = admit(&mut guard, &headers, peer) {
        return *r;
    }
    let page = guard.list_index.page(
        ListKind::Transactions,
        cursor,
        height,
        limit,
        TX_SCAN_BUDGET,
        |r| sender.is_none_or(|s| r.sender == s) && msg_type.is_none_or(|m| r.msg_type == m),
    );
    match page {
        Ok(page) => {
            let data = page.records.iter().map(tx_json).collect();
            page_response(&guard, limit, &page, data)
        }
        Err(e) => scan_failed(e),
    }
}

pub(super) fn attestation_status_str(status: AttestationStatus) -> &'static str {
    match status {
        AttestationStatus::Active => "active",
        AttestationStatus::Revoked => "revoked",
    }
}

/// An attestation as the lists show it (`GET /v1/attestations/{id}` has the
/// long-lived fingerprint and the revocation).
pub(super) fn attestation_summary_json(a: &Attestation) -> serde_json::Value {
    serde_json::json!({
        "attestation_id": a.attestation_id.to_hex(),
        "attester": a.attester.to_hex(),
        "subject": hex::encode(a.subject),
        "attestation_type": a.attestation_type,
        "content_hash": hex::encode(a.content_hash),
        "schema_id": hex::encode(a.schema_id),
        "metadata_hash": a.metadata_hash.map(hex::encode),
        "anchor_height": a.anchor_height,
        "status": attestation_status_str(a.status),
    })
}

/// GET /v1/attestations — attestation records, latest first.
///
/// Filters: `attester=<address>`, `subject=<64 hex>`,
/// `attestation_type=<number>`, `status=active|revoked`. The status is the
/// one in the state at the tip, not the one at the time of the attestation.
pub(super) async fn handle_attestations_list(
    Query(query): Query<HashMap<String, String>>,
    State(state): State<SharedLiveNodeState>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let (limit, cursor) = match parse_paging(
        &query,
        &["attester", "subject", "attestation_type", "status"],
    ) {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let attester = match query.get("attester") {
        None => None,
        Some(raw) => match parse_address_hex(raw) {
            Some(a) => Some(a.0),
            None => return bad_request("attester must be a 64-char hex address".to_string()),
        },
    };
    let subject: Option<[u8; 32]> = match query.get("subject") {
        None => None,
        Some(raw) => match hex::decode(raw).ok().and_then(|b| b.try_into().ok()) {
            Some(s) => Some(s),
            None => return bad_request("subject must be 64 hex chars".to_string()),
        },
    };
    let attestation_type = match query.get("attestation_type").map(|t| t.parse::<u16>()) {
        None => None,
        Some(Ok(t)) => Some(t),
        Some(Err(_)) => return bad_request("attestation_type must be a number".to_string()),
    };
    let status = match query.get("status").map(String::as_str) {
        None => None,
        Some("active") => Some(AttestationStatus::Active),
        Some("revoked") => Some(AttestationStatus::Revoked),
        Some(_) => return bad_request("status must be active or revoked".to_string()),
    };

    let mut guard = state.lock().await;
    if let Err(r) = admit(&mut guard, &headers, peer) {
        return *r;
    }
    let mut data = Vec::new();
    let node_state = &guard.state;
    let page = guard.list_index.page(
        ListKind::Attestations,
        cursor,
        None,
        limit,
        ATTESTATION_SCAN_BUDGET,
        |r| {
            if attester.is_some_and(|a| r.sender != a) {
                return false;
            }
            let Some(a) = node_state.get_attestation(&AttestationId(r.tx_hash)) else {
                return false;
            };
            let keep = subject.is_none_or(|s| a.subject == s)
                && attestation_type.is_none_or(|t| a.attestation_type == t)
                && status.is_none_or(|s| a.status == s);
            if keep {
                data.push(attestation_summary_json(a));
            }
            keep
        },
    );
    match page {
        Ok(page) => page_response(&guard, limit, &page, data),
        Err(e) => scan_failed(e),
    }
}

/// GET /v1/governance/parameters — what governance can change, as it is at
/// the tip: the rules version, the block gas limit and the burn rate, the
/// algorithm, hash and slashing registries, and the upgrades voted and not
/// yet active. `last_changed_by` names the proposal that last changed a
/// registry entry (only registry updates leave a receipt on chain).
///
/// The two fee parameters are left out on a node that hides token state
/// (`api.expose_token_state` off), like `/v1/fee-market`.
pub(super) async fn handle_governance_parameters(
    State(state): State<SharedLiveNodeState>,
) -> Response {
    let guard = state.lock().await;
    let st = &guard.state;
    let mut data = serde_json::Map::new();
    data.insert("height".into(), st.block_height().into());
    data.insert("rules_version".into(), st.rules_version().into());
    if guard.config.api.expose_token_state {
        data.insert(
            "block_gas_limit".into(),
            st.fee_market.compute.limit.to_string().into(),
        );
        data.insert("burn_rate_bps".into(), st.fee_market.burn_rate_bps.into());
    }
    data.insert(
        "algorithms".into(),
        st.alg_entries_in_order()
            .into_iter()
            .map(alg_entry_to_json)
            .collect::<Vec<_>>()
            .into(),
    );
    data.insert(
        "hashes".into(),
        st.hash_registry_entries_in_order()
            .into_iter()
            .map(|h| {
                serde_json::json!({
                    "hash_id": h.hash_id.0,
                    "spec_ref": h.spec_ref,
                    "output_size_bytes": h.output_size_bytes,
                    "lifecycle": lifecycle_str(h.lifecycle),
                })
            })
            .collect::<Vec<_>>()
            .into(),
    );
    data.insert(
        "slashing_verifiers".into(),
        st.slashing_verifier_entries_in_order()
            .into_iter()
            .map(|v| {
                serde_json::json!({
                    "evidence_type": v.evidence_type,
                    "spec_ref": v.spec_ref,
                    "slash_fraction_bps": v.slash_fraction_bps,
                    "jail_duration_blocks": v.jail_duration_blocks,
                    "tombstone": v.tombstone,
                    "lifecycle": lifecycle_str(v.lifecycle),
                })
            })
            .collect::<Vec<_>>()
            .into(),
    );
    data.insert(
        "pending_upgrades".into(),
        st.pending_upgrades_in_order()
            .into_iter()
            .map(|u| {
                serde_json::json!({
                    "proposal_id": u.proposal_id.to_hex(),
                    "activate_at_timestamp_ns": u.activate_at_timestamp_ns.to_string(),
                    "expected_version": u.expected_version,
                })
            })
            .collect::<Vec<_>>()
            .into(),
    );
    let mut receipts = st.governance_receipts_in_order();
    receipts.sort_by_key(|r| r.executed_at_height);
    let mut last_changed_by = serde_json::Map::new();
    for receipt in receipts {
        last_changed_by.insert(
            format!("algorithm:{}", receipt.target_alg_id.as_u16()),
            receipt.proposal_id.to_hex().into(),
        );
    }
    data.insert("last_changed_by".into(), last_changed_by.into());
    (StatusCode::OK, Json(serde_json::json!({ "data": data }))).into_response()
}
