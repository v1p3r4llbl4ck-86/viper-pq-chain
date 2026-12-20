// SPDX-License-Identifier: BUSL-1.1
//! Public Read API endpoints (`GET /v1/...`) for the devnet HTTP server.
//!
//! Extracted from `devnet.rs` 2026-05-10 as the largest single slice of
//! the M-effort split (CONCERNS.md "[MEDIUM] devnet.rs is 7,247 lines").
//! All handlers are read-only against `LiveNodeState` (lock + render),
//! plus the helper formatters (lifecycle_str, validator_status_str,
//! proposal_status_str, parse_address_hex, parse_tx_hash_hex,
//! proposal_to_json, alg_entry_to_json) that only the Read endpoints
//! depend on.
//!
//! `handle_tx_submit` (the one POST endpoint at /v1/txs) lives in
//! sibling `tx_submit.rs` because it has its own request/response
//! shapes + per-IP rate-limit + admission pipeline plumbing.

use axum::{
    extract::{Path as AxumPath, State},
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use pqc_tx::{codec::encode_tx, compute_tx_hash};

use super::SharedLiveNodeState;

/// GET /v1/status — returns chain tip height, chain ID, state root, and node health.
/// Used by the block explorer to determine ONLINE/OFFLINE status.
pub(super) async fn handle_status(State(state): State<SharedLiveNodeState>) -> Response {
    let guard = state.lock().await;
    let height = guard.state.block_height();
    let chain_id = String::from_utf8_lossy(guard.state.chain_id()).to_string();
    let fork_digest = guard.state.fork_digest().to_hex();
    let state_root = hex::encode(guard.state.state_root());
    let tip_hash = guard
        .disk
        .tip_hash()
        .map(|h| hex::encode(h.0))
        .unwrap_or_default();
    let base_fee = guard.state.fee_market.compute.base_fee;
    let epoch_length_blocks = guard.config.devnet.epoch_duration;
    let epoch_number = pqc_consensus::epoch::epoch_for_height(height, epoch_length_blocks);
    // Validated at startup; the fallback only keeps the endpoint total.
    let schedule = guard.config.upgrade_schedule().unwrap_or_default();
    let next_upgrade = schedule.next_after(height).map(|u| {
        serde_json::json!({
            "rules_version": u.rules_version,
            "activation_height": u.activation_height,
        })
    });
    // Whether this node can hand out offline evidence
    // (`GET /v1/evidence/{attestation_id}`), and why not if it cannot.
    let index = guard.evidence_index.coverage();
    let evidence = serde_json::json!({
        "available": guard.evidence_index.covers(height).is_ok(),
        "index_contiguous_from_genesis": index.contiguous_from_genesis,
        "index_height": index.last_height,
        "validator_set_changes": index.handoffs,
        "gap_reason": index.gap_reason,
    });
    // Whether this node can serve the lists (`GET /v1/txs`,
    // `GET /v1/attestations`), and why not if it cannot.
    let list_coverage = guard.list_index.coverage();
    let lists = serde_json::json!({
        "available": guard.list_index.covers(height).is_ok(),
        "first_height": list_coverage.first_height,
        "index_height": list_coverage.last_height,
        "transactions": list_coverage.transactions,
        "attestations": list_coverage.attestations,
        "gap_reason": list_coverage.gap_reason,
    });
    // External anchors (ADR-081): what is anchored outside the chain. The
    // window list comes from the files; the counts of proofs from the
    // anchoring task, when it runs in this node.
    let (anchored_windows, last_anchored) = guard.anchor_index.coverage();
    let anchors = {
        let status = guard
            .anchor_status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        serde_json::json!({
            "enabled": status.enabled,
            "window_blocks": status.window_blocks,
            "windows": anchored_windows,
            "last_window": last_anchored.map(|(first, last)| serde_json::json!({
                "first_height": first,
                "last_height": last,
            })),
            "ots_pending": status.enabled.then_some(status.ots_pending),
            "ots_complete": status.enabled.then_some(status.ots_complete),
            "tsa_tokens": status.enabled.then_some(status.tsa_tokens),
            "last_run_unix": status.last_run_unix,
            "last_error": status.last_error,
        })
    };
    let hybrid = hybrid_status(&guard, &schedule, height);
    // Protected mode (ADR-100): after a slash under rules version 12 the
    // chain refuses governance proposals and new or unjailed validators.
    let protected_mode = guard.state.protected_mode().map_or_else(
        || serde_json::json!({ "active": false }),
        |p| {
            serde_json::json!({
                "active": guard.state.protected_at(height + 1),
                "since": p.since,
                "until": p.until,
                "cause": hex::encode(p.cause),
            })
        },
    );
    // ADR-100 §2: validators of this node that sign nothing because of
    // evidence that their own key signed twice.
    let own_equivocation: Vec<serde_json::Value> = {
        let keystore = guard.keystore.read().expect("keystore RwLock poisoned");
        keystore
            .iter_entries()
            .filter_map(|(address, _)| {
                super::bft_driver::own_equivocation_of(&address).map(|file| {
                    serde_json::json!({
                        "validator": hex::encode(address),
                        "evidence": file.display().to_string(),
                    })
                })
            })
            .collect()
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "height": height,
            // Hybrid consensus signatures (ADR-088): which validators can
            // sign under rules version 6, and whether this node can.
            "hybrid": hybrid,
            "protected_mode": protected_mode,
            // Validators of this node that stopped signing because their
            // own key signed twice (ADR-100 §2); empty normally.
            "own_equivocation": own_equivocation,
            "evidence": evidence,
            "lists": lists,
            "anchors": anchors,
            // Rules the next block is built under, and the next scheduled
            // change of rules if there is one (UPGRADES.md).
            "rules_version": schedule.rules_version_at(height + 1),
            "next_upgrade": next_upgrade,
            "chain_id": chain_id,
            // Signing-domain prefix of this chain (ADR-053 §T1.2): a client
            // needs it to sign anything this node will accept.
            "fork_digest": fork_digest,
            "state_root": state_root,
            "tip_hash": tip_hash,
            "node_id": guard.config.node_id,
            "syncing": false,
            "base_fee": base_fee,
            "epoch_number": epoch_number,
            "epoch_length_blocks": epoch_length_blocks,
            // Cadence: a block every `block_time_ms` while transactions
            // wait; on an idle network one every `idle_block_interval_ms`
            // (`null`: a block at every tick, transactions or not).
            "block_time_ms": guard.config.devnet.block_time_ms,
            "idle_block_interval_ms": guard.config.devnet.idle_block_interval_ms,
        })),
    )
        .into_response()
}

/// The `hybrid` object of `GET /v1/status` (ADR-088): for every active
/// validator, whether it has what rules version 6 asks of it (a classical
/// ECDSA P-384 key registered on chain, next to an ML-DSA-65 consensus
/// key); for the validators this node holds the keys of, whether it can
/// sign; and whether the ready ones make a quorum.
pub(super) fn hybrid_status(
    guard: &super::LiveNodeState,
    schedule: &pqc_types::UpgradeSchedule,
    height: u64,
) -> serde_json::Value {
    let rules = schedule.rules_version_at(height + 1);
    let active_now = pqc_types::hybrid_consensus(rules);
    let active = guard.state.active_validators();
    let keystore = guard.keystore.read().expect("keystore RwLock poisoned");
    let mut ready_count = 0usize;
    let mut local = Vec::new();
    let validators: Vec<serde_json::Value> = active
        .iter()
        .map(|v| {
            let key = guard.state.get_classical_key(&v.operator);
            let ready = guard.state.validator_ready_for_hybrid(&v.operator);
            if ready {
                ready_count += 1;
            }
            if keystore.contains(&v.operator.0) {
                let holds_seed = key.is_some_and(|k| {
                    keystore
                        .classical_seed_for(&v.operator.0, &k.classical_pk)
                        .is_some()
                });
                let reason = if !ready {
                    Some("no classical key registered on chain: run `pqcd wallet register-classical-key`")
                } else if !holds_seed {
                    Some("the classical key registered on chain does not come from a seed in this node's keystore")
                } else {
                    None
                };
                local.push(serde_json::json!({
                    "operator": hex::encode(v.operator.0),
                    "classical_key_registered": key.is_some(),
                    "keystore_holds_classical_key": holds_seed,
                    "can_sign": ready && holds_seed,
                    "reason": reason,
                }));
            }
            serde_json::json!({
                "operator": hex::encode(v.operator.0),
                "node_id": v.node_id,
                "classical_key_registered": key.is_some(),
                "classical_pk": key.map(|k| hex::encode(&k.classical_pk)),
                "registered_at_height": key.map(|k| k.registered_at_height),
                "ready": ready,
            })
        })
        .collect();
    let quorum = pqc_consensus::quorum_size(active.len());
    let local_cannot_sign = local.iter().any(|l| l["can_sign"] == false);
    serde_json::json!({
        // Consensus messages of the next block are composite.
        "active": active_now,
        // First height of composite consensus on this chain, once reached.
        "since_height": guard.state.hybrid_consensus_since(),
        // Height at which rules version 6 is scheduled, if it is.
        "activation_height": schedule.activation_height_of(pqc_types::RULES_VERSION_V6),
        // Rules version 5: classical keys can be registered and composite
        // account keys used.
        "classical_keys_accepted": rules >= pqc_types::RULES_VERSION_V5,
        "validators": validators,
        "active_validators": active.len(),
        "ready_validators": ready_count,
        "quorum": quorum,
        // Would the ready validators alone finalize blocks.
        "quorum_ready": !active.is_empty() && ready_count >= quorum,
        // The validators whose keys this node holds.
        "local": local,
        // `true`: rules version 6 is in force and this node's validator
        // cannot sign; it takes no part in consensus until it registers.
        "refusing_to_sign": active_now && local_cannot_sign,
    })
}

/// GET /v1/fee-market — returns the current EIP-4844 multi-dim fee
/// market state (ADR-053 §T2.1 / SPEC-FEE-002 revised §11).
///
/// Response fields:
/// - `base_fee`: compute-dim base fee (backward-compat alias)
/// - `block_gas_limit`: compute-dim hard cap per block
/// - `burn_rate_bps`: burn rate in basis points
/// - `compute`, `storage`, `witness`, `contention`: per-dimension
///   `{base_fee, limit, target, excess, reserve_floor, update_fraction}`
///   (reserved dims carry `target = 0` until a future P-COMPAT-001
///   upgrade activates them).
pub(super) async fn handle_fee_market(State(state): State<SharedLiveNodeState>) -> Response {
    let guard = state.lock().await;
    let fm = &guard.state.fee_market;
    fn dim_json(d: &pqc_state::FeeMarketDimension) -> serde_json::Value {
        serde_json::json!({
            "base_fee": d.base_fee,
            "limit": d.limit,
            "target": d.target,
            "excess": d.excess,
            "reserve_floor": d.reserve_floor,
            "update_fraction": d.update_fraction,
        })
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "base_fee": fm.compute.base_fee,
            "block_gas_limit": fm.compute.limit,
            "burn_rate_bps": fm.burn_rate_bps,
            // What a client needs to compute the fee of a transaction before
            // signing it: per-byte, per-signature-class and per-gas prices.
            "fee_params": guard.fee_params,
            "compute": dim_json(&fm.compute),
            "storage": dim_json(&fm.storage),
            "witness": dim_json(&fm.witness),
            "contention": dim_json(&fm.contention),
        })),
    )
        .into_response()
}

/// GET /v1/archival/records — list all archival records (SPEC-ARCHIVAL-001 §4.4).
///
/// Query params:
///   - `since`: return only records with `epoch_number >= since` (default 0)
///   - `limit`: cap the number of returned records (default 256, max 4096)
///
/// Used by the M4.5 TSA sidecar (TASK-164) to find freshly-admitted records
/// that still need external anchoring.
pub(super) async fn handle_archival_records_list(
    State(state): State<SharedLiveNodeState>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let since: u64 = params
        .get("since")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let limit: usize = params
        .get("limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(256)
        .min(4096);
    let guard = state.lock().await;
    let records: Vec<serde_json::Value> = guard
        .state
        .archival_records_in_order()
        .into_iter()
        .filter(|r| r.epoch_number >= since)
        .take(limit)
        .map(|r| {
            serde_json::json!({
                "epoch_number":              r.epoch_number,
                "epoch_root":                hex::encode(r.epoch_root),
                "signer_addresses":          r.signer_addresses.iter().map(hex::encode).collect::<Vec<_>>(),
                "slh_signatures_count":      r.slh_signatures.len(),
                "timestamp_anchors_count":   r.timestamp_anchors.len(),
                "evidence_record_version":   r.evidence_record_version,
            })
        })
        .collect();
    (
        StatusCode::OK,
        Json(serde_json::json!({ "records": records })),
    )
        .into_response()
}

/// GET /v1/archival/records/:epoch — return a single archival record by epoch.
pub(super) async fn handle_archival_record_by_epoch(
    AxumPath(epoch): AxumPath<u64>,
    State(state): State<SharedLiveNodeState>,
) -> Response {
    let guard = state.lock().await;
    match guard.state.get_archival_record(epoch) {
        Some(r) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "epoch_number":              r.epoch_number,
                "epoch_root":                hex::encode(r.epoch_root),
                "signer_addresses":          r.signer_addresses.iter().map(hex::encode).collect::<Vec<_>>(),
                "slh_signatures":            r.slh_signatures.iter().map(hex::encode).collect::<Vec<_>>(),
                "timestamp_anchors":         r.timestamp_anchors.iter().map(|a| serde_json::json!({
                    "kind":             a.kind.as_u8(),
                    "external_hash":    hex::encode(&a.external_hash),
                    "posted_at_height": a.posted_at_height,
                })).collect::<Vec<_>>(),
                "evidence_record_version":   r.evidence_record_version,
            })),
        )
            .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "archival record not found",
                "epoch_number": epoch,
            })),
        )
            .into_response(),
    }
}

/// The release declaration of `operator` as the validator endpoints show
/// it (ADR-098): attestation, binary imprint, height of the declaration,
/// and whether it counts for the next block. All `null`/`false` without a
/// declaration.
pub(super) fn release_declaration_json(
    state: &pqc_state::StateStore,
    operator: &pqc_types::Address,
) -> [(&'static str, serde_json::Value); 4] {
    let declaration = state.get_release_declaration(operator);
    let next = state.block_height().saturating_add(1);
    [
        (
            "release_attestation_id",
            serde_json::json!(declaration.map(|d| d.attestation_id.to_hex())),
        ),
        (
            "release_binary_imprint",
            serde_json::json!(declaration.map(|d| hex::encode(d.binary_imprint))),
        ),
        (
            "release_declared_at",
            serde_json::json!(declaration.map(|d| d.declared_at_height)),
        ),
        (
            "release_valid",
            serde_json::json!(
                declaration.is_some() && pqc_state::declaration_valid_at(state, operator, next)
            ),
        ),
    ]
}

/// GET /v1/release-publishers — the accounts whose attestation of a release
/// folder registers a release (ADR-097, ADR-098 §1): the list in the state
/// from rules version 10, else the one compiled in for the network.
pub(super) async fn handle_release_publishers(
    State(state): State<SharedLiveNodeState>,
) -> Response {
    let guard = state.lock().await;
    let (source, publishers): (&str, Vec<String>) = match guard.state.release_publishers() {
        Some(publishers) => ("state", publishers.iter().map(hex::encode).collect()),
        None => {
            let chain_id = String::from_utf8_lossy(guard.state.chain_id()).into_owned();
            (
                "compiled",
                pqc_types::builtin_release_publishers(&chain_id)
                    .iter()
                    .map(hex::encode)
                    .collect(),
            )
        }
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "data": {
                "source": source,
                "publishers": publishers,
            }
        })),
    )
        .into_response()
}

/// GET /v1/validators — returns all registered validators.
/// Used by the block explorer Validators tab.
pub(super) async fn handle_validators(State(state): State<SharedLiveNodeState>) -> Response {
    let guard = state.lock().await;
    let validators: Vec<serde_json::Value> = guard
        .state
        .validators_in_order()
        .into_iter()
        .map(|v| {
            let status_str = match &v.status {
                pqc_types::ValidatorStatus::Candidate => "candidate",
                pqc_types::ValidatorStatus::Active => "active",
                pqc_types::ValidatorStatus::Jailed => "jailed",
                pqc_types::ValidatorStatus::Unbonding { .. } => "unbonding",
                pqc_types::ValidatorStatus::Exited => "exited",
            };
            // ADR-047 on-chain libp2p PeerId binding. `null` for validators
            // that have not yet bound a PeerId (D-03 deferred-to-M2; today
            // every viper-pq-1 validator returns null until the rotation
            // cron fires). Hex-encoded multihash when set, suitable for
            // `pqcd peer-id`-style comparison.
            let peer_id = guard
                .state
                .get_validator_peer_id(&v.operator)
                .map(hex::encode);
            let mut entry = serde_json::json!({
                "address": hex::encode(v.operator.0),
                "node_id": v.node_id,
                "consensus_alg_id": v.consensus_alg_id.as_u16(),
                "status": status_str,
                "self_bond": v.self_bond.to_string(),
                "registered_height": v.registered_height,
                "peer_id_hex": peer_id,
            });
            if let Some(map) = entry.as_object_mut() {
                for (key, value) in release_declaration_json(&guard.state, &v.operator) {
                    map.insert(key.to_owned(), value);
                }
            }
            entry
        })
        .collect();
    (StatusCode::OK, Json(serde_json::json!(validators))).into_response()
}

// ── Helpers for the API.md "Public Read API" endpoints ─────────────────────

pub(super) fn lifecycle_str(lc: pqc_crypto::Lifecycle) -> &'static str {
    match lc {
        pqc_crypto::Lifecycle::Active => "active",
        pqc_crypto::Lifecycle::Discouraged => "discouraged",
        pqc_crypto::Lifecycle::Deprecated => "deprecated",
        pqc_crypto::Lifecycle::Banned => "banned",
    }
}

pub(super) fn alg_entry_to_json(e: &pqc_crypto::registry::AlgEntry) -> serde_json::Value {
    // Public algorithm-registry response — DELIBERATELY redacted:
    // - `benchmark_verify_per_sec`: hardware-calibration constant; an external
    //   client gains nothing from it but a competitor profiling our reference
    //   bench machine learns our cost model.
    // - `min_fee`: economic-calibration scalar; same logic — public clients
    //   read the live `/v1/fee-market` for the per-dimension base fees they
    //   actually need to pay, and `min_fee` per algorithm is an internal
    //   floor that operators can re-tune via governance without the public
    //   needing to know.
    //
    // Public clients (notary, explorer, SDK 0.3.0+ typed methods) get
    // exactly the fields they need to encode a tx against the right algorithm
    // and to display lifecycle status; nothing more. Auditor / operator
    // surfaces with the full record live behind /internal/* (not exposed
    // by the devnet-serve nginx vhost).
    serde_json::json!({
        "alg_id": e.alg_id.as_u16(),
        "spec_ref": e.spec_ref.as_ref(),
        "pk_size": e.pk_size,
        "sig_size": e.sig_size,
        "sig_class": e.sig_class.map(|c| match c {
            pqc_crypto::SigClass::Reduced => "reduced",
            pqc_crypto::SigClass::Standard => "standard",
            pqc_crypto::SigClass::Premium => "premium",
        }),
        "lifecycle": lifecycle_str(e.lifecycle),
    })
}

pub(super) fn validator_status_str(s: &pqc_types::ValidatorStatus) -> &'static str {
    match s {
        pqc_types::ValidatorStatus::Candidate => "candidate",
        pqc_types::ValidatorStatus::Active => "active",
        pqc_types::ValidatorStatus::Jailed => "jailed",
        pqc_types::ValidatorStatus::Unbonding { .. } => "unbonding",
        pqc_types::ValidatorStatus::Exited => "exited",
    }
}

pub(super) fn proposal_status_str(s: pqc_types::governance::ProposalStatus) -> &'static str {
    match s {
        pqc_types::governance::ProposalStatus::Voting => "voting",
        pqc_types::governance::ProposalStatus::Executed => "executed",
        pqc_types::governance::ProposalStatus::Expired => "expired",
        pqc_types::governance::ProposalStatus::Rejected => "rejected",
        pqc_types::governance::ProposalStatus::ExecutionFailed => "execution_failed",
        pqc_types::governance::ProposalStatus::Passed => "passed",
    }
}

pub(super) fn parse_address_hex(hex_str: &str) -> Option<pqc_types::account::Address> {
    let b = hex::decode(hex_str).ok()?;
    if b.len() != 32 {
        return None;
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&b);
    Some(pqc_types::account::Address(arr))
}

pub(super) fn parse_tx_hash_hex(hex_str: &str) -> Option<pqc_types::transaction::TxHash> {
    let b = hex::decode(hex_str).ok()?;
    if b.len() != 32 {
        return None;
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&b);
    Some(pqc_types::transaction::TxHash(arr))
}

/// GET /v1/algorithms — list all Algorithm Registry entries
/// (API.md §"Public Read API" + ADR-049 + ADR-053 §T1.4 dispatch family).
pub(super) async fn handle_algorithms_list(State(state): State<SharedLiveNodeState>) -> Response {
    let guard = state.lock().await;
    let entries: Vec<serde_json::Value> = guard
        .state
        .alg_entries_in_order()
        .into_iter()
        .map(alg_entry_to_json)
        .collect();
    (StatusCode::OK, Json(serde_json::json!({ "data": entries }))).into_response()
}

/// GET /v1/algorithms/:alg_id — single Algorithm Registry entry.
pub(super) async fn handle_algorithm_get(
    AxumPath(alg_id_raw): AxumPath<u16>,
    State(state): State<SharedLiveNodeState>,
) -> Response {
    let alg_id = match pqc_crypto::AlgId::from_u16(alg_id_raw) {
        Some(a) => a,
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({
                    "error": { "code": "ALGORITHM_NOT_FOUND",
                               "message": format!("alg_id {alg_id_raw} not registered") }
                })),
            )
                .into_response();
        }
    };
    let guard = state.lock().await;
    match guard.state.alg_entry(alg_id) {
        Some(e) => (
            StatusCode::OK,
            Json(serde_json::json!({ "data": alg_entry_to_json(e) })),
        )
            .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": { "code": "ALGORITHM_NOT_FOUND",
                           "message": format!("alg_id {alg_id_raw} not registered") }
            })),
        )
            .into_response(),
    }
}

/// GET /v1/validators/:address — single validator by operator address.
pub(super) async fn handle_validator_get(
    AxumPath(addr_hex): AxumPath<String>,
    State(state): State<SharedLiveNodeState>,
) -> Response {
    let addr = match parse_address_hex(&addr_hex) {
        Some(a) => a,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": { "code": "INVALID_ADDRESS",
                               "message": format!("address must be 64-char hex; got {addr_hex:?}") }
                })),
            )
                .into_response();
        }
    };
    let guard = state.lock().await;
    match guard.state.get_validator(&addr) {
        Some(v) => {
            // ADR-047 on-chain libp2p PeerId binding. `null` when unset
            // (D-03 deferred-to-M2 default); hex-encoded multihash when
            // bound. The `pqcd wallet rotate-peer-id` CLI polls this
            // field after submitting a `ValidatorRotatePeerId` tx to
            // confirm the on-chain binding flipped before atomically
            // writing the new salt into the host's node.json.
            let peer_id = guard
                .state
                .get_validator_peer_id(&v.operator)
                .map(hex::encode);
            let mut body = serde_json::json!({
                "data": {
                    "address": hex::encode(v.operator.0),
                    "node_id": v.node_id,
                    "consensus_alg_id": v.consensus_alg_id.as_u16(),
                    "consensus_pk_hex": hex::encode(&v.consensus_pk),
                    "self_bond": v.self_bond.to_string(),
                    "status": validator_status_str(&v.status),
                    "registered_height": v.registered_height,
                    "tombstoned": v.tombstoned,
                    "peer_id_hex": peer_id,
                    // Classical key of the composite consensus
                    // signature (ADR-088); `null` until registered.
                    "classical_pk_hex": guard
                        .state
                        .get_classical_key(&v.operator)
                        .map(|k| hex::encode(&k.classical_pk)),
                }
            });
            if let Some(map) = body["data"].as_object_mut() {
                for (key, value) in release_declaration_json(&guard.state, &v.operator) {
                    map.insert(key.to_owned(), value);
                }
            }
            (StatusCode::OK, Json(body)).into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": { "code": "VALIDATOR_NOT_FOUND",
                           "message": format!("no validator at address {addr_hex}") }
            })),
        )
            .into_response(),
    }
}

/// GET /v1/accounts/:address/attestations — attestations issued by an account.
pub(super) async fn handle_account_attestations(
    AxumPath(addr_hex): AxumPath<String>,
    State(state): State<SharedLiveNodeState>,
) -> Response {
    let addr = match parse_address_hex(&addr_hex) {
        Some(a) => a,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": { "code": "INVALID_ADDRESS",
                               "message": format!("address must be 64-char hex; got {addr_hex:?}") }
                })),
            )
                .into_response();
        }
    };
    let guard = state.lock().await;
    let items: Vec<serde_json::Value> = guard
        .state
        .attestations_in_order()
        .into_iter()
        .filter(|a| a.attester == addr)
        .map(super::list_api::attestation_summary_json)
        .collect();
    (StatusCode::OK, Json(serde_json::json!({ "data": items }))).into_response()
}

pub(super) fn proposal_to_json(p: &pqc_types::governance::PendingProposal) -> serde_json::Value {
    let yes_count = p.votes.values().filter(|v| **v).count();
    let no_count = p.votes.values().filter(|v| !**v).count();
    serde_json::json!({
        "proposal_id": p.proposal_id.to_hex(),
        "proposal_type": p.proposal_type.as_str(),
        "proposer": p.proposer.to_hex(),
        "voting_deadline": p.voting_deadline,
        "execute_after": p.execute_after,
        "status": proposal_status_str(p.status),
        "rationale_hash": hex::encode(p.rationale_hash),
        "vote_summary": { "yes": yes_count, "no": no_count, "total": p.votes.len() },
    })
}

/// GET /v1/governance/proposals — list all pending governance proposals.
pub(super) async fn handle_proposals_list(State(state): State<SharedLiveNodeState>) -> Response {
    let guard = state.lock().await;
    let items: Vec<serde_json::Value> = guard
        .state
        .pending_proposals_in_order()
        .into_iter()
        .map(proposal_to_json)
        .collect();
    (StatusCode::OK, Json(serde_json::json!({ "data": items }))).into_response()
}

/// GET /v1/governance/proposals/:proposal_id — single proposal.
pub(super) async fn handle_proposal_get(
    AxumPath(id_hex): AxumPath<String>,
    State(state): State<SharedLiveNodeState>,
) -> Response {
    let id = match parse_tx_hash_hex(&id_hex) {
        Some(h) => h,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": { "code": "INVALID_PROPOSAL_ID",
                               "message": format!("proposal_id must be 64-char hex; got {id_hex:?}") }
                })),
            )
                .into_response();
        }
    };
    let guard = state.lock().await;
    match guard.state.get_pending_proposal(&id) {
        Some(p) => (
            StatusCode::OK,
            Json(serde_json::json!({ "data": proposal_to_json(p) })),
        )
            .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": { "code": "PROPOSAL_NOT_FOUND",
                           "message": format!("no pending proposal with id {id_hex}") }
            })),
        )
            .into_response(),
    }
}

/// GET /v1/governance/proposals/:proposal_id/votes — per-voter ballot for a proposal.
pub(super) async fn handle_proposal_votes(
    AxumPath(id_hex): AxumPath<String>,
    State(state): State<SharedLiveNodeState>,
) -> Response {
    let id = match parse_tx_hash_hex(&id_hex) {
        Some(h) => h,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": { "code": "INVALID_PROPOSAL_ID",
                               "message": format!("proposal_id must be 64-char hex; got {id_hex:?}") }
                })),
            )
                .into_response();
        }
    };
    let guard = state.lock().await;
    let proposal = match guard.state.get_pending_proposal(&id) {
        Some(p) => p,
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({
                    "error": { "code": "PROPOSAL_NOT_FOUND",
                               "message": format!("no pending proposal with id {id_hex}") }
                })),
            )
                .into_response();
        }
    };
    let mut votes: Vec<(&pqc_types::account::Address, &bool)> = proposal.votes.iter().collect();
    votes.sort_by_key(|(addr, _)| addr.0);
    let items: Vec<serde_json::Value> = votes
        .into_iter()
        .map(|(addr, yes)| {
            serde_json::json!({
                "voter": hex::encode(addr.0),
                "vote": if *yes { "yes" } else { "no" },
            })
        })
        .collect();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "data": {
                "proposal_id": id_hex,
                "voting_deadline": proposal.voting_deadline,
                "status": proposal_status_str(proposal.status),
                "votes": items,
            }
        })),
    )
        .into_response()
}

/// GET /v1/blocks/:height — returns a block by height for the explorer.
pub(super) async fn handle_block(
    AxumPath(height): AxumPath<u64>,
    State(state): State<SharedLiveNodeState>,
) -> Response {
    block_response(&state, Some(height)).await
}

/// GET /v1/blocks/latest — the block at the tip of the chain.
pub(super) async fn handle_block_latest(State(state): State<SharedLiveNodeState>) -> Response {
    block_response(&state, None).await
}

/// The block at `height`, or at the tip when `height` is `None`.
async fn block_response(state: &SharedLiveNodeState, height: Option<u64>) -> Response {
    let guard = state.lock().await;
    let height = height.unwrap_or_else(|| guard.state.block_height());
    // Try in-memory chain first, then fall back to disk.
    let block_opt = guard.disk.read_stored_block_at_height(height);
    drop(guard);
    match block_opt {
        Ok(Some(stored)) => {
            let b = &stored.block;
            let m = &stored.metadata;
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "height": b.header.height,
                    "block_hash": hex::encode(m.block_hash.0),
                    "prev_hash": hex::encode(b.header.prev_hash.0),
                    "state_root": hex::encode(b.header.state_root.0),
                    "tx_root": hex::encode(b.header.tx_root.0),
                    "proposer": hex::encode(&b.header.proposer),
                    // Unix seconds, as always. Headers carry seconds under
                    // rules version 1 and nanoseconds from version 2.
                    "timestamp": pqc_types::upgrade::timestamp_unix_secs(b.header.timestamp),
                    // The full reading; a string, because it does not fit
                    // the integers a JSON client can hold exactly.
                    "timestamp_ns": pqc_types::upgrade::timestamp_unix_nanos(b.header.timestamp).to_string(),
                    "tx_count": b.tx_hashes.len(),
                    "tx_hashes": b.tx_hashes.iter().map(|h| hex::encode(h.0)).collect::<Vec<_>>(),
                    "bytes_used": m.bytes_used,
                    // Since v0.16.0 (ADR-088): the rules version the block
                    // states, and who signed its commit with which
                    // algorithm (2 = ML-DSA-65, 48 = the composite with
                    // ECDSA P-384, every signature from rules version 6).
                    "rules_version": b.header.header_version,
                    "commit_signatures": b.commit_signatures.iter().map(|c| serde_json::json!({
                        "validator": hex::encode(&c.validator_address),
                        "sig_alg_id": c.sig_alg_id.as_u16(),
                        "round": c.round,
                        "signature_bytes": c.signature.len(),
                    })).collect::<Vec<_>>(),
                })),
            )
                .into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "block not found"})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

/// GET /v1/light-client/attestations/latest — the most recent header that a
/// quorum of its sync committee has signed, with the signatures
/// (SPEC-LIGHT-CLIENT-001 §4.2). 404 while the node has none.
pub(super) async fn handle_light_client_attestation_latest(
    State(state): State<SharedLiveNodeState>,
) -> Response {
    let guard = state.lock().await;
    let fork_digest = *guard.state.fork_digest().as_bytes();
    let found = guard
        .light_client_pool
        .latest_with_quorum()
        .map(|entry| light_client_attestation_json(entry, fork_digest));
    drop(guard);
    light_client_attestation_response(found)
}

/// GET /v1/light-client/attestations/:height — what the node holds for the
/// header at `height`: the signatures gathered so far, and whether they are
/// a quorum. Only recent heights are kept; older ones answer 404.
pub(super) async fn handle_light_client_attestation(
    AxumPath(height): AxumPath<u64>,
    State(state): State<SharedLiveNodeState>,
) -> Response {
    let guard = state.lock().await;
    let fork_digest = *guard.state.fork_digest().as_bytes();
    let found = guard
        .light_client_pool
        .at(height)
        .map(|entry| light_client_attestation_json(entry, fork_digest));
    drop(guard);
    light_client_attestation_response(found)
}

fn light_client_attestation_response(found: Option<serde_json::Value>) -> Response {
    match found {
        Some(body) => (StatusCode::OK, Json(body)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "no light-client attestation is kept for this height"
            })),
        )
            .into_response(),
    }
}

/// One header with the committee signatures the node verified. Everything a
/// verifier needs is here but the trust in the committee: the keys listed
/// are the ones this node read in its own state.
pub(super) fn light_client_attestation_json(
    entry: &pqc_consensus::light_client::HeaderSignatures,
    fork_digest: [u8; 4],
) -> serde_json::Value {
    let header = &entry.header;
    serde_json::json!({
        "height": header.height,
        "epoch": header.epoch,
        "fork_digest": hex::encode(fork_digest),
        "header_root": hex::encode(entry.header_root),
        "header": {
            "header_version": header.header_version,
            "height": header.height,
            "prev_hash": hex::encode(header.prev_hash),
            "state_root": hex::encode(header.state_root),
            "tx_root": hex::encode(header.tx_root),
            "extension_root": hex::encode(header.extension_root),
            "epoch": header.epoch,
        },
        "committee": entry.committee.iter().enumerate().map(|(index, member)| serde_json::json!({
            "committee_index": index,
            "alg_id": member.alg_id.as_u16(),
            "public_key": hex::encode(&member.public_key),
        })).collect::<Vec<_>>(),
        "quorum": pqc_consensus::light_client::quorum_for(entry.committee.len()),
        "signatures": entry.signatures.len(),
        "has_quorum": entry.has_quorum(),
        // The attestation as it travels (CBOR, SPEC-LIGHT-CLIENT-001 §4.3),
        // with every signature gathered so far.
        "attestation": hex::encode(entry.attestation().encode()),
    })
}

/// GET /v1/attestations/:id — returns an attestation record by ID.
/// Used by both the block explorer and the notary verify endpoint.
pub(super) async fn handle_attestation(
    AxumPath(id_hex): AxumPath<String>,
    State(state): State<SharedLiveNodeState>,
) -> Response {
    use pqc_types::attestation::AttestationId;

    let id_bytes = match hex::decode(&id_hex) {
        Ok(b) if b.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&b);
            arr
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "attestation_id must be 64 hex chars"})),
            )
                .into_response();
        }
    };
    let att_id = AttestationId(id_bytes);
    let guard = state.lock().await;
    match guard.state.get_attestation(&att_id) {
        Some(att) => {
            let revoked_at = att.revocation.as_ref().map(|r| r.revoked_at_height);
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "attestation_id": id_hex,
                    "issuer": hex::encode(att.attester.0),
                    "subject": hex::encode(att.subject),
                    "schema_id": hex::encode(att.schema_id),
                    "payload_hash": hex::encode(att.content_hash),
                    "issued_at_height": att.anchor_height,
                    "revoked_at_height": revoked_at,
                    "attestation_type": att.attestation_type,
                    // Long-lived attestation (ADR-074): the 384/512-bit
                    // fingerprint and the two keys that signed. `null` on an
                    // ordinary attestation; when present, `payload_hash` is an
                    // index value derived from the fingerprint.
                    "long_term": att.long_term.as_ref().map(|lt| serde_json::json!({
                        "fingerprint_alg": lt.fingerprint_alg.name(),
                        "fingerprint": hex::encode(&lt.fingerprint),
                        "sig_alg_id": lt.sig_alg_id.as_u16(),
                        "sig_key_version": lt.sig_key_version,
                        "cosig_alg_id": lt.cosig_alg_id.as_u16(),
                        "cosig_key_version": lt.cosig_key_version,
                    })),
                    // Versions and links of the object (rules version 9,
                    // specs/imprint.md part 2). `origin` names the object
                    // (the id of its first version), `head` is its last
                    // version at this node's tip, `linked_by` the first 100
                    // attestations that point at this one, oldest first.
                    "expires_at_height": att.expires_at_height,
                    "origin": hex::encode(att.origin().0),
                    "version": att.version_number(),
                    "previous": att.relations.version.as_ref().map(|v| hex::encode(v.previous.0)),
                    "successor": att.relations.successor.map(|id| hex::encode(id.0)),
                    "head": guard.state.head_of(&att_id).map(|head| hex::encode(head.attestation_id.0)),
                    "links": att.relations.links.iter().map(|(relation, target)| serde_json::json!({
                        "relation": relation,
                        "relation_name": pqc_types::attestation_lt::relation_name(*relation),
                        "target": hex::encode(target.0),
                    })).collect::<Vec<_>>(),
                    "linked_by": guard.state.linked_by(&att_id).iter().take(100)
                        .map(|id| hex::encode(id.0)).collect::<Vec<_>>(),
                })),
            )
                .into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "NOT_FOUND", "attestation_id": id_hex})),
        )
            .into_response(),
    }
}

/// GET /v1/evidence/:attestation_id — the offline evidence file
/// (`viper-evidence-v1`) of an attestation as of this node's tip: everything
/// `pqcd evidence verify` needs to check it against the network genesis with
/// no node at hand.
///
/// - 200: the evidence file.
/// - 400: the id is not 64 hex characters.
/// - 404: no such attestation in the state.
/// - 403: the node hides token state (`api.expose_token_state` off). An
///   evidence file proves the attester's keys with the whole account leaf,
///   balance and nonce included, and a leaf cannot be cut without breaking
///   the proof: such a node serves no evidence.
/// - 429: per-IP limit (the one of `POST /v1/txs`; building evidence walks
///   the whole state three times under the state lock).
/// - 503: this node cannot build evidence — its validator-set history index
///   does not reach back to genesis, or a block it needs was pruned. The
///   message says which, and what the operator does about it.
/// - 500: state, chain store and index disagree; nothing is served.
pub(super) async fn handle_evidence(
    AxumPath(id_hex): AxumPath<String>,
    State(state): State<SharedLiveNodeState>,
    axum::extract::ConnectInfo(peer_addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    headers: axum::http::HeaderMap,
) -> Response {
    use crate::evidence::EvidenceError;

    let id: [u8; 32] = match hex::decode(&id_hex).ok().and_then(|b| b.try_into().ok()) {
        Some(id) => id,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "attestation_id must be 64 hex chars"})),
            )
                .into_response();
        }
    };
    let mut guard = state.lock().await;
    let client_ip = super::tx_submit::client_ip(
        guard.rate_limit.client_ip_header.as_deref(),
        &headers,
        peer_addr.ip(),
    );
    if guard.check_and_record_ip_request(client_ip) {
        let window_secs = guard.rate_limit.window_secs;
        let max = guard.rate_limit.max_requests_per_window;
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "error": "RATE_LIMITED",
                "message": format!(
                    "rate limit exceeded: max {max} requests per {window_secs}s per IP"
                ),
            })),
        )
            .into_response();
    }
    if !guard.config.api.expose_token_state {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "TOKEN_STATE_HIDDEN",
                "message": "this node hides token state (api.expose_token_state is off) and \
                            an evidence file contains the attester's account leaf, balance \
                            and nonce included: ask a node that exposes it",
            })),
        )
            .into_response();
    }
    let built = guard.build_evidence(&id);
    drop(guard);
    match built {
        Ok(evidence) => (StatusCode::OK, Json(evidence)).into_response(),
        Err(EvidenceError::NotFound) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "NOT_FOUND", "attestation_id": id_hex})),
        )
            .into_response(),
        Err(EvidenceError::Unavailable(message)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "EVIDENCE_UNAVAILABLE", "message": message})),
        )
            .into_response(),
        Err(EvidenceError::Inconsistent(message)) => {
            tracing::error!(
                attestation_id = %id_hex,
                reason = %message,
                "evidence: state, chain store and index disagree"
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "EVIDENCE_INCONSISTENT", "message": message})),
            )
                .into_response()
        }
    }
}

/// GET /v1/accounts/:address — returns nonce and balance for the notary (and other callers).
pub(super) async fn handle_account_nonce(
    axum::extract::Path(address_hex): axum::extract::Path<String>,
    State(state): State<SharedLiveNodeState>,
) -> Response {
    let bytes = match hex::decode(&address_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid address hex"})),
            )
                .into_response();
        }
    };
    let mut addr_bytes = [0u8; 32];
    addr_bytes.copy_from_slice(&bytes);
    let address = pqc_types::Address(addr_bytes);

    let guard = state.lock().await;
    match guard.state.get_account(&address) {
        Some(account) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "address": address_hex,
                "nonce": account.nonce,
                // A transaction of the account waits in this node's pool
                // under the current nonce: a wallet that signs another one
                // now would take its place or lose to it (TASK-257).
                "tx_pending": guard
                    .mempool
                    .pending_for_slot(&address.0, account.nonce)
                    .is_some(),
                "balance": account.balance.to_string(),
                // 0 = keyless (created by a transfer, not yet claimed with
                // `vault_create`): it can receive but not sign.
                "keys": account.keys.0.len(),
                // The registered keys themselves (no key material): a wallet
                // needs the versions in use to add a key and the algorithm
                // of each to co-sign a long-lived attestation (ADR-074).
                "key_list": account.keys.0.iter().map(|k| serde_json::json!({
                    "alg_id": k.alg_id.as_u16(),
                    "key_version": k.key_version,
                    "valid_from_height": k.valid_from_height,
                    "status": match k.status {
                        pqc_types::KeyStatus::Pending => "pending",
                        pqc_types::KeyStatus::Active => "active",
                        pqc_types::KeyStatus::Revoked => "revoked",
                    },
                    "allowed_tx_types": k.allowed_tx_types,
                    "public_key": hex::encode(&k.pk_bytes[..]),
                })).collect::<Vec<_>>(),
            })),
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "").into_response(),
    }
}

/// GET /v1/txs/:hash — finalized transaction lookup by SHAKE-256 hash.
///
/// Uses the RocksDB `tx_index` CF (ADR-032 / TASK-103) for O(1) lookup across
/// the full chain — including pre-checkpoint blocks that were previously
/// unreachable without scanning (TASK-104 closure).
///
/// Response field names match the explorer's `TxView` expectations:
///   tx_hash, block_height, sender, op_type, nonce, fee_venom, fee_tip,
///   alg_id, signature, op_payload, status.
pub(super) async fn handle_tx_lookup(
    AxumPath(hash_hex): AxumPath<String>,
    State(state): State<SharedLiveNodeState>,
) -> Response {
    use pqc_types::transaction::TxHash as PqTxHash;

    let hash_bytes: [u8; 32] = match hex::decode(&hash_hex).ok().and_then(|b| b.try_into().ok()) {
        Some(b) => b,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid tx hash: expected 64 hex chars"})),
            )
                .into_response();
        }
    };

    let target = PqTxHash(hash_bytes);

    // Phase 1: O(1) tx_index lookup — find the block height for this tx hash.
    let block_height_opt = {
        let guard = state.lock().await;
        match guard.disk.get_tx_block_height(&target) {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!(error = %e, "tx_index lookup error");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": "tx index lookup failed"})),
                )
                    .into_response();
            }
        }
    };

    let block_height = match block_height_opt {
        None => {
            // Not in a block: it may be waiting in this node's pool. The
            // answer stays 404, because every client so far (the wallet's
            // own `wait_for`, `rotate-peer-id`, which writes a salt on it)
            // reads a 2xx as "in a block". The body says `pending`, so a
            // transaction just submitted no longer reads as a lost one.
            let pending = {
                let guard = state.lock().await;
                guard.mempool.get(&hash_bytes).map(|entry| {
                    let mut view = tx_view(&hash_hex, &entry.tx, None);
                    view["error"] = "tx not in a block yet".into();
                    view
                })
            };
            return match pending {
                Some(view) => (StatusCode::NOT_FOUND, Json(view)).into_response(),
                None => (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({"error": "tx not found"})),
                )
                    .into_response(),
            };
        }
        Some(h) => h,
    };

    // Phase 2: read the block at the indexed height, find and return the tx.
    let stored_opt = {
        let guard = state.lock().await;
        guard.disk.read_stored_block_at_height(block_height)
    };

    if let Ok(Some(stored)) = stored_opt {
        for tx in &stored.included_transactions {
            let raw = match encode_tx(tx) {
                Ok(r) => r,
                Err(_) => continue,
            };
            if compute_tx_hash(&raw) == hash_bytes {
                return (
                    StatusCode::OK,
                    Json(tx_view(&hash_hex, tx, Some(stored.metadata.height))),
                )
                    .into_response();
            }
        }
    }

    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({"error": "tx not found"})),
    )
        .into_response()
}

/// The body of `GET /v1/txs/{hash}`: a transaction in a block
/// (`block_height` set, `status` "finalized") or one waiting in this node's
/// pool (`block_height` null, `status` "pending"). `fee_venom` is the fee
/// the transaction offers, the most it can be charged, not what a block
/// charged for it.
fn tx_view(
    hash_hex: &str,
    tx: &pqc_types::Transaction,
    block_height: Option<u64>,
) -> serde_json::Value {
    serde_json::json!({
        "tx_hash":      hash_hex,
        "block_height": block_height,
        "sender":       hex::encode(tx.sender.0),
        "op_type":      format!("{:?}", tx.msg_type),
        "nonce":        tx.nonce,
        "fee_venom":    tx.fee.to_string(),
        "fee_tip":      tx.fee_tip,
        "alg_id":       format!("{:?}", tx.sig_alg_id),
        "signature":    hex::encode(&tx.signature),
        "op_payload":   hex::encode(&tx.payload),
        "status":       if block_height.is_some() { "finalized" } else { "pending" },
    })
}

#[cfg(test)]
mod tx_view_tests {
    use super::tx_view;
    use pqc_crypto::alg::AlgId;
    use pqc_types::{Address, MsgType, Transaction};

    fn tx() -> Transaction {
        Transaction {
            tx_version: 1,
            chain_id: vec![1; 32],
            msg_type: MsgType::TokenTransfer,
            sender: Address([0xAA; 32]),
            nonce: 7,
            fee: 30_000,
            fee_tip: 0,
            gas_limit: 100_000,
            payload: vec![0xA0],
            sig_alg_id: AlgId::MlDsa65,
            sig_key_version: 1,
            signature: vec![1, 2, 3],
        }
    }

    #[test]
    fn a_transaction_in_the_pool_is_pending_and_has_no_height() {
        let view = tx_view("ab", &tx(), None);
        assert_eq!(view["status"], "pending");
        assert!(view["block_height"].is_null());
        assert_eq!(view["nonce"], 7);
        assert_eq!(view["fee_venom"], "30000");
    }

    #[test]
    fn a_transaction_in_a_block_is_finalized_at_its_height() {
        let view = tx_view("ab", &tx(), Some(16_600));
        assert_eq!(view["status"], "finalized");
        assert_eq!(view["block_height"], 16_600);
    }
}
