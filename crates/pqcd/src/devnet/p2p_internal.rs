// SPDX-License-Identifier: BUSL-1.1
//! Internal HTTP P2P channel — KEM-authenticated devnet sync protocol.
//!
//! Extracted from `devnet.rs` 2026-05-10 as the eighth slice of the
//! split. Both halves of the protocol live here — the *client* side
//! (follower's outbound sync loop) above, the *server* side (router
//! and handlers exposed at `/internal/p2p/*`) below — bound by the
//! shared `PeerSession` and `KemKeyset` types and per-request
//! SHAKE-256 authentication tokens.
//!
//! Two cold-start helpers (`cold_start_from_snapshot`,
//! `cold_start_from_libp2p_snapshot`) live with the server side
//! because they consume the same snapshot path and reuse the
//! `compute_snapshot_token` derivation.
//!
//! `use super::*;` keeps every sibling helper (KEM session types,
//! LiveNodeState fields, gossip telemetry, etc) in scope.
//!
//! Note: `handle_metrics` and the chain-data sampling helpers stayed
//! in `devnet.rs` — they're tightly coupled to LiveNodeState's
//! private fields and a snapshot-pattern extraction is non-trivial
//! (see APPARMOR-PROFILE-AUDIT methodology comment for the same
//! rationale on a separate concern).

use super::*;

// ── P2P client side: outbound sync loop ──────────────────────────────────

/// Perform the three-step ML-KEM-768 handshake with a peer to establish an
/// authenticated P2P session.
///
/// 1. Fetch the peer's encapsulation key (`GET /internal/p2p/kem-pubkey`).
/// 2. Encapsulate a shared secret using 32 bytes of secure randomness.
/// 3. POST the ciphertext (`POST /internal/p2p/session`) — the peer decapsulates
///    and returns a session_id (hex of the first 16 bytes of the shared secret).
pub(super) async fn establish_session(client: &Client, peer: &PeerConfig) -> Result<PeerSession> {
    // Step 1: fetch peer's ML-KEM-768 encapsulation key.
    let pk_url = format!("http://{}/internal/p2p/kem-pubkey", peer.p2p_addr);
    let pk_resp: serde_json::Value = client
        .get(&pk_url)
        .send()
        .await
        .with_context(|| format!("KEM pubkey request to {} failed", peer.node_id))?
        .error_for_status()
        .with_context(|| format!("KEM pubkey response from {} not OK", peer.node_id))?
        .json()
        .await
        .context("failed to decode KEM pubkey response")?;
    let pk_hex = pk_resp["kem_pk"]
        .as_str()
        .context("kem_pk field missing from KEM pubkey response")?;
    let pk_bytes = hex::decode(pk_hex).context("invalid kem_pk hex")?;
    let kem_pk: [u8; KEM_PK_LEN] = pk_bytes
        .try_into()
        .map_err(|_| anyhow!("kem_pk must be {KEM_PK_LEN} bytes"))?;

    // Step 2: encapsulate using cryptographically secure randomness.
    let mut rand_bytes = [0u8; 32];
    getrandom::fill(&mut rand_bytes).context("getrandom failed for KEM encapsulation")?;
    let (ct, shared_secret) = kem_encapsulate(&kem_pk, &rand_bytes)
        .context("peer KEM public key failed mathematical validation")?;

    // Step 3: POST ciphertext; peer decapsulates and returns a session_id.
    let sess_url = format!("http://{}/internal/p2p/session", peer.p2p_addr);
    let sess_resp: serde_json::Value = client
        .post(&sess_url)
        .json(&serde_json::json!({ "ciphertext": hex::encode(ct) }))
        .send()
        .await
        .with_context(|| format!("session request to {} failed", peer.node_id))?
        .error_for_status()
        .with_context(|| format!("session response from {} not OK", peer.node_id))?
        .json()
        .await
        .context("failed to decode session response")?;
    let session_id = sess_resp["session_id"]
        .as_str()
        .context("session_id missing from session response")?
        .to_owned();

    tracing::info!(
        peer = %peer.node_id,
        session_id = %session_id,
        "ML-KEM-768 P2P session established"
    );
    Ok(PeerSession {
        session_id,
        shared_secret,
    })
}

pub(super) async fn sync_loop(
    state: SharedLiveNodeState,
    mut shutdown_rx: watch::Receiver<bool>,
    peers: Vec<PeerConfig>,
) -> Result<()> {
    let sync_interval_ms = {
        let guard = state.lock().await;
        guard.config.devnet.sync_interval_ms.max(25)
    };
    let client = Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .context("failed to build p2p HTTP client")?;
    let mut ticker = time::interval(Duration::from_millis(sync_interval_ms));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // Per-peer KEM sessions. Cleared on sync error; re-established on next tick.
    let mut sessions: HashMap<String, PeerSession> = HashMap::new();

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            _ = ticker.tick() => {
                for peer in &peers {
                    if let Err(err) = sync_from_peer(&state, &client, peer, &mut sessions).await {
                        tracing::warn!(peer = %peer.node_id, error = %err, "peer sync failed");
                        // Clear session so it is re-established on the next tick.
                        sessions.remove(&peer.node_id);
                        let mut guard = state.lock().await;
                        guard.last_sync_error = Some(format!("{}: {err:#}", peer.node_id));
                        guard.peer_sync_errors += 1;
                    }
                }
            }
        }
    }

    Ok(())
}

pub(super) async fn sync_from_peer(
    state: &SharedLiveNodeState,
    client: &Client,
    peer: &PeerConfig,
    sessions: &mut HashMap<String, PeerSession>,
) -> Result<()> {
    // Establish or reuse an ML-KEM-768 authenticated session with this peer.
    if !sessions.contains_key(&peer.node_id) {
        let session = establish_session(client, peer)
            .await
            .with_context(|| format!("KEM session establishment with {} failed", peer.node_id))?;
        sessions.insert(peer.node_id.clone(), session);
    }
    let session = sessions.get(&peer.node_id).ok_or_else(|| {
        anyhow::anyhow!("session for peer {} missing after insertion", peer.node_id)
    })?;

    let status = fetch_peer_status(client, peer).await?;

    loop {
        let next_height = {
            let guard = state.lock().await;
            let local_height = guard.disk.height();
            if local_height >= status.height {
                return Ok(());
            }
            local_height + 1
        };

        let bytes = fetch_peer_block(client, peer, next_height, session).await?;
        let stored = RocksDbChainStore::decode_block_bytes(&bytes).with_context(|| {
            format!(
                "failed to decode block {next_height} from peer {}",
                peer.node_id
            )
        })?;

        let mut guard = state.lock().await;
        // ADR-054 §Stage 4 — the legacy HTTP sync_loop has no by-hash
        // parent-fetch primitive (that lives in the libp2p path,
        // TASK-212), so an `OrphanedNeedsParent` outcome on this path
        // can only mean the peer is serving a block whose prev_hash
        // does not link to our local tip — i.e. a fork attempt or a
        // chain divergence. Bail with a sync error so the outer
        // `sync_loop` records `last_sync_error`, clears the KEM
        // session, and the operator + monitoring can flag the peer.
        // The orphan stays buffered in `orphan_cache` per ADR-054 §4
        // and will drain via `drain_orphan_children` if a future
        // peer/tick supplies the legitimate parent at the same height.
        let outcome = guard.import_remote_block(stored).with_context(|| {
            format!(
                "failed to import block {next_height} from peer {}",
                peer.node_id
            )
        })?;
        if let ImportOutcome::OrphanedNeedsParent { parent_hash } = outcome {
            anyhow::bail!(
                "ADR-054: peer {} served block at height {next_height} with prev_hash={} \
                 that does not link to local tip — buffered as orphan, halting sync from this peer",
                peer.node_id,
                hex::encode(parent_hash.0)
            );
        }
    }
}

pub(super) async fn fetch_peer_status(
    client: &Client,
    peer: &PeerConfig,
) -> Result<PeerStatusResponse> {
    let url = format!("http://{}/internal/p2p/status", peer.p2p_addr);
    client
        .get(url)
        .send()
        .await
        .context("peer status request failed")?
        .error_for_status()
        .context("peer status response was not successful")?
        .json::<PeerStatusResponse>()
        .await
        .context("failed to decode peer status response")
}

pub(super) async fn fetch_peer_block(
    client: &Client,
    peer: &PeerConfig,
    height: u64,
    session: &PeerSession,
) -> Result<Vec<u8>> {
    let token = compute_block_token(&session.shared_secret, height);
    let url = format!("http://{}/internal/p2p/blocks/{}", peer.p2p_addr, height);
    let response = client
        .get(url)
        .header("X-P2P-Session", &session.session_id)
        .header("X-P2P-Token", hex::encode(token))
        .send()
        .await
        .with_context(|| format!("peer block request failed for height {height}"))?
        .error_for_status()
        .with_context(|| format!("peer block response was not successful for height {height}"))?;
    response
        .bytes()
        .await
        .with_context(|| format!("failed to read peer block bytes for height {height}"))
        .map(|bytes| bytes.to_vec())
}

// ── P2P server side: routes + handlers + cold-start ─────────────────────

pub(super) fn p2p_router(state: SharedLiveNodeState) -> Router {
    Router::new()
        .route("/internal/p2p/status", get(handle_p2p_status))
        .route("/internal/p2p/kem-pubkey", get(handle_p2p_kem_pubkey))
        .route("/internal/p2p/session", post(handle_p2p_session))
        .route("/internal/p2p/blocks/{height}", get(handle_p2p_block))
        .route("/internal/p2p/snapshot", get(handle_p2p_snapshot))
        .route(
            "/internal/p2p/snapshot-proof/{height}",
            get(handle_p2p_snapshot_proof),
        )
        .route("/internal/metrics", get(handle_metrics))
        .with_state(state)
}

pub(super) async fn handle_p2p_status(
    State(state): State<SharedLiveNodeState>,
) -> Json<PeerStatusResponse> {
    let guard = state.lock().await;
    let snapshot = guard.snapshot();
    Json(PeerStatusResponse {
        node_id: snapshot.node_id,
        height: snapshot.height,
        tip_hash: hex::encode(snapshot.tip_hash.0),
        state_root: hex::encode(snapshot.state_root.0),
    })
}

pub(super) async fn handle_p2p_kem_pubkey(
    State(state): State<SharedLiveNodeState>,
) -> Json<serde_json::Value> {
    // Always serve the CURRENT epoch's encapsulation key — peers should
    // re-fetch this before establishing a new session so a rotation that
    // happens between session attempts is invisible to them. The previous
    // epoch's pk is intentionally NOT exposed: it lives in
    // `kem_keyset.previous` solely for grace-window decap of in-flight
    // session-establishment requests (see `handle_p2p_session`).
    let guard = state.lock().await;
    Json(serde_json::json!({
        "kem_pk": hex::encode(guard.kem_keyset.current.pk),
        "epoch_number": guard.kem_keyset.current.epoch_number,
    }))
}

#[derive(Deserialize)]
pub(super) struct SessionRequest {
    ciphertext: String,
}

pub(super) async fn handle_p2p_session(
    State(state): State<SharedLiveNodeState>,
    Json(req): Json<SessionRequest>,
) -> Result<Json<serde_json::Value>, DevnetHttpError> {
    let ct_bytes = hex::decode(&req.ciphertext)
        .map_err(|_| DevnetHttpError(StatusCode::BAD_REQUEST, "invalid ciphertext hex".into()))?;
    let ct: [u8; KEM_CT_LEN] = ct_bytes.try_into().map_err(|_| {
        DevnetHttpError(
            StatusCode::BAD_REQUEST,
            format!("ciphertext must be {KEM_CT_LEN} bytes"),
        )
    })?;

    let mut guard = state.lock().await;
    let current_height = guard.disk.height();
    // Decap with current.sk (and previous.sk if grace window is open).
    // Both candidate session_ids are inserted into `p2p_sessions` so an
    // already-established session that was decapped with the previous
    // epoch's key continues to validate; new session establishment that
    // raced a rotation may need the peer to retry. See `KemKeyset::
    // decapsulate_all` doc for the asymmetric grace-window semantics.
    let candidates = guard.kem_keyset.decapsulate_all(&ct, current_height);

    // The current-epoch decap is always first; that session_id is the
    // one returned in the response (peers in this codebase trust the
    // response session_id directly). The previous-epoch session_id, if
    // any, is registered server-side as defence-in-depth — costs ~1 ms
    // and creates an audit trail entry under the previous epoch number.
    let response_candidate = candidates
        .first()
        .expect("KemKeyset::decapsulate_all always returns at least the current-epoch result");
    let response_session_bytes =
        shake256_32(&[response_candidate.shared_secret.as_slice(), b"session-id"].concat());
    let response_session_id = hex::encode(&response_session_bytes[..16]);

    for candidate in &candidates {
        let session_bytes =
            shake256_32(&[candidate.shared_secret.as_slice(), b"session-id"].concat());
        let session_id = hex::encode(&session_bytes[..16]);
        guard
            .p2p_sessions
            .insert(session_id.clone(), candidate.shared_secret);
        tracing::debug!(
            session_id = %session_id,
            kem_epoch = candidate.epoch_number,
            "new P2P session established"
        );
    }

    Ok(Json(serde_json::json!({
        "session_id": response_session_id,
        "kem_epoch": response_candidate.epoch_number,
    })))
}

pub(super) async fn handle_p2p_block(
    State(state): State<SharedLiveNodeState>,
    axum_headers: axum::http::HeaderMap,
    AxumPath(height): AxumPath<u64>,
) -> Result<Response, DevnetHttpError> {
    // Authenticate the request using the KEM-derived session token.
    let session_id = axum_headers
        .get("x-p2p-session")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            DevnetHttpError(
                StatusCode::UNAUTHORIZED,
                "missing X-P2P-Session header".into(),
            )
        })?;
    let token_hex = axum_headers
        .get("x-p2p-token")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            DevnetHttpError(
                StatusCode::UNAUTHORIZED,
                "missing X-P2P-Token header".into(),
            )
        })?;

    let ss = {
        let guard = state.lock().await;
        guard.p2p_sessions.get(session_id).copied().ok_or_else(|| {
            DevnetHttpError(
                StatusCode::UNAUTHORIZED,
                "unknown or expired session".into(),
            )
        })?
    };

    let expected = compute_block_token(&ss, height);
    if token_hex != hex::encode(expected) {
        return Err(DevnetHttpError(
            StatusCode::UNAUTHORIZED,
            "invalid session token".into(),
        ));
    }

    let bytes = {
        let guard = state.lock().await;
        guard
            .disk
            .export_block_bytes(height)
            .map_err(|err| DevnetHttpError(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?
    };
    let Some(bytes) = bytes else {
        return Err(DevnetHttpError(
            StatusCode::NOT_FOUND,
            format!("block {height} not found"),
        ));
    };

    Ok(([(header::CONTENT_TYPE, "application/cbor")], bytes).into_response())
}

/// Compute the per-request SHAKE-256 authentication token for a block fetch.
///
/// `token = SHAKE-256(ss || "block-fetch" || height_be64)[..32]`
pub(super) fn compute_block_token(ss: &[u8; 32], height: u64) -> [u8; 32] {
    let mut input = Vec::with_capacity(51);
    input.extend_from_slice(ss);
    input.extend_from_slice(b"block-fetch");
    input.extend_from_slice(&height.to_be_bytes());
    shake256_32(&input)
}

/// Compute the session-scoped SHAKE-256 authentication token for a snapshot fetch.
///
/// `token = SHAKE-256(ss || "snapshot-fetch")[..32]`
pub(super) fn compute_snapshot_token(ss: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::with_capacity(44);
    input.extend_from_slice(ss);
    input.extend_from_slice(b"snapshot-fetch");
    shake256_32(&input)
}

/// Serve the current trusted checkpoint as a distributed snapshot.
///
/// Authentication: same ML-KEM-768 session as block fetch, but uses the
/// snapshot-fetch domain token (`compute_snapshot_token`).
///
/// Returns 404 if no checkpoint has been written yet.
pub(super) async fn handle_p2p_snapshot(
    State(state): State<SharedLiveNodeState>,
    axum_headers: axum::http::HeaderMap,
) -> Result<Response, DevnetHttpError> {
    check_snapshot_session(&state, &axum_headers).await?;
    let bytes = {
        let guard = state.lock().await;
        guard
            .disk
            .export_checkpoint_bytes()
            .map_err(|err| DevnetHttpError(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?
    };
    let Some(bytes) = bytes else {
        return Err(DevnetHttpError(
            StatusCode::NOT_FOUND,
            "no snapshot available yet".into(),
        ));
    };
    Ok(([(header::CONTENT_TYPE, "application/cbor")], bytes).into_response())
}

/// The proof of the snapshot at `height` (G-09), JSON
/// `viper-snapshot-proof-v1`, under the same session as the snapshot.
/// 404 when this node cannot build it.
pub(super) async fn handle_p2p_snapshot_proof(
    State(state): State<SharedLiveNodeState>,
    axum::extract::Path(height): axum::extract::Path<u64>,
    axum_headers: axum::http::HeaderMap,
) -> Result<Response, DevnetHttpError> {
    check_snapshot_session(&state, &axum_headers).await?;
    let proof = {
        let guard = state.lock().await;
        crate::evidence::build_snapshot_proof(&guard.disk, &guard.evidence_index, height)
    }
    .map_err(|e| DevnetHttpError(StatusCode::NOT_FOUND, e.to_string()))?;
    let bytes = serde_json::to_vec(&proof)
        .map_err(|e| DevnetHttpError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(([(header::CONTENT_TYPE, "application/json")], bytes).into_response())
}

/// The ML-KEM-768 session and snapshot-domain token of a snapshot request.
async fn check_snapshot_session(
    state: &SharedLiveNodeState,
    axum_headers: &axum::http::HeaderMap,
) -> Result<(), DevnetHttpError> {
    let session_id = axum_headers
        .get("x-p2p-session")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            DevnetHttpError(
                StatusCode::UNAUTHORIZED,
                "missing X-P2P-Session header".into(),
            )
        })?;
    let token_hex = axum_headers
        .get("x-p2p-token")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            DevnetHttpError(
                StatusCode::UNAUTHORIZED,
                "missing X-P2P-Token header".into(),
            )
        })?;

    let ss = {
        let guard = state.lock().await;
        guard.p2p_sessions.get(session_id).copied().ok_or_else(|| {
            DevnetHttpError(
                StatusCode::UNAUTHORIZED,
                "unknown or expired session".into(),
            )
        })?
    };

    let expected = compute_snapshot_token(&ss);
    if token_hex != hex::encode(expected) {
        return Err(DevnetHttpError(
            StatusCode::UNAUTHORIZED,
            "invalid session token".into(),
        ));
    }
    Ok(())
}

/// Fetch the snapshot (checkpoint bytes) from a peer via the authenticated P2P endpoint.
pub(super) async fn fetch_peer_snapshot(
    client: &Client,
    peer: &PeerConfig,
    session: &PeerSession,
) -> Result<Vec<u8>> {
    let token = compute_snapshot_token(&session.shared_secret);
    let url = format!("http://{}/internal/p2p/snapshot", peer.p2p_addr);
    let response = client
        .get(url)
        .header("X-P2P-Session", &session.session_id)
        .header("X-P2P-Token", hex::encode(token))
        .send()
        .await
        .with_context(|| format!("snapshot request to {} failed", peer.node_id))?
        .error_for_status()
        .with_context(|| format!("snapshot response from {} was not successful", peer.node_id))?;
    response
        .bytes()
        .await
        .context("failed to read snapshot bytes")
        .map(|bytes| bytes.to_vec())
}

/// Fetch the proof of the snapshot at `height` (G-09) from a peer.
pub(super) async fn fetch_peer_snapshot_proof(
    client: &Client,
    peer: &PeerConfig,
    session: &PeerSession,
    height: u64,
) -> Result<Vec<u8>> {
    let token = compute_snapshot_token(&session.shared_secret);
    let url = format!(
        "http://{}/internal/p2p/snapshot-proof/{height}",
        peer.p2p_addr
    );
    let response = client
        .get(url)
        .header("X-P2P-Session", &session.session_id)
        .header("X-P2P-Token", hex::encode(token))
        .send()
        .await
        .with_context(|| format!("snapshot proof request to {} failed", peer.node_id))?
        .error_for_status()
        .with_context(|| {
            format!(
                "{} has no proof of its snapshot (a release before 0.27, or an index that does \
                 not reach back to genesis)",
                peer.node_id
            )
        })?;
    response
        .bytes()
        .await
        .context("failed to read the snapshot proof")
        .map(|bytes| bytes.to_vec())
}

/// Perform a cold-start snapshot bootstrap from a trusted peer.
///
/// Called when the local disk store is empty AND `devnet.snapshot_source` is configured.
/// This function:
/// 1. Establishes a KEM session with the snapshot source peer.
/// 2. Fetches the peer's current status to determine the tip height.
/// 3. Downloads the snapshot (checkpoint at height H).
/// 4. Downloads tail blocks H+1..peer_height.
/// 5. Calls `disk.bootstrap_from_external_snapshot` to validate and persist everything.
///
/// After return, the disk store is at the peer's tip height and ready for
/// `recover_tip_with_checkpoint` followed by normal tail sync.
/// A network with no genesis validator set (a single-producer development
/// network) has no quorum certificate to prove a block final, so no snapshot
/// proof can exist there: its snapshot is taken as before G-09, said loudly.
/// A network with validators never comes here, see `devnet.rs`.
fn warn_unproven_snapshot_on_a_network_without_validators(snapshot_height: u64) {
    tracing::warn!(
        snapshot_height,
        "cold-start: this network has no genesis validator set, the snapshot is taken without a proof"
    );
}

pub(super) async fn cold_start_from_snapshot(
    disk: &mut RocksDbChainStore,
    snapshot_source_addr: &str,
    chain_id: &[u8],
    fork_digest: pqc_types::ForkDigest,
    anchor: Option<&viper_evidence::NetworkAnchor>,
) -> Result<Vec<u8>> {
    let client = Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .context("failed to build snapshot HTTP client")?;

    let snapshot_peer = PeerConfig {
        node_id: "snapshot-source".to_owned(),
        p2p_addr: snapshot_source_addr.to_owned(),
    };

    tracing::info!(
        peer = %snapshot_source_addr,
        "cold-start: establishing KEM session with snapshot source",
    );
    let session = establish_session(&client, &snapshot_peer)
        .await
        .with_context(|| format!("cold-start: KEM session with {snapshot_source_addr} failed"))?;

    let peer_status = fetch_peer_status(&client, &snapshot_peer)
        .await
        .context("cold-start: peer status fetch failed")?;
    let peer_height = peer_status.height;

    tracing::info!(
        peer = %snapshot_source_addr,
        peer_height,
        "cold-start: fetching snapshot",
    );
    let snapshot_bytes = fetch_peer_snapshot(&client, &snapshot_peer, &session)
        .await
        .context("cold-start: snapshot download failed")?;

    // Decode the snapshot height so we know how many tail blocks to fetch.
    // Use a minimal decode — just the outer fields needed for height.
    let snapshot_height = {
        let record = RocksDbChainStore::decode_snapshot_metadata(&snapshot_bytes)
            .context("cold-start: failed to parse snapshot metadata")?;
        record.0
    };
    // G-09: the snapshot is taken only with a proof that makes its block
    // final from this node's own genesis.
    let proof_bytes = match anchor {
        Some(anchor) => {
            let proof_bytes =
                fetch_peer_snapshot_proof(&client, &snapshot_peer, &session, snapshot_height)
                    .await
                    .context("cold-start: snapshot proof download failed")?;
            crate::evidence::check_snapshot_proof(anchor, &snapshot_bytes, &proof_bytes)
                .context("cold-start: snapshot refused, it is not proven from the genesis")?;
            proof_bytes
        }
        None => {
            warn_unproven_snapshot_on_a_network_without_validators(snapshot_height);
            Vec::new()
        }
    };

    // Fetch tail blocks (snapshot_height+1)..peer_height.
    let mut tail_block_bytes: Vec<Vec<u8>> = Vec::new();
    for height in (snapshot_height + 1)..=peer_height {
        tracing::debug!(height, "cold-start: fetching tail block");
        let block_bytes = fetch_peer_block(&client, &snapshot_peer, height, &session)
            .await
            .with_context(|| format!("cold-start: tail block at height {height} failed"))?;
        tail_block_bytes.push(block_bytes);
    }

    tracing::info!(
        peer = %snapshot_source_addr,
        snapshot_height,
        tail_blocks = tail_block_bytes.len(),
        "cold-start: applying snapshot and tail blocks",
    );

    disk.bootstrap_from_external_snapshot(
        &snapshot_bytes,
        &tail_block_bytes,
        chain_id,
        fork_digest,
    )
    .context("cold-start: bootstrap_from_external_snapshot failed")?;

    tracing::info!(
        final_height = disk.height(),
        "cold-start: bootstrap complete",
    );
    Ok(proof_bytes)
}

/// A node with an empty disk that is asked for a snapshot says so at once.
///
/// While it waits for its own snapshot the node does not run its event
/// loop yet, so a request that reached it stayed unanswered: two nodes
/// started together on empty disks (a new network, a test) each waited the
/// whole retry schedule — about 100 s — for the other. The empty reply is
/// the truth (this function runs only on an empty disk), and the asker's
/// answer to it is immediate: genesis.
async fn tell_a_cold_peer_we_have_nothing(
    handle: &pqc_p2p::SwarmHandle,
    event: &crate::p2p::InboundP2pEvent,
) {
    if let crate::p2p::InboundP2pEvent::SnapshotFetchRequest {
        peer, request_id, ..
    } = event
    {
        crate::p2p::incr_snapshot_requests_received();
        tracing::info!(%peer, "libp2p cold-start: asked for a snapshot while cold — replying empty");
        if let Err(e) = handle
            .reply_snapshot_fetch(*request_id, pqc_p2p::SnapshotFetchResponse::default())
            .await
        {
            tracing::warn!(%peer, error = %e, "libp2p cold-start: empty snapshot reply failed");
        }
    }
}

/// Wait `for_how_long`, answering the snapshot requests that arrive
/// meanwhile; every other event is dropped, as in the response wait.
async fn wait_answering_cold_peers(
    handle: &pqc_p2p::SwarmHandle,
    inbound_rx: &mut tokio::sync::mpsc::UnboundedReceiver<crate::p2p::InboundP2pEvent>,
    for_how_long: Duration,
) {
    let deadline = tokio::time::Instant::now() + for_how_long;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return;
        }
        match tokio::time::timeout(remaining, inbound_rx.recv()).await {
            Ok(Some(event)) => tell_a_cold_peer_we_have_nothing(handle, &event).await,
            // Channel closed: nothing more can arrive, sit the time out.
            Ok(None) => {
                tokio::time::sleep(remaining).await;
                return;
            }
            Err(_) => return,
        }
    }
}

/// The bootstrap peers a cold start can ask, in the order of the
/// configuration: the `/p2p/<peer_id>` of every multiaddr that has one.
fn snapshot_candidates(bootstrap_peers: &[String]) -> Vec<pqc_p2p::PeerId> {
    let mut out: Vec<pqc_p2p::PeerId> = Vec::new();
    for addr in bootstrap_peers {
        let Ok(ma) = addr.parse::<pqc_p2p::Multiaddr>() else {
            tracing::warn!(bootstrap = %addr, "libp2p cold-start: bootstrap multiaddr does not parse");
            continue;
        };
        let id = ma.iter().find_map(|p| match p {
            pqc_p2p::Protocol::P2p(id) => Some(id),
            _ => None,
        });
        match id {
            Some(id) if !out.contains(&id) => out.push(id),
            Some(_) => {}
            None => {
                tracing::warn!(bootstrap = %addr, "libp2p cold-start: bootstrap multiaddr missing /p2p/<peer_id>");
            }
        }
    }
    out
}

/// What one bootstrap peer did with a snapshot request.
enum SnapshotAnswer {
    /// A checkpoint: the node starts from it.
    Snapshot(pqc_p2p::SnapshotFetchResponse),
    /// The peer has none (a young chain, or a peer that is itself cold).
    Empty,
    /// The request did not reach the peer.
    Unreachable,
    /// Connected, perhaps, and silent for the whole wait.
    Silent,
    /// A snapshot without a proof that ties it to this node's genesis, or
    /// with one that does not hold (G-09). The peer is not asked again.
    Unproven,
}

/// A peer that could not be reached this many times is not asked again.
const UNREACHABLE_IS_DOWN_AFTER: u32 = 3;

/// The peers left to ask after `peer` gave `answer`; `None` for a
/// snapshot. An empty reply settles that peer, as does being unreachable
/// `UNREACHABLE_IS_DOWN_AFTER` times: a single failed dial is often the
/// race between this request and the connection being set up (TASK-234).
fn after_answer(
    candidates: &mut Vec<pqc_p2p::PeerId>,
    unreachable: &mut HashMap<pqc_p2p::PeerId, u32>,
    peer: pqc_p2p::PeerId,
    answer: &SnapshotAnswer,
) {
    let settled = match answer {
        SnapshotAnswer::Snapshot(_) | SnapshotAnswer::Silent => false,
        SnapshotAnswer::Empty | SnapshotAnswer::Unproven => true,
        SnapshotAnswer::Unreachable => {
            let n = unreachable.entry(peer).or_insert(0);
            *n += 1;
            *n >= UNREACHABLE_IS_DOWN_AFTER
        }
    };
    if settled {
        candidates.retain(|p| *p != peer);
    }
}

/// Phase 8 M1 cold-start via libp2p. Asks the bootstrap peers, in turn,
/// for their latest trusted checkpoint via `/viper/<chain>/snapshot/1.0.0`,
/// then hands off to `bootstrap_from_external_snapshot` with an empty tail
/// slice. Tail-block catch-up is deliberately NOT performed here: the
/// steady-state gossip + block-fetch path (TASK-135 steps 11–13) closes
/// the resulting gap incrementally once the node starts processing
/// events, which keeps the cold-start critical section short and avoids
/// competing with the main consumer loop for the `inbound_rx` channel.
///
/// How long it takes when there is no snapshot to be had:
///   * every peer answers "none" (a young chain; peers that are cold
///     themselves — see `tell_a_cold_peer_we_have_nothing`): the handshake
///     grace, 5 s;
///   * every peer is down: three turns of asking 3 s apart, about 11 s (it
///     was the whole schedule, 93 s, when a failed dial was not reported
///     here);
///   * a peer is connected and silent: 8 s for each such attempt and 8 s
///     before the next turn, six attempts at least, as before.
///
/// Failure paths (all bailed with a descriptive error — the caller
/// treats libp2p cold-start failures as non-fatal):
///   * no bootstrap multiaddr with a `/p2p/<peer_id>` component
///   * no peer left to ask: each one has no checkpoint or is unreachable
///   * no answer after the last attempt
///   * `bootstrap_from_external_snapshot` rejected the bytes
///
/// Returns the snapshot proof taken with the snapshot (empty on a network
/// without validators), for the evidence index (G-09).
pub(super) async fn cold_start_from_libp2p_snapshot(
    disk: &mut RocksDbChainStore,
    handle: &pqc_p2p::SwarmHandle,
    inbound_rx: &mut tokio::sync::mpsc::UnboundedReceiver<crate::p2p::InboundP2pEvent>,
    libp2p_cfg: &crate::node::Libp2pConfig,
    chain_id: &[u8],
    fork_digest: pqc_types::ForkDigest,
    anchor: Option<&viper_evidence::NetworkAnchor>,
) -> Result<Vec<u8>> {
    let response = fetch_proven_snapshot(handle, inbound_rx, libp2p_cfg, anchor).await?;
    tracing::info!(
        snapshot_height = response.snapshot_height,
        snapshot_bytes_len = response.snapshot_bytes.len(),
        "libp2p cold-start: snapshot received — bootstrapping"
    );
    disk.bootstrap_from_external_snapshot(&response.snapshot_bytes, &[], chain_id, fork_digest)
        .context("libp2p cold-start: bootstrap_from_external_snapshot failed")?;
    tracing::info!(
        final_height = disk.height(),
        "libp2p cold-start: bootstrap complete; tail catch-up will follow via block-fetch"
    );
    Ok(response.proof)
}

/// Ask the bootstrap peers for a snapshot until one gives a snapshot proven
/// from this node's genesis (`anchor`; any snapshot when `None`, a network
/// without validators). Used by the cold start and, on a node whose
/// evidence index does not reach back to genesis, for the proof alone.
pub(super) async fn fetch_proven_snapshot(
    handle: &pqc_p2p::SwarmHandle,
    inbound_rx: &mut tokio::sync::mpsc::UnboundedReceiver<crate::p2p::InboundP2pEvent>,
    libp2p_cfg: &crate::node::Libp2pConfig,
    anchor: Option<&viper_evidence::NetworkAnchor>,
) -> Result<pqc_p2p::SnapshotFetchResponse> {
    let mut candidates = snapshot_candidates(&libp2p_cfg.bootstrap_peers);
    if candidates.is_empty() {
        anyhow::bail!("libp2p cold-start: no bootstrap peer with a /p2p/<peer_id> to ask");
    }
    // TASK-234 — the bootstrap auto-dial races the first request: wait for
    // the transport handshake, and do not give a peer up on one failure.
    const INITIAL_HANDSHAKE_GRACE: Duration = Duration::from_secs(5);
    const RETRY_BACKOFF: Duration = Duration::from_secs(8);
    // Between two turns in which no peer was silent: nothing to wait for
    // but a connection being set up.
    const UNREACHABLE_BACKOFF: Duration = Duration::from_secs(3);
    const PER_ATTEMPT_RESPONSE_TIMEOUT: Duration = Duration::from_secs(8);
    // Six attempts as before, and never fewer than it takes to find every
    // peer down.
    let max_attempts = u32::try_from(candidates.len())
        .unwrap_or(u32::MAX)
        .saturating_mul(UNREACHABLE_IS_DOWN_AFTER)
        .max(6);

    tracing::info!(
        peers = candidates.len(),
        "libp2p cold-start: waiting for transport handshake"
    );
    wait_answering_cold_peers(handle, inbound_rx, INITIAL_HANDSHAKE_GRACE).await;

    let mut unreachable: HashMap<pqc_p2p::PeerId, u32> = HashMap::new();
    // Position in the turn: a pause comes only after every peer left has
    // been asked once.
    let mut next = 0usize;
    let mut silent_this_turn = false;
    for attempt in 1..=max_attempts {
        if next >= candidates.len() {
            next = 0;
            let pause = if silent_this_turn {
                RETRY_BACKOFF
            } else {
                UNREACHABLE_BACKOFF
            };
            silent_this_turn = false;
            wait_answering_cold_peers(handle, inbound_rx, pause).await;
        }
        let peer_id = candidates[next];
        // Stale events from earlier attempts: answer the requests, drop
        // the rest, so the wait below sees only what follows this request.
        while let Ok(event) = inbound_rx.try_recv() {
            tell_a_cold_peer_we_have_nothing(handle, &event).await;
        }
        let answer = match handle
            .request_snapshot(peer_id, pqc_p2p::SnapshotFetchRequest::default())
            .await
        {
            Err(e) => {
                tracing::warn!(peer = %peer_id, attempt, error = %e, "libp2p cold-start: request not dispatched");
                SnapshotAnswer::Unreachable
            }
            Ok(_) => {
                crate::p2p::incr_snapshot_requests_sent();
                tracing::info!(peer = %peer_id, attempt, max_attempts, "libp2p cold-start: snapshot request dispatched");
                snapshot_answer_from(handle, inbound_rx, peer_id, PER_ATTEMPT_RESPONSE_TIMEOUT)
                    .await
            }
        };
        // G-09: a snapshot is taken only with a proof that makes its block
        // final from this node's own genesis.
        let answer = match answer {
            SnapshotAnswer::Snapshot(response) if anchor.is_none() => {
                warn_unproven_snapshot_on_a_network_without_validators(response.snapshot_height);
                SnapshotAnswer::Snapshot(response)
            }
            SnapshotAnswer::Snapshot(response) => match anchor
                .ok_or_else(|| anyhow::anyhow!("no genesis anchor"))
                .and_then(|anchor| {
                    crate::evidence::check_snapshot_proof(
                        anchor,
                        &response.snapshot_bytes,
                        &response.proof,
                    )
                }) {
                Ok(_) => SnapshotAnswer::Snapshot(response),
                Err(e) => {
                    tracing::warn!(
                        peer = %peer_id,
                        snapshot_height = response.snapshot_height,
                        error = %format!("{e:#}"),
                        "libp2p cold-start: snapshot refused, it is not proven from the genesis"
                    );
                    SnapshotAnswer::Unproven
                }
            },
            other => other,
        };
        match &answer {
            SnapshotAnswer::Snapshot(_) => {}
            SnapshotAnswer::Empty => {
                tracing::info!(peer = %peer_id, "libp2p cold-start: peer has no checkpoint");
            }
            SnapshotAnswer::Unreachable => {
                tracing::info!(peer = %peer_id, attempt, "libp2p cold-start: peer not reachable");
            }
            SnapshotAnswer::Silent => {
                tracing::warn!(peer = %peer_id, attempt, "libp2p cold-start: no response in {PER_ATTEMPT_RESPONSE_TIMEOUT:?}");
            }
            SnapshotAnswer::Unproven => {}
        }
        if let SnapshotAnswer::Snapshot(response) = answer {
            tracing::info!(
                peer = %peer_id,
                snapshot_height = response.snapshot_height,
                attempt,
                "libp2p: snapshot taken from a bootstrap peer"
            );
            return Ok(response);
        }
        let before = candidates.len();
        after_answer(&mut candidates, &mut unreachable, peer_id, &answer);
        if candidates.is_empty() {
            anyhow::bail!(
                "libp2p cold-start: no bootstrap peer has a proven checkpoint to give (none yet, \
                 not reachable, or none with a proof from the genesis)"
            );
        }
        if candidates.len() == before {
            // The peer stays in the turn: move on to the next one.
            next += 1;
        }
        if matches!(answer, SnapshotAnswer::Silent) {
            silent_this_turn = true;
        }
    }
    anyhow::bail!("libp2p cold-start: no snapshot after {max_attempts} attempts")
}

/// Wait up to `for_how_long` for `peer_id`'s answer to the request just
/// sent. Requests from other cold nodes are answered meanwhile; every
/// other event is dropped (the steady-state path sees them again).
async fn snapshot_answer_from(
    handle: &pqc_p2p::SwarmHandle,
    inbound_rx: &mut tokio::sync::mpsc::UnboundedReceiver<crate::p2p::InboundP2pEvent>,
    peer_id: pqc_p2p::PeerId,
    for_how_long: Duration,
) -> SnapshotAnswer {
    let deadline = tokio::time::Instant::now() + for_how_long;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return SnapshotAnswer::Silent;
        }
        let Some(event) = tokio::time::timeout(remaining, inbound_rx.recv())
            .await
            .ok()
            .flatten()
        else {
            return SnapshotAnswer::Silent;
        };
        match event {
            crate::p2p::InboundP2pEvent::SnapshotFetchResponse { peer, response }
                if peer == peer_id =>
            {
                crate::p2p::incr_snapshot_responses_received();
                return if response.is_empty() {
                    SnapshotAnswer::Empty
                } else {
                    SnapshotAnswer::Snapshot(response)
                };
            }
            crate::p2p::InboundP2pEvent::SnapshotFetchFailed { peer } if peer == peer_id => {
                return SnapshotAnswer::Unreachable;
            }
            other => tell_a_cold_peer_we_have_nothing(handle, &other).await,
        }
    }
}

#[cfg(test)]
mod cold_start_tests {
    use super::*;

    #[test]
    fn candidates_are_the_peer_ids_of_the_bootstrap_list_once_each() {
        let a = pqc_p2p::PeerId::random();
        let b = pqc_p2p::PeerId::random();
        let list = vec![
            format!("/ip4/127.0.0.1/tcp/1000/p2p/{a}"),
            "/ip4/127.0.0.1/tcp/1001".to_string(),
            "not a multiaddr".to_string(),
            format!("/ip4/127.0.0.1/tcp/1002/p2p/{b}"),
            format!("/ip4/127.0.0.2/tcp/1000/p2p/{a}"),
        ];
        assert_eq!(snapshot_candidates(&list), vec![a, b]);
        assert!(snapshot_candidates(&[]).is_empty());
    }

    #[test]
    fn a_peer_is_given_up_when_it_has_nothing_or_stays_unreachable() {
        let a = pqc_p2p::PeerId::random();
        let b = pqc_p2p::PeerId::random();
        let c = pqc_p2p::PeerId::random();
        let mut candidates = vec![a, b, c];
        let mut unreachable = HashMap::new();
        // Silence settles nothing; an empty answer settles the peer.
        after_answer(
            &mut candidates,
            &mut unreachable,
            a,
            &SnapshotAnswer::Silent,
        );
        assert_eq!(candidates, vec![a, b, c]);
        after_answer(&mut candidates, &mut unreachable, b, &SnapshotAnswer::Empty);
        assert_eq!(candidates, vec![a, c]);
        // One failed dial is the race with the connection; the third is a
        // peer that is down.
        for _ in 1..UNREACHABLE_IS_DOWN_AFTER {
            after_answer(
                &mut candidates,
                &mut unreachable,
                c,
                &SnapshotAnswer::Unreachable,
            );
            assert_eq!(candidates, vec![a, c]);
        }
        after_answer(
            &mut candidates,
            &mut unreachable,
            c,
            &SnapshotAnswer::Unreachable,
        );
        assert_eq!(candidates, vec![a]);
    }
}
