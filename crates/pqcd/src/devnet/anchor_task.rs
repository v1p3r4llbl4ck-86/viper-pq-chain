// SPDX-License-Identifier: BUSL-1.1
//! The task that anchors the chain outside the chain (ADR-081).
//!
//! It is the only code of the node that speaks to the OpenTimestamps
//! calendars and to the time-stamping authorities, and it is kept away from
//! everything else: it takes the state lock only to copy block hashes out
//! of memory, never across a request; every request has a timeout; an error
//! is a log line and a counter, and the task goes on. It returns only when
//! the node shuts down.

use std::time::{Duration, Instant};

use anyhow::Result;

use super::SharedLiveNodeState;
use crate::anchors::{block_hash_at, unix_now, Anchorer, SharedAnchorStatus};

/// The block hashes of `first..=last`, or `None` when the node does not hold
/// them all. Older blocks are read from disk, so the state lock is taken one
/// chunk of heights at a time and the node keeps serving in between.
async fn window_hashes(
    state: &SharedLiveNodeState,
    first: u64,
    last: u64,
) -> Option<Vec<[u8; 32]>> {
    const CHUNK: u64 = 50;
    let mut hashes = Vec::with_capacity((last - first + 1) as usize);
    let mut from = first;
    while from <= last {
        let to = last.min(from.saturating_add(CHUNK - 1));
        {
            let guard = state.lock().await;
            for height in from..=to {
                match block_hash_at(&guard.disk, height) {
                    Ok(Some(hash)) => hashes.push(hash),
                    Ok(None) => return None,
                    Err(e) => {
                        tracing::warn!(height, error = %format!("{e:#}"), "anchors: block not readable");
                        return None;
                    }
                }
            }
        }
        tokio::task::yield_now().await;
        from = to + 1;
    }
    Some(hashes)
}

fn publish(anchorer: &mut Anchorer, status: &SharedAnchorStatus, ran: bool) {
    let mut status = status
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    anchorer.fill_status(&mut status);
    if ran {
        status.last_run_unix = Some(unix_now());
    }
}

/// One look at the chain: anchor the windows that are due, and from time to
/// time ask the calendars about the proofs that are still pending.
async fn pass(
    state: &SharedLiveNodeState,
    anchorer: &mut Anchorer,
    last_upgrade: &mut Option<Instant>,
) {
    let now = unix_now();
    let tip = state.lock().await.disk.height();
    for (first, last) in anchorer.due_windows(tip, now) {
        let Some(hashes) = window_hashes(state, first, last).await else {
            tracing::info!(
                first,
                last,
                "anchors: this node does not hold every block of the window; skipped"
            );
            continue;
        };
        if let Err(e) = anchorer.anchor_window(first, last, &hashes, now).await {
            tracing::warn!(first, last, error = %format!("{e:#}"), "anchors: window not anchored");
            anchorer.last_error = Some(format!("{e:#}"));
        }
    }
    let upgrade_every = Duration::from_secs(anchorer.config().upgrade_interval_secs.max(1));
    if last_upgrade.is_none_or(|at| at.elapsed() >= upgrade_every) {
        *last_upgrade = Some(Instant::now());
        let summary = anchorer.upgrade_pending(now).await;
        if summary.asked > 0 {
            tracing::info!(
                asked = summary.asked,
                upgraded = summary.upgraded,
                still_pending = summary.still_pending,
                failed = summary.failed,
                "anchors: pending OpenTimestamps proofs checked"
            );
        }
    }
}

/// Runs until shutdown. Never returns an error: a failure of an outside
/// service must not take the node down with it.
pub(super) async fn anchor_loop(
    state: SharedLiveNodeState,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    mut anchorer: Anchorer,
    status: SharedAnchorStatus,
) -> Result<()> {
    let poll = Duration::from_secs(anchorer.config().poll_interval_secs.max(1));
    tracing::info!(
        window_blocks = anchorer.config().window_blocks,
        calendars = anchorer.config().ots_calendars.len(),
        authorities = anchorer.config().tsa_urls.len(),
        dir = %anchorer.store().dir().display(),
        "anchors: external anchoring is on"
    );
    publish(&mut anchorer, &status, false);
    let mut last_upgrade: Option<Instant> = None;
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return Ok(());
                }
            }
            () = tokio::time::sleep(poll) => {
                // A shutdown in the middle of a pass ends it at once: the
                // pass is dropped at its next await, and a window file is
                // written whole or not at all.
                tokio::select! {
                    _ = shutdown_rx.changed() => return Ok(()),
                    () = pass(&state, &mut anchorer, &mut last_upgrade) => {}
                }
                publish(&mut anchorer, &status, true);
            }
        }
    }
}
