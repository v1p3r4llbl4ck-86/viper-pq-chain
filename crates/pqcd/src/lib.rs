// SPDX-License-Identifier: BUSL-1.1
// A node must verify the signatures that travel inside state transitions
// (equivocation evidence, archival records). `pqc-state` does that only when
// its `pq-verifier` feature is on; this assertion makes a build without it a
// compile error instead of a silently unsafe binary.
const _: () = assert!(
    pqc_state::PQ_VERIFIER_ENABLED,
    "pqcd must be built with pqc-state/pq-verifier"
);

pub mod anchors;
pub mod api;
pub mod archival;
pub mod audit_log;
pub mod ceremony;
pub mod cold_storage;
pub mod devnet;
pub mod equivocation;
pub mod evidence;
pub mod hybrid;
pub mod keystore;
pub mod light;
pub mod list_index;
pub mod log_metrics;
pub mod node;
pub mod offline_tx;
pub mod p2p;
pub mod print;
pub mod release_identity;
pub mod tls;
// Keystore lives in its own crate since 2026-08-24 (viper-archival-sidecar must
// not link the node to load a keystore). Re-exported so `pqcd::wallet::…` keeps resolving.
pub use pqc_keystore as wallet;
