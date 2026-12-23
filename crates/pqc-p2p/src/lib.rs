// SPDX-License-Identifier: BUSL-1.1
//! P2P networking layer for Viper PQ Chain — ADR-041.
//!
//! Transport: QUIC primary, TCP/TLS 1.3 fallback.
//! Handshake: TLS 1.3 offering the X25519MLKEM768 hybrid group first
//! (codepoint 0x11EC), classical X25519 as the fallback. Since libp2p 0.57
//! this is what `libp2p-tls` / `libp2p-quic` do by themselves on the
//! aws-lc-rs provider; until 0.56 it took two vendored patches and the
//! `hybrid_kem_enabled` switch, which is still parsed and no longer changes
//! anything.
//!
//! **Scope**: the key exchange is hybrid post-quantum; the peer identity
//! that authenticates the handshake is still a classical Ed25519 libp2p key
//! (`KNOWN-ISSUES.md` R-14, upstream rust-libp2p#6462). The chain's
//! post-quantum guarantees sit at the ledger layer — ML-DSA signatures on
//! blocks, votes and transactions, SLH-DSA on long-lived attestations and
//! archival checkpoints — and hold however the bytes travel between hosts.
//!
//! Gossip: GossipSub v1.2 with IDONTWANT (critical for PQ signatures 2-16 KB).
//! GossipSub message authenticity uses the libp2p identity key (not ML-DSA);
//! block bodies inside the gossip envelope carry their own ML-DSA commit
//! signatures, which are the layer the consensus rules actually enforce.
//! A PQ binding of the libp2p session identity to the on-chain validator key
//! is tracked as a separate follow-up.
//!
//! Discovery (ADR-106): bootstrap peers and the persistent address book
//! ([`addrbook`]), fed by Identify and Kademlia random walks; outbound
//! peers kept at a target with /16 diversity, anchors redialled first at
//! restart; on-chain validator bindings protect validator peers. ENR-over-DNS
//! and discv5 are not implemented (`specs/p2p-libp2p.md` §11).

#[cfg(feature = "libp2p-backend")]
pub mod addrbook;
pub mod block_fetch;
pub mod block_fetch_by_hash;
pub mod config;
pub mod error;
pub mod message;
pub mod peer;
pub mod protocols;
pub mod snapshot_fetch;
pub mod topics;

#[cfg(feature = "libp2p-backend")]
pub mod behaviour;
#[cfg(feature = "libp2p-backend")]
pub mod discovery;
#[cfg(feature = "libp2p-backend")]
pub mod guard;
#[cfg(feature = "libp2p-backend")]
pub mod limits;
#[cfg(feature = "libp2p-backend")]
pub mod peer_score;
#[cfg(feature = "libp2p-backend")]
pub mod peering;
#[cfg(feature = "libp2p-backend")]
pub mod swarm;
#[cfg(feature = "libp2p-backend")]
pub mod transport;

pub use block_fetch::{
    BlockFetchRequest, BlockFetchRequestError, BlockFetchResponse, MAX_BLOCKS_PER_REQUEST,
    MAX_BLOCK_FETCH_RESPONSE_BYTES,
};
pub use block_fetch_by_hash::{BlockFetchByHashRequest, BlockFetchByHashResponse};
pub use config::{NodeRole, P2pConfig, PeeringConfig};
pub use error::P2pError;
pub use message::{GossipMessage, MessageType, MAX_BLOCK_TX_BYTES, MAX_GOSSIP_FRAME_BYTES};
pub use peer::{validator_peer_id_matches, PeerInfo, ValidatorPeerId};
pub use protocols::Protocols;
pub use snapshot_fetch::{SnapshotFetchRequest, SnapshotFetchResponse};
pub use topics::Topics;

// Re-export the libp2p types that downstream crates need to build a
// SwarmHandle without pulling libp2p into their own Cargo.toml. Only
// available when the libp2p backend is compiled in.
#[cfg(feature = "libp2p-backend")]
pub use libp2p::{identity::Keypair, multiaddr::Protocol, Multiaddr, PeerId};

/// The ML-DSA-65 identity of a 32-byte seed, which is zeroed (ADR-079). With
/// `post_quantum_only` the connections made with it accept only peers that have
/// an ML-DSA-65 identity too, and only the hybrid key exchange.
#[cfg(feature = "libp2p-backend")]
pub fn ml_dsa65_keypair(seed: &mut [u8; 32], post_quantum_only: bool) -> Keypair {
    libp2p_identity::ml_dsa65::Keypair::from_seed(seed)
        .expect("every 32-byte string is an ML-DSA-65 seed")
        .post_quantum_only(post_quantum_only)
        .into()
}
#[cfg(feature = "libp2p-backend")]
pub use swarm::{
    spawn as spawn_swarm, BlockFetchByHashRequestId, BlockFetchRequestId, GossipValidation,
    GossipVerdict, SnapshotFetchRequestId, SwarmCommand, SwarmEventRx, SwarmHandle,
    ViperSwarmEvent,
};
