// SPDX-License-Identifier: BUSL-1.1
//! Composed libp2p network behaviour — ADR-041.
//!
//! GossipSub v1.2 (content-addressed IDs for PQ IDONTWANT) + Kademlia +
//! Identify + Ping + block-fetch request-response (TASK-135 step 12).

use libp2p::{
    autonat,
    gossipsub::{self, MessageAuthenticity, ValidationMode},
    identify, kad, ping, request_response,
    swarm::{behaviour::toggle::Toggle, NetworkBehaviour},
    PeerId, StreamProtocol,
};
use std::time::Duration;

use crate::{
    block_fetch::{BlockFetchRequest, BlockFetchResponse},
    block_fetch_by_hash::{BlockFetchByHashRequest, BlockFetchByHashResponse},
    config::P2pConfig,
    error::P2pError,
    protocols::Protocols,
    snapshot_fetch::{SnapshotFetchRequest, SnapshotFetchResponse},
};

/// The block-fetch sub-behaviour type alias. Kept short for readability
/// at the call sites in `swarm.rs`; the full generic CBOR behaviour name
/// is otherwise a mouthful on every event-match arm.
pub type BlockFetchBehaviour =
    request_response::cbor::Behaviour<BlockFetchRequest, BlockFetchResponse>;

/// The snapshot-fetch sub-behaviour type alias (Phase 8 M1 cold-start).
pub type SnapshotFetchBehaviour =
    request_response::cbor::Behaviour<SnapshotFetchRequest, SnapshotFetchResponse>;

/// The by-hash block-fetch sub-behaviour type alias (ADR-054 §Stage 4).
pub type BlockFetchByHashBehaviour =
    request_response::cbor::Behaviour<BlockFetchByHashRequest, BlockFetchByHashResponse>;

/// Composed network behaviour for a Viper node.
#[derive(NetworkBehaviour)]
#[behaviour(to_swarm = "ViperBehaviourEvent")]
pub struct ViperBehaviour {
    /// Bans and the validator-binding gate (ADR-106, [`crate::guard`]).
    /// First, so a refused connection is refused before the behaviours
    /// below set anything up for it.
    pub guard: crate::guard::PeerGuard,
    pub gossipsub: gossipsub::Behaviour,
    pub kademlia: kad::Behaviour<kad::store::MemoryStore>,
    pub identify: identify::Behaviour,
    pub ping: ping::Behaviour,
    pub block_fetch: BlockFetchBehaviour,
    pub snapshot_fetch: SnapshotFetchBehaviour,
    pub block_fetch_by_hash: BlockFetchByHashBehaviour,
    /// Inbound and per-peer connection caps (G-11, [`crate::limits`]).
    pub connection_limits: libp2p::connection_limits::Behaviour,
    /// AutoNAT v1: asks peers to dial an observed address back before it is
    /// advertised (ADR-106). Off with `peering.autonat = false`.
    pub autonat: Toggle<autonat::Behaviour>,
}

/// Events emitted by the composed behaviour.
//
// `large_enum_variant` allow: the variants wrap libp2p sub-behaviour events
// of uneven size (`identify::Event` ~656 B vs ~320 B for the next-largest).
// Each event lives only for a single swarm poll before being consumed, so
// the stack footprint is irrelevant; boxing one variant would merely shift
// the lint to the next-largest while breaking the `From` plumbing below.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum ViperBehaviourEvent {
    Gossipsub(gossipsub::Event),
    Kademlia(kad::Event),
    Identify(identify::Event),
    Ping(ping::Event),
    BlockFetch(request_response::Event<BlockFetchRequest, BlockFetchResponse>),
    SnapshotFetch(request_response::Event<SnapshotFetchRequest, SnapshotFetchResponse>),
    BlockFetchByHash(request_response::Event<BlockFetchByHashRequest, BlockFetchByHashResponse>),
    Autonat(autonat::Event),
}

impl From<autonat::Event> for ViperBehaviourEvent {
    fn from(e: autonat::Event) -> Self {
        Self::Autonat(e)
    }
}

impl From<gossipsub::Event> for ViperBehaviourEvent {
    fn from(e: gossipsub::Event) -> Self {
        Self::Gossipsub(e)
    }
}
impl From<kad::Event> for ViperBehaviourEvent {
    fn from(e: kad::Event) -> Self {
        Self::Kademlia(e)
    }
}
impl From<identify::Event> for ViperBehaviourEvent {
    fn from(e: identify::Event) -> Self {
        Self::Identify(e)
    }
}
impl From<ping::Event> for ViperBehaviourEvent {
    fn from(e: ping::Event) -> Self {
        Self::Ping(e)
    }
}
/// The connection-limits behaviour emits no event.
impl From<std::convert::Infallible> for ViperBehaviourEvent {
    fn from(e: std::convert::Infallible) -> Self {
        match e {}
    }
}

impl From<request_response::Event<BlockFetchRequest, BlockFetchResponse>> for ViperBehaviourEvent {
    fn from(e: request_response::Event<BlockFetchRequest, BlockFetchResponse>) -> Self {
        Self::BlockFetch(e)
    }
}
impl From<request_response::Event<SnapshotFetchRequest, SnapshotFetchResponse>>
    for ViperBehaviourEvent
{
    fn from(e: request_response::Event<SnapshotFetchRequest, SnapshotFetchResponse>) -> Self {
        Self::SnapshotFetch(e)
    }
}
impl From<request_response::Event<BlockFetchByHashRequest, BlockFetchByHashResponse>>
    for ViperBehaviourEvent
{
    fn from(e: request_response::Event<BlockFetchByHashRequest, BlockFetchByHashResponse>) -> Self {
        Self::BlockFetchByHash(e)
    }
}

/// Domain tag of the GossipSub message id (see `message_id_fn`).
pub const GOSSIP_MESSAGE_ID_TAG: &[u8] = b"VIPER-GOSSIP-MSGID-V1";

/// Build the composed behaviour from an identity keypair and P2P config.
pub fn build_viper_behaviour(
    key: &libp2p::identity::Keypair,
    config: &P2pConfig,
) -> Result<ViperBehaviour, P2pError> {
    let local_peer_id = PeerId::from(key.public());

    // Content-addressed message IDs — enables GossipSub IDONTWANT deduplication.
    // Critical for PQ payloads: SLH-DSA-192s sigs are ~16 KB each.
    //
    // The id is a SHAKE-256 digest, not a `DefaultHasher` (SipHash with a
    // fixed key): with a 64-bit keyless hash a peer could craft a frame
    // that collides with a block or vote it wants to suppress, and every
    // node that saw the decoy first would drop the real one as a duplicate.
    // The topic is length-prefixed so (topic, data) cannot be re-split.
    let message_id_fn = |msg: &gossipsub::Message| {
        let topic = msg.topic.as_str().as_bytes();
        let id: [u8; 20] = pqc_crypto::shake256_n(&[
            GOSSIP_MESSAGE_ID_TAG,
            &(topic.len() as u64).to_le_bytes(),
            topic,
            &msg.data,
        ]);
        gossipsub::MessageId::from(id.to_vec())
    };

    let gossipsub_config = gossipsub::ConfigBuilder::default()
        .heartbeat_interval(Duration::from_secs(1))
        // Anonymous (the "StrictNoSign" policy of the GossipSub spec): a
        // frame carries no `from`, no `seqno` and no signature, and a frame
        // that carries any of them is rejected. The libp2p envelope
        // signature was Ed25519, the last classical signature on the gossip
        // path (R-14). Nothing relied on it for safety: every block, vote,
        // transaction and attestation inside a frame carries its own
        // ML-DSA / SLH-DSA signature and is verified on admission. Dropping
        // it removes the classical primitive instead of wrapping it, and
        // costs zero bytes per message.
        .validation_mode(ValidationMode::Anonymous)
        // Nothing is forwarded until the application has looked at it and
        // reported a verdict (`SwarmHandle::report_gossip_validation`). A
        // frame that does not decode, sits on the wrong topic or carries a
        // signature that does not verify stops at the first honest node
        // and costs the peer that forwarded it score.
        .validate_messages()
        .mesh_n(config.gossip_mesh_n)
        .mesh_n_low(config.gossip_mesh_n_low)
        .mesh_n_high(config.gossip_mesh_n_high)
        // libp2p requires mesh_outbound_min <= mesh_n_low and <= mesh_n / 2.
        // Default (2) breaks n=2 devnet and n=1 tests. Cap to both bounds so
        // small meshes validate; 2 is the production ceiling (matches libp2p
        // default for mesh_n >= 4).
        .mesh_outbound_min(
            config
                .gossip_mesh_n_low
                .min(config.gossip_mesh_n / 2)
                .min(2),
        )
        // The largest frame is a block: its transactions (capped by the
        // proposer at `MAX_BLOCK_TX_BYTES`) plus one commit signature per
        // validator. The libp2p default of 64 KiB did not hold a block
        // with a single long-lived attestation in it.
        .max_transmit_size(crate::MAX_GOSSIP_FRAME_BYTES)
        .message_id_fn(message_id_fn)
        .build()
        .map_err(|e| P2pError::Config(format!("gossipsub config: {e}")))?;

    // No envelope signature and no author field: see the validation mode
    // above. The only peer a receiver can name for a frame is the one that
    // handed it over (`propagation_source`), which the transport
    // authenticates.
    let mut gossipsub = gossipsub::Behaviour::new(MessageAuthenticity::Anonymous, gossipsub_config)
        .map_err(|e| P2pError::Config(format!("gossipsub init: {e}")))?;

    // Peer scoring — TASK-222 calibration (TASK-152 baseline replaced).
    // GossipSub v1.2 peer scoring penalises misbehaving peers (invalid
    // messages, mesh failures, IP colocation, behavioural anomalies)
    // and automatically reduces gossip, publish, and then disconnects
    // at increasing severity. This is the primary per-peer rate-limit
    // mechanism in libp2p gossipsub — there is no explicit bytes/sec
    // knob by design.
    //
    // The original landing used `PeerScoreParams::default()` which
    // wires zero per-topic weights (every topic at 0.5 baseline) and
    // permissive thresholds (graylist at -16000). That is fine for a
    // 3-validator devnet but inadequate at the 64-256 validator scale
    // band. The calibrated params live in `crate::peer_score`:
    //
    //   - per-topic weights ordered blocks > votes > updates > tx,
    //     reflecting operational severity of a missed message,
    //   - tightened thresholds (graylist -4000) sized for our PQ
    //     message regime where a single invalid block is 3-16 KB of
    //     wasted bandwidth,
    //   - explicit IP colocation + behaviour penalty + slow-peer
    //     decay weights,
    //   - retain_score = 1 h to defeat reconnect-to-reset.
    //
    // See `peer_score.rs` for the full audit-readable rationale.
    let peer_score_params = crate::peer_score::viper_peer_score_params(&config.chain_id);
    let peer_score_thresholds = crate::peer_score::viper_peer_score_thresholds();
    gossipsub
        .with_peer_score(peer_score_params, peer_score_thresholds)
        .map_err(|e| P2pError::Config(format!("gossipsub peer-score: {e}")))?;

    // Kademlia DHT — peer discovery (ADR-106). The protocol name is scoped
    // to the chain so a node never fills its routing table from another
    // network's DHT; nodes before 0.35 spoke `/ipfs/kad/1.0.0` and never
    // queried it, so nothing they did is lost.
    let store = kad::store::MemoryStore::new(local_peer_id);
    let kad_protocol = StreamProtocol::try_from_owned(kad_protocol_name(&config.chain_id))
        .map_err(|e| P2pError::Config(format!("kademlia protocol id: {e}")))?;
    let mut kad_cfg = kad::Config::new(kad_protocol);
    if config.peering.discovery {
        kad_cfg.set_periodic_bootstrap_interval(Some(Duration::from_secs(300)));
    } else {
        // Discovery off: the routing table stays empty (nothing is inserted
        // on connect, `peering.rs` adds nothing), so no query ever runs and
        // no peer is dialled through the DHT. The node still answers.
        kad_cfg.set_periodic_bootstrap_interval(None);
        kad_cfg.set_kbucket_inserts(kad::BucketInserts::Manual);
    }
    let kademlia = kad::Behaviour::with_config(local_peer_id, store, kad_cfg);

    // Identify — exchange listen addresses and protocol versions at connect time.
    let identify = identify::Behaviour::new(
        identify::Config::new("/viper/1.0.0".to_string(), key.public())
            .with_agent_version(format!("pqc-node/{}", env!("CARGO_PKG_VERSION"))),
    );

    let ping = ping::Behaviour::new(ping::Config::new());

    // Block-fetch request-response: CBOR codec over a chain-scoped
    // protocol ID (`/viper/{chain_id}/block-fetch/1.0.0`). `Full`
    // support means every node both serves requests (from its local
    // chain store) and issues them when it detects a gossip height
    // gap — role-based asymmetry is enforced at the application layer
    // (SPEC-P2P-002 §4.4 ValidatorPeerId binding), not here.
    //
    // TASK-179: explicit 10 s request timeout per SPEC-P2P-002 §7.1.
    // This matches the libp2p default today but pin it explicitly so
    // a future upstream default change cannot silently drift past the
    // spec budget (a proposer must receive its full catch-up batch
    // within one slot to avoid a round skip).
    let protocols = Protocols::for_chain(&config.chain_id);
    let block_fetch_protocol = StreamProtocol::try_from_owned(protocols.block_fetch.clone())
        .map_err(|e| P2pError::Config(format!("block-fetch protocol id: {e}")))?;
    let block_fetch_cfg =
        request_response::Config::default().with_request_timeout(Duration::from_secs(10));
    let block_fetch = request_response::cbor::Behaviour::new(
        std::iter::once((
            block_fetch_protocol,
            request_response::ProtocolSupport::Full,
        )),
        block_fetch_cfg,
    );

    // Snapshot-fetch: one-shot cold-start fetch of a trusted checkpoint.
    // Devnet-2 snapshots are ~30 KB at 100K blocks so the libp2p default
    // frame cap (~1 MiB) is plenty; the 512 MiB policy ceiling in
    // SPEC-P2P-002 §7.2 is future-proofing for archival nodes and is
    // not reached today. Revisit if a real network approaches 1 MiB.
    //
    // TASK-179: SPEC-P2P-002 §7.2 mandates two knobs the libp2p
    // defaults don't match:
    //   - 5 min (300 s) request timeout — a snapshot response can be
    //     MB-scale on archival nodes, far more than the 10 s default
    //     allows, and a cold-starting follower legitimately needs the
    //     full budget.
    //   - ≤4 concurrent inbound streams per peer — DoS mitigation
    //     during a cold-start catastrophe; the libp2p default (100)
    //     would let a malicious peer exhaust a follower's file
    //     descriptors and memory while it is trying to catch up.
    let snapshot_fetch_protocol = StreamProtocol::try_from_owned(protocols.snapshot_fetch.clone())
        .map_err(|e| P2pError::Config(format!("snapshot-fetch protocol id: {e}")))?;
    let snapshot_fetch_cfg = request_response::Config::default()
        .with_request_timeout(Duration::from_secs(300))
        .with_max_concurrent_streams(4);
    let snapshot_fetch = request_response::cbor::Behaviour::new(
        std::iter::once((
            snapshot_fetch_protocol,
            request_response::ProtocolSupport::Full,
        )),
        snapshot_fetch_cfg,
    );

    // ADR-054 §Stage 4 — by-hash block fetch. Lives alongside the
    // height-ranged block-fetch protocol and shares the same 10 s
    // request budget (a by-hash lookup is strictly cheaper than a
    // ranged fetch — single-block, single CF read). The orphan-
    // resolution flow uses this when the receiver knows exactly which
    // variant of a parent block it needs and the height-ranged form
    // cannot disambiguate.
    let block_fetch_by_hash_protocol =
        StreamProtocol::try_from_owned(protocols.block_fetch_by_hash.clone())
            .map_err(|e| P2pError::Config(format!("block-fetch-by-hash protocol id: {e}")))?;
    let block_fetch_by_hash_cfg =
        request_response::Config::default().with_request_timeout(Duration::from_secs(10));
    let block_fetch_by_hash = request_response::cbor::Behaviour::new(
        std::iter::once((
            block_fetch_by_hash_protocol,
            request_response::ProtocolSupport::Full,
        )),
        block_fetch_by_hash_cfg,
    );

    let autonat = Toggle::from(config.peering.autonat.then(|| {
        autonat::Behaviour::new(
            local_peer_id,
            autonat::Config {
                // Dial-back only from and to public addresses: on a private
                // devnet there is nothing to learn.
                only_global_ips: !config.peering.allow_private_addrs,
                ..autonat::Config::default()
            },
        )
    }));

    // No `bypass_peer_id`: it would lift the per-peer cap too (ADR-106).
    let connection_limits =
        libp2p::connection_limits::Behaviour::new(crate::limits::connection_limits());

    Ok(ViperBehaviour {
        guard: crate::guard::PeerGuard::new(
            config.peering.enforce_validator_bindings
                && matches!(config.role, crate::config::NodeRole::Validator),
        ),
        gossipsub,
        kademlia,
        identify,
        ping,
        block_fetch,
        snapshot_fetch,
        block_fetch_by_hash,
        connection_limits,
        autonat,
    })
}

/// Kademlia protocol name of a chain: `/viper/<chain_id>/kad/1.0.0`.
pub fn kad_protocol_name(chain_id: &str) -> String {
    format!("/viper/{chain_id}/kad/1.0.0")
}
