// SPDX-License-Identifier: BUSL-1.1
//! R-14 — nothing travels the mesh before a node has looked at it.
//!
//! Three swarms in a line, A — B — C. GossipSub runs with
//! `validate_messages`, so B forwards A's frame to C only after B's
//! application reported `GossipVerdict::Accept`. A frame B rejects stops
//! at B.

#![cfg(feature = "libp2p-backend")]

use std::net::{SocketAddr, TcpListener};
use std::time::Duration;

use pqc_p2p::{
    config::{NodeRole, P2pConfig},
    GossipMessage, GossipValidation, GossipVerdict, Keypair, MessageType, Multiaddr, PeerId,
    SwarmEventRx, SwarmHandle, ViperSwarmEvent,
};
use tokio::time::{sleep, timeout};

const CHAIN_ID: &str = "viper-gossip-validation-test";

fn config(listen: SocketAddr) -> P2pConfig {
    P2pConfig {
        role: NodeRole::Validator,
        validator_listen: Some(listen),
        vfn_listen: None,
        public_listen: None,
        bootstrap_peers: vec![],
        external_addrs: vec![],
        gossip_mesh_n: 1,
        gossip_mesh_n_low: 1,
        gossip_mesh_n_high: 2,
        quic_enabled: false,
        tcp_tls_fallback: true,
        max_peers_per_asn: 8,
        chain_id: CHAIN_ID.into(),
        hybrid_kem_enabled: false,
        peering: Default::default(),
    }
}

fn reserve_port(start: u16) -> u16 {
    for port in start..(start + 200) {
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        if TcpListener::bind(addr).is_ok() {
            return port;
        }
    }
    panic!("no free port found starting at {start}");
}

struct Node {
    handle: SwarmHandle,
    rx: SwarmEventRx,
    peer_id: PeerId,
    port: u16,
}

async fn spawn(start_port: u16) -> Node {
    let port = reserve_port(start_port);
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let keypair = Keypair::generate_ed25519();
    let peer_id = PeerId::from(keypair.public());
    let (handle, rx) = pqc_p2p::spawn_swarm(config(addr), keypair).expect("swarm spawn");
    sleep(Duration::from_millis(400)).await;
    Node {
        handle,
        rx,
        peer_id,
        port,
    }
}

/// Next gossip frame with `payload`, with its validation ticket. Panics if
/// `forbidden` connects meanwhile: the line topology would be gone and the
/// test would prove nothing.
async fn next_frame(
    node: &mut Node,
    payload: &[u8],
    forbidden: PeerId,
    wait: Duration,
) -> Option<(GossipValidation, PeerId)> {
    timeout(wait, async {
        while let Some(ev) = node.rx.recv().await {
            match ev {
                ViperSwarmEvent::PeerConnected(pid) if pid == forbidden => {
                    panic!("line topology broken: {pid} connected directly")
                }
                ViperSwarmEvent::Message {
                    msg,
                    forwarded_by,
                    validation,
                    ..
                } if msg.payload == payload => return Some((validation, forwarded_by)),
                _ => {}
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_is_forwarded_only_after_the_application_accepts_it() {
    let _ = tracing_subscriber::fmt::try_init();

    let a = spawn(39300).await;
    let mut b = spawn(39500).await;
    let mut c = spawn(39700).await;
    let nobody = PeerId::random();

    let dial_b: Multiaddr = format!("/ip4/127.0.0.1/tcp/{}", b.port).parse().unwrap();
    a.handle.dial(dial_b.clone()).await.expect("A dial B");
    c.handle.dial(dial_b).await.expect("C dial B");
    // Let both links come up and the meshes form (heartbeat = 1 s).
    sleep(Duration::from_secs(4)).await;

    // 1. B rejects: the frame must stop at B.
    let rejected = b"frame B rejects".to_vec();
    a.handle
        .publish(GossipMessage::new(
            MessageType::Transaction,
            CHAIN_ID,
            rejected.clone(),
        ))
        .await
        .expect("A publish");
    let (ticket, from) = next_frame(&mut b, &rejected, nobody, Duration::from_secs(20))
        .await
        .expect("B must receive A's frame");
    assert_eq!(from, a.peer_id);
    b.handle
        .report_gossip_validation(ticket, GossipVerdict::Reject)
        .await
        .expect("B reject");
    assert!(
        next_frame(&mut c, &rejected, a.peer_id, Duration::from_secs(5))
            .await
            .is_none(),
        "C received a frame B rejected"
    );

    // 2. B says nothing: the frame is not forwarded either.
    let unreported = b"frame B never reports on".to_vec();
    a.handle
        .publish(GossipMessage::new(
            MessageType::Transaction,
            CHAIN_ID,
            unreported.clone(),
        ))
        .await
        .expect("A publish");
    let _ticket = next_frame(&mut b, &unreported, nobody, Duration::from_secs(20))
        .await
        .expect("B must receive A's frame");
    assert!(
        next_frame(&mut c, &unreported, a.peer_id, Duration::from_secs(5))
            .await
            .is_none(),
        "C received a frame B never validated"
    );

    // 3. B accepts: now C gets it, from B.
    let accepted = b"frame B accepts".to_vec();
    a.handle
        .publish(GossipMessage::new(
            MessageType::Transaction,
            CHAIN_ID,
            accepted.clone(),
        ))
        .await
        .expect("A publish");
    let (ticket, _) = next_frame(&mut b, &accepted, nobody, Duration::from_secs(20))
        .await
        .expect("B must receive A's frame");
    b.handle
        .report_gossip_validation(ticket, GossipVerdict::Accept)
        .await
        .expect("B accept");
    let (_, from) = next_frame(&mut c, &accepted, a.peer_id, Duration::from_secs(20))
        .await
        .expect("C must receive the frame B accepted");
    assert_eq!(from, b.peer_id, "C got the frame from B, the relay");

    a.handle.shutdown().await;
    b.handle.shutdown().await;
    c.handle.shutdown().await;
}
