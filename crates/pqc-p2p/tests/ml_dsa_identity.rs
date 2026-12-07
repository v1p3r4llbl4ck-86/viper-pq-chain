// SPDX-License-Identifier: BUSL-1.1
//! ADR-079 — node identities with an ML-DSA-65 key.
//!
//! For each pair of identities: do two nodes connect, over TCP/TLS and over
//! QUIC? A connection counts when **both** sides report it and it is still up a
//! moment later: in TLS 1.3 the client finishes before the server has looked at
//! its certificate.
#![cfg(feature = "libp2p-backend")]

use std::{net::SocketAddr, time::Duration};

use libp2p::tls::certificate;
use pqc_p2p::{
    config::{NodeRole, P2pConfig},
    ml_dsa65_keypair, Keypair, Multiaddr, PeerId, SwarmEventRx, ViperSwarmEvent,
};
use tokio::time::{sleep, timeout, Instant};

#[derive(Clone, Copy, Debug)]
enum Id {
    Classical,
    MlDsa,
    MlDsaOnly,
}

fn keypair(id: Id, n: u8) -> Keypair {
    match id {
        Id::Classical => Keypair::generate_ed25519(),
        Id::MlDsa => ml_dsa65_keypair(&mut [n; 32], false),
        Id::MlDsaOnly => ml_dsa65_keypair(&mut [n; 32], true),
    }
}

fn free_port(quic: bool) -> u16 {
    if quic {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap().port()
    } else {
        let s = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap().port()
    }
}

fn config(quic: bool, port: u16) -> P2pConfig {
    let listen: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let mut c = P2pConfig::devnet("ml-dsa-identity-test");
    c.role = NodeRole::Validator;
    c.validator_listen = Some(listen);
    c.gossip_mesh_n = 1;
    c.gossip_mesh_n_low = 1;
    c.gossip_mesh_n_high = 2;
    c.quic_enabled = quic;
    c.tcp_tls_fallback = !quic;
    c
}

/// Whether `rx` reports `peer` connected and then keeps it for a second.
async fn stays_connected(rx: &mut SwarmEventRx, peer: PeerId) -> bool {
    let mut up = false;
    let mut deadline = Instant::now() + Duration::from_secs(4);
    while let Ok(Some(ev)) = timeout(
        deadline.saturating_duration_since(Instant::now()),
        rx.recv(),
    )
    .await
    {
        match ev {
            ViperSwarmEvent::PeerConnected(p) if p == peer => {
                up = true;
                deadline = Instant::now() + Duration::from_secs(1);
            }
            ViperSwarmEvent::PeerDisconnected(p) if p == peer => up = false,
            _ => {}
        }
    }
    up
}

async fn connects(dialer: Id, listener: Id, quic: bool) -> bool {
    let (port_a, port_b) = (free_port(quic), free_port(quic));
    let (key_a, key_b) = (keypair(dialer, 1), keypair(listener, 2));
    let (id_a, id_b) = (PeerId::from(key_a.public()), PeerId::from(key_b.public()));
    let (a, mut rx_a) = pqc_p2p::spawn_swarm(config(quic, port_a), key_a).expect("spawn A");
    let (b, mut rx_b) = pqc_p2p::spawn_swarm(config(quic, port_b), key_b).expect("spawn B");
    sleep(Duration::from_millis(300)).await;
    let transport = if quic {
        format!("udp/{port_b}/quic-v1")
    } else {
        format!("tcp/{port_b}")
    };
    let addr: Multiaddr = format!("/ip4/127.0.0.1/{transport}/p2p/{id_b}")
        .parse()
        .unwrap();
    a.dial(addr).await.expect("dial");
    let (up_a, up_b) = tokio::join!(
        stays_connected(&mut rx_a, id_b),
        stays_connected(&mut rx_b, id_a)
    );
    a.shutdown().await;
    b.shutdown().await;
    up_a && up_b
}

async fn check(quic: bool) {
    use Id::*;
    for (dialer, listener, expected) in [
        (MlDsa, MlDsa, true),
        (Classical, MlDsa, true),
        (MlDsa, Classical, true),
        (MlDsaOnly, MlDsaOnly, true),
        (MlDsaOnly, MlDsa, true),
        (MlDsa, MlDsaOnly, true),
        (Classical, MlDsaOnly, false),
        (MlDsaOnly, Classical, false),
    ] {
        assert_eq!(
            connects(dialer, listener, quic).await,
            expected,
            "{dialer:?} dials {listener:?}, quic={quic}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_connects_to_whom_over_tcp_tls() {
    check(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_connects_to_whom_over_quic() {
    check(true).await;
}

/// No elliptic-curve signature is left in the certificate of an ML-DSA node:
/// the only signature scheme it verifies under is ML-DSA-65.
#[test]
fn the_certificate_of_an_ml_dsa_identity_is_ml_dsa_throughout() {
    let key = ml_dsa65_keypair(&mut [7; 32], false);
    let (der, _) = certificate::generate(&key).expect("certificate");
    let parsed = certificate::parse(&der).expect("valid");
    assert!(parsed.is_post_quantum());
    assert_eq!(parsed.peer_id(), PeerId::from(key.public()));
    // The DER-encoded OIDs id-ecPublicKey (RFC 5480) and id-Ed25519 (RFC 8410).
    let ec = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    let ed = [0x06, 0x03, 0x2b, 0x65, 0x70];
    let has = |needle: &[u8]| der.as_ref().windows(needle.len()).any(|w| w == needle);
    assert!(!has(&ec) && !has(&ed));

    let (classical, _) = certificate::generate(&Keypair::generate_ed25519()).expect("certificate");
    let has = |needle: &[u8]| {
        classical
            .as_ref()
            .windows(needle.len())
            .any(|w| w == needle)
    };
    assert!(has(&ec), "the check above looks for the right thing");
}

/// Any changed byte of the certificate makes it invalid.
#[test]
fn a_tampered_certificate_is_refused() {
    let key = ml_dsa65_keypair(&mut [8; 32], false);
    let (der, _) = certificate::generate(&key).expect("certificate");
    for at in (40..der.len()).step_by(487) {
        let mut bytes = der.as_ref().to_vec();
        bytes[at] ^= 1;
        assert!(certificate::parse(&bytes.into()).is_err(), "byte {at}");
    }
}

#[test]
fn post_quantum_only_offers_no_classical_key_exchange() {
    let key = ml_dsa65_keypair(&mut [9; 32], true);
    let cfg = libp2p::tls::make_client_config(&key, None).expect("client config");
    let groups: Vec<_> = cfg
        .crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(groups, [rustls::NamedGroup::X25519MLKEM768]);
}

/// The PeerId of a key must never change: it is in other nodes' configuration.
#[test]
fn the_protobuf_form_round_trips() {
    let key = ml_dsa65_keypair(&mut [3; 32], false);
    let encoded = key.public().encode_protobuf();
    let decoded = libp2p::identity::PublicKey::try_decode_protobuf(&encoded).expect("decodes");
    assert_eq!(decoded, key.public());
    let sig = key.sign(b"message").expect("signs");
    assert!(decoded.verify(b"message", &sig));
    assert!(!decoded.verify(b"another", &sig));
}
