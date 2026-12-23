// SPDX-License-Identifier: BUSL-1.1
//! Integration test — discovery and the persistent address book (ADR-106).
//!
//! Three in-process swarms on loopback TCP. `B` knows nobody; `A` and `C`
//! know only `B`. `A` must find `C` through Kademlia (B's routing table is
//! fed from Identify), keep it in its address book, write the book at
//! shutdown, and — restarted with *no* bootstrap peer at all — reconnect to
//! `C` from the book alone (B is gone by then, and C never dials anyone but
//! B, so the connection can only come from A's book).
//!
//! Loopback addresses are private: the test sets `allow_private_addrs`,
//! which a public network leaves off. Timeouts are generous and every
//! wait polls for a condition; nothing depends on how fast the machine is.
//!
//! Execution: `cargo test -p pqc-p2p --features libp2p-backend --test discovery`.

#![cfg(feature = "libp2p-backend")]

use std::collections::HashSet;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::time::Duration;

use pqc_p2p::{
    config::{NodeRole, P2pConfig, PeeringConfig},
    Keypair, PeerId, SwarmEventRx, SwarmHandle, ViperSwarmEvent,
};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

const CHAIN_ID: &str = "viper-discovery-test";
/// Upper bound for any one wait. Discovery normally takes a few seconds.
const WAIT: Duration = Duration::from_secs(120);

fn reserve_port(start: u16) -> u16 {
    for port in start..(start + 200) {
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        if TcpListener::bind(addr).is_ok() {
            return port;
        }
    }
    panic!("no free port found starting at {start}");
}

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pqc-p2p-discovery-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn config(port: u16, bootstrap: Vec<String>, data_dir: Option<&Path>) -> P2pConfig {
    P2pConfig {
        role: NodeRole::Validator,
        validator_listen: Some(format!("127.0.0.1:{port}").parse().unwrap()),
        vfn_listen: None,
        public_listen: None,
        bootstrap_peers: bootstrap,
        external_addrs: vec![],
        gossip_mesh_n: 2,
        gossip_mesh_n_low: 1,
        gossip_mesh_n_high: 3,
        quic_enabled: false,
        tcp_tls_fallback: true,
        max_peers_per_asn: 8,
        chain_id: CHAIN_ID.into(),
        hybrid_kem_enabled: false,
        peering: PeeringConfig {
            data_dir: data_dir.map(Path::to_path_buf),
            allow_private_addrs: true,
            autonat: false,
            kad_walk_interval: Duration::from_secs(3),
            ..PeeringConfig::default()
        },
    }
}

fn addr_of(port: u16, peer: &PeerId) -> String {
    format!("/ip4/127.0.0.1/tcp/{port}/p2p/{peer}")
}

/// Spawn a swarm; its events go to a task that records connected peers in a
/// watch channel (so the swarm never blocks on a full event queue).
fn spawn(cfg: P2pConfig, key: Keypair) -> (SwarmHandle, watch::Receiver<HashSet<PeerId>>) {
    let (handle, rx) = pqc_p2p::spawn_swarm(cfg, key).expect("swarm spawn");
    let (tx, wrx) = watch::channel(HashSet::new());
    tokio::spawn(track(rx, tx));
    (handle, wrx)
}

async fn track(mut rx: SwarmEventRx, tx: watch::Sender<HashSet<PeerId>>) {
    while let Some(ev) = rx.recv().await {
        match ev {
            ViperSwarmEvent::PeerConnected(p) => {
                tx.send_modify(|s| {
                    s.insert(p);
                });
            }
            ViperSwarmEvent::PeerDisconnected(p) => {
                tx.send_modify(|s| {
                    s.remove(&p);
                });
            }
            ViperSwarmEvent::Stopped(_) => break,
            _ => {}
        }
    }
}

async fn wait_connected(rx: &mut watch::Receiver<HashSet<PeerId>>, peer: PeerId, tag: &str) {
    let ok = timeout(WAIT, rx.wait_for(|s| s.contains(&peer)))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false);
    assert!(ok, "[{tag}] not connected to {peer} within {WAIT:?}");
}

/// Wait until `path` exists and names `peer`.
async fn wait_book_names(path: &Path, peer: &PeerId) {
    let needle = peer.to_string();
    let ok = timeout(WAIT, async {
        loop {
            if std::fs::read_to_string(path).is_ok_and(|s| s.contains(&needle)) {
                return;
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .is_ok();
    assert!(ok, "address book {} never named {peer}", path.display());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_finds_a_third_peer_through_kademlia_and_returns_to_it_from_its_address_book() {
    let (pb, pa, pc) = (
        reserve_port(24600),
        reserve_port(24800),
        reserve_port(25000),
    );
    let (kb, ka, kc) = (
        Keypair::generate_ed25519(),
        Keypair::generate_ed25519(),
        Keypair::generate_ed25519(),
    );
    let (idb, ida, idc) = (
        PeerId::from(kb.public()),
        PeerId::from(ka.public()),
        PeerId::from(kc.public()),
    );
    let dir_a = tmpdir("a");
    let book_a = dir_a.join(pqc_p2p::addrbook::ADDRBOOK_FILE);

    let (hb, _rb) = spawn(config(pb, vec![], None), kb);
    sleep(Duration::from_millis(400)).await;
    // C dials nobody but B: whatever connects A and C is A's doing.
    let mut cfg_c = config(pc, vec![addr_of(pb, &idb)], None);
    cfg_c.peering.discovery = false;
    let (hc, mut rc) = spawn(cfg_c, kc);
    wait_connected(&mut rc, idb, "C→B").await;

    // A knows only B.
    let (ha, mut ra) = spawn(
        config(pa, vec![addr_of(pb, &idb)], Some(&dir_a)),
        ka.clone(),
    );
    wait_connected(&mut ra, idb, "A→B").await;
    wait_connected(&mut ra, idc, "A→C via Kademlia").await;

    // Stopping writes the book; C is in it.
    ha.shutdown().await;
    wait_book_names(&book_a, &idc).await;
    // B goes too: the restarted A can reach C through its book alone.
    hb.shutdown().await;
    // Let the old listeners and connections go.
    sleep(Duration::from_secs(2)).await;

    // A again, same identity and data dir, no bootstrap peer at all.
    let (ha2, mut ra2) = spawn(config(pa, vec![], Some(&dir_a)), ka);
    wait_connected(
        &mut ra2,
        idc,
        "A (restarted, no bootstrap)→C from the address book",
    )
    .await;
    assert_ne!(ida, idc);

    ha2.shutdown().await;
    hc.shutdown().await;
    sleep(Duration::from_millis(300)).await;
    let _ = std::fs::remove_dir_all(&dir_a);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_discovery_off_a_node_keeps_to_its_bootstrap_peers() {
    let (pb, pa, pc) = (
        reserve_port(25200),
        reserve_port(25400),
        reserve_port(25600),
    );
    let (kb, ka, kc) = (
        Keypair::generate_ed25519(),
        Keypair::generate_ed25519(),
        Keypair::generate_ed25519(),
    );
    let (idb, idc) = (PeerId::from(kb.public()), PeerId::from(kc.public()));
    // B is a pre-0.35-like node too, so C (discovery on) cannot learn A
    // from B's routing table and dial it from its side.
    let mut cfg_b = config(pb, vec![], None);
    cfg_b.peering.discovery = false;
    let (hb, _rb) = spawn(cfg_b, kb);
    sleep(Duration::from_millis(400)).await;
    let (hc, mut rc) = spawn(config(pc, vec![addr_of(pb, &idb)], None), kc);
    wait_connected(&mut rc, idb, "C→B").await;

    let mut cfg = config(pa, vec![addr_of(pb, &idb)], None);
    cfg.peering.discovery = false;
    let (ha, mut ra) = spawn(cfg, ka);
    wait_connected(&mut ra, idb, "A→B").await;
    // Well past several walk and maintenance intervals.
    sleep(Duration::from_secs(25)).await;
    assert!(
        !ra.borrow().contains(&idc),
        "discovery off: A must not have dialled C"
    );
    ha.shutdown().await;
    hb.shutdown().await;
    hc.shutdown().await;
}
