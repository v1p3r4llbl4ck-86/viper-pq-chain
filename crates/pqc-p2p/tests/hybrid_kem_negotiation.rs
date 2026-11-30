// SPDX-License-Identifier: BUSL-1.1
//! X25519MLKEM768 on the libp2p TLS handshake.
//!
//! Until libp2p 0.56 the hybrid group needed two vendored patches
//! (`vendor/libp2p-{tls,quic}-pq/`) that injected the `rustls-post-quantum`
//! provider. libp2p 0.57 (libp2p-tls 0.7, libp2p-quic 0.14) builds its
//! configs on aws-lc-rs and offers the hybrid group by itself, so the
//! patches are gone and these tests pin the property on the upstream API:
//! if an upgrade ever drops the group, or stops preferring it, they fail.
//!
//! A full two-peer handshake that reads the negotiated group back would
//! need hooks libp2p-tls does not expose (the session lives behind the
//! `futures_rustls::TlsStream` boundary). Both ends of a libp2p connection
//! run this same code, and TLS 1.3 picks the first group of the client's
//! list that the server supports, so "first on both sides" is the property
//! that decides the outcome.

#![cfg(feature = "libp2p-backend")]

use libp2p::{
    identity::Keypair,
    tls::{make_client_config, make_server_config},
};
use rustls::NamedGroup;

fn client_kx_groups(cfg: &rustls::ClientConfig) -> Vec<NamedGroup> {
    cfg.crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect()
}

fn server_kx_groups(cfg: &rustls::ServerConfig) -> Vec<NamedGroup> {
    cfg.crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect()
}

#[test]
fn client_config_prefers_x25519_mlkem768() {
    let keypair = Keypair::generate_ed25519();
    let cfg = make_client_config(&keypair, None).expect("client config");

    let groups = client_kx_groups(&cfg);
    assert_eq!(
        groups.first(),
        Some(&NamedGroup::X25519MLKEM768),
        "X25519MLKEM768 must be the first client kx group, got {groups:?}",
    );
}

/// libp2p TLS is symmetric — every peer is both server and client — so the
/// server half is checked separately.
#[test]
fn server_config_prefers_x25519_mlkem768() {
    let keypair = Keypair::generate_ed25519();
    let cfg = make_server_config(&keypair).expect("server config");

    let groups = server_kx_groups(&cfg);
    assert_eq!(
        groups.first(),
        Some(&NamedGroup::X25519MLKEM768),
        "X25519MLKEM768 must be the first server kx group, got {groups:?}",
    );
}

/// The hybrid group is added next to the classical one, not instead of it:
/// a node on libp2p 0.57 must still complete a handshake with a peer that
/// only offers X25519 (a 0.56 node built without `hybrid-kem-tls`).
#[test]
fn classical_x25519_stays_as_fallback() {
    let keypair = Keypair::generate_ed25519();

    let client = client_kx_groups(&make_client_config(&keypair, None).expect("client config"));
    let server = server_kx_groups(&make_server_config(&keypair).expect("server config"));
    assert!(client.contains(&NamedGroup::X25519), "client: {client:?}");
    assert!(server.contains(&NamedGroup::X25519), "server: {server:?}");
}
