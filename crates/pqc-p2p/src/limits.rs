// SPDX-License-Identifier: BUSL-1.1
//! What one peer may take from this node (G-11).
//!
//! Three limits, all local to the node and none of them a consensus rule:
//!
//! * **Connections** — [`connection_limits`] caps pending and established
//!   inbound connections and the connections per peer
//!   ([`INBOUND_ESTABLISHED_MAX`] and the constants beside it).
//! * **Subnet diversity** — at most `max_peers_per_asn` inbound connections
//!   from one IPv4 /24 or IPv6 /48 ([`subnet_of`]). The node has no ASN
//!   table; a /24 is the share of the address space one operator most often
//!   holds, which is what SPEC-P2P-002 §5 asks the limit to stand for.
//!   Private, loopback and link-local addresses are not counted: inside a
//!   cluster or behind NAT every peer would share one subnet. Bootstrap
//!   peers are not counted either.
//! * **Requests** — a budget per peer and per minute for block, by-hash
//!   block and snapshot requests ([`RequestBudgets`]). A request over the
//!   budget is dropped without an answer: the asking side sees a failed
//!   request and retries after its own back-off, which is what an honest
//!   node catching up does anyway.
//!
//! [`connection_limits`]: libp2p::connection_limits

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use libp2p::{multiaddr::Protocol, Multiaddr, PeerId};

/// Inbound connections not yet established.
pub const INBOUND_PENDING_MAX: u32 = 32;
/// Inbound connections established at once.
pub const INBOUND_ESTABLISHED_MAX: u32 = 64;
/// Connections to one peer: one over QUIC and one over TCP.
pub const PER_PEER_ESTABLISHED_MAX: u32 = 2;

/// The limits of the connection-limits behaviour.
pub fn connection_limits() -> libp2p::connection_limits::ConnectionLimits {
    libp2p::connection_limits::ConnectionLimits::default()
        .with_max_pending_incoming(Some(INBOUND_PENDING_MAX))
        .with_max_established_incoming(Some(INBOUND_ESTABLISHED_MAX))
        .with_max_established_per_peer(Some(PER_PEER_ESTABLISHED_MAX))
}

/// The subnet an inbound connection counts against: the /24 of a public
/// IPv4 address (an IPv4 address mapped into IPv6 counts as IPv4), the /48
/// of a public IPv6 one. `None` for an address that is not public, or a
/// multiaddr without an IP (a DNS name, a memory transport): not counted.
pub fn subnet_of(addr: &Multiaddr) -> Option<IpAddr> {
    let ip = addr.iter().find_map(|p| match p {
        Protocol::Ip4(v4) => Some(IpAddr::V4(v4)),
        Protocol::Ip6(v6) => Some(IpAddr::V6(v6)),
        _ => None,
    })?;
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            if v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                // The carrier-grade NAT range (RFC 6598, a /10).
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
            {
                return None;
            }
            Some(IpAddr::V4(std::net::Ipv4Addr::from(
                u32::from(v4) & 0xffff_ff00,
            )))
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            if v6.is_loopback()
                || v6.is_unspecified()
                // fc00::/7 unique local, fe80::/10 link local.
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
            {
                return None;
            }
            Some(IpAddr::V6(std::net::Ipv6Addr::from(
                u128::from(v6) & (u128::MAX << 80),
            )))
        }
    }
}

/// The kinds of request a peer can ask this node to serve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestKind {
    /// Up to 16 blocks by height (`MAX_BLOCKS_PER_REQUEST`).
    Blocks,
    /// One block by hash (orphan parents).
    BlockByHash,
    /// A full state snapshot.
    Snapshot,
}

impl RequestKind {
    /// Requests of this kind one peer may make per minute. A node catching
    /// up asks for 16 blocks at a time and waits for each answer: 240 a
    /// minute is about 3 800 blocks, well past what the network makes.
    /// A snapshot is asked once on a cold start, and again only when that
    /// attempt failed.
    pub const fn per_minute(self) -> u32 {
        match self {
            RequestKind::Blocks => 240,
            RequestKind::BlockByHash => 240,
            RequestKind::Snapshot => 3,
        }
    }
}

/// Per-peer request counts in a one-minute window.
#[derive(Debug, Default)]
pub struct RequestBudgets {
    by_peer: HashMap<(PeerId, RequestKind), (u32, Instant)>,
}

impl RequestBudgets {
    /// Most (peer, kind) entries kept; the connection limits keep the real
    /// number far below.
    const CAP: usize = 4_096;
    const WINDOW: Duration = Duration::from_secs(60);

    /// Count one request; `true` when it is within the budget and may be
    /// served.
    pub fn admit(&mut self, peer: PeerId, kind: RequestKind, now: Instant) -> bool {
        let key = (peer, kind);
        if self.by_peer.len() >= Self::CAP && !self.by_peer.contains_key(&key) {
            self.by_peer
                .retain(|_, (_, start)| now.duration_since(*start) < Self::WINDOW);
            if self.by_peer.len() >= Self::CAP {
                // Every entry is live: the table is not the place to stop
                // a flood the connection limits let through. Start over.
                self.by_peer.clear();
            }
        }
        let entry = self.by_peer.entry(key).or_insert((0, now));
        if now.duration_since(entry.1) >= Self::WINDOW {
            *entry = (0, now);
        }
        entry.0 = entry.0.saturating_add(1);
        entry.0 <= kind.per_minute()
    }

    /// Forget a peer that has gone.
    pub fn forget(&mut self, peer: &PeerId) {
        self.by_peer.retain(|(p, _), _| p != peer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ma(s: &str) -> Multiaddr {
        s.parse().unwrap()
    }

    #[test]
    fn public_addresses_count_by_24_and_48_and_private_ones_not_at_all() {
        assert_eq!(
            subnet_of(&ma("/ip4/203.0.113.9/udp/26656/quic-v1")),
            subnet_of(&ma("/ip4/203.0.113.200/tcp/26656"))
        );
        assert_ne!(
            subnet_of(&ma("/ip4/203.0.113.9/tcp/1")),
            subnet_of(&ma("/ip4/198.51.100.9/tcp/1"))
        );
        assert_eq!(
            subnet_of(&ma("/ip6/2001:db8:1:2::1/tcp/1")),
            subnet_of(&ma("/ip6/2001:db8:1:ffff::9/tcp/1"))
        );
        assert_ne!(
            subnet_of(&ma("/ip6/2001:db8:1::1/tcp/1")),
            subnet_of(&ma("/ip6/2001:db8:2::1/tcp/1"))
        );
        // Carrier-grade NAT (RFC 6598), written without a dotted literal.
        let cgnat = format!("/ip4/{}/tcp/1", std::net::Ipv4Addr::new(100, 64, 1, 1));
        assert_eq!(subnet_of(&ma(&cgnat)), None, "{cgnat}");
        for private in [
            "/ip4/10.42.0.7/tcp/1",
            "/ip4/192.168.2.1/tcp/1",
            "/ip4/172.16.0.1/tcp/1",
            "/ip4/127.0.0.1/tcp/1",
            "/ip6/::1/tcp/1",
            "/ip6/fd00::1/tcp/1",
            "/ip6/fe80::1/tcp/1",
            "/dns4/example.org/tcp/1",
        ] {
            assert_eq!(subnet_of(&ma(private)), None, "{private}");
        }
        assert_eq!(
            subnet_of(&ma("/ip6/::ffff:203.0.113.9/tcp/1")),
            subnet_of(&ma("/ip4/203.0.113.1/tcp/1"))
        );
    }

    #[test]
    fn a_peer_over_its_budget_is_refused_until_the_window_turns() {
        let mut b = RequestBudgets::default();
        let peer: PeerId = "QmVYcGh2ynnpyUAAdzpbVQaCGAXah9CtwpvSfS9fN3o6tn"
            .parse()
            .unwrap();
        let other: PeerId = "12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA"
            .parse()
            .unwrap();
        let t0 = Instant::now();
        for _ in 0..RequestKind::Snapshot.per_minute() {
            assert!(b.admit(peer, RequestKind::Snapshot, t0));
        }
        assert!(!b.admit(peer, RequestKind::Snapshot, t0));
        // Another kind and another peer have budgets of their own.
        assert!(b.admit(peer, RequestKind::Blocks, t0));
        assert!(b.admit(other, RequestKind::Snapshot, t0));
        assert!(b.admit(peer, RequestKind::Snapshot, t0 + Duration::from_secs(61)));
        b.forget(&peer);
        assert!(b.by_peer.keys().all(|(p, _)| *p != peer));
    }
}
