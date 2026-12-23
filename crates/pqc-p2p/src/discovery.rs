// SPDX-License-Identifier: BUSL-1.1
//! Peer selection, external address confirmation, bans and validator
//! protection — ADR-106. Plain logic, no swarm: `swarm.rs` feeds it events
//! and acts on what it returns, and the tests here drive it directly.

use std::collections::{HashMap, HashSet, VecDeque};

use libp2p::{multiaddr::Protocol, Multiaddr, PeerId};

use crate::limits::{group_of, NetGroup};

/// Pick up to `want` peers to dial from `candidates` (best first), keeping
/// at most `max_per_group` outbound connections in any one public /16 or
/// /32. `outbound` holds the groups of the outbound connections already
/// open (bootstrap and validator peers are left out by the caller). A
/// candidate's group is the group of its first address; non-public and DNS
/// addresses are not limited (`NetGroup::Local`, `NetGroup::Named`).
/// `skip` leaves out peers already connected, being dialled, banned or
/// resting.
pub fn select_outbound(
    candidates: &[(PeerId, Vec<Multiaddr>)],
    want: usize,
    outbound: &HashMap<NetGroup, usize>,
    max_per_group: usize,
    skip: impl Fn(&PeerId) -> bool,
) -> Vec<(PeerId, Vec<Multiaddr>)> {
    let mut counts = outbound.clone();
    let mut out = Vec::new();
    for (peer, addrs) in candidates {
        if out.len() >= want {
            break;
        }
        if skip(peer) || addrs.is_empty() {
            continue;
        }
        let group = group_of(&addrs[0]);
        let limited = !matches!(group, NetGroup::Local | NetGroup::Named);
        if limited && max_per_group > 0 {
            let n = counts.entry(group).or_insert(0);
            if *n >= max_per_group {
                continue;
            }
            *n += 1;
        }
        out.push((*peer, addrs.clone()));
    }
    out
}

/// Peers whose gossip score is below `threshold` and that are not
/// protected: the ones to ban now.
pub fn peers_to_ban(
    scores: impl IntoIterator<Item = (PeerId, Option<f64>)>,
    threshold: f64,
    protected: &HashSet<PeerId>,
) -> Vec<PeerId> {
    scores
        .into_iter()
        .filter(|(p, s)| s.is_some_and(|s| s < threshold) && !protected.contains(p))
        .map(|(p, _)| p)
        .collect()
}

/// The address a peer observed this node at, rewritten onto this node's own
/// listen port for the same transport. Over TCP without port reuse the
/// observed port is the ephemeral port of an outbound connection, which
/// nobody can dial; the IP is what the observer actually knows. `None`
/// when no listen address uses the observed transport.
pub fn translate_observed(observed: &Multiaddr, listen: &[Multiaddr]) -> Option<Multiaddr> {
    let mut obs = observed.iter();
    let ip = match obs.next()? {
        p @ (Protocol::Ip4(_) | Protocol::Ip6(_)) => p,
        _ => return None,
    };
    let obs_rest: Vec<Protocol> = obs.filter(|p| !matches!(p, Protocol::P2p(_))).collect();
    for l in listen {
        let mut it = l.iter();
        let lip = it.next();
        let same_family = matches!(
            (&ip, &lip),
            (Protocol::Ip4(_), Some(Protocol::Ip4(_))) | (Protocol::Ip6(_), Some(Protocol::Ip6(_)))
        );
        if !same_family {
            continue;
        }
        let lrest: Vec<Protocol> = it.filter(|p| !matches!(p, Protocol::P2p(_))).collect();
        if lrest.len() != obs_rest.len() {
            continue;
        }
        let same_shape = lrest
            .iter()
            .zip(obs_rest.iter())
            .all(|(a, b)| std::mem::discriminant(a) == std::mem::discriminant(b));
        if !same_shape {
            continue;
        }
        // Listening on port 0 tells nothing: keep what was observed.
        let port_zero = matches!(lrest.first(), Some(Protocol::Tcp(0) | Protocol::Udp(0)));
        let mut out = Multiaddr::empty();
        out.push(ip.clone());
        for p in if port_zero { &obs_rest } else { &lrest } {
            out.push(p.clone());
        }
        return Some(out);
    }
    None
}

/// Who vouched for an observed address: a public /16 or /32, or — only on
/// a devnet that allows private addresses — a single peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Witness {
    Group(NetGroup),
    Peer(PeerId),
}

#[derive(Debug, Default)]
struct Observation {
    witnesses: HashSet<Witness>,
    autonat_ok: bool,
}

/// What the node advertises as its own address (ADR-106).
///
/// * Static `external_addrs` always win: while there is one, no observed
///   address is ever advertised.
/// * Otherwise an address Identify reports is advertised once
///   `confirmations` peers in as many distinct /16s (/32s) reported it and,
///   when AutoNAT runs, one of them dialled it back.
/// * `confirmations == 0` turns observed addresses off altogether.
#[derive(Debug)]
pub struct ExternalAddrs {
    static_addrs: HashSet<Multiaddr>,
    confirmations: usize,
    need_autonat: bool,
    allow_private: bool,
    seen: HashMap<Multiaddr, Observation>,
    order: VecDeque<Multiaddr>,
    promoted: HashSet<Multiaddr>,
}

/// Observed addresses tracked at once; the oldest goes first.
const MAX_TRACKED: usize = 64;

impl ExternalAddrs {
    pub fn new(
        static_addrs: impl IntoIterator<Item = Multiaddr>,
        confirmations: usize,
        need_autonat: bool,
        allow_private: bool,
    ) -> Self {
        Self {
            static_addrs: static_addrs.into_iter().collect(),
            confirmations,
            need_autonat,
            allow_private,
            seen: HashMap::new(),
            order: VecDeque::new(),
            promoted: HashSet::new(),
        }
    }

    /// Whether `addr` may be advertised: static or promoted.
    pub fn is_allowed(&self, addr: &Multiaddr) -> bool {
        self.static_addrs.contains(addr) || self.promoted.contains(addr)
    }

    fn observing(&self) -> bool {
        self.static_addrs.is_empty() && self.confirmations > 0
    }

    fn entry(&mut self, addr: &Multiaddr) -> &mut Observation {
        if !self.seen.contains_key(addr) {
            if self.order.len() >= MAX_TRACKED {
                if let Some(old) = self.order.pop_front() {
                    if !self.promoted.contains(&old) {
                        self.seen.remove(&old);
                    }
                }
            }
            self.order.push_back(addr.clone());
        }
        self.seen.entry(addr.clone()).or_default()
    }

    fn ready(&mut self, addr: &Multiaddr) -> Option<Multiaddr> {
        let o = self.seen.get(addr)?;
        if self.promoted.contains(addr)
            || o.witnesses.len() < self.confirmations
            || (self.need_autonat && !o.autonat_ok)
        {
            return None;
        }
        self.promoted.insert(addr.clone());
        Some(addr.clone())
    }

    /// `reporter`, connected from `reporter_remote`, says it sees this node
    /// at `addr` (already translated onto the listen port). Returns the
    /// address when this report is the one that makes it advertisable.
    pub fn observe(
        &mut self,
        addr: &Multiaddr,
        reporter: PeerId,
        reporter_remote: &Multiaddr,
    ) -> Option<Multiaddr> {
        if !self.observing() {
            return None;
        }
        let addr = crate::addrbook::without_p2p(addr);
        if !crate::limits::is_dialable(&addr, self.allow_private) {
            return None;
        }
        let witness = match group_of(reporter_remote) {
            g @ (NetGroup::V4(_) | NetGroup::V6(_)) => Witness::Group(g),
            NetGroup::Local | NetGroup::Named if self.allow_private => Witness::Peer(reporter),
            _ => return None,
        };
        self.entry(&addr).witnesses.insert(witness);
        self.ready(&addr)
    }

    /// AutoNAT had `addr` dialled back successfully. Returns the address
    /// when this makes it advertisable.
    pub fn autonat_confirmed(&mut self, addr: &Multiaddr) -> Option<Multiaddr> {
        if !self.observing() {
            return None;
        }
        let addr = crate::addrbook::without_p2p(addr);
        self.entry(&addr).autonat_ok = true;
        self.ready(&addr)
    }

    /// The address stopped being reachable (AutoNAT says so, or it was
    /// withdrawn): it must be confirmed again from scratch.
    pub fn withdraw(&mut self, addr: &Multiaddr) {
        let addr = crate::addrbook::without_p2p(addr);
        self.promoted.remove(&addr);
        self.seen.remove(&addr);
        self.order.retain(|a| *a != addr);
    }
}

/// Validator peers learned from the chain (ADR-047) and from config, and
/// the protected set they make up together with the bootstrap peers.
#[derive(Debug, Default, Clone)]
pub struct ValidatorPeers {
    /// PeerIds bound on chain to an operator, with the operator.
    bound: HashMap<PeerId, [u8; 32]>,
    /// The bindings as `validator_peer_id_matches` takes them.
    registry: Vec<([u8; 32], Vec<u8>)>,
    pinned: HashSet<PeerId>,
    bootstrap: HashSet<PeerId>,
}

impl ValidatorPeers {
    pub fn new(
        pinned: impl IntoIterator<Item = PeerId>,
        bootstrap: impl IntoIterator<Item = PeerId>,
    ) -> Self {
        Self {
            pinned: pinned.into_iter().collect(),
            bootstrap: bootstrap.into_iter().collect(),
            ..Self::default()
        }
    }

    /// Replace the on-chain bindings. Entries whose bytes are not a PeerId
    /// are skipped. Returns whether anything changed.
    pub fn set_bindings(&mut self, bindings: Vec<([u8; 32], Vec<u8>)>) -> bool {
        let mut registry: Vec<([u8; 32], Vec<u8>)> = bindings
            .into_iter()
            .filter(|(_, b)| PeerId::from_bytes(b).is_ok())
            .collect();
        registry.sort();
        registry.dedup();
        if registry == self.registry {
            return false;
        }
        self.bound = registry
            .iter()
            .filter_map(|(op, b)| PeerId::from_bytes(b).ok().map(|p| (p, *op)))
            .collect();
        self.registry = registry;
        true
    }

    /// Whether the chain has any binding at all. While it has none, binding
    /// enforcement is off whatever the config says.
    pub fn has_bindings(&self) -> bool {
        !self.registry.is_empty()
    }

    /// The operator `peer` is bound to on chain, checked against the
    /// registry with [`crate::peer::validator_peer_id_matches`].
    pub fn bound_operator(&self, peer: &PeerId) -> Option<[u8; 32]> {
        let op = self.bound.get(peer)?;
        let bytes = peer.to_bytes();
        crate::peer::validator_peer_id_matches(
            op,
            &bytes,
            self.registry.iter().map(|(o, b)| (o, b.as_slice())),
        )
        .then_some(*op)
    }

    /// Peers never banned, never counted against connection limits and
    /// always redialled: bootstrap, pinned and on-chain bound peers.
    pub fn is_protected(&self, peer: &PeerId) -> bool {
        self.bootstrap.contains(peer) || self.pinned.contains(peer) || self.bound.contains_key(peer)
    }

    /// The protected peers.
    pub fn protected(&self) -> HashSet<PeerId> {
        self.bootstrap
            .iter()
            .chain(self.pinned.iter())
            .chain(self.bound.keys())
            .copied()
            .collect()
    }

    /// Validator peers (bound or pinned) to keep connected.
    pub fn validators(&self) -> impl Iterator<Item = &PeerId> {
        self.bound.keys().chain(self.pinned.iter())
    }

    /// Whether an inbound `peer` may stay on the validator network when
    /// binding enforcement is on: bound on chain, pinned or bootstrap.
    pub fn admits_on_validator_network(&self, peer: &PeerId) -> bool {
        !self.has_bindings() || self.bound_operator(peer).is_some() || self.is_protected(peer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ma(s: &str) -> Multiaddr {
        s.parse().unwrap()
    }

    #[test]
    fn selection_keeps_outbound_spread_over_16s() {
        let c: Vec<(PeerId, Vec<Multiaddr>)> = [
            "/ip4/198.51.100.1/tcp/1",
            "/ip4/198.51.100.2/tcp/1",
            "/ip4/198.51.100.3/tcp/1",
            "/ip4/203.0.113.1/tcp/1",
            "/ip4/192.0.2.1/tcp/1",
            "/dns4/a.example.org/tcp/1",
            "/dns4/b.example.org/tcp/1",
        ]
        .iter()
        .map(|s| (PeerId::random(), vec![ma(s)]))
        .collect();
        // One connection already open in 198.51/16, at most two per /16.
        let open = HashMap::from([(NetGroup::V4([198, 51]), 1usize)]);
        let picked = select_outbound(&c, 10, &open, 2, |_| false);
        let in_198_51 = picked
            .iter()
            .filter(|(_, a)| group_of(&a[0]) == NetGroup::V4([198, 51]))
            .count();
        assert_eq!(in_198_51, 1, "the /16 had one place left");
        // The two other /16s and both DNS names (not limited) are picked.
        assert_eq!(picked.len(), 5);
        // `want` caps the count; `skip` leaves peers out.
        assert_eq!(select_outbound(&c, 2, &open, 2, |_| false).len(), 2);
        let skipped = c[3].0;
        assert!(select_outbound(&c, 10, &open, 2, |p| *p == skipped)
            .iter()
            .all(|(p, _)| *p != skipped));
    }

    #[test]
    fn bans_spare_protected_peers_and_peers_above_the_threshold() {
        let (bad, ok, unknown, protected) = (
            PeerId::random(),
            PeerId::random(),
            PeerId::random(),
            PeerId::random(),
        );
        let banned = peers_to_ban(
            [
                (bad, Some(-5000.0)),
                (ok, Some(-10.0)),
                (unknown, None),
                (protected, Some(-1e9)),
            ],
            -4000.0,
            &HashSet::from([protected]),
        );
        assert_eq!(banned, vec![bad]);
    }

    #[test]
    fn the_default_ban_threshold_is_the_graylist_threshold() {
        assert_eq!(
            crate::config::PeeringConfig::default().ban_score_threshold,
            crate::peer_score::viper_peer_score_thresholds().graylist_threshold
        );
    }

    #[test]
    fn an_observed_ephemeral_port_is_moved_onto_the_listen_port() {
        let listen = [
            ma("/ip4/0.0.0.0/udp/26656/quic-v1"),
            ma("/ip4/0.0.0.0/tcp/26656"),
        ];
        assert_eq!(
            translate_observed(&ma("/ip4/198.51.100.7/tcp/53122"), &listen),
            Some(ma("/ip4/198.51.100.7/tcp/26656"))
        );
        assert_eq!(
            translate_observed(&ma("/ip4/198.51.100.7/udp/40001/quic-v1"), &listen),
            Some(ma("/ip4/198.51.100.7/udp/26656/quic-v1"))
        );
        assert_eq!(
            translate_observed(&ma("/ip6/2001:db8::1/tcp/5"), &listen),
            None
        );
        assert_eq!(
            translate_observed(&ma("/ip4/198.51.100.7/tcp/5"), &[ma("/ip4/0.0.0.0/tcp/0")]),
            Some(ma("/ip4/198.51.100.7/tcp/5"))
        );
    }

    #[test]
    fn an_observed_address_needs_k_witnesses_in_distinct_16s_and_autonat() {
        let addr = ma("/ip4/198.51.100.7/tcp/26656");
        let mut e = ExternalAddrs::new([], 3, true, false);
        let r = |s: &str| ma(s);
        // Two witnesses in the same /16 count once.
        assert_eq!(
            e.observe(&addr, PeerId::random(), &r("/ip4/203.0.113.11/tcp/1")),
            None
        );
        assert_eq!(
            e.observe(&addr, PeerId::random(), &r("/ip4/203.0.113.12/tcp/1")),
            None
        );
        assert_eq!(
            e.observe(&addr, PeerId::random(), &r("/ip4/192.0.2.1/tcp/1")),
            None
        );
        // A private witness does not count on a public network.
        assert_eq!(
            e.observe(&addr, PeerId::random(), &r("/ip4/10.0.0.1/tcp/1")),
            None
        );
        assert_eq!(
            e.observe(&addr, PeerId::random(), &r("/ip4/198.51.100.9/tcp/1")),
            None
        );
        assert!(
            !e.is_allowed(&addr),
            "three groups, but AutoNAT has not dialled back"
        );
        assert_eq!(e.autonat_confirmed(&addr), Some(addr.clone()));
        assert!(e.is_allowed(&addr));
        // Promoted once only.
        assert_eq!(
            e.observe(&addr, PeerId::random(), &r("/ip4/203.0.113.50/tcp/1")),
            None
        );
        e.withdraw(&addr);
        assert!(!e.is_allowed(&addr));
    }

    #[test]
    fn autonat_alone_does_not_promote_and_witnesses_suffice_without_it() {
        let addr = ma("/ip4/198.51.100.7/tcp/26656");
        let mut with = ExternalAddrs::new([], 2, true, false);
        assert_eq!(with.autonat_confirmed(&addr), None);
        assert_eq!(
            with.observe(&addr, PeerId::random(), &ma("/ip4/203.0.113.11/tcp/1")),
            None
        );
        assert_eq!(
            with.observe(&addr, PeerId::random(), &ma("/ip4/192.0.2.1/tcp/1")),
            Some(addr.clone())
        );
        let mut without = ExternalAddrs::new([], 2, false, false);
        without.observe(&addr, PeerId::random(), &ma("/ip4/203.0.113.11/tcp/1"));
        assert_eq!(
            without.observe(&addr, PeerId::random(), &ma("/ip4/192.0.2.1/tcp/1")),
            Some(addr)
        );
    }

    #[test]
    fn static_external_addresses_win_and_private_observations_are_refused() {
        let stat = ma("/dns4/boot1.example.org/tcp/26656");
        let addr = ma("/ip4/198.51.100.7/tcp/26656");
        let mut e = ExternalAddrs::new([stat.clone()], 1, false, false);
        assert!(e.is_allowed(&stat));
        assert_eq!(
            e.observe(&addr, PeerId::random(), &ma("/ip4/203.0.113.11/tcp/1")),
            None
        );
        assert!(!e.is_allowed(&addr));

        let mut public = ExternalAddrs::new([], 1, false, false);
        assert_eq!(
            public.observe(
                &ma("/ip4/10.1.2.3/tcp/1"),
                PeerId::random(),
                &ma("/ip4/203.0.113.11/tcp/1")
            ),
            None
        );
        // A devnet that allows private addresses counts each peer.
        let mut dev = ExternalAddrs::new([], 2, false, true);
        let local = ma("/ip4/127.0.0.1/tcp/4000");
        let p = PeerId::random();
        assert_eq!(dev.observe(&local, p, &ma("/ip4/127.0.0.1/tcp/1")), None);
        assert_eq!(dev.observe(&local, p, &ma("/ip4/127.0.0.1/tcp/2")), None);
        assert_eq!(
            dev.observe(&local, PeerId::random(), &ma("/ip4/127.0.0.1/tcp/3")),
            Some(local)
        );
        // Zero confirmations: off.
        let mut off = ExternalAddrs::new([], 0, false, false);
        assert_eq!(
            off.observe(&addr, PeerId::random(), &ma("/ip4/203.0.113.11/tcp/1")),
            None
        );
    }

    #[test]
    fn tracking_is_bounded() {
        let mut e = ExternalAddrs::new([], 5, false, false);
        for i in 0..200u16 {
            let a = ma(&format!("/ip4/198.51.100.7/tcp/{}", 1000 + i));
            e.observe(&a, PeerId::random(), &ma("/ip4/203.0.113.11/tcp/1"));
        }
        assert!(e.seen.len() <= MAX_TRACKED);
    }

    #[test]
    fn validator_peers_are_protected_only_while_bound_and_enforcement_is_a_no_op_without_bindings()
    {
        let (v, other, boot) = (PeerId::random(), PeerId::random(), PeerId::random());
        let mut vp = ValidatorPeers::new([], [boot]);
        assert!(!vp.has_bindings());
        assert!(
            vp.admits_on_validator_network(&other),
            "no bindings on chain: nobody is refused"
        );
        assert!(vp.is_protected(&boot));
        assert!(!vp.is_protected(&v));

        assert!(vp.set_bindings(vec![([7u8; 32], v.to_bytes()), ([8u8; 32], vec![1, 2, 3])]));
        assert!(
            !vp.set_bindings(vec![([7u8; 32], v.to_bytes())]),
            "garbage entries skipped"
        );
        assert_eq!(vp.bound_operator(&v), Some([7u8; 32]));
        assert!(vp.is_protected(&v));
        assert!(vp.admits_on_validator_network(&v));
        assert!(vp.admits_on_validator_network(&boot));
        assert!(!vp.admits_on_validator_network(&other));
        assert_eq!(vp.validators().collect::<Vec<_>>(), vec![&v]);

        // The binding is withdrawn on chain: protection goes with it.
        assert!(vp.set_bindings(vec![]));
        assert!(!vp.is_protected(&v));
        assert!(vp.admits_on_validator_network(&other));
    }
}
