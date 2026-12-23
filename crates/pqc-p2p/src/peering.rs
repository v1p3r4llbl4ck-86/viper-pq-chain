// SPDX-License-Identifier: BUSL-1.1
//! The swarm side of ADR-106: what the event loop of `swarm.rs` does with
//! Identify, Kademlia, AutoNAT and connection events to find peers, keep
//! the outbound set full and diverse, confirm the external address, ban
//! misbehaving peers and keep validator peers connected.
//!
//! All decisions are made by the plain types of [`crate::addrbook`] and
//! [`crate::discovery`]; this module only carries events to them and their
//! answers to the swarm.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use libp2p::{
    autonat, identify, kad,
    swarm::{
        dial_opts::{DialOpts, PeerCondition},
        ConnectionId,
    },
    Multiaddr, PeerId, StreamProtocol, Swarm,
};
use tracing::{debug, info, warn};

use crate::{
    addrbook::{AddrBook, Source, ADDRBOOK_FILE},
    behaviour::ViperBehaviour,
    config::PeeringConfig,
    discovery::{peers_to_ban, select_outbound, translate_observed, ExternalAddrs, ValidatorPeers},
    limits::{group_of, is_dialable, NetGroup},
};

/// How long a dial may stay unanswered before the peer counts as free again.
const DIAL_TIMEOUT: Duration = Duration::from_secs(60);
/// Between two Kademlia lookups for the same missing validator peer.
const VALIDATOR_LOOKUP_EVERY: Duration = Duration::from_secs(300);

/// Gauges and counters of the peering layer, read by pqcd's `/v1/metrics`.
pub mod metrics {
    use super::*;

    pub(super) static ADDRBOOK_ENTRIES: AtomicU64 = AtomicU64::new(0);
    pub(super) static OUTBOUND_PEERS: AtomicU64 = AtomicU64::new(0);
    pub(super) static BANNED_PEERS: AtomicU64 = AtomicU64::new(0);
    pub(super) static BANS_TOTAL: AtomicU64 = AtomicU64::new(0);
    pub(super) static EXTERNAL_ADDRS: AtomicU64 = AtomicU64::new(0);
    pub(super) static VALIDATOR_PEERS_BOUND: AtomicU64 = AtomicU64::new(0);
    pub(super) static REFUSED_UNBOUND: AtomicU64 = AtomicU64::new(0);

    /// One reading of the peering gauges.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct Snapshot {
        pub addrbook_entries: u64,
        pub outbound_peers: u64,
        pub banned_peers: u64,
        pub bans_total: u64,
        pub external_addrs: u64,
        pub validator_peers_bound: u64,
        pub refused_unbound: u64,
    }

    /// The current values.
    pub fn snapshot() -> Snapshot {
        Snapshot {
            addrbook_entries: ADDRBOOK_ENTRIES.load(Ordering::Relaxed),
            outbound_peers: OUTBOUND_PEERS.load(Ordering::Relaxed),
            banned_peers: BANNED_PEERS.load(Ordering::Relaxed),
            bans_total: BANS_TOTAL.load(Ordering::Relaxed),
            external_addrs: EXTERNAL_ADDRS.load(Ordering::Relaxed),
            validator_peers_bound: VALIDATOR_PEERS_BOUND.load(Ordering::Relaxed),
            refused_unbound: REFUSED_UNBOUND.load(Ordering::Relaxed),
        }
    }
}

/// Unix seconds now.
pub(crate) fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// An established outbound connection.
struct Outbound {
    peer: PeerId,
    addr: Multiaddr,
    group: NetGroup,
    /// Counted against `max_outbound_per_subnet` (not a protected peer).
    counted: bool,
    since: Instant,
}

/// Peering state owned by the swarm event loop.
pub(crate) struct Peering {
    cfg: PeeringConfig,
    local: PeerId,
    book: AddrBook,
    path: Option<PathBuf>,
    ext: ExternalAddrs,
    validators: ValidatorPeers,
    bootstrap: HashSet<PeerId>,
    kad_protocol: StreamProtocol,
    /// Protocol only nodes of this chain speak; Identify of a peer that
    /// lacks it keeps the peer out of the book.
    chain_protocol: StreamProtocol,
    listen: Vec<Multiaddr>,
    remote_of: HashMap<ConnectionId, Multiaddr>,
    outbound: HashMap<ConnectionId, Outbound>,
    dialing: HashMap<PeerId, Instant>,
    bans: HashMap<PeerId, Instant>,
    validator_lookups: HashMap<PeerId, Instant>,
    kad_bootstrapped: bool,
}

impl Peering {
    pub(crate) fn new(
        cfg: PeeringConfig,
        local: PeerId,
        chain_id: &str,
        bootstrap: &[(PeerId, Multiaddr)],
        static_external: &[Multiaddr],
    ) -> Self {
        let path = cfg.data_dir.as_ref().map(|d| d.join(ADDRBOOK_FILE));
        let now = now_unix();
        let book = match &path {
            Some(p) if cfg.discovery => AddrBook::load(
                p,
                cfg.addrbook_max_entries,
                cfg.addrbook_bucket_cap,
                cfg.anchor_peers,
                now,
            ),
            _ => AddrBook::new(
                cfg.addrbook_max_entries,
                cfg.addrbook_bucket_cap,
                cfg.anchor_peers,
            ),
        };
        if !book.is_empty() || !book.anchors().is_empty() {
            info!(
                entries = book.len(),
                anchors = book.anchors().len(),
                "p2p: address book loaded"
            );
        }
        let pinned: Vec<PeerId> = cfg
            .pinned_validator_peers
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        let bootstrap_ids: HashSet<PeerId> = bootstrap.iter().map(|(p, _)| *p).collect();
        let validators = ValidatorPeers::new(pinned, bootstrap_ids.iter().copied());
        let ext = ExternalAddrs::new(
            static_external.iter().cloned(),
            cfg.external_addr_confirmations,
            cfg.autonat,
            cfg.allow_private_addrs,
        );
        let kad_protocol =
            StreamProtocol::try_from_owned(crate::behaviour::kad_protocol_name(chain_id))
                .expect("checked when the behaviour was built");
        let chain_protocol = StreamProtocol::try_from_owned(
            crate::protocols::Protocols::for_chain(chain_id).block_fetch,
        )
        .expect("checked when the behaviour was built");
        let p = Self {
            cfg,
            local,
            book,
            path,
            ext,
            validators,
            bootstrap: bootstrap_ids,
            kad_protocol,
            chain_protocol,
            listen: Vec::new(),
            remote_of: HashMap::new(),
            outbound: HashMap::new(),
            dialing: HashMap::new(),
            bans: HashMap::new(),
            validator_lookups: HashMap::new(),
            kad_bootstrapped: false,
        };
        p.publish_gauges();
        p
    }

    /// The protected peers (bootstrap, pinned, bound).
    pub(crate) fn protected(&self) -> HashSet<PeerId> {
        self.validators.protected()
    }

    fn publish_gauges(&self) {
        metrics::ADDRBOOK_ENTRIES.store(self.book.len() as u64, Ordering::Relaxed);
        let out: HashSet<PeerId> = self.outbound.values().map(|o| o.peer).collect();
        metrics::OUTBOUND_PEERS.store(out.len() as u64, Ordering::Relaxed);
        metrics::BANNED_PEERS.store(self.bans.len() as u64, Ordering::Relaxed);
        metrics::VALIDATOR_PEERS_BOUND.store(
            self.validators.validators().count() as u64,
            Ordering::Relaxed,
        );
    }

    /// Bans saved in the book: the guard must refuse them from the start.
    pub(crate) fn restore_bans(&mut self, swarm: &mut Swarm<ViperBehaviour>) {
        let now = now_unix();
        let restored: Vec<(PeerId, u64)> = self.book.bans(now).map(|(p, u)| (*p, u)).collect();
        for (peer, until) in restored {
            if self.validators.is_protected(&peer) {
                continue;
            }
            let left = Duration::from_secs(until.saturating_sub(now));
            self.bans.insert(peer, Instant::now() + left);
            swarm.behaviour_mut().guard.ban(peer);
        }
        self.publish_gauges();
    }

    /// At start: dial the anchors first, then fill up from the book.
    pub(crate) fn on_start(
        &mut self,
        swarm: &mut Swarm<ViperBehaviour>,
        resting: &dyn Fn(&PeerId) -> bool,
    ) {
        if !self.cfg.discovery {
            return;
        }
        let anchors: Vec<(PeerId, Vec<Multiaddr>)> = self.book.anchors().to_vec();
        for (peer, addrs) in anchors {
            if peer == self.local || self.bootstrap.contains(&peer) {
                continue;
            }
            info!(%peer, "p2p: dialling anchor peer");
            self.dial(swarm, peer, addrs);
        }
        self.maintain(swarm, resting);
    }

    fn dial(&mut self, swarm: &mut Swarm<ViperBehaviour>, peer: PeerId, addrs: Vec<Multiaddr>) {
        self.book.record_attempt(&peer, now_unix());
        let opts = DialOpts::peer_id(peer)
            .addresses(addrs)
            .condition(PeerCondition::DisconnectedAndNotDialing)
            .build();
        match swarm.dial(opts) {
            Ok(()) => {
                self.dialing.insert(peer, Instant::now());
            }
            Err(e) => debug!(%peer, "p2p: dial skipped: {e}"),
        }
    }

    pub(crate) fn on_new_listen_addr(&mut self, addr: &Multiaddr) {
        if !self.listen.contains(addr) {
            self.listen.push(addr.clone());
        }
    }

    pub(crate) fn on_connection_established(
        &mut self,
        peer: PeerId,
        connection: ConnectionId,
        endpoint: &libp2p::core::ConnectedPoint,
    ) {
        let remote = endpoint.get_remote_address().clone();
        self.remote_of.insert(connection, remote.clone());
        if endpoint.is_dialer() {
            self.dialing.remove(&peer);
            self.book.record_success(&peer, &remote, now_unix());
            self.outbound.insert(
                connection,
                Outbound {
                    peer,
                    group: group_of(&remote),
                    addr: remote,
                    counted: !self.validators.is_protected(&peer),
                    since: Instant::now(),
                },
            );
        }
        self.publish_gauges();
    }

    pub(crate) fn on_connection_closed(&mut self, connection: ConnectionId) {
        self.remote_of.remove(&connection);
        self.outbound.remove(&connection);
        self.publish_gauges();
    }

    pub(crate) fn on_outgoing_error(&mut self, peer: Option<PeerId>, connected: bool) {
        let Some(peer) = peer else { return };
        self.dialing.remove(&peer);
        // A second dial to a peer already connected fails harmlessly.
        if !connected {
            self.book.record_failure(&peer, now_unix());
        }
        self.publish_gauges();
    }

    /// A peer identified itself: keep its listen addresses, hand them to
    /// Kademlia, and count what it saw of us towards the external address.
    pub(crate) fn on_identify(
        &mut self,
        swarm: &mut Swarm<ViperBehaviour>,
        peer: PeerId,
        connection: ConnectionId,
        info: &identify::Info,
    ) {
        if peer == self.local {
            return;
        }
        let remote = self.remote_of.get(&connection).cloned();
        let on_chain = info.protocols.contains(&self.chain_protocol);
        if self.cfg.discovery && on_chain && !self.bans.contains_key(&peer) {
            let addrs: Vec<Multiaddr> = info
                .listen_addrs
                .iter()
                .filter(|a| is_dialable(a, self.cfg.allow_private_addrs))
                .cloned()
                .collect();
            if !addrs.is_empty() {
                let source = if self.bootstrap.contains(&peer) {
                    Source::Bootstrap
                } else {
                    Source::Identify
                };
                let bucket = remote.as_ref().map(group_of).unwrap_or(NetGroup::Named);
                self.book.insert(peer, &addrs, source, bucket, now_unix());
                if info.protocols.contains(&self.kad_protocol) {
                    for a in &addrs {
                        swarm.behaviour_mut().kademlia.add_address(&peer, a.clone());
                    }
                    if !self.kad_bootstrapped {
                        self.kad_bootstrapped = swarm.behaviour_mut().kademlia.bootstrap().is_ok();
                    }
                }
            }
        }
        if let (Some(remote), Some(observed)) = (
            remote.as_ref(),
            translate_observed(&info.observed_addr, &self.listen),
        ) {
            if let Some(addr) = self.ext.observe(&observed, peer, remote) {
                info!(%addr, "p2p: external address confirmed by peers in distinct /16s; advertising it");
                swarm.add_external_address(addr);
            }
        }
        self.publish_gauges();
    }

    pub(crate) fn on_kademlia(&mut self, ev: &kad::Event) {
        if !self.cfg.discovery {
            return;
        }
        if let kad::Event::OutboundQueryProgressed {
            result: kad::QueryResult::GetClosestPeers(Ok(ok)),
            ..
        } = ev
        {
            let now = now_unix();
            for p in &ok.peers {
                if p.peer_id == self.local || self.bans.contains_key(&p.peer_id) {
                    continue;
                }
                let addrs: Vec<Multiaddr> = p
                    .addrs
                    .iter()
                    .filter(|a| is_dialable(a, self.cfg.allow_private_addrs))
                    .cloned()
                    .collect();
                if let Some(first) = addrs.first() {
                    // No source connection to bucket by: the advertised
                    // address's own group stands in, so a responder that
                    // names many peers in one network fills one bucket.
                    let bucket = group_of(first);
                    self.book
                        .insert(p.peer_id, &addrs, Source::Kademlia, bucket, now);
                }
            }
            self.publish_gauges();
        }
    }

    pub(crate) fn on_autonat(&mut self, ev: &autonat::Event) {
        if let autonat::Event::StatusChanged { old, new } = ev {
            info!(?old, ?new, "p2p: AutoNAT reachability changed");
        }
    }

    /// AutoNAT (or anything else) confirmed an external address. Only
    /// static or peer-confirmed addresses are advertised: anything else is
    /// taken back and counted as AutoNAT's vote.
    pub(crate) fn on_external_addr_confirmed(
        &mut self,
        swarm: &mut Swarm<ViperBehaviour>,
        addr: &Multiaddr,
    ) {
        if !self.ext.is_allowed(addr) {
            swarm.remove_external_address(addr);
            if let Some(a) = self.ext.autonat_confirmed(addr) {
                info!(addr = %a, "p2p: external address dialled back and confirmed by peers; advertising it");
                swarm.add_external_address(a);
            }
        }
        metrics::EXTERNAL_ADDRS.store(swarm.external_addresses().count() as u64, Ordering::Relaxed);
    }

    pub(crate) fn on_external_addr_expired(
        &mut self,
        swarm: &Swarm<ViperBehaviour>,
        addr: &Multiaddr,
    ) {
        debug!(%addr, "p2p: external address expired");
        metrics::EXTERNAL_ADDRS.store(swarm.external_addresses().count() as u64, Ordering::Relaxed);
    }

    /// New on-chain bindings. Returns whether the protected set changed.
    pub(crate) fn set_bindings(
        &mut self,
        swarm: &mut Swarm<ViperBehaviour>,
        bindings: Vec<([u8; 32], Vec<u8>)>,
    ) -> bool {
        if !self.validators.set_bindings(bindings) {
            return false;
        }
        let after = self.validators.protected();
        for p in &after {
            // A bound validator is never left banned.
            if self.bans.remove(p).is_some() {
                swarm.behaviour_mut().guard.unban(p);
            }
        }
        swarm
            .behaviour_mut()
            .guard
            .set_validators(self.validators.clone());
        for o in self.outbound.values_mut() {
            o.counted = !after.contains(&o.peer);
        }
        info!(
            bound = self.validators.validators().count(),
            "p2p: validator peer bindings updated"
        );
        self.publish_gauges();
        true
    }

    /// Ban the connected peers whose gossip score fell below the threshold,
    /// and lift the bans that ran out.
    pub(crate) fn ban_tick(&mut self, swarm: &mut Swarm<ViperBehaviour>) {
        let now = Instant::now();
        let lapsed: Vec<PeerId> = self
            .bans
            .iter()
            .filter(|(_, until)| **until <= now)
            .map(|(p, _)| *p)
            .collect();
        for p in lapsed {
            self.bans.remove(&p);
            swarm.behaviour_mut().guard.unban(&p);
            info!(peer = %p, "p2p: ban lifted");
        }
        let scores: Vec<(PeerId, Option<f64>)> = swarm
            .behaviour()
            .gossipsub
            .all_peers()
            .map(|(p, _)| (*p, swarm.behaviour().gossipsub.peer_score(p)))
            .collect();
        let protected = self.validators.protected();
        for peer in peers_to_ban(scores, self.cfg.ban_score_threshold, &protected) {
            if self.bans.contains_key(&peer) {
                continue;
            }
            warn!(
                %peer,
                threshold = self.cfg.ban_score_threshold,
                duration = ?self.cfg.ban_duration,
                "p2p: banning peer whose gossip score fell below the ban threshold"
            );
            self.bans.insert(peer, now + self.cfg.ban_duration);
            self.book.ban(
                peer,
                now_unix().saturating_add(self.cfg.ban_duration.as_secs()),
            );
            swarm.behaviour_mut().guard.ban(peer);
            let _ = swarm.disconnect_peer_id(peer);
            metrics::BANS_TOTAL.fetch_add(1, Ordering::Relaxed);
        }
        metrics::REFUSED_UNBOUND.store(swarm.behaviour().guard.refused_unbound, Ordering::Relaxed);
        self.publish_gauges();
    }

    /// Keep validator peers connected and the outbound set at its target.
    pub(crate) fn maintain(
        &mut self,
        swarm: &mut Swarm<ViperBehaviour>,
        resting: &dyn Fn(&PeerId) -> bool,
    ) {
        let now = Instant::now();
        self.dialing
            .retain(|_, since| now.duration_since(*since) < DIAL_TIMEOUT);
        let connected: HashSet<PeerId> = swarm.connected_peers().copied().collect();

        // Validator peers: always redialled, from the book or, when the book
        // has no address, looked up in the DHT.
        let missing: Vec<PeerId> = self
            .validators
            .validators()
            .filter(|p| {
                **p != self.local && !connected.contains(p) && !self.dialing.contains_key(p)
            })
            .filter(|p| !resting(p))
            .copied()
            .collect();
        for v in missing {
            match self.book.get(&v).map(|e| e.addrs.clone()) {
                Some(addrs) if !addrs.is_empty() => {
                    debug!(peer = %v, "p2p: redialling validator peer");
                    self.dial(swarm, v, addrs);
                }
                _ => {
                    let due = self
                        .validator_lookups
                        .get(&v)
                        .is_none_or(|t| now.duration_since(*t) >= VALIDATOR_LOOKUP_EVERY);
                    if due && self.cfg.discovery {
                        swarm.behaviour_mut().kademlia.get_closest_peers(v);
                        self.validator_lookups.insert(v, now);
                    }
                }
            }
        }

        if !self.cfg.discovery {
            return;
        }
        let out_peers: HashSet<PeerId> = self.outbound.values().map(|o| o.peer).collect();
        let want = self
            .cfg
            .outbound_target
            .saturating_sub(out_peers.len() + self.dialing.len());
        if want == 0 {
            return;
        }
        let mut groups: HashMap<NetGroup, usize> = HashMap::new();
        for o in self.outbound.values().filter(|o| o.counted) {
            *groups.entry(o.group).or_default() += 1;
        }
        let candidates = self.book.candidates(now_unix());
        let picked = select_outbound(
            &candidates,
            want,
            &groups,
            self.cfg.max_outbound_per_subnet,
            |p| {
                *p == self.local
                    || connected.contains(p)
                    || self.dialing.contains_key(p)
                    || self.bans.contains_key(p)
                    || resting(p)
            },
        );
        for (peer, addrs) in picked {
            debug!(%peer, "p2p: dialling address-book peer");
            self.dial(swarm, peer, addrs);
        }
    }

    /// A Kademlia random walk: look for the peers closest to a random key.
    pub(crate) fn walk(&mut self, swarm: &mut Swarm<ViperBehaviour>) {
        if self.cfg.discovery {
            swarm
                .behaviour_mut()
                .kademlia
                .get_closest_peers(PeerId::random());
        }
    }

    /// Refresh the anchors, prune, and write the book if it changed.
    pub(crate) fn save(&mut self) {
        if !self.cfg.discovery {
            return;
        }
        let now = now_unix();
        // Anchors: outbound peers up right now, longest-lived first. With
        // none up the old anchors stay: a node that lost every peer just
        // before it stopped should still try them at the next start.
        let mut ups: Vec<&Outbound> = self
            .outbound
            .values()
            .filter(|o| !self.bootstrap.contains(&o.peer))
            .collect();
        ups.sort_by_key(|o| o.since);
        let mut anchors: Vec<(PeerId, Vec<Multiaddr>)> = Vec::new();
        for o in ups {
            if !anchors.iter().any(|(p, _)| *p == o.peer) {
                anchors.push((o.peer, vec![o.addr.clone()]));
            }
        }
        if !anchors.is_empty() {
            self.book.set_anchors(anchors);
        }
        self.book.prune(now);
        if let Some(path) = &self.path {
            if self.book.is_dirty() {
                if let Err(e) = self.book.save(path, now) {
                    warn!(path = %path.display(), error = %e, "p2p: address book not saved");
                }
            }
        }
        self.publish_gauges();
    }
}
