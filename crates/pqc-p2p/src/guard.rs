// SPDX-License-Identifier: BUSL-1.1
//! Who may hold a connection to this node — ADR-106.
//!
//! A network behaviour with no protocol of its own: it refuses a
//! connection while the swarm is still setting it up, before any other
//! behaviour (GossipSub included) has seen it established, so a refused
//! peer never gets gossip state allocated.
//!
//! * A **banned** peer is refused in both directions.
//! * With `enforce_validator_bindings` on, on the validator network, and
//!   only while the chain holds at least one binding, an **inbound** peer
//!   that is neither bound on chain (ADR-047), nor pinned, nor a bootstrap
//!   peer is refused (SPEC-P2P-002 §3a.5).
//!
//! The caps on connections stay with libp2p's connection-limits behaviour,
//! for every peer: its `bypass_peer_id` would also lift the per-peer cap
//! (ADR-106).
//! Protected peers are only exempt from the per-subnet inbound cap
//! (`swarm.rs`).

use std::collections::HashSet;
use std::convert::Infallible;
use std::task::{Context, Poll};

use libp2p::{
    core::{transport::PortUse, Endpoint},
    swarm::{
        dummy, ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler,
        THandlerInEvent, THandlerOutEvent, ToSwarm,
    },
    Multiaddr, PeerId,
};

use crate::discovery::ValidatorPeers;

/// Why the guard refused a connection.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    #[error("peer is banned")]
    Banned,
    #[error("peer has no on-chain validator binding (validator network)")]
    Unbound,
}

/// The guard behaviour.
#[derive(Debug, Default)]
pub struct PeerGuard {
    banned: HashSet<PeerId>,
    validators: ValidatorPeers,
    /// Refuse unbound inbound peers (validator network + config switch).
    enforce_bindings: bool,
    /// Inbound connections refused for want of a binding.
    pub refused_unbound: u64,
    /// Connections refused because the peer is banned.
    pub refused_banned: u64,
}

impl PeerGuard {
    pub fn new(enforce_bindings: bool) -> Self {
        Self {
            enforce_bindings,
            ..Self::default()
        }
    }

    pub fn ban(&mut self, peer: PeerId) {
        self.banned.insert(peer);
    }

    pub fn unban(&mut self, peer: &PeerId) {
        self.banned.remove(peer);
    }

    pub fn is_banned(&self, peer: &PeerId) -> bool {
        self.banned.contains(peer)
    }

    pub fn set_validators(&mut self, validators: ValidatorPeers) {
        self.validators = validators;
    }

    fn check_inbound(&mut self, peer: &PeerId) -> Result<(), ConnectionDenied> {
        if self.banned.contains(peer) {
            self.refused_banned += 1;
            return Err(ConnectionDenied::new(Refused::Banned));
        }
        if self.enforce_bindings && !self.validators.admits_on_validator_network(peer) {
            self.refused_unbound += 1;
            return Err(ConnectionDenied::new(Refused::Unbound));
        }
        Ok(())
    }
}

impl NetworkBehaviour for PeerGuard {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = Infallible;

    fn handle_established_inbound_connection(
        &mut self,
        _connection_id: ConnectionId,
        peer: PeerId,
        _local_addr: &Multiaddr,
        _remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.check_inbound(&peer)?;
        Ok(dummy::ConnectionHandler)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        _connection_id: ConnectionId,
        maybe_peer: Option<PeerId>,
        _addresses: &[Multiaddr],
        _effective_role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        if maybe_peer.is_some_and(|p| self.banned.contains(&p)) {
            self.refused_banned += 1;
            return Err(ConnectionDenied::new(Refused::Banned));
        }
        Ok(vec![])
    }

    fn handle_established_outbound_connection(
        &mut self,
        _connection_id: ConnectionId,
        peer: PeerId,
        _addr: &Multiaddr,
        _role_override: Endpoint,
        _port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        // A dial by address only learns the PeerId here.
        if self.banned.contains(&peer) {
            self.refused_banned += 1;
            return Err(ConnectionDenied::new(Refused::Banned));
        }
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, _event: FromSwarm) {}

    fn on_connection_handler_event(
        &mut self,
        _peer_id: PeerId,
        _connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        match event {}
    }

    fn poll(
        &mut self,
        _cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr() -> Multiaddr {
        "/ip4/198.51.100.1/tcp/1".parse().unwrap()
    }

    #[test]
    fn banned_peers_are_refused_both_ways() {
        let mut g = PeerGuard::new(false);
        let p = PeerId::random();
        g.ban(p);
        assert!(g
            .handle_established_inbound_connection(
                ConnectionId::new_unchecked(1),
                p,
                &addr(),
                &addr()
            )
            .is_err());
        assert!(g
            .handle_pending_outbound_connection(
                ConnectionId::new_unchecked(2),
                Some(p),
                &[],
                Endpoint::Dialer
            )
            .is_err());
        assert_eq!(g.refused_banned, 2);
        g.unban(&p);
        assert!(g
            .handle_established_inbound_connection(
                ConnectionId::new_unchecked(3),
                p,
                &addr(),
                &addr()
            )
            .is_ok());
    }

    #[test]
    fn binding_enforcement_needs_the_switch_and_a_binding_on_chain() {
        let (bound, stranger) = (PeerId::random(), PeerId::random());
        let mut vp = ValidatorPeers::new([], []);
        let mut g = PeerGuard::new(true);
        g.set_validators(vp.clone());
        assert!(
            g.handle_established_inbound_connection(
                ConnectionId::new_unchecked(1),
                stranger,
                &addr(),
                &addr()
            )
            .is_ok(),
            "no binding on chain yet: nothing is enforced"
        );
        vp.set_bindings(vec![([1; 32], bound.to_bytes())]);
        g.set_validators(vp.clone());
        assert!(g
            .handle_established_inbound_connection(
                ConnectionId::new_unchecked(2),
                stranger,
                &addr(),
                &addr()
            )
            .is_err());
        assert!(g
            .handle_established_inbound_connection(
                ConnectionId::new_unchecked(3),
                bound,
                &addr(),
                &addr()
            )
            .is_ok());
        assert_eq!(g.refused_unbound, 1);

        let mut off = PeerGuard::new(false);
        off.set_validators(vp);
        assert!(off
            .handle_established_inbound_connection(
                ConnectionId::new_unchecked(4),
                stranger,
                &addr(),
                &addr()
            )
            .is_ok());
    }
}
