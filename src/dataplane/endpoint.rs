//! Underlay endpoints: how a peer is reached, directly (over UDP, or
//! through a WebSocket connection to a lighthouse or relay) or through a
//! relay.

use std::{
    fmt,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicU64, Ordering},
};

/// A peer's UDP address, and which of our addresses its packets arrive at.
///
/// Replies must leave from that local address: on a host with several
/// addresses, the kernel would otherwise pick the source by route, and a
/// NAT or firewall in front of the peer wouldn't recognize the replies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UdpEndpoint {
    pub remote: SocketAddr,
    /// `None` lets the kernel choose (e.g. before the peer ever answered).
    pub local: Option<IpAddr>,
}

impl UdpEndpoint {
    pub fn new(remote: SocketAddr, local: Option<IpAddr>) -> UdpEndpoint {
        UdpEndpoint { remote, local }
    }
}

impl From<SocketAddr> for UdpEndpoint {
    fn from(remote: SocketAddr) -> UdpEndpoint {
        UdpEndpoint {
            remote,
            local: None,
        }
    }
}

/// A WebSocket connection (see docs/wire-format.md, WebSocket Paths):
/// numbered from a counter, never reused, so a closed connection's number
/// never comes to mean another connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StreamId(pub u64);

/// Hands out `StreamId`s, to the WebSocket thread (accepted connections)
/// and the control thread (connections it asks for).
#[derive(Default, Debug)]
pub struct StreamIds(AtomicU64);

impl StreamIds {
    pub fn next(&self) -> StreamId {
        StreamId(self.0.fetch_add(1, Ordering::Relaxed))
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "websocket {}", self.0)
    }
}

/// Where datagrams are sent directly: a UDP address, or a WebSocket
/// connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direct {
    Udp(UdpEndpoint),
    Stream(StreamId),
}

impl From<UdpEndpoint> for Direct {
    fn from(udp: UdpEndpoint) -> Direct {
        Direct::Udp(udp)
    }
}

impl From<Direct> for Endpoint {
    fn from(direct: Direct) -> Endpoint {
        match direct {
            Direct::Udp(udp) => Endpoint::Udp(udp),
            Direct::Stream(id) => Endpoint::Stream(id),
        }
    }
}

/// How a peer is reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Endpoint {
    Udp(UdpEndpoint),
    /// Through a WebSocket connection (only to lighthouses and relays).
    Stream(StreamId),
    /// Through the tunnel to `relay`, which forwards to `peer` (both
    /// overlay addresses).
    Relay {
        relay: Ipv6Addr,
        peer: Ipv6Addr,
    },
}

impl Endpoint {
    #[cfg(any(test, fuzzing))]
    pub fn new(remote: SocketAddr, local: Option<IpAddr>) -> Endpoint {
        Endpoint::Udp(UdpEndpoint::new(remote, local))
    }

    /// The peer's UDP address, if it's reached directly over UDP.
    pub fn remote(&self) -> Option<SocketAddr> {
        match self {
            Endpoint::Udp(udp) => Some(udp.remote),
            Endpoint::Stream(_) | Endpoint::Relay { .. } => None,
        }
    }

    /// Where datagrams go, if the peer is reached directly.
    pub fn direct(&self) -> Option<Direct> {
        match self {
            Endpoint::Udp(udp) => Some(Direct::Udp(*udp)),
            Endpoint::Stream(id) => Some(Direct::Stream(*id)),
            Endpoint::Relay { .. } => None,
        }
    }

    /// Whether both lead the same way (ignoring the local address).
    pub fn same_path(&self, other: &Endpoint) -> bool {
        match (self, other) {
            (Endpoint::Udp(a), Endpoint::Udp(b)) => a.remote == b.remote,
            (a, b) => a == b,
        }
    }

    pub fn is_relayed(&self) -> bool {
        matches!(self, Endpoint::Relay { .. })
    }
}

impl From<SocketAddr> for Endpoint {
    fn from(remote: SocketAddr) -> Endpoint {
        Endpoint::Udp(remote.into())
    }
}

impl From<UdpEndpoint> for Endpoint {
    fn from(udp: UdpEndpoint) -> Endpoint {
        Endpoint::Udp(udp)
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Endpoint::Udp(udp) => write!(f, "{}", udp.remote),
            Endpoint::Stream(id) => write!(f, "{id}"),
            Endpoint::Relay { relay, .. } => write!(f, "relay {relay}"),
        }
    }
}
