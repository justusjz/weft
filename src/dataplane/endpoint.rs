//! Underlay endpoints: how a peer is reached, directly over UDP or through
//! a relay.

use std::{
    fmt,
    net::{IpAddr, Ipv6Addr, SocketAddr},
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

/// How a peer is reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Endpoint {
    Udp(UdpEndpoint),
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

    /// The peer's UDP address, if it's reached directly.
    pub fn remote(&self) -> Option<SocketAddr> {
        match self {
            Endpoint::Udp(udp) => Some(udp.remote),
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
            Endpoint::Relay { relay, .. } => write!(f, "relay {relay}"),
        }
    }
}
