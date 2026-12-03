//! Underlay endpoints: a peer's address, and the local address we talk to
//! it from.

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
};

/// Where a peer is, and which of our addresses its packets arrive at.
///
/// Replies must leave from that local address: on a host with several
/// addresses, the kernel would otherwise pick the source by route, and a
/// NAT or firewall in front of the peer wouldn't recognize the replies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Endpoint {
    pub remote: SocketAddr,
    /// `None` lets the kernel choose (e.g. before the peer ever answered).
    pub local: Option<IpAddr>,
}

impl Endpoint {
    pub fn new(remote: SocketAddr, local: Option<IpAddr>) -> Endpoint {
        Endpoint { remote, local }
    }
}

impl From<SocketAddr> for Endpoint {
    fn from(remote: SocketAddr) -> Endpoint {
        Endpoint {
            remote,
            local: None,
        }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.remote)
    }
}
