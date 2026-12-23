//! UDP and pings through the proxy: a socket of our own per flow,
//! connected to the destination, until the flow is idle for a while.
//!
//! A UDP flow is a peer's address and port and the destination's; its
//! datagrams go out through our socket, and what comes back goes to the
//! peer from the destination's address and port. A ping flow is a peer's
//! address, the destination and the echo identifier: our ICMP datagram
//! socket has an identifier of its own (the system's choice), and replies
//! go back with the peer's.

use std::{
    io,
    net::{IpAddr, SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

use super::{
    Kind, Open,
    packet::{self, Datagram, Echo},
};
use crate::sys::stream::{PollEntry, entry};

/// Flows at most, and per peer address: datagrams for more are dropped.
pub const MAX_FLOWS: usize = 512;
pub const PER_PEER: usize = 128;
/// How long a UDP flow lives without datagrams either way, and a ping flow.
const UDP_IDLE: Duration = Duration::from_secs(60);
const PING_IDLE: Duration = Duration::from_secs(10);
/// Datagrams read from a socket per wakeup at most.
const READS: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Key {
    Udp {
        from: SocketAddr,
        to: SocketAddr,
    },
    Ping {
        from: IpAddr,
        to: IpAddr,
        ident: u16,
    },
}

impl Key {
    fn peer(&self) -> IpAddr {
        match *self {
            Key::Udp { from, .. } => from.ip(),
            Key::Ping { from, .. } => from,
        }
    }
}

struct Flow {
    key: Key,
    upstream: UdpSocket,
    last: Instant,
}

pub struct Proxy {
    flows: Vec<Flow>,
    mtu: usize,
}

impl Proxy {
    pub fn new(mtu: u16) -> Proxy {
        Proxy {
            flows: Vec::new(),
            mtu: usize::from(mtu),
        }
    }

    /// A datagram from a peer. If it starts a flow, that gets its socket
    /// from `open`.
    pub fn input(&mut self, datagram: &Datagram, open: Open, now: Instant) {
        let key = Key::Udp {
            from: datagram.from,
            to: datagram.to,
        };
        self.send(key, datagram.payload, datagram.to, open, now);
    }

    /// An echo request from a peer, like `input`.
    pub fn echo(&mut self, echo: &Echo, open: Open, now: Instant) {
        let key = Key::Ping {
            from: echo.from,
            to: echo.to,
            ident: echo.ident,
        };
        let request = packet::echo_request(echo.to.is_ipv4(), echo.seq, echo.data);
        self.send(key, &request, SocketAddr::new(echo.to, 0), open, now);
    }

    fn send(&mut self, key: Key, msg: &[u8], to: SocketAddr, open: Open, now: Instant) {
        if let Some(flow) = self.flows.iter_mut().find(|f| f.key == key) {
            flow.last = now;
            // lost if it can't go right away, as on any congested link
            let _ = flow.upstream.send(msg);
            return;
        }
        let peer = key.peer();
        if self.flows.len() >= MAX_FLOWS
            || self.flows.iter().filter(|f| f.key.peer() == peer).count() >= PER_PEER
        {
            return;
        }
        let kind = match key {
            Key::Udp { .. } => Kind::Udp,
            Key::Ping { .. } => Kind::Ping,
        };
        match open(kind, to) {
            Ok(fd) => {
                let upstream = UdpSocket::from(fd);
                let _ = upstream.send(msg);
                self.flows.push(Flow {
                    key,
                    upstream,
                    last: now,
                });
            }
            Err(e) => crate::limited!(
                log::Level::Warn,
                to:% = to.ip(),
                error:% = e;
                "the gateway proxy couldn't open a socket"
            ),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// Flows idle for too long end.
    pub fn poll(&mut self, now: Instant) {
        self.flows.retain(|f| {
            let idle = match f.key {
                Key::Udp { .. } => UDP_IDLE,
                Key::Ping { .. } => PING_IDLE,
            };
            now.duration_since(f.last) < idle
        });
    }

    /// Our sockets to wait for.
    pub fn entries<'a>(&'a self, entries: &mut Vec<PollEntry<'a>>) {
        for flow in &self.flows {
            entries.push(entry(&flow.upstream, true, false));
        }
    }

    /// What `entries` turned out ready for (readable, writable), in their
    /// order: replies go into `output`.
    pub fn ready(
        &mut self,
        ready: &[(bool, bool)],
        now: Instant,
        output: &mut impl Extend<Vec<u8>>,
    ) {
        let mut buf = vec![0u8; 64 * 1024];
        for (flow, &(readable, _)) in self.flows.iter_mut().zip(ready) {
            if !readable {
                continue;
            }
            for _ in 0..READS {
                let n = match flow.upstream.recv(&mut buf) {
                    Ok(n) => n,
                    // errors (e.g. ICMP errors for UDP) aren't passed on
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => continue,
                };
                flow.last = now;
                let reply = match flow.key {
                    Key::Udp { from, to } => packet::udp(to, from, &buf[..n]),
                    Key::Ping { from, to, ident } => {
                        packet::parse_echo_reply(to.is_ipv4(), &buf[..n])
                            .and_then(|(seq, data)| packet::echo_reply(to, from, ident, seq, data))
                    }
                };
                // too large for the tunnel: lost (no fragments of our own)
                if let Some(reply) = reply
                    && reply.len() <= self.mtu
                {
                    output.extend([reply]);
                }
            }
        }
    }
}
