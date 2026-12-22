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
    collections::VecDeque,
    io,
    net::{IpAddr, SocketAddr, UdpSocket},
    os::fd::OwnedFd,
    time::{Duration, Instant},
};

use super::{
    Ids, Upstream, datagram_socket,
    packet::{self, Datagram, Echo},
};
use crate::sys::stream::{PollEntry, entry};

/// Flows at most, and per peer address: datagrams for more are dropped.
pub const MAX_FLOWS: usize = 512;
pub const PER_PEER: usize = 128;
/// How long a UDP flow lives without datagrams either way, and a ping flow.
const UDP_IDLE: Duration = Duration::from_secs(60);
const PING_IDLE: Duration = Duration::from_secs(10);
/// Datagrams waiting for a flow's socket at most.
const WAITING: usize = 16;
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
    upstream: Upstream<UdpSocket>,
    /// What to send once the socket is there (pings: as the socket takes
    /// them).
    waiting: VecDeque<Vec<u8>>,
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

    /// A datagram from a peer. Returns the socket to ask for, if it starts
    /// a flow.
    pub fn input(
        &mut self,
        datagram: &Datagram,
        ids: &mut Ids,
        now: Instant,
    ) -> Option<(u64, SocketAddr)> {
        let key = Key::Udp {
            from: datagram.from,
            to: datagram.to,
        };
        self.send(key, datagram.payload.to_vec(), datagram.to, ids, now)
    }

    /// An echo request from a peer. Returns the socket to ask for, if it
    /// starts a flow.
    pub fn echo(&mut self, echo: &Echo, ids: &mut Ids, now: Instant) -> Option<(u64, SocketAddr)> {
        let key = Key::Ping {
            from: echo.from,
            to: echo.to,
            ident: echo.ident,
        };
        let request = packet::echo_request(echo.to.is_ipv4(), echo.seq, echo.data);
        self.send(key, request, SocketAddr::new(echo.to, 0), ids, now)
    }

    fn send(
        &mut self,
        key: Key,
        msg: Vec<u8>,
        to: SocketAddr,
        ids: &mut Ids,
        now: Instant,
    ) -> Option<(u64, SocketAddr)> {
        if let Some(flow) = self.flows.iter_mut().find(|f| f.key == key) {
            flow.last = now;
            match &flow.upstream {
                // lost if it can't go right away, as on any congested link
                Upstream::Open(socket) => {
                    let _ = socket.send(&msg);
                }
                Upstream::Asked(_) => {
                    if flow.waiting.len() < WAITING {
                        flow.waiting.push_back(msg);
                    }
                }
            }
            return None;
        }
        let peer = key.peer();
        if self.flows.len() >= MAX_FLOWS
            || self.flows.iter().filter(|f| f.key.peer() == peer).count() >= PER_PEER
        {
            return None;
        }
        let id = ids.next();
        self.flows.push(Flow {
            key,
            upstream: Upstream::Asked(id),
            waiting: VecDeque::from([msg]),
            last: now,
        });
        Some((id, to))
    }

    /// The answer for socket `id`, if it's ours (otherwise it's dropped).
    pub fn opened(&mut self, id: u64, socket: io::Result<OwnedFd>, now: Instant) {
        let Some(at) = self
            .flows
            .iter()
            .position(|f| matches!(f.upstream, Upstream::Asked(asked) if asked == id))
        else {
            return;
        };
        match socket {
            Ok(fd) => {
                let flow = &mut self.flows[at];
                let socket = datagram_socket(fd);
                for msg in flow.waiting.drain(..) {
                    let _ = socket.send(&msg);
                }
                flow.upstream = Upstream::Open(socket);
                flow.last = now;
            }
            Err(e) => {
                let to = match self.flows[at].key {
                    Key::Udp { to, .. } => to.to_string(),
                    Key::Ping { to, .. } => to.to_string(),
                };
                crate::limited!(
                    log::Level::Warn,
                    to = to.as_str(),
                    error:% = e;
                    "the gateway proxy couldn't open a socket"
                );
                self.flows.swap_remove(at);
            }
        }
    }

    /// Asking for socket `id` failed.
    pub fn failed(&mut self, id: u64) {
        self.flows
            .retain(|f| !matches!(f.upstream, Upstream::Asked(asked) if asked == id));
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
            if let Some(socket) = flow.upstream.socket() {
                entries.push(entry(socket, true, false));
            }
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
        let open = self
            .flows
            .iter_mut()
            .filter(|f| f.upstream.socket().is_some());
        let mut buf = vec![0u8; 64 * 1024];
        for (flow, &(readable, _)) in open.zip(ready) {
            let Upstream::Open(socket) = &flow.upstream else {
                continue;
            };
            if !readable {
                continue;
            }
            for _ in 0..READS {
                let n = match socket.recv(&mut buf) {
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
