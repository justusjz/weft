//! The resolver's queries to zones' servers in the overlay: a small IP
//! stack (smoltcp) of its own on our overlay addresses, whose packets go
//! into the send path like an application's, and whose replies the receive
//! path takes out for it (see `dataplane::resolver`).
//!
//! The ports it uses are reserved with real sockets bound to our addresses
//! (never listening, never read), so that the system gives them to no
//! application, and replies to them are nobody else's.

use std::{
    io,
    net::{IpAddr, SocketAddr},
};

use smoltcp::{
    iface::{Config, Interface, PollResult, SocketHandle, SocketSet},
    socket::{tcp as smol_tcp, udp},
    time::{Duration, Instant},
    wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint},
};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use super::{stack::Packets, tcp};
use crate::dataplane::resolver::Ports;

/// TCP ports reserved per address: queries over TCP at once at most. A
/// port is free again once its connection is gone, 10 s after we closed it
/// (TIME-WAIT).
pub const TCP_PORTS: usize = 64;
/// Datagrams the UDP buffers hold at most, and their bytes.
const UDP_PACKETS: usize = 64;
const UDP_BYTES: usize = 64 * 1024;
/// A TCP connection's buffers in the stack: replies are put together in
/// our own.
const TCP_RX: usize = 8 * 1024;
const TCP_TX: usize = 2 * 1024;
/// Packets waiting for the stack at most.
const MAX_INPUT: usize = 256;

/// Ports reserved on one of our addresses: one for UDP, `TCP_PORTS` for
/// TCP; reserved as long as this lives.
pub struct Reserved {
    address: IpAddr,
    udp: u16,
    tcp: Vec<u16>,
    _sockets: Vec<Socket>,
}

impl Reserved {
    /// Reserve ports on `address` (ours, on the TUN device), bound by the
    /// system's choice.
    pub fn new(address: IpAddr) -> io::Result<Reserved> {
        let bind = |kind, protocol| -> io::Result<(Socket, u16)> {
            let socket = Socket::new(
                Domain::for_address(SocketAddr::new(address, 0)),
                kind,
                Some(protocol),
            )?;
            socket.bind(&SockAddr::from(SocketAddr::new(address, 0)))?;
            let port = socket.local_addr()?.as_socket().map_or(0, |a| a.port());
            Ok((socket, port))
        };
        let (udp_socket, udp) = bind(Type::DGRAM, Protocol::UDP)?;
        let mut sockets = vec![udp_socket];
        let mut tcp = Vec::with_capacity(TCP_PORTS);
        for _ in 0..TCP_PORTS {
            let (socket, port) = bind(Type::STREAM, Protocol::TCP)?;
            sockets.push(socket);
            tcp.push(port);
        }
        Ok(Reserved {
            address,
            udp,
            tcp,
            _sockets: sockets,
        })
    }

    /// The address the ports are on.
    pub fn address(&self) -> IpAddr {
        self.address
    }

    /// The ports of `reserved`, for the receive path.
    pub fn ports(reserved: &[Reserved]) -> Ports {
        let mut ports = Ports::new();
        for r in reserved {
            ports.insert(r.address.is_ipv6(), false, r.udp);
            for &port in &r.tcp {
                ports.insert(r.address.is_ipv6(), true, port);
            }
        }
        ports
    }
}

/// What came back from a server.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// A datagram.
    Udp { from: SocketAddr, msg: Vec<u8> },
    /// A reply over TCP, or a failed connection.
    Tcp(tcp::Done),
}

/// A query over TCP, on its connection.
struct TcpQuery {
    key: u64,
    id: u16,
    server: SocketAddr,
    until: Instant,
    handle: SocketHandle,
    local: (IpAddr, u16),
    /// The query with its length prefix, and how much of it went.
    framed: Vec<u8>,
    sent: usize,
    /// What came in, until it's the reply.
    input: Vec<u8>,
    /// Whether the resolver has its outcome (the connection may still be
    /// closing).
    done: bool,
}

/// The stack, with a UDP socket per address, and connections for queries
/// over TCP.
pub struct Client {
    iface: Interface,
    sockets: SocketSet<'static>,
    device: Packets,
    /// Our addresses, with their UDP sockets and TCP ports.
    udp: Vec<(IpAddr, SocketHandle)>,
    tcp_ports: Vec<(IpAddr, u16)>,
    queries: Vec<TcpQuery>,
}

impl Client {
    /// A stack on the addresses of `reserved` (at most one per family),
    /// with their ports, for a device with `mtu`.
    pub fn new(reserved: &[Reserved], mtu: u16, seed: u64) -> Client {
        let mut device = Packets::new(mtu, true);
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = seed;
        let mut iface = Interface::new(config, &mut device, Instant::now());
        iface.update_ip_addrs(|addrs| {
            for r in reserved {
                let len = if r.address.is_ipv6() { 128 } else { 32 };
                let _ = addrs.push(IpCidr::new(r.address.into(), len));
            }
        });
        // everything goes into the send path, which routes it: the gateway
        // is only a formality
        for r in reserved {
            let _ = match IpAddress::from(r.address) {
                IpAddress::Ipv4(v4) => iface.routes_mut().add_default_ipv4_route(v4),
                IpAddress::Ipv6(v6) => iface.routes_mut().add_default_ipv6_route(v6),
            };
        }
        let mut sockets = SocketSet::new(Vec::new());
        let mut udp = Vec::new();
        for r in reserved {
            let buffer = || {
                udp::PacketBuffer::new(
                    vec![udp::PacketMetadata::EMPTY; UDP_PACKETS],
                    vec![0; UDP_BYTES],
                )
            };
            let mut socket = udp::Socket::new(buffer(), buffer());
            let endpoint = IpListenEndpoint {
                addr: Some(r.address.into()),
                port: r.udp,
            };
            socket.bind(endpoint).expect("a fresh socket binds");
            udp.push((r.address, sockets.add(socket)));
        }
        let tcp_ports = reserved
            .iter()
            .flat_map(|r| r.tcp.iter().map(|&port| (r.address, port)))
            .collect();
        Client {
            iface,
            sockets,
            device,
            udp,
            tcp_ports,
            queries: Vec::new(),
        }
    }

    /// Take a packet from the receive path; `false` if too many wait.
    pub fn input(&mut self, packet: Vec<u8>) -> bool {
        if self.device.input.len() >= MAX_INPUT {
            return false;
        }
        self.device.input.push_back(packet);
        true
    }

    /// Send `msg` to `server` over UDP; `false` if it can't go (no address
    /// of the family, or the buffer is full).
    pub fn send_udp(&mut self, server: SocketAddr, msg: &[u8]) -> bool {
        let Some(&(_, handle)) = self
            .udp
            .iter()
            .find(|(ours, _)| ours.is_ipv6() == server.is_ipv6())
        else {
            return false;
        };
        let socket = self.sockets.get_mut::<udp::Socket>(handle);
        socket.send_slice(msg, IpEndpoint::from(server)).is_ok()
    }

    /// Send `job` over TCP, on a connection of its own; `false` if it can't
    /// go (no address of the family, or no free port).
    pub fn send_tcp(&mut self, job: tcp::Job, now: std::time::Instant) -> bool {
        let Ok(len) = u16::try_from(job.msg.len()) else {
            return false;
        };
        let queries = &self.queries;
        let Some(&local) = self.tcp_ports.iter().find(|&&(ours, port)| {
            ours.is_ipv6() == job.server.is_ipv6()
                && !queries.iter().any(|q| q.local == (ours, port))
        }) else {
            return false;
        };
        let mut socket = smol_tcp::Socket::new(
            smol_tcp::SocketBuffer::new(vec![0; TCP_RX]),
            smol_tcp::SocketBuffer::new(vec![0; TCP_TX]),
        );
        let remote = IpEndpoint::from(job.server);
        let local_endpoint = IpListenEndpoint {
            addr: Some(local.0.into()),
            port: local.1,
        };
        if socket
            .connect(self.iface.context(), remote, local_endpoint)
            .is_err()
        {
            return false;
        }
        let handle = self.sockets.add(socket);
        let mut framed = Vec::with_capacity(2 + job.msg.len());
        framed.extend(len.to_be_bytes());
        framed.extend(&job.msg);
        let left = job.until.saturating_duration_since(now);
        self.queries.push(TcpQuery {
            key: job.key,
            id: job.id,
            server: job.server,
            until: Instant::now() + Duration::from(left),
            handle,
            local,
            framed,
            sent: 0,
            input: Vec::new(),
            done: false,
        });
        true
    }

    /// Process the packets that came in, and send what's ready to go out
    /// (see `output`); returns what came back.
    pub fn poll(&mut self, now: Instant) -> Vec<Event> {
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        let mut events = Vec::new();
        for &(_, handle) in &self.udp {
            let socket = self.sockets.get_mut::<udp::Socket>(handle);
            while let Ok((msg, meta)) = socket.recv() {
                let from = SocketAddr::new(meta.endpoint.addr.into(), meta.endpoint.port);
                events.push(Event::Udp {
                    from,
                    msg: msg.to_vec(),
                });
            }
        }
        for q in &mut self.queries {
            let socket = self.sockets.get_mut::<smol_tcp::Socket>(q.handle);
            if q.done {
                continue;
            }
            if now >= q.until {
                // the resolver has moved on
                socket.abort();
                q.done = true;
                continue;
            }
            if socket.can_send() && q.sent < q.framed.len() {
                q.sent += socket.send_slice(&q.framed[q.sent..]).unwrap_or(0);
            }
            while socket.can_recv() {
                let input = &mut q.input;
                let received = socket.recv(|data| {
                    input.extend_from_slice(data);
                    (data.len(), data.len())
                });
                if !matches!(received, Ok(n) if n > 0) {
                    break;
                }
            }
            if let Some(reply) = reply(&q.input) {
                events.push(Event::Tcp(tcp::Done {
                    key: q.key,
                    id: q.id,
                    server: q.server,
                    reply: Some(reply),
                }));
                socket.close();
                q.done = true;
            } else if !socket.is_open()
                || (!socket.may_recv() && socket.state() != smol_tcp::State::SynSent)
            {
                // reset, or closed before the whole reply
                events.push(Event::Tcp(tcp::Done {
                    key: q.key,
                    id: q.id,
                    server: q.server,
                    reply: None,
                }));
                socket.abort();
                q.done = true;
            }
        }
        // connections that are gone free their ports
        let sockets = &mut self.sockets;
        self.queries.retain(|q| {
            let closed = q.done
                && sockets.get::<smol_tcp::Socket>(q.handle).state() == smol_tcp::State::Closed;
            if closed {
                sockets.remove(q.handle);
            }
            !closed
        });
        while self
            .iface
            .poll_egress(now, &mut self.device, &mut self.sockets)
            != PollResult::None
        {}
        events
    }

    /// The packets that are ready to go out (into the send path).
    pub fn output(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.device.output)
    }

    /// How soon `poll` needs to run again (`None`: only once a packet
    /// comes in).
    pub fn poll_delay(&mut self, now: Instant) -> Option<Duration> {
        let stack = self.iface.poll_delay(now, &self.sockets);
        let until = self
            .queries
            .iter()
            .filter(|q| !q.done)
            .map(|q| q.until - now.min(q.until))
            .min();
        match (stack, until) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

/// The reply in `input` (length prefix and message), once it's complete.
fn reply(input: &[u8]) -> Option<Vec<u8>> {
    let &[high, low] = input.first_chunk::<2>()?;
    let len = usize::from(u16::from_be_bytes([high, low]));
    input.get(2..2 + len).map(<[u8]>::to_vec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::resolver::stack::{From, Incoming, Stack};

    const US: &str = "fd00::1";
    const SERVER: &str = "[fd00::53]:53";

    /// A client on `US` with `tcp_ports`, and a server (the resolver's own
    /// stack, which answers on port 53).
    fn setup(tcp_ports: usize) -> (Client, Stack) {
        let reserved = Reserved {
            address: US.parse().unwrap(),
            udp: 40000,
            tcp: (0..tcp_ports).map(|i| 41000 + i as u16).collect(),
            _sockets: Vec::new(),
        };
        let server: SocketAddr = SERVER.parse().unwrap();
        (
            Client::new(&[reserved], 1280, 1),
            Stack::new(&[server.ip()], 1280, 2),
        )
    }

    /// Pass packets between the two until nothing moves; what came out.
    fn pump(c: &mut Client, s: &mut Stack, now: Instant) -> (Vec<Event>, Vec<Incoming>) {
        let (mut events, mut queries) = (Vec::new(), Vec::new());
        for _ in 0..16 {
            events.extend(c.poll(now));
            for p in c.output() {
                s.input(p);
            }
            queries.extend(s.poll(now));
            let back = s.output();
            if back.is_empty() && c.device.input.is_empty() {
                break;
            }
            for p in back {
                c.input(p);
            }
        }
        events.extend(c.poll(now));
        (events, queries)
    }

    fn job(port: u16, msg: &[u8], until: std::time::Instant) -> tcp::Job {
        tcp::Job {
            key: 7,
            id: 9,
            server: SocketAddr::new(SERVER.parse::<SocketAddr>().unwrap().ip(), port),
            msg: msg.to_vec(),
            until,
        }
    }

    #[test]
    fn reserves_ports() {
        let reserved = Reserved::new("127.0.0.1".parse().unwrap()).unwrap();
        assert_eq!(reserved.tcp.len(), TCP_PORTS);
        let mut tcp = reserved.tcp.clone();
        tcp.sort();
        tcp.dedup();
        assert_eq!(tcp.len(), TCP_PORTS);
        assert!(reserved.udp != 0 && !tcp.contains(&0));
        // nobody else gets them
        let port = reserved.udp;
        assert!(std::net::UdpSocket::bind(("127.0.0.1", port)).is_err());
        assert!(std::net::TcpListener::bind(("127.0.0.1", tcp[0])).is_err());
        let ports = Reserved::ports(&[reserved]);
        drop(ports);
    }

    #[test]
    fn asks_over_udp() {
        let (mut c, mut s) = setup(1);
        let now = Instant::now();
        let server: SocketAddr = SERVER.parse().unwrap();
        assert!(c.send_udp(server, b"query"));
        // no IPv4 address: nothing goes
        assert!(!c.send_udp("10.0.0.53:53".parse().unwrap(), b"query"));
        let (events, queries) = pump(&mut c, &mut s, now);
        assert!(events.is_empty());
        let [Incoming { msg, from }] = &queries[..] else {
            panic!("{}", queries.len())
        };
        assert_eq!(msg, b"query");
        assert!(matches!(from, From::Udp(meta) if meta.endpoint.port == 40000));
        s.reply(b"answer", *from);
        let (events, _) = pump(&mut c, &mut s, now);
        let expected = Event::Udp {
            from: server,
            msg: b"answer".to_vec(),
        };
        assert_eq!(events, vec![expected]);
    }

    #[test]
    fn asks_over_tcp() {
        let (mut c, mut s) = setup(1);
        let start = Instant::now();
        let until = std::time::Instant::now() + tcp::TRY;
        assert!(c.send_tcp(job(53, b"query", until), std::time::Instant::now()));
        // its one port is taken
        assert!(!c.send_tcp(job(53, b"again", until), std::time::Instant::now()));
        let (events, queries) = pump(&mut c, &mut s, start);
        assert!(events.is_empty());
        let [Incoming { msg, from }] = &queries[..] else {
            panic!("{}", queries.len())
        };
        assert_eq!(msg, b"query");
        let answer = vec![0xaa; 3000];
        s.reply(&answer, *from);
        let (events, _) = pump(&mut c, &mut s, start);
        let expected = tcp::Done {
            key: 7,
            id: 9,
            server: SERVER.parse().unwrap(),
            reply: Some(answer),
        };
        assert_eq!(events, vec![Event::Tcp(expected)]);
        // the port is free once the connection is gone (after TIME-WAIT)
        assert!(!c.send_tcp(job(53, b"again", until), std::time::Instant::now()));
        pump(&mut c, &mut s, start + Duration::from_secs(11));
        assert!(c.send_tcp(job(53, b"again", until), std::time::Instant::now()));
    }

    #[test]
    fn tcp_failures() {
        let (mut c, mut s) = setup(2);
        let now = Instant::now();
        let until = std::time::Instant::now() + tcp::TRY;
        // the server resets connections to other ports
        assert!(c.send_tcp(job(54, b"query", until), std::time::Instant::now()));
        let (events, _) = pump(&mut c, &mut s, now);
        let failed = tcp::Done {
            key: 7,
            id: 9,
            server: SocketAddr::new(SERVER.parse::<SocketAddr>().unwrap().ip(), 54),
            reply: None,
        };
        assert_eq!(events, vec![Event::Tcp(failed)]);
        // an answer that doesn't come in time: given up quietly
        assert!(c.send_tcp(job(53, b"query", until), std::time::Instant::now()));
        pump(&mut c, &mut s, now);
        let later = now + Duration::from(tcp::TRY) + Duration::from_secs(1);
        let (events, _) = pump(&mut c, &mut s, later);
        assert!(events.is_empty());
        assert!(c.queries.iter().all(|q| q.done));
    }
}
