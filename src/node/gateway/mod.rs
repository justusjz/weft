//! Weft's own proxy for the networks a gateway serves (`gateway_proxy`):
//! instead of the TUN device and the system's forwarding (and masquerading),
//! the proxy ends the peers' connections itself and opens its own to the
//! hosts in the served networks, as any application on the gateway would.
//! Their answers come from the gateway's address, so the hosts need no
//! route back, and the system needs no forwarding.
//!
//! - TCP: a small IP stack (smoltcp) takes every connection, to whatever
//!   address in a served network (`any_ip`), and its data goes to and from
//!   a connection of our own (`tcp`).
//! - UDP: a socket of our own per flow, connected to the destination.
//! - ICMP echo (pings): an ICMP datagram socket per flow (`ping`), which
//!   needs the gateway's group in `net.ipv4.ping_group_range` (as Docker
//!   sets it, for all groups; for IPv6 too).
//!
//! The receive path hands the proxy what passed the firewall (see
//! `dataplane::gateway`), and the proxy's answers go into the send path
//! like packets from TUN (`Injector`): the firewall's connection tracking
//! lets them back.
//!
//! The node can't open sockets itself in its sandbox: the parent opens them
//! (see `privsep`), only to the served networks, and sends them back; the
//! answers come in on `Answers`. Without the sandbox, `direct` opens them
//! right away.

mod packet;
mod tcp;
mod udp;

use std::{
    collections::VecDeque,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket},
    os::fd::OwnedFd,
    sync::Arc,
    time::{Duration, Instant},
};

use crossbeam_channel::{Receiver, Sender, TrySendError};

use crate::{
    dataplane::{resolver::Injector, stream::Doorbell},
    sys::stream::{PollEntry, entry, wait},
    util::stop::Stop,
};

use packet::Parsed;

/// The kinds of sockets the proxy asks for.
pub use crate::node::privsep::SocketKind as Kind;

/// The smallest MTU IPv6 allows.
const IPV6_MIN_MTU: u16 = 1280;

/// The most sockets the proxy holds at once.
pub const MAX_SOCKETS: usize = tcp::MAX_CONNECTIONS + udp::MAX_FLOWS;

/// How the proxy asks for socket `id` of a kind, connected (or for TCP,
/// connecting) to an address: the answer comes back through `Answers`.
pub type Open = Arc<dyn Fn(u64, Kind, SocketAddr) -> io::Result<()> + Send + Sync>;

/// Answers on their way to the proxy at most: more are dropped (and with
/// them, their sockets).
const ANSWERS: usize = 1024;

/// Where the answers to the proxy's requests go, and its doorbell to wake
/// it for them.
#[derive(Clone)]
pub struct Answers {
    tx: Sender<(u64, io::Result<OwnedFd>)>,
    doorbell: Arc<Doorbell>,
}

impl Answers {
    /// The answers' channel, waking the thread behind `doorbell`.
    pub fn new(doorbell: Arc<Doorbell>) -> (Answers, Receiver<(u64, io::Result<OwnedFd>)>) {
        let (tx, rx) = crossbeam_channel::bounded(ANSWERS);
        (Answers { tx, doorbell }, rx)
    }

    pub fn send(&self, id: u64, socket: io::Result<OwnedFd>) {
        match self.tx.try_send((id, socket)) {
            Ok(()) => self.doorbell.ring(),
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {}
        }
    }
}

/// Opening sockets ourselves, without the sandbox.
pub fn direct(answers: Answers) -> Open {
    Arc::new(move |id, kind, addr| {
        answers.send(id, open(kind, addr));
        Ok(())
    })
}

/// A non-blocking socket of `kind`, connected (TCP: connecting) to `addr`.
/// TCP connections get keepalives, so that dead ones end.
/// Refuses the machine itself and link-local addresses, whatever networks
/// are served (see `beyond_reach`).
pub fn open(kind: Kind, addr: SocketAddr) -> io::Result<OwnedFd> {
    if beyond_reach(addr.ip()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is out of the proxy's reach", addr.ip()),
        ));
    }
    unchecked(kind, addr)
}

/// `open` without the checks.
fn unchecked(kind: Kind, addr: SocketAddr) -> io::Result<OwnedFd> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = Domain::for_address(addr);
    let (kind, protocol) = match kind {
        Kind::Tcp => (Type::STREAM, Protocol::TCP),
        Kind::Udp => (Type::DGRAM, Protocol::UDP),
        Kind::Ping if addr.is_ipv4() => (Type::DGRAM, Protocol::ICMPV4),
        Kind::Ping => (Type::DGRAM, Protocol::ICMPV6),
    };
    let socket = Socket::new(domain, kind, Some(protocol))?;
    socket.set_nonblocking(true)?;
    if kind == Type::STREAM {
        socket.set_keepalive(true)?;
    }
    match socket.connect(&addr.into()) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(e) => return Err(e),
    }
    Ok(socket.into())
}

/// Addresses the proxy never reaches, even in a served network (a default
/// route covers them all): the machine itself, i.e. loopback and its own
/// addresses (or a device would reach the services behind the machine's
/// reverse proxy, or its firewall), unspecified ones (the machine too),
/// link-local ones (cloud metadata services, at 169.254.169.254), and IPv4
/// addresses within IPv6 ones (a dual-stack socket reaches them).
fn beyond_reach(ip: IpAddr) -> bool {
    let special = match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.to_ipv4().is_some()
                || v6.segments()[0] & 0xffc0 == 0xfe80
        }
    };
    special || own(ip)
}

/// Whether `ip` is one of the machine's own addresses: the system sends to
/// those from themselves (a local route), so a UDP socket "connected" to
/// it (which sends nothing) gets it as its own address.
fn own(ip: IpAddr) -> bool {
    let any: SocketAddr = match ip {
        IpAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        IpAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let Ok(probe) = UdpSocket::bind(any) else {
        // can't tell: better not
        return true;
    };
    // unreachable: not ours (and the real connection fails the same way)
    probe.connect((ip, 9)).is_ok() && probe.local_addr().is_ok_and(|a| a.ip() == ip)
}

/// A socket we asked for, and then have.
enum Upstream<S> {
    Asked(u64),
    Open(S),
}

impl<S> Upstream<S> {
    fn socket(&self) -> Option<&S> {
        match self {
            Upstream::Open(socket) => Some(socket),
            Upstream::Asked(_) => None,
        }
    }
}

/// The sockets of answers, by their kind.
fn tcp_stream(fd: OwnedFd) -> TcpStream {
    TcpStream::from(fd)
}

fn datagram_socket(fd: OwnedFd) -> UdpSocket {
    UdpSocket::from(fd)
}

/// How long the thread sleeps at most while it has flows: it looks at
/// their timeouts.
const TICK: Duration = Duration::from_secs(1);
/// Packets per batch into the send path at most (one work item).
const BATCH: usize = 32;

/// Ids for the requests, never reused, so that a late answer can't find
/// another flow.
#[derive(Default)]
struct Ids(u64);

impl Ids {
    fn next(&mut self) -> u64 {
        self.0 += 1;
        self.0
    }
}

/// Run the proxy until `stop`: packets come in on `packets` (the receive
/// path rings `doorbell`), answers to `open` on `answers`, and what goes
/// back to the peers into `injector`, for a device with `mtu`.
#[allow(clippy::too_many_arguments)]
pub fn run(
    packets: Receiver<Vec<u8>>,
    doorbell: &Doorbell,
    open: Open,
    answers: Receiver<(u64, io::Result<OwnedFd>)>,
    mut injector: Injector,
    mtu: u16,
    stop: &Stop,
) {
    let mut ids = Ids::default();
    let mut seed = [0; 8];
    // only for TCP's initial sequence numbers
    let _ = aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut seed);
    let mut tcp = tcp::Proxy::new(mtu, u64::from_ne_bytes(seed));
    let mut udp = udp::Proxy::new(mtu);
    let mut output: VecDeque<Vec<u8>> = VecDeque::new();
    let mut unavailable = Unavailable::default();
    loop {
        let now = Instant::now();
        // what came in
        for packet in packets.try_iter() {
            match packet::parse(&packet) {
                Some(Parsed::Tcp(syn)) => {
                    // Our TCP stack doesn't learn the path's MTU (the
                    // tunnel's answer that a packet is too big goes
                    // nowhere), and the path to a peer may take less than
                    // the TUN MTU (PPPoE, mobile networks, relays): we send
                    // in packets of at most IPv6's minimum MTU, which the
                    // tunnel always carries (in fragments of its own if
                    // need be; IPv4 may be fragmented, see
                    // `packet::allow_fragments`). What peers send us stays
                    // as large as their MTU allows.
                    let mut packet = packet;
                    if syn.is_some() {
                        packet::clamp_mss(&mut packet, IPV6_MIN_MTU);
                    }
                    if let Some((id, to)) = tcp.input(packet, syn, &mut ids, now)
                        && let Err(e) = open(id, Kind::Tcp, to)
                    {
                        unavailable.report(&e);
                        tcp.failed(id);
                    }
                }
                Some(Parsed::Udp(datagram)) => {
                    let asked = udp.input(&datagram, &mut ids, now);
                    if let Some((id, to)) = asked
                        && let Err(e) = open(id, Kind::Udp, to)
                    {
                        unavailable.report(&e);
                        udp.failed(id);
                    }
                }
                Some(Parsed::Echo(echo)) => {
                    let asked = udp.echo(&echo, &mut ids, now);
                    if let Some((id, to)) = asked
                        && let Err(e) = open(id, Kind::Ping, to)
                    {
                        unavailable.report(&e);
                        udp.failed(id);
                    }
                }
                None => {}
            }
        }
        for (id, socket) in answers.try_iter() {
            if let Err(e) = &socket {
                log::debug!(error:% = e; "the gateway proxy couldn't open a socket");
            }
            // whichever has it
            let socket = match tcp.opened(id, socket) {
                Some(socket) => socket,
                None => continue,
            };
            udp.opened(id, socket, &mut unavailable, now);
        }

        tcp.poll(now, &mut output);
        udp.poll(now);
        while !output.is_empty() {
            // what doesn't fit is lost, as on a congested link
            let mut batch: Vec<Vec<u8>> = output.drain(..output.len().min(BATCH)).collect();
            for packet in &mut batch {
                packet::allow_fragments(packet);
            }
            injector.send(&batch);
        }

        // wait: the doorbell first, then whatever the flows wait for
        doorbell.sleep();
        if stop.is_stopped() {
            return;
        }
        if !packets.is_empty() || !answers.is_empty() {
            doorbell.awake();
            continue;
        }
        // without flows, only the doorbell wakes us
        let timeout = match tcp.is_empty() && udp.is_empty() {
            true => Duration::MAX,
            false => tcp.delay().unwrap_or(TICK).min(TICK),
        };
        let mut entries: Vec<PollEntry> = vec![
            entry(doorbell.socket(), true, false),
            entry(stop.event(), true, false),
        ];
        let tcp_at = entries.len();
        tcp.entries(&mut entries);
        let udp_at = entries.len();
        udp.entries(&mut entries);
        if let Err(e) = wait(&mut entries, timeout) {
            log::error!(error:% = e; "the gateway proxy can't wait, stopping it");
            return;
        }
        let ready: Vec<(bool, bool)> = entries
            .iter()
            .map(|e| {
                (
                    crate::sys::stream::readable(e),
                    crate::sys::stream::writable(e),
                )
            })
            .collect();
        drop(entries);
        doorbell.awake();
        let now = Instant::now();
        tcp.ready(&ready[tcp_at..udp_at], now);
        udp.ready(&ready[udp_at..], now, &mut output);
    }
}

/// Logs (once in a while) that sockets can't be opened at all.
#[derive(Default)]
struct Unavailable {
    ping_logged: bool,
}

impl Unavailable {
    fn report(&mut self, e: &io::Error) {
        crate::limited!(
            log::Level::Warn,
            error:% = e;
            "the gateway proxy can't ask for sockets"
        );
    }

    /// Pings fail when the system doesn't let us open ICMP datagram
    /// sockets: say why, once.
    fn ping(&mut self, e: &io::Error) {
        if !self.ping_logged && e.kind() == io::ErrorKind::PermissionDenied {
            self.ping_logged = true;
            log::warn!(
                error:% = e;
                "the gateway proxy can't send pings: allow them for root's group in \
                 net.ipv4.ping_group_range (e.g. \"0 2147483647\")"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::resolver::stack::Packets;
    use smoltcp::{
        iface::{Config, Interface, SocketSet},
        socket::tcp as smol_tcp,
        wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address},
    };
    use std::io::{Read, Write};
    use std::net::IpAddr;

    const PEER: Ipv4Address = Ipv4Address::new(10, 42, 0, 2);

    /// Wait for the proxies' sockets a little, and tell them what's ready.
    fn wait_and_ready(tcp: &mut tcp::Proxy, udp: &mut udp::Proxy, output: &mut VecDeque<Vec<u8>>) {
        let mut entries = Vec::new();
        tcp.entries(&mut entries);
        let tcp_len = entries.len();
        udp.entries(&mut entries);
        if !entries.is_empty() {
            wait(&mut entries, Duration::from_millis(10)).unwrap();
        }
        let ready: Vec<(bool, bool)> = entries
            .iter()
            .map(|e| {
                (
                    crate::sys::stream::readable(e),
                    crate::sys::stream::writable(e),
                )
            })
            .collect();
        drop(entries);
        tcp.ready(&ready[..tcp_len], Instant::now());
        udp.ready(&ready[tcp_len..], Instant::now(), output);
    }

    #[test]
    fn never_reaches_the_machine_itself() {
        for ip in [
            "127.0.0.1",
            "127.1.2.3",
            "::1",
            "0.0.0.0",
            "::",
            "::ffff:10.0.0.1",
            "169.254.169.254",
            "fe80::1",
        ] {
            let addr = SocketAddr::new(ip.parse().unwrap(), 80);
            let e = open(Kind::Tcp, addr).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{ip}");
        }
        // its own addresses, whichever it has: the one it'd send from
        let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
        if probe.connect("192.0.2.1:9").is_ok() {
            let mine = probe.local_addr().unwrap().ip();
            assert!(beyond_reach(mine), "{mine}");
            assert!(!beyond_reach("192.0.2.1".parse().unwrap()));
        }
    }

    #[test]
    fn tcp_through_the_proxy() {
        // a server in the "served network" (loopback), echoing a message
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let echo = std::thread::spawn(move || {
            let (mut conn, _) = server.accept().unwrap();
            let mut buf = Vec::new();
            conn.read_to_end(&mut buf).unwrap();
            conn.write_all(&buf).unwrap();
        });
        // the peer: a stack of its own, sending through the proxy
        let mut device = Packets::new(1400, false);
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut device,
            smoltcp::time::Instant::now(),
        );
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(PEER), 32));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(PEER);
        let mut sockets = SocketSet::new(Vec::new());
        let mut socket = smol_tcp::Socket::new(
            smol_tcp::SocketBuffer::new(vec![0; 65536]),
            smol_tcp::SocketBuffer::new(vec![0; 65536]),
        );
        let to = (IpAddress::Ipv4(Ipv4Address::new(127, 0, 0, 1)), port);
        socket.connect(iface.context(), to, 40000).unwrap();
        let handle = sockets.add(socket);

        let mut ids = Ids::default();
        let mut proxy = tcp::Proxy::new(1400, 1);
        let mut udp = udp::Proxy::new(1400);
        let mut output = VecDeque::new();
        let mut sent = false;
        let mut received = Vec::new();
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            let now = smoltcp::time::Instant::now();
            iface.poll(now, &mut device, &mut sockets);
            let socket = sockets.get_mut::<smol_tcp::Socket>(handle);
            if socket.may_send() && !sent {
                socket.send_slice(b"hello through the proxy").unwrap();
                socket.close();
                sent = true;
            }
            while socket.can_recv() {
                socket
                    .recv(|b| {
                        received.extend_from_slice(b);
                        (b.len(), ())
                    })
                    .unwrap();
            }
            if sent && !socket.is_open() && received == b"hello through the proxy" {
                break;
            }
            iface.poll(now, &mut device, &mut sockets);
            for packet in device.output.drain(..) {
                let Some(packet::Parsed::Tcp(syn)) = packet::parse(&packet) else {
                    panic!("not TCP");
                };
                if let Some((id, to)) = proxy.input(packet, syn, &mut ids, Instant::now()) {
                    assert_eq!(to, SocketAddr::from(([127, 0, 0, 1], port)));
                    assert!(proxy.opened(id, unchecked(Kind::Tcp, to)).is_none());
                }
            }
            wait_and_ready(&mut proxy, &mut udp, &mut output);
            proxy.poll(Instant::now(), &mut output);
            device.input.extend(output.drain(..));
        }
        assert_eq!(received, b"hello through the proxy");
        echo.join().unwrap();
        // both ends closed: the connection goes
        for _ in 0..100 {
            iface.poll(smoltcp::time::Instant::now(), &mut device, &mut sockets);
            for packet in device.output.drain(..) {
                let Some(packet::Parsed::Tcp(syn)) = packet::parse(&packet) else {
                    panic!("not TCP");
                };
                proxy.input(packet, syn, &mut ids, Instant::now());
            }
            proxy.poll(Instant::now(), &mut output);
            device.input.extend(output.drain(..));
            if proxy.connections() == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(proxy.connections(), 0);
    }

    #[test]
    fn tcp_refused_resets_the_peer() {
        // nobody listens there
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let from: SocketAddr = "10.42.0.2:40000".parse().unwrap();
        let to: SocketAddr = SocketAddr::from(([127, 0, 0, 1], port));
        let syn = tcp_segment(from, to, 0x02);
        let mut ids = Ids::default();
        let mut proxy = tcp::Proxy::new(1400, 1);
        let mut udp = udp::Proxy::new(1400);
        let mut output = VecDeque::new();
        let Some(packet::Parsed::Tcp(parsed)) = packet::parse(&syn) else {
            panic!("not TCP");
        };
        let (id, _) = proxy.input(syn, parsed, &mut ids, Instant::now()).unwrap();
        assert!(proxy.opened(id, unchecked(Kind::Tcp, to)).is_none());
        let mut reset = false;
        for _ in 0..200 {
            wait_and_ready(&mut proxy, &mut udp, &mut output);
            proxy.poll(Instant::now(), &mut output);
            for packet in output.drain(..) {
                let ip = smoltcp::wire::Ipv4Packet::new_checked(&packet).unwrap();
                let tcp = smoltcp::wire::TcpPacket::new_checked(ip.payload()).unwrap();
                reset |= tcp.rst();
            }
            if reset {
                break;
            }
        }
        assert!(reset);
        assert_eq!(proxy.connections(), 0);
    }

    /// A TCP segment with `flags` and no data.
    fn tcp_segment(from: SocketAddr, to: SocketAddr, flags: u8) -> Vec<u8> {
        let (IpAddr::V4(src), IpAddr::V4(dst)) = (from.ip(), to.ip()) else {
            unreachable!()
        };
        let mut p = vec![0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0];
        p.extend(src.octets());
        p.extend(dst.octets());
        p.extend(from.port().to_be_bytes());
        p.extend(to.port().to_be_bytes());
        p.extend(1000u32.to_be_bytes());
        p.extend(0u32.to_be_bytes());
        p.extend([0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        let ip = smoltcp::wire::Ipv4Packet::new_unchecked(&mut p);
        let mut ip = ip;
        ip.fill_checksum();
        let (s, d) = (IpAddress::Ipv4(src), IpAddress::Ipv4(dst));
        let mut tcp = smoltcp::wire::TcpPacket::new_unchecked(&mut p[20..]);
        tcp.fill_checksum(&s, &d);
        p
    }

    #[test]
    fn udp_through_the_proxy() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let to = server.local_addr().unwrap();
        let from: SocketAddr = "10.42.0.2:5000".parse().unwrap();
        let mut ids = Ids::default();
        let mut tcp = tcp::Proxy::new(1400, 1);
        let mut proxy = udp::Proxy::new(1400);
        let mut output = VecDeque::new();
        let mut unavailable = Unavailable::default();
        let datagram = packet::Datagram {
            from,
            to,
            payload: b"query",
        };
        let (id, addr) = proxy.input(&datagram, &mut ids, Instant::now()).unwrap();
        assert_eq!(addr, to);
        // a second one waits for the socket too
        assert!(proxy.input(&datagram, &mut ids, Instant::now()).is_none());
        proxy.opened(
            id,
            unchecked(Kind::Udp, to),
            &mut unavailable,
            Instant::now(),
        );
        let mut buf = [0; 64];
        for _ in 0..2 {
            let (n, back) = server.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"query");
            server.send_to(b"answer", back).unwrap();
        }
        for _ in 0..100 {
            wait_and_ready(&mut tcp, &mut proxy, &mut output);
            if output.len() == 2 {
                break;
            }
        }
        assert_eq!(output.len(), 2);
        let reply = output.pop_front().unwrap();
        assert_eq!(
            packet::parse(&reply),
            Some(packet::Parsed::Udp(packet::Datagram {
                from: to,
                to: from,
                payload: b"answer"
            }))
        );
    }

    #[test]
    fn udp_flows_have_limits() {
        let mut ids = Ids::default();
        let mut proxy = udp::Proxy::new(1400);
        let to: SocketAddr = "192.168.1.7:53".parse().unwrap();
        let mut asked = 0;
        for port in 0..udp::PER_PEER as u16 + 10 {
            let datagram = packet::Datagram {
                from: SocketAddr::from(([10, 42, 0, 2], 1000 + port)),
                to,
                payload: b"",
            };
            asked += usize::from(proxy.input(&datagram, &mut ids, Instant::now()).is_some());
        }
        assert_eq!(asked, udp::PER_PEER);
        // another peer still may
        let datagram = packet::Datagram {
            from: "10.42.0.3:1000".parse().unwrap(),
            to,
            payload: b"",
        };
        assert!(proxy.input(&datagram, &mut ids, Instant::now()).is_some());
        // idle flows end
        proxy.poll(Instant::now() + Duration::from_secs(61));
        assert!(proxy.input(&datagram, &mut ids, Instant::now()).is_some());
    }
}
