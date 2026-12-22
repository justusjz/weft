//! TCP through the proxy: smoltcp ends the peers' connections, on whatever
//! address in a served network they're for (`any_ip`), and each one's
//! data goes to and from a connection of our own to that address.
//!
//! A SYN for a new connection waits while we open our own connection: once
//! that's up, a socket listens on the SYN's destination, and smoltcp gets
//! the SYN (the latest, if the peer sent it again). If ours fails, the
//! peer's is refused with a reset, as the host would have. Either side's
//! end (FIN) is passed on once what came before it went; a reset or failure
//! on one side resets the other.

use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    os::fd::OwnedFd,
    time::{Duration, Instant},
};

use smoltcp::{
    iface::{Config, Interface, PollIngressSingleResult, SocketHandle, SocketSet},
    socket::tcp::{self, State},
    wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address},
};

use super::{
    Ids, Upstream,
    packet::{self, Syn},
    tcp_stream,
};
use crate::node::resolver::stack::Packets;

/// Connections at most, and per peer address: more get a reset.
pub const MAX_CONNECTIONS: usize = 256;
pub const PER_PEER: usize = 64;
/// A connection's buffers in smoltcp, each way (the window: with scaling,
/// as large as this).
const BUFFER: usize = 128 * 1024;
/// Our own buffer each way, between smoltcp and our connection.
const CHUNK: usize = 64 * 1024;
/// Keepalives to the peer, and how long it may stay silent after that:
/// connections of peers that are gone end.
const KEEPALIVE: Duration = Duration::from_secs(60);
const TIMEOUT: Duration = Duration::from_secs(180);
/// How long our own connection may take to be opened and connect.
const CONNECTING: Duration = Duration::from_secs(30);

/// Formalities for smoltcp, which needs an address of each family on its
/// interface to route from: they never appear in a packet (with `any_ip`,
/// every connection's own destination is its source). The IPv4 dummy
/// address (RFC 7600), and one of the discard prefix (RFC 6666).
const DUMMY_V4: Ipv4Address = Ipv4Address::new(192, 0, 0, 8);
const DUMMY_V6: Ipv6Address = Ipv6Address::new(0x100, 0, 0, 0, 0, 0, 0, 1);

struct Connection {
    from: SocketAddr,
    to: SocketAddr,
    /// The peer's SYN, until our connection is up (then smoltcp has it).
    syn: Option<(Vec<u8>, Syn)>,
    /// smoltcp's socket, once our connection is up.
    handle: Option<SocketHandle>,
    upstream: Upstream<TcpStream>,
    /// Since when we've asked for, or waited for, our own connection.
    since: Instant,
    /// Whether our own connection is up.
    connected: bool,
    /// From the peer, not written to our connection yet.
    to_upstream: Vec<u8>,
    /// From our connection, not in smoltcp's buffer yet.
    from_upstream: Vec<u8>,
    /// Our connection's end came (all of it read).
    upstream_eof: bool,
    /// The peer's end passed on to our connection.
    shut_upstream: bool,
    /// Our connection's end passed on to the peer.
    closed: bool,
    /// Failed before smoltcp had it: refused, and gone.
    refused: bool,
}

pub struct Proxy {
    iface: Interface,
    sockets: SocketSet<'static>,
    device: Packets,
    connections: Vec<Connection>,
    /// Resets for refused connections, to send.
    resets: Vec<Vec<u8>>,
}

impl Proxy {
    /// A stack for a device with `mtu`.
    pub fn new(mtu: u16, seed: u64) -> Proxy {
        let mut device = Packets::new(mtu, true);
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = seed;
        let mut iface = Interface::new(config, &mut device, smoltcp::time::Instant::now());
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(DUMMY_V4), 32));
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(DUMMY_V6), 128));
        });
        // answers go back to wherever the connections came from: on a
        // device without link layer, the gateway is only a formality
        let _ = iface.routes_mut().add_default_ipv4_route(DUMMY_V4);
        let _ = iface.routes_mut().add_default_ipv6_route(DUMMY_V6);
        Proxy {
            iface,
            sockets: SocketSet::new(Vec::new()),
            device,
            connections: Vec::new(),
            resets: Vec::new(),
        }
    }

    /// Take a TCP packet from a peer (`syn`: if it opens a connection).
    /// Returns the connection of our own to ask for, if it's a new one
    /// (within the limits: otherwise smoltcp resets it).
    pub fn input(
        &mut self,
        packet: Vec<u8>,
        syn: Option<Syn>,
        ids: &mut Ids,
        now: Instant,
    ) -> Option<(u64, SocketAddr)> {
        if let Some(syn) = syn {
            if let Some(c) = self
                .connections
                .iter_mut()
                .find(|c| c.from == syn.from && c.to == syn.to)
            {
                // sent again while we connect: the latest counts
                if c.syn.is_some() {
                    c.syn = Some((packet, syn));
                    return None;
                }
            } else if self.connections.len() < MAX_CONNECTIONS
                && self
                    .connections
                    .iter()
                    .filter(|c| c.from.ip() == syn.from.ip())
                    .count()
                    < PER_PEER
            {
                let id = ids.next();
                self.connections.push(Connection {
                    from: syn.from,
                    to: syn.to,
                    syn: Some((packet, syn)),
                    handle: None,
                    upstream: Upstream::Asked(id),
                    since: now,
                    connected: false,
                    to_upstream: Vec::new(),
                    from_upstream: Vec::new(),
                    upstream_eof: false,
                    shut_upstream: false,
                    closed: false,
                    refused: false,
                });
                return Some((id, syn.to));
            }
        }
        self.ingress(packet);
        None
    }

    /// Hand smoltcp a packet, right away: a socket listening for a SYN
    /// takes this one, and no other.
    fn ingress(&mut self, packet: Vec<u8>) {
        self.device.input.push_back(packet);
        let now = smoltcp::time::Instant::now();
        while self
            .iface
            .poll_ingress_single(now, &mut self.device, &mut self.sockets)
            != PollIngressSingleResult::None
        {}
    }

    /// The answer for socket `id`, if it's ours; otherwise it's given back.
    pub fn opened(&mut self, id: u64, socket: io::Result<OwnedFd>) -> Option<io::Result<OwnedFd>> {
        let Some(c) = self
            .connections
            .iter_mut()
            .find(|c| matches!(c.upstream, Upstream::Asked(asked) if asked == id))
        else {
            return Some(socket);
        };
        match socket {
            Ok(fd) => c.upstream = Upstream::Open(tcp_stream(fd)),
            Err(e) => {
                report(c.to, &e);
                fail(c, &mut self.sockets, &mut self.resets);
            }
        }
        None
    }

    /// Asking for socket `id` failed.
    pub fn failed(&mut self, id: u64) {
        // (the caller said why)
        if let Some(c) = self
            .connections
            .iter_mut()
            .find(|c| matches!(c.upstream, Upstream::Asked(asked) if asked == id))
        {
            fail(c, &mut self.sockets, &mut self.resets);
        }
    }

    /// Pass data on both ways, end what has ended, and put what smoltcp
    /// sends into `output`.
    pub fn poll(&mut self, now: Instant, output: &mut impl Extend<Vec<u8>>) {
        let smol_now = smoltcp::time::Instant::now();
        self.iface
            .poll(smol_now, &mut self.device, &mut self.sockets);
        for c in &mut self.connections {
            pump(c, &mut self.sockets, &mut self.resets, now);
        }
        self.iface
            .poll(smol_now, &mut self.device, &mut self.sockets);
        // smoltcp has sent the resets and FINs: closed sockets go (and our
        // connections with them), as do refused connections
        let sockets = &mut self.sockets;
        self.connections.retain(|c| {
            let done = match c.handle {
                Some(handle) => matches!(
                    sockets.get::<tcp::Socket>(handle).state(),
                    State::Closed | State::TimeWait
                ),
                None => c.refused,
            };
            if done && let Some(handle) = c.handle {
                sockets.remove(handle);
            }
            !done
        });
        output.extend(self.resets.drain(..));
        output.extend(self.device.output.drain(..));
    }

    /// How many connections there are.
    #[cfg(test)]
    pub fn connections(&self) -> usize {
        self.connections.len()
    }

    pub fn is_empty(&self) -> bool {
        self.connections.is_empty()
    }

    /// When smoltcp wants to be polled next.
    pub fn delay(&mut self) -> Option<Duration> {
        self.iface
            .poll_delay(smoltcp::time::Instant::now(), &self.sockets)
            .map(Duration::from)
    }

    /// Our connections to wait for.
    pub fn entries<'a>(&'a self, entries: &mut Vec<crate::sys::stream::PollEntry<'a>>) {
        for c in &self.connections {
            let Some(stream) = c.upstream.socket() else {
                continue;
            };
            let read = c.connected && !c.upstream_eof && c.from_upstream.len() < CHUNK;
            let write = !c.connected || !c.to_upstream.is_empty();
            entries.push(crate::sys::stream::entry(stream, read, write));
        }
    }

    /// What `entries` turned out ready for (readable, writable), in their
    /// order.
    pub fn ready(&mut self, ready: &[(bool, bool)], now: Instant) {
        let mut started = Vec::new();
        let open = self
            .connections
            .iter_mut()
            .enumerate()
            .filter(|(_, c)| c.upstream.socket().is_some());
        for ((i, c), &(readable, writable)) in open.zip(ready) {
            if writable && !c.connected {
                let Upstream::Open(stream) = &c.upstream else {
                    continue;
                };
                match stream.take_error() {
                    Ok(None) => {
                        c.connected = true;
                        c.since = now;
                        started.push(i);
                    }
                    Ok(Some(e)) | Err(e) => {
                        report(c.to, &e);
                        fail(c, &mut self.sockets, &mut self.resets);
                    }
                }
                continue;
            }
            let (Some(handle), Upstream::Open(stream)) = (c.handle, &mut c.upstream) else {
                continue;
            };
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            if readable && read(&mut c.from_upstream, &mut c.upstream_eof, stream).is_err() {
                socket.abort();
                continue;
            }
            if writable && flush(&mut c.to_upstream, stream).is_err() {
                socket.abort();
            }
        }
        for i in started {
            self.start(i);
        }
    }

    /// Our connection `i` is up: hand smoltcp the peer's SYN, with a
    /// socket listening for it.
    fn start(&mut self, i: usize) {
        let c = &mut self.connections[i];
        let Some((packet, syn)) = c.syn.take() else {
            return;
        };
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; BUFFER]),
            tcp::SocketBuffer::new(vec![0; BUFFER]),
        );
        socket.set_keep_alive(Some(KEEPALIVE.into()));
        socket.set_timeout(Some(TIMEOUT.into()));
        let endpoint = IpListenEndpoint {
            addr: Some(syn.to.ip().into()),
            port: syn.to.port(),
        };
        if socket.listen(endpoint).is_err() {
            c.refused = true;
            return;
        }
        let handle = self.sockets.add(socket);
        c.handle = Some(handle);
        self.ingress(packet);
        // still listening: smoltcp didn't take the SYN after all (it's
        // reset once the connection goes)
        let socket = self.sockets.get_mut::<tcp::Socket>(handle);
        if socket.is_listening() {
            socket.abort();
        }
    }
}

/// Our connection to `to` failed: worth a warning (in a while), unless the
/// host refused it, as closed ports do anywhere.
fn report(to: SocketAddr, e: &io::Error) {
    if e.kind() == io::ErrorKind::ConnectionRefused {
        log::debug!(to:% = to, error:% = e; "the gateway proxy's connection was refused");
        return;
    }
    crate::limited!(
        log::Level::Warn,
        to:% = to,
        error:% = e;
        "the gateway proxy couldn't connect"
    );
}

/// Our connection failed: refuse the peer's, or reset it if smoltcp has
/// it already.
fn fail(c: &mut Connection, sockets: &mut SocketSet, resets: &mut Vec<Vec<u8>>) {
    match (c.handle, c.syn.take()) {
        (Some(handle), _) => sockets.get_mut::<tcp::Socket>(handle).abort(),
        (None, syn) => {
            resets.extend(syn.and_then(|(_, syn)| packet::tcp_reset(&syn)));
            c.refused = true;
        }
    }
}

/// One connection's data, both ways, and its ends.
fn pump(c: &mut Connection, sockets: &mut SocketSet, resets: &mut Vec<Vec<u8>>, now: Instant) {
    if !c.connected {
        if !c.refused && now.duration_since(c.since) > CONNECTING {
            crate::limited!(
                log::Level::Warn,
                to:% = c.to;
                "the gateway proxy couldn't connect: no answer"
            );
            fail(c, sockets, resets);
        }
        return;
    }
    let (Some(handle), Upstream::Open(stream)) = (c.handle, &mut c.upstream) else {
        return;
    };
    let socket = sockets.get_mut::<tcp::Socket>(handle);
    if !socket.is_open() {
        return;
    }
    // from the peer
    while c.to_upstream.len() < CHUNK && socket.can_recv() {
        let room = CHUNK - c.to_upstream.len();
        let taken = socket.recv(|buf| {
            let n = buf.len().min(room);
            c.to_upstream.extend_from_slice(&buf[..n]);
            (n, n)
        });
        if !matches!(taken, Ok(n) if n > 0) {
            break;
        }
    }
    if flush(&mut c.to_upstream, stream).is_err() {
        socket.abort();
        return;
    }
    // the peer's end, once everything before it went
    let peer_done = matches!(
        socket.state(),
        State::CloseWait | State::LastAck | State::Closing | State::TimeWait
    );
    if peer_done && !c.shut_upstream && c.to_upstream.is_empty() && !socket.can_recv() {
        c.shut_upstream = true;
        let _ = stream.shutdown(Shutdown::Write);
    }
    // to the peer
    if !c.from_upstream.is_empty() && socket.can_send() {
        match socket.send_slice(&c.from_upstream) {
            Ok(n) => {
                c.from_upstream.drain(..n);
            }
            Err(_) => {
                socket.abort();
                return;
            }
        }
    }
    if c.upstream_eof && c.from_upstream.is_empty() && !c.closed {
        c.closed = true;
        socket.close();
    }
}

/// Read what our connection has, as far as there's room.
fn read(into: &mut Vec<u8>, eof: &mut bool, stream: &mut TcpStream) -> io::Result<()> {
    let mut buf = [0u8; 16 * 1024];
    while into.len() < CHUNK && !*eof {
        let room = (CHUNK - into.len()).min(buf.len());
        match stream.read(&mut buf[..room]) {
            Ok(0) => *eof = true,
            Ok(n) => into.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Write what we have for our connection, as far as it takes it.
fn flush(pending: &mut Vec<u8>, stream: &mut TcpStream) -> io::Result<()> {
    while !pending.is_empty() {
        match stream.write(pending) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                pending.drain(..n);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
