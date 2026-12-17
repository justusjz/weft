//! The WebSocket thread: owns every WebSocket connection, and is the input
//! queue for the datagrams that arrive through them, like a UDP socket's
//! I/O thread.
//!
//! It accepts connections as a lighthouse or relay does, usually from a
//! reverse proxy that terminated TLS: plain HTTP/1.1, upgraded to WebSocket
//! at the configured path, `404 Not Found` for anything else. And it opens
//! connections the control thread asks for, as a node does: TCP to the
//! server or an HTTP proxy (`CONNECT`), TLS for `wss://` (any certificate,
//! see `client`), and the upgrade request.
//!
//! Everything is non-blocking, and nothing waits for another thread:
//! received datagrams go to the work queue in work items (dropped if the
//! pipeline or the buffer pool is full), outputs for the connections come
//! from the sinks through `dataplane::stream`, and are framed into each
//! connection's own small buffer (dropped if it's full, as TCP doesn't
//! keep up), and closed connections are reported to the control thread
//! with `try_send`.

use std::{
    borrow::Cow,
    collections::{HashMap, VecDeque},
    io::{self, Read, Write},
    mem,
    net::{TcpListener, TcpStream},
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use arrayvec::ArrayVec;
use aws_lc_rs::rand;
use base64::Engine;
use crossbeam_channel::{Receiver, Sender, TrySendError};
use socket2::{Domain, Protocol, Socket, Type};

use super::{
    SharedWebSocketStats, WebSocketStats,
    client::{self, Answer, Target, WsUrl},
};
use crate::{
    dataplane::{
        buffer::{self, BufferPool},
        endpoint::{Direct, StreamId, StreamIds},
        pipeline::{
            ControlEvent, MAX_MESSAGES, Message, MessageMeta, Output, Pipeline, PipelineProducer,
            Work,
        },
        stream::{StreamCommand, StreamReceiver},
        tx::SendGroup,
        udp::ECN_NOT_ECT,
    },
    sys::stream::{self as sys_stream, PollEntry},
    util::{
        connector::{Connected, Connector},
        stop::Stop,
        websocket::{self, Decoder, Event, MAX_HEADER, MAX_MESSAGE, Role},
        work_queue,
    },
};

/// Most accepted connections at once; further ones are closed right away.
/// Fewer where the limit of open descriptors is lower (see
/// `max_connections`).
pub(super) const MAX_CONNECTIONS: usize = 4096;
/// Descriptors left for everything else: TUN queues, UDP and DNS sockets,
/// the local API's clients, our own connections.
const RESERVED_DESCRIPTORS: u64 = 256;
/// How long accepting pauses after it failed (e.g. out of descriptors),
/// instead of the listener waking the thread right away again.
const ACCEPT_PAUSE: Duration = Duration::from_secs(1);
/// Closed connections that wait for room in the control thread's channel,
/// beyond which only those that matter to it wait (see `report_closed`).
const MAX_UNREPORTED: usize = 2 * MAX_CONNECTIONS;

/// How many connections to accept at once with `limit` open descriptors.
pub fn max_connections(limit: u64) -> usize {
    let usable = limit.saturating_sub(RESERVED_DESCRIPTORS).max(16);
    MAX_CONNECTIONS.min(usize::try_from(usable).unwrap_or(usize::MAX))
}
/// How long a connection may take until it's open: for the upgrade
/// request (accepted connections), or for connecting, the proxy, TLS and
/// the upgrade (ours).
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a connection may stay silent (nothing received at all; nodes
/// send Pings, and Weft's own traffic, more often).
/// An accepted connection that no tunnel uses this long after it was
/// accepted is closed (see `StreamCommand::Keep`).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// Our connections send a Ping after this long without sending anything,
/// since proxies close idle connections.
const PING_INTERVAL: Duration = Duration::from_secs(20);
/// Our connections close after this long without a datagram either way:
/// nothing uses them anymore. Longer than nodes take between
/// RelayRegisters (30 s), which keep a quiet tunnel to a relay in use.
const UNUSED_TIMEOUT: Duration = Duration::from_secs(60);
/// Largest request head.
const MAX_HEAD: usize = 8 * 1024;
/// Bytes we keep for a connection that TCP hasn't taken yet (including
/// what waits for a connection to open); datagrams that don't fit are
/// dropped.
const MAX_UNSENT: usize = 64 * 1024;
/// What the kernel may keep queued but unsent, where it can be told.
const KERNEL_UNSENT: u32 = 16 * 1024;
/// Plaintext handed to TLS at a time, once it sent the last.
const TLS_CHUNK: usize = 16 * 1024;
/// Bytes read at a time, and reads per connection and round (so that one
/// busy connection doesn't hold up the others).
const READ_CHUNK: usize = 16 * 1024;
const READS_PER_ROUND: usize = 4;
/// Longest wait, so that timeouts are noticed.
const TICK: Duration = Duration::from_secs(1);

/// Where we accept connections: a listening socket, and the path of the
/// URL nodes use.
pub struct Listener {
    pub socket: TcpListener,
    pub path: String,
    /// See `max_connections`.
    pub max_connections: usize,
}

/// How an opening connection of ours gets there.
struct Setup {
    url: WsUrl,
    proxy: bool,
    key: String,
    /// Frames of datagrams sent before it opened.
    early: Vec<u8>,
}

enum State {
    /// Accepted, waiting for the upgrade request: its head so far.
    Request(Vec<u8>),
    /// Ours: TCP connecting.
    Connecting(Box<Setup>),
    /// Ours: `CONNECT` sent to the proxy, its answer so far.
    Proxy(Box<Setup>, Vec<u8>),
    /// Ours: upgrade request sent (through TLS for `wss://`), the answer so
    /// far.
    Upgrade(Box<Setup>, Vec<u8>),
    Open(Decoder),
}

struct Conn {
    socket: TcpStream,
    /// TLS, for our connections to `wss://` URLs.
    tls: Option<Box<rustls::ClientConnection>>,
    /// Ours (we mask what we send), rather than accepted.
    client: bool,
    state: State,
    /// Bytes for TCP (or TLS) to take.
    out: Vec<u8>,
    /// Close once `out` is written (after a rejection or a Close).
    closing: bool,
    /// Accepted, and a tunnel uses it (see `StreamCommand::Keep`).
    kept: bool,
    opened: Instant,
    last_received: Instant,
    last_sent: Instant,
    /// The last datagram, either way.
    last_datagram: Instant,
}

impl Conn {
    fn new(socket: TcpStream, client: bool, state: State, now: Instant) -> Conn {
        Conn {
            socket,
            tls: None,
            client,
            state,
            out: Vec::new(),
            closing: false,
            kept: false,
            opened: now,
            last_received: now,
            last_sent: now,
            last_datagram: now,
        }
    }

    fn wants_write(&self) -> bool {
        match &self.tls {
            _ if matches!(self.state, State::Connecting(_)) => true,
            // `out` waits for the handshake (see `flush_tls`): only what
            // TLS has to send counts, or a writable socket would wake the
            // thread again and again
            Some(tls) if tls.is_handshaking() => tls.wants_write(),
            Some(tls) => tls.wants_write() || !self.out.is_empty(),
            None => !self.out.is_empty(),
        }
    }

    fn done(&self) -> bool {
        self.closing && !self.wants_write()
    }
}

/// A connection asked for (see `WebSocketIo::connect`), and when.
struct Requested {
    setup: Box<Setup>,
    at: Instant,
}

/// Start a non-blocking TCP connection to `addr`.
fn connect(addr: std::net::SocketAddr) -> io::Result<TcpStream> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_nonblocking(true)?;
    match socket.connect(&addr.into()) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(e) => return Err(e),
    }
    Ok(TcpStream::from(socket))
}

/// Set up a connection's socket (ours, or one we were given).
fn prepare(socket: TcpStream) -> io::Result<TcpStream> {
    socket.set_nonblocking(true)?;
    socket.set_nodelay(true)?;
    let _ = sys_stream::limit_unsent(&socket, KERNEL_UNSENT);
    Ok(socket)
}

/// Queue `datagram` as a frame for a connection that isn't open yet.
/// Returns `false` if it doesn't fit.
fn queue_early(queue: &mut Vec<u8>, datagram: &[u8], masks: &mut MaskKeys) -> bool {
    if datagram.len() > MAX_MESSAGE || queue.len() + MAX_HEADER + datagram.len() > MAX_UNSENT {
        return false;
    }
    websocket::encode_binary(queue, datagram, Some(masks.next()));
    true
}

/// Masking keys for our frames, from the system's randomness a batch at a
/// time.
struct MaskKeys {
    keys: [u8; 1024],
    used: usize,
}

impl MaskKeys {
    fn next(&mut self) -> [u8; 4] {
        if self.used == self.keys.len() {
            rand::fill(&mut self.keys).expect("system randomness unavailable");
            self.used = 0;
        }
        let key = self.keys[self.used..self.used + 4].try_into().unwrap();
        self.used += 4;
        key
    }
}

pub struct WebSocketIo<'n, 'a> {
    listener: Option<Listener>,
    conns: HashMap<StreamId, Conn>,
    ids: &'n StreamIds,
    streams: StreamReceiver<'a>,
    tls: Arc<rustls::ClientConfig>,
    masks: MaskKeys,
    pool: &'a BufferPool,
    pipeline: &'n Pipeline<'a>,
    producer: PipelineProducer<'a>,
    work: work_queue::Sender<Work<'n, 'a>>,
    control: Sender<ControlEvent>,
    stop: &'n Stop,
    /// Received datagrams for the next work item.
    pending: ArrayVec<Message<'a>, MAX_MESSAGES>,
    /// Until when accepting pauses (see `ACCEPT_PAUSE`).
    accept_paused: Option<Instant>,
    /// Closed connections the control thread doesn't know about yet (see
    /// `report_closed`).
    unreported: VecDeque<StreamId>,
    /// Who opens our connections (see `util::connector`), and where the
    /// answers arrive if someone else does.
    connector: Connector,
    connected: Option<Receiver<Connected>>,
    /// Connections asked for and not answered yet (see `connect`).
    requested: HashMap<StreamId, Requested>,
    pub stats: WebSocketStats,
    /// Where `stats` are published, for `weft status`.
    shared_stats: Arc<SharedWebSocketStats>,
}

impl<'n, 'a> WebSocketIo<'n, 'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        listener: Option<Listener>,
        ids: &'n StreamIds,
        streams: StreamReceiver<'a>,
        pool: &'a BufferPool,
        pipeline: &'n Pipeline<'a>,
        producer: PipelineProducer<'a>,
        work: work_queue::Sender<Work<'n, 'a>>,
        control: Sender<ControlEvent>,
        stop: &'n Stop,
        connector: Connector,
        connected: Option<Receiver<Connected>>,
    ) -> io::Result<WebSocketIo<'n, 'a>> {
        if let Some(listener) = &listener {
            listener.socket.set_nonblocking(true)?;
        }
        Ok(WebSocketIo {
            listener,
            conns: HashMap::new(),
            ids,
            streams,
            tls: client::tls_config(),
            masks: MaskKeys {
                keys: [0; 1024],
                used: 1024,
            },
            pool,
            pipeline,
            producer,
            work,
            control,
            stop,
            pending: ArrayVec::new(),
            accept_paused: None,
            unreported: VecDeque::new(),
            connector,
            connected,
            requested: HashMap::new(),
            stats: WebSocketStats::default(),
            shared_stats: Arc::default(),
        })
    }

    /// The counters, as published now and then.
    pub fn shared_stats(&self) -> Arc<SharedWebSocketStats> {
        self.shared_stats.clone()
    }

    fn publish_stats(&mut self) {
        self.stats.open = self.conns.len() as u64;
        self.stats.queue_dropped = self.streams.stats.dropped.load(Ordering::Relaxed);
        self.shared_stats.publish(&self.stats);
    }

    /// Run until stopped or the work queue is closed.
    pub fn run(mut self) -> io::Result<()> {
        let mut buf = vec![0u8; READ_CHUNK];
        while !self.stop.is_stopped() {
            if !self.run_once(&mut buf)? {
                break;
            }
        }
        Ok(())
    }

    /// Handle the control thread's commands and the sinks' outputs.
    /// Returns whether there were any.
    fn take_queued(&mut self, now: Instant) -> bool {
        let mut any = false;
        while let Some(command) = self.streams.command() {
            any = true;
            match command {
                StreamCommand::Connect { id, target } => self.connect(id, target, now),
                StreamCommand::Close { id } => {
                    if self.conns.remove(&id).is_some() || self.requested.remove(&id).is_some() {
                        self.closed(id, true);
                    }
                }
                StreamCommand::Keep { id } => {
                    if let Some(conn) = self.conns.get_mut(&id) {
                        conn.kept = true;
                    }
                }
            }
        }
        while let Some(output) = self.streams.try_recv() {
            any = true;
            self.send_output(output, now);
        }
        while let Some((id, result)) = self.connected.as_ref().and_then(|c| c.try_recv().ok()) {
            any = true;
            // an answer for a connection that's gone closes its socket
            if let Some(requested) = self.requested.remove(&StreamId(id)) {
                let socket = result.and_then(prepare);
                self.connecting(StreamId(id), requested.setup, socket, requested.at);
            }
        }
        any
    }

    /// One round: handle what's queued, wait (unless more was queued
    /// meanwhile), accept and read. Returns `false` once the work queue is
    /// closed.
    fn run_once(&mut self, buf: &mut [u8]) -> io::Result<bool> {
        let now = Instant::now();
        self.report_closed();
        self.take_queued(now);
        self.maintain(now);
        self.publish_stats();

        // announce that we sleep, then look once more (see `stream`)
        self.streams.doorbell.sleep();
        if self.take_queued(now) {
            self.streams.doorbell.awake();
            return Ok(true);
        }
        let ready = self.wait()?;
        self.streams.doorbell.awake();

        let now = Instant::now();
        if ready.accept {
            self.accept(now);
        }
        for (id, readable, writable) in ready.conns {
            let Some(mut conn) = self.conns.remove(&id) else {
                continue;
            };
            let mut alive = true;
            if writable {
                alive = self.writable(&mut conn);
            }
            if alive && readable {
                alive = self.read(id, &mut conn, buf, now) && flush(&mut conn);
            }
            self.keep(id, conn, alive);
        }
        Ok(self.dispatch())
    }

    /// Put `conn` back, or close it if it failed or is done.
    fn keep(&mut self, id: StreamId, conn: Conn, alive: bool) {
        if alive && !conn.done() {
            self.conns.insert(id, conn);
        } else {
            if !matches!(conn.state, State::Open(_) | State::Request(_)) {
                self.stats.connect_failed += 1;
            }
            self.closed(id, conn.client || conn.kept);
        }
    }

    /// Wait until a socket is ready, the doorbell rings, or a tick passed.
    fn wait(&self) -> io::Result<Ready> {
        let mut entries: Vec<PollEntry> = Vec::with_capacity(self.conns.len() + 3);
        entries.push(sys_stream::entry(self.stop.event(), true, false));
        entries.push(sys_stream::entry(
            self.streams.doorbell.socket(),
            true,
            false,
        ));
        let accepting = self
            .accept_paused
            .is_none_or(|until| Instant::now() >= until);
        if let Some(listener) = self.listener.as_ref().filter(|_| accepting) {
            entries.push(sys_stream::entry(&listener.socket, true, false));
        }
        let first_conn = entries.len();
        let ids: Vec<StreamId> = self.conns.keys().copied().collect();
        for id in &ids {
            let conn = &self.conns[id];
            let read = !matches!(conn.state, State::Connecting(_));
            entries.push(sys_stream::entry(&conn.socket, read, conn.wants_write()));
        }
        sys_stream::wait(&mut entries, TICK)?;
        Ok(Ready {
            accept: first_conn > 2 && sys_stream::readable(&entries[2]),
            conns: ids
                .into_iter()
                .zip(&entries[first_conn..])
                .map(|(id, e)| (id, sys_stream::readable(e), sys_stream::writable(e)))
                .filter(|(_, r, w)| *r || *w)
                .collect(),
        })
    }

    /// Accept waiting connections.
    fn accept(&mut self, now: Instant) {
        let Some(listener) = &self.listener else {
            return;
        };
        loop {
            let socket = match listener.socket.accept() {
                Ok((socket, _)) => socket,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                // e.g. out of descriptors: the listener stays readable, so
                // pause instead of trying again at once
                Err(_) => {
                    self.accept_paused = Some(now + ACCEPT_PAUSE);
                    return;
                }
            };
            if self.conns.len() >= listener.max_connections {
                self.stats.refused += 1;
                continue;
            }
            if socket.set_nonblocking(true).is_err() || socket.set_nodelay(true).is_err() {
                continue;
            }
            // a smaller queue is only better: no reason to refuse
            let _ = sys_stream::limit_unsent(&socket, KERNEL_UNSENT);
            self.stats.accepted += 1;
            let conn = Conn::new(socket, false, State::Request(Vec::new()), now);
            self.conns.insert(self.ids.next(), conn);
        }
    }

    /// Open connection `id` to `target`: ourselves, or by asking the
    /// connector (then it opens once the answer arrives, see
    /// `take_queued`).
    fn connect(&mut self, id: StreamId, target: Target, now: Instant) {
        let setup = Box::new(Setup {
            url: target.url,
            proxy: target.proxy,
            key: client::new_key(),
            early: Vec::new(),
        });
        match &self.connector {
            Connector::Direct => {
                let socket = connect(target.addr).and_then(prepare);
                self.connecting(id, setup, socket, now);
            }
            Connector::Broker(ask) => {
                if ask(id.0, target.addr).is_err() {
                    self.stats.connect_failed += 1;
                    self.closed(id, true);
                    return;
                }
                self.requested.insert(id, Requested { setup, at: now });
            }
        }
    }

    /// Connection `id`, asked for at `at`, is under way on `socket` (or
    /// failed to start).
    fn connecting(
        &mut self,
        id: StreamId,
        setup: Box<Setup>,
        socket: io::Result<TcpStream>,
        at: Instant,
    ) {
        let Ok(socket) = socket else {
            self.stats.connect_failed += 1;
            self.closed(id, true);
            return;
        };
        self.stats.connected += 1;
        self.conns
            .insert(id, Conn::new(socket, true, State::Connecting(setup), at));
    }

    /// `conn` can take more (or finished connecting). Returns `false` if it
    /// failed.
    fn writable(&mut self, conn: &mut Conn) -> bool {
        if let State::Connecting(_) = conn.state {
            if !matches!(conn.socket.take_error(), Ok(None)) || conn.socket.peer_addr().is_err() {
                return false;
            }
            let State::Connecting(setup) =
                mem::replace(&mut conn.state, State::Request(Vec::new()))
            else {
                unreachable!()
            };
            if setup.proxy {
                conn.out
                    .extend_from_slice(client::connect_request(&setup.url).as_bytes());
                conn.state = State::Proxy(setup, Vec::new());
            } else if !self.upgrade(conn, setup) {
                return false;
            }
        }
        flush(conn)
    }

    /// Start TLS if the URL asks for it, and send the upgrade request.
    fn upgrade(&self, conn: &mut Conn, setup: Box<Setup>) -> bool {
        if setup.url.tls {
            let tls = client::server_name(&setup.url)
                .and_then(|name| rustls::ClientConnection::new(self.tls.clone(), name).ok());
            let Some(tls) = tls else {
                return false;
            };
            conn.tls = Some(Box::new(tls));
        }
        conn.out
            .extend_from_slice(client::upgrade_request(&setup.url, &setup.key).as_bytes());
        conn.state = State::Upgrade(setup, Vec::new());
        true
    }

    /// Read what arrived on `conn`. Returns `false` if it closed or failed.
    fn read(&mut self, id: StreamId, conn: &mut Conn, buf: &mut [u8], now: Instant) -> bool {
        for _ in 0..READS_PER_ROUND {
            let n = match read_plain(conn, buf) {
                Ok(0) => return false,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return true,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            };
            conn.last_received = now;
            if conn.closing {
                // after a rejection or a Close: nothing more to read
                continue;
            }
            if !self.received(id, conn, &buf[..n], now) {
                return false;
            }
        }
        true
    }

    /// Handle bytes that arrived on `conn`. Returns `false` if it must be
    /// closed right away.
    fn received(&mut self, id: StreamId, conn: &mut Conn, data: &[u8], now: Instant) -> bool {
        let rest: Cow<[u8]> = match &mut conn.state {
            State::Open(_) => Cow::Borrowed(data),
            State::Connecting(_) => return true,
            State::Request(head) => {
                head.extend_from_slice(data);
                let path = self.listener.as_ref().map_or("", |l| l.path.as_str());
                match upgrade(head, path) {
                    Upgrade::Partial => return true,
                    Upgrade::Reject => {
                        self.stats.rejected += 1;
                        conn.out.extend_from_slice(NOT_FOUND);
                        conn.closing = true;
                        return true;
                    }
                    Upgrade::Accept { len, accept } => {
                        conn.out.extend_from_slice(
                            format!(
                                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                                 Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                            )
                            .as_bytes(),
                        );
                        // frames the client sent right after its request
                        let rest = head.split_off(len);
                        conn.state = State::Open(Decoder::new(Role::Server));
                        Cow::Owned(rest)
                    }
                }
            }
            State::Proxy(_, head) => {
                head.extend_from_slice(data);
                match client::proxy_answer(head) {
                    Answer::Partial => return true,
                    // the server can't have sent anything yet
                    Answer::Ok { len } if len == head.len() => {
                        let State::Proxy(setup, _) =
                            mem::replace(&mut conn.state, State::Request(Vec::new()))
                        else {
                            unreachable!()
                        };
                        return self.upgrade(conn, setup);
                    }
                    _ => return false,
                }
            }
            State::Upgrade(setup, head) => {
                head.extend_from_slice(data);
                match client::upgrade_answer(head, &setup.key) {
                    Answer::Partial => return true,
                    Answer::Ok { len } => {
                        let rest = head.split_off(len);
                        conn.out.append(&mut setup.early);
                        conn.state = State::Open(Decoder::new(Role::Client));
                        Cow::Owned(rest)
                    }
                    Answer::Failed(_) => return false,
                }
            }
        };
        let State::Open(decoder) = &mut conn.state else {
            unreachable!()
        };
        decoder.feed(&rest);
        loop {
            match decoder.next() {
                Ok(None) => break,
                Ok(Some(Event::Message(datagram))) => {
                    self.stats.received += 1;
                    conn.last_datagram = now;
                    receive(&mut self.pending, self.pool, &mut self.stats, id, datagram);
                    if self.pending.is_full() && !self.dispatch_now() {
                        return false;
                    }
                }
                // not if the peer doesn't read what we send: Pings alone
                // would grow `out` without limit
                Ok(Some(Event::Ping(payload))) if conn.out.len() < MAX_UNSENT => {
                    let mask = conn.client.then(|| self.masks.next());
                    websocket::encode_pong(&mut conn.out, payload, mask);
                }
                Ok(Some(Event::Ping(_))) => {}
                Ok(Some(Event::Close)) => {
                    let mask = conn.client.then(|| self.masks.next());
                    websocket::encode_close(&mut conn.out, mask);
                    conn.closing = true;
                    break;
                }
                Err(_) => return false,
            }
        }
        true
    }

    /// Frame the send groups of `output` for their connections.
    fn send_output(&mut self, output: Output<'a>, now: Instant) {
        for record in output.records() {
            let group = SendGroup::parse(record);
            let Direct::Stream(id) = group.dst else {
                // sent by the sink already
                continue;
            };
            let size = usize::from(group.segment_size).max(1);
            let datagrams = group.datagrams.chunks(size);
            if let Some(requested) = self.requested.get_mut(&id) {
                // not connecting yet: queued like while connecting
                for datagram in datagrams {
                    if !queue_early(&mut requested.setup.early, datagram, &mut self.masks) {
                        self.stats.send_dropped += 1;
                        continue;
                    }
                    self.stats.sent += 1;
                }
                continue;
            }
            let Some(conn) = self.conns.get_mut(&id).filter(|c| !c.closing) else {
                self.stats.send_dropped += datagrams.len() as u64;
                continue;
            };
            let queue = match &mut conn.state {
                State::Open(_) => &mut conn.out,
                State::Connecting(setup) | State::Proxy(setup, _) | State::Upgrade(setup, _) => {
                    &mut setup.early
                }
                State::Request(_) => {
                    self.stats.send_dropped += datagrams.len() as u64;
                    continue;
                }
            };
            for datagram in datagrams {
                if datagram.len() > MAX_MESSAGE
                    || queue.len() + MAX_HEADER + datagram.len() > MAX_UNSENT
                {
                    self.stats.send_dropped += 1;
                    continue;
                }
                let mask = conn.client.then(|| self.masks.next());
                websocket::encode_binary(queue, datagram, mask);
                self.stats.sent += 1;
                conn.last_sent = now;
                conn.last_datagram = now;
            }
            if matches!(conn.state, State::Open(_)) && !flush(conn) {
                let important = conn.client || conn.kept;
                self.conns.remove(&id);
                self.closed(id, important);
            }
        }
    }

    /// Close connections that take too long to open, went silent, (ours)
    /// aren't used anymore, or (accepted ones) carry no tunnel soon; send
    /// Pings on ours.
    fn maintain(&mut self, now: Instant) {
        let mut expired = Vec::new();
        for (id, conn) in &mut self.conns {
            let open = matches!(conn.state, State::Open(_));
            let expire = if !open {
                now - conn.opened > SETUP_TIMEOUT
            } else {
                now - conn.last_received > IDLE_TIMEOUT
                    || (conn.client && now - conn.last_datagram > UNUSED_TIMEOUT)
                    || (!conn.client && !conn.kept && now - conn.opened > HANDSHAKE_TIMEOUT)
            };
            if expire {
                expired.push(*id);
            } else if open && conn.client && now - conn.last_sent > PING_INTERVAL {
                websocket::encode_ping(&mut conn.out, Some(self.masks.next()));
                conn.last_sent = now;
                if !flush(conn) {
                    expired.push(*id);
                }
            }
        }
        for id in expired {
            if let Some(conn) = self.conns.remove(&id) {
                self.keep(id, conn, false);
            }
        }
        // asked for, and never answered
        let unanswered: Vec<StreamId> = self
            .requested
            .iter()
            .filter(|(_, r)| now - r.at > SETUP_TIMEOUT)
            .map(|(&id, _)| id)
            .collect();
        for id in unanswered {
            self.requested.remove(&id);
            self.stats.connect_failed += 1;
            self.closed(id, true);
        }
    }

    /// `id` is gone (dropping it closed the socket): tell the control
    /// thread, which may have it as a path. `important`: ours, or one a
    /// tunnel used (see `report_closed`).
    fn closed(&mut self, id: StreamId, important: bool) {
        self.stats.closed += 1;
        if important || self.unreported.len() < MAX_UNREPORTED {
            self.unreported.push_back(id);
        }
        self.report_closed();
    }

    /// Tell the control thread about closed connections, as many as its
    /// channel takes: never waiting for it, but never losing one either (a
    /// connection of ours it still had would stay its path to the
    /// lighthouse or relay until a restart). The rest wait for the next
    /// round. Only while the control thread is behind do more than
    /// `MAX_UNREPORTED` wait, and then only important ones.
    fn report_closed(&mut self) {
        while let Some(&id) = self.unreported.front() {
            match self.control.try_send(ControlEvent::StreamClosed { id }) {
                Ok(()) => {
                    self.unreported.pop_front();
                }
                Err(TrySendError::Full(_)) => return,
                // shutting down
                Err(TrySendError::Disconnected(_)) => {
                    self.unreported.clear();
                    return;
                }
            }
        }
    }

    /// Queue the received datagrams as a work item. Returns `false` once
    /// the work queue is closed.
    fn dispatch(&mut self) -> bool {
        self.pending.is_empty() || self.dispatch_now()
    }

    fn dispatch_now(&mut self) -> bool {
        let messages = mem::take(&mut self.pending);
        let Some(ticket) = self.producer.reserve() else {
            // the pipeline is full: drop rather than wait
            self.stats.receive_dropped += messages.len() as u64;
            buffer::recycle(messages.into_iter().map(|m| m.buf));
            return true;
        };
        let work = Work {
            pipeline: self.pipeline,
            ticket,
            messages,
        };
        match self.work.send(work) {
            Ok(()) => true,
            Err(err) => {
                // shutting down: complete the ticket so nothing waits on it
                let work = err.into_inner();
                work.pipeline.complete(work.ticket, None);
                false
            }
        }
    }
}

/// What `wait` found ready.
struct Ready {
    accept: bool,
    /// Connections that are readable, writable, or both.
    conns: Vec<(StreamId, bool, bool)>,
}

/// Add a received datagram to the next work item.
fn receive<'a>(
    pending: &mut ArrayVec<Message<'a>, MAX_MESSAGES>,
    pool: &'a BufferPool,
    stats: &mut WebSocketStats,
    id: StreamId,
    datagram: &[u8],
) {
    let len = datagram.len();
    let Some(mut buf) = pool.get().filter(|b| len > 0 && b.capacity() >= len) else {
        stats.receive_dropped += 1;
        return;
    };
    buf.spare_mut()[..len].copy_from_slice(datagram);
    buf.set_len(len);
    pending.push(Message {
        buf,
        meta: MessageMeta::Datagrams {
            src: Direct::Stream(id),
            // at most MAX_MESSAGE
            segment_size: len as u16,
            ecn: ECN_NOT_ECT,
        },
    });
}

/// Read plaintext: from the socket, or through TLS. `Ok(0)` once the
/// connection closed.
fn read_plain(conn: &mut Conn, buf: &mut [u8]) -> io::Result<usize> {
    let Some(tls) = &mut conn.tls else {
        return conn.socket.read(buf);
    };
    loop {
        match tls.reader().read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
        if tls.read_tls(&mut conn.socket)? == 0 {
            return Ok(0);
        }
        tls.process_new_packets().map_err(io::Error::other)?;
    }
}

/// Write what TCP takes, through TLS if there is any. Returns `false` if
/// the connection failed.
fn flush(conn: &mut Conn) -> bool {
    let result = match &mut conn.tls {
        None => write_all(&mut conn.socket, &mut conn.out),
        Some(tls) => flush_tls(&mut conn.socket, tls, &mut conn.out),
    };
    match result {
        Ok(()) => true,
        Err(e) => e.kind() == io::ErrorKind::WouldBlock,
    }
}

fn write_all(socket: &mut TcpStream, out: &mut Vec<u8>) -> io::Result<()> {
    while !out.is_empty() {
        match socket.write(out) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                out.drain(..n);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Hand plaintext to TLS only once it sent what it has, so that what waits
/// stays in `out`, which is limited.
fn flush_tls(
    socket: &mut TcpStream,
    tls: &mut rustls::ClientConnection,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    loop {
        while tls.wants_write() {
            match tls.write_tls(socket) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        if out.is_empty() || tls.is_handshaking() {
            return Ok(());
        }
        let n = tls.writer().write(&out[..out.len().min(TLS_CHUNK)])?;
        if n == 0 {
            return Ok(());
        }
        out.drain(..n);
    }
}

const NOT_FOUND: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// What an upgrade request says.
#[derive(Debug, PartialEq, Eq)]
enum Upgrade {
    /// More of the head is needed.
    Partial,
    /// Not a WebSocket upgrade to our path, or malformed.
    Reject,
    /// The head is `len` bytes long; answer with `accept`.
    Accept { len: usize, accept: String },
}

/// Check an upgrade request (RFC 6455, section 4.2.1) to `path`.
fn upgrade(head: &[u8], path: &str) -> Upgrade {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut request = httparse::Request::new(&mut headers);
    let len = match request.parse(head) {
        Ok(httparse::Status::Partial) if head.len() < MAX_HEAD => return Upgrade::Partial,
        Ok(httparse::Status::Complete(len)) => len,
        _ => return Upgrade::Reject,
    };
    let header = |name: &str| {
        request
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .and_then(|h| std::str::from_utf8(h.value).ok())
            .map(str::trim)
    };
    let has_token = |name: &str, token: &str| {
        header(name).is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
    };
    let target = request.path.unwrap_or("");
    let target_path = target.split('?').next().unwrap_or("");
    let key = header("sec-websocket-key").filter(|key| {
        base64::engine::general_purpose::STANDARD
            .decode(key)
            .is_ok_and(|k| k.len() == 16)
    });
    match key {
        Some(key)
            if request.method == Some("GET")
                && target_path == path
                && has_token("upgrade", "websocket")
                && has_token("connection", "upgrade")
                && header("sec-websocket-version") == Some("13") =>
        {
            Upgrade::Accept {
                len,
                accept: websocket::accept_key(key),
            }
        }
        _ => Upgrade::Reject,
    }
}

#[cfg(test)]
#[path = "io_tests.rs"]
mod tests;
