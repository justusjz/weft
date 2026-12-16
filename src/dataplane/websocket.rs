//! The WebSocket thread: owns every WebSocket connection (see
//! docs/wire-format.md, WebSocket Paths), and is the input queue for the
//! datagrams that arrive through them, like a UDP socket's I/O thread.
//!
//! For now, it accepts connections as a lighthouse or relay does, usually
//! from a reverse proxy that terminated TLS: plain HTTP/1.1, upgraded to
//! WebSocket at the configured path, `404 Not Found` for anything else.
//!
//! Everything is non-blocking, and nothing waits for another thread:
//! received datagrams go to the work queue in work items (dropped if the
//! pipeline or the buffer pool is full), outputs for the connections come
//! from the sinks through `dataplane::stream`, and are framed into each
//! connection's own small buffer (dropped if it's full, as TCP doesn't
//! keep up), and closed connections are reported to the control thread
//! with `try_send`.

use std::{
    collections::HashMap,
    io::{self, Read, Write},
    mem,
    net::{TcpListener, TcpStream},
    time::{Duration, Instant},
};

use arrayvec::ArrayVec;
use base64::Engine;
use crossbeam_channel::Sender;

use crate::{
    dataplane::{
        buffer::{self, BufferPool},
        endpoint::{Direct, StreamId, StreamIds},
        pipeline::{
            ControlEvent, MAX_MESSAGES, Message, MessageMeta, Output, Pipeline, PipelineProducer,
            Work,
        },
        stream::StreamReceiver,
        tx::SendGroup,
        udp::ECN_NOT_ECT,
    },
    sys::stream::{self as sys_stream, PollEntry},
    util::{
        stop::Stop,
        websocket::{self, Decoder, Event, MAX_HEADER, MAX_MESSAGE, Role},
        work_queue,
    },
};

/// Most connections at once; further ones are closed right away.
const MAX_CONNECTIONS: usize = 4096;
/// How long a connection may take for its upgrade request.
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a connection may stay silent (no frame at all; nodes send
/// Pings, and Weft's own traffic, more often).
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// Largest request head.
const MAX_HEAD: usize = 8 * 1024;
/// Bytes we keep for a connection that TCP hasn't taken yet; datagrams
/// that don't fit are dropped.
const MAX_UNSENT: usize = 64 * 1024;
/// What the kernel may keep queued but unsent, where it can be told.
const KERNEL_UNSENT: u32 = 16 * 1024;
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
}

enum State {
    /// Waiting for the upgrade request: its head so far.
    Request(Vec<u8>),
    Open(Decoder),
}

struct Conn {
    socket: TcpStream,
    state: State,
    /// Bytes for TCP to take.
    out: Vec<u8>,
    /// Close once `out` is written (after a rejection or a Close).
    closing: bool,
    opened: Instant,
    last_received: Instant,
}

/// Counters, for `weft status`.
#[derive(Default, Debug, Clone, Copy)]
pub struct WebSocketStats {
    pub accepted: u64,
    /// Connections closed right away, at `MAX_CONNECTIONS`.
    pub refused: u64,
    /// Requests answered with 404.
    pub rejected: u64,
    pub closed: u64,
    pub received: u64,
    /// Received datagrams dropped: no buffer, or the pipeline was full.
    pub receive_dropped: u64,
    pub sent: u64,
    /// Datagrams for connections that are gone, upgrading, or whose
    /// buffer is full.
    pub send_dropped: u64,
}

pub struct WebSocketIo<'n, 'a> {
    listener: Option<Listener>,
    conns: HashMap<StreamId, Conn>,
    ids: &'n StreamIds,
    streams: StreamReceiver<'a>,
    pool: &'a BufferPool,
    pipeline: &'n Pipeline<'a>,
    producer: PipelineProducer<'a>,
    work: work_queue::Sender<Work<'n, 'a>>,
    control: Sender<ControlEvent>,
    stop: &'n Stop,
    /// Received datagrams for the next work item.
    pending: ArrayVec<Message<'a>, MAX_MESSAGES>,
    pub stats: WebSocketStats,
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
    ) -> io::Result<WebSocketIo<'n, 'a>> {
        if let Some(listener) = &listener {
            listener.socket.set_nonblocking(true)?;
        }
        Ok(WebSocketIo {
            listener,
            conns: HashMap::new(),
            ids,
            streams,
            pool,
            pipeline,
            producer,
            work,
            control,
            stop,
            pending: ArrayVec::new(),
            stats: WebSocketStats::default(),
        })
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

    /// One round: send what the sinks handed us, wait (unless there's more
    /// to send), accept and read. Returns `false` once the work queue is
    /// closed.
    fn run_once(&mut self, buf: &mut [u8]) -> io::Result<bool> {
        while let Some(output) = self.streams.try_recv() {
            self.send_output(output);
        }
        self.expire(Instant::now());

        // announce that we sleep, then look once more (see `stream`)
        self.streams.doorbell.sleep();
        if let Some(output) = self.streams.try_recv() {
            self.streams.doorbell.awake();
            self.send_output(output);
            return Ok(true);
        }
        let ready = self.wait()?;
        self.streams.doorbell.awake();

        if ready.accept {
            self.accept();
        }
        let now = Instant::now();
        for (id, readable, writable) in ready.conns {
            let Some(mut conn) = self.conns.remove(&id) else {
                continue;
            };
            let mut alive = true;
            if writable {
                alive = flush(&mut conn);
            }
            if alive && readable {
                alive = self.read(id, &mut conn, buf, now);
            }
            if alive && !(conn.closing && conn.out.is_empty()) {
                self.conns.insert(id, conn);
            } else {
                self.closed(id);
            }
        }
        self.dispatch()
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
        if let Some(listener) = &self.listener {
            entries.push(sys_stream::entry(&listener.socket, true, false));
        }
        let first_conn = entries.len();
        let ids: Vec<StreamId> = self.conns.keys().copied().collect();
        for id in &ids {
            let conn = &self.conns[id];
            entries.push(sys_stream::entry(&conn.socket, true, !conn.out.is_empty()));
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
    fn accept(&mut self) {
        let Some(listener) = &self.listener else {
            return;
        };
        loop {
            let socket = match listener.socket.accept() {
                Ok((socket, _)) => socket,
                // WouldBlock, or e.g. out of descriptors: try next round
                Err(_) => return,
            };
            if self.conns.len() >= MAX_CONNECTIONS {
                self.stats.refused += 1;
                continue;
            }
            if socket.set_nonblocking(true).is_err() || socket.set_nodelay(true).is_err() {
                continue;
            }
            // a smaller queue is only better: no reason to refuse
            let _ = sys_stream::limit_unsent(&socket, KERNEL_UNSENT);
            let now = Instant::now();
            self.stats.accepted += 1;
            self.conns.insert(
                self.ids.next(),
                Conn {
                    socket,
                    state: State::Request(Vec::new()),
                    out: Vec::new(),
                    closing: false,
                    opened: now,
                    last_received: now,
                },
            );
        }
    }

    /// Read what arrived on `conn`. Returns `false` if it closed or failed.
    fn read(&mut self, id: StreamId, conn: &mut Conn, buf: &mut [u8], now: Instant) -> bool {
        for _ in 0..READS_PER_ROUND {
            let n = match conn.socket.read(buf) {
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
            if !self.received(id, conn, &buf[..n]) {
                return false;
            }
        }
        true
    }

    /// Handle bytes that arrived on `conn`. Returns `false` if it must be
    /// closed right away.
    fn received(&mut self, id: StreamId, conn: &mut Conn, data: &[u8]) -> bool {
        let path = self.listener.as_ref().map_or("", |l| l.path.as_str());
        let rest = match &mut conn.state {
            State::Open(_) => data,
            State::Request(head) => {
                head.extend_from_slice(data);
                match upgrade(head, path) {
                    Upgrade::Partial => return true,
                    Upgrade::Reject => {
                        self.stats.rejected += 1;
                        conn.out.extend_from_slice(NOT_FOUND);
                        conn.closing = true;
                        return flush(conn);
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
                        let head = mem::take(head);
                        conn.state = State::Open(Decoder::new(Role::Server));
                        let State::Open(decoder) = &mut conn.state else {
                            unreachable!()
                        };
                        decoder.feed(&head[len..]);
                        &[]
                    }
                }
            }
        };
        let State::Open(decoder) = &mut conn.state else {
            unreachable!()
        };
        decoder.feed(rest);
        loop {
            match decoder.next() {
                Ok(None) => break,
                Ok(Some(Event::Message(datagram))) => {
                    self.stats.received += 1;
                    receive(&mut self.pending, self.pool, &mut self.stats, id, datagram);
                    if self.pending.is_full() && !self.dispatch_now() {
                        return false;
                    }
                }
                Ok(Some(Event::Ping(payload))) => {
                    websocket::encode_pong(&mut conn.out, payload, None)
                }
                Ok(Some(Event::Close)) => {
                    websocket::encode_close(&mut conn.out, None);
                    conn.closing = true;
                    break;
                }
                Err(_) => return false,
            }
        }
        flush(conn)
    }

    /// Frame the send groups of `output` for their connections.
    fn send_output(&mut self, output: Output<'a>) {
        for record in output.records() {
            let group = SendGroup::parse(record);
            let Direct::Stream(id) = group.dst else {
                // sent by the sink already
                continue;
            };
            let size = usize::from(group.segment_size).max(1);
            let datagrams = group.datagrams.chunks(size);
            let Some(conn) = self
                .conns
                .get_mut(&id)
                .filter(|c| matches!(c.state, State::Open(_)) && !c.closing)
            else {
                self.stats.send_dropped += datagrams.len() as u64;
                continue;
            };
            for datagram in datagrams {
                if datagram.len() > MAX_MESSAGE
                    || conn.out.len() + MAX_HEADER + datagram.len() > MAX_UNSENT
                {
                    self.stats.send_dropped += 1;
                    continue;
                }
                websocket::encode_binary(&mut conn.out, datagram, None);
                self.stats.sent += 1;
            }
            if !flush(conn) {
                self.conns.remove(&id);
                self.closed(id);
            }
        }
    }

    /// Close connections whose upgrade takes too long, or that went silent.
    fn expire(&mut self, now: Instant) {
        let expired: Vec<StreamId> = self
            .conns
            .iter()
            .filter(|(_, c)| match c.state {
                State::Request(_) => now - c.opened > UPGRADE_TIMEOUT,
                State::Open(_) => now - c.last_received > IDLE_TIMEOUT,
            })
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            self.conns.remove(&id);
            self.closed(id);
        }
    }

    /// `id` is gone (dropping it closed the socket): tell the control
    /// thread, which may have it as a path.
    fn closed(&mut self, id: StreamId) {
        self.stats.closed += 1;
        // never wait for the control thread
        let _ = self.control.try_send(ControlEvent::StreamClosed { id });
    }

    /// Queue the received datagrams as a work item. Returns `false` once
    /// the work queue is closed.
    fn dispatch(&mut self) -> io::Result<bool> {
        Ok(self.pending.is_empty() || self.dispatch_now())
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

/// Write what TCP takes. Returns `false` if the connection failed.
fn flush(conn: &mut Conn) -> bool {
    while !conn.out.is_empty() {
        match conn.socket.write(&conn.out) {
            Ok(0) => return false,
            Ok(n) => {
                conn.out.drain(..n);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return true,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    true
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
mod tests;
