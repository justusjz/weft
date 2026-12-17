//! UDP sockets, the UDP I/O thread, and the UDP sink.
//!
//! All sockets are dual-stack IPv6 sockets bound to the same port with
//! `SO_REUSEPORT`; the kernel spreads incoming traffic across them by
//! 4-tuple, so each peer consistently lands on one socket. Every socket has
//! its own I/O thread and receive pipeline. Sending can happen through any
//! of them, since they share the port.
//!
//! IPv4 peers appear as IPv4-mapped IPv6 addresses on these sockets; they
//! are converted to plain IPv4 addresses at this boundary, so the rest of
//! the data plane only sees canonical addresses.
//!
//! Every received packet comes with the local address it arrived at
//! (`IPV6_PKTINFO`, which on these sockets covers IPv4 as well), and
//! packets to a peer are sent from that address again. On a host with
//! several addresses, the kernel would otherwise choose the source by
//! route, and NATs or firewalls in front of the peer would drop replies.
//!
//! Path MTU: the kernel never fragments our datagrams, and sends them with
//! Don't Fragment, up to the interface's MTU, whatever it learned about the
//! path (`IP(V6)_PMTUDISC_PROBE`): path MTU discovery is ours (see
//! `controlplane::pmtu`). The kernel still tells us when a datagram was too
//! big, by ICMP or for the interface, through the socket's error queue,
//! which the I/O thread reads and passes on to the control thread.
//!
//! ECN: every datagram is sent as ECT(0), whatever the packet inside says,
//! so that the outer header reveals nothing about it (relays pass marks on
//! inside the tunnel, see `relay`). The ECN field of received datagrams is
//! passed on, so that congestion marks reach the packets inside (see `rx`).

use std::{
    io, mem,
    net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use arrayvec::ArrayVec;
use crossbeam_channel::Sender;

use crate::dataplane::{
    buffer::{Buffer, BufferPool},
    endpoint::{Direct, UdpEndpoint},
    pipeline::{
        ControlEvent, MAX_MESSAGES, Message, MessageMeta, Output, Pipeline, PipelineProducer, Sink,
        Work,
    },
    stream::StreamSender,
    tx::SendGroup,
};
use crate::sys::{
    udp::{self as sys_udp, QueuedError, SendError, SendMsg},
    wait::{Readiness, wait},
};
use crate::util::stop::Stop;
use crate::util::work_queue;

/// Messages received per call.
const RECV_BATCH: usize = 32;
/// Groups sent per call.
const SEND_BATCH: usize = 64;
const _: () = assert!(RECV_BATCH <= sys_udp::MAX_BATCH && SEND_BATCH <= sys_udp::MAX_BATCH);
/// Payload bytes after which a work item is dispatched.
const WORK_ITEM_BYTES: usize = 64 * 1024;
/// How long the I/O thread sleeps while the buffer pool or reorder ring is
/// exhausted. The kernel's socket buffer absorbs traffic meanwhile.
const BACKOFF: Duration = Duration::from_micros(50);

pub use crate::sys::udp::{ECN_CE, ECN_NOT_ECT};

/// Convert an IPv4 address to its IPv4-mapped IPv6 form for our sockets.
pub(crate) fn to_socket(addr: SocketAddr) -> SocketAddrV6 {
    match addr {
        SocketAddr::V4(v4) => SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0),
        SocketAddr::V6(v6) => v6,
    }
}

/// Convert an address from our sockets to its canonical form.
fn from_socket(addr: SocketAddrV6) -> SocketAddr {
    SocketAddr::new(canonical_ip(*addr.ip()), addr.port())
}

fn canonical_ip(ip: Ipv6Addr) -> IpAddr {
    match ip.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(ip),
    }
}

fn socket_ip(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

/// Whether the system can segment send groups for us (UDP GSO). Before
/// the sandbox.
pub fn gso_supported(socket: &UdpSocket) -> bool {
    sys_udp::gso_supported(socket)
}

/// Bind `count` dual-stack sockets to `addr`, sharing the port. With port
/// 0, the first socket picks a port and the others join it.
pub fn bind_sockets(addr: SocketAddr, count: usize) -> io::Result<Vec<UdpSocket>> {
    if let Some(max) = sys_udp::MAX_SOCKETS
        && count > max
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("at most {max} UDP sockets can share a port here"),
        ));
    }
    let mut addr = to_socket(addr);
    let first = sys_udp::bind(addr)?;
    let port = first.local_addr()?.port();
    addr.set_port(port);
    let mut sockets = vec![first];
    for _ in 1..count {
        sockets.push(sys_udp::bind(addr)?);
    }
    Ok(sockets)
}

/// A received message, before it's grouped into work.
struct Received<'a> {
    buf: Buffer<'a>,
    src: UdpEndpoint,
    segment_size: u16,
    ecn: u8,
}

/// The I/O thread for one UDP socket: receives messages and dispatches them
/// as work items to the work queue, in order through its pipeline. Also
/// reads the socket's error queue, and passes datagrams that were too big
/// on to the control thread.
pub struct UdpInput<'n, 'a> {
    socket: UdpSocket,
    pool: &'a BufferPool,
    pipeline: &'n Pipeline<'a>,
    producer: PipelineProducer<'a>,
    work: work_queue::Sender<Work<'n, 'a>>,
    /// ICMP errors for the control thread, in a channel of their own (see
    /// `Control::run`).
    errors: Sender<ControlEvent>,
    stop: &'n Stop,
    /// For waiting on the socket, once we first do.
    readiness: Option<Readiness>,
    /// One buffer per message of the next receive.
    bufs: [Option<Buffer<'a>>; RECV_BATCH],
    /// Messages dropped because they were truncated or malformed.
    pub dropped: u64,
    /// Errors read from the socket's error queue.
    pub socket_errors: u64,
}

/// Errors read from the error queue per call.
const ERROR_BATCH: usize = 8;
/// How much of a datagram an error's quote is kept: our data packet header
/// and then some.
const QUOTE_LEN: usize = 32;

/// What a queued error means for path MTU discovery: a datagram to `dst`
/// was too big, and the path (or our interface) takes IP packets of at most
/// `mtu` bytes. `None` for other errors.
pub fn too_big(err: &QueuedError, quote: &[u8]) -> Option<ControlEvent> {
    let too_big = err.too_big?;
    Some(ControlEvent::TooBig {
        dst: from_socket(err.dst),
        mtu: too_big.mtu,
        quote: quote[..err.quoted.min(quote.len())].to_vec(),
        local: too_big.local,
    })
}

impl<'n, 'a> UdpInput<'n, 'a> {
    pub fn new(
        socket: UdpSocket,
        pool: &'a BufferPool,
        pipeline: &'n Pipeline<'a>,
        producer: PipelineProducer<'a>,
        work: work_queue::Sender<Work<'n, 'a>>,
        errors: Sender<ControlEvent>,
        stop: &'n Stop,
    ) -> UdpInput<'n, 'a> {
        UdpInput {
            socket,
            pool,
            pipeline,
            producer,
            work,
            errors,
            stop,
            readiness: None,
            bufs: [const { None }; RECV_BATCH],
            dropped: 0,
            socket_errors: 0,
        }
    }

    /// Read the socket's error queue until it's empty, passing datagrams
    /// that were too big on to the control thread. Returns how many errors
    /// there were.
    fn drain_errors(&mut self) -> io::Result<usize> {
        let mut total = 0;
        loop {
            let mut quotes = [[0u8; QUOTE_LEN]; ERROR_BATCH];
            let errors = {
                let mut slices: ArrayVec<&mut [u8], ERROR_BATCH> =
                    quotes.iter_mut().map(|q| &mut q[..]).collect();
                sys_udp::recv_errors(&self.socket, &mut slices)
            };
            let errors = match errors {
                Ok(errors) => errors,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(total),
                Err(e) => return Err(e),
            };
            total += errors.len();
            self.socket_errors += errors.len() as u64;
            for (err, quote) in errors.iter().zip(&quotes) {
                let event = err.as_ref().and_then(|err| too_big(err, quote));
                if let Some(event) = event {
                    // never wait for the control thread
                    let _ = self.errors.try_send(event);
                }
            }
        }
    }

    /// Run until stopped or the work queue is closed.
    pub fn run(mut self) -> io::Result<()> {
        while !self.stop.is_stopped() {
            if !self.run_once()? {
                break;
            }
        }
        Ok(())
    }

    /// Receive one batch (waiting until at least one message arrives, or
    /// we're stopped) and dispatch it. Returns `false` once the work queue
    /// is closed, or when stopped while waiting for room in the pipeline.
    pub fn run_once(&mut self) -> io::Result<bool> {
        let received = self.receive()?;
        self.dispatch(received)
    }

    fn refill(&mut self) {
        loop {
            let missing = self.bufs.iter().filter(|b| b.is_none()).count();
            if missing == 0 {
                return;
            }
            let mut fresh = self.pool.get_many::<RECV_BATCH>(missing).into_iter();
            for slot in self.bufs.iter_mut().filter(|b| b.is_none()) {
                *slot = fresh.next();
            }
            if self.bufs.iter().all(Option::is_some) || self.stop.is_stopped() {
                return;
            }
            thread::sleep(BACKOFF);
        }
    }

    /// Receive a batch: nothing if we're stopped meanwhile. Without
    /// anything waiting, the receive returns right away and we wait, which
    /// also wakes up when stopped; under load, there's no waiting at all.
    fn receive(&mut self) -> io::Result<ArrayVec<Received<'a>, RECV_BATCH>> {
        self.refill();
        if self.bufs.iter().any(Option::is_none) {
            // stopped while waiting for buffers
            return Ok(ArrayVec::new());
        }
        let result = {
            let mut slices: ArrayVec<&mut [u8], RECV_BATCH> = self
                .bufs
                .iter_mut()
                .map(|b| b.as_mut().unwrap().spare_mut())
                .collect();
            sys_udp::recv_batch(&self.socket, &mut slices)
        };
        let metas = match result {
            Ok(metas) => metas,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                self.wait_readable()?;
                return Ok(ArrayVec::new());
            }
            // an error for something we sent: it's queued, too
            Err(e) if sys_udp::reports_earlier_send(&e) => {
                self.drain_errors()?;
                return Ok(ArrayVec::new());
            }
            Err(e) => return Err(e),
        };
        let mut received = ArrayVec::new();
        for (i, meta) in metas.into_iter().enumerate() {
            let mut buf = self.bufs[i].take().unwrap();
            let Some(meta) = meta else {
                self.dropped += 1;
                continue;
            };
            buf.set_len(meta.len);
            let segment_size = meta.segment_size.unwrap_or(meta.len);
            if segment_size == 0 || segment_size > u16::MAX as usize {
                self.dropped += 1;
                continue;
            }
            received.push(Received {
                buf,
                src: UdpEndpoint::new(from_socket(meta.src), meta.local.map(canonical_ip)),
                segment_size: segment_size as u16,
                ecn: meta.ecn,
            });
        }
        Ok(received)
    }

    /// Group received messages into work items and queue them.
    fn dispatch(&mut self, received: ArrayVec<Received<'a>, RECV_BATCH>) -> io::Result<bool> {
        let mut messages = ArrayVec::<Message<'a>, MAX_MESSAGES>::new();
        let mut bytes = 0;
        for r in received {
            if !messages.is_empty() && bytes + r.buf.len() > WORK_ITEM_BYTES {
                if !self.send_work(mem::take(&mut messages)) {
                    return Ok(false);
                }
                bytes = 0;
            }
            bytes += r.buf.len();
            messages.push(Message {
                buf: r.buf,
                meta: MessageMeta::Datagrams {
                    src: Direct::Udp(r.src),
                    segment_size: r.segment_size,
                    ecn: r.ecn,
                },
            });
        }
        Ok(messages.is_empty() || self.send_work(messages))
    }

    /// Wait until the socket is readable, or we're stopped. Errors that
    /// were queued meanwhile are read right away (waiting reports them
    /// until they are).
    fn wait_readable(&mut self) -> io::Result<()> {
        let readiness = match &self.readiness {
            Some(readiness) => readiness,
            None => self.readiness.insert(Readiness::new(&self.socket)?),
        };
        let woken = wait(&[(&self.socket, readiness)], self.stop.event(), None)?;
        if woken.errors {
            self.drain_errors()?;
        }
        Ok(())
    }

    fn send_work(&mut self, messages: ArrayVec<Message<'a>, MAX_MESSAGES>) -> bool {
        let ticket = loop {
            match self.producer.reserve() {
                Some(ticket) => break ticket,
                None if self.stop.is_stopped() => return false,
                None => thread::sleep(BACKOFF),
            }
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

/// Counters of the UDP sink, shared by all threads that drain into it.
#[derive(Default, Debug)]
pub struct UdpSinkStats {
    pub sent_groups: AtomicU64,
    pub errors: AtomicU64,
}

/// Sends send groups from outputs through a UDP socket, one message with
/// UDP GSO per group, in batches.
pub struct UdpSink {
    socket: UdpSocket,
    /// Whether to use GSO: if the kernel supports it (see `gso_supported`),
    /// until it rejects it once. Without, datagrams are sent individually.
    gso: AtomicBool,
    pub stats: Arc<UdpSinkStats>,
}

/// One message to send: a run of datagrams to one destination, with
/// a segment size if it contains more than one.
struct Outgoing<'a> {
    dst: UdpEndpoint,
    data: &'a [u8],
    segment_size: Option<u16>,
}

impl UdpSink {
    pub fn new(socket: UdpSocket, gso: bool) -> UdpSink {
        UdpSink {
            socket,
            gso: AtomicBool::new(gso),
            stats: Arc::default(),
        }
    }

    /// Send a single datagram.
    pub fn send_datagram(&self, data: &[u8], dst: UdpEndpoint) {
        let mut batch = ArrayVec::<Outgoing, SEND_BATCH>::new();
        batch.push(Outgoing {
            dst,
            data,
            segment_size: None,
        });
        self.send_batch(&mut batch);
    }

    #[cfg(test)]
    fn disable_gso(&self) {
        self.gso.store(false, Ordering::Relaxed);
    }

    /// Send the UDP send groups of `output`. Returns whether it also has
    /// send groups for WebSocket connections.
    fn send_output(&self, output: &Output<'_>) -> bool {
        let mut streams = false;
        let mut batch = ArrayVec::<Outgoing, SEND_BATCH>::new();
        for record in output.records() {
            let group = SendGroup::parse(record);
            let Direct::Udp(dst) = group.dst else {
                streams = true;
                continue;
            };
            let size = group.segment_size as usize;
            if (group.gso && self.gso.load(Ordering::Relaxed)) || group.datagrams.len() <= size {
                if batch.is_full() {
                    self.send_batch(&mut batch);
                }
                batch.push(Outgoing {
                    dst,
                    data: group.datagrams,
                    segment_size: (group.datagrams.len() > size).then_some(group.segment_size),
                });
            } else {
                for datagram in group.datagrams.chunks(size) {
                    if batch.is_full() {
                        self.send_batch(&mut batch);
                    }
                    batch.push(Outgoing {
                        dst,
                        data: datagram,
                        segment_size: None,
                    });
                }
            }
        }
        if !batch.is_empty() {
            self.send_batch(&mut batch);
        }
        streams
    }

    /// Send a batch. Returns whether a message was too big for the
    /// interface (the error queue has the details, where there is one).
    fn send_batch(&self, batch: &mut ArrayVec<Outgoing, SEND_BATCH>) -> bool {
        let msgs: ArrayVec<SendMsg, SEND_BATCH> = batch
            .iter()
            .map(|out| SendMsg {
                dst: to_socket(out.dst.remote),
                data: out.data,
                segment_size: out.segment_size,
                local: out.dst.local.map(socket_ip),
            })
            .collect();
        let count = batch.len();
        let mut too_big = false;
        let mut i = 0;
        while i < count {
            let err = match sys_udp::send_batch(&self.socket, &msgs[i..]) {
                Ok(n) => {
                    self.stats
                        .sent_groups
                        .fetch_add(n as u64, Ordering::Relaxed);
                    i += n;
                    continue;
                }
                Err(err) => err,
            };
            match sys_udp::send_error(&err) {
                // too big for the interface (path MTU discovery hears of
                // it through the error queue): drop it
                SendError::TooBig => {
                    too_big = true;
                    self.stats.errors.fetch_add(1, Ordering::Relaxed);
                }
                // our address went away or can't be used for this peer
                // (the error depends on the route: EINVAL, EADDRNOTAVAIL,
                // ENETUNREACH, ...): let the system choose instead
                _ if batch[i].dst.local.is_some() => {
                    let out = &batch[i];
                    let mut retry = ArrayVec::<Outgoing, SEND_BATCH>::new();
                    retry.push(Outgoing {
                        dst: out.dst.remote.into(),
                        data: out.data,
                        segment_size: out.segment_size,
                    });
                    too_big |= self.send_batch(&mut retry);
                }
                // the system or NIC can't do GSO here, or the segments are
                // larger than the interface's MTU: send them one by one,
                // and if they don't turn out too big, without GSO for good
                SendError::Segmentation if batch[i].segment_size.is_some() => {
                    let out = &batch[i];
                    let mut single_too_big = false;
                    let size = out.segment_size.unwrap() as usize;
                    let mut single = ArrayVec::<Outgoing, SEND_BATCH>::new();
                    for datagram in out.data.chunks(size) {
                        if single.is_full() {
                            single_too_big |= self.send_batch(&mut single);
                        }
                        single.push(Outgoing {
                            dst: out.dst,
                            data: datagram,
                            segment_size: None,
                        });
                    }
                    if !single.is_empty() {
                        single_too_big |= self.send_batch(&mut single);
                    }
                    if !single_too_big {
                        self.gso.store(false, Ordering::Relaxed);
                    }
                    too_big |= single_too_big;
                }
                // anything else (e.g. unreachable, ENOBUFS): drop this message
                _ => {
                    self.stats.errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            i += 1;
        }
        batch.clear();
        too_big
    }
}

impl<'a> Sink<'a> for UdpSink {
    /// Sends what goes to UDP addresses, and hands outputs with send groups
    /// for WebSocket connections on to their thread (dropped if there's
    /// none: no connections, so no endpoints for them either).
    fn write(
        &self,
        outputs: &mut dyn Iterator<Item = Output<'a>>,
        mut streams: Option<&mut StreamSender<'a>>,
    ) {
        for output in outputs {
            if self.send_output(&output)
                && let Some(streams) = streams.as_deref_mut()
            {
                streams.send(output);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::{
        buffer::{OUTPUT_BUF_SIZE, RECV_BUF_SIZE},
        tx::{SEND_HEADER_LEN, SendGroup},
    };
    use crate::sys::udp::ECN_ECT0;
    use crate::util::work_queue::{Receiver, bounded};

    #[test]
    fn address_conversion() {
        let v4: SocketAddr = "10.0.0.1:4242".parse().unwrap();
        let mapped = to_socket(v4);
        assert_eq!(mapped.ip().to_string(), "::ffff:10.0.0.1");
        assert_eq!(from_socket(mapped), v4);
        let v6: SocketAddr = "[2001:db8::1]:4242".parse().unwrap();
        assert_eq!(from_socket(to_socket(v6)), v6);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn reuseport_sockets_share_a_port() {
        let sockets = bind_sockets("[::1]:0".parse().unwrap(), 3).unwrap();
        let ports: Vec<u16> = sockets
            .iter()
            .map(|s| s.local_addr().unwrap().port())
            .collect();
        assert!(ports[0] != 0 && ports.iter().all(|&p| p == ports[0]));
    }

    struct Loopback {
        input: UdpInput<'static, 'static>,
        sink: UdpSink,
        work: Receiver<Work<'static, 'static>>,
        dst: SocketAddr,
        output_pool: &'static BufferPool,
        stop: &'static Stop,
    }

    /// A sink socket sending to an input socket over loopback (IPv6 or IPv4).
    fn loopback(ip: &str) -> Loopback {
        let receiver = bind_sockets(format!("{ip}:0").parse().unwrap(), 1)
            .unwrap()
            .remove(0);
        let port = receiver.local_addr().unwrap().port();
        // like a node: bound to all addresses
        let sender = bind_sockets("[::]:0".parse().unwrap(), 1)
            .unwrap()
            .remove(0);
        struct Discard;
        impl<'a> Sink<'a> for Discard {
            fn write(
                &self,
                outputs: &mut dyn Iterator<Item = Output<'a>>,
                _streams: Option<&mut crate::dataplane::stream::StreamSender<'a>>,
            ) {
                outputs.for_each(drop);
            }
        }
        let (pipeline, producer) = Pipeline::leaked(16, Box::new(Discard), None);
        let (mut txs, rx) = bounded(16, 1, 1);
        let tx = txs.pop().unwrap();
        let stop = Box::leak(Box::new(Stop::new().unwrap()));
        Loopback {
            input: UdpInput::new(
                receiver,
                BufferPool::leaked(64, RECV_BUF_SIZE),
                pipeline,
                producer,
                tx,
                crossbeam_channel::bounded(16).0,
                stop,
            ),
            sink: UdpSink::new(sender, true),
            work: rx,
            dst: format!("{ip}:{port}").parse().unwrap(),
            output_pool: BufferPool::leaked(4, OUTPUT_BUF_SIZE),
            stop,
        }
    }

    /// Elsewhere, sockets that share a port don't share its peers.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    #[test]
    fn one_socket_per_port() {
        assert!(bind_sockets("[::1]:0".parse().unwrap(), 2).is_err());
        assert_eq!(
            bind_sockets("[::1]:0".parse().unwrap(), 1).unwrap().len(),
            1
        );
    }

    /// Any kernel this runs on in tests has it (Linux 4.18+).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn detects_gso() {
        let socket = bind_sockets("[::1]:0".parse().unwrap(), 1)
            .unwrap()
            .remove(0);
        assert!(gso_supported(&socket));
    }

    /// An idle input waits in `poll`, which stopping ends.
    #[test]
    fn stopping_ends_an_idle_input() {
        let lb = loopback("[::1]");
        let (input, stop) = (lb.input, lb.stop);
        std::thread::scope(|s| {
            let running = s.spawn(move || input.run());
            std::thread::sleep(Duration::from_millis(50));
            stop.stop();
            running.join().unwrap().unwrap();
        });
    }

    /// Build an output with one send group of `datagrams`, which must all
    /// have the same length except possibly the last.
    fn output(
        pool: &'static BufferPool,
        dst: UdpEndpoint,
        datagrams: &[Vec<u8>],
    ) -> Output<'static> {
        let mut out = Output::new(pool).unwrap();
        let total: usize = datagrams.iter().map(Vec::len).sum();
        let record = out.push(SEND_HEADER_LEN + total).unwrap();
        crate::dataplane::tx::write_send_header(
            &mut record[..SEND_HEADER_LEN],
            dst.into(),
            datagrams[0].len(),
        );
        record[SEND_HEADER_LEN..].copy_from_slice(&datagrams.concat());
        out
    }

    /// Receive until `expected` datagrams arrived, splitting GRO messages.
    fn receive_datagrams(lb: &mut Loopback, expected: usize) -> Vec<(UdpEndpoint, Vec<u8>)> {
        receive_with_ecn(lb, expected)
            .into_iter()
            .map(|(src, ecn, d)| {
                // we always send ECT(0)
                assert_eq!(ecn, ECN_ECT0);
                (src, d)
            })
            .collect()
    }

    /// Like `receive_datagrams`, with each datagram's ECN field.
    /// Stop the input after 10 s, so that a test waiting for datagrams
    /// that never come fails instead of hanging (see `check_arrival`).
    fn watchdog(stop: &'static Stop) {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(10));
            stop.stop();
        });
    }

    /// Fail if the watchdog has stopped the input.
    fn check_arrival(lb: &Loopback, got: usize, expected: usize) {
        assert!(
            !lb.stop.is_stopped(),
            "only {got} of {expected} datagrams arrived within 10 s ({} sends failed)",
            lb.sink.stats.errors.load(Ordering::Relaxed)
        );
    }

    fn receive_with_ecn(lb: &mut Loopback, expected: usize) -> Vec<(UdpEndpoint, u8, Vec<u8>)> {
        let mut got = Vec::new();
        watchdog(lb.stop);
        while got.len() < expected {
            assert!(lb.input.run_once().unwrap());
            check_arrival(lb, got.len(), expected);
            while let Some(work) = lb.work.try_recv() {
                for m in work.messages.iter() {
                    let MessageMeta::Datagrams {
                        src,
                        segment_size,
                        ecn,
                    } = m.meta
                    else {
                        panic!()
                    };
                    for d in m.buf.chunks(segment_size as usize) {
                        let Direct::Udp(src) = src else { panic!() };
                        got.push((src, ecn, d.to_vec()));
                    }
                }
                work.pipeline.complete(work.ticket, None);
            }
        }
        got
    }

    fn datagrams(count: usize, size: usize, last: usize) -> Vec<Vec<u8>> {
        let mut d: Vec<Vec<u8>> = (0..count - 1).map(|i| vec![i as u8; size]).collect();
        d.push(vec![0xee; last]);
        d
    }

    fn check_roundtrip(ip: &str, gso: bool) {
        check_roundtrip_from(ip, gso, None, None);
    }

    /// Send from `local` (if any), and check that the packets arrive from
    /// `expected_src` (if any).
    fn check_roundtrip_from(
        ip: &str,
        gso: bool,
        local: Option<IpAddr>,
        expected_src: Option<IpAddr>,
    ) {
        let mut lb = loopback(ip);
        if !gso {
            lb.sink.disable_gso();
        }
        let sent = datagrams(20, 1200, 300);
        let out = output(lb.output_pool, UdpEndpoint::new(lb.dst, local), &sent);
        lb.sink.write(&mut std::iter::once(out), None);
        let got = receive_datagrams(&mut lb, sent.len());
        let sender = lb.sink.socket.local_addr().unwrap().port();
        for (src, _) in &got {
            assert_eq!(src.remote.port(), sender);
            assert_eq!(
                src.remote.is_ipv4(),
                ip.starts_with(|c: char| c.is_ascii_digit())
            );
            // the local address the packet arrived at
            assert_eq!(src.local, Some(lb.dst.ip()));
            if let Some(expected) = expected_src {
                assert_eq!(src.remote.ip(), expected);
            }
        }
        let got: Vec<Vec<u8>> = got.into_iter().map(|(_, d)| d).collect();
        assert_eq!(got, sent);
        assert_eq!(lb.sink.stats.errors.load(Ordering::Relaxed), 0);
        // with GSO (where the system has it), the whole group went out as a
        // single message
        let expected_messages = if gso && gso_supported(&lb.sink.socket) {
            1
        } else {
            sent.len() as u64
        };
        assert_eq!(
            lb.sink.stats.sent_groups.load(Ordering::Relaxed),
            expected_messages
        );
    }

    /// Send groups for WebSocket connections go to their thread with the
    /// whole output, the UDP groups out of the socket; without a way to
    /// the connections, they're dropped.
    #[test]
    fn stream_groups_go_to_the_stream_thread() {
        use crate::dataplane::{endpoint::StreamId, stream};
        let mut lb = loopback("[::1]");
        let sent = datagrams(2, 100, 100);
        let (pool, dst) = (lb.output_pool, lb.dst);
        let mixed = || {
            let mut out = output(pool, UdpEndpoint::new(dst, None), &sent);
            let record = out.push(SEND_HEADER_LEN + 5).unwrap();
            crate::dataplane::tx::write_send_header(
                &mut record[..SEND_HEADER_LEN],
                Direct::Stream(StreamId(7)),
                5,
            );
            record[SEND_HEADER_LEN..].copy_from_slice(b"hello");
            out
        };
        let (mut senders, _, mut receiver) = stream::channel(1).unwrap();
        lb.sink
            .write(&mut std::iter::once(mixed()), Some(&mut senders[0]));
        assert_eq!(receive_datagrams(&mut lb, sent.len()).len(), 2);
        let out = receiver.try_recv().expect("handed on");
        let groups: Vec<_> = out.records().map(SendGroup::parse).collect();
        assert_eq!(groups[1].dst, Direct::Stream(StreamId(7)));
        assert_eq!(groups[1].datagrams, b"hello");
        assert_eq!(groups[1].segment_size, 5);

        // nowhere to go
        lb.sink.write(&mut std::iter::once(mixed()), None);
        assert_eq!(receive_datagrams(&mut lb, sent.len()).len(), 2);
        assert!(receiver.try_recv().is_none());
    }

    #[test]
    fn gso_roundtrip_ipv6() {
        check_roundtrip("[::1]", true);
    }

    #[test]
    fn gso_roundtrip_ipv4_mapped() {
        check_roundtrip("127.0.0.1", true);
    }

    #[test]
    fn roundtrip_without_gso() {
        check_roundtrip("[::1]", false);
    }

    #[test]
    fn sends_from_the_given_local_address() {
        // all of 127.0.0.0/8 is local: send from a different address than
        // the kernel would choose
        // (only on Linux: Windows only sends from addresses assigned to the
        // interface, which on loopback is 127.0.0.1 alone)
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let alias: IpAddr = "127.0.0.2".parse().unwrap();
            check_roundtrip_from("127.0.0.1", true, Some(alias), Some(alias));
            check_roundtrip_from("127.0.0.1", false, Some(alias), Some(alias));
        }
        let v6: IpAddr = "::1".parse().unwrap();
        check_roundtrip_from("[::1]", true, Some(v6), Some(v6));
    }

    #[test]
    fn sends_ect0() {
        for ip in ["127.0.0.1", "[::1]"] {
            let mut lb = loopback(ip);
            let out = output(lb.output_pool, lb.dst.into(), &datagrams(3, 500, 100));
            lb.sink.write(&mut [out].into_iter(), None);
            let ecns: Vec<u8> = receive_with_ecn(&mut lb, 3)
                .into_iter()
                .map(|(_, ecn, _)| ecn)
                .collect();
            assert_eq!(ecns, [ECN_ECT0; 3], "{ip}");
        }
    }

    #[test]
    fn falls_back_if_the_local_address_is_gone() {
        // not one of our addresses: the kernel chooses instead
        let gone: IpAddr = "192.0.2.1".parse().unwrap();
        check_roundtrip_from(
            "127.0.0.1",
            true,
            Some(gone),
            Some("127.0.0.1".parse().unwrap()),
        );
        let gone: IpAddr = "2001:db8::1".parse().unwrap();
        check_roundtrip_from("[::1]", true, Some(gone), Some("::1".parse().unwrap()));
    }

    #[test]
    fn work_items_respect_size_limit() {
        let mut lb = loopback("[::1]");
        lb.sink.disable_gso();
        // 20 single datagrams of 8000 bytes: at most 8 per work item
        let sent: Vec<Vec<u8>> = (0..20).map(|i| vec![i as u8; 8000]).collect();
        for d in &sent {
            let out = output(lb.output_pool, lb.dst.into(), std::slice::from_ref(d));
            lb.sink.write(&mut std::iter::once(out), None);
        }
        let mut total = 0;
        watchdog(lb.stop);
        while total < sent.len() {
            assert!(lb.input.run_once().unwrap());
            check_arrival(&lb, total, sent.len());
            while let Some(work) = lb.work.try_recv() {
                let bytes: usize = work.messages.iter().map(|m| m.buf.len()).sum();
                assert!(work.messages.len() == 1 || bytes <= WORK_ITEM_BYTES);
                total += work.messages.len();
                work.pipeline.complete(work.ticket, None);
            }
        }
    }
}
