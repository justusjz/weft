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
//! ECN: every datagram is sent as ECT(0), whatever the packet inside says,
//! so that the outer header reveals nothing about it (relays may ask for CE
//! per send group). The ECN field of received datagrams is passed on, so
//! that congestion marks reach the packets inside (see `rx`).

use std::{
    io,
    mem::{self, MaybeUninit},
    net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket},
    os::fd::{AsRawFd, RawFd},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    thread,
    time::Duration,
};

use arrayvec::ArrayVec;
use crossbeam_channel::Sender;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::dataplane::{
    buffer::{Buffer, BufferPool},
    endpoint::UdpEndpoint,
    pipeline::{
        MAX_MESSAGES, Message, MessageMeta, Output, Pipeline, PipelineProducer, Sink, Work,
    },
    tx::SendGroup,
};

/// Messages received per `recvmmsg` call.
const RECV_BATCH: usize = 32;
/// Groups sent per `sendmmsg` call.
const SEND_BATCH: usize = 64;
/// Payload bytes after which a work item is dispatched.
const WORK_ITEM_BYTES: usize = 64 * 1024;
/// How long the I/O thread sleeps while the buffer pool or reorder ring is
/// exhausted. The kernel's socket buffer absorbs traffic meanwhile.
const BACKOFF: Duration = Duration::from_micros(50);
const SOCKET_BUFFER_SIZE: usize = 8 << 20;

/// ECN codepoints (the two low bits of the traffic class / TOS byte).
pub const ECN_NOT_ECT: u8 = 0;
pub const ECN_ECT0: u8 = 2;
pub const ECN_CE: u8 = 3;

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

fn setsockopt_int(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: valid fd and a pointer to a c_int of the given size
    let r = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&raw const value).cast(),
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Set a socket buffer size, bypassing the `rmem_max`/`wmem_max` limits if
/// we have `CAP_NET_ADMIN`.
fn set_buffer_size(fd: RawFd, force: libc::c_int, normal: libc::c_int) -> io::Result<()> {
    let size = SOCKET_BUFFER_SIZE as libc::c_int;
    setsockopt_int(fd, libc::SOL_SOCKET, force, size)
        .or_else(|_| setsockopt_int(fd, libc::SOL_SOCKET, normal, size))
}

fn bind_one(addr: SocketAddrV6) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(false)?;
    socket.set_reuse_port(true)?;
    let fd = socket.as_raw_fd();
    set_buffer_size(fd, libc::SO_RCVBUFFORCE, libc::SO_RCVBUF)?;
    set_buffer_size(fd, libc::SO_SNDBUFFORCE, libc::SO_SNDBUF)?;
    setsockopt_int(fd, libc::SOL_UDP, libc::UDP_GRO, 1)?;
    setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)?;
    // send as ECT(0) by default, and receive the ECN field, for IPv6 and
    // for IPv4 (as IPv4-mapped addresses on this socket)
    setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_TCLASS, ECN_ECT0.into())?;
    setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_TOS, ECN_ECT0.into())?;
    setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS, 1)?;
    setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_RECVTOS, 1)?;
    socket.bind(&SockAddr::from(addr))?;
    Ok(socket.into())
}

/// Bind `count` dual-stack sockets to `addr` with `SO_REUSEPORT`. With port
/// 0, the first socket picks a port and the others join it.
pub fn bind_sockets(addr: SocketAddr, count: usize) -> io::Result<Vec<UdpSocket>> {
    let mut addr = to_socket(addr);
    let first = bind_one(addr)?;
    let port = first.local_addr()?.port();
    addr.set_port(port);
    let mut sockets = vec![first];
    for _ in 1..count {
        sockets.push(bind_one(addr)?);
    }
    Ok(sockets)
}

/// Receive state for one `recvmmsg` call: a buffer, an address and a
/// control message area per slot.
struct RecvBatch {
    bufs: [Option<Buffer>; RECV_BATCH],
    names: [MaybeUninit<libc::sockaddr_in6>; RECV_BATCH],
    // u64 for alignment of the cmsghdr; room for UDP_GRO, IPV6_PKTINFO and
    // the traffic class
    controls: [[u64; 16]; RECV_BATCH],
}

/// A received message, before it's grouped into work.
struct Received {
    buf: Buffer,
    src: UdpEndpoint,
    segment_size: u16,
    ecn: u8,
}

/// The I/O thread for one UDP socket: receives messages and dispatches them
/// as work items to the work queue, in order through its pipeline.
pub struct UdpInput {
    socket: UdpSocket,
    pool: &'static BufferPool,
    pipeline: &'static Pipeline,
    producer: PipelineProducer,
    work: Sender<Work>,
    batch: RecvBatch,
    /// Messages dropped because they were truncated or malformed.
    pub dropped: u64,
}

impl UdpInput {
    pub fn new(
        socket: UdpSocket,
        pool: &'static BufferPool,
        pipeline: &'static Pipeline,
        producer: PipelineProducer,
        work: Sender<Work>,
    ) -> UdpInput {
        UdpInput {
            socket,
            pool,
            pipeline,
            producer,
            work,
            batch: RecvBatch {
                bufs: [const { None }; RECV_BATCH],
                names: [MaybeUninit::uninit(); RECV_BATCH],
                controls: [[0; 16]; RECV_BATCH],
            },
            dropped: 0,
        }
    }

    /// Run until the work queue is closed.
    pub fn run(mut self) -> io::Result<()> {
        loop {
            if !self.run_once()? {
                return Ok(());
            }
        }
    }

    /// Receive one batch (blocking until at least one message arrives) and
    /// dispatch it. Returns `false` once the work queue is closed.
    pub fn run_once(&mut self) -> io::Result<bool> {
        let received = self.receive()?;
        self.dispatch(received)
    }

    fn refill(&mut self) {
        for slot in self.batch.bufs.iter_mut() {
            while slot.is_none() {
                *slot = self.pool.get();
                if slot.is_none() {
                    thread::sleep(BACKOFF);
                }
            }
        }
    }

    fn receive(&mut self) -> io::Result<ArrayVec<Received, RECV_BATCH>> {
        self.refill();
        // SAFETY: all-zero is a valid value for these C structs
        let mut iovs: [libc::iovec; RECV_BATCH] = unsafe { mem::zeroed() };
        let mut msgs: [libc::mmsghdr; RECV_BATCH] = unsafe { mem::zeroed() };
        for i in 0..RECV_BATCH {
            let buf = self.batch.bufs[i].as_mut().unwrap().spare_mut();
            iovs[i] = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            };
            let hdr = &mut msgs[i].msg_hdr;
            hdr.msg_name = self.batch.names[i].as_mut_ptr().cast();
            hdr.msg_namelen = mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
            hdr.msg_iov = &raw mut iovs[i];
            hdr.msg_iovlen = 1;
            hdr.msg_control = self.batch.controls[i].as_mut_ptr().cast();
            hdr.msg_controllen = mem::size_of_val(&self.batch.controls[i]) as _;
        }
        let n = loop {
            // SAFETY: every msghdr points to live buffers of the given sizes
            let n = unsafe {
                libc::recvmmsg(
                    self.socket.as_raw_fd(),
                    msgs.as_mut_ptr(),
                    RECV_BATCH as libc::c_uint,
                    libc::MSG_WAITFORONE as _,
                    std::ptr::null_mut(),
                )
            };
            if n >= 0 {
                break n as usize;
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        };
        let mut received = ArrayVec::new();
        for (i, msg) in msgs.iter().enumerate().take(n) {
            let mut buf = self.batch.bufs[i].take().unwrap();
            let hdr = &msg.msg_hdr;
            let len = msg.msg_len as usize;
            if hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
                || hdr.msg_namelen as usize != mem::size_of::<libc::sockaddr_in6>()
            {
                self.dropped += 1;
                continue;
            }
            // SAFETY: the kernel filled in a sockaddr_in6 of the right length
            let name = unsafe { self.batch.names[i].assume_init_ref() };
            let src = SocketAddrV6::new(
                Ipv6Addr::from_octets(name.sin6_addr.s6_addr),
                u16::from_be(name.sin6_port),
                0,
                name.sin6_scope_id,
            );
            buf.set_len(len);
            // SAFETY: the control buffer was filled by the kernel
            let (segment_size, local, ecn) = unsafe { parse_control(hdr) };
            let segment_size = segment_size.unwrap_or(len);
            if segment_size == 0 || segment_size > u16::MAX as usize {
                self.dropped += 1;
                continue;
            }
            received.push(Received {
                buf,
                src: UdpEndpoint::new(from_socket(src), local),
                segment_size: segment_size as u16,
                ecn,
            });
        }
        Ok(received)
    }

    /// Group received messages into work items and queue them.
    fn dispatch(&mut self, received: ArrayVec<Received, RECV_BATCH>) -> io::Result<bool> {
        let mut messages = ArrayVec::<Message, MAX_MESSAGES>::new();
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
                meta: MessageMeta::Udp {
                    src: r.src,
                    segment_size: r.segment_size,
                    ecn: r.ecn,
                },
            });
        }
        if !messages.is_empty() && !self.send_work(messages) {
            return Ok(false);
        }
        Ok(true)
    }

    fn send_work(&mut self, messages: ArrayVec<Message, MAX_MESSAGES>) -> bool {
        let ticket = loop {
            match self.producer.reserve() {
                Some(ticket) => break ticket,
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

/// Read the `UDP_GRO` segment size, the `IPV6_PKTINFO` local address and
/// the ECN field from the control messages. The kernel only coalesces
/// datagrams with the same ECN field, so one per message is enough.
///
/// # Safety
/// `hdr` must be a msghdr filled in by `recvmsg`/`recvmmsg`.
unsafe fn parse_control(hdr: &libc::msghdr) -> (Option<usize>, Option<IpAddr>, u8) {
    let mut segment_size = None;
    let mut local = None;
    let mut ecn = ECN_NOT_ECT;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(hdr);
        while !cmsg.is_null() {
            match ((*cmsg).cmsg_level, (*cmsg).cmsg_type) {
                (libc::SOL_UDP, libc::UDP_GRO) => {
                    let value = libc::CMSG_DATA(cmsg).cast::<libc::c_int>().read_unaligned();
                    segment_size = usize::try_from(value).ok();
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                    let info = libc::CMSG_DATA(cmsg)
                        .cast::<libc::in6_pktinfo>()
                        .read_unaligned();
                    local = Some(canonical_ip(Ipv6Addr::from_octets(info.ipi6_addr.s6_addr)));
                }
                (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => {
                    let tclass = libc::CMSG_DATA(cmsg).cast::<libc::c_int>().read_unaligned();
                    ecn = (tclass & 3) as u8;
                }
                // IPv4: a single byte
                (libc::IPPROTO_IP, libc::IP_TOS) => {
                    ecn = libc::CMSG_DATA(cmsg).read() & 3;
                }
                _ => {}
            }
            cmsg = libc::CMSG_NXTHDR(hdr, cmsg);
        }
    }
    (segment_size, local, ecn)
}

/// Counters of the UDP sink, shared by all threads that drain into it.
#[derive(Default)]
pub struct UdpSinkStats {
    pub sent_groups: AtomicU64,
    pub errors: AtomicU64,
}

/// Sends send groups from outputs through a UDP socket, one `sendmsg` with
/// UDP GSO per group, batched with `sendmmsg`.
pub struct UdpSink {
    socket: UdpSocket,
    /// Cleared if the kernel rejects GSO; from then on, datagrams are sent
    /// individually.
    gso: AtomicBool,
    pub stats: UdpSinkStats,
}

/// One message for `sendmmsg`: a run of datagrams to one destination, with
/// a segment size if it contains more than one.
struct Outgoing<'a> {
    dst: UdpEndpoint,
    data: &'a [u8],
    segment_size: Option<u16>,
    /// An ECN field other than the socket's default ECT(0).
    ecn: Option<u8>,
}

impl UdpSink {
    pub fn new(socket: UdpSocket) -> UdpSink {
        UdpSink {
            socket,
            gso: AtomicBool::new(true),
            stats: UdpSinkStats::default(),
        }
    }

    /// Send a single datagram.
    pub fn send_datagram(&self, data: &[u8], dst: UdpEndpoint) {
        let mut batch = ArrayVec::<Outgoing, SEND_BATCH>::new();
        batch.push(Outgoing {
            dst,
            data,
            segment_size: None,
            ecn: None,
        });
        self.send_batch(&mut batch);
    }

    #[cfg(test)]
    fn disable_gso(&self) {
        self.gso.store(false, Ordering::Relaxed);
    }

    fn send_output(&self, output: &Output) {
        let mut batch = ArrayVec::<Outgoing, SEND_BATCH>::new();
        for record in output.records() {
            let group = SendGroup::parse(record);
            let size = group.segment_size as usize;
            if (group.gso && self.gso.load(Ordering::Relaxed)) || group.datagrams.len() <= size {
                if batch.is_full() {
                    self.send_batch(&mut batch);
                }
                batch.push(Outgoing {
                    dst: group.dst,
                    data: group.datagrams,
                    segment_size: (group.datagrams.len() > size).then_some(group.segment_size),
                    ecn: group.ecn,
                });
            } else {
                for datagram in group.datagrams.chunks(size) {
                    if batch.is_full() {
                        self.send_batch(&mut batch);
                    }
                    batch.push(Outgoing {
                        dst: group.dst,
                        data: datagram,
                        segment_size: None,
                        ecn: group.ecn,
                    });
                }
            }
        }
        if !batch.is_empty() {
            self.send_batch(&mut batch);
        }
    }

    fn send_batch(&self, batch: &mut ArrayVec<Outgoing, SEND_BATCH>) {
        // SAFETY: all-zero is a valid value for these C structs
        let mut names: [libc::sockaddr_in6; SEND_BATCH] = unsafe { mem::zeroed() };
        let mut iovs: [libc::iovec; SEND_BATCH] = unsafe { mem::zeroed() };
        // room for UDP_SEGMENT, IPV6_PKTINFO and the traffic class
        let mut controls = [[0u64; 12]; SEND_BATCH];
        let mut msgs: [libc::mmsghdr; SEND_BATCH] = unsafe { mem::zeroed() };
        for (i, out) in batch.iter().enumerate() {
            let dst = to_socket(out.dst.remote);
            names[i].sin6_family = libc::AF_INET6 as libc::sa_family_t;
            names[i].sin6_port = dst.port().to_be();
            names[i].sin6_addr.s6_addr = dst.ip().octets();
            names[i].sin6_scope_id = dst.scope_id();
            iovs[i] = libc::iovec {
                iov_base: out.data.as_ptr().cast_mut().cast(),
                iov_len: out.data.len(),
            };
            let hdr = &mut msgs[i].msg_hdr;
            hdr.msg_name = (&raw mut names[i]).cast();
            hdr.msg_namelen = mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
            hdr.msg_iov = &raw mut iovs[i];
            hdr.msg_iovlen = 1;
            // SAFETY: CMSG_SPACE is a pure size computation
            let (segment_space, pktinfo_space, ecn_space) = unsafe {
                (
                    libc::CMSG_SPACE(mem::size_of::<u16>() as u32) as usize,
                    libc::CMSG_SPACE(mem::size_of::<libc::in6_pktinfo>() as u32) as usize,
                    libc::CMSG_SPACE(mem::size_of::<libc::c_int>() as u32) as usize,
                )
            };
            let len = out.segment_size.map_or(0, |_| segment_space)
                + out.dst.local.map_or(0, |_| pktinfo_space)
                + out.ecn.map_or(0, |_| ecn_space);
            if len > 0 {
                debug_assert!(len <= mem::size_of_val(&controls[i]));
                hdr.msg_control = controls[i].as_mut_ptr().cast();
                hdr.msg_controllen = len as _;
                // SAFETY: the control buffer is large enough for both
                // cmsgs, zeroed, and suitably aligned; msg_controllen covers
                // exactly the cmsgs written
                unsafe {
                    let mut cmsg = libc::CMSG_FIRSTHDR(hdr);
                    if let Some(segment_size) = out.segment_size {
                        (*cmsg).cmsg_level = libc::SOL_UDP;
                        (*cmsg).cmsg_type = libc::UDP_SEGMENT;
                        (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<u16>() as u32) as _;
                        libc::CMSG_DATA(cmsg)
                            .cast::<u16>()
                            .write_unaligned(segment_size);
                        cmsg = libc::CMSG_NXTHDR(hdr, cmsg);
                    }
                    if let Some(local) = out.dst.local {
                        (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
                        (*cmsg).cmsg_type = libc::IPV6_PKTINFO;
                        (*cmsg).cmsg_len =
                            libc::CMSG_LEN(mem::size_of::<libc::in6_pktinfo>() as u32) as _;
                        let mut info: libc::in6_pktinfo = mem::zeroed();
                        info.ipi6_addr.s6_addr = socket_ip(local).octets();
                        libc::CMSG_DATA(cmsg)
                            .cast::<libc::in6_pktinfo>()
                            .write_unaligned(info);
                        cmsg = libc::CMSG_NXTHDR(hdr, cmsg);
                    }
                    if let Some(ecn) = out.ecn {
                        // IPv4 destinations go through the IPv4 stack
                        let (level, kind) = if out.dst.remote.is_ipv4() {
                            (libc::IPPROTO_IP, libc::IP_TOS)
                        } else {
                            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
                        };
                        (*cmsg).cmsg_level = level;
                        (*cmsg).cmsg_type = kind;
                        (*cmsg).cmsg_len =
                            libc::CMSG_LEN(mem::size_of::<libc::c_int>() as u32) as _;
                        libc::CMSG_DATA(cmsg)
                            .cast::<libc::c_int>()
                            .write_unaligned(ecn.into());
                    }
                }
            }
        }
        let count = batch.len();
        let mut i = 0;
        while i < count {
            // SAFETY: the messages point to live buffers until this returns
            let n = unsafe {
                libc::sendmmsg(
                    self.socket.as_raw_fd(),
                    msgs[i..].as_mut_ptr(),
                    (count - i) as libc::c_uint,
                    0,
                )
            };
            if n > 0 {
                self.stats
                    .sent_groups
                    .fetch_add(n as u64, Ordering::Relaxed);
                i += n as usize;
                continue;
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                // our address went away or can't be used for this peer
                // (the error depends on the route: EINVAL, EADDRNOTAVAIL,
                // ENETUNREACH, ...): let the kernel choose instead
                Some(_) if batch[i].dst.local.is_some() => {
                    let out = &batch[i];
                    let mut retry = ArrayVec::<Outgoing, SEND_BATCH>::new();
                    retry.push(Outgoing {
                        dst: out.dst.remote.into(),
                        data: out.data,
                        segment_size: out.segment_size,
                        ecn: out.ecn,
                    });
                    self.send_batch(&mut retry);
                }
                // the kernel or NIC can't do GSO here: fall back for good
                Some(libc::EIO | libc::EINVAL) if batch[i].segment_size.is_some() => {
                    self.gso.store(false, Ordering::Relaxed);
                    let out = &batch[i];
                    let size = out.segment_size.unwrap() as usize;
                    let mut single = ArrayVec::<Outgoing, SEND_BATCH>::new();
                    for datagram in out.data.chunks(size) {
                        if single.is_full() {
                            self.send_batch(&mut single);
                        }
                        single.push(Outgoing {
                            dst: out.dst,
                            data: datagram,
                            segment_size: None,
                            ecn: out.ecn,
                        });
                    }
                    if !single.is_empty() {
                        self.send_batch(&mut single);
                    }
                }
                // anything else (e.g. unreachable, ENOBUFS): drop this message
                _ => {
                    self.stats.errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            i += 1;
        }
        batch.clear();
    }
}

impl Sink for UdpSink {
    fn write(&self, outputs: &mut dyn Iterator<Item = Output>) {
        for output in outputs {
            self.send_output(&output);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::{
        buffer::{OUTPUT_BUF_SIZE, RECV_BUF_SIZE},
        tx::SEND_HEADER_LEN,
    };
    use crossbeam_channel::{Receiver, bounded};

    #[test]
    fn address_conversion() {
        let v4: SocketAddr = "10.0.0.1:4242".parse().unwrap();
        let mapped = to_socket(v4);
        assert_eq!(mapped.ip().to_string(), "::ffff:10.0.0.1");
        assert_eq!(from_socket(mapped), v4);
        let v6: SocketAddr = "[2001:db8::1]:4242".parse().unwrap();
        assert_eq!(from_socket(to_socket(v6)), v6);
    }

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
        input: UdpInput,
        sink: UdpSink,
        work: Receiver<Work>,
        dst: SocketAddr,
        output_pool: &'static BufferPool,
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
        impl Sink for Discard {
            fn write(&self, outputs: &mut dyn Iterator<Item = Output>) {
                outputs.for_each(drop);
            }
        }
        let (pipeline, producer) = Pipeline::new(16, Box::new(Discard));
        let (tx, rx) = bounded(16);
        Loopback {
            input: UdpInput::new(
                receiver,
                BufferPool::new(64, RECV_BUF_SIZE),
                pipeline,
                producer,
                tx,
            ),
            sink: UdpSink::new(sender),
            work: rx,
            dst: format!("{ip}:{port}").parse().unwrap(),
            output_pool: BufferPool::new(4, OUTPUT_BUF_SIZE),
        }
    }

    /// Build an output with one send group of `datagrams`, which must all
    /// have the same length except possibly the last.
    fn output(pool: &'static BufferPool, dst: UdpEndpoint, datagrams: &[Vec<u8>]) -> Output {
        let mut out = Output::new(pool).unwrap();
        let total: usize = datagrams.iter().map(Vec::len).sum();
        let record = out.push(SEND_HEADER_LEN + total).unwrap();
        crate::dataplane::tx::write_send_header(
            &mut record[..SEND_HEADER_LEN],
            dst,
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
    fn receive_with_ecn(lb: &mut Loopback, expected: usize) -> Vec<(UdpEndpoint, u8, Vec<u8>)> {
        let mut got = Vec::new();
        while got.len() < expected {
            assert!(lb.input.run_once().unwrap());
            while let Ok(work) = lb.work.try_recv() {
                for m in work.messages.iter() {
                    let MessageMeta::Udp {
                        src,
                        segment_size,
                        ecn,
                    } = m.meta
                    else {
                        panic!()
                    };
                    for d in m.buf.chunks(segment_size as usize) {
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
        lb.sink.write(&mut std::iter::once(out));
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
        // with GSO, the whole group went out as a single message
        let expected_messages = if gso { 1 } else { sent.len() as u64 };
        assert_eq!(
            lb.sink.stats.sent_groups.load(Ordering::Relaxed),
            expected_messages
        );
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
        let alias: IpAddr = "127.0.0.2".parse().unwrap();
        check_roundtrip_from("127.0.0.1", true, Some(alias), Some(alias));
        check_roundtrip_from("127.0.0.1", false, Some(alias), Some(alias));
        let v6: IpAddr = "::1".parse().unwrap();
        check_roundtrip_from("[::1]", true, Some(v6), Some(v6));
    }

    #[test]
    fn ecn_marks_per_send_group() {
        for ip in ["127.0.0.1", "[::1]"] {
            let mut lb = loopback(ip);
            let plain = output(lb.output_pool, lb.dst.into(), &datagrams(3, 500, 100));
            let mut marked = output(lb.output_pool, lb.dst.into(), &datagrams(3, 500, 100));
            crate::dataplane::tx::set_ecn(
                &mut marked.last_mut().unwrap()[..SEND_HEADER_LEN],
                ECN_CE,
            );
            lb.sink.write(&mut [plain, marked].into_iter());
            let ecns: Vec<u8> = receive_with_ecn(&mut lb, 6)
                .into_iter()
                .map(|(_, ecn, _)| ecn)
                .collect();
            assert_eq!(
                ecns,
                [ECN_ECT0, ECN_ECT0, ECN_ECT0, ECN_CE, ECN_CE, ECN_CE],
                "{ip}"
            );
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
            lb.sink.write(&mut std::iter::once(out));
        }
        let mut total = 0;
        while total < sent.len() {
            assert!(lb.input.run_once().unwrap());
            while let Ok(work) = lb.work.try_recv() {
                let bytes: usize = work.messages.iter().map(|m| m.buf.len()).sum();
                assert!(work.messages.len() == 1 || bytes <= WORK_ITEM_BYTES);
                total += work.messages.len();
                work.pipeline.complete(work.ticket, None);
            }
        }
    }
}
