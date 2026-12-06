//! TUN device, the TUN I/O thread, and the TUN sink.
//!
//! A device we create is opened with `IFF_VNET_HDR` and TSO/checksum
//! offload (via `tun-rs`), so every read and write starts with a
//! virtio-net header. The data path itself bypasses `tun-rs` and uses plain
//! `read`/`write` on the queue's file descriptor.
//!
//! A device we're handed (Android's `VpnService`) has no headers. For one,
//! the TUN thread puts a zeroed header in front of every packet it reads
//! (a complete packet, no offloads), so the rest of the data path sees the
//! same as with headers. The receive path merges nothing for it
//! (`TunOffload::None`), but still leaves TCP and UDP checksums partial
//! with `NEEDS_CSUM`, as for any device: the TUN sink completes them, as
//! the kernel would, and writes the packet without the header.

use std::{
    io::{self, IoSlice},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use arrayvec::ArrayVec;
use crossbeam_channel::Sender;
use nix::{
    errno::Errno,
    fcntl::{FcntlArg, OFlag, fcntl},
    poll::{PollFd, PollFlags, PollTimeout, poll},
    sys::uio::writev,
};
#[cfg(target_os = "linux")]
use tun_rs::{DeviceBuilder, SyncDevice};

#[cfg(target_os = "linux")]
use crate::dataplane::netlink;
use crate::dataplane::{
    buffer::BufferPool,
    gro::TunOffload,
    pipeline::{
        MAX_MESSAGES, Message, MessageMeta, Output, Pipeline, PipelineProducer, Sink, Work,
    },
    segment::checksum,
    vnet::{VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_LEN, VirtioNetHdr},
};
#[cfg(target_os = "linux")]
use crate::util::prefix::Prefix;
use crate::util::stop::Stop;
#[cfg(target_os = "linux")]
use std::net::{IpAddr, Ipv4Addr};

const WORK_ITEM_BYTES: usize = 64 * 1024;
const BACKOFF: Duration = Duration::from_micros(50);

/// One queue of a TUN device: its descriptor and what it supports.
pub struct TunDevice {
    fd: Descriptor,
    /// Every read and write starts with a virtio-net header, and reads may
    /// be superpackets (TSO).
    pub vnet_hdr: bool,
    /// Which superpackets the device takes.
    pub offload: TunOffload,
    /// The interface's name, if we know it.
    pub name: Option<String>,
}

enum Descriptor {
    #[cfg(target_os = "linux")]
    Created(SyncDevice),
    Given(OwnedFd),
}

impl TunDevice {
    /// A device someone else set up, e.g. Android's `VpnService`, with
    /// its addresses and routes: plain IP packets, no virtio-net headers.
    pub fn from_fd(fd: OwnedFd) -> io::Result<TunDevice> {
        let flags = OFlag::from_bits_retain(fcntl(&fd, FcntlArg::F_GETFL)?);
        fcntl(&fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
        Ok(TunDevice {
            fd: Descriptor::Given(fd),
            vnet_hdr: false,
            offload: TunOffload::None,
            name: None,
        })
    }
}

impl AsFd for TunDevice {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match &self.fd {
            #[cfg(target_os = "linux")]
            Descriptor::Created(device) => device.as_fd(),
            Descriptor::Given(fd) => fd.as_fd(),
        }
    }
}

#[cfg(target_os = "linux")]
/// Create the TUN device with `queues` queues (each a separate descriptor,
/// for a separate I/O thread), and `addresses` (from our
/// certificate). Fails if offloading isn't available, since the data plane
/// relies on virtio-net headers.
pub fn create_device(
    name: Option<&str>,
    addresses: &[Prefix],
    routes: &[Prefix],
    mtu: u16,
    queues: usize,
) -> io::Result<Vec<Arc<TunDevice>>> {
    let mut builder = DeviceBuilder::new()
        .mtu(mtu)
        .offload(true)
        .multi_queue(queues > 1);
    // the builder takes one IPv4 address; further ones are added below
    let ipv4: Vec<(Ipv4Addr, u8)> = addresses
        .iter()
        .filter_map(|n| match n.addr() {
            IpAddr::V4(a) => Some((a, n.len())),
            IpAddr::V6(_) => None,
        })
        .collect();
    if let Some(&(addr, len)) = ipv4.first() {
        builder = builder.ipv4(addr, len, None);
    }
    for network in addresses {
        if let IpAddr::V6(addr) = network.addr() {
            builder = builder.ipv6(addr, network.len());
        }
    }
    if let Some(name) = name {
        builder = builder.name(name);
    }
    let first = builder.build_sync()?;
    for &(addr, len) in ipv4.iter().skip(1) {
        netlink::add_ipv4_address(first.if_index()?, addr, len)?;
    }
    for &route in routes {
        netlink::add_route(first.if_index()?, route).map_err(|e| {
            io::Error::new(e.kind(), format!("can't add the route to {route}: {e}"))
        })?;
    }
    if !first.tcp_gso() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN offload (IFF_VNET_HDR with TSO) is not available",
        ));
    }
    let name = first.name()?;
    let offload = if first.udp_gso() {
        TunOffload::TcpUdp
    } else {
        TunOffload::Tcp
    };
    let mut all = Vec::with_capacity(queues);
    for _ in 1..queues {
        all.push(first.try_clone()?);
    }
    all.insert(0, first);
    all.into_iter()
        .map(|device| {
            device.set_nonblocking(true)?;
            Ok(Arc::new(TunDevice {
                fd: Descriptor::Created(device),
                vnet_hdr: true,
                offload,
                name: Some(name.clone()),
            }))
        })
        .collect()
}

/// The I/O thread for one TUN queue: reads packets and dispatches them as
/// work items to the work queue, in order through its pipeline.
pub struct TunInput<'n, 'a> {
    device: Arc<TunDevice>,
    pool: &'a BufferPool,
    pipeline: &'n Pipeline<'a>,
    producer: PipelineProducer<'a>,
    work: Sender<Work<'n, 'a>>,
    stop: &'n Stop,
    /// A packet that didn't fit into the previous work item anymore. The
    /// size of a TUN read is only known after reading it.
    carry: Option<Message<'a>>,
}

impl<'n, 'a> TunInput<'n, 'a> {
    pub fn new(
        device: Arc<TunDevice>,
        pool: &'a BufferPool,
        pipeline: &'n Pipeline<'a>,
        producer: PipelineProducer<'a>,
        work: Sender<Work<'n, 'a>>,
        stop: &'n Stop,
    ) -> TunInput<'n, 'a> {
        TunInput {
            device,
            pool,
            pipeline,
            producer,
            work,
            stop,
            carry: None,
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

    /// Wait for packets, read as many as fit into one work item, and
    /// dispatch it. Returns `false` once the work queue is closed, or when
    /// stopped while waiting for room in the pipeline.
    pub fn run_once(&mut self) -> io::Result<bool> {
        if self.carry.is_none() {
            self.wait_readable()?;
        }
        let mut messages = ArrayVec::<Message, MAX_MESSAGES>::new();
        let mut bytes = 0;
        if let Some(message) = self.carry.take() {
            bytes += message.buf.len();
            messages.push(message);
        }
        while !messages.is_full() {
            let Some(message) = self.read()? else {
                break;
            };
            let len = message.buf.len();
            if !messages.is_empty() && bytes + len > WORK_ITEM_BYTES {
                // would overflow the item's output: start the next item
                // with this packet instead
                self.carry = Some(message);
                break;
            }
            bytes += len;
            messages.push(message);
        }
        if messages.is_empty() {
            return Ok(true);
        }
        let ticket = loop {
            match self.producer.reserve() {
                Some(ticket) => break ticket,
                None if self.stop.is_stopped() => return Ok(false),
                None => thread::sleep(BACKOFF),
            }
        };
        let work = Work {
            pipeline: self.pipeline,
            ticket,
            messages,
        };
        match self.work.send(work) {
            Ok(()) => Ok(true),
            Err(err) => {
                let work = err.into_inner();
                work.pipeline.complete(work.ticket, None);
                Ok(false)
            }
        }
    }

    /// Read one packet, or `None` if there is nothing to read right now
    /// (or we're stopped while waiting for a buffer).
    fn read(&mut self) -> io::Result<Option<Message<'a>>> {
        let mut buf = loop {
            match self.pool.get() {
                Some(buf) => break buf,
                None if self.stop.is_stopped() => return Ok(None),
                None => thread::sleep(BACKOFF),
            }
        };
        // without headers, put a zeroed one in front (see above)
        let offset = if self.device.vnet_hdr {
            0
        } else {
            VIRTIO_NET_HDR_LEN
        };
        loop {
            match nix::unistd::read(&*self.device, &mut buf.spare_mut()[offset..]) {
                Ok(n) => {
                    buf.spare_mut()[..offset].fill(0);
                    buf.set_len(offset + n);
                    return Ok(Some(Message {
                        buf,
                        meta: MessageMeta::Tun,
                    }));
                }
                Err(Errno::EAGAIN) => return Ok(None),
                Err(Errno::EINTR) => continue,
                Err(err) => return Err(err.into()),
            }
        }
    }

    /// Wait until the device is readable, or we're stopped.
    fn wait_readable(&self) -> io::Result<()> {
        let mut fds = [
            PollFd::new(self.device.as_fd(), PollFlags::POLLIN),
            PollFd::new(self.stop.as_fd(), PollFlags::POLLIN),
        ];
        loop {
            match poll(&mut fds, PollTimeout::NONE) {
                Ok(_) => return Ok(()),
                Err(Errno::EINTR) => continue,
                Err(err) => return Err(err.into()),
            }
        }
    }
}

/// Writes every output record (virtio-net header plus packet) to a TUN
/// queue, one `write` each; for a device without headers, as a plain packet
/// (see above).
pub struct TunSink {
    device: Arc<TunDevice>,
    pub written: AtomicU64,
    pub errors: AtomicU64,
}

impl TunSink {
    pub fn new(device: Arc<TunDevice>) -> TunSink {
        TunSink {
            device,
            written: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        }
    }
}

impl Sink for TunSink {
    fn write(&self, outputs: &mut dyn Iterator<Item = Output<'_>>) {
        for output in outputs {
            for record in output.records() {
                let written = if self.device.vnet_hdr {
                    write_packet(&*self.device, &[record])
                } else {
                    write_plain(&*self.device, record)
                };
                // e.g. the kernel rejected the packet, or the queue is full
                // (EAGAIN on the non-blocking descriptor): drop it
                let counter = if written { &self.written } else { &self.errors };
                counter.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Write one packet, given in pieces (one `write`, or `writev` for
/// several), retrying on `EINTR`. Returns whether it was written.
fn write_packet(fd: &impl AsFd, pieces: &[&[u8]]) -> bool {
    let slices: ArrayVec<IoSlice, 3> = pieces.iter().map(|p| IoSlice::new(p)).collect();
    loop {
        let result = match pieces {
            [packet] => nix::unistd::write(fd, packet),
            _ => writev(fd, &slices),
        };
        match result {
            Ok(_) => return true,
            Err(Errno::EINTR) => continue,
            Err(_) => return false,
        }
    }
}

/// Write a record to a device without virtio-net headers: complete a
/// partial checksum (`NEEDS_CSUM`), then write the packet alone. A
/// superpacket can't be written to such a device, and is dropped (the
/// receive path never makes one for it).
fn write_plain(fd: &impl AsFd, record: &[u8]) -> bool {
    let Ok(hdr) = VirtioNetHdr::decode(record) else {
        return false;
    };
    let packet = &record[VIRTIO_NET_HDR_LEN..];
    if hdr.gso_type != 0 {
        return false;
    }
    if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM == 0 {
        return write_packet(fd, &[packet]);
    }
    // The checksum field holds the pseudo-header sum: summing from
    // csum_start over the rest of the packet includes it. Like the kernel,
    // write 0xffff for a result of 0, which for UDP would mean "no
    // checksum".
    let start = usize::from(hdr.csum_start);
    let at = start + usize::from(hdr.csum_offset);
    if at + 2 > packet.len() {
        return false;
    }
    let sum = match checksum(&packet[start..], 0) {
        0 => 0xffff,
        sum => sum,
    };
    write_packet(fd, &[&packet[..at], &sum.to_be_bytes(), &packet[at + 2..]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::{
        buffer::{OUTPUT_BUF_SIZE, RECV_BUF_SIZE},
        gro::Coalescer,
        segment::{pseudo_header_sum, set_ipv4_header_checksum},
    };
    use crossbeam_channel::bounded;
    use nix::sys::socket::{AddressFamily, MsgFlags, SockFlag, SockType, recv, send, socketpair};
    use std::os::fd::AsRawFd;

    /// A device without headers, and the other end of it: a socket pair
    /// that keeps packets apart, like a TUN device.
    fn plain_device() -> (Arc<TunDevice>, OwnedFd) {
        let (ours, theirs) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )
        .unwrap();
        (Arc::new(TunDevice::from_fd(ours).unwrap()), theirs)
    }

    /// Store a transport checksum the way a sender would: complete.
    fn complete_checksum(p: &mut [u8], l4: usize, proto: u8, at: usize) {
        let pseudo = pseudo_header_sum(p, proto, p.len() - l4);
        let sum = match checksum(&p[l4..], u64::from(pseudo)) {
            0 => 0xffff,
            sum => sum,
        };
        p[l4 + at..l4 + at + 2].copy_from_slice(&sum.to_be_bytes());
    }

    fn udp6(payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let mut p = vec![0u8; 40 + udp_len];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        p[6] = 17;
        p[7] = 64;
        p[8] = 0xfd;
        p[23] = 1;
        p[24] = 0xfd;
        p[39] = 2;
        p[40..42].copy_from_slice(&1234u16.to_be_bytes());
        p[42..44].copy_from_slice(&5678u16.to_be_bytes());
        p[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
        p[48..].copy_from_slice(payload);
        complete_checksum(&mut p, 40, 17, 6);
        p
    }

    fn tcp4(payload: &[u8]) -> Vec<u8> {
        let len = 40 + payload.len();
        let mut p = vec![0u8; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        set_ipv4_header_checksum(&mut p);
        p[20..22].copy_from_slice(&1234u16.to_be_bytes());
        p[22..24].copy_from_slice(&80u16.to_be_bytes());
        p[24..28].copy_from_slice(&1000u32.to_be_bytes());
        p[32] = 0x50;
        p[33] = 0x18; // PSH, ACK
        p[34..36].copy_from_slice(&1000u16.to_be_bytes());
        p[40..].copy_from_slice(payload);
        complete_checksum(&mut p, 20, 6, 16);
        p
    }

    fn receive(fd: &OwnedFd) -> Vec<u8> {
        let mut buf = vec![0; 70_000];
        let n = recv(fd.as_raw_fd(), &mut buf, MsgFlags::MSG_DONTWAIT).unwrap();
        buf.truncate(n);
        buf
    }

    /// What the receive path writes for a device without headers (records
    /// with partial checksums) reaches it as the sender's packets.
    #[test]
    fn plain_device_gets_complete_packets() {
        let (device, theirs) = plain_device();
        let sink = TunSink::new(device);
        // a UDP datagram whose checksum comes out as 0, which UDP writes as
        // 0xffff (0 means "no checksum")
        let mut zero = udp6(&[0; 2]);
        zero[46..48].fill(0);
        let pseudo = pseudo_header_sum(&zero, 17, zero.len() - 40);
        let folded = !checksum(&zero[40..], u64::from(pseudo));
        zero[48..50].copy_from_slice(&(0xffff - folded).to_be_bytes());
        complete_checksum(&mut zero, 40, 17, 6);
        assert_eq!(zero[46..48], [0xff, 0xff]);
        let packets = [udp6(&[7; 100]), tcp4(b"hello"), udp6(&[1, 2, 3]), zero];
        let mut out = Output::new(BufferPool::leaked(1, OUTPUT_BUF_SIZE)).unwrap();
        let mut gro = Coalescer::new(TunOffload::None);
        for p in &packets {
            gro.append(&mut out, p).unwrap();
        }
        // the records really have partial checksums
        assert!(
            out.records()
                .zip(&packets)
                .all(|(r, p)| r[VIRTIO_NET_HDR_LEN..] != p[..])
        );
        sink.write(&mut std::iter::once(out));
        assert_eq!(sink.written.load(Ordering::Relaxed), 4);
        for p in &packets {
            assert_eq!(&receive(&theirs), p);
        }
    }

    #[test]
    fn plain_device_drops_superpackets() {
        let (device, theirs) = plain_device();
        let sink = TunSink::new(device);
        let p = udp6(&[0; 100]);
        let mut out = Output::new(BufferPool::leaked(1, OUTPUT_BUF_SIZE)).unwrap();
        let record = out.push(VIRTIO_NET_HDR_LEN + p.len()).unwrap();
        record.fill(0);
        record[1] = 5; // GSO_UDP_L4
        record[VIRTIO_NET_HDR_LEN..].copy_from_slice(&p);
        sink.write(&mut std::iter::once(out));
        assert_eq!(sink.errors.load(Ordering::Relaxed), 1);
        let mut buf = [0; 16];
        assert_eq!(
            recv(theirs.as_raw_fd(), &mut buf, MsgFlags::MSG_DONTWAIT),
            Err(Errno::EAGAIN)
        );
    }

    /// Packets read from a device without headers get a zeroed one.
    #[test]
    fn plain_device_reads_get_a_zeroed_header() {
        struct Discard;
        impl Sink for Discard {
            fn write(&self, outputs: &mut dyn Iterator<Item = Output<'_>>) {
                outputs.for_each(drop);
            }
        }
        let (device, theirs) = plain_device();
        let (pipeline, producer) = Pipeline::leaked(16, Box::new(Discard), None);
        let (tx, rx) = bounded(16);
        let stop = Box::leak(Box::new(Stop::new().unwrap()));
        let mut input = TunInput::new(
            device,
            BufferPool::leaked(8, RECV_BUF_SIZE),
            pipeline,
            producer,
            tx,
            stop,
        );
        let packets = [udp6(&[5; 300]), tcp4(b"x")];
        for p in &packets {
            send(theirs.as_raw_fd(), p, MsgFlags::empty()).unwrap();
        }
        assert!(input.run_once().unwrap());
        let work = rx.try_recv().unwrap();
        assert_eq!(work.messages.len(), 2);
        for (m, p) in work.messages.iter().zip(&packets) {
            assert_eq!(&m.buf[..VIRTIO_NET_HDR_LEN], &[0; VIRTIO_NET_HDR_LEN]);
            assert_eq!(&m.buf[VIRTIO_NET_HDR_LEN..], &p[..]);
        }
        work.pipeline.complete(work.ticket, None);
    }
}
