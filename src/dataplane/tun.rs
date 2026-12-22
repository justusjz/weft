//! TUN device, the TUN I/O thread, and the TUN sink.
//!
//! A device we create on Linux is opened with `IFF_VNET_HDR` and TSO/checksum
//! offload, so every read and write starts with a virtio-net header (see
//! `sys::tun`).
//!
//! A device we're handed (Android's `VpnService`) has no headers. For one,
//! the TUN thread puts a zeroed header in front of every packet it reads
//! (a complete packet, no offloads), so the rest of the data path sees the
//! same as with headers. The receive path merges nothing for it
//! (`TunOffload::None`), but still leaves TCP and UDP checksums partial
//! with `NEEDS_CSUM`, as for any device: the TUN sink completes them, as
//! the kernel would, and writes the packet without the header.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use arrayvec::ArrayVec;

use crate::dataplane::{
    buffer::{Buffer, BufferPool},
    gro::TunOffload,
    pipeline::{
        MAX_MESSAGES, Message, MessageMeta, Output, Pipeline, PipelineProducer, Sink, Work,
    },
    segment::checksum,
    vnet::{VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_LEN, VirtioNetHdr},
};
use crate::sys::tun::{self, Device, Reader};
use crate::util::prefix::Prefix;
use crate::util::stop::Stop;
use crate::util::work_queue;

const WORK_ITEM_BYTES: usize = 64 * 1024;
const BACKOFF: Duration = Duration::from_micros(50);

/// One queue of a TUN device, and what it supports.
pub struct TunDevice {
    device: Device,
    /// Every read and write starts with a virtio-net header, and reads may
    /// be superpackets (TSO).
    pub vnet_hdr: bool,
    /// Which superpackets the device takes.
    pub offload: TunOffload,
    /// The interface's name, if we know it.
    pub name: Option<String>,
}

impl TunDevice {
    /// A device someone else set up, e.g. Android's `VpnService`, with
    /// its addresses and routes: plain IP packets, no virtio-net headers.
    #[cfg(unix)]
    pub fn from_fd(fd: std::os::fd::OwnedFd) -> io::Result<TunDevice> {
        Ok(TunDevice {
            device: Device::from_fd(fd)?,
            vnet_hdr: false,
            offload: TunOffload::None,
            name: None,
        })
    }

    /// One queue of a device the privileged parent created and handed
    /// over (see `node::privsep`), with the headers and offloads it
    /// created it with.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn given(
        handles: Vec<crate::sys::channel::OwnedHandle>,
        vnet_hdr: bool,
        udp_offload: bool,
        name: String,
    ) -> io::Result<TunDevice> {
        Ok(TunDevice {
            device: Device::from_handles(handles)?,
            vnet_hdr,
            offload: offload(vnet_hdr, udp_offload),
            name: Some(name),
        })
    }
}

impl TunDevice {
    /// Write one plain IP packet, checksums complete (e.g. the resolver's
    /// answers); `false` if the system rejected it.
    pub fn write_packet(&self, packet: &[u8]) -> bool {
        if self.vnet_hdr {
            self.device.write(&[&[0; VIRTIO_NET_HDR_LEN], packet])
        } else {
            self.device.write(&[packet])
        }
    }
}

/// The superpackets a device takes, from how it was created.
#[cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]
fn offload(vnet_hdr: bool, udp_offload: bool) -> TunOffload {
    match (vnet_hdr, udp_offload) {
        (false, _) => TunOffload::None,
        (true, false) => TunOffload::Tcp,
        (true, true) => TunOffload::TcpUdp,
    }
}

/// Create the TUN device with `queues` queues (each a separate descriptor,
/// for a separate I/O thread), and `addresses` (from our certificate).
pub fn create_device(
    name: Option<&str>,
    addresses: &[Prefix],
    routes: &[tun::Route],
    mtu: u16,
    queues: usize,
) -> io::Result<Vec<Arc<TunDevice>>> {
    let created = tun::create(name, addresses, routes, mtu, queues)?;
    let offload = offload(created.vnet_hdr, created.udp_offload);
    Ok(created
        .queues
        .into_iter()
        .map(|device| {
            Arc::new(TunDevice {
                device,
                vnet_hdr: created.vnet_hdr,
                offload,
                name: Some(created.name.clone()),
            })
        })
        .collect())
}

/// The I/O thread for one TUN queue: reads packets and dispatches them as
/// work items to the work queue, in order through its pipeline.
pub struct TunInput<'n, 'a> {
    device: Arc<TunDevice>,
    /// The device's one reader: this thread's.
    reader: Reader,
    pool: &'a BufferPool,
    pipeline: &'n Pipeline<'a>,
    producer: PipelineProducer<'a>,
    work: work_queue::Sender<Work<'n, 'a>>,
    stop: &'n Stop,
    /// A packet that didn't fit into the previous work item anymore. The
    /// size of a TUN read is only known after reading it.
    carry: Option<Message<'a>>,
    /// Buffers taken from the pool for the next reads, many at once: the
    /// next one last.
    spare: ArrayVec<Buffer<'a>, SPARE_BUFFERS>,
}

/// How many buffers a TUN input takes from its pool at once.
const SPARE_BUFFERS: usize = 16;

impl<'n, 'a> TunInput<'n, 'a> {
    pub fn new(
        device: Arc<TunDevice>,
        pool: &'a BufferPool,
        pipeline: &'n Pipeline<'a>,
        producer: PipelineProducer<'a>,
        work: work_queue::Sender<Work<'n, 'a>>,
        stop: &'n Stop,
    ) -> TunInput<'n, 'a> {
        TunInput {
            reader: device.device.reader(),
            device,
            pool,
            pipeline,
            producer,
            work,
            stop,
            carry: None,
            spare: ArrayVec::new(),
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
            if let Some(buf) = self.spare.pop() {
                break buf;
            }
            // the pool's top buffer last, to be used first
            self.spare = self.pool.get_many(SPARE_BUFFERS);
            self.spare.reverse();
            if self.spare.is_empty() {
                if self.stop.is_stopped() {
                    return Ok(None);
                }
                thread::sleep(BACKOFF);
            }
        };
        // without headers, put a zeroed one in front (see above)
        let offset = if self.device.vnet_hdr {
            0
        } else {
            VIRTIO_NET_HDR_LEN
        };
        let Some(n) = self
            .device
            .device
            .read(&mut self.reader, &mut buf.spare_mut()[offset..])?
        else {
            // nothing read: keep it for the next read (there's room, it
            // came from here)
            self.spare.push(buf);
            return Ok(None);
        };
        buf.spare_mut()[..offset].fill(0);
        buf.set_len(offset + n);
        Ok(Some(Message {
            buf,
            meta: MessageMeta::Tun,
        }))
    }

    /// Wait until the device is readable, or we're stopped.
    fn wait_readable(&self) -> io::Result<()> {
        self.device.device.wait_readable(self.stop.event())
    }
}

/// Writes every output record (virtio-net header plus packet) to a TUN
/// queue, one `write` each; for a device without headers, as a plain packet
/// (see above).
pub struct TunSink {
    device: Arc<TunDevice>,
    pub stats: Arc<TunSinkStats>,
}

/// Counters of a TUN sink: packets written, and failed writes.
#[derive(Default, Debug)]
pub struct TunSinkStats {
    pub written: AtomicU64,
    pub errors: AtomicU64,
}

impl TunSink {
    pub fn new(device: Arc<TunDevice>) -> TunSink {
        TunSink {
            device,
            stats: Arc::default(),
        }
    }
}

impl<'a> Sink<'a> for TunSink {
    fn write(
        &self,
        outputs: &mut dyn Iterator<Item = Output<'a>>,
        _streams: Option<&mut crate::dataplane::stream::StreamSender<'a>>,
    ) {
        for output in outputs {
            for record in output.records() {
                let written = if self.device.vnet_hdr {
                    self.device.device.write(&[record])
                } else {
                    write_plain(&self.device.device, record)
                };
                // e.g. the system rejected the packet, or the queue is
                // full: drop it
                let counter = if written {
                    &self.stats.written
                } else {
                    &self.stats.errors
                };
                counter.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Write a record to a device without virtio-net headers: complete a
/// partial checksum (`NEEDS_CSUM`), then write the packet alone. A
/// superpacket can't be written to such a device, and is dropped (the
/// receive path never makes one for it).
fn write_plain(device: &Device, record: &[u8]) -> bool {
    let Ok(hdr) = VirtioNetHdr::decode(record) else {
        return false;
    };
    let packet = &record[VIRTIO_NET_HDR_LEN..];
    if hdr.gso_type != 0 {
        return false;
    }
    if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM == 0 {
        return device.write(&[packet]);
    }
    let Some((at, sum)) = partial_checksum(&hdr, packet) else {
        return false;
    };
    device.write(&[&packet[..at], &sum, &packet[at + 2..]])
}

/// For a packet with a partial checksum (`NEEDS_CSUM`): where the complete
/// one goes, and what it is; `None` if that's outside the packet.
pub(crate) fn partial_checksum(hdr: &VirtioNetHdr, packet: &[u8]) -> Option<(usize, [u8; 2])> {
    // The checksum field holds the pseudo-header sum: summing from
    // csum_start over the rest of the packet includes it. Like the kernel,
    // write 0xffff for a result of 0, which for UDP would mean "no
    // checksum".
    let start = usize::from(hdr.csum_start);
    let at = start + usize::from(hdr.csum_offset);
    if at + 2 > packet.len() {
        return None;
    }
    let sum = match checksum(&packet[start..], 0) {
        0 => 0xffff,
        sum => sum,
    };
    Some((at, sum.to_be_bytes()))
}

// The tests use a socket pair as a device without headers.
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use super::*;
    use crate::dataplane::{
        buffer::{OUTPUT_BUF_SIZE, RECV_BUF_SIZE},
        gro::Coalescer,
        segment::{pseudo_header_sum, set_ipv4_header_checksum},
    };
    use crate::util::work_queue::bounded;
    use nix::errno::Errno;
    use nix::sys::socket::{AddressFamily, MsgFlags, SockFlag, SockType, recv, send, socketpair};
    use std::os::fd::{AsRawFd, OwnedFd};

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
        sink.write(&mut std::iter::once(out), None);
        assert_eq!(sink.stats.written.load(Ordering::Relaxed), 4);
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
        sink.write(&mut std::iter::once(out), None);
        assert_eq!(sink.stats.errors.load(Ordering::Relaxed), 1);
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
        impl<'a> Sink<'a> for Discard {
            fn write(
                &self,
                outputs: &mut dyn Iterator<Item = Output<'a>>,
                _streams: Option<&mut crate::dataplane::stream::StreamSender<'a>>,
            ) {
                outputs.for_each(drop);
            }
        }
        let (device, theirs) = plain_device();
        let (pipeline, producer) = Pipeline::leaked(16, Box::new(Discard), None);
        let (mut txs, rx) = bounded(16, 1, 1);
        let tx = txs.pop().unwrap();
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
