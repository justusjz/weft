//! TUN device, the TUN I/O thread, and the TUN sink.
//!
//! A device we create is opened with `IFF_VNET_HDR` and TSO/checksum
//! offload (via `tun-rs`), so every read and write starts with a
//! virtio-net header. One we're handed (Android's `VpnService`) has no
//! headers. The data path itself bypasses `tun-rs` and uses plain
//! `read`/`write` on the queue's file descriptor.

use std::{
    io,
    net::{IpAddr, Ipv4Addr},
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
};
use tun_rs::{DeviceBuilder, SyncDevice};

use crate::dataplane::netlink;
use crate::dataplane::{
    buffer::BufferPool,
    gro::TunOffload,
    pipeline::{
        MAX_MESSAGES, Message, MessageMeta, Output, Pipeline, PipelineProducer, Sink, Work,
    },
};
use crate::util::{prefix::Prefix, stop::Stop};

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
            Descriptor::Created(device) => device.as_fd(),
            Descriptor::Given(fd) => fd.as_fd(),
        }
    }
}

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
    all
        .into_iter()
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
        loop {
            match nix::unistd::read(&*self.device, buf.spare_mut()) {
                Ok(n) => {
                    buf.set_len(n);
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
/// queue, one `write` each.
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
                loop {
                    match nix::unistd::write(&*self.device, record) {
                        Ok(_) => self.written.fetch_add(1, Ordering::Relaxed),
                        Err(Errno::EINTR) => continue,
                        // e.g. the kernel rejected the packet, or the queue
                        // is full (EAGAIN on the non-blocking descriptor):
                        // drop it
                        Err(_) => self.errors.fetch_add(1, Ordering::Relaxed),
                    };
                    break;
                }
            }
        }
    }
}
