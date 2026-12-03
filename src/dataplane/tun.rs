//! TUN device, the TUN I/O thread, and the TUN sink.
//!
//! The device is always opened with `IFF_VNET_HDR` and TSO/checksum offload
//! (via `tun-rs`), so every read and write starts with a virtio-net header.
//! The data path itself bypasses `tun-rs` and uses plain `read`/`write` on
//! the queue's file descriptor.

use std::{
    io,
    net::Ipv6Addr,
    os::fd::AsRawFd,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use arrayvec::ArrayVec;
use crossbeam_channel::Sender;
use tun_rs::{DeviceBuilder, SyncDevice};

use crate::{
    dataplane::{
        buffer::BufferPool,
        pipeline::{
            MAX_MESSAGES, Message, MessageMeta, Output, Pipeline, PipelineProducer, Sink, Work,
        },
    },
};

const WORK_ITEM_BYTES: usize = 64 * 1024;
const BACKOFF: Duration = Duration::from_micros(50);

/// Create the TUN device with `queues` queues (each a separate descriptor,
/// for a separate I/O thread). Fails if offloading isn't available, since
/// the data plane relies on virtio-net headers.
pub fn create_device(
    name: Option<&str>,
    address: Ipv6Addr,
    prefix: u8,
    mtu: u16,
    queues: usize,
) -> io::Result<Vec<Arc<SyncDevice>>> {
    let mut builder = DeviceBuilder::new()
        .ipv6(address, prefix)
        .mtu(mtu)
        .offload(true)
        .multi_queue(queues > 1);
    if let Some(name) = name {
        builder = builder.name(name);
    }
    let first = builder.build_sync()?;
    if !first.tcp_gso() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN offload (IFF_VNET_HDR with TSO) is not available",
        ));
    }
    let mut devices = Vec::with_capacity(queues);
    for _ in 1..queues {
        devices.push(Arc::new(first.try_clone()?));
    }
    devices.insert(0, Arc::new(first));
    for device in &devices {
        device.set_nonblocking(true)?;
    }
    Ok(devices)
}

/// The I/O thread for one TUN queue: reads packets and dispatches them as
/// work items to the work queue, in order through its pipeline.
pub struct TunInput {
    device: Arc<SyncDevice>,
    pool: &'static BufferPool,
    pipeline: &'static Pipeline,
    producer: PipelineProducer,
    work: Sender<Work>,
    /// A packet that didn't fit into the previous work item anymore. The
    /// size of a TUN read is only known after reading it.
    carry: Option<Message>,
}

impl TunInput {
    pub fn new(
        device: Arc<SyncDevice>,
        pool: &'static BufferPool,
        pipeline: &'static Pipeline,
        producer: PipelineProducer,
        work: Sender<Work>,
    ) -> TunInput {
        TunInput {
            device,
            pool,
            pipeline,
            producer,
            work,
            carry: None,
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

    /// Wait for packets, read as many as fit into one work item, and
    /// dispatch it. Returns `false` once the work queue is closed.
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

    /// Read one packet, or `None` if there is nothing to read right now.
    fn read(&mut self) -> io::Result<Option<Message>> {
        let mut buf = loop {
            match self.pool.get() {
                Some(buf) => break buf,
                None => thread::sleep(BACKOFF),
            }
        };
        loop {
            let spare = buf.spare_mut();
            // SAFETY: reading into a buffer of the given length
            let n = unsafe {
                libc::read(
                    self.device.as_raw_fd(),
                    spare.as_mut_ptr().cast(),
                    spare.len(),
                )
            };
            if n >= 0 {
                buf.set_len(n as usize);
                return Ok(Some(Message {
                    buf,
                    meta: MessageMeta::Tun,
                }));
            }
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::WouldBlock => return Ok(None),
                io::ErrorKind::Interrupted => continue,
                _ => return Err(err),
            }
        }
    }

    fn wait_readable(&self) -> io::Result<()> {
        let mut pfd = libc::pollfd {
            fd: self.device.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            // SAFETY: one valid pollfd
            let r = unsafe { libc::poll(&raw mut pfd, 1, -1) };
            if r >= 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
}

/// Writes every output record (virtio-net header plus packet) to a TUN
/// queue, one `write` each.
pub struct TunSink {
    device: Arc<SyncDevice>,
    pub written: AtomicU64,
    pub errors: AtomicU64,
}

impl TunSink {
    pub fn new(device: Arc<SyncDevice>) -> TunSink {
        TunSink {
            device,
            written: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        }
    }
}

impl Sink for TunSink {
    fn write(&self, outputs: &mut dyn Iterator<Item = Output>) {
        for output in outputs {
            for record in output.records() {
                loop {
                    // SAFETY: writing from a valid slice
                    let n = unsafe {
                        libc::write(
                            self.device.as_raw_fd(),
                            record.as_ptr().cast(),
                            record.len(),
                        )
                    };
                    if n >= 0 {
                        self.written.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    // e.g. the kernel rejected the packet, or the queue is
                    // full (EAGAIN on the non-blocking descriptor): drop it
                    self.errors.fetch_add(1, Ordering::Relaxed);
                    break;
                }
            }
        }
    }
}
