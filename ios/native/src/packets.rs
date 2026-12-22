//! The packets between the extension and the node. iOS has no descriptor
//! for the TUN device, only `NEPacketTunnelFlow`, whose packets the
//! extension reads and writes; the node gets one end of a socket pair for
//! its TUN device, and this is the other.
//!
//! On Apple's systems (and FreeBSD, for tests), the node expects each packet
//! after its address family, as `utun` has it (`sys::unix::bsd_tun` in Weft);
//! on Linux, just the packet.
//!
//! Neither direction waits for a slow receiver: what doesn't fit is
//! dropped, as a TUN device does.

use std::{
    io::{self, IoSlice, IoSliceMut, PipeReader, PipeWriter, Write},
    net::Shutdown,
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixDatagram,
    },
    sync::atomic::{AtomicBool, Ordering},
};

use nix::{
    errno::Errno,
    libc,
    poll::{PollFd, PollFlags, PollTimeout, poll},
    sys::uio::{readv, writev},
};
use socket2::SockRef;

const HEADER: usize = if cfg!(target_os = "linux") { 0 } else { 4 };

/// What the kernel may queue in each direction: the largest of these it
/// takes. (Apple's default holds two packets.)
const BUFFER_SIZES: [usize; 4] = [1 << 20, 512 << 10, 256 << 10, 128 << 10];

pub struct Packets {
    socket: UnixDatagram,
    /// Set by `close`: a socket shut down looks closed (Apple) or empty
    /// (Linux).
    closed: AtomicBool,
    /// Readable once closed, to end a waiting `receive`. Shutting down the
    /// socket isn't enough: Apple's kernel refuses that (`ENOTCONN`), waking
    /// nobody, once the node has closed its end.
    wake: (PipeReader, PipeWriter),
}

impl Packets {
    /// The extension's end, and the node's.
    pub fn new() -> io::Result<(Packets, OwnedFd)> {
        let (ours, node) = UnixDatagram::pair()?;
        for socket in [&ours, &node] {
            let socket = SockRef::from(socket);
            // the largest datagram is the send buffer's size
            for set in [
                |s: &SockRef, size| s.set_send_buffer_size(size),
                |s: &SockRef, size| s.set_recv_buffer_size(size),
            ] {
                if !BUFFER_SIZES.iter().any(|&size| set(&socket, size).is_ok()) {
                    log::debug!("small buffers between the extension and the node");
                }
            }
        }
        ours.set_nonblocking(true)?;
        let packets = Packets {
            socket: ours,
            closed: AtomicBool::new(false),
            wake: io::pipe()?,
        };
        Ok((packets, node.into()))
    }

    /// An application's packet, to the node; false if it was dropped.
    pub fn send(&self, packet: &[u8]) -> bool {
        let family = match packet.first().map(|b| b >> 4) {
            Some(6) => libc::AF_INET6,
            Some(4) => libc::AF_INET,
            _ => return false,
        };
        let family = (family as u32).to_be_bytes();
        let pieces = [IoSlice::new(&family[..HEADER]), IoSlice::new(packet)];
        loop {
            match writev(&self.socket, &pieces) {
                Err(Errno::EINTR) => continue,
                result => return result.is_ok(),
            }
        }
    }

    /// The node's next packet, into `buf`: its length; or that
    /// there's none right now (never with `wait`), or no more.
    pub fn receive(&self, buf: &mut [u8], wait: bool) -> Received {
        loop {
            let mut family = [0; HEADER];
            let mut pieces = [IoSliceMut::new(&mut family), IoSliceMut::new(buf)];
            match readv(&self.socket, &mut pieces) {
                Ok(0) => return Received::Closed,
                Ok(n) if n > HEADER => return Received::Packet(n - HEADER),
                Ok(_) | Err(Errno::EINTR) => continue,
                Err(Errno::EAGAIN) if self.closed.load(Ordering::Acquire) => {
                    return Received::Closed;
                }
                Err(Errno::EAGAIN) if wait => {
                    let mut fds = [
                        PollFd::new(self.socket.as_fd(), PollFlags::POLLIN),
                        PollFd::new(self.wake.0.as_fd(), PollFlags::POLLIN),
                    ];
                    match poll(&mut fds, PollTimeout::NONE) {
                        Ok(_) | Err(Errno::EINTR) => continue,
                        Err(_) => return Received::Closed,
                    }
                }
                Err(Errno::EAGAIN) => return Received::Nothing,
                Err(_) => return Received::Closed,
            }
        }
    }

    /// No more packets either way: ends a waiting `receive`.
    pub fn close(&self) {
        // one byte, never read, is enough: the pipe can't fill up
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = (&self.wake.1).write_all(&[1]);
        }
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    Packet(usize),
    Nothing,
    Closed,
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use super::*;

    #[test]
    fn both_ways_and_closed() {
        let (packets, node) = Packets::new().unwrap();
        let node = UnixDatagram::from(node);
        let mut buf = [0; 2000];
        assert_eq!(packets.receive(&mut buf, false), Received::Nothing);
        // an IPv6 packet, as far as this looks
        let packet = [&[0x60; 1][..], &[7; 1399]].concat();
        assert!(packets.send(&packet));
        assert_eq!(node.recv(&mut buf).unwrap(), HEADER + 1400);
        assert_eq!(buf[HEADER..][..1400], packet[..]);
        if HEADER == 4 {
            assert_eq!(buf[..4], (libc::AF_INET6 as u32).to_be_bytes());
        }
        node.send(&buf[..HEADER + 1400]).unwrap();
        assert_eq!(packets.receive(&mut buf, true), Received::Packet(1400));
        assert_eq!(buf[..1400], packet[..]);
        // not IP, and nothing at all
        assert!(!packets.send(&[0x10, 0]));
        assert!(!packets.send(&[]));

        // the largest packet there is (FreeBSD takes 8 KiB)
        if !cfg!(target_os = "freebsd") {
            let mut large = vec![0; 65_535];
            large[0] = 0x45;
            assert!(packets.send(&large));
        }

        let packets = Arc::new(packets);
        let waiting = std::thread::spawn({
            let packets = packets.clone();
            move || packets.receive(&mut [0; 2000], true)
        });
        std::thread::sleep(Duration::from_millis(50));
        packets.close();
        assert_eq!(waiting.join().unwrap(), Received::Closed);
        assert_eq!(packets.receive(&mut buf, false), Received::Closed);
        assert!(!packets.send(&packet));
    }

    /// As when a node stops: its end is gone before ours is closed.
    #[test]
    fn closed_after_the_node() {
        let (packets, node) = Packets::new().unwrap();
        let packets = Arc::new(packets);
        let (done, ended) = std::sync::mpsc::channel();
        std::thread::spawn({
            let packets = packets.clone();
            move || done.send(packets.receive(&mut [0; 2000], true))
        });
        std::thread::sleep(Duration::from_millis(50));
        drop(node);
        std::thread::sleep(Duration::from_millis(50));
        packets.close();
        let ended = ended.recv_timeout(Duration::from_secs(5));
        assert_eq!(ended, Ok(Received::Closed));
    }

    #[test]
    fn a_full_queue_drops() {
        let (packets, _node) = Packets::new().unwrap();
        let packet = [&[0x45; 1][..], &[0; 1399]].concat();
        // far more than any buffer holds, without waiting
        assert!(!(0..10_000).all(|_| packets.send(&packet)));
    }
}
