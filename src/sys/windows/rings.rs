//! A Wintun session's two rings, in a section (shared memory) of our own
//! rather than `WintunStartSession`'s private memory: so that the process
//! that registers them with the driver (which needs Administrator rights)
//! and the one that reads and writes packets can be two, the privileged
//! parent and the node (see `node::privsep`). OpenVPN did the same with its
//! interactive service.
//!
//! The protocol is the driver's (`driver/wintun.c` in Wintun's source, the
//! same one `api/session.c` implements): each ring is a header (head, tail,
//! alertable) and data, packets in it a 4-byte size and the packet, aligned
//! to 4 bytes. The send ring carries what the system sends through the
//! adapter, which we read: the driver moves its tail, we its head. The
//! receive ring is the other way around. The driver locks the section's
//! pages when the rings are registered, so they stay valid for it as long
//! as the device file they were registered on is open, whoever maps them.
//!
//! No lock on either side: the send ring has one reader, which owns its
//! position (`Reader`), and the receive ring's writers reserve and publish
//! their packets without waiting for each other (`RingWriters`).

#![allow(unsafe_code)]

use std::{
    io,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    ptr,
    sync::atomic::{AtomicBool, AtomicU32, Ordering, fence},
};

use windows_sys::Win32::{
    Foundation::{INVALID_HANDLE_VALUE, WAIT_FAILED},
    System::{
        IO::DeviceIoControl,
        Memory::{
            CreateFileMappingW, FILE_MAP_ALL_ACCESS, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile,
            PAGE_READWRITE, UnmapViewOfFile,
        },
        Threading::{INFINITE, SetEvent, WaitForMultipleObjects},
    },
};

use super::event::{StopEvent, new_event};
use crate::util::ring_writers::RingWriters;

/// The data of each ring (Wintun allows 128 KiB to 64 MiB, a power of
/// two): about 6000 full-sized packets, like WireGuard's.
pub const CAPACITY: u32 = 0x80_0000;
/// The largest IP packet Wintun takes.
pub const MAX_PACKET: usize = 0xffff;
/// A ring's header: head, tail, alertable.
const HEADER: usize = 12;
/// Room after the data, so that a packet starting near its end needn't
/// wrap (`TUN_MAX_PACKET_SIZE - TUN_ALIGNMENT`).
const SLACK: usize = align(4 + MAX_PACKET) - 4;
/// A whole ring.
const RING: usize = HEADER + CAPACITY as usize + SLACK;
/// `TUN_IOCTL_REGISTER_RINGS`: device type 51820, function 0x970,
/// buffered, read and write access.
const IOCTL_REGISTER_RINGS: u32 = (51820 << 16) | (3 << 14) | (0x970 << 2);

const fn align(n: usize) -> usize {
    (n + 3) & !3
}

/// `TUN_REGISTER_RINGS` (64-bit layout).
#[repr(C)]
struct RegisterRings {
    send: RingDescriptor,
    receive: RingDescriptor,
}

#[repr(C)]
struct RingDescriptor {
    size: u32,
    ring: *mut u8,
    tail_moved: *mut core::ffi::c_void,
}

/// A view of the section, unmapped when dropped.
struct View(MEMORY_MAPPED_VIEW_ADDRESS);

impl Drop for View {
    fn drop(&mut self) {
        // SAFETY: a view we mapped, unmapped once; nothing uses it anymore
        // (the rings that point into it are dropped with it)
        unsafe { UnmapViewOfFile(self.0) };
    }
}

/// One ring in the section. Its memory is only ever reached through the
/// header's atomics and `copy_out`/`copy_in`, which check their bounds
/// themselves: what the driver (or anyone else mapping the section) puts
/// in the ring is never trusted, only copied, and checked in safe code.
struct Ring {
    base: *mut u8,
}

impl Ring {
    /// The header's field at `OFFSET` (head 0, tail 4, alertable 8).
    fn header<const OFFSET: usize>(&self) -> &AtomicU32 {
        const { assert!(OFFSET.is_multiple_of(4) && OFFSET + 4 <= HEADER) };
        // SAFETY: the header's fields are 4-byte aligned (the view is page
        // aligned, a ring's size a multiple of 4, `OFFSET` too) and inside
        // the view, which lives as long as `self`; the driver accesses them
        // atomically too
        unsafe { &*(self.base.add(OFFSET) as *const AtomicU32) }
    }

    fn head(&self) -> &AtomicU32 {
        self.header::<0>()
    }

    fn tail(&self) -> &AtomicU32 {
        self.header::<4>()
    }

    /// Whether the driver waits for the event (a LONG, only ever compared
    /// with 0).
    fn alertable(&self) -> &AtomicU32 {
        self.header::<8>()
    }

    /// Copy from the data at `offset` into `to`, which must stay within the
    /// data and the slack after it.
    ///
    /// # Panics
    ///
    /// If it doesn't.
    fn copy_out(&self, offset: u32, to: &mut [u8]) {
        assert!(offset as usize + to.len() <= CAPACITY as usize + SLACK);
        // SAFETY: within the ring (checked above), which lives as long as
        // `self`; a copy of raw bytes, so whatever the driver wrote there
        // is a valid value, and no reference to the shared memory is made
        unsafe {
            ptr::copy_nonoverlapping(
                self.base.add(HEADER + offset as usize),
                to.as_mut_ptr(),
                to.len(),
            )
        }
    }

    /// Copy `from` into the data at `offset`, which must stay within the
    /// data and the slack after it.
    ///
    /// # Panics
    ///
    /// If it doesn't.
    fn copy_in(&self, offset: u32, from: &[u8]) {
        assert!(offset as usize + from.len() <= CAPACITY as usize + SLACK);
        // SAFETY: as in `copy_out`
        unsafe {
            ptr::copy_nonoverlapping(
                from.as_ptr(),
                self.base.add(HEADER + offset as usize),
                from.len(),
            )
        }
    }

    /// A packet's size, at `offset`.
    fn size_at(&self, offset: u32) -> usize {
        let mut size = [0; 4];
        self.copy_out(offset, &mut size);
        u32::from_le_bytes(size) as usize
    }
}

/// The rings, mapped in this process: read by the one `Reader`, written
/// from any thread.
pub struct Rings {
    section: OwnedHandle,
    /// Set by the driver when the send ring's tail moved: a packet to read.
    readable: OwnedHandle,
    /// Set by us when the receive ring's tail moved and the driver waits.
    written: OwnedHandle,
    send: Ring,
    receive: Ring,
    /// Whether the send ring's `Reader` was taken.
    reader: AtomicBool,
    /// Where the receive ring's packets go.
    writers: RingWriters,
    // last: the rings point into it
    _view: View,
}

// SAFETY: the rings' memory is only accessed through the atomics in their
// headers and, for the data, by the one `Reader` or in space a writer
// reserved, by the protocol only where the driver doesn't; the handles are
// thread-safe objects
unsafe impl Send for Rings {}
// SAFETY: as above
unsafe impl Sync for Rings {}

impl Rings {
    /// New rings, in a new section, with their events.
    pub fn new() -> io::Result<Rings> {
        let size = 2 * RING;
        // SAFETY: an anonymous section (backed by the paging file), with no
        // security attributes or name, both optional
        let section = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                ptr::null(),
                PAGE_READWRITE,
                0,
                size as u32,
                ptr::null(),
            )
        };
        if section.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a new handle that nothing else owns
        let section = unsafe { OwnedHandle::from_raw_handle(section) };
        // auto-reset, as Wintun creates them
        Rings::from_handles(section, new_event(false)?, new_event(false)?)
    }

    /// Rings someone else created and registered (the privileged parent),
    /// from the handles `handles` gave.
    pub fn from_handles(
        section: OwnedHandle,
        readable: OwnedHandle,
        written: OwnedHandle,
    ) -> io::Result<Rings> {
        // SAFETY: a section handle; all of it is mapped, which fails if it
        // is smaller than both rings
        let view =
            unsafe { MapViewOfFile(section.as_raw_handle(), FILE_MAP_ALL_ACCESS, 0, 0, 2 * RING) };
        if view.Value.is_null() {
            return Err(io::Error::last_os_error());
        }
        let base = view.Value as *mut u8;
        let receive = Ring {
            // SAFETY: the second ring, inside the view
            base: unsafe { base.add(RING) },
        };
        // where the receive ring is now (new ones: at the start), or
        // anywhere if the driver closed it (then nothing is written)
        let tail = position(receive.tail().load(Ordering::Acquire));
        Ok(Rings {
            section,
            readable,
            written,
            send: Ring { base },
            receive,
            reader: AtomicBool::new(false),
            writers: RingWriters::new(CAPACITY, tail),
            _view: View(view),
        })
    }

    /// The send ring's one reader, where the ring is now.
    ///
    /// # Panics
    ///
    /// If it was taken before.
    pub fn reader(&self) -> Reader {
        assert!(
            !self.reader.swap(true, Ordering::Relaxed),
            "a Wintun ring has one reader"
        );
        Reader {
            head: position(self.send.head().load(Ordering::Acquire)),
            ring: self.send.base as usize,
        }
    }

    /// The section and the events, to hand the rings to another process.
    pub fn handles(&self) -> [BorrowedHandle<'_>; 3] {
        [
            self.section.as_handle(),
            self.readable.as_handle(),
            self.written.as_handle(),
        ]
    }

    /// Register the rings with the driver, through the adapter's device
    /// file `device`. They stay registered until it's closed (or this
    /// process ends).
    pub fn register(&self, device: &OwnedHandle) -> io::Result<()> {
        let request = RegisterRings {
            send: RingDescriptor {
                size: RING as u32,
                ring: self.send.base,
                tail_moved: self.readable.as_raw_handle(),
            },
            receive: RingDescriptor {
                size: RING as u32,
                ring: self.receive.base,
                tail_moved: self.written.as_raw_handle(),
            },
        };
        let mut returned = 0u32;
        // SAFETY: the device file, and a live request of the size given;
        // nothing comes back
        let ok = unsafe {
            DeviceIoControl(
                device.as_raw_handle(),
                IOCTL_REGISTER_RINGS,
                &request as *const RegisterRings as *const _,
                size_of::<RegisterRings>() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Read one packet into `buf`, with the reader `reader` took: its
    /// length (0 if it didn't fit, and was dropped), or `None` if there is
    /// none right now.
    pub fn read(&self, reader: &mut Reader, buf: &mut [u8]) -> io::Result<Option<usize>> {
        assert_eq!(
            reader.ring, self.send.base as usize,
            "a reader of other rings"
        );
        let head = &mut reader.head;
        let tail = self.send.tail().load(Ordering::Acquire);
        if tail >= CAPACITY {
            return Err(gone());
        }
        if !tail.is_multiple_of(4) {
            return Err(corrupt());
        }
        if *head == tail {
            return Ok(None);
        }
        // between our head and the driver's tail, which the driver doesn't
        // write until we move the head past it
        let content = tail.wrapping_sub(*head) & (CAPACITY - 1);
        if content < 4 {
            return Err(corrupt());
        }
        let size = self.send.size_at(*head);
        let total = align(4 + size);
        if size > MAX_PACKET || total > content as usize {
            return Err(corrupt());
        }
        let n = if size <= buf.len() {
            // (within the slack if it passes the data's end)
            self.send.copy_out(*head + 4, &mut buf[..size]);
            size
        } else {
            0
        };
        *head = (*head + total as u32) & (CAPACITY - 1);
        self.send.head().store(*head, Ordering::Release);
        Ok(Some(n))
    }

    /// Write one packet, given in pieces, from any thread. Dropped if the
    /// ring is full, like a write to a full TUN queue on Linux.
    pub fn write(&self, pieces: &[&[u8]]) -> bool {
        let len: usize = pieces.iter().map(|p| p.len()).sum();
        if len == 0 || len > MAX_PACKET {
            return false;
        }
        let total = align(4 + len) as u32;
        // the driver closes a ring by moving its head beyond the capacity
        if self.receive.head().load(Ordering::Relaxed) >= CAPACITY {
            return false;
        }
        // (masked: if the driver closes the ring now, what we write is
        // never read, but stays in the ring)
        let head = || self.receive.head().load(Ordering::Acquire) & (CAPACITY - 1);
        let Some(reservation) = self.writers.reserve(total, head) else {
            return false;
        };
        // space in the ring reserved for us alone (the driver doesn't read
        // past the tail, which we don't move past it until we're done),
        // within the slack if it passes the data's end
        let mut at = reservation.offset;
        self.receive.copy_in(at, &(len as u32).to_le_bytes());
        at += 4;
        for piece in pieces {
            self.receive.copy_in(at, piece);
            at += piece.len() as u32;
        }
        let published = self.writers.done(reservation, |tail| {
            self.receive.tail().store(tail, Ordering::Release);
        });
        // if another writer published our packet, it wakes the driver
        if published {
            // the driver checks the tail again after saying it waits: it
            // sees the tail, or we its "alertable"
            fence(Ordering::SeqCst);
            if self.receive.alertable().load(Ordering::Acquire) != 0 {
                // SAFETY: a live event
                unsafe { SetEvent(self.written.as_raw_handle()) };
            }
        }
        true
    }

    /// Wait until a packet may be waiting, or `stop` is set.
    pub fn wait_readable(&self, stop: &StopEvent) -> io::Result<()> {
        let handles = [self.readable.as_raw_handle(), stop.as_raw_handle()];
        // SAFETY: live event handles
        if unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) } == WAIT_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// The send ring's one reader (see `Rings::reader`): our position in it.
pub struct Reader {
    /// Where our next packet is.
    head: u32,
    /// The rings it reads.
    ring: usize,
}

/// A position in a ring's data from its header: a corrupt one (beyond the
/// data, or not aligned) is pulled into the data, where it's merely wrong.
fn position(value: u32) -> u32 {
    value & (CAPACITY - 1) & !3
}

fn gone() -> io::Error {
    io::Error::other("the Wintun adapter went away")
}

fn corrupt() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "the Wintun ring is corrupt")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The driver's side of the rings, for tests: writes to the send ring,
    /// reads from the receive ring.
    struct Driver<'a>(&'a Rings);

    impl Driver<'_> {
        fn send(&self, packet: &[u8]) {
            let ring = &self.0.send;
            let tail = ring.tail().load(Ordering::Acquire);
            ring.copy_in(tail, &(packet.len() as u32).to_le_bytes());
            ring.copy_in(tail + 4, packet);
            let tail = (tail + align(4 + packet.len()) as u32) & (CAPACITY - 1);
            ring.tail().store(tail, Ordering::Release);
        }

        fn receive(&self) -> Option<Vec<u8>> {
            let ring = &self.0.receive;
            let head = ring.head().load(Ordering::Acquire);
            if head == ring.tail().load(Ordering::Acquire) {
                return None;
            }
            let mut packet = vec![0; ring.size_at(head)];
            ring.copy_out(head + 4, &mut packet);
            let head = (head + align(4 + packet.len()) as u32) & (CAPACITY - 1);
            ring.head().store(head, Ordering::Release);
            Some(packet)
        }
    }

    #[test]
    fn packets_both_ways_and_across_processes() {
        let rings = Rings::new().unwrap();
        let driver = Driver(&rings);
        let mut reader = rings.reader();
        let mut buf = [0u8; 2000];
        assert_eq!(rings.read(&mut reader, &mut buf).unwrap(), None);
        driver.send(b"hello");
        driver.send(&[7; 1500]);
        assert_eq!(rings.read(&mut reader, &mut buf).unwrap(), Some(5));
        assert_eq!(&buf[..5], b"hello");
        // too big for the buffer: dropped, read as empty
        assert_eq!(rings.read(&mut reader, &mut buf[..100]).unwrap(), Some(0));
        assert_eq!(rings.read(&mut reader, &mut buf).unwrap(), None);

        assert!(rings.write(&[b"ab", b"c"]));
        assert!(!rings.write(&[]));
        assert!(!rings.write(&[&[0; MAX_PACKET + 1]]));
        assert_eq!(driver.receive().unwrap(), b"abc");
        assert_eq!(driver.receive(), None);

        // the same rings from their handles (as in the node), where the
        // first left them
        let [section, readable, written] = rings.handles().map(|h| h.try_clone_to_owned().unwrap());
        let other = Rings::from_handles(section, readable, written).unwrap();
        let mut other_reader = other.reader();
        driver.send(b"to the other");
        assert_eq!(other.read(&mut other_reader, &mut buf).unwrap(), Some(12));
        assert!(other.write(&[b"back"]));
        assert_eq!(driver.receive().unwrap(), b"back");
    }

    #[test]
    fn wrapping_around_and_a_full_ring() {
        let rings = Rings::new().unwrap();
        let driver = Driver(&rings);
        let packet = [9u8; MAX_PACKET];
        let mut written = 0;
        while rings.write(&[&packet]) {
            written += 1;
        }
        // full: about CAPACITY / 64 KiB packets
        assert_eq!(written, (CAPACITY as usize - 4) / align(4 + MAX_PACKET));
        // drain, and go around a few times
        for _ in 0..3 * written {
            assert_eq!(driver.receive().unwrap().len(), MAX_PACKET);
            assert!(rings.write(&[&packet]));
        }
        let mut reader = rings.reader();
        let mut buf = vec![0u8; MAX_PACKET];
        for _ in 0..3 * written {
            driver.send(&packet[..1400]);
            assert_eq!(rings.read(&mut reader, &mut buf).unwrap(), Some(1400));
        }
    }

    #[test]
    fn a_corrupt_or_closed_ring() {
        let rings = Rings::new().unwrap();
        let mut reader = rings.reader();
        let mut buf = [0u8; 100];
        // a size larger than what's there
        rings.send.copy_in(0, &1000u32.to_le_bytes());
        rings.send.tail().store(8, Ordering::Release);
        assert!(rings.read(&mut reader, &mut buf).is_err());
        // a tail that isn't aligned
        rings.send.tail().store(6, Ordering::Release);
        assert!(rings.read(&mut reader, &mut buf).is_err());
        // the driver closes a ring by setting its tail beyond the capacity
        rings.send.tail().store(u32::MAX, Ordering::Release);
        assert!(rings.read(&mut reader, &mut buf).is_err());
    }

    #[test]
    #[should_panic(expected = "one reader")]
    fn one_reader() {
        let rings = Rings::new().unwrap();
        let _reader = rings.reader();
        rings.reader();
    }

    /// Several threads write numbered packets while the driver reads
    /// them: each arrives whole, in its writer's order; those that didn't
    /// fit are dropped.
    #[test]
    fn writers_at_once() {
        const WRITERS: u32 = 4;
        const PACKETS: u32 = 20_000;
        let rings = Rings::new().unwrap();
        let driver = Driver(&rings);
        let finished = AtomicU32::new(0);
        let written = AtomicU32::new(0);
        std::thread::scope(|scope| {
            for writer in 0..WRITERS {
                let (rings, finished, written) = (&rings, &finished, &written);
                scope.spawn(move || {
                    for n in 0..PACKETS {
                        // (writer, n), then filler: 8 to 8 + 4000 bytes
                        let len = 8 + (n * 31 + writer * 7) as usize % 4000;
                        let mut packet = vec![(n % 251) as u8; len];
                        packet[..4].copy_from_slice(&writer.to_le_bytes());
                        packet[4..8].copy_from_slice(&n.to_le_bytes());
                        if rings.write(&[&packet[..5], &packet[5..]]) {
                            written.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    finished.fetch_add(1, Ordering::Release);
                });
            }
            let mut last = [None; WRITERS as usize];
            let mut received = 0;
            loop {
                let done = finished.load(Ordering::Acquire) == WRITERS;
                let Some(packet) = driver.receive() else {
                    if done {
                        break;
                    }
                    std::thread::yield_now();
                    continue;
                };
                let writer = u32::from_le_bytes(packet[..4].try_into().unwrap()) as usize;
                let n = u32::from_le_bytes(packet[4..8].try_into().unwrap());
                assert_eq!(
                    packet.len(),
                    8 + (n * 31 + writer as u32 * 7) as usize % 4000
                );
                assert!(packet[8..].iter().all(|&b| b == (n % 251) as u8), "torn");
                assert!(last[writer].is_none_or(|last| n > last), "out of order");
                last[writer] = Some(n);
                received += 1;
            }
            assert_eq!(received, written.load(Ordering::Relaxed));
            assert!(received > 0);
        });
    }
}
