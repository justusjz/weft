//! Preallocated packet buffers.
//!
//! The data plane never allocates on the hot path. Every buffer comes from a
//! fixed-size pool, travels through the pipeline (I/O thread → work queue →
//! worker → reorder ring → drainer), and returns to its pool when dropped,
//! on whichever thread that happens.
//!
//! An empty pool is backpressure: `get` returns `None`, and the I/O thread
//! stops reading until buffers come back, leaving it to the kernel to buffer
//! or drop packets.
//!
//! The free buffers are a lock-free LIFO stack (`util::lifo`): the buffer
//! returned last is reused first, so the buffers in use stay few and warm
//! in caches and the TLB, and the pool's untouched buffers stay untouched
//! (see `BufferPool::new`). `get_many` and `recycle` take and return many
//! buffers with one atomic operation.
//!
//! Buffers refer to their pool by plain reference instead of reference
//! counting, which would make every buffer handover touch a shared counter.
//! The node owns its pools and runs its threads scoped to them
//! (`std::thread::scope`), so the borrow checker sees that no buffer
//! outlives its pool.

use std::ops::{Deref, DerefMut};

use arrayvec::ArrayVec;

use crate::util::lifo::{Stack, Token};

/// Size of a receive buffer: one UDP message (a GRO superpacket can be up
/// to 64 KiB) or one TUN read (virtio-net header plus up to 64 KiB packet).
pub const RECV_BUF_SIZE: usize = 64 * 1024 + 64;
/// Size of an output buffer: the result of one work item, which holds at
/// most about 64 KiB of payload, plus per-packet headers and tags.
pub const OUTPUT_BUF_SIZE: usize = 80 * 1024;

pub struct BufferPool {
    free: Stack<Box<[u8]>>,
    buf_size: usize,
}

impl BufferPool {
    /// Allocate a pool of `count` buffers of `buf_size` bytes each.
    pub fn new(count: usize, buf_size: usize) -> BufferPool {
        BufferPool {
            // zeroed allocations of this size are usually backed by lazily
            // mapped zero pages, so unused buffers cost little memory
            free: Stack::new((0..count).map(|_| vec![0u8; buf_size].into_boxed_slice())),
            buf_size,
        }
    }

    /// A pool that lives for the rest of the process, for tests.
    #[cfg(any(test, fuzzing, feature = "insecure-test-mode"))]
    pub fn leaked(count: usize, buf_size: usize) -> &'static BufferPool {
        Box::leak(Box::new(BufferPool::new(count, buf_size)))
    }

    /// Take an empty buffer from the pool, or `None` if all are in use.
    pub fn get(&self) -> Option<Buffer<'_>> {
        let (token, data) = self.free.pop()?;
        Some(self.buffer(token, data))
    }

    /// Take up to `max` (at most `N`) empty buffers from the pool at once,
    /// fewer if there aren't as many.
    pub fn get_many<const N: usize>(&self, max: usize) -> ArrayVec<Buffer<'_>, N> {
        self.free
            .pop_many::<N>(max)
            .into_iter()
            .map(|(token, data)| self.buffer(token, data))
            .collect()
    }

    fn buffer(&self, token: Token, data: Box<[u8]>) -> Buffer<'_> {
        // what a buffer held before is stale: in tests and fuzzing, the
        // canary takes its place, so that anything sent without being
        // written first shows up (see `has_canary`)
        #[cfg(any(test, fuzzing))]
        let data = {
            let mut data = data;
            for (i, b) in data.iter_mut().enumerate() {
                *b = CANARY[i % CANARY.len()];
            }
            data
        };
        Buffer {
            data: Some((token, data)),
            len: 0,
            pool: self,
        }
    }

    /// The size of every buffer in this pool.
    pub fn buf_size(&self) -> usize {
        self.buf_size
    }

    /// The number of buffers currently in the pool (not in use).
    #[cfg(any(test, fuzzing))]
    pub fn available(&self) -> usize {
        self.free.len()
    }
}

/// What fills a buffer taken from a pool in tests and fuzzing: no byte
/// twice, so that any 8 bytes of it in a row are recognized.
#[cfg(any(test, fuzzing))]
const CANARY: [u8; 8] = [0xc3, 0x5a, 0x0f, 0x96, 0xe1, 0x3c, 0x78, 0xa5];

/// Whether `bytes` holds 8 bytes in a row of a buffer's filling, at any
/// phase: data from before the buffer was taken, which was never written.
#[cfg(any(test, fuzzing))]
pub fn has_canary(bytes: &[u8]) -> bool {
    bytes.windows(CANARY.len()).any(|w| {
        CANARY
            .iter()
            .position(|&c| c == w[0])
            .is_some_and(|r| (0..w.len()).all(|i| w[i] == CANARY[(r + i) % CANARY.len()]))
    })
}

/// Whether `bytes` holds 4 bytes in a row of the canary: fuzz inputs that
/// do may produce it legitimately.
#[cfg(any(test, fuzzing))]
pub fn mentions_canary(bytes: &[u8]) -> bool {
    bytes.windows(4).any(|w| {
        CANARY
            .iter()
            .position(|&c| c == w[0])
            .is_some_and(|r| (0..4).all(|i| w[i] == CANARY[(r + i) % CANARY.len()]))
    })
}

/// Return buffers to their pools, each run of buffers of the same pool at
/// once (dropping them returns them one by one).
pub fn recycle<'p>(buffers: impl IntoIterator<Item = Buffer<'p>>) {
    let mut buffers = buffers.into_iter().peekable();
    while let Some(first) = buffers.next() {
        let pool = first.pool;
        let run = std::iter::once(first)
            .chain(std::iter::from_fn(|| {
                buffers.next_if(|b| std::ptr::eq(b.pool, pool))
            }))
            .filter_map(|mut b| b.data.take());
        pool.free.push_many(run);
    }
}

/// A buffer from a `BufferPool`. Dereferences to its contents (`len`
/// bytes); `spare_mut` exposes the whole capacity for receiving into.
/// Returned to the pool on drop.
pub struct Buffer<'p> {
    /// Always `Some` until dropped (or recycled).
    data: Option<(Token, Box<[u8]>)>,
    len: usize,
    pool: &'p BufferPool,
}

impl Buffer<'_> {
    fn data(&self) -> &[u8] {
        &self.data.as_ref().unwrap().1
    }

    fn data_mut(&mut self) -> &mut [u8] {
        &mut self.data.as_mut().unwrap().1
    }

    pub fn capacity(&self) -> usize {
        self.data().len()
    }

    /// The whole capacity of the buffer, e.g. to receive a packet into it,
    /// followed by `set_len`. Beyond `len`, it may still contain data from
    /// a previous use, so never send anything past what was written.
    pub fn spare_mut(&mut self) -> &mut [u8] {
        self.data_mut()
    }

    /// Set the length of the valid contents.
    pub fn set_len(&mut self, len: usize) {
        assert!(len <= self.capacity(), "buffer length exceeds capacity");
        self.len = len;
    }
}

impl Deref for Buffer<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.data()[..self.len]
    }
}

impl DerefMut for Buffer<'_> {
    fn deref_mut(&mut self) -> &mut [u8] {
        let len = self.len;
        &mut self.data_mut()[..len]
    }
}

impl Drop for Buffer<'_> {
    fn drop(&mut self) {
        if let Some((token, data)) = self.data.take() {
            self.pool.free.push(token, data);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn taken_buffers_hold_the_canary() {
        let pool = BufferPool::leaked(1, 64);
        let mut a = pool.get().unwrap();
        assert!(has_canary(a.spare_mut()));
        a.spare_mut().fill(0);
        a.set_len(64);
        drop(a);
        // stale contents are covered again
        let mut b = pool.get().unwrap();
        assert!(has_canary(&b.spare_mut()[3..14]));
        assert!(!has_canary(&b.spare_mut()[3..10]));
        assert!(!has_canary(&[0; 64]));
        assert!(mentions_canary(&[1, 0x96, 0xe1, 0x3c, 0x78, 2]));
        assert!(!mentions_canary(&[1, 0x96, 0xe1, 0x3c, 0x77, 2]));
    }

    #[test]
    fn get_and_return() {
        let pool = BufferPool::leaked(2, 128);
        let a = pool.get().unwrap();
        let b = pool.get().unwrap();
        assert!(pool.get().is_none(), "pool should be exhausted");
        assert_eq!(pool.available(), 0);
        drop(a);
        assert_eq!(pool.available(), 1);
        let c = pool.get().unwrap();
        assert_eq!(c.capacity(), 128);
        drop((b, c));
        assert_eq!(pool.available(), 2);
    }

    #[test]
    fn length_handling() {
        let pool = BufferPool::leaked(1, 64);
        let mut buf = pool.get().unwrap();
        assert!(buf.is_empty());
        buf.spare_mut()[..3].copy_from_slice(b"abc");
        buf.set_len(3);
        assert_eq!(&*buf, b"abc");
        buf[0] = b'x';
        assert_eq!(&*buf, b"xbc");
        drop(buf);
        // a recycled buffer starts out empty again
        let buf = pool.get().unwrap();
        assert!(buf.is_empty());
        assert_eq!(buf.capacity(), 64);
    }

    #[test]
    #[should_panic(expected = "exceeds capacity")]
    fn set_len_beyond_capacity_panics() {
        let pool = BufferPool::leaked(1, 64);
        pool.get().unwrap().set_len(65);
    }

    /// Buffers taken on one thread and dropped on others all come back.
    #[test]
    fn concurrent_get_and_drop() {
        const COUNT: usize = 64;
        let pool = BufferPool::leaked(COUNT, 256);
        let (tx, rx) = std::sync::mpsc::sync_channel::<Buffer>(16);
        let rx = std::sync::Mutex::new(rx);
        std::thread::scope(|s| {
            for _ in 0..4 {
                let rx = &rx;
                s.spawn(move || {
                    while let Ok(mut buf) = rx.lock().unwrap().recv() {
                        buf.set_len(1);
                        buf[0] = 1;
                        drop(buf);
                    }
                });
            }
            let mut sent = 0;
            while sent < 100_000 {
                if let Some(buf) = pool.get() {
                    tx.send(buf).unwrap();
                    sent += 1;
                } else {
                    std::thread::yield_now();
                }
            }
            drop(tx);
        });
        assert_eq!(pool.available(), COUNT);
    }

    #[test]
    fn many_at_once_and_last_in_first_out() {
        let a = BufferPool::leaked(4, 16);
        let b = BufferPool::leaked(2, 16);
        let mut taken = a.get_many::<8>(8);
        assert_eq!(taken.len(), 4);
        assert_eq!(a.available(), 0);
        let ptrs: Vec<*const u8> = taken.iter_mut().map(|t| t.spare_mut().as_ptr()).collect();
        taken.extend(b.get_many::<1>(1));
        // runs [a0, a1, a2], [b0], [a3]: a3 ends up on top, then a0
        let a3 = taken.remove(3);
        taken.push(a3);
        recycle(taken);
        assert_eq!((a.available(), b.available()), (2 + 2, 2));
        let mut first = a.get().unwrap();
        let mut second = a.get().unwrap();
        assert_eq!(first.spare_mut().as_ptr(), ptrs[3]);
        assert_eq!(second.spare_mut().as_ptr(), ptrs[0]);
    }
}
