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
//! Pools live for the whole process, so buffers refer to them by `'static`
//! reference instead of reference counting, which would make every buffer
//! handover touch a shared counter.

use std::ops::{Deref, DerefMut};

use crossbeam_queue::ArrayQueue;

/// Size of a receive buffer: one UDP message (a GRO superpacket can be up
/// to 64 KiB) or one TUN read (virtio-net header plus up to 64 KiB packet).
pub const RECV_BUF_SIZE: usize = 64 * 1024 + 64;
/// Size of an output buffer: the result of one work item, which holds at
/// most about 64 KiB of payload, plus per-packet headers and tags.
pub const OUTPUT_BUF_SIZE: usize = 80 * 1024;

pub struct BufferPool {
    free: ArrayQueue<Box<[u8]>>,
    buf_size: usize,
}

impl BufferPool {
    /// Allocate a pool of `count` buffers of `buf_size` bytes each. The pool
    /// is leaked, since it lives for the rest of the process.
    pub fn new(count: usize, buf_size: usize) -> &'static BufferPool {
        let pool = BufferPool {
            free: ArrayQueue::new(count.max(1)),
            buf_size,
        };
        for _ in 0..count {
            // zeroed allocations of this size are usually backed by lazily
            // mapped zero pages, so unused buffers cost little memory
            let _ = pool.free.push(vec![0u8; buf_size].into_boxed_slice());
        }
        Box::leak(Box::new(pool))
    }

    /// Take an empty buffer from the pool, or `None` if all are in use.
    pub fn get(&'static self) -> Option<Buffer> {
        let data = self.free.pop()?;
        Some(Buffer {
            data: Some(data),
            len: 0,
            pool: self,
        })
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

/// A buffer from a `BufferPool`. Dereferences to its contents (`len`
/// bytes); `spare_mut` exposes the whole capacity for receiving into.
/// Returned to the pool on drop.
pub struct Buffer {
    /// Always `Some` until dropped.
    data: Option<Box<[u8]>>,
    len: usize,
    pool: &'static BufferPool,
}

impl Buffer {
    fn data(&self) -> &[u8] {
        self.data.as_deref().unwrap()
    }

    fn data_mut(&mut self) -> &mut [u8] {
        self.data.as_deref_mut().unwrap()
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

impl Deref for Buffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.data()[..self.len]
    }
}

impl DerefMut for Buffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        let len = self.len;
        &mut self.data_mut()[..len]
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        if let Some(data) = self.data.take() {
            // can't fail: the queue has room for every buffer of the pool
            let _ = self.pool.free.push(data);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_and_return() {
        let pool = BufferPool::new(2, 128);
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
        let pool = BufferPool::new(1, 64);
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
        let pool = BufferPool::new(1, 64);
        pool.get().unwrap().set_len(65);
    }

    /// Buffers taken on one thread and dropped on others all come back.
    #[test]
    fn concurrent_get_and_drop() {
        const COUNT: usize = 64;
        let pool = BufferPool::new(COUNT, 256);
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
}
