//! A bounded single-producer, multi-consumer queue in which no consumer
//! ever waits for another thread.
//!
//! The producer writes an item into its slot first and only then publishes
//! it by moving `tail` (a plain store, as it's the only one to move it). So
//! a consumer never finds a slot that is claimed but not yet written, which
//! is where `crossbeam_queue::ArrayQueue`'s pop spins: there, a push claims
//! its slot before it writes the item, and a preempted pusher holds up
//! every consumer that comes along until it runs again.
//!
//! A consumer claims the item at `head` with a CAS, and only then reads it
//! out of its slot. A CAS fails only if another consumer took that item,
//! so consumers are lock-free. Each slot has a `free` flag, which the
//! consumer sets once it has read the item: the producer writes into a
//! slot only when it's free, and otherwise reports the queue full. So the
//! producer can be held up by a preempted consumer, but only once the
//! queue has wrapped around to that consumer's slot, i.e. when it's full.
//!
//! Soundness: the `unsafe` code relies on a slot's value being accessed by
//! one thread at a time. The producer is unique (`Producer` isn't `Clone`,
//! and `bounded` makes one per queue), and writes only into a free slot,
//! which no consumer accesses: one that read it set `free` afterwards, and
//! the next one to claim it does so only after the producer publishes the
//! new item. A consumer reads only the slot of the item it claimed, and
//! each item is claimed once (`head` only moves forward, by CAS).
//!
//! Loom checks every interleaving of the models in `loom_tests`:
//!
//! ```text
//! RUSTFLAGS="--cfg loom" cargo test --release --lib spmc
//! ```

#![allow(unsafe_code)]

use std::{mem::MaybeUninit, sync::atomic::Ordering};

use crossbeam_utils::CachePadded;

/// The `Arc` the queue comes in (`bounded`): loom's in the models, so
/// that users name it as `spmc::Arc` and compile in both.
#[cfg(loom)]
pub use loom::sync::Arc;
#[cfg(loom)]
use loom::{
    cell::UnsafeCell,
    sync::atomic::{AtomicBool, AtomicU64},
};
#[cfg(not(loom))]
pub use std::sync::Arc;
#[cfg(not(loom))]
use std::sync::atomic::{AtomicBool, AtomicU64};

/// `std`'s `UnsafeCell` with the interface of loom's, which checks every
/// access in the models against the others.
#[cfg(not(loom))]
struct UnsafeCell<T>(std::cell::UnsafeCell<T>);

#[cfg(not(loom))]
impl<T> UnsafeCell<T> {
    fn new(value: T) -> UnsafeCell<T> {
        UnsafeCell(std::cell::UnsafeCell::new(value))
    }

    fn with_mut<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
        f(self.0.get())
    }
}

struct Slot<T> {
    /// Set once the slot's item was read (and initially): the producer may
    /// write into it.
    free: AtomicBool,
    /// Initialized from the producer's write until a consumer reads it.
    value: UnsafeCell<MaybeUninit<T>>,
}

/// The consumers' end of the queue.
pub struct Queue<T> {
    slots: Box<[Slot<T>]>,
    mask: u64,
    /// The next item to take. Moved by consumers, by CAS.
    head: CachePadded<AtomicU64>,
    /// The next item to publish. Moved by the producer alone.
    tail: CachePadded<AtomicU64>,
}

// SAFETY: see the module documentation: a slot's value is accessed by one
// thread at a time, and the items move between threads, so T: Send.
unsafe impl<T: Send> Send for Queue<T> {}
// SAFETY: as for Send: shared access never reaches a value two at a time.
unsafe impl<T: Send> Sync for Queue<T> {}

/// The producer's end of the queue. There is exactly one per queue.
pub struct Producer<T> {
    queue: Arc<Queue<T>>,
    /// Our copy of `tail`, which only we change.
    tail: u64,
}

/// A queue of `capacity` items (rounded up to a power of two): its single
/// producer, and the queue for the consumers.
pub fn bounded<T>(capacity: usize) -> (Producer<T>, Arc<Queue<T>>) {
    let capacity = capacity.max(1).next_power_of_two();
    let queue = Arc::new(Queue {
        slots: (0..capacity)
            .map(|_| Slot {
                free: AtomicBool::new(true),
                value: UnsafeCell::new(MaybeUninit::uninit()),
            })
            .collect(),
        mask: capacity as u64 - 1,
        head: CachePadded::new(AtomicU64::new(0)),
        tail: CachePadded::new(AtomicU64::new(0)),
    });
    let producer = Producer {
        queue: queue.clone(),
        tail: 0,
    };
    (producer, queue)
}

impl<T> Queue<T> {
    fn slot(&self, index: u64) -> &Slot<T> {
        &self.slots[(index & self.mask) as usize]
    }

    /// Take the oldest item, or `None` if there is none. Never waits for
    /// another thread: it only tries again if another consumer took the
    /// item it was after.
    pub fn pop(&self) -> Option<T> {
        let mut head = self.head.load(Ordering::Relaxed);
        loop {
            // Acquire: the items before `tail` were written before it moved
            let tail = self.tail.load(Ordering::Acquire);
            if head >= tail {
                // `head` may be stale, but never ahead of the real one,
                // which is never ahead of `tail`: empty
                return None;
            }
            match self.head.compare_exchange_weak(
                head,
                head + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    let slot = self.slot(head);
                    // SAFETY: we claimed item `head`, which was written
                    // before `tail` passed it (acquired above), and the
                    // producer doesn't touch its slot until we set `free`
                    let item = slot
                        .value
                        .with_mut(|value| unsafe { (*value).assume_init_read() });
                    // Release: the producer's next write into the slot
                    // comes after our read
                    slot.free.store(true, Ordering::Release);
                    return Some(item);
                }
                Err(current) => head = current,
            }
        }
    }

    /// Whether the queue is empty (for tests).
    #[cfg(all(test, not(loom)))]
    pub fn is_empty(&self) -> bool {
        self.head.load(Ordering::Acquire) >= self.tail.load(Ordering::Acquire)
    }
}

impl<T> Producer<T> {
    /// Add an item, or give it back if the queue is full. Never waits.
    pub fn push(&mut self, item: T) -> Result<(), T> {
        let slot = self.queue.slot(self.tail);
        // Acquire: the consumer that set `free` has read the slot's last
        // item
        if !slot.free.load(Ordering::Acquire) {
            return Err(item);
        }
        // SAFETY: the slot is free, so no consumer accesses it (see the
        // module documentation), and we're the only producer
        slot.value.with_mut(|value| unsafe { (*value).write(item) });
        slot.free.store(false, Ordering::Relaxed);
        self.tail += 1;
        // Release: publish the item
        self.queue.tail.store(self.tail, Ordering::Release);
        Ok(())
    }
}

impl<T> Drop for Queue<T> {
    fn drop(&mut self) {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Relaxed);
        for index in head..tail {
            // SAFETY: items in [head, tail) were written and never claimed,
            // and with `&mut self`, nobody else accesses them
            self.slot(index)
                .value
                .with_mut(|value| unsafe { (*value).assume_init_drop() });
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn fifo_and_full() {
        let (mut p, q) = bounded(3);
        // rounded up to 4
        for i in 0..4 {
            p.push(i).unwrap();
        }
        assert_eq!(p.push(4), Err(4));
        assert_eq!(q.pop(), Some(0));
        p.push(4).unwrap();
        assert_eq!(
            (1..5).map(|_| q.pop().unwrap()).collect::<Vec<_>>(),
            [1, 2, 3, 4]
        );
        assert_eq!(q.pop(), None);
        assert!(q.is_empty());
    }

    #[test]
    fn leftover_items_are_dropped() {
        let marker = Arc::new(());
        {
            let (mut p, q) = bounded(4);
            for _ in 0..3 {
                p.push(marker.clone()).unwrap();
            }
            drop(q.pop());
            assert_eq!(Arc::strong_count(&marker), 3);
        }
        assert_eq!(Arc::strong_count(&marker), 1);
    }

    /// Every item arrives exactly once, with consumers racing each other
    /// and the producer wrapping around the queue many times.
    #[test]
    fn many_consumers() {
        // (far fewer under Miri, which interprets every step)
        const ITEMS: usize = if cfg!(miri) { 500 } else { 200_000 };
        const CONSUMERS: usize = 6;
        let (mut p, q) = bounded::<Box<usize>>(8);
        let seen: Vec<_> = (0..ITEMS).map(|_| AtomicBool::new(false)).collect();
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            for _ in 0..CONSUMERS {
                s.spawn(|| {
                    loop {
                        match q.pop() {
                            Some(item) => {
                                assert!(!seen[*item].swap(true, Ordering::Relaxed));
                            }
                            None if done.load(Ordering::Acquire) && q.is_empty() => return,
                            None => std::hint::spin_loop(),
                        }
                    }
                });
            }
            for i in 0..ITEMS {
                let mut item = Box::new(i);
                while let Err(back) = p.push(item) {
                    item = back;
                    std::thread::yield_now();
                }
            }
            done.store(true, Ordering::Release);
        });
        assert!(seen.iter().all(|s| s.load(Ordering::Relaxed)));
    }
}

/// Every interleaving of a producer and two consumers (with a preemption
/// bound), with loom checking each access to the slots against the others.
#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::thread;

    fn model(f: impl Fn() + Sync + Send + 'static) {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(3);
        builder.check(f);
    }

    /// A producer pushing `items` items into a queue of `capacity`, and
    /// two consumers popping twice each, all at once; nobody waits, so a
    /// push may find the queue full, and a pop may find it empty. Every
    /// item that went in comes out once, intact, the rest after the
    /// threads end. With a capacity below `items`, the producer reuses
    /// slots that a consumer may still be reading.
    fn two_consumers(capacity: usize, items: usize) {
        model(move || {
            let (mut p, q) = bounded::<String>(capacity);
            let consumers: Vec<_> = (0..2)
                .map(|_| {
                    let q = q.clone();
                    thread::spawn(move || (0..2).filter_map(|_| q.pop()).collect::<Vec<_>>())
                })
                .collect();
            let pushed: Vec<String> = (0..items)
                .map(|i| i.to_string())
                .filter(|item| p.push(item.clone()).is_ok())
                .collect();
            let mut got: Vec<String> = consumers
                .into_iter()
                .flat_map(|c| c.join().unwrap())
                .collect();
            got.extend(std::iter::from_fn(|| q.pop()));
            got.sort();
            assert_eq!(got, pushed);
        });
    }

    #[test]
    fn slots_are_reused() {
        two_consumers(1, 2);
    }

    #[test]
    fn room_to_spare() {
        two_consumers(2, 2);
    }

    #[test]
    fn wrapping_around() {
        two_consumers(2, 3);
    }
}
