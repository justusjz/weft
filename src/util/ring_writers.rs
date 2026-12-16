//! Several writers of a byte ring with one consumer that reads up to a
//! tail we publish (Wintun's receive ring, see `sys::windows::rings`),
//! without a lock: no writer ever waits for another.
//!
//! A writer reserves its bytes with a compare-and-swap on `reserved`, the
//! next packet's sequence number and offset, writes its packet there, and
//! marks its sequence done. The tail the consumer sees may only move
//! forward, over packets written in full: so the packets are published in
//! the order they were reserved, by whichever writer finds the next one
//! done. A writer preempted in the middle of its packet delays the packets
//! reserved after it (as it would in any one ring, read in order), but no
//! other writer: they mark theirs done and go on.
//!
//! The tail is a plain store into memory the consumer reads, so two
//! writers publishing at once could store theirs out of order, and move it
//! backwards. One writer publishes at a time, then: the one that sets
//! `publishing`. One that finds it set doesn't wait. It leaves its packet
//! to the publisher, which looks for done packets again after it lets go.
//! A `SeqCst` fence after a writer's "done" and after the publisher's
//! letting go makes sure that at least one of them sees the other: the
//! publisher the packet, or the writer that it may publish itself. A
//! publisher preempted while publishing delays the packets after it, as a
//! preempted writer does.
//!
//! The model in `tests::loom` checks this with every interleaving:
//!
//! ```text
//! RUSTFLAGS="--cfg loom" cargo test --release --lib ring_writers
//! ```

use std::sync::atomic::Ordering;

#[cfg(loom)]
use loom::sync::atomic::{AtomicBool, AtomicU64, fence};
#[cfg(not(loom))]
use std::sync::atomic::{AtomicBool, AtomicU64, fence};

/// The most packets reserved but not yet published. More would take the
/// slot in `done` of one not yet published, so such a packet is dropped.
const SLOTS: usize = 64;

/// The writers' shared state, for a ring of `capacity` bytes (a power of
/// two).
pub struct RingWriters {
    capacity: u32,
    /// The next packet: its sequence number and offset (see `pack`).
    reserved: AtomicU64,
    /// The first packet not yet published: its sequence number and offset,
    /// the tail the consumer sees. Only the publisher changes it.
    published: AtomicU64,
    /// For each packet written, in slot `sequence % SLOTS`: its sequence
    /// number and where it ends.
    done: [AtomicU64; SLOTS],
    /// Whether a writer is publishing.
    publishing: AtomicBool,
}

/// A packet's place in the ring, reserved by `reserve`.
#[derive(Debug, PartialEq)]
pub struct Reservation {
    sequence: u32,
    /// Where it starts.
    pub offset: u32,
    end: u32,
}

/// A sequence number and an offset in one word.
fn pack(sequence: u32, offset: u32) -> u64 {
    (sequence as u64) << 32 | offset as u64
}

fn unpack(word: u64) -> (u32, u32) {
    ((word >> 32) as u32, word as u32)
}

impl RingWriters {
    /// Writers of a ring whose tail is at `tail`.
    pub fn new(capacity: u32, tail: u32) -> RingWriters {
        assert!(capacity.is_power_of_two() && tail < capacity);
        RingWriters {
            capacity,
            reserved: AtomicU64::new(pack(0, tail)),
            published: AtomicU64::new(pack(0, tail)),
            // marked done in the round before, so not done in this one
            done: std::array::from_fn(|slot| {
                AtomicU64::new(pack((slot as u32).wrapping_sub(SLOTS as u32), 0))
            }),
            publishing: AtomicBool::new(false),
        }
    }

    /// Reserve `total` bytes (a packet with its size): `None` if they don't
    /// fit (the ring is full), or too many packets are reserved but not yet
    /// published. `head()` loads the consumer's head (with `Acquire`: it's
    /// done with the bytes before it).
    pub fn reserve(&self, total: u32, head: impl Fn() -> u32) -> Option<Reservation> {
        let mask = self.capacity - 1;
        loop {
            // In this order, each no older than the one before it requires:
            // the next reservation no further than the published tail
            // (a packet is published after it was reserved), and the head
            // no further back than the reservation's writer saw it (with
            // an older head, a ring that went around in between would look
            // almost empty). A reservation changed since makes the
            // compare-and-swap fail.
            let (published, _) = unpack(self.published.load(Ordering::Acquire));
            let reserved = self.reserved.load(Ordering::Acquire);
            let head = head();
            let (sequence, offset) = unpack(reserved);
            // 4 bytes short of the head: a full ring's tail never reaches
            // it (when it would, the ring would look empty)
            let space = head.wrapping_sub(offset).wrapping_sub(4) & mask;
            if total > space {
                return None;
            }
            // the packet in our slot `SLOTS` packets ago must be published
            // (acquire, above: the publisher is done with the slot)
            if sequence.wrapping_sub(published) >= SLOTS as u32 {
                return None;
            }
            let end = (offset + total) & mask;
            // release: the head we saw, for the next writer
            if self
                .reserved
                .compare_exchange_weak(
                    reserved,
                    pack(sequence.wrapping_add(1), end),
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                return Some(Reservation {
                    sequence,
                    offset,
                    end,
                });
            }
        }
    }

    /// Mark a reserved packet written, and publish what's written in
    /// order: `publish(tail)` stores the new tail where the consumer sees
    /// it. If another writer is publishing, it does that instead. Returns
    /// whether we published anything, so the consumer may need waking (do
    /// that here, not in `publish`, which shouldn't hold up the others).
    /// Anything we published is before a `SeqCst` fence by then.
    pub fn done(&self, reservation: Reservation, mut publish: impl FnMut(u32)) -> bool {
        let slot = reservation.sequence as usize % SLOTS;
        // release: the packet's bytes before its "done"
        self.done[slot].store(
            pack(reservation.sequence, reservation.end),
            Ordering::Release,
        );
        // our "done" before we look at `publishing`; against the fence in
        // the publisher, after it lets go
        fence(Ordering::SeqCst);
        let mut moved = false;
        loop {
            // acquire: after the previous publisher's tail
            if self
                .publishing
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                // it sees our "done", after it lets go
                return moved;
            }
            let start = self.published.load(Ordering::Relaxed);
            let mut published = start;
            loop {
                let (sequence, _) = unpack(published);
                // acquire: after the packet's bytes
                let (done, end) =
                    unpack(self.done[sequence as usize % SLOTS].load(Ordering::Acquire));
                if done != sequence {
                    break;
                }
                published = pack(sequence.wrapping_add(1), end);
            }
            if published != start {
                // release: a reservation in this slot after we're done
                // with it
                self.published.store(published, Ordering::Release);
                publish(unpack(published).1);
                moved = true;
            }
            // release: our tail before the next publisher's
            self.publishing.store(false, Ordering::Release);
            // letting go before we look again; against the fence in the
            // writer, after its "done"
            fence(Ordering::SeqCst);
            // a writer done since, which found us publishing
            let (sequence, _) = unpack(published);
            let (done, _) = unpack(self.done[sequence as usize % SLOTS].load(Ordering::Relaxed));
            if done != sequence {
                return moved;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(loom))]
    use std::{
        sync::{
            Arc,
            atomic::{AtomicU32, AtomicUsize},
        },
        thread,
    };

    #[cfg(not(loom))]
    #[test]
    fn in_order_and_full() {
        let writers = RingWriters::new(64, 60);
        let a = writers.reserve(8, || 60).unwrap();
        assert_eq!(a.offset, 60);
        let b = writers.reserve(8, || 60).unwrap();
        assert_eq!(b.offset, 4);
        // 64 - 16 - 4 left
        assert_eq!(writers.reserve(48, || 60), None);
        let c = writers.reserve(44, || 60).unwrap();
        assert_eq!(writers.reserve(4, || 60), None);
        let mut tails = Vec::new();
        // b before a: nothing to publish yet
        assert!(!writers.done(b, |tail| tails.push(tail)));
        assert!(tails.is_empty());
        assert!(writers.done(a, |tail| tails.push(tail)));
        assert_eq!(tails, [12]);
        assert!(writers.done(c, |tail| tails.push(tail)));
        assert_eq!(tails, [12, 56]);
        // the consumer read it all
        assert!(writers.reserve(60, || 56).is_some());
    }

    #[cfg(not(loom))]
    #[test]
    fn too_many_unpublished() {
        let writers = RingWriters::new(1 << 16, 0);
        let first = writers.reserve(4, || 0).unwrap();
        let rest: Vec<_> = (1..SLOTS)
            .map(|_| writers.reserve(4, || 0).unwrap())
            .collect();
        assert_eq!(writers.reserve(4, || 0), None);
        let mut tail = 0;
        for reservation in rest {
            writers.done(reservation, |t| tail = t);
        }
        assert_eq!(tail, 0);
        writers.done(first, |t| tail = t);
        assert_eq!(tail, 4 * SLOTS as u32);
        assert!(writers.reserve(4, || 0).is_some());
    }

    /// Writers write numbered packets of varied sizes into a ring of
    /// words, a consumer reads them as published: every packet arrives
    /// whole, in each writer's order, and never past the tail.
    #[cfg(not(loom))]
    #[test]
    fn many_writers_and_a_consumer() {
        const CAPACITY: u32 = 4096;
        const WRITERS: u32 = 4;
        // (far fewer under Miri, which interprets every step)
        const PACKETS: u32 = if cfg!(miri) { 200 } else { 50_000 };
        struct Ring {
            writers: RingWriters,
            words: Vec<AtomicU32>,
            head: AtomicU32,
            tail: AtomicU32,
            finished: AtomicUsize,
        }
        let ring = Arc::new(Ring {
            writers: RingWriters::new(CAPACITY, 0),
            // the slack after the data, as in Wintun's rings
            words: (0..(CAPACITY + 64) / 4)
                .map(|_| AtomicU32::new(0))
                .collect(),
            head: AtomicU32::new(0),
            tail: AtomicU32::new(0),
            finished: AtomicUsize::new(0),
        });
        let threads: Vec<_> = (0..WRITERS)
            .map(|writer| {
                let ring = ring.clone();
                thread::spawn(move || {
                    for n in 0..PACKETS {
                        // a size word, then (writer, n) in 1 to 13 words
                        let words = 1 + (n * 7 + writer) % 13;
                        let total = 4 * (1 + words);
                        let head = || ring.head.load(Ordering::Acquire);
                        // full: try again (a packet would be dropped)
                        let reservation = loop {
                            match ring.writers.reserve(total, head) {
                                Some(reservation) => break reservation,
                                None => thread::yield_now(),
                            }
                        };
                        let at = reservation.offset as usize / 4;
                        ring.words[at].store(words, Ordering::Relaxed);
                        for i in 0..words as usize {
                            ring.words[at + 1 + i].store(writer << 24 | n, Ordering::Relaxed);
                        }
                        ring.writers.done(reservation, |tail| {
                            ring.tail.store(tail, Ordering::Release);
                        });
                    }
                    ring.finished.fetch_add(1, Ordering::Release);
                })
            })
            .collect();
        let mut last = [None; WRITERS as usize];
        let mut received = 0;
        loop {
            let finished = ring.finished.load(Ordering::Acquire) == WRITERS as usize;
            let tail = ring.tail.load(Ordering::Acquire);
            let mut head = ring.head.load(Ordering::Relaxed);
            if head == tail {
                if finished {
                    break;
                }
                thread::yield_now();
                continue;
            }
            while head != tail {
                let at = head as usize / 4;
                let words = ring.words[at].load(Ordering::Relaxed);
                assert!((1..=13).contains(&words), "a size of {words} at {head}");
                let value = ring.words[at + 1].load(Ordering::Relaxed);
                for i in 1..words as usize {
                    assert_eq!(ring.words[at + 1 + i].load(Ordering::Relaxed), value);
                }
                let (writer, n) = ((value >> 24) as usize, value & 0xff_ffff);
                assert_eq!(n, last[writer].map_or(0, |last| last + 1), "out of order");
                last[writer] = Some(n);
                received += 1;
                let size = 4 * (1 + words);
                assert!(
                    size <= tail.wrapping_sub(head) & (CAPACITY - 1),
                    "past the tail"
                );
                head = (head + size) & (CAPACITY - 1);
                ring.head.store(head, Ordering::Release);
            }
        }
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(received, WRITERS * PACKETS);
    }

    #[cfg(loom)]
    mod loom {
        use super::*;
        use ::loom::{
            sync::{Arc, atomic::AtomicU32},
            thread,
        };

        /// `writers` threads each write `packets` packets of 4 bytes and
        /// publish them: each published tail is beyond the one before, and
        /// in the end, everything is published.
        fn model(writers: usize, packets: usize) {
            let mut builder = ::loom::model::Builder::new();
            builder.preemption_bound = Some(3);
            builder.check(move || {
                let ring = Arc::new((RingWriters::new(64, 0), AtomicU32::new(0)));
                let threads: Vec<_> = (0..writers)
                    .map(|_| {
                        let ring = ring.clone();
                        thread::spawn(move || {
                            for _ in 0..packets {
                                let reservation = ring.0.reserve(4, || 0).unwrap();
                                ring.0.done(reservation, |tail| {
                                    // only one publisher at a time
                                    let before = ring.1.load(Ordering::Relaxed);
                                    assert!(tail > before, "the tail moved back");
                                    ring.1.store(tail, Ordering::Relaxed);
                                });
                            }
                        })
                    })
                    .collect();
                for thread in threads {
                    thread.join().unwrap();
                }
                let total = (4 * writers * packets) as u32;
                assert_eq!(ring.1.load(Ordering::Relaxed), total, "not all published");
            });
        }

        #[test]
        fn two_writers() {
            model(2, 1);
        }

        #[test]
        fn two_writers_two_packets() {
            model(2, 2);
        }

        #[test]
        fn three_writers() {
            model(3, 1);
        }
    }
}
