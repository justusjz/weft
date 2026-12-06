//! Reorder ring: restores input order after out-of-order parallel processing.
//!
//! Each I/O input queue (a UDP socket or a TUN queue) owns one ring. The I/O
//! thread is the only producer: it reserves a [`Ticket`] for every work item
//! in the order it read them, and hands the ticket to a worker along with the
//! work. Workers finish in any order and call [`ReorderRing::complete`]. The
//! results are emitted strictly in ticket order.
//!
//! There is no dedicated output thread. Whichever worker completes an item
//! while the head of the ring is ready, and nobody else is draining, becomes
//! the drainer and emits all consecutive ready items as one batch. Workers
//! never wait for each other: if someone else is draining, a completing worker
//! simply returns, and the drainer is guaranteed to see its item.
//!
//! Every reserved ticket must eventually be completed (with `None` if the
//! work was dropped), otherwise the ring stalls at that ticket.
//!
//! A ring can also hold state for its drainer (e.g. reassembly of IPv6
//! fragments, which needs them in order): it's handed to `emit` along with
//! the results. Only one thread drains at a time, so that state needs no
//! synchronization of its own: the handover of `draining` orders one
//! drainer's accesses before the next one's.
//!
//! Soundness: the `unsafe` code relies on a slot being EMPTY when its ticket
//! is completed. That follows from the API, so no safe use can break it:
//! tickets can't be copied or forged (only `Producer::reserve` creates
//! them), there is one producer per ring, it hands out ticket `t` only once
//! ticket `t - capacity` (the slot's previous occupant) was drained, and
//! `complete` panics on a ticket of another ring. These checks are plain
//! comparisons, so the ring stays lock-free without extra atomics.
//!
//! The drainer's state is only ever reached through the `&mut` that
//! `complete` creates while it holds `draining`, and hands to `emit` for
//! the duration of one call: `emit` can't keep it (its lifetime ends with
//! the call), and can't make a second one either (a `complete` on the same
//! ring from within `emit` doesn't get `draining`, so it never drains).

#![allow(unsafe_code)]

use std::{
    cell::UnsafeCell,
    mem::MaybeUninit,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
};

const EMPTY: u8 = 0;
const READY: u8 = 1;

struct Slot<T> {
    state: AtomicU8,
    /// Initialized iff `state == READY`.
    value: UnsafeCell<MaybeUninit<Option<T>>>,
}

pub struct ReorderRing<T, S = ()> {
    /// Unique among all rings, so that tickets of other rings are caught.
    id: u64,
    slots: Box<[Slot<T>]>,
    mask: u64,
    /// The next ticket to emit. Only advanced by the drainer.
    head: AtomicU64,
    /// Whether some thread is currently draining.
    draining: AtomicBool,
    /// State for the drainer alone (see the module documentation).
    drain_state: UnsafeCell<S>,
}

// SAFETY: a slot's value is written only by the unique holder of its ticket
// while the slot is EMPTY, and read only by the single drainer (guarded by
// `draining`) after observing READY. The drain state is only accessed by the
// drainer, too. Values and the state move between threads, so T, S: Send.
unsafe impl<T: Send, S: Send> Send for ReorderRing<T, S> {}
unsafe impl<T: Send, S: Send> Sync for ReorderRing<T, S> {}

/// A reserved position in a ring. Must be passed to `complete` exactly once.
/// Deliberately not `Clone`, so a ticket can't be completed twice.
#[must_use = "a reserved ticket must be completed, or the ring stalls"]
#[derive(Debug)]
pub struct Ticket {
    ring: u64,
    index: u64,
}

/// Source of ring IDs (an address could be reused after a ring is dropped).
static NEXT_RING_ID: AtomicU64 = AtomicU64::new(0);

/// The producer side of a ring. There is exactly one per ring, owned by the
/// I/O thread of the corresponding input queue.
pub struct Producer<T, S = ()> {
    ring: Arc<ReorderRing<T, S>>,
    /// The next ticket to hand out.
    tail: u64,
}

#[cfg(test)]
impl<T> ReorderRing<T> {
    /// Create a ring with `capacity` slots (rounded up to a power of two).
    /// Returns the shared ring (for completers) and its single producer.
    pub fn new(capacity: usize) -> (Arc<ReorderRing<T>>, Producer<T>) {
        ReorderRing::with_state(capacity, ())
    }
}

impl<T, S> ReorderRing<T, S> {
    /// Create a ring with `capacity` slots (rounded up to a power of two),
    /// and `state` for its drainer. Returns the shared ring (for completers)
    /// and its single producer.
    pub fn with_state(capacity: usize, state: S) -> (Arc<ReorderRing<T, S>>, Producer<T, S>) {
        let capacity = capacity.max(1).next_power_of_two();
        let slots = (0..capacity)
            .map(|_| Slot {
                state: AtomicU8::new(EMPTY),
                value: UnsafeCell::new(MaybeUninit::uninit()),
            })
            .collect();
        let ring = Arc::new(ReorderRing {
            id: NEXT_RING_ID.fetch_add(1, Ordering::Relaxed),
            slots,
            mask: capacity as u64 - 1,
            head: AtomicU64::new(0),
            draining: AtomicBool::new(false),
            drain_state: UnsafeCell::new(state),
        });
        let producer = Producer {
            ring: ring.clone(),
            tail: 0,
        };
        (ring, producer)
    }

    fn slot(&self, ticket: u64) -> &Slot<T> {
        &self.slots[(ticket & self.mask) as usize]
    }

    /// Store the result for `ticket` (`None` if the work was dropped). If
    /// this makes the head of the ring ready and nobody else is draining,
    /// the caller becomes the drainer: `emit` is called with an iterator over
    /// consecutive ready results in ticket order (dropped ones are skipped),
    /// and the drainer's state, possibly several times, until the head is no
    /// longer ready.
    ///
    /// `emit` is never called concurrently for the same ring. Items the
    /// iterator doesn't consume are handed to the next `emit` call.
    pub fn complete<F>(&self, ticket: Ticket, item: Option<T>, mut emit: F)
    where
        F: FnMut(&mut Drain<'_, T, S>, &mut S),
    {
        // both checks are plain comparisons (a Relaxed load is an ordinary
        // load); see the module documentation for why they suffice
        assert_eq!(ticket.ring, self.id, "ticket of another ring");
        let slot = self.slot(ticket.index);
        assert_eq!(slot.state.load(Ordering::Relaxed), EMPTY, "slot in use");
        // SAFETY: we hold the unique ticket for this slot, and it is EMPTY,
        // so nobody else accesses the value.
        unsafe { (*slot.value.get()).write(item) };
        // SeqCst pairs with the SeqCst in `draining` handover below: either
        // our CAS on `draining` succeeds, or the current drainer's re-check
        // after releasing `draining` observes this READY.
        slot.state.store(READY, Ordering::SeqCst);

        loop {
            if self
                .draining
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                // the current drainer will pick up our item
                return;
            }
            while self.head_ready() {
                let mut drain = Drain { ring: self };
                // SAFETY: we hold `draining`, so no other thread is in
                // here, and the previous drainer's accesses happened before
                // its release of `draining`, which our CAS acquired. This
                // is the only place that makes a reference to the state,
                // and it lives only as long as this call of `emit`: `emit`
                // can't keep it, and a `complete` from within `emit` can't
                // get `draining` to make another one.
                let state = unsafe { &mut *self.drain_state.get() };
                emit(&mut drain, state);
            }
            self.draining.store(false, Ordering::SeqCst);
            // a completer may have made the head ready after our last check
            // but before we released `draining`, and then given up
            if !self.head_ready() {
                return;
            }
        }
    }

    fn head_ready(&self) -> bool {
        let head = self.head.load(Ordering::Relaxed);
        self.slot(head).state.load(Ordering::SeqCst) == READY
    }
}

impl<T, S> Drop for ReorderRing<T, S> {
    fn drop(&mut self) {
        for slot in self.slots.iter_mut() {
            if *slot.state.get_mut() == READY {
                // SAFETY: READY means the value is initialized
                unsafe { slot.value.get_mut().assume_init_drop() };
            }
        }
    }
}

/// Iterator over consecutive ready results, handed to the drainer's `emit`.
pub struct Drain<'a, T, S = ()> {
    ring: &'a ReorderRing<T, S>,
}

impl<T, S> Iterator for Drain<'_, T, S> {
    type Item = T;

    fn next(&mut self) -> Option<T> {
        loop {
            // only the drainer modifies head, so Relaxed is fine for reading it
            let head = self.ring.head.load(Ordering::Relaxed);
            let slot = self.ring.slot(head);
            if slot.state.load(Ordering::SeqCst) != READY {
                return None;
            }
            // SAFETY: READY means initialized, and only the drainer reads it
            let item = unsafe { (*slot.value.get()).assume_init_read() };
            slot.state.store(EMPTY, Ordering::Relaxed);
            // Release: the producer may reuse this slot once it observes the
            // new head, which must happen after we took the value out
            self.ring.head.store(head + 1, Ordering::Release);
            if let Some(item) = item {
                return Some(item);
            }
            // dropped work, skip it
        }
    }
}

impl<T, S> Producer<T, S> {
    /// Reserve the next ticket in input order. Returns `None` if the ring is
    /// full; the I/O thread should then stop reading until space frees up,
    /// leaving it to the kernel to buffer or drop.
    pub fn reserve(&mut self) -> Option<Ticket> {
        let head = self.ring.head.load(Ordering::Acquire);
        if self.tail - head > self.ring.mask {
            return None;
        }
        let ticket = Ticket {
            ring: self.ring.id,
            index: self.tail,
        };
        self.tail += 1;
        Some(ticket)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn collect(out: &mut Vec<u64>) -> impl FnMut(&mut Drain<'_, u64>, &mut ()) + '_ {
        move |d, _| out.extend(d)
    }

    #[test]
    #[should_panic(expected = "ticket of another ring")]
    fn tickets_of_other_rings_are_rejected() {
        let (ring, _) = ReorderRing::<u64>::new(4);
        let (_, mut other) = ReorderRing::<u64>::new(4);
        ring.complete(other.reserve().unwrap(), Some(1), |_, _| {});
    }

    #[test]
    fn in_order_completion() {
        let (ring, mut p) = ReorderRing::new(4);
        let mut out = Vec::new();
        for i in 0..10 {
            let t = p.reserve().unwrap();
            ring.complete(t, Some(i), collect(&mut out));
        }
        assert_eq!(out, (0..10).collect::<Vec<_>>());
    }

    #[test]
    fn out_of_order_completion() {
        let (ring, mut p) = ReorderRing::new(8);
        let tickets: Vec<_> = (0..5).map(|_| p.reserve().unwrap()).collect();
        let mut out = Vec::new();
        let mut it = tickets.into_iter().enumerate().rev();
        // complete 4, 3, 2, 1: nothing can be emitted yet
        for _ in 0..4 {
            let (i, t) = it.next().unwrap();
            ring.complete(t, Some(i as u64), collect(&mut out));
            assert!(out.is_empty());
        }
        // completing 0 releases everything in order
        let (i, t) = it.next().unwrap();
        ring.complete(t, Some(i as u64), collect(&mut out));
        assert_eq!(out, vec![0, 1, 2, 3, 4]);
    }

    #[test]
    fn dropped_items_are_skipped() {
        let (ring, mut p) = ReorderRing::new(8);
        let mut out = Vec::new();
        let t0 = p.reserve().unwrap();
        let t1 = p.reserve().unwrap();
        let t2 = p.reserve().unwrap();
        ring.complete(t2, Some(2), collect(&mut out));
        ring.complete(t1, None, collect(&mut out));
        assert!(out.is_empty());
        ring.complete(t0, Some(0), collect(&mut out));
        assert_eq!(out, vec![0, 2]);
    }

    #[test]
    fn full_ring_applies_backpressure() {
        let (ring, mut p) = ReorderRing::new(4);
        let tickets: Vec<_> = (0..4).map(|_| p.reserve().unwrap()).collect();
        assert!(p.reserve().is_none());
        let mut out = Vec::new();
        let mut tickets = tickets.into_iter();
        // completing a non-head ticket frees nothing
        let t0 = tickets.next().unwrap();
        ring.complete(tickets.next().unwrap(), Some(1), collect(&mut out));
        assert!(p.reserve().is_none());
        // completing the head frees two slots
        ring.complete(t0, Some(0), collect(&mut out));
        let t4 = p.reserve().unwrap();
        let t5 = p.reserve().unwrap();
        assert!(p.reserve().is_none());
        for (i, t) in [
            (2, tickets.next()),
            (3, tickets.next()),
            (4, Some(t4)),
            (5, Some(t5)),
        ] {
            ring.complete(t.unwrap(), Some(i), collect(&mut out));
        }
        assert_eq!(out, (0..6).collect::<Vec<_>>());
    }

    #[test]
    fn partially_consumed_drain_continues() {
        let (ring, mut p) = ReorderRing::new(8);
        let t0 = p.reserve().unwrap();
        let rest: Vec<_> = (1..5).map(|i| (i, p.reserve().unwrap())).collect();
        let mut out = Vec::new();
        for (i, t) in rest {
            ring.complete(t, Some(i), |d, _| out.extend(d));
        }
        let mut calls = 0;
        // take only one item per emit call
        ring.complete(t0, Some(0), |d, _| {
            calls += 1;
            out.extend(d.next());
        });
        assert_eq!(out, vec![0, 1, 2, 3, 4]);
        assert_eq!(calls, 5);
    }

    #[test]
    fn drop_releases_pending_items() {
        let marker = Arc::new(());
        {
            let (ring, mut p) = ReorderRing::new(4);
            let _t0 = p.reserve().unwrap();
            let t1 = p.reserve().unwrap();
            ring.complete(t1, Some(marker.clone()), |_, _| panic!("head not ready"));
            assert_eq!(Arc::strong_count(&marker), 2);
            // t0 is never completed; dropping the ring must still drop t1's item
            let _ = _t0;
        }
        assert_eq!(Arc::strong_count(&marker), 1);
    }

    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    /// A `complete` from within `emit` doesn't drain (it can't, and so can't
    /// get a second reference to the state): the outer drainer emits its item.
    #[test]
    fn completing_from_within_emit_leaves_the_draining_to_the_drainer() {
        let (ring, mut p) = ReorderRing::with_state(4, Vec::new());
        let (t0, t1) = (p.reserve().unwrap(), p.reserve().unwrap());
        let mut t1 = Some(t1);
        let mut calls = 0;
        ring.complete(t0, Some(0), |d, seen: &mut Vec<u64>| {
            calls += 1;
            seen.extend(d);
            if let Some(t1) = t1.take() {
                ring.complete(t1, Some(1), |_, _| panic!("a second drainer"));
            }
        });
        assert_eq!(calls, 2);
        // the state outlives the drainers: the next one sees both
        let t2 = p.reserve().unwrap();
        ring.complete(t2, Some(2), |d, seen| {
            seen.extend(d);
            assert_eq!(*seen, [0, 1, 2]);
        });
    }

    /// One producer, many workers completing in scrambled order. The output
    /// must be exactly the non-dropped tickets in order, and `emit` must never
    /// run concurrently. The drain state, a plain number, sees every
    /// drainer's updates, whichever thread made them.
    #[test]
    fn concurrent_completion_preserves_order() {
        const ITEMS: u64 = 200_000;
        const WORKERS: usize = 8;
        let (ring, mut producer) = ReorderRing::<u64, u64>::with_state(256, 0);
        let (tx, rx) = std::sync::mpsc::sync_channel::<(Ticket, u64)>(64);
        let rx = Mutex::new(rx);
        let out = Mutex::new(Vec::with_capacity(ITEMS as usize));
        let in_emit = AtomicBool::new(false);

        std::thread::scope(|s| {
            for w in 0..WORKERS {
                let (ring, rx, out, in_emit) = (&ring, &rx, &out, &in_emit);
                s.spawn(move || {
                    let mut rng = 0xdead_beef + w as u64;
                    let mut held = Vec::new();
                    loop {
                        // grab a few tickets and complete them in reverse,
                        // so completions are thoroughly out of order
                        let want = 1 + (xorshift(&mut rng) % 4) as usize;
                        let mut closed = false;
                        {
                            // block for the first job only: holding tickets
                            // while blocked could stall the ring and with it
                            // the producer
                            let rx = rx.lock().unwrap();
                            match rx.recv() {
                                Ok(job) => held.push(job),
                                Err(_) => closed = true,
                            }
                            while !closed && held.len() < want {
                                match rx.try_recv() {
                                    Ok(job) => held.push(job),
                                    Err(_) => break,
                                }
                            }
                        }
                        while let Some((ticket, value)) = held.pop() {
                            // drop every 7th item to exercise skipping
                            let item = (value % 7 != 3).then_some(value);
                            ring.complete(ticket, item, |d, next| {
                                assert!(!in_emit.swap(true, Ordering::SeqCst));
                                let mut out = out.lock().unwrap();
                                for item in d {
                                    while *next % 7 == 3 {
                                        *next += 1;
                                    }
                                    assert_eq!(item, *next);
                                    *next += 1;
                                    out.push(item);
                                }
                                drop(out);
                                in_emit.store(false, Ordering::SeqCst);
                            });
                        }
                        if closed {
                            return;
                        }
                    }
                });
            }
            for i in 0..ITEMS {
                let ticket = loop {
                    match producer.reserve() {
                        Some(t) => break t,
                        None => std::thread::yield_now(),
                    }
                };
                tx.send((ticket, i)).unwrap();
            }
            drop(tx);
        });

        let expected: Vec<u64> = (0..ITEMS).filter(|v| v % 7 != 3).collect();
        assert_eq!(*out.lock().unwrap(), expected);
    }
}
