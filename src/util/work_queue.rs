//! The data plane's work queue: the I/O threads send work items, the
//! workers take them. Bounded, and no thread ever waits for another: not
//! for a lock (`crossbeam_channel`, which this replaces, keeps its
//! sleeping receivers under a mutex), and not for another sender's
//! half-done push either.
//!
//! Every sender (I/O thread) has a queue of its own (`util::spmc`), into
//! which it writes an item before publishing it, so a worker never finds a
//! half-written item to wait for. (`crossbeam_queue::ArrayQueue`, used
//! before, has its pop spin on a push that claimed its slot but hasn't yet
//! written the item, about 3 KiB: a preempted sender then held up every
//! worker that came by, not just its own items.) A sender can only be held
//! up by a worker reading the slot it wants to write next, i.e. when its
//! queue is full. Workers take items from all queues, round robin.
//!
//! A worker that finds every queue empty spins briefly, then goes to
//! sleep: it sets its bit in `sleeping`, looks at the queues once more,
//! and parks (`std::thread::park`: a futex or the platform's equivalent,
//! no lock). A sender pushes its item, then claims one sleeping worker by
//! clearing its bit, and unparks it. A `SeqCst` fence after the worker's
//! bit and after the sender's push makes sure that at least one of them
//! sees the other: the worker the item, or the sender the bit. An unpark
//! before the park isn't lost either: the park then returns at once.
//!
//! The model in `tests::loom` checks this with every interleaving, on a
//! stand-in queue with the guarantees of `util::spmc` (release on push,
//! acquire on pop, nothing on an empty pop), which has models of its own:
//! with the real queues, the model takes too long to check.
//!
//! ```text
//! RUSTFLAGS="--cfg loom" cargo test --release --lib work_queue
//! ```
//!
//! As a safety net, a worker parks for at most `PARK_TIMEOUT`. If it wakes
//! without being claimed and finds an item that waited `LOST_AFTER` while
//! it slept, a wake-up was lost: it's counted, and logged as a bug.

use std::{
    cell::Cell,
    sync::{OnceLock, atomic::Ordering},
    time::{Duration, Instant},
};

#[cfg(loom)]
use loom::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, fence},
    },
    thread::{self, Thread},
};
#[cfg(not(loom))]
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, fence},
    },
    thread::{self, Thread},
};

#[cfg(not(loom))]
use super::spmc;
#[cfg(loom)]
use tests::loom as spmc;

/// A sender's queue: items, with when they were sent.
type Queue<T> = Arc<spmc::Queue<(T, Instant)>>;

/// The longest a worker sleeps without being woken.
const PARK_TIMEOUT: Duration = Duration::from_millis(100);
/// How long an item may wait while a worker sleeps before that counts as a
/// lost wake-up.
const LOST_AFTER: Duration = Duration::from_millis(50);
/// How long a sender waits before trying again when its queue is full.
#[cfg(not(loom))]
const FULL_BACKOFF: Duration = Duration::from_micros(50);

struct Shared<T> {
    /// Every sender's items, with when they were sent.
    queues: Box<[Queue<T>]>,
    /// One bit per worker: set while it sleeps, until it's claimed.
    sleeping: Box<[AtomicU64]>,
    /// The workers' threads, by index, set when they register.
    threads: Box<[OnceLock<Thread>]>,
    registered: AtomicUsize,
    senders: AtomicUsize,
    /// Live `Receiver`s and `Worker`s.
    receivers: AtomicUsize,
    /// Set when the last sender is gone.
    closed: AtomicBool,
    lost_wakeups: AtomicU64,
}

/// Sends items to the workers, through a queue of its own: one per thread.
pub struct Sender<T> {
    shared: Arc<Shared<T>>,
    queue: spmc::Producer<(T, Instant)>,
}

/// The receiving end, before a worker thread registers with it
/// (`register`).
pub struct Receiver<T> {
    shared: Arc<Shared<T>>,
}

/// A worker thread's end of the queues.
pub struct Worker<T> {
    shared: Arc<Shared<T>>,
    word: usize,
    bit: u64,
    /// The queue to look at first.
    next: Cell<usize>,
}

/// A send failed because there are no receivers left: the item back.
#[derive(Debug)]
pub struct SendError<T>(pub T);

impl<T> SendError<T> {
    pub fn into_inner(self) -> T {
        self.0
    }
}

/// Queues for `senders` senders of `capacity` items each, and up to
/// `workers` workers.
pub fn bounded<T>(
    capacity: usize,
    senders: usize,
    workers: usize,
) -> (Vec<Sender<T>>, Receiver<T>) {
    let (producers, queues): (Vec<_>, Vec<_>) =
        (0..senders).map(|_| spmc::bounded(capacity)).unzip();
    let shared = Arc::new(Shared {
        queues: queues.into(),
        sleeping: (0..workers.div_ceil(64))
            .map(|_| AtomicU64::new(0))
            .collect(),
        threads: (0..workers).map(|_| OnceLock::new()).collect(),
        registered: AtomicUsize::new(0),
        senders: AtomicUsize::new(senders),
        receivers: AtomicUsize::new(1),
        closed: AtomicBool::new(false),
        lost_wakeups: AtomicU64::new(0),
    });
    let senders = producers
        .into_iter()
        .map(|queue| Sender {
            shared: shared.clone(),
            queue,
        })
        .collect();
    (senders, Receiver { shared })
}

impl<T> Shared<T> {
    /// Claim one sleeping worker, if any, and wake it.
    fn wake_one(&self) {
        for (w, word) in self.sleeping.iter().enumerate() {
            let mut bits = word.load(Ordering::Relaxed);
            while bits != 0 {
                let bit = bits.isolate_lowest_one();
                let before = word.fetch_and(!bit, Ordering::Acquire);
                if before & bit != 0 {
                    self.unpark(w * 64 + bit.trailing_zeros() as usize);
                    return;
                }
                // someone else claimed it, or it woke up: the others
                bits = before & !bit;
            }
        }
    }

    /// Wake every sleeping worker.
    fn wake_all(&self) {
        for (w, word) in self.sleeping.iter().enumerate() {
            let mut bits = word.swap(0, Ordering::Acquire);
            while bits != 0 {
                self.unpark(w * 64 + bits.trailing_zeros() as usize);
                bits &= bits - 1;
            }
        }
    }

    fn unpark(&self, worker: usize) {
        // a worker sets its bit only once registered, and the bit's
        // release/acquire carries the thread
        self.threads[worker]
            .get()
            .expect("a sleeping worker is registered")
            .unpark();
    }

    /// An item from any queue, looking first at `next`, which then moves
    /// past the queue the item came from (round robin, so that no queue
    /// starves with fewer workers than queues).
    fn pop(&self, next: &Cell<usize>) -> Option<(T, Instant)> {
        let n = self.queues.len();
        let start = next.get();
        for k in 0..n {
            let q = (start + k) % n;
            if let Some(item) = self.queues[q].pop() {
                next.set((q + 1) % n);
                return Some(item);
            }
        }
        None
    }
}

impl<T> Sender<T> {
    /// Send an item, and wake a worker if all are asleep. If the queue is
    /// full, wait for room.
    pub fn send(&mut self, item: T) -> Result<(), SendError<T>> {
        let s = &*self.shared;
        let mut stamped = (item, Instant::now());
        loop {
            if s.receivers.load(Ordering::Acquire) == 0 {
                return Err(SendError(stamped.0));
            }
            match self.queue.push(stamped) {
                Ok(()) => break,
                Err(back) => {
                    stamped = back;
                    #[cfg(not(loom))]
                    thread::sleep(FULL_BACKOFF);
                    #[cfg(loom)]
                    thread::yield_now();
                }
            }
        }
        // see the module: the push, then the sleeping bits
        fence(Ordering::SeqCst);
        s.wake_one();
        Ok(())
    }
}

impl<T> Drop for Sender<T> {
    fn drop(&mut self) {
        let s = &*self.shared;
        // AcqRel: the last sender's `closed` comes after every push
        if s.senders.fetch_sub(1, Ordering::AcqRel) == 1 {
            s.closed.store(true, Ordering::Release);
            // as for an item: `closed`, then the sleeping bits
            fence(Ordering::SeqCst);
            s.wake_all();
        }
    }
}

impl<T> Receiver<T> {
    /// Register the current thread as a worker.
    ///
    /// # Panics
    ///
    /// If more workers register than the queue was made for.
    pub fn register(&self) -> Worker<T> {
        let s = &*self.shared;
        let index = s.registered.fetch_add(1, Ordering::Relaxed);
        assert!(
            index < s.threads.len(),
            "more workers than the work queue was made for"
        );
        let _ = s.threads[index].set(thread::current());
        s.receivers.fetch_add(1, Ordering::Relaxed);
        Worker {
            shared: self.shared.clone(),
            word: index / 64,
            bit: 1 << (index % 64),
            // spread the workers' first looks over the queues
            next: Cell::new(index % s.queues.len().max(1)),
        }
    }

    /// An item if there is one, without waiting (for tests).
    #[cfg(test)]
    pub fn try_recv(&self) -> Option<T> {
        self.shared.pop(&Cell::new(0)).map(|(item, _)| item)
    }
}

impl<T> Clone for Receiver<T> {
    fn clone(&self) -> Self {
        self.shared.receivers.fetch_add(1, Ordering::Relaxed);
        Receiver {
            shared: self.shared.clone(),
        }
    }
}

impl<T> Drop for Receiver<T> {
    fn drop(&mut self) {
        self.shared.receivers.fetch_sub(1, Ordering::Release);
    }
}

impl<T> Worker<T> {
    /// The next item, waiting for one; `None` once every sender is gone
    /// and the queues are empty.
    pub fn recv(&self) -> Option<T> {
        let s = &*self.shared;
        let sleeping = &s.sleeping[self.word];
        #[cfg(not(loom))]
        let backoff = crossbeam_utils::Backoff::new();
        loop {
            if let Some((item, _)) = s.pop(&self.next) {
                return Some(item);
            }
            if s.closed.load(Ordering::Acquire) {
                // no more pushes: empty stays empty
                return s.pop(&self.next).map(|(item, _)| item);
            }
            #[cfg(not(loom))]
            if !backoff.is_completed() {
                backoff.snooze();
                continue;
            }
            // see the module: the bit, then the queues (and `closed`)
            sleeping.fetch_or(self.bit, Ordering::Release);
            fence(Ordering::SeqCst);
            if let Some((item, _)) = s.pop(&self.next) {
                sleeping.fetch_and(!self.bit, Ordering::Relaxed);
                return Some(item);
            }
            if s.closed.load(Ordering::Acquire) {
                sleeping.fetch_and(!self.bit, Ordering::Relaxed);
                continue;
            }
            let slept = Instant::now();
            #[cfg(not(loom))]
            thread::park_timeout(PARK_TIMEOUT);
            #[cfg(loom)]
            thread::park();
            // still set: nobody claimed us (a timeout, a spurious wake-up,
            // or an unpark left over from an earlier claim)
            let claimed = sleeping.fetch_and(!self.bit, Ordering::Acquire) & self.bit == 0;
            if !claimed && let Some((item, sent)) = s.pop(&self.next) {
                self.check_lost(slept, sent);
                return Some(item);
            }
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = T> + '_ {
        std::iter::from_fn(|| self.recv())
    }

    /// An item sent while we slept, unclaimed, waited `LOST_AFTER`: every
    /// send while our bit was set should have claimed a worker that took
    /// it long before.
    fn check_lost(&self, slept: Instant, sent: Instant) {
        if sent < slept || sent.elapsed() < LOST_AFTER {
            return;
        }
        let count = self.shared.lost_wakeups.fetch_add(1, Ordering::Relaxed) + 1;
        crate::limited!(
            log::Level::Error,
            waited_ms = sent.elapsed().as_millis(),
            count = count;
            "BUG: a work item waited while a worker slept: a lost wake-up in the work \
             queue (or a badly overloaded system); packets are delayed by up to {} ms. \
             Please report this",
            PARK_TIMEOUT.as_millis()
        );
    }

    /// How many lost wake-ups the safety net caught.
    #[cfg(test)]
    fn lost_wakeups(&self) -> u64 {
        self.shared.lost_wakeups.load(Ordering::Relaxed)
    }
}

impl<T> Drop for Worker<T> {
    fn drop(&mut self) {
        self.shared.receivers.fetch_sub(1, Ordering::Release);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #[cfg(not(loom))]
    use super::*;

    /// Every item arrives exactly once, with many senders and workers,
    /// and the workers end when the senders do.
    #[cfg(not(loom))]
    fn stress(senders: usize, workers: usize, items: usize, capacity: usize, pause_every: usize) {
        // (far fewer under Miri, which interprets every step)
        let items = if cfg!(miri) { items.min(100) } else { items };
        let (txs, rx) = bounded::<usize>(capacity, senders, workers);
        let seen: Vec<_> = (0..senders * items)
            .map(|_| std::sync::atomic::AtomicBool::new(false))
            .collect();
        let lost = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..workers)
                .map(|_| {
                    let rx = rx.clone();
                    let seen = &seen;
                    scope.spawn(move || {
                        let worker = rx.register();
                        for item in worker.iter() {
                            assert!(!seen[item].swap(true, Ordering::Relaxed), "{item} twice");
                        }
                        worker.lost_wakeups()
                    })
                })
                .collect();
            drop(rx);
            for (s, mut tx) in txs.into_iter().enumerate() {
                scope.spawn(move || {
                    for i in 0..items {
                        tx.send(s * items + i).unwrap();
                        // let the workers fall asleep now and then
                        if pause_every > 0 && i % pause_every == 0 {
                            std::thread::sleep(Duration::from_micros(200));
                        }
                    }
                });
            }
            workers
                .into_iter()
                .map(|w| w.join().unwrap())
                .max()
                .unwrap()
        });
        assert!(seen.iter().all(|s| s.load(Ordering::Relaxed)));
        // (not under Miri: its threads take turns, on a virtual clock, so a
        // claimed worker may not run for "50 ms" while another one's
        // timeout takes the item; lost wake-ups are loom's to find)
        if !cfg!(miri) {
            assert_eq!(lost, 0);
        }
    }

    #[cfg(not(loom))]
    #[test]
    fn many_senders_and_workers_busy() {
        stress(4, 8, 50_000, 64, 0);
    }

    #[cfg(not(loom))]
    #[test]
    fn many_senders_and_workers_falling_asleep() {
        stress(4, 8, 2_000, 64, 3);
    }

    #[cfg(not(loom))]
    #[test]
    fn a_full_queue_and_one_worker() {
        stress(3, 1, 20_000, 2, 0);
    }

    #[cfg(not(loom))]
    #[test]
    fn fewer_workers_than_queues() {
        stress(6, 2, 10_000, 16, 5);
    }

    #[cfg(not(loom))]
    #[test]
    fn more_than_64_workers() {
        stress(2, 70, 5_000, 32, 7);
    }

    #[cfg(not(loom))]
    #[test]
    fn workers_end_when_the_senders_do() {
        let (mut txs, rx) = bounded::<u32>(4, 2, 2);
        let mut tx = txs.pop().unwrap();
        // a sender that never sends doesn't keep the workers either
        drop(txs);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..2)
                .map(|_| scope.spawn(|| rx.register().iter().count()))
                .collect();
            // the workers are asleep by now
            std::thread::sleep(Duration::from_millis(20));
            tx.send(1).unwrap();
            drop(tx);
            let total: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
            assert_eq!(total, 1);
        });
    }

    #[cfg(not(loom))]
    #[test]
    fn no_receivers_give_the_item_back() {
        let (mut txs, rx) = bounded::<u32>(4, 1, 1);
        drop(rx);
        assert_eq!(txs[0].send(7).unwrap_err().into_inner(), 7);
    }

    #[cfg(not(loom))]
    #[test]
    #[should_panic(expected = "more workers")]
    fn too_many_workers() {
        let (_txs, rx) = bounded::<u32>(4, 1, 1);
        let _a = rx.register();
        let _b = rx.register();
    }

    /// The safety net: a worker that slept through an item (simulated by
    /// pushing behind the queue's back) finds it after `PARK_TIMEOUT`, and
    /// counts it.
    ///
    /// Each attempt waits until the worker is asleep, then pushes. On a
    /// slow machine the worker may still take an item uncounted (its park
    /// timed out less than `LOST_AFTER` after the push, or it was
    /// descheduled before parking); then the next attempt tries again.
    #[cfg(not(loom))]
    #[test]
    fn the_safety_net_catches_a_lost_wakeup() {
        const ATTEMPTS: u32 = 10;
        let (mut txs, rx) = bounded::<u32>(4, 1, 1);
        let (results_tx, results) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let worker = rx.register();
                for _ in 0..ATTEMPTS {
                    let item = worker.recv();
                    let lost = worker.lost_wakeups();
                    results_tx.send((item, lost)).unwrap();
                    if lost > 0 {
                        break;
                    }
                }
            });
            let tx = &mut txs[0];
            let shared = tx.shared.clone();
            for attempt in 0..ATTEMPTS {
                let deadline = Instant::now() + Duration::from_secs(10);
                while shared.sleeping[0].load(Ordering::Acquire) & 1 == 0 {
                    assert!(Instant::now() < deadline, "the worker never slept");
                    std::thread::yield_now();
                }
                // pushed without the fence and wake-up of `send`
                let sent = Instant::now();
                tx.queue.push((attempt, sent)).unwrap();
                let (item, lost) = results.recv().unwrap();
                assert_eq!(item, Some(attempt));
                if lost > 0 {
                    assert_eq!(lost, 1);
                    assert!(sent.elapsed() >= LOST_AFTER);
                    return;
                }
            }
            panic!("the safety net caught none of {ATTEMPTS} lost wake-ups");
        });
    }

    /// The model checked by loom, and the stand-in for `util::spmc`.
    #[cfg(loom)]
    pub(crate) mod loom {
        use std::sync::Mutex;

        use loom::sync::{Arc, atomic::AtomicUsize};
        use std::sync::atomic::Ordering;

        const EMPTY: usize = 0;
        const WRITING: usize = 1;
        const FULL: usize = 2;
        const TAKING: usize = 3;

        /// A bounded queue (not FIFO) with `util::spmc`'s guarantees and
        /// no more: a push releases its item, a pop acquires it, an empty
        /// pop synchronizes with nothing. Loom sees only the states; the
        /// items are in std mutexes, which loom doesn't see (it runs one
        /// thread at a time), so they add no synchronization to the model.
        pub struct Queue<T> {
            slots: Box<[(AtomicUsize, Mutex<Option<T>>)]>,
        }

        /// `util::spmc::bounded`'s interface.
        pub fn bounded<T>(capacity: usize) -> (Producer<T>, Arc<Queue<T>>) {
            let queue = Arc::new(Queue::new(capacity));
            (
                Producer {
                    queue: queue.clone(),
                },
                queue,
            )
        }

        pub struct Producer<T> {
            queue: Arc<Queue<T>>,
        }

        impl<T> Producer<T> {
            pub fn push(&mut self, item: T) -> Result<(), T> {
                self.queue.push(item)
            }
        }

        impl<T> Queue<T> {
            fn new(capacity: usize) -> Queue<T> {
                Queue {
                    slots: (0..capacity)
                        .map(|_| (AtomicUsize::new(EMPTY), Mutex::new(None)))
                        .collect(),
                }
            }

            fn push(&self, item: T) -> Result<(), T> {
                for (state, value) in self.slots.iter() {
                    if state
                        .compare_exchange(EMPTY, WRITING, Ordering::Acquire, Ordering::Relaxed)
                        .is_ok()
                    {
                        *value.lock().unwrap() = Some(item);
                        state.store(FULL, Ordering::Release);
                        return Ok(());
                    }
                }
                Err(item)
            }

            pub fn pop(&self) -> Option<T> {
                for (state, value) in self.slots.iter() {
                    if state
                        .compare_exchange(FULL, TAKING, Ordering::Acquire, Ordering::Relaxed)
                        .is_ok()
                    {
                        let item = value.lock().unwrap().take();
                        state.store(EMPTY, Ordering::Release);
                        return item;
                    }
                }
                None
            }
        }

        /// Run `senders` senders of `items` items each, and `workers`
        /// workers. Every item must arrive while the queues are still open
        /// (closing them wakes every worker, which would hide a lost
        /// wake-up), and then every worker must end. Loom reports a
        /// deadlock if a worker sleeps forever.
        fn model(senders: usize, items: usize, workers: usize, capacity: usize) {
            let mut builder = loom::model::Builder::new();
            builder.preemption_bound = Some(3);
            builder.check(move || {
                let (mut txs, rx) = super::super::bounded::<usize>(capacity, senders, workers);
                let (arrived_tx, arrived) = loom::sync::mpsc::channel();
                let handles: Vec<_> = (0..workers)
                    .map(|_| {
                        let rx = rx.clone();
                        let arrived_tx = arrived_tx.clone();
                        loom::thread::spawn(move || {
                            for item in rx.register().iter() {
                                arrived_tx.send(item).unwrap();
                            }
                        })
                    })
                    .collect();
                drop(rx);
                // the first sender is this thread, which keeps the queues
                // open until everything arrived
                let mut tx = txs.remove(0);
                let sending: Vec<_> = txs
                    .into_iter()
                    .enumerate()
                    .map(|(s, mut tx)| {
                        loom::thread::spawn(move || {
                            for i in 0..items {
                                tx.send((s + 1) * items + i).unwrap();
                            }
                        })
                    })
                    .collect();
                for i in 0..items {
                    tx.send(i).unwrap();
                }
                let mut seen = vec![false; senders * items];
                for _ in 0..senders * items {
                    let item = arrived.recv().unwrap();
                    assert!(!std::mem::replace(&mut seen[item], true));
                }
                // only now: close the queues
                drop(tx);
                for s in sending {
                    s.join().unwrap();
                }
                for h in handles {
                    h.join().unwrap();
                }
            });
        }

        #[test]
        fn one_sender_one_worker() {
            model(1, 1, 1, 2);
        }

        #[test]
        fn two_senders_one_worker() {
            model(2, 1, 1, 2);
        }

        #[test]
        fn one_sender_two_workers() {
            model(1, 1, 2, 2);
        }

        #[test]
        fn two_senders_two_workers() {
            model(2, 1, 2, 2);
        }

        #[test]
        fn a_full_queue() {
            model(1, 2, 1, 1);
        }
    }
}
