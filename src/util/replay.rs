//! Lock-free, thread-safe replay window of constant size.
//!
//! The window is split into slots. Each slot covers one "block" of
//! `SLOT_BITS` consecutive counters and is a single 128-bit atomic:
//! the upper 64 bits hold the block index (`counter / SLOT_BITS`), the
//! lower 64 bits a bitmap of which counters in that block were seen.
//! Block `b` always maps to slot `b % SLOTS`, so the slots together
//! cover the most recent `WINDOW_SIZE` counters.
//!
//! A slot only ever moves forward to newer blocks. Counters from a block
//! older than the one currently in its slot are rejected, which may
//! drop some fresh packets that arrive very late, but never accepts a
//! counter twice. Storing the full 64-bit block index means there is no
//! wraparound to reason about.
//!
//! On x86_64 and AArch64, `portable_atomic::AtomicU128` uses native
//! 128-bit compare-and-swap (CMPXCHG16B / LSE, detected at runtime).
//! Only CPUs lacking these fall back to a lock.

use portable_atomic::AtomicU128;
use std::sync::atomic::Ordering;

/// Number of counters covered by a single slot (bitmap width).
const SLOT_BITS: u64 = 64;
/// Total replay window size in packets. Must be a multiple of `SLOT_BITS`.
const WINDOW_SIZE: u64 = 4096;
const _: () = assert!(WINDOW_SIZE.is_multiple_of(SLOT_BITS));
/// The number of slots the replay window has.
const SLOTS: usize = (WINDOW_SIZE / SLOT_BITS) as usize;

pub struct ReplayWindow {
    slots: [AtomicU128; SLOTS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    /// Construct a new, empty replay window.
    pub fn new() -> ReplayWindow {
        ReplayWindow {
            // block 0 with an empty bitmap, so counters 0..SLOT_BITS
            // are fresh, and every slot moves forward on first use
            slots: [const { AtomicU128::new(0) }; SLOTS],
        }
    }

    /// Get the slot in which the given counter lands.
    fn slot_for(&self, counter: u64) -> &AtomicU128 {
        let block = counter / SLOT_BITS;
        &self.slots[(block % SLOTS as u64) as usize]
    }

    /// Pure function for updating a slot value to mark `counter`.
    /// Returns `Some(new_slot_value)` if the counter is fresh, and `None`
    /// if it was already marked or its block is older than the slot's.
    fn mark_in_slot(old_slot_value: u128, counter: u64) -> Option<u128> {
        let slot_block = (old_slot_value >> 64) as u64;
        let bitmap = old_slot_value as u64;
        let block = counter / SLOT_BITS;
        let bit = 1u64 << (counter % SLOT_BITS);
        if block < slot_block {
            // the slot already moved past this counter's block
            None
        } else if block > slot_block {
            // newer block, move the slot forward
            Some(((block as u128) << 64) | bit as u128)
        } else if bitmap & bit != 0 {
            // same block, already marked
            None
        } else {
            Some(((block as u128) << 64) | (bitmap | bit) as u128)
        }
    }

    /// Checks whether `counter` is fresh, without marking it. Use this
    /// as a cheap pre-check before authenticating a packet, to drop
    /// obvious duplicates early. Only `mark` decides whether a packet is
    /// accepted.
    #[must_use]
    pub fn is_fresh(&self, counter: u64) -> bool {
        let slot_value = self.slot_for(counter).load(Ordering::Relaxed);
        Self::mark_in_slot(slot_value, counter).is_some()
    }

    /// A lower bound for the highest counter marked so far, accurate to
    /// `SLOT_BITS`: the start of the newest block any slot holds. Reads
    /// every slot, so it's meant for occasional checks, not the data path.
    pub fn highest_block_start(&self) -> u64 {
        self.slots
            .iter()
            .map(|slot| (slot.load(Ordering::Relaxed) >> 64) as u64)
            .max()
            .unwrap_or(0)
            * SLOT_BITS
    }

    /// Atomically checks whether `counter` is fresh and marks it. Returns
    /// `true` exactly once per counter, even under concurrent calls.
    /// Only call this for authenticated packets, since marking moves the
    /// window forward.
    #[must_use]
    pub fn mark(&self, counter: u64) -> bool {
        self.slot_for(counter)
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                Self::mark_in_slot(old, counter)
            })
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn marks_each_counter_once() {
        let w = ReplayWindow::new();
        assert!(w.is_fresh(0));
        assert!(w.mark(0));
        assert!(!w.is_fresh(0));
        assert!(!w.mark(0));
        assert!(w.mark(1));
        assert!(w.mark(63));
        assert!(w.mark(64));
        assert!(!w.mark(63));
    }

    #[test]
    fn accepts_reordering_within_window() {
        let w = ReplayWindow::new();
        // mark a full window in reverse order
        for c in (0..WINDOW_SIZE).rev() {
            assert!(w.mark(c), "counter {c} should be fresh");
        }
        for c in 0..WINDOW_SIZE {
            assert!(!w.mark(c), "counter {c} should be a replay");
        }
    }

    #[test]
    fn rejects_counters_behind_window() {
        let w = ReplayWindow::new();
        assert!(w.mark(5));
        // moves slot 0 forward to block SLOTS, covering counter WINDOW_SIZE
        assert!(w.mark(WINDOW_SIZE));
        // counter 5 shares the slot but is from an older block
        assert!(!w.mark(5));
        // unseen but behind the window as well: dropped, which is allowed
        assert!(!w.mark(6));
        // other slots are unaffected
        assert!(w.mark(64));
    }

    #[test]
    fn handles_large_counters() {
        let w = ReplayWindow::new();
        let base = u64::MAX - WINDOW_SIZE + 1;
        for c in base..=u64::MAX {
            assert!(w.mark(c));
        }
        for c in base..=u64::MAX {
            assert!(!w.mark(c));
        }
        // far older counters are rejected
        assert!(!w.mark(0));
        assert!(!w.mark(1 << 40));
    }

    #[test]
    fn far_future_jump() {
        let w = ReplayWindow::new();
        assert!(w.mark(10));
        assert!(w.mark(100));
        // block 2^44 lands in slot 0, the same slot as counter 10
        assert!(w.mark(1 << 50));
        assert!(!w.mark(1 << 50));
        // slot 0 moved past block 0, so its old counters are rejected
        assert!(!w.mark(10));
        assert!(!w.mark(11));
        // slot 1 (counters 64..128) is untouched by the jump
        assert!(!w.mark(100));
        assert!(w.mark(101));
    }

    /// Deterministic xorshift, avoids pulling RNG APIs into tests.
    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    /// Random, mostly-increasing counters with duplicates and reordering:
    /// no counter may ever be accepted twice.
    #[test]
    fn never_accepts_duplicates_random() {
        let w = ReplayWindow::new();
        let mut accepted = std::collections::HashSet::new();
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        let mut head = 0u64;
        for _ in 0..200_000 {
            let r = xorshift(&mut rng);
            head += r % 4;
            // jitter backwards up to twice the window, so some counters
            // fall behind it
            let back = xorshift(&mut rng) % (2 * WINDOW_SIZE);
            let c = head.saturating_sub(back);
            if w.mark(c) {
                assert!(accepted.insert(c), "counter {c} accepted twice");
            }
        }
    }

    #[test]
    fn concurrent_mark_accepts_exactly_once() {
        const THREADS: usize = 8;
        const COUNTERS: u64 = 100_000;
        let w = ReplayWindow::new();
        let accepted: Vec<AtomicUsize> = (0..COUNTERS).map(|_| AtomicUsize::new(0)).collect();
        std::thread::scope(|s| {
            for t in 0..THREADS {
                let w = &w;
                let accepted = &accepted;
                s.spawn(move || {
                    // all threads walk the same counters with slightly
                    // different local orders, to provoke CAS races
                    let mut rng = 0x1234_5678 + t as u64;
                    let mut c = 0u64;
                    while c < COUNTERS {
                        let n = (xorshift(&mut rng) % 8).min(COUNTERS - c);
                        for i in (0..n).rev() {
                            if w.mark(c + i) {
                                accepted[(c + i) as usize].fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        c += n.max(1);
                    }
                });
            }
        });
        for (c, n) in accepted.iter().enumerate() {
            assert!(n.load(Ordering::Relaxed) <= 1, "counter {c} accepted twice");
        }
    }
}
