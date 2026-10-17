//! This file implements a lock-free, thread-safe replay window of
//! a constant size, using atomic operations on 64-bit integers.

use std::sync::atomic::{AtomicU64, Ordering};

/// Each replay window slot carries 32 bits of replay window.
const REPLAY_SLOT_SIZE: u32 = 32;
/// Total replay window size should be 4096 packets. Must be a multiple of 32.
const REPLAY_WINDOW_SIZE: u32 = 4096;
const _: () = assert!(REPLAY_WINDOW_SIZE % REPLAY_SLOT_SIZE == 0);
/// The number of slots the replay window has.
const REPLAY_SLOTS: usize = (REPLAY_WINDOW_SIZE / REPLAY_SLOT_SIZE) as usize;

pub struct ReplayWindow {
    slots: [AtomicU64; REPLAY_SLOTS],
}

impl ReplayWindow {
    /// Construct a new replay window of constant size.
    pub fn new() -> ReplayWindow {
        ReplayWindow {
            slots: [const { AtomicU64::new(0) }; REPLAY_SLOTS],
        }
    }

    /// Get a reference to the slot in which the given nonce would land.
    fn slot_for(&self, nonce: u32) -> &AtomicU64 {
        // calculate which slot this nonce belongs to
        let offset_in_window = nonce % REPLAY_WINDOW_SIZE;
        let slot_idx = (offset_in_window / REPLAY_SLOT_SIZE) as usize;
        &self.slots[slot_idx]
    }

    /// Pure function for updating a slot value to mark the current nonce.
    /// Returns Some(new_slot_value) if the nonce is marked, and None if
    /// the nonce was already marked before or is too old.
    fn mark_in_slot(old_slot_value: u64, nonce: u32) -> Option<u64> {
        let old_slot_begin = (old_slot_value >> 32) as u32;
        if nonce < old_slot_begin {
            // nonce is already before the current window, not fresh
            return None;
        }
        // can't underflow due to check above
        let old_offset_in_bitmap = nonce - old_slot_begin;
        if old_offset_in_bitmap >= REPLAY_SLOT_SIZE {
            // nonce is in the future, after current window, move the slot to cover this
            let new_offset_in_bitmap = nonce % REPLAY_SLOT_SIZE;
            let new_slot_begin = nonce - new_offset_in_bitmap;
            // construct the new slot value: new offset in most significant 32 bit,
            // bitmap 0 everywhere except for current nonce
            let new_slot_value = ((new_slot_begin as u64) << 32) | (0x1u64 << new_offset_in_bitmap);
            return Some(new_slot_value);
        }
        let bitmap = (old_slot_value & 0xffff_ffff) as u32;
        let bitmap_entry = (bitmap >> old_offset_in_bitmap) & 0x1u32;
        if bitmap_entry == 1 {
            // already marked, not fresh anymore
            return None;
        }
        // update the bitmap
        let new_slot_value =
            ((old_slot_begin as u64) << 32) | (bitmap as u64) | (0x1u64 << old_offset_in_bitmap);
        Some(new_slot_value)
    }

    /// Checks that this nonce is fresh, i.e., that no packet using
    /// this nonce has been received yet. This does not mark the nonce,
    /// use `mark` for that. This function can be used to quickly reject
    /// packets that are obviously duplicates. To ensure that only one
    /// packet is accepted for a nonce, use `mark`, which marks and returns
    /// the result atomically.
    #[must_use]
    pub fn is_fresh(&self, nonce: u32) -> bool {
        let slot_value = self.slot_for(nonce).load(Ordering::Relaxed);
        Self::mark_in_slot(slot_value, nonce).is_some()
    }

    /// Checks if the nonce is fresh, i.e., that no packet using this
    /// nonce has been received yet. If it is not fresh, it returns
    /// false. Otherwise, it marks the nonce, and returns true. This happens
    /// atomically.
    #[must_use]
    pub fn mark(&self, nonce: u32) -> bool {
        self.slot_for(nonce)
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |old_slot_value| {
                Self::mark_in_slot(old_slot_value, nonce)
            })
            .is_ok()
    }
}
