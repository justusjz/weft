//! Keeping secrets out of core dumps and swap.
//!
//! Each backend offers:
//! - `no_dumps()`: keep the process's memory out of core dumps and away
//!   from debuggers of the same user, as far as the system allows
//! - `lock_all()`: lock all memory, also future allocations, so that none
//!   of it is swapped out; returns why it failed, if it did
//! - `LOCK_HINT`: what makes `lock_all` work, for messages
//! - `SWAP_ADVICE`: what to do if it doesn't, for the commands that handle
//!   keys briefly

pub use super::imp::memory::{LOCK_HINT, SWAP_ADVICE, lock_all, no_dumps};
