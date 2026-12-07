//! Keeping secrets out of core dumps and swap on Windows: nothing yet.
//! There is no equivalent of locking all memory; `VirtualLock` only locks
//! the regions it's given, and much key material lives on heaps we don't
//! control. Running a node therefore requires `lock_memory = false` here.

use std::io;

pub const LOCK_HINT: &str = "Locking memory isn't supported on Windows yet.";

pub const SWAP_ADVICE: &str = "Use a machine without a page file (or with an encrypted disk), \
                               especially for the CA.";

/// Nothing yet.
pub fn no_dumps() -> io::Result<()> {
    Ok(())
}

pub fn lock_all() -> Result<(), &'static str> {
    Err("not supported on Windows yet")
}
