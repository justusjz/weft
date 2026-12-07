//! Keeping secrets out of core dumps and swap on macOS.
//!
//! macOS has no `mlockall`, and `mlock` only locks the regions it's given,
//! while much key material lives in memory we don't place ourselves.
//! Running a node therefore requires `lock_memory = false` here. macOS
//! encrypts its swap, though, so keys swapped out aren't readable from the
//! disk.

#![allow(unsafe_code)]

use std::io;

use nix::sys::resource::{Resource, setrlimit};

pub const LOCK_HINT: &str = "Locking memory isn't supported on macOS yet.";

pub const SWAP_ADVICE: &str = "macOS encrypts its swap, so keys swapped out aren't readable from \
                               the disk.";

/// No core dumps, and no debugger attaching (`PT_DENY_ATTACH`, which also
/// keeps root's debuggers out).
pub fn no_dumps() -> io::Result<()> {
    setrlimit(Resource::RLIMIT_CORE, 0, 0)?;
    // SAFETY: PT_DENY_ATTACH takes no address or data
    if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn lock_all() -> Result<(), &'static str> {
    Err("not supported on macOS yet")
}
