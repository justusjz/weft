//! Keeping secrets out of core dumps and swap on Linux (and Android).
//!
//! Most key material lives inside aws-lc and the post-quantum crates, in
//! memory we can't place ourselves, so locking only our own buffers would
//! miss it: the only complete way is to lock all memory. That needs
//! `CAP_IPC_LOCK` (or root), since the memlock limit counts all mapped
//! memory.

use std::io;

use nix::{
    errno::Errno,
    sys::{
        mman::{MlockAllFlags, mlockall},
        prctl,
    },
};

pub const LOCK_HINT: &str = "Run it as root or with CAP_IPC_LOCK (Docker: --cap-add IPC_LOCK), \
                             or raise the memlock limit.";

pub const SWAP_ADVICE: &str = "Run as root or with CAP_IPC_LOCK, or use a machine without swap (or \
                               with encrypted swap), especially for the CA.";

/// No core dumps, and no ptrace by other processes of the same user.
pub fn no_dumps() -> io::Result<()> {
    prctl::set_dumpable(false)?;
    Ok(())
}

/// Lock all memory, also future allocations (each page once it's used).
/// Returns why it failed, if it did.
pub fn lock_all() -> Result<(), &'static str> {
    let flags = MlockAllFlags::MCL_CURRENT
        | MlockAllFlags::MCL_FUTURE
        | MlockAllFlags::from_bits_retain(libc::MCL_ONFAULT);
    mlockall(flags).map_err(|e| match e {
        Errno::ENOMEM => "the memlock limit is too low",
        Errno::EPERM => "not permitted",
        _ => e.desc(),
    })
}
