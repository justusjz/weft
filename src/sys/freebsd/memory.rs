//! Keeping secrets out of core dumps and swap on FreeBSD.
//!
//! As on Linux, much key material lives in memory we can't place
//! ourselves, so all memory is locked (`mlockall`), which needs root (or
//! `security.bsd.unprivileged_mlock` and a high enough memlock limit).

#![allow(unsafe_code)]

use std::io;

use nix::{
    errno::Errno,
    sys::{
        mman::{MlockAllFlags, mlockall},
        resource::{Resource, setrlimit},
    },
};

pub const LOCK_HINT: &str = "Run it as root, or raise the memlock limit.";

pub const SWAP_ADVICE: &str =
    "Run as root, or use a machine without swap (or with encrypted swap), especially for the CA.";

/// No core dumps, and no tracing by other processes (`PROC_TRACE_CTL`,
/// which keeps out debuggers of the same user; root's can still attach).
pub fn no_dumps() -> io::Result<()> {
    setrlimit(Resource::RLIMIT_CORE, 0, 0)?;
    let mut disable: libc::c_int = libc::PROC_TRACE_CTL_DISABLE;
    // SAFETY: PROC_TRACE_CTL takes a pointer to an int, which `disable` is
    let result = unsafe {
        libc::procctl(
            libc::P_PID,
            0,
            libc::PROC_TRACE_CTL,
            (&raw mut disable).cast(),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Lock all memory, also future allocations. Returns why it failed, if it
/// did.
pub fn lock_all() -> Result<(), &'static str> {
    mlockall(MlockAllFlags::MCL_CURRENT | MlockAllFlags::MCL_FUTURE).map_err(|e| match e {
        Errno::ENOMEM | Errno::EAGAIN => "the memlock limit is too low",
        Errno::EPERM => "not permitted",
        _ => e.desc(),
    })
}
