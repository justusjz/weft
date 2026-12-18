//! The WebSocket connections' TCP sockets: waiting for many of them with
//! `poll`, and keeping what the kernel queues for sending small.

use std::{io, net::TcpStream, os::fd::AsFd, time::Duration};

use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, PollTimeout, poll},
};

/// A socket to wait for, and what it turned out to be ready for.
pub type PollEntry<'a> = PollFd<'a>;

pub fn entry(socket: &impl AsFd, read: bool, write: bool) -> PollEntry<'_> {
    let mut flags = PollFlags::empty();
    if read {
        flags |= PollFlags::POLLIN;
    }
    if write {
        flags |= PollFlags::POLLOUT;
    }
    PollFd::new(socket.as_fd(), flags)
}

fn has(entry: &PollEntry, flags: PollFlags) -> bool {
    entry.revents().is_some_and(|r| r.intersects(flags))
}

/// Readable, or closed or failed (a read then says which).
pub fn readable(entry: &PollEntry) -> bool {
    has(
        entry,
        PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR,
    )
}

/// Writable, or failed (a write then says so).
pub fn writable(entry: &PollEntry) -> bool {
    has(entry, PollFlags::POLLOUT | PollFlags::POLLERR)
}

/// Wait until one of `entries` is ready, or `timeout` has passed.
pub fn wait(entries: &mut [PollEntry], timeout: Duration) -> io::Result<()> {
    let timeout = PollTimeout::try_from(timeout).unwrap_or(PollTimeout::MAX);
    match poll(entries, timeout) {
        Ok(_) | Err(Errno::EINTR) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Keep at most `bytes` that the peer hasn't been sent yet queued in the
/// kernel (`TCP_NOTSENT_LOWAT`), where the system has that (Linux);
/// elsewhere, nothing.
#[allow(unsafe_code)]
pub fn limit_unsent(socket: &TcpStream, bytes: u32) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let fd = socket.as_fd();
        let value = bytes as libc::c_int;
        // SAFETY: a descriptor borrowed for the call, and an int option
        // with its size
        let r = unsafe {
            libc::setsockopt(
                std::os::fd::AsRawFd::as_raw_fd(&fd),
                libc::IPPROTO_TCP,
                libc::TCP_NOTSENT_LOWAT,
                (&value as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = (socket, bytes);
    Ok(())
}

/// Raise the soft limit of open descriptors to the hard limit (often 1024
/// and far more), and return it: every connection takes one, and running
/// out would also starve the local API.
pub fn descriptor_limit() -> u64 {
    use nix::sys::resource::{Resource, getrlimit, setrlimit};
    let Ok((soft, hard)) = getrlimit(Resource::RLIMIT_NOFILE) else {
        return 1024;
    };
    // macOS refuses more than OPEN_MAX for an unlimited hard limit
    let wanted = hard.min(1 << 20);
    let limit = if wanted > soft && setrlimit(Resource::RLIMIT_NOFILE, wanted, hard).is_ok() {
        wanted
    } else {
        soft
    };
    // rlim_t is u64 on Linux and macOS but i64 on FreeBSD
    #[allow(clippy::useless_conversion)]
    u64::try_from(limit).unwrap_or(1024)
}
