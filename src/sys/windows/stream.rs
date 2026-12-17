//! The WebSocket connections' TCP sockets: waiting for many of them with
//! `WSAPoll`, as the data plane's UDP sockets (see `wait`).
//!
//! `WSAPoll` reports a connect that failed (with `POLLHUP | POLLERR`) only
//! since Windows 10 2004; before, such a connection waits for its setup
//! timeout.

#![allow(unsafe_code)]

use std::{
    io,
    marker::PhantomData,
    net::TcpStream,
    os::windows::io::{AsRawSocket, AsSocket, BorrowedSocket},
    time::Duration,
};

use windows_sys::Win32::Networking::WinSock::{
    POLLERR, POLLHUP, POLLRDNORM, POLLWRNORM, SOCKET, SOCKET_ERROR, WSAPOLLFD, WSAPoll,
};

/// A socket to wait for, and what it turned out to be ready for: a
/// `WSAPOLLFD` that borrows its socket, so that a slice of them is an
/// array of `WSAPOLLFD`s.
#[repr(transparent)]
pub struct PollEntry<'a> {
    fd: WSAPOLLFD,
    socket: PhantomData<BorrowedSocket<'a>>,
}

pub fn entry(socket: &impl AsSocket, read: bool, write: bool) -> PollEntry<'_> {
    // (WSAPoll refuses flags it doesn't know in events, like POLLPRI)
    let mut events = 0;
    if read {
        events |= POLLRDNORM;
    }
    if write {
        events |= POLLWRNORM;
    }
    PollEntry {
        fd: WSAPOLLFD {
            fd: socket.as_socket().as_raw_socket() as SOCKET,
            events,
            revents: 0,
        },
        socket: PhantomData,
    }
}

/// Readable, or closed or failed (a read then says which).
pub fn readable(entry: &PollEntry) -> bool {
    entry.fd.revents & (POLLRDNORM | POLLHUP | POLLERR) != 0
}

/// Writable, or failed (a write then says so).
pub fn writable(entry: &PollEntry) -> bool {
    entry.fd.revents & (POLLWRNORM | POLLHUP | POLLERR) != 0
}

/// Wait until one of `entries` is ready, or `timeout` has passed.
pub fn wait(entries: &mut [PollEntry], timeout: Duration) -> io::Result<()> {
    // rounded up, so as not to wake up before it has passed
    let timeout = i32::try_from(timeout.as_nanos().div_ceil(1_000_000)).unwrap_or(i32::MAX);
    let Ok(count) = u32::try_from(entries.len()) else {
        return Err(io::Error::other("too many sockets to wait for"));
    };
    // SAFETY: `PollEntry` is a transparent `WSAPOLLFD` (its other field
    // is zero-sized), so the slice is an array of `count` of them, each
    // for a socket borrowed for as long as the entry lives
    let r = unsafe { WSAPoll(entries.as_mut_ptr().cast::<WSAPOLLFD>(), count, timeout) };
    if r == SOCKET_ERROR {
        // (WSAGetLastError is GetLastError)
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Nothing: Windows has no `TCP_NOTSENT_LOWAT`.
pub fn limit_unsent(_socket: &TcpStream, _bytes: u32) -> io::Result<()> {
    Ok(())
}

/// Windows has no small per-process limit of sockets.
pub fn descriptor_limit() -> u64 {
    u64::MAX
}
