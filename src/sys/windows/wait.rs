//! Waiting with `WSAPoll`, on the sockets and the stop event's waker
//! socket. Sockets keep their mode: the data plane's stay blocking, so
//! that a send waits for room in the socket's buffer, as on Linux.

use std::{io, net::UdpSocket, os::windows::io::AsRawSocket, time::Duration};

use arrayvec::ArrayVec;
use windows_sys::Win32::Networking::WinSock::{
    POLLRDNORM, SOCKET, SOCKET_ERROR, WSAGetLastError, WSAPOLLFD, WSAPoll,
};

use super::event::StopEvent;
use crate::sys::wait::Woken;

/// Most sockets per call.
const MAX_SOCKETS: usize = 7;

/// Nothing: `WSAPoll` takes the socket itself.
pub struct Readiness;

impl Readiness {
    pub fn new(_socket: &UdpSocket) -> io::Result<Readiness> {
        Ok(Readiness)
    }
}

pub fn wait(
    sockets: &[(&UdpSocket, &Readiness)],
    stop: &StopEvent,
    timeout: Option<Duration>,
) -> io::Result<Woken> {
    assert!(sockets.len() <= MAX_SOCKETS, "too many sockets");
    let mut fds: ArrayVec<WSAPOLLFD, { MAX_SOCKETS + 1 }> = sockets
        .iter()
        .map(|(s, _)| *s)
        .chain([stop.waker()])
        .map(|s| WSAPOLLFD {
            fd: s.as_raw_socket() as SOCKET,
            events: POLLRDNORM,
            revents: 0,
        })
        .collect();
    let timeout = match timeout {
        // rounded up, so as not to wake up before it has passed
        Some(t) => i32::try_from(t.as_nanos().div_ceil(1_000_000)).unwrap_or(i32::MAX),
        None => -1,
    };
    poll(&mut fds, timeout)?;
    Ok(Woken {
        stopped: fds.last().unwrap().revents & POLLRDNORM != 0,
        // Windows queues no errors to read
        errors: false,
    })
}

/// Whether `socket` has something to receive right now.
pub fn readable(socket: &UdpSocket) -> io::Result<bool> {
    let mut fds = [WSAPOLLFD {
        fd: socket.as_raw_socket() as SOCKET,
        events: POLLRDNORM,
        revents: 0,
    }];
    poll(&mut fds, 0)?;
    Ok(fds[0].revents & POLLRDNORM != 0)
}

fn poll(fds: &mut [WSAPOLLFD], timeout: i32) -> io::Result<()> {
    // SAFETY: live structs for live sockets, as many as passed
    if unsafe { WSAPoll(fds.as_mut_ptr(), fds.len() as u32, timeout) } == SOCKET_ERROR {
        // SAFETY: no preconditions
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}
