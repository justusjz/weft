//! Waiting with `WaitForMultipleObjects`, on the sockets' events and the
//! stop event.

use std::{
    io,
    net::UdpSocket,
    os::windows::io::{AsRawHandle, AsRawSocket, OwnedHandle},
    time::Duration,
};

use arrayvec::ArrayVec;
use windows_sys::Win32::{
    Foundation::{HANDLE, WAIT_FAILED, WAIT_OBJECT_0},
    Networking::WinSock::{
        FD_READ, SOCKET, SOCKET_ERROR, WSAEnumNetworkEvents, WSAEventSelect, WSAGetLastError,
        WSANETWORKEVENTS,
    },
    System::Threading::{INFINITE, WaitForMultipleObjects, WaitForSingleObject},
};

use super::event::{StopEvent, new_event};
use crate::sys::wait::Woken;

/// Most sockets per call.
const MAX_SOCKETS: usize = 7;

/// An event the socket signals when there is something to receive
/// (`WSAEventSelect`). A socket has at most one such event: make one
/// `Readiness` per socket. This also makes the socket non-blocking.
pub struct Readiness {
    event: OwnedHandle,
    socket: SOCKET,
}

impl Readiness {
    pub fn new(socket: &UdpSocket) -> io::Result<Readiness> {
        let event = new_event(true)?;
        let raw = socket.as_raw_socket() as SOCKET;
        // SAFETY: a live socket and a live event; the socket only signals
        // the event, and `Readiness` keeps the event alive
        if unsafe { WSAEventSelect(raw, event.as_raw_handle() as isize, FD_READ as i32) }
            == SOCKET_ERROR
        {
            return Err(wsa_error());
        }
        Ok(Readiness { event, socket: raw })
    }

    /// Reset the event: it's signaled again once there is something new to
    /// receive, or if something is still waiting after the next receive.
    fn reset(&self) -> io::Result<()> {
        let mut events = WSANETWORKEVENTS {
            lNetworkEvents: 0,
            iErrorCode: [0; 10],
        };
        // SAFETY: a live socket and event, and a live struct to write to
        if unsafe {
            WSAEnumNetworkEvents(
                self.socket,
                self.event.as_raw_handle() as isize,
                &mut events,
            )
        } == SOCKET_ERROR
        {
            return Err(wsa_error());
        }
        Ok(())
    }
}

fn wsa_error() -> io::Error {
    // SAFETY: no preconditions
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

pub fn wait(
    sockets: &[(&UdpSocket, &Readiness)],
    stop: &StopEvent,
    timeout: Option<Duration>,
) -> io::Result<Woken> {
    assert!(sockets.len() <= MAX_SOCKETS, "too many sockets");
    let handles: ArrayVec<HANDLE, { MAX_SOCKETS + 1 }> = sockets
        .iter()
        .map(|(_, r)| r.event.as_raw_handle())
        .chain([stop.as_raw_handle()])
        .collect();
    let timeout = match timeout {
        // rounded up, so as not to wake up before it has passed
        Some(t) => u32::try_from(t.as_nanos().div_ceil(1_000_000))
            .unwrap_or(INFINITE - 1)
            .min(INFINITE - 1),
        None => INFINITE,
    };
    // SAFETY: live event handles, as many as passed
    let result =
        unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, timeout) };
    if result == WAIT_FAILED {
        return Err(io::Error::last_os_error());
    }
    for (_, readiness) in sockets {
        readiness.reset()?;
    }
    // SAFETY: a live event handle; a zero timeout only checks it
    let stopped = unsafe { WaitForSingleObject(stop.as_raw_handle(), 0) } == WAIT_OBJECT_0;
    Ok(Woken {
        stopped,
        // Windows queues no errors to read
        errors: false,
    })
}
