//! The stop event, in two forms, both of which stay set once set:
//! - a manual-reset event object, for waiting with
//!   `WaitForMultipleObjects` (Wintun's read event)
//! - a loopback UDP socket connected to itself, which receives one
//!   datagram when set and is never read, so that it stays readable, for
//!   waiting with `WSAPoll` (which only takes sockets). libuv and Python's
//!   asyncio wake up `select`/`WSAPoll` on Windows the same way.

#![allow(unsafe_code)]

use std::{
    io,
    net::{Ipv4Addr, UdpSocket},
    os::windows::io::{
        AsHandle, AsRawHandle, AsSocket, BorrowedHandle, BorrowedSocket, FromRawHandle, OwnedHandle,
    },
    ptr,
    time::Duration,
};

use windows_sys::Win32::{
    Foundation::{WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::Threading::{CreateEventW, INFINITE, ResetEvent, SetEvent, WaitForMultipleObjects},
};

pub struct StopEvent {
    event: Event,
    waker: UdpSocket,
}

impl StopEvent {
    pub fn new() -> io::Result<StopEvent> {
        let waker = connected_to_itself()?;
        Ok(StopEvent {
            event: Event::new(true)?,
            waker,
        })
    }

    /// Never blocks: a datagram to a socket with room for it.
    pub fn set(&self) {
        self.event.set();
        let _ = self.waker.send(&[0]);
    }

    /// Signaled once set.
    pub fn handle(&self) -> BorrowedHandle<'_> {
        self.event.as_handle()
    }

    /// Readable once set.
    pub fn waker(&self) -> &UdpSocket {
        &self.waker
    }
}

/// A loopback UDP socket connected to itself, for waking `WSAPoll`: only
/// datagrams from itself get through. Bound exclusively: Windows lets
/// another program bind the same port with SO_REUSEADDR otherwise, and
/// send from it (setting a `StopEvent`: a local user stopping Weft) or
/// take its datagrams.
pub fn connected_to_itself() -> io::Result<UdpSocket> {
    use socket2::{Domain, Socket, Type};
    use windows_sys::Win32::Networking::WinSock::{SO_EXCLUSIVEADDRUSE, SOL_SOCKET};
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    super::udp::set_int(&socket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1)?;
    socket.bind(&std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())?;
    let socket = UdpSocket::from(socket);
    socket.connect(socket.local_addr()?)?;
    Ok(socket)
}

/// For `WSAPoll`: the socket that is readable once set.
impl AsSocket for StopEvent {
    fn as_socket(&self) -> BorrowedSocket<'_> {
        self.waker.as_socket()
    }
}

/// An event object.
pub struct Event(OwnedHandle);

impl Event {
    /// A new, unnamed, unsignaled event object: manual-reset (stays
    /// signaled until reset) or auto-reset (reset by the wait that sees
    /// it).
    pub fn new(manual_reset: bool) -> io::Result<Event> {
        // SAFETY: no security attributes and no name, both optional
        let handle = unsafe { CreateEventW(ptr::null(), manual_reset.into(), 0, ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a new handle that nothing else owns
        Ok(Event(unsafe { OwnedHandle::from_raw_handle(handle) }))
    }

    pub fn set(&self) {
        // SAFETY: a live handle, owned by `self` (if it isn't an event,
        // the call fails)
        unsafe { SetEvent(self.0.as_raw_handle()) };
    }

    pub fn reset(&self) {
        // SAFETY: as in `set`
        unsafe { ResetEvent(self.0.as_raw_handle()) };
    }
}

/// An event someone else created (the privileged parent's, sent to the
/// node): calls fail if it's something else.
impl From<OwnedHandle> for Event {
    fn from(handle: OwnedHandle) -> Event {
        Event(handle)
    }
}

impl From<Event> for OwnedHandle {
    fn from(event: Event) -> OwnedHandle {
        event.0
    }
}

impl AsHandle for Event {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

/// Wait until one of `handles` (at most 64) is signaled, or `timeout` (if
/// any) is over: which one, or `None` after the timeout.
pub fn wait_any(
    handles: &[BorrowedHandle],
    timeout: Option<Duration>,
) -> io::Result<Option<usize>> {
    assert!(handles.len() <= 64, "too many handles to wait for");
    let raw: Vec<_> = handles.iter().map(|h| h.as_raw_handle()).collect();
    let ms = timeout.map_or(INFINITE, |t| {
        u32::try_from(t.as_millis()).unwrap_or(INFINITE - 1)
    });
    // SAFETY: live handles (borrowed for the call), as many as passed
    let woken = unsafe { WaitForMultipleObjects(raw.len() as u32, raw.as_ptr(), 0, ms) };
    match woken {
        WAIT_FAILED => Err(io::Error::last_os_error()),
        WAIT_TIMEOUT => Ok(None),
        w if (w.wrapping_sub(WAIT_OBJECT_0) as usize) < raw.len() => {
            Ok(Some((w - WAIT_OBJECT_0) as usize))
        }
        // abandoned mutexes, which we never wait for
        w => Err(io::Error::other(format!("unexpected wait result {w:#x}"))),
    }
}
