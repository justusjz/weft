//! The stop event, in two forms, both of which stay set once set:
//! - a manual-reset event object, for waiting with
//!   `WaitForMultipleObjects` (Wintun's read event)
//! - a loopback UDP socket connected to itself, which receives one
//!   datagram when set and is never read, so that it stays readable, for
//!   waiting with `WSAPoll` (which only takes sockets). libuv and Python's
//!   asyncio wake up `select`/`WSAPoll` on Windows the same way.

use std::{
    io,
    net::{Ipv4Addr, UdpSocket},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
    ptr,
};

use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent};

pub struct StopEvent {
    event: OwnedHandle,
    waker: UdpSocket,
}

impl StopEvent {
    pub fn new() -> io::Result<StopEvent> {
        let waker = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        // only datagrams from itself get through
        waker.connect(waker.local_addr()?)?;
        Ok(StopEvent {
            event: new_event(true)?,
            waker,
        })
    }

    /// Never blocks: a datagram to a socket with room for it.
    pub fn set(&self) {
        // SAFETY: the handle is a live event object, owned by `self`
        unsafe { SetEvent(self.event.as_raw_handle()) };
        let _ = self.waker.send(&[0]);
    }

    /// Signaled once set.
    #[allow(dead_code)] // for Wintun
    pub fn as_raw_handle(&self) -> RawHandle {
        self.event.as_raw_handle()
    }

    /// Readable once set.
    pub fn waker(&self) -> &UdpSocket {
        &self.waker
    }
}

/// A new, unnamed, unsignaled event object: manual-reset (stays signaled
/// until reset) or auto-reset (reset by the wait that sees it).
pub fn new_event(manual_reset: bool) -> io::Result<OwnedHandle> {
    // SAFETY: no security attributes and no name, both optional
    let handle = unsafe { CreateEventW(ptr::null(), manual_reset.into(), 0, ptr::null()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new handle that nothing else owns
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}
