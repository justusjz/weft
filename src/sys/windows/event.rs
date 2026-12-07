//! The stop event: a manual-reset event object, which stays signaled once
//! set.

use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
    ptr,
};

use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent};

pub struct StopEvent(OwnedHandle);

impl StopEvent {
    pub fn new() -> io::Result<StopEvent> {
        Ok(StopEvent(new_event(true)?))
    }

    /// Never blocks.
    pub fn set(&self) {
        // SAFETY: the handle is a live event object, owned by `self`
        unsafe { SetEvent(self.0.as_raw_handle()) };
    }

    pub fn as_raw_handle(&self) -> RawHandle {
        self.0.as_raw_handle()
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
