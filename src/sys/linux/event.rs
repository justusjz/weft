//! The stop event: an eventfd, which `poll` sees as readable once set.

use std::{
    io,
    os::fd::{AsFd, BorrowedFd},
};

use nix::sys::eventfd::{EfdFlags, EventFd};

pub struct StopEvent(EventFd);

impl StopEvent {
    pub fn new() -> io::Result<StopEvent> {
        Ok(StopEvent(EventFd::from_flags(
            EfdFlags::EFD_CLOEXEC | EfdFlags::EFD_NONBLOCK,
        )?))
    }

    /// Never blocks: the eventfd is never read, so after the first write
    /// its counter only grows, and it stays readable.
    pub fn set(&self) {
        let _ = self.0.write(1);
    }
}

impl AsFd for StopEvent {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}
