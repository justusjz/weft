//! The stop event: a pipe, whose read end `poll` sees as readable once
//! something was written to it: on macOS and iOS, which have no eventfd.

use std::{
    io,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
};

use nix::{
    fcntl::{FcntlArg, FdFlag, OFlag, fcntl},
    unistd::{pipe, write},
};

pub struct StopEvent {
    read: OwnedFd,
    write: OwnedFd,
}

impl StopEvent {
    pub fn new() -> io::Result<StopEvent> {
        let (read, write) = pipe()?;
        for fd in [&read, &write] {
            fcntl(fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
            fcntl(fd, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
        }
        Ok(StopEvent { read, write })
    }

    /// Never blocks: the pipe is never read, so after the first byte it
    /// stays readable (and a full pipe only refuses more bytes).
    pub fn set(&self) {
        let _ = write(&self.write, &[1]);
    }
}

impl AsFd for StopEvent {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.read.as_fd()
    }
}
