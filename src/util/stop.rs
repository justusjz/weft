//! Stopping the node's threads.
//!
//! Threads that block in `poll` add the stop descriptor (an eventfd) to
//! what they wait for: stopping makes it readable, and it stays readable.
//! Threads that are busy check the flag between batches, which costs one
//! atomic load.

use std::{
    io,
    os::fd::{AsFd, BorrowedFd},
    sync::atomic::{AtomicBool, Ordering},
};

use nix::sys::eventfd::{EfdFlags, EventFd};

pub struct Stop {
    flag: AtomicBool,
    fd: EventFd,
}

impl Stop {
    pub fn new() -> io::Result<Stop> {
        Ok(Stop {
            flag: AtomicBool::new(false),
            fd: EventFd::from_flags(EfdFlags::EFD_CLOEXEC | EfdFlags::EFD_NONBLOCK)?,
        })
    }

    /// Tell every thread to stop. Never blocks: the eventfd is never read,
    /// so after the first write its counter only grows.
    pub fn stop(&self) {
        self.flag.store(true, Ordering::Release);
        let _ = self.fd.write(1);
    }

    pub fn is_stopped(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }
}

impl AsFd for Stop {
    /// Readable once stopped, for `poll`.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};

    #[test]
    fn stop_wakes_poll_and_stays_readable() {
        let stop = Stop::new().unwrap();
        let readable = |stop: &Stop| {
            let mut fds = [PollFd::new(stop.as_fd(), PollFlags::POLLIN)];
            poll(&mut fds, PollTimeout::ZERO).unwrap() == 1
        };
        assert!(!stop.is_stopped());
        assert!(!readable(&stop));
        std::thread::scope(|s| {
            s.spawn(|| {
                let mut fds = [PollFd::new(stop.as_fd(), PollFlags::POLLIN)];
                poll(&mut fds, PollTimeout::NONE).unwrap();
            });
            stop.stop();
        });
        assert!(stop.is_stopped());
        stop.stop();
        assert!(readable(&stop));
    }
}
