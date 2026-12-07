//! Waiting with `poll`, on the sockets and the stop event's eventfd.

use std::{io, net::UdpSocket, os::fd::AsFd, time::Duration};

use arrayvec::ArrayVec;
use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, PollTimeout, poll},
};

use crate::sys::event::StopEvent;
use crate::sys::wait::Woken;

/// Nothing: `poll` takes the socket itself.
pub struct Readiness;

impl Readiness {
    pub fn new(_socket: &UdpSocket) -> io::Result<Readiness> {
        Ok(Readiness)
    }
}

/// Most sockets per call.
const MAX_SOCKETS: usize = 7;

pub fn wait(
    sockets: &[(&UdpSocket, &Readiness)],
    stop: &StopEvent,
    timeout: Option<Duration>,
) -> io::Result<Woken> {
    let timeout = match timeout {
        Some(t) => PollTimeout::try_from(t).unwrap_or(PollTimeout::MAX),
        None => PollTimeout::NONE,
    };
    assert!(sockets.len() <= MAX_SOCKETS, "too many sockets");
    let mut fds: ArrayVec<PollFd, { MAX_SOCKETS + 1 }> = sockets
        .iter()
        .map(|(s, _)| PollFd::new(s.as_fd(), PollFlags::POLLIN))
        .chain([PollFd::new(stop.as_fd(), PollFlags::POLLIN)])
        .collect();
    loop {
        match poll(&mut fds, timeout) {
            Ok(_) => break,
            Err(Errno::EINTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let (stop, sockets) = fds.split_last().unwrap();
    let has = |fd: &PollFd, flag| fd.revents().is_some_and(|r| r.contains(flag));
    Ok(Woken {
        stopped: has(stop, PollFlags::POLLIN),
        errors: sockets.iter().any(|fd| has(fd, PollFlags::POLLERR)),
    })
}
