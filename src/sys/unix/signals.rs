//! Signals on Linux: SIGINT and SIGTERM stop, SIGHUP reloads.

use std::io;

use signal_hook::{
    consts::{SIGHUP, SIGINT, SIGTERM},
    iterator,
};

use crate::sys::signals::Signal;

pub struct Signals(iterator::Signals);

pub struct Handle(iterator::Handle);

impl Signals {
    /// Needs a socket pair and signal handlers: before the sandbox.
    pub fn new() -> io::Result<Signals> {
        Ok(Signals(iterator::Signals::new([SIGINT, SIGTERM, SIGHUP])?))
    }

    pub fn handle(&self) -> Handle {
        Handle(self.0.handle())
    }

    pub fn forever(&mut self) -> impl Iterator<Item = Signal> + '_ {
        self.0.forever().map(|signal| match signal {
            SIGHUP => Signal::Reload,
            SIGINT => Signal::Stop("SIGINT"),
            SIGTERM => Signal::Stop("SIGTERM"),
            _ => Signal::Stop("?"),
        })
    }
}

impl Handle {
    pub fn close(&self) {
        self.0.close();
    }
}

/// (Before `Signals::new()`, this ends the process, which is as well.)
pub fn stop_self() {
    let _ = nix::sys::signal::kill(nix::unistd::Pid::this(), nix::sys::signal::SIGTERM);
}

/// In the node (see `node::privsep`): leave signals to the parent. Nothing
/// to do: the node is in a process group of its own, so the terminal's
/// signals don't reach it.
pub fn leave_to_parent() -> io::Result<()> {
    Ok(())
}
