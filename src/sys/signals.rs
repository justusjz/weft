//! What tells a node on the command line to stop, or to reload its
//! configuration.
//!
//! Each backend offers `Signals::new()`, to be called once, before any
//! thread starts; `signals.handle()`, whose `close()` ends the iteration;
//! and `signals.forever()`, which yields each `Signal` as it arrives.
//! `leave_to_parent()` is for the node (see `node::privsep`), whose parent
//! handles stop signals and console events, and stops it.
//! `stop_self()` stops this process as a signal would.

use std::{io, thread};

use super::imp::signals::stop_self;
pub use super::imp::signals::{Signals, leave_to_parent};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    /// Stop the node; the name says why, for the log.
    Stop(&'static str),
    /// Read the configuration again.
    Reload,
}

/// Stop this process, as a signal would, at the end of its standard input:
/// for a parent that starts it (see `service::runner`), and that it
/// shouldn't outlive.
pub fn stop_with_stdin() -> io::Result<()> {
    // the thread may only start before `Signals::new()` because it leaves
    // signals alone, until it sends one itself
    thread::Builder::new()
        .name("stdin".into())
        .spawn(|| {
            let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
            stop_self();
        })
        .map(|_| ())
}
