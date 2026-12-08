//! What tells a node on the command line to stop, or to reload its
//! configuration.
//!
//! Each backend offers `Signals::new()`, to be called once, before any
//! thread starts; `signals.handle()`, whose `close()` ends the iteration;
//! and `signals.forever()`, which yields each `Signal` as it arrives.
//! `leave_to_parent()` is for the node (see `node::privsep`), whose parent
//! handles stop signals and console events, and stops it.

pub use super::imp::signals::{Signals, leave_to_parent};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    /// Stop the node; the name says why, for the log.
    Stop(&'static str),
    /// Read the configuration again.
    Reload,
}
