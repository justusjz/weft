//! Waiting until UDP sockets are readable, or stopped.
//!
//! Each backend offers:
//! - `Readiness::new(socket)`: what waiting on `socket` needs, made once
//!   per socket and thread (nothing on Linux)
//! - `wait(sockets, stop, timeout)`: wait until one of `sockets` is
//!   readable or has a queued error, `stop` is set, or `timeout` (if any)
//!   has passed; may also return early

pub use super::imp::wait::{Readiness, wait};

/// Why `wait` returned, as far as the system says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Woken {
    /// The stop event is set.
    pub stopped: bool,
    /// A socket has queued errors to read (`sys::udp::recv_errors`).
    pub errors: bool,
}
