//! The event that wakes threads waiting in `wait` or `tun`, to stop them.
//!
//! Each backend offers `StopEvent` with `new()` and `set()`, which never
//! blocks; once set, it stays set.

pub use super::imp::event::StopEvent;
/// Windows: a loopback socket for waking `WSAPoll` (see the backend).
#[cfg(windows)]
pub use super::imp::event::connected_to_itself;
