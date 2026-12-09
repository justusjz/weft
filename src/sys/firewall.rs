//! The system's firewall around Weft: on Windows, Defender (see the
//! backend), which would block peers' handshakes to the listen port, and
//! filter the overlay by the adapter's network category. Elsewhere,
//! nothing: on Linux, macOS and FreeBSD, nothing filters the TUN device
//! unless an administrator sets that up, and they don't block our port by
//! default.
//!
//! `open(port, adapter, bypass, category)` lets UDP to `port` through
//! (always: peers must reach Weft, and hole punching opens paths to them
//! anyway), with `bypass` everything inbound on the adapter (so that only
//! Weft's own rules filter the overlay), and sets the adapter's network
//! `category`. The returned value keeps it so until dropped.

/// A network category for the adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    Private,
    Public,
}

#[cfg(windows)]
pub use super::imp::firewall::{Firewall, open};

/// Nothing to keep outside Windows.
#[cfg(not(windows))]
pub struct Firewall;

#[cfg(not(windows))]
pub fn open(
    _port: u16,
    _adapter: &str,
    _bypass: bool,
    _category: Option<Category>,
) -> std::io::Result<Firewall> {
    Ok(Firewall)
}
