//! The system's default routes through the TUN device (a full tunnel), for
//! those devices we created ourselves: all traffic that nothing more
//! specific routes goes there, except Weft's own packets to its peers and
//! servers, which `sys::underlay` keeps out.
//!
//! Each backend offers:
//! - `check()`: whether that works here, or why not
//! - `add(name, family)`: route everything of an address family to the
//!   device; `AlreadyExists` if another Weft network does already
//! - `keep(name, family)`: set up again what someone else removed; whether
//!   anything was missing
//! - `delete(name, family)`: undo `add`; already gone is fine
//! - `BINDS`: whether Weft's own sockets have to be bound to the underlying
//!   network's interface (macOS, Windows), found with `underlay(name)`:
//!   the interface with the system's own default route, for each family.
//!   On Linux, the sockets have a mark instead, once and for all.
//! - `release()`: undo what `underlay` set up for these sockets, if anything
//!
//! The system's own default route stays, and works again on its own once
//! Weft is gone, however it went.

pub use super::imp::default_route::{BINDS, add, check, delete, keep, release, underlay};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub const ALL: [Family; 2] = [Family::V4, Family::V6];

    pub fn of(ip: std::net::IpAddr) -> Family {
        match ip {
            std::net::IpAddr::V4(_) => Family::V4,
            std::net::IpAddr::V6(_) => Family::V6,
        }
    }

    /// The family's default route, as two routes that are more specific
    /// than the system's own, which can stay.
    #[cfg(any(target_os = "macos", windows))]
    pub fn halves(self) -> [crate::util::prefix::Prefix; 2] {
        match self {
            Family::V4 => ["0.0.0.0/1", "128.0.0.0/1"],
            Family::V6 => ["::/1", "8000::/1"],
        }
        .map(|half| half.parse().expect("a prefix"))
    }
}
