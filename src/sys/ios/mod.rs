//! The iOS backend, for the library in the app's packet tunnel extension
//! (`ios/native`). The kernel is macOS's: everything is shared with it.

pub mod tun;
pub mod underlay;

pub use super::unix::{bsd_udp as udp, interfaces, pipe_event as event, system, wait};
