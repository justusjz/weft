//! The macOS backend. The stop event is shared with iOS, UDP and much of the TUN device are shared with
//! FreeBSD; waiting, the terminal, signals and the system's files with
//! Linux too (`unix`).

pub mod default_route;
pub mod dns;
pub mod installed;
pub mod memory;
pub mod tun;
pub mod underlay;

pub use super::unix::{
    api, bsd_udp as udp, channel, interfaces, pipe_event as event, process, service, signals,
    system, terminal, wait,
};
