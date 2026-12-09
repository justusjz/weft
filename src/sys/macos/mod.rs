//! The macOS backend. UDP and much of the TUN device are shared with
//! FreeBSD; waiting, the terminal, signals and the system's files with
//! Linux too (`unix`).

pub mod event;
pub mod memory;
pub mod tun;

pub use super::unix::{api, bsd_udp as udp, channel, process, signals, system, terminal, wait};
