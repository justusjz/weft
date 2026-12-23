//! The FreeBSD backend. The stop event (an eventfd) is Linux's; UDP and
//! TUN devices are mostly macOS's; waiting, the terminal, signals and the
//! system's files are shared with both (`unix`).

pub mod dns;
pub mod memory;
pub mod tun;

pub use super::unix::{
    api, bsd_udp as udp, channel, eventfd as event, process, service, signals, system, terminal,
    wait,
};
