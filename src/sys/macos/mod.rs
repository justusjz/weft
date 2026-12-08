//! The macOS backend. Waiting, the terminal, signals and the system's
//! files are shared with Linux (`unix`).

pub mod event;
pub mod memory;
pub mod tun;
pub mod udp;

pub use super::unix::{api, channel, process, signals, system, terminal, wait};
