//! The Linux backend, also for Android.

pub mod event;
#[cfg(target_os = "linux")]
pub mod memory;
#[cfg(target_os = "linux")]
mod netlink;
pub mod tun;
pub mod udp;

#[cfg(target_os = "linux")]
pub use super::unix::{api, channel, process, signals, terminal};
pub use super::unix::{system, wait};
