//! The Linux backend, also for Android.

pub mod event;
#[cfg(target_os = "linux")]
pub mod memory;
#[cfg(target_os = "linux")]
mod netlink;
#[cfg(target_os = "linux")]
pub mod signals;
pub mod system;
#[cfg(target_os = "linux")]
pub mod terminal;
pub mod tun;
pub mod udp;
pub mod wait;
