//! The Linux backend, also for Android.

pub mod event;
#[cfg(target_os = "linux")]
mod netlink;
pub mod system;
pub mod tun;
pub mod udp;
pub mod wait;
