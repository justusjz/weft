//! The Linux backend, also for Android.

#[cfg(target_os = "linux")]
pub mod default_route;
#[cfg(target_os = "linux")]
pub mod dns;
#[cfg(target_os = "linux")]
pub mod memory;
#[cfg(target_os = "linux")]
mod netlink;
#[cfg(target_os = "linux")]
mod network_manager;
pub mod tun;
#[cfg(target_os = "linux")]
mod tun_ioctl;
pub mod udp;
pub mod underlay;

#[cfg(target_os = "linux")]
pub use super::unix::{api, channel, process, service, signals, terminal};
pub use super::unix::{eventfd as event, interfaces, system, wait};
