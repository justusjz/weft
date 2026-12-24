//! What differs between operating systems, kept as thin as possible: the
//! system calls for UDP and TUN devices, waiting, and the system's
//! settings. The data plane above (batching, offloads, path MTU discovery)
//! is the same everywhere.
//!
//! One backend per system, chosen at build time: `linux` (also Android),
//! `macos`, `ios`, `freebsd` and `windows`; the Unix ones share `unix`. Each
//! offers the same functions and types, which the modules here re-export
//! and describe; the compiler checks them where they're used.

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "linux/mod.rs"]
mod imp;
#[cfg(target_os = "macos")]
#[path = "macos/mod.rs"]
mod imp;
#[cfg(target_os = "ios")]
#[path = "ios/mod.rs"]
mod imp;
#[cfg(target_os = "freebsd")]
#[path = "freebsd/mod.rs"]
mod imp;
#[cfg(windows)]
#[path = "windows/mod.rs"]
mod imp;
#[cfg(unix)]
mod unix;

// the local API, for the command line, which Android and iOS don't have
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod api;
// privilege separation (not on Android and iOS, where the app is the parent)
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod channel;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod default_route;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod dns;
pub mod event;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod firewall;
// for the command line, which Android and iOS don't have
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod memory;
#[cfg(any(windows, target_os = "macos"))]
pub use imp::installed;
// for the desktop app
#[cfg(windows)]
pub use imp::owner;
pub mod interfaces;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod process;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod service;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod signals;
pub mod stream;
pub mod system;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod terminal;
pub mod tun;
pub mod udp;
pub mod underlay;
pub mod wait;
