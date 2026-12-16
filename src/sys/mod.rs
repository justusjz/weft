//! What differs between operating systems, kept as thin as possible: the
//! system calls for UDP and TUN devices, waiting, and the system's
//! settings. The data plane above (batching, offloads, path MTU discovery)
//! is the same everywhere.
//!
//! One backend per system, chosen at build time: `linux` (also Android),
//! `macos`, `freebsd` and `windows`; the Unix ones share `unix`. Each
//! offers the same functions and types, which the modules here re-export
//! and describe; the compiler checks them where they're used.

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "linux/mod.rs"]
mod imp;
#[cfg(target_os = "macos")]
#[path = "macos/mod.rs"]
mod imp;
#[cfg(target_os = "freebsd")]
#[path = "freebsd/mod.rs"]
mod imp;
#[cfg(windows)]
#[path = "windows/mod.rs"]
mod imp;
#[cfg(unix)]
mod unix;

// the local API, for the command line, which Android doesn't have
#[cfg(not(target_os = "android"))]
pub mod api;
// privilege separation (not on Android, where the app is the parent)
#[cfg(not(target_os = "android"))]
pub mod channel;
pub mod event;
#[cfg(not(target_os = "android"))]
pub mod firewall;
// for the command line, which Android doesn't have
#[cfg(not(target_os = "android"))]
pub mod memory;
#[cfg(not(target_os = "android"))]
pub mod process;
#[cfg(not(target_os = "android"))]
pub mod signals;
// for now on Unix only (the WebSocket client comes to Windows later)
#[cfg(unix)]
pub mod stream;
pub mod system;
#[cfg(not(target_os = "android"))]
pub mod terminal;
pub mod tun;
pub mod udp;
pub mod wait;
