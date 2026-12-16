//! What the Unix backends (`linux`, also for Android, `macos` and
//! `freebsd`) share: waiting with `poll`, the terminal, signals, the
//! system's files, control messages, and the channel between parent and
//! node; the stop event of Linux and FreeBSD, and the UDP sockets and TUN
//! devices of macOS and FreeBSD.

#[cfg(not(target_os = "android"))]
pub mod api;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub mod bsd_tun;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub mod bsd_udp;
#[cfg(not(target_os = "android"))]
pub mod channel;
pub mod cmsg;
#[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
pub mod eventfd;
#[cfg(not(target_os = "android"))]
pub mod process;
#[cfg(not(target_os = "android"))]
pub mod signals;
pub mod stream;
pub mod system;
#[cfg(not(target_os = "android"))]
pub mod terminal;
pub mod wait;
