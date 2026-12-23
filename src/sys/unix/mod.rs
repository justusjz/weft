//! What the Unix backends (`linux`, also for Android, `macos`,
//! `ios` and `freebsd`) share: waiting with `poll`, the terminal, signals, the
//! system's files, control messages, and the channel between parent and
//! node; the stop events (Linux's and FreeBSD's, and macOS's and iOS's), and
//! the UDP sockets and TUN devices of macOS, iOS and FreeBSD.

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod api;
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
pub mod bsd_tun;
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
pub mod bsd_udp;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod channel;
pub mod cmsg;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub mod etc_dns;
#[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
pub mod eventfd;
pub mod interfaces;
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub mod pipe_event;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod process;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub mod resolv_conf;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub mod resolvconf;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod service;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod signals;
pub mod stream;
pub mod system;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod terminal;
pub mod wait;
