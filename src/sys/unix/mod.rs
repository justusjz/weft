//! What the Unix backends (`linux`, also for Android, and `macos`) share:
//! waiting with `poll`, the terminal, signals, the system's files,
//! control messages, and the channel between parent and node.

#[cfg(not(target_os = "android"))]
pub mod api;
#[cfg(not(target_os = "android"))]
pub mod channel;
pub mod cmsg;
#[cfg(not(target_os = "android"))]
pub mod process;
#[cfg(not(target_os = "android"))]
pub mod signals;
pub mod system;
#[cfg(not(target_os = "android"))]
pub mod terminal;
pub mod wait;
