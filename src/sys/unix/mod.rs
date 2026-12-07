//! What the Unix backends (`linux`, also for Android, and `macos`) share:
//! waiting with `poll`, the terminal, signals, the system's files, and
//! control messages.

#[cfg(not(target_os = "android"))]
pub mod api;
pub mod cmsg;
#[cfg(not(target_os = "android"))]
pub mod signals;
pub mod system;
#[cfg(not(target_os = "android"))]
pub mod terminal;
pub mod wait;
