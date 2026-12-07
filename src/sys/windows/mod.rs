//! The Windows backend.
//!
//! Waiting works with event objects: the stop event is one, and a socket
//! signals one of its own (`WSAEventSelect`), so that a thread can wait for
//! both with `WaitForMultipleObjects`.
//!
//! UDP and TUN devices are still missing: they report `Unsupported`.

#![allow(unsafe_code)]

pub mod event;
pub mod memory;
pub mod signals;
pub mod system;
pub mod terminal;
pub mod tun;
pub mod udp;
pub mod wait;
