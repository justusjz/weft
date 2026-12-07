//! The Windows backend.
//!
//! Sockets are waited for with `WSAPoll`, which only takes sockets: the
//! stop event has a socket that becomes readable for it (see `event`).
//! TUN devices are Wintun adapters (see `wintun` and `tun`).

#![allow(unsafe_code)]

pub mod api;
pub mod event;
mod ipconfig;
pub mod memory;
pub mod signals;
pub mod system;
pub mod terminal;
pub mod tun;
pub mod udp;
pub mod wait;
mod wintun;
