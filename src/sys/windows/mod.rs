//! The Windows backend.
//!
//! Sockets are waited for with `WSAPoll`, which only takes sockets: the
//! stop event has a socket that becomes readable for it (see `event`).
//! TUN devices are Wintun adapters, with rings of our own (see `wintun`,
//! `rings` and `tun`).

pub mod api;
pub mod channel;
pub mod default_route;
pub mod dns;
pub mod event;
pub mod firewall;
pub mod installed;
pub mod interfaces;
mod ipconfig;
pub mod memory;
pub mod owner;
pub mod process;
mod rings;
pub mod service;
pub mod signals;
pub mod stream;
pub mod system;
pub mod terminal;
pub mod tun;
pub mod udp;
pub mod underlay;
pub mod wait;
mod wintun;
