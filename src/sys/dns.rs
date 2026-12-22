//! Setting up the system's DNS so that it asks Weft's resolver (see
//! `node::resolver`) for the names in some zones. Not on Android and iOS,
//! where the app does that.
//!
//! A backend offers:
//! - `check()`: whether it can on this system, or why not
//! - `servers()`: the DNS servers of the system's networks, for what the
//!   zones' servers don't know
//! - `set(name, servers, zones)` and `clear(name)`: have the system ask
//!   `servers` through the interface `name`, one we created, for the names
//!   in `zones` only
//! - `add_route(name, address)` and `delete_route(name, address)`: route
//!   the resolver's address to the interface; `AlreadyExists` if another
//!   interface has it
//!
//! So far only on Linux.

#[cfg(target_os = "linux")]
pub use super::imp::dns::{add_route, check, clear, delete_route, servers, set};

#[cfg(not(target_os = "linux"))]
pub use none::*;

#[cfg(not(target_os = "linux"))]
mod none {
    use std::{
        io,
        net::{IpAddr, SocketAddr},
    };

    pub fn check() -> Result<(), String> {
        Err("Weft can't set up this system's DNS yet".into())
    }

    pub fn servers() -> Vec<SocketAddr> {
        Vec::new()
    }

    pub fn set(_: &str, _: &[IpAddr], _: &[String]) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn clear(_: &str) -> io::Result<()> {
        Ok(())
    }

    pub fn add_route(_: &str, _: IpAddr) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn delete_route(_: &str, _: IpAddr) -> io::Result<()> {
        Ok(())
    }
}
