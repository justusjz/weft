//! No default route through the TUN device on FreeBSD yet: it has no
//! sockets bound to an interface, so Weft's own would need a routing table
//! (FIB) of their own.

use std::io;

use crate::sys::{default_route::Family, underlay::Underlay};

const REASON: &str = "a default route isn't supported on FreeBSD yet";

pub const BINDS: bool = false;

pub fn check() -> Result<(), String> {
    Err(REASON.into())
}

pub fn add(_: &str, _: Family) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, REASON))
}

pub fn keep(_: &str, _: Family) -> io::Result<bool> {
    Ok(false)
}

pub fn delete(_: &str, _: Family) -> io::Result<()> {
    Ok(())
}

/// `underlay` sets nothing up.
pub fn release() {}

pub fn underlay(_: &str) -> io::Result<Underlay> {
    Ok(Underlay::default())
}
