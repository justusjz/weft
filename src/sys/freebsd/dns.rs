//! The system's DNS on FreeBSD: `/etc/resolv.conf`, through its own
//! `resolvconf` where that writes it (see `etc_dns`). A local `unbound` (`local_unbound`) has its servers elsewhere, and
//! is asked like any other.

use std::{
    io,
    net::{IpAddr, SocketAddr},
};

pub use crate::sys::unix::bsd_tun::{
    add_host_route as add_route, delete_host_route as delete_route,
};
use crate::sys::unix::etc_dns;

/// `/etc/resolv.conf` stays as we wrote it.
pub const STAYS: bool = true;

pub fn check() -> Result<(), String> {
    etc_dns::check()
}

pub fn servers() -> Vec<SocketAddr> {
    etc_dns::servers()
}

/// For all names, not just those in the zones: the system can't tell.
pub fn set(name: &str, servers: &[IpAddr], _zones: &[String]) -> io::Result<()> {
    etc_dns::set(name, servers).map(|_| ())
}

pub fn keep(name: &str, servers: &[IpAddr], _zones: &[String]) -> io::Result<bool> {
    etc_dns::set(name, servers)
}

pub fn clear(name: &str) -> io::Result<()> {
    etc_dns::clear(name)
}

pub fn recover() -> io::Result<bool> {
    etc_dns::recover()
}
