//! The system's DNS on FreeBSD: `/etc/resolv.conf` (see `resolv_conf`),
//! also with its own `resolvconf`, which writes the file when a network
//! changes. A local `unbound` (`local_unbound`) has its servers elsewhere, and
//! is asked like any other.

use std::{
    io,
    net::{IpAddr, SocketAddr},
};

pub use crate::sys::unix::bsd_tun::{
    add_host_route as add_route, delete_host_route as delete_route,
};
use crate::sys::unix::resolv_conf::ResolvConf;

/// `/etc/resolv.conf` stays as we wrote it.
pub const STAYS: bool = true;

pub fn check() -> Result<(), String> {
    ResolvConf::system().check()
}

pub fn servers() -> Vec<SocketAddr> {
    ResolvConf::system().servers()
}

/// For all names, not just those in the zones: the system can't tell.
pub fn set(name: &str, servers: &[IpAddr], _zones: &[String]) -> io::Result<()> {
    ResolvConf::system().set(name, servers).map(|_| ())
}

pub fn keep(name: &str, servers: &[IpAddr], _zones: &[String]) -> io::Result<bool> {
    ResolvConf::system().set(name, servers)
}

pub fn clear(name: &str) -> io::Result<()> {
    ResolvConf::system().clear(name)
}

pub fn recover() -> io::Result<bool> {
    ResolvConf::system().recover()
}
