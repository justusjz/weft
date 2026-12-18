//! The system's settings and files on Linux, Android and macOS.

use std::{fs::OpenOptions, net::SocketAddr, os::unix::fs::OpenOptionsExt, path::PathBuf};

use crate::node::dns::parse_resolv_conf;

pub const DNS_SETTINGS: &str = "/etc/resolv.conf";

/// The name servers in /etc/resolv.conf.
pub fn dns_servers() -> Vec<SocketAddr> {
    let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    parse_resolv_conf(&text, |name| nix::net::if_::if_nametoindex(name).ok())
}

pub fn hosts_file() -> PathBuf {
    PathBuf::from("/etc/hosts")
}

pub fn restrict(options: &mut OpenOptions, secret: bool) {
    options.mode(if secret { 0o600 } else { 0o644 });
}

/// Nothing: the mode was set at creation (see `restrict`).
pub fn protect(_file: &std::fs::File, _secret: bool) -> std::io::Result<()> {
    Ok(())
}

/// The files' modes keep secrets private (see `restrict`).
pub fn secure_state(dir: &std::path::Path, _files: &[&str]) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}
