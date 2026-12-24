//! The system's settings and files on Linux, Android and macOS.

use std::{fs::OpenOptions, net::SocketAddr, os::unix::fs::OpenOptionsExt, path::PathBuf};

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
use crate::node::dns::parse_resolv_conf;

pub const DNS_SETTINGS: &str = "/etc/resolv.conf";

/// The name servers in /etc/resolv.conf; without Weft's own resolver there
/// (see `etc_dns`), those from before.
pub fn dns_servers() -> Vec<SocketAddr> {
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    return super::etc_dns::servers();
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    {
        let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
        parse_resolv_conf(&text, |name| nix::net::if_::if_nametoindex(name).ok())
    }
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

/// Nothing: only root can write where the state is (see `secure_state`).
pub fn check_state(_paths: &[&std::path::Path]) -> std::io::Result<()> {
    Ok(())
}

/// The contents of a file in a state directory.
pub fn read_state(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    std::fs::read(path)
}
