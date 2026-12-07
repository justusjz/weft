//! The system's settings and files on Windows.

use std::{fs::OpenOptions, net::SocketAddr, path::PathBuf};

pub const DNS_SETTINGS: &str = "the network adapters' DNS settings";

/// The system's DNS servers: not read yet (`GetAdaptersAddresses` to come),
/// so `dns_servers` must be set.
pub fn dns_servers() -> Vec<SocketAddr> {
    Vec::new()
}

/// `%SystemRoot%\System32\drivers\etc\hosts`.
pub fn hosts_file() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    PathBuf::from(root).join(r"System32\drivers\etc\hosts")
}

/// Nothing yet: a new file gets the access rights of its directory, which
/// for secrets must be private (`%ProgramData%\Weft`, to come).
pub fn restrict(_options: &mut OpenOptions, _secret: bool) {}
