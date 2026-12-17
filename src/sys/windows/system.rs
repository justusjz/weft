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

/// Nothing: a new file gets the access rights of its directory, which for
/// secrets must be private (see `secure_state`).
pub fn restrict(_options: &mut OpenOptions, _secret: bool) {}

/// The directory for SYSTEM and Administrators only (see
/// `wintun::secure_directory`; its parents as usual), and so the files
/// written into it from now on; `files` that are there already get the
/// same access rights, and must be owned by them.
pub fn secure_state(dir: &std::path::Path, files: &[&str]) -> std::io::Result<()> {
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)?;
    }
    super::wintun::secure_directory(dir)?;
    for file in files {
        super::wintun::secure_file(&dir.join(file))?;
    }
    Ok(())
}
