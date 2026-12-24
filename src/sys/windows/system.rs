//! The system's settings and files on Windows.

use std::{
    fs::OpenOptions,
    net::SocketAddr,
    path::{Path, PathBuf},
};

pub const DNS_SETTINGS: &str = "the network adapters' DNS settings";

pub use super::wintun::own_as_administrators;

/// The network adapters' DNS servers.
pub fn dns_servers() -> Vec<SocketAddr> {
    super::dns::servers()
}

/// `%SystemRoot%\System32\drivers\etc\hosts`.
pub fn hosts_file() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    PathBuf::from(root).join(r"System32\drivers\etc\hosts")
}

/// For a secret: open it so that its access rights can be set (see
/// `protect`), and so that nobody else can open it until then (no
/// sharing), with the access rights it inherited from its directory.
pub fn restrict(options: &mut OpenOptions, secret: bool) {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::{
        Foundation::GENERIC_WRITE,
        Storage::FileSystem::{READ_CONTROL, WRITE_DAC},
    };
    if secret {
        options
            .access_mode(GENERIC_WRITE | WRITE_DAC | READ_CONTROL)
            .share_mode(0);
    }
}

/// For a secret just opened (see `restrict`): access for its owner,
/// SYSTEM and Administrators only, not inherited from the directory.
pub fn protect(file: &std::fs::File, secret: bool) -> std::io::Result<()> {
    if secret {
        super::wintun::protect_secret(file)?;
    }
    Ok(())
}

/// The directory for SYSTEM and Administrators only (see
/// `wintun::secure_directory`; its parents as usual), and so the files
/// written into it from now on; `files` that are there already get the
/// same access rights, and must be owned by them. Weft's own directory in
/// `%ProgramData%` isn't a parent as usual: created like the others there,
/// it would let Users put files and folders into it (a network's
/// configuration, the service's operators) until something secured it, so
/// it's secured first.
pub fn secure_state(dir: &Path, files: &[&str]) -> std::io::Result<()> {
    if let Some(parent) = dir.parent() {
        if super::wintun::is_directory(parent) {
            if let Some(above) = parent.parent() {
                std::fs::create_dir_all(above)?;
            }
            super::wintun::secure_directory(parent)?;
        } else {
            std::fs::create_dir_all(parent)?;
        }
    }
    super::wintun::secure_directory(dir)?;
    for file in files {
        super::wintun::secure_file(&dir.join(file))?;
    }
    Ok(())
}

/// Check that those of `paths` that exist are owned by SYSTEM or
/// Administrators, and no junctions or links: what Weft is about to trust
/// in a directory that Users could once write to (see `secure_state`).
pub fn check_state(paths: &[&Path]) -> std::io::Result<()> {
    paths
        .iter()
        .try_for_each(|path| super::wintun::check_ours(path))
}

/// The contents of a file of Weft's own in a state directory: both must be
/// owned by SYSTEM or Administrators (see `check_state`).
pub fn read_state(path: &Path) -> std::io::Result<Vec<u8>> {
    if let Some(dir) = path.parent() {
        super::wintun::check_ours(dir)?;
    }
    super::wintun::read_ours(path)
}
