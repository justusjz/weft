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
