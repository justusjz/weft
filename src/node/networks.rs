//! Networks by name: `weft run --network home`, `weft@home`. Each network
//! has a directory of its own, `/var/lib/weft/home` (on Windows
//! `C:\ProgramData\weft\home`), with its configuration (`config.toml`)
//! and, if enrolled, its enrollment's files. Configurations made by hand
//! before, in `/etc/weft/home/config.toml`, are still found there: a name
//! is one of the two, never both.

use std::{
    io,
    path::{Path, PathBuf},
};

/// Where the networks' directories are.
pub const BASE: &str = crate::enroll::cli::DEFAULT_STATE;

/// Where configurations of networks were before: still read.
#[cfg(not(windows))]
const LEGACY: Option<&str> = Some("/etc/weft");
#[cfg(windows)]
const LEGACY: Option<&str> = None;

/// A network's configuration file, in its directory.
pub const CONFIG_FILE: &str = "config.toml";

/// Longest name of a network.
pub const MAX_NAME: usize = 32;

/// Whether `name` will do as a network's name: lowercase letters, digits,
/// `-` and `_`, not starting with `-` (it's a directory, a systemd
/// instance and part of the local API's name).
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn check_name(name: &str) -> io::Result<()> {
    if valid_name(name) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "network {name:?}: at most {MAX_NAME} lowercase letters, digits, - and _, not \
                 starting with -"
            ),
        ))
    }
}

/// Where the networks' directories are.
pub fn base() -> PathBuf {
    BASE.into()
}

/// All networks (those with a configuration), by name.
pub fn list() -> io::Result<Vec<String>> {
    let mut names = std::collections::BTreeSet::new();
    for base in std::iter::once(BASE).chain(LEGACY) {
        let entries = match std::fs::read_dir(base) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io::Error::new(e.kind(), format!("{base}: {e}"))),
        };
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(name) = name.to_str().filter(|n| valid_name(n))
                && entry.path().join(CONFIG_FILE).exists()
            {
                names.insert(name.to_owned());
            }
        }
    }
    Ok(names.into_iter().collect())
}

/// The network's directory (whether it exists or not).
pub fn dir(name: &str) -> PathBuf {
    Path::new(BASE).join(name)
}

/// Where the network's configuration may be: in its directory, then
/// where configurations were before.
fn candidates(name: &str) -> Vec<PathBuf> {
    candidates_in(Path::new(BASE), LEGACY.map(Path::new), name)
}

fn candidates_in(base: &Path, legacy: Option<&Path>, name: &str) -> Vec<PathBuf> {
    std::iter::once(base.join(name).join(CONFIG_FILE))
        .chain(legacy.map(|legacy| legacy.join(name).join(CONFIG_FILE)))
        .collect()
}

/// The network's configuration file: the one of the candidates that
/// exists. Both is an error, rather than a guess.
pub fn config(name: &str) -> io::Result<PathBuf> {
    check_name(name)?;
    let path = find(name, candidates(name))?;
    check_ours(&path)?;
    Ok(path)
}

/// On Windows, a network is one that the administrators made: an older
/// `weft enroll` created `BASE` with the access rights of `%ProgramData%`,
/// in which Users may create folders and files, so one of them could have
/// put a network there (which the service would run as SYSTEM). It stays
/// where it is, for an administrator to look at and remove.
fn check_ours(config: &Path) -> io::Result<()> {
    let dir = config.parent().unwrap_or(config);
    crate::sys::system::check_state(&[Path::new(BASE), dir, config])
}

fn find(name: &str, all: Vec<PathBuf>) -> io::Result<PathBuf> {
    let mut found = Vec::new();
    for path in &all {
        match std::fs::metadata(path) {
            Ok(_) => found.push(path.clone()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
        }
    }
    let list = |paths: &[PathBuf]| {
        paths
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(" and ")
    };
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "no network {name:?}: there's no {}",
                list(&all).replace(" and ", " or ")
            ),
        )),
        _ => Err(io::Error::other(format!(
            "network {name:?} has two configurations, {}: keep one",
            list(&found)
        ))),
    }
}

/// Whether a network of this name exists (a configuration in either place).
pub fn exists(name: &str) -> bool {
    candidates(name).iter().any(|p| p.exists())
}

/// A name for a network called `network` (its CA's name, e.g. "Example
/// Network" becomes `example-network`).
pub fn suggest(network: &str) -> String {
    let words: Vec<String> = network
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    let mut name = words.join("-");
    name.truncate(MAX_NAME);
    let name = name.trim_end_matches('-');
    if name.is_empty() {
        "network".into()
    } else {
        name.into()
    }
}

/// The first port a network's configuration listens on.
pub const FIRST_PORT: u16 = 4242;

/// A port for a new network's configuration: 4242, or the next one that
/// no other configuration (of a network, or the old `/etc/weft/config.toml`)
/// listens on, so that networks can run side by side.
pub fn free_port() -> u16 {
    let mut files = Vec::new();
    for base in std::iter::once(BASE).chain(LEGACY) {
        let base = Path::new(base);
        files.push(base.join(CONFIG_FILE));
        if let Ok(entries) = std::fs::read_dir(base) {
            files.extend(
                entries
                    .filter_map(Result::ok)
                    .map(|e| e.path().join(CONFIG_FILE)),
            );
        }
    }
    let used: Vec<u16> = files.iter().filter_map(|path| listen_port(path)).collect();
    free_port_of(&used)
}

fn free_port_of(used: &[u16]) -> u16 {
    (FIRST_PORT..=u16::MAX)
        .find(|port| !used.contains(port))
        .unwrap_or(FIRST_PORT)
}

/// The port a configuration file listens on, if it can be read.
fn listen_port(path: &Path) -> Option<u16> {
    #[derive(serde::Deserialize)]
    struct Listen {
        listen: std::net::SocketAddr,
    }
    let text = zeroize::Zeroizing::new(std::fs::read_to_string(path).ok()?);
    let listen: Listen = toml::from_str(&text).ok()?;
    Some(listen.listen.port())
}

/// The configuration `weft enroll` writes for a network: the enrollment
/// in its directory, its own port and local API, and examples.
pub fn config_text(name: &str, network: &str, port: u16) -> String {
    let start = if cfg!(target_os = "linux") {
        format!("systemctl enable --now weft@{name}")
    } else {
        format!("weft run --network {name}")
    };
    // the network's name is the server's: kept out of the TOML
    let network: String = network
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    // literal strings: Windows paths have backslashes, and names none of '
    format!(
        "# The network {network:?}, joined with `weft enroll`. Start it with\n\
         #\n\
         #   {start}\n\
         #\n\
         # and after changes here, `weft reload --network {name}`. All settings:\n\
         # https://github.com/justusjz/weft/blob/main/docs/configuration.md\n\
         \n\
         listen = '[::]:{port}'\n\
         enrollment = '{dir}'\n\
         local_api = '{api}'\n\
         \n\
         # The certificate, CAs, lighthouses and relays come from the enrollment\n\
         # server; firewall rules are this device's own. Replies and pings are\n\
         # allowed; anything else others start is rejected, unless allowed here,\n\
         # e.g. SSH from the group admins:\n\
         #\n\
         # [[inbound]]\n\
         # proto = 'tcp'\n\
         # port = 22\n\
         # groups = ['admins']\n",
        dir = dir(name).display(),
        api = local_api(name),
    )
}

/// Write a new network's configuration (never over one), in its
/// directory, which only root (on Windows: administrators) can read.
pub fn create_config(name: &str, text: &str) -> io::Result<PathBuf> {
    check_name(name)?;
    if exists(name) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("network {name:?} exists already"),
        ));
    }
    let dir = dir(name);
    // not `create_dir_all`: on Windows, `BASE` would get the access rights
    // of `%ProgramData%`, and the configuration those until it's written
    crate::sys::system::secure_state(&dir, &[])?;
    let path = dir.join(CONFIG_FILE);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        options.mode(0o600);
    }
    let mut file = options
        .open(&path)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    io::Write::write_all(&mut file, text.as_bytes())?;
    file.sync_all()?;
    crate::sys::system::secure_state(&dir, &[CONFIG_FILE])?;
    Ok(path)
}

/// The local API a network's configuration gets when `weft enroll` makes
/// it: one of its own, beside the default one, so that networks can run
/// side by side.
pub fn local_api(name: &str) -> String {
    #[cfg(windows)]
    return format!(r"\\.\pipe\weft-{name}");
    #[cfg(not(windows))]
    {
        let dir = Path::new(crate::sys::api::DEFAULT)
            .parent()
            .unwrap_or(Path::new("/run/weft"));
        dir.join(format!("{name}.sock")).display().to_string()
    }
}

/// The local APIs of the nodes running now: the sockets beside the default
/// one that take connections (Unix; elsewhere none are found).
pub fn running() -> Vec<String> {
    #[cfg(not(windows))]
    {
        let Some(dir) = Path::new(crate::sys::api::DEFAULT).parent() else {
            return Vec::new();
        };
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut found: Vec<String> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "sock"))
            // a socket left behind by a node that stopped takes none
            .filter(|p| std::os::unix::net::UnixStream::connect(p).is_ok())
            .map(|p| p.display().to_string())
            .collect();
        found.sort();
        found
    }
    #[cfg(windows)]
    Vec::new()
}

/// The network whose local API `api` is (as `local_api` names it), if any.
pub fn of_local_api(api: &str) -> Option<String> {
    let name = Path::new(api).file_stem()?.to_str()?;
    (valid_name(name) && local_api(name) == api).then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_configurations() {
        let text = config_text("home", "Home \"lab\"\n", 4243);
        let config = crate::node::config::Config::parse(&text).unwrap();
        assert_eq!(config.listen.port(), 4243);
        assert_eq!(config.enrollment.as_deref(), Some(dir("home").as_path()));
        assert_eq!(config.local_api, local_api("home"));
        assert!(text.contains("weft@home") || text.contains("weft run --network home"));
        // the examples are valid, too
        let examples: String = text
            .lines()
            .filter(|l| !l.starts_with("#   ") && l.starts_with("# ") && l.contains(['[', '=']))
            .map(|l| format!("{}\n", &l[2..]))
            .collect();
        let uncommented = format!("{}{examples}", text);
        let config = crate::node::config::Config::parse(&uncommented).unwrap();
        assert_eq!(config.inbound.len(), 1);
        assert_eq!(free_port_of(&[]), FIRST_PORT);
        assert_eq!(free_port_of(&[4242, 4243, 4245]), 4244);
    }

    #[test]
    fn names() {
        assert!(valid_name("home"));
        assert!(valid_name("my-net_2"));
        assert!(!valid_name(""));
        assert!(!valid_name("-x"));
        assert!(!valid_name("Home"));
        assert!(!valid_name("a/b"));
        assert!(!valid_name(".."));
        assert!(!valid_name(&"a".repeat(MAX_NAME + 1)));
        assert_eq!(suggest("Example Network"), "example-network");
        assert_eq!(suggest("Müller & Söhne"), "m-ller-s-hne");
        assert_eq!(suggest("!!!"), "network");
        assert!(valid_name(&suggest(&"Long name ".repeat(10))));
    }

    #[test]
    fn one_configuration_or_none() {
        let tmp = std::env::temp_dir().join(format!("weft-networks-{}", std::process::id()));
        let (base, legacy) = (tmp.join("lib"), tmp.join("etc"));
        let at = |name: &str| find(name, candidates_in(&base, Some(&legacy), name));
        assert_eq!(at("home").unwrap_err().kind(), io::ErrorKind::NotFound);
        let write = |dir: &Path| {
            std::fs::create_dir_all(dir.join("home")).unwrap();
            std::fs::write(dir.join("home").join(CONFIG_FILE), "").unwrap();
        };
        write(&legacy);
        assert_eq!(at("home").unwrap(), legacy.join("home").join(CONFIG_FILE));
        write(&base);
        assert!(
            at("home")
                .unwrap_err()
                .to_string()
                .contains("two configurations")
        );
        std::fs::remove_file(legacy.join("home").join(CONFIG_FILE)).unwrap();
        assert_eq!(at("home").unwrap(), base.join("home").join(CONFIG_FILE));
        std::fs::remove_dir_all(&tmp).unwrap();
        assert!(config("../x").is_err());
    }

    #[cfg(not(windows))]
    #[test]
    fn local_apis() {
        let api = local_api("home");
        assert!(api.ends_with("/home.sock"));
        assert_eq!(of_local_api(&api).as_deref(), Some("home"));
        // the default one is that of a network called weft
        assert_eq!(
            of_local_api(crate::sys::api::DEFAULT).as_deref(),
            Some("weft")
        );
        assert_eq!(of_local_api("/tmp/home.sock"), None);
    }
}
