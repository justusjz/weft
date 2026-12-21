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
    find(name, candidates(name))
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
