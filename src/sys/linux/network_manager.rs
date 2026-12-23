//! NetworkManager's own dnsmasq (`dns=dnsmasq` in its configuration), which
//! programs ask then. It takes servers for single names from a file, so
//! that Weft only gets the queries for the zones'. NetworkManager itself
//! can't be told about them without harm: given DNS servers for our
//! interface, it takes the interface over, and removes our routes.
//!
//! The file stays when Weft is killed: the zones' names don't resolve until
//! `recover`, all others do. It says whose it is, as our `/etc/resolv.conf`
//! does.

use std::{
    fs, io,
    net::IpAddr,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
};

use crate::{
    node::dns::parse_resolv_conf,
    sys::unix::resolv_conf::{Owner, header, owner},
};

/// There while it runs its dnsmasq.
const RUNNING: &str = "/run/NetworkManager/dnsmasq.pid";
/// The dnsmasq reads all files here when it starts.
const DIRECTORY: &str = "/etc/NetworkManager/dnsmasq.d";
const FILE: &str = "/etc/NetworkManager/dnsmasq.d/weft.conf";

/// Whether programs ask it, and only it, by what `/etc/resolv.conf` says
/// without us; and we can set it up.
pub fn is_asked(resolv_conf: &str) -> bool {
    let servers = parse_resolv_conf(resolv_conf, |_| None);
    let path = std::env::var_os("PATH").unwrap_or_default();
    !servers.is_empty()
        && servers.iter().all(|s| s.ip().is_loopback())
        && Path::new(RUNNING).exists()
        && Path::new(DIRECTORY).is_dir()
        && std::env::split_paths(&path).any(|dir| dir.join("nmcli").is_file())
}

/// Have it ask `servers`, through `interface`, for the names in `zones`.
/// Whether anything had to change.
pub fn set(interface: &str, servers: &[IpAddr], zones: &[String]) -> io::Result<bool> {
    let ours = contents(interface, std::process::id(), servers, zones);
    if fs::read_to_string(FILE).is_ok_and(|text| text == ours) {
        return Ok(false);
    }
    fs::write(FILE, ours)?;
    // whatever our umask is: it doesn't run as root
    fs::set_permissions(FILE, fs::Permissions::from_mode(0o644))?;
    if let Err(e) = reload() {
        let _ = fs::remove_file(FILE);
        return Err(e);
    }
    Ok(true)
}

/// Undo `set` for `interface`.
pub fn clear(interface: &str) -> io::Result<()> {
    remove_if(|owner| owner.interface == interface).map(|_| ())
}

/// Undo what a Weft that's gone left behind; whether there was anything.
pub fn recover() -> io::Result<bool> {
    remove_if(Owner::is_gone)
}

fn remove_if(which: impl Fn(&Owner) -> bool) -> io::Result<bool> {
    let text = fs::read_to_string(FILE).unwrap_or_default();
    if !owner(&text).is_some_and(|o| which(&o)) {
        return Ok(false);
    }
    fs::remove_file(FILE)?;
    // else it's not in use, or not anymore
    if Path::new(RUNNING).exists() {
        reload()?;
    }
    Ok(true)
}

fn contents(interface: &str, process: u32, servers: &[IpAddr], zones: &[String]) -> String {
    let mut text = header(interface, process);
    for zone in zones {
        for server in servers {
            text += &format!("server=/{zone}/{server}\n");
        }
        // with stop-dns-rebind, it drops answers with private addresses
        text += &format!("rebind-domain-ok=/{zone}/\n");
    }
    text
}

/// Restart the dnsmasq: it reads the files only then.
fn reload() -> io::Result<()> {
    let output = Command::new("nmcli")
        .args(["general", "reload", "dns-full"])
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| io::Error::new(e.kind(), format!("can't run nmcli: {e}")))?;
    if output.status.success() {
        return Ok(());
    }
    let error = String::from_utf8_lossy(&output.stderr);
    Err(io::Error::other(format!(
        "nmcli general reload dns-full: {}",
        error.trim().replace('\n', "; ")
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sends_only_the_zones() {
        let servers = [
            "fd98:fb49:5e44::53".parse().unwrap(),
            "100.100.100.53".parse().unwrap(),
        ];
        let text = contents("weft0", 7, &servers, &["internal".into()]);
        assert_eq!(owner(&text).unwrap().interface, "weft0");
        let settings: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(
            settings,
            [
                "server=/internal/fd98:fb49:5e44::53",
                "server=/internal/100.100.100.53",
                "rebind-domain-ok=/internal/",
            ]
        );
    }
}
