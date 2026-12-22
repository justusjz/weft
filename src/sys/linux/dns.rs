//! The system's DNS on Linux: systemd-resolved, which takes DNS servers
//! per network interface, with the zones each is for, and asks nobody else
//! for the names in them. We set it up with its own tool, `resolvectl`. It
//! forgets an interface's settings together with the interface, so nothing
//! stays behind when we're gone, however we went.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    process::{Command, Stdio},
};

use super::netlink;
use crate::{node::dns::parse_resolv_conf, sys::tun::Route, util::prefix::Prefix};

/// systemd-resolved's own server, which programs ask.
const STUB: &str = "127.0.0.53";
/// The servers systemd-resolved got for the system's networks: it keeps
/// this file next to its own server's, for programs that want them.
const SERVERS: &str = "/run/systemd/resolve/resolv.conf";

/// Whether we can set up the system's DNS, or why not: programs must ask
/// systemd-resolved (per /etc/resolv.conf), or its settings are for
/// nothing.
pub fn check() -> Result<(), String> {
    let conf = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    uses_stub(&conf)?;
    if !Path::new(SERVERS).exists() {
        return Err("systemd-resolved isn't running".into());
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    if !std::env::split_paths(&path).any(|dir| dir.join("resolvectl").is_file()) {
        return Err("resolvectl, which sets up systemd-resolved, isn't installed".into());
    }
    Ok(())
}

fn uses_stub(resolv_conf: &str) -> Result<(), String> {
    let servers = parse_resolv_conf(resolv_conf, |_| None);
    let stub: IpAddr = STUB.parse().expect("an address");
    if servers.is_empty() || servers.iter().any(|s| s.ip() != stub) {
        return Err(format!(
            "this system's DNS doesn't go through systemd-resolved ({STUB} in /etc/resolv.conf), \
             the only one Weft can set up on Linux so far"
        ));
    }
    Ok(())
}

/// The DNS servers of the system's networks, asked directly instead of
/// through systemd-resolved, which would ask us again. Also has those of
/// our own interface.
pub fn servers() -> Vec<SocketAddr> {
    let text = std::fs::read_to_string(SERVERS).unwrap_or_default();
    parse_resolv_conf(&text, |name| nix::net::if_::if_nametoindex(name).ok())
}

/// Have the system ask `servers`, through the interface `name` (one we
/// created), for the names in `zones`, and only for those.
pub fn set(name: &str, servers: &[IpAddr], zones: &[String]) -> io::Result<()> {
    for command in commands(name, servers, zones) {
        resolvectl(&command)?;
    }
    Ok(())
}

/// The servers come last: with the rest in place, no other names go there
/// even for a moment.
fn commands(name: &str, servers: &[IpAddr], zones: &[String]) -> Vec<Vec<String>> {
    let command = |what: &str, args: Vec<String>| {
        let mut command = vec![what.to_string(), name.to_string()];
        command.extend(args);
        command
    };
    vec![
        command("default-route", vec!["no".into()]),
        // "~": only where to ask, no search domain
        command("domain", zones.iter().map(|z| format!("~{z}")).collect()),
        // our resolver speaks plain DNS, inside this machine
        command("dnsovertls", vec!["no".into()]),
        // zones that exist only in the network can't have signatures up to
        // the root
        command("dnssec", vec!["no".into()]),
        command("dns", servers.iter().map(ToString::to_string).collect()),
    ]
}

/// Undo `set`.
pub fn clear(name: &str) -> io::Result<()> {
    resolvectl(&["revert".into(), name.into()])
}

fn resolvectl(args: &[String]) -> io::Result<()> {
    let output = Command::new("resolvectl")
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| io::Error::new(e.kind(), format!("can't run resolvectl: {e}")))?;
    if output.status.success() {
        return Ok(());
    }
    let error = String::from_utf8_lossy(&output.stderr);
    Err(io::Error::other(format!(
        "resolvectl {}: {}",
        args.join(" "),
        match error.trim() {
            "" => output.status.to_string(),
            error => error.replace('\n', "; "),
        }
    )))
}

/// Route `address`, our resolver's, to the interface `name`. Fails with
/// `AlreadyExists` if another interface has it, unlike `tun::add_route`:
/// it's the same for every node, so then another one runs here.
pub fn add_route(name: &str, address: IpAddr) -> io::Result<()> {
    let index = nix::net::if_::if_nametoindex(name)?;
    netlink::add_route(index, host_route(address))
}

/// Undo `add_route`; already gone is fine.
pub fn delete_route(name: &str, address: IpAddr) -> io::Result<()> {
    crate::sys::tun::delete_route(name, host_route(address))
}

fn host_route(address: IpAddr) -> Route {
    Route {
        prefix: Prefix::host(address),
        yields: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_with_systemd_resolved() {
        assert!(uses_stub("# comment\nnameserver 127.0.0.53\noptions edns0\nsearch lan\n").is_ok());
        for conf in [
            "",
            "search lan\n",
            "nameserver 192.0.2.1\n",
            "nameserver 127.0.0.53\nnameserver 192.0.2.1\n",
            "nameserver 127.0.0.1\n",
        ] {
            assert!(uses_stub(conf).is_err(), "{conf}");
        }
    }

    #[test]
    fn sends_only_the_zones() {
        let servers = ["fd98:fb49:5e44::53".parse().unwrap()];
        let commands = commands(
            "weft0",
            &servers,
            &["internal".into(), "corp.example".into()],
        );
        let lines: Vec<String> = commands.iter().map(|c| c.join(" ")).collect();
        assert_eq!(
            lines,
            [
                "default-route weft0 no",
                "domain weft0 ~internal ~corp.example",
                "dnsovertls weft0 no",
                "dnssec weft0 no",
                "dns weft0 fd98:fb49:5e44::53",
            ]
        );
    }
}
