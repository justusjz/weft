//! The system's DNS on Linux, in one of several ways, by what programs ask per
//! `/etc/resolv.conf`:
//! - systemd-resolved, which takes DNS servers per network interface, with
//!   the zones each is for, and asks nobody else for the names in them. We
//!   set it up with its own tool, `resolvectl`. It forgets an interface's
//!   settings together with the interface, so nothing stays behind when
//!   we're gone, however we went.
//! - NetworkManager's dnsmasq, which takes servers for single names, too
//!   (see `network_manager`).
//! - anything else: our resolver goes into `/etc/resolv.conf`, with
//!   `resolvconf` if that writes it, and takes all queries (see `etc_dns`).

use std::{
    fs, io,
    net::{IpAddr, SocketAddr},
    path::Path,
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
};

use super::{netlink, network_manager};
use crate::{
    node::dns::parse_resolv_conf,
    sys::{
        tun::Route,
        unix::{etc_dns, resolv_conf::ResolvConf},
    },
    util::prefix::Prefix,
};

/// systemd-resolved's own server, which programs ask.
const STUB: &str = "127.0.0.53";
/// The servers systemd-resolved got for the system's networks: it keeps
/// this file next to its own server's, for programs that want them.
const SERVERS: &str = "/run/systemd/resolve/resolv.conf";
/// The same from NetworkManager, where it runs a local dnsmasq that
/// programs ask (`dns=dnsmasq`).
const NETWORK_MANAGER_SERVERS: &str = "/run/NetworkManager/no-stub-resolv.conf";

/// All but systemd-resolved keep what we set.
pub const STAYS: bool = true;

/// Whether programs ask systemd-resolved, and only it.
fn uses_stub(resolv_conf: &str) -> bool {
    let servers = parse_resolv_conf(resolv_conf, |_| None);
    let stub: IpAddr = STUB.parse().expect("an address");
    !servers.is_empty() && servers.iter().all(|s| s.ip() == stub)
}

/// Whom programs ask without us.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Resolved,
    NetworkManager,
    /// The servers in `/etc/resolv.conf`.
    Etc,
}

/// NetworkManager's dnsmasq couldn't be set up: don't try again.
static NOT_NETWORK_MANAGER: AtomicBool = AtomicBool::new(false);

fn way() -> Way {
    let resolv_conf = ResolvConf::system().original();
    if uses_stub(&resolv_conf) {
        Way::Resolved
    } else if !NOT_NETWORK_MANAGER.load(Ordering::Relaxed)
        && network_manager::is_asked(&resolv_conf)
    {
        Way::NetworkManager
    } else {
        Way::Etc
    }
}

/// Whether we can set up the system's DNS, or why not.
pub fn check() -> Result<(), String> {
    match way() {
        Way::Resolved => return check_resolved(),
        Way::NetworkManager => return Ok(()),
        Way::Etc => etc_dns::check()?,
    }
    if asks_itself(&ResolvConf::system().original(), |path| {
        fs::read_to_string(path).unwrap_or_default()
    }) {
        return Err(
            "dnsmasq on this machine takes its DNS servers from /etc/resolv.conf, where Weft \
             has to put its own: have it take them from elsewhere, with no-resolv or resolv-file \
             in /etc/dnsmasq.conf"
                .into(),
        );
    }
    Ok(())
}

fn check_resolved() -> Result<(), String> {
    if !Path::new(SERVERS).exists() {
        return Err("systemd-resolved isn't running".into());
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    if !std::env::split_paths(&path).any(|dir| dir.join("resolvectl").is_file()) {
        return Err("resolvectl, which sets up systemd-resolved, isn't installed".into());
    }
    Ok(())
}

/// Whether programs ask a dnsmasq on this machine that reads its own servers
/// from `/etc/resolv.conf`, its default: with our resolver there, the two
/// would ask each other. NetworkManager's and Debian's `resolvconf` package
/// tell theirs the servers in other ways.
fn asks_itself(resolv_conf: &str, read: impl Fn(&str) -> String) -> bool {
    let servers = parse_resolv_conf(resolv_conf, |_| None);
    if !servers.iter().any(|s| s.ip().is_loopback())
        || !read(NETWORK_MANAGER_SERVERS).is_empty()
        || !read("/run/dnsmasq/resolv.conf").is_empty()
    {
        return false;
    }
    let mut settings = read("/etc/dnsmasq.conf");
    if settings.is_empty() {
        return false;
    }
    for entry in fs::read_dir("/etc/dnsmasq.d")
        .into_iter()
        .flatten()
        .flatten()
    {
        settings += "\n";
        settings += &read(&entry.path().to_string_lossy());
    }
    !settings.lines().any(|line| {
        let line = line.trim();
        line == "no-resolv" || line.starts_with("resolv-file")
    })
}

/// The DNS servers of the system's networks, asked directly instead of
/// through systemd-resolved, which would ask us again. Also has those of
/// our own interface.
pub fn servers() -> Vec<SocketAddr> {
    let read = |path| {
        let text = fs::read_to_string(path).unwrap_or_default();
        parse_resolv_conf(&text, |name| nix::net::if_::if_nametoindex(name).ok())
    };
    if way() == Way::Resolved {
        return read(SERVERS);
    }
    let servers = etc_dns::servers();
    if !servers.is_empty() && servers.iter().all(|s| s.ip().is_loopback()) {
        let behind = read(NETWORK_MANAGER_SERVERS);
        if !behind.is_empty() {
            return behind;
        }
    }
    servers
}

/// Have the system ask `servers`, through the interface `name` (one we
/// created), for the names in `zones`: with `/etc/resolv.conf` for all.
pub fn set(name: &str, servers: &[IpAddr], zones: &[String]) -> io::Result<()> {
    if way() != Way::Resolved {
        return keep(name, servers, zones).map(|_| ());
    }
    // in case it was there before
    clear_others(name)?;
    for command in commands(name, servers, zones) {
        resolvectl(&command)?;
    }
    Ok(())
}

/// Set it again where someone else changed it (a DHCP client or
/// NetworkManager wrote `/etc/resolv.conf`), or what we took over from
/// theirs changed. Whether anything had to change.
pub fn keep(name: &str, servers: &[IpAddr], zones: &[String]) -> io::Result<bool> {
    let conf = ResolvConf::system();
    match way() {
        // systemd-resolved remembers what we set; unless it's new here
        Way::Resolved => {
            if conf.is_ours() {
                set(name, servers, zones)?;
                return Ok(true);
            }
            Ok(false)
        }
        Way::NetworkManager => match network_manager::set(name, servers, zones) {
            Ok(changed) => {
                if conf.is_ours() {
                    etc_dns::clear(name)?;
                }
                Ok(changed)
            }
            Err(e) => {
                log::info!(reason:% = e; "replacing /etc/resolv.conf instead of setting up NetworkManager's dnsmasq");
                NOT_NETWORK_MANAGER.store(true, Ordering::Relaxed);
                etc_dns::set(name, servers)
            }
        },
        Way::Etc => {
            network_manager::clear(name)?;
            etc_dns::set(name, servers)
        }
    }
}

/// All but systemd-resolved's settings.
fn clear_others(name: &str) -> io::Result<()> {
    let cleared = network_manager::clear(name);
    etc_dns::clear(name)?;
    cleared
}

pub fn recover() -> io::Result<bool> {
    let recovered = network_manager::recover();
    Ok(etc_dns::recover()? | recovered?)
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
    let way = way();
    clear_others(name)?;
    if way != Way::Resolved {
        return Ok(());
    }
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
    fn systemd_resolved_only_if_programs_ask_it() {
        assert!(uses_stub(
            "# comment\nnameserver 127.0.0.53\noptions edns0\nsearch lan\n"
        ));
        for conf in [
            "",
            "search lan\n",
            "nameserver 192.0.2.1\n",
            "nameserver 127.0.0.53\nnameserver 192.0.2.1\n",
            "nameserver 127.0.0.1\n",
        ] {
            assert!(!uses_stub(conf), "{conf}");
        }
    }

    #[test]
    fn notices_a_dnsmasq_that_would_ask_us() {
        let local = "nameserver 127.0.0.1\n";
        let asks = |resolv: &str, files: &[(&str, &str)]| {
            asks_itself(resolv, |path| {
                let file = files.iter().find(|(p, _)| *p == path);
                file.map(|(_, text)| text.to_string()).unwrap_or_default()
            })
        };
        let default = ("/etc/dnsmasq.conf", "#no-resolv\n");
        assert!(asks(local, &[default]));
        // other servers, or no dnsmasq
        assert!(!asks("nameserver 192.0.2.1\n", &[default]));
        assert!(!asks(local, &[]));
        // it gets its servers elsewhere
        for text in ["no-resolv\n", "resolv-file=/etc/dnsmasq-servers\n"] {
            assert!(!asks(local, &[("/etc/dnsmasq.conf", text)]));
        }
        for path in [NETWORK_MANAGER_SERVERS, "/run/dnsmasq/resolv.conf"] {
            assert!(!asks(local, &[default, (path, "nameserver 192.0.2.1\n")]));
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
