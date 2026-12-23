//! A default route through the TUN device on Linux, with policy routing,
//! like `wg-quick`: the route is in a table of its own, which everything
//! without our mark (see `underlay`) looks into, after the main table's
//! routes but its default one:
//!
//! ```text
//! 30564: from all lookup main suppress_prefixlength 0
//! 30565: not from all fwmark 0x77650000 lookup 30565
//! ```
//!
//! So local networks stay in reach, and the system's own default route
//! stays as it is, whoever changes it. The table's route goes with the
//! device: if we're killed, the rules stay, but find nothing, and the main
//! table's default route counts again.

use std::io;

use super::{netlink, underlay::MARK};
use crate::sys::{default_route::Family, underlay::Underlay};

/// Our routing table ("we").
pub const TABLE: u32 = 0x7765;
/// The rules' priorities: before the main table's (32766), after those of
/// most others.
const SUPPRESS_PRIORITY: u32 = 30564;
const TABLE_PRIORITY: u32 = 30565;

pub const BINDS: bool = false;

pub fn check() -> Result<(), String> {
    strict_interface("/proc/sys/net/ipv4/conf").map_or(Ok(()), |name| {
        Err(format!(
            "the kernel would drop the replies of Weft's peers, since it only takes packets where \
             it would send the answer (strict reverse path filtering, on {name}). Loose filtering \
             works: sysctl -w net.ipv4.conf.all.rp_filter=2"
        ))
    })
}

/// An interface with strict reverse path filtering, if any: the higher of
/// its own setting and that for all counts, 1 is strict and 2 loose. The
/// kernel looks our peers' addresses up without our mark, so they would be
/// behind the TUN device for it.
fn strict_interface(conf: &str) -> Option<String> {
    let value = |name: &str| -> u8 {
        std::fs::read_to_string(format!("{conf}/{name}/rp_filter"))
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    };
    let all = value("all");
    let mut names: Vec<String> = std::fs::read_dir(conf)
        .ok()?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| !["all", "default", "lo"].contains(&name.as_str()))
        .collect();
    names.sort();
    names.into_iter().find(|name| value(name).max(all) == 1)
}

/// The rules, in the order to add them.
fn rules(family: Family) -> [netlink::Rule; 2] {
    [
        netlink::Rule {
            family,
            priority: SUPPRESS_PRIORITY,
            table: libc::RT_TABLE_MAIN.into(),
            suppress_default: true,
            unless_mark: None,
        },
        netlink::Rule {
            family,
            priority: TABLE_PRIORITY,
            table: TABLE,
            suppress_default: false,
            unless_mark: Some(MARK),
        },
    ]
}

pub fn add(name: &str, family: Family) -> io::Result<()> {
    // the route first: until the rules are there, nothing looks for it
    netlink::add_default(index(name)?, family, TABLE)?;
    keep_rules(family).map(|_| ()).inspect_err(|_| {
        let _ = delete(name, family);
    })
}

pub fn keep(name: &str, family: Family) -> io::Result<bool> {
    let missing = is_new(netlink::add_default(index(name)?, family, TABLE))?;
    Ok(keep_rules(family)? | missing)
}

/// Add the rules that aren't there (some may be left from a Weft that was
/// killed); whether there were any.
fn keep_rules(family: Family) -> io::Result<bool> {
    let mut missing = false;
    for rule in rules(family) {
        missing |= is_new(netlink::add_rule(rule))?;
    }
    Ok(missing)
}

/// Whether what was to be added wasn't there yet.
fn is_new(added: io::Result<()>) -> io::Result<bool> {
    match added {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn delete(name: &str, family: Family) -> io::Result<()> {
    for rule in rules(family).into_iter().rev() {
        gone(netlink::delete_rule(rule))?;
    }
    // with the device, its routes are gone too
    let Ok(index) = index(name) else {
        return Ok(());
    };
    gone(netlink::delete_default(index, family, TABLE))
}

fn gone(deleted: io::Result<()>) -> io::Result<()> {
    match deleted {
        Err(e) if matches!(e.raw_os_error(), Some(libc::ESRCH | libc::ENOENT)) => Ok(()),
        // a kernel without IPv6
        Err(e) if e.raw_os_error() == Some(libc::EAFNOSUPPORT) => Ok(()),
        result => result,
    }
}

fn index(name: &str) -> io::Result<u32> {
    Ok(nix::net::if_::if_nametoindex(name)?)
}

/// `underlay` sets nothing up.
pub fn release() {}

/// Sockets have a mark instead (see `BINDS`).
pub fn underlay(_: &str) -> io::Result<Underlay> {
    Ok(Underlay::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_strict_filtering() {
        let dir = std::env::temp_dir().join(format!("weft-rp-filter-{}", std::process::id()));
        let conf = |values: &[(&str, &str)]| {
            let _ = std::fs::remove_dir_all(&dir);
            for (name, value) in values {
                std::fs::create_dir_all(dir.join(name)).unwrap();
                std::fs::write(dir.join(name).join("rp_filter"), format!("{value}\n")).unwrap();
            }
            strict_interface(dir.to_str().unwrap())
        };
        assert_eq!(conf(&[("all", "0"), ("eth0", "0"), ("lo", "1")]), None);
        assert_eq!(conf(&[("all", "0"), ("eth0", "2")]), None);
        // the higher one counts
        assert_eq!(conf(&[("all", "2"), ("eth0", "1")]), None);
        assert_eq!(
            conf(&[("all", "0"), ("eth0", "2"), ("eth1", "1")]).as_deref(),
            Some("eth1")
        );
        assert_eq!(
            conf(&[("all", "1"), ("eth0", "0")]).as_deref(),
            Some("eth0")
        );
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(strict_interface("/nonexistent"), None);
    }
}
