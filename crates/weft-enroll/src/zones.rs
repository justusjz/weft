//! Split DNS: zones whose queries go to servers of their own
//! (`[[dns.forward]]`), instead of to the underlying network's resolvers.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use serde::{Deserialize, Deserializer, de::Error};

use super::prefix::Prefix;

/// The node's DNS resolver's IPv6 address: in a unique local prefix of its own
/// (random global ID 98fb495e44, RFC 4193), so that it collides with no
/// overlay.
pub const IPV6: Ipv6Addr = Ipv6Addr::new(0xfd98, 0xfb49, 0x5e44, 0, 0, 0, 0, 0x53);
/// The node's DNS resolver's IPv4 address, in the shared address space (RFC 6598),
/// where it hardly collides with anything either.
pub const IPV4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 53);

/// At most this many `[[dns.forward]]` entries.
pub const MAX_FORWARDS: usize = 16;
/// At most this many zones, in all forwards together.
pub const MAX_ZONES: usize = 64;
/// At most this many servers per forward.
pub const MAX_SERVERS: usize = 4;

const MAX_NAME_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

/// What `is_valid` expects, for error messages.
pub const SYNTAX: &str = "lowercase labels of letters, digits, hyphens and underscores, \
                          internationalized ones as A-labels (xn--...), no trailing dot";

/// Zones whose queries go to their own servers.
#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    /// Well-formed zone names (see `is_valid`), each with everything
    /// below it.
    pub zones: Vec<String>,
    /// Tried in turn, on port 53.
    #[serde(deserialize_with = "servers")]
    pub servers: Vec<IpAddr>,
    /// When none of the servers knows a name (they refuse, fail, refer us
    /// elsewhere, or stay silent): ask the underlying network's resolvers
    /// instead. Otherwise the client gets the last reply, or SERVFAIL.
    #[serde(default = "yes")]
    pub fallback: bool,
}

fn yes() -> bool {
    true
}

fn servers<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<IpAddr>, D::Error> {
    Vec::<String>::deserialize(d)?
        .iter()
        .map(|s| {
            s.parse()
                .map_err(|_| D::Error::custom(format!("server {s:?} is not an IP address")))
        })
        .collect()
}

/// Whether `name` is a well-formed zone name: lowercase ASCII labels of
/// letters, digits, hyphens and underscores (some internal zones have
/// them), not starting or ending with a hyphen, separated by dots, at most
/// 63 characters each and 253 in total, without a trailing dot. So the
/// root (`""` or `"."`), which would be all of DNS, isn't one;
/// internationalized names are given as A-labels. A single label
/// (`internal`, `lan`) is fine.
pub fn is_valid(name: &str) -> bool {
    name.len() <= MAX_NAME_LEN
        && name.split('.').all(|label| {
            (1..=MAX_LABEL_LEN).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        })
}

/// Top-level names that don't exist on the Internet: reserved for private
/// networks (`internal` by ICANN, `test` by RFC 6761), or in wide use there
/// and not to be delegated (RFC 6762, appendix G).
const PRIVATE_TLDS: [&str; 8] = [
    "internal", "intranet", "private", "corp", "home", "lan", "local", "test",
];

/// Whether `zone` (well-formed) has only names that mean nothing on the
/// Internet: a private top-level name, `home.arpa` (RFC 8375), or the
/// reverse zone of private addresses (see `message::is_private`), with
/// what's below them. A network that answers for any other zone replaces
/// names that may exist.
pub fn is_private(zone: &str) -> bool {
    let tld = zone.rsplit('.').next().unwrap_or(zone);
    PRIVATE_TLDS.contains(&tld)
        || zone == "home.arpa"
        || zone.ends_with(".home.arpa")
        || reverse_prefix(zone).is_some_and(super::message::is_private)
}

/// The addresses whose names are in the reverse zone `zone`
/// (`10.in-addr.arpa`: 10.0.0.0/8), if it is one.
fn reverse_prefix(zone: &str) -> Option<Prefix> {
    let labels = |rest: &str, max: usize| -> Option<Vec<String>> {
        let labels: Vec<String> = rest.split('.').rev().map(String::from).collect();
        (labels.len() <= max).then_some(labels)
    };
    if let Some(rest) = zone.strip_suffix(".in-addr.arpa") {
        let mut octets = [0; 4];
        let labels = labels(rest, octets.len())?;
        for (octet, label) in octets.iter_mut().zip(&labels) {
            *octet = label.parse().ok()?;
        }
        return Prefix::new(IpAddr::V4(octets.into()), 8 * labels.len() as u8);
    }
    let labels = labels(zone.strip_suffix(".ip6.arpa")?, 32)?;
    let mut address: u128 = 0;
    for (i, label) in labels.iter().enumerate() {
        let nibble = u128::from_str_radix(label, 16).ok().filter(|n| *n < 16)?;
        address |= nibble << (124 - 4 * i);
    }
    Prefix::new(IpAddr::V6(Ipv6Addr::from(address)), 4 * labels.len() as u8)
}

/// Checks the form of `forwards`: within the limits, each with at least one
/// zone and server; well-formed zones, none twice (in all forwards); no
/// server twice in a forward, and none of them `resolvers` (ours).
pub fn validate(forwards: &[Forward], resolvers: &[IpAddr]) -> Result<(), String> {
    if forwards.len() > MAX_FORWARDS {
        return Err(format!("more than {MAX_FORWARDS} [[dns.forward]] entries"));
    }
    let zones = forwards.iter().map(|f| f.zones.len()).sum::<usize>();
    if zones > MAX_ZONES {
        return Err(format!("more than {MAX_ZONES} zones in [[dns.forward]]"));
    }
    let mut seen = Vec::new();
    for forward in forwards {
        if forward.zones.is_empty() || forward.servers.is_empty() {
            return Err("each [[dns.forward]] needs at least one zone and one server".into());
        }
        if forward.servers.len() > MAX_SERVERS {
            return Err(format!(
                "a [[dns.forward]] has more than {MAX_SERVERS} servers"
            ));
        }
        for zone in &forward.zones {
            if !is_valid(zone) {
                return Err(format!("zone {zone:?} is not a zone name ({SYNTAX})"));
            }
            if seen.contains(&zone) {
                return Err(format!("zone {zone} is listed twice"));
            }
            seen.push(zone);
        }
        for (i, server) in forward.servers.iter().enumerate() {
            if forward.servers[..i].contains(server) {
                return Err(format!("server {server} is listed twice"));
            }
            if resolvers.contains(server) {
                return Err(format!("server {server} is Weft's own resolver"));
            }
        }
    }
    Ok(())
}

/// The DS type: its records belong to the zone above.
const TYPE_DS: u16 = 43;

/// Which forward a query's name belongs to: the one with its longest zone.
#[derive(Debug, Default)]
pub struct Routes {
    zones: HashMap<String, usize>,
}

impl Routes {
    /// The routes of validated `forwards` (zones are lowercase, and none is
    /// listed twice).
    pub fn new(forwards: &[Forward]) -> Routes {
        let zones = forwards
            .iter()
            .enumerate()
            .flat_map(|(i, forward)| forward.zones.iter().map(move |zone| (zone.clone(), i)))
            .collect();
        Routes { zones }
    }

    /// The forward `name` (lowercase, without a trailing dot) goes to, or
    /// none: then to the underlying network's resolvers. A DS record
    /// belongs to the zone above the one it's at (the parent signs it), so
    /// DS queries for a zone's own name go where that zone's parent goes.
    pub fn route(&self, name: &str, qtype: u16) -> Option<usize> {
        let mut suffix = Some(name);
        if qtype == TYPE_DS {
            suffix = parent(name);
        }
        while let Some(name) = suffix {
            if let Some(&i) = self.zones.get(name) {
                return Some(i);
            }
            suffix = parent(name);
        }
        None
    }
}

/// The name one label up, if there is one.
fn parent(name: &str) -> Option<&str> {
    name.split_once('.').map(|(_, parent)| parent)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forward(zones: &[&str], servers: &[&str]) -> Forward {
        Forward {
            zones: zones.iter().map(|z| z.to_string()).collect(),
            servers: servers.iter().map(|s| s.parse().unwrap()).collect(),
            fallback: true,
        }
    }

    #[test]
    fn private_zones() {
        for private in [
            "internal",
            "nas.internal",
            "lan",
            "home.arpa",
            "x.home.arpa",
            "10.in-addr.arpa",
            "1.168.192.in-addr.arpa",
            "20.172.in-addr.arpa",
            "d.f.ip6.arpa",
            "2.4.0.0.d.f.ip6.arpa",
        ] {
            assert!(is_private(private), "{private}");
        }
        for public in [
            "com",
            "example.com",
            "internal.example.com",
            "notinternal",
            "arpa",
            "myhome.arpa",
            "in-addr.arpa",
            "ip6.arpa",
            // more than the private addresses
            "172.in-addr.arpa",
            "192.in-addr.arpa",
            "f.ip6.arpa",
            "8.8.in-addr.arpa",
            // not reverse names
            "x.in-addr.arpa",
            "300.in-addr.arpa",
            "1.1.1.1.10.in-addr.arpa",
            "fd.ip6.arpa",
        ] {
            assert!(!is_private(public), "{public}");
        }
    }

    #[test]
    fn zone_names() {
        for good in [
            "internal",
            "corp.example.com",
            "_msdcs.example.org",
            "xn--bcher-kva.de",
        ] {
            assert!(is_valid(good), "{good}");
        }
        let long = format!("{}.com", "a".repeat(64));
        for bad in [
            "",
            ".",
            "Example.com",
            "example.com.",
            "-x.com",
            "a..b",
            "a b",
            &long,
        ] {
            assert!(!is_valid(bad), "{bad}");
        }
    }

    #[test]
    fn checks_forwards() {
        let ours: IpAddr = "fd98:fb49:5e44::53".parse().unwrap();
        assert!(validate(&[forward(&["internal"], &["fd42::53"])], &[ours]).is_ok());
        let cases = [
            (vec![forward(&[], &["fd42::53"])], "at least one zone"),
            (vec![forward(&["internal"], &[])], "at least one zone"),
            (
                vec![forward(&["Internal"], &["fd42::53"])],
                "not a zone name",
            ),
            (
                vec![
                    forward(&["a"], &["fd42::53"]),
                    forward(&["a"], &["fd42::54"]),
                ],
                "listed twice",
            ),
            (
                vec![forward(&["a"], &["fd42::53", "fd42::53"])],
                "listed twice",
            ),
            (
                vec![forward(&["a"], &["fd98:fb49:5e44::53"])],
                "own resolver",
            ),
            (
                vec![forward(&["a"], &["::1", "::2", "::3", "::4", "::5"])],
                "more than 4 servers",
            ),
        ];
        for (forwards, error) in cases {
            let e = validate(&forwards, &[ours]).unwrap_err();
            assert!(e.contains(error), "{e}");
        }
    }

    #[test]
    fn routes_by_the_longest_zone() {
        let routes = Routes::new(&[
            forward(&["example.com"], &["fd42::1"]),
            forward(&["corp.example.com", "internal"], &["fd42::2"]),
        ]);
        assert_eq!(routes.route("example.com", 1), Some(0));
        assert_eq!(routes.route("www.example.com", 1), Some(0));
        assert_eq!(routes.route("corp.example.com", 1), Some(1));
        assert_eq!(routes.route("a.b.corp.example.com", 28), Some(1));
        assert_eq!(routes.route("x.internal", 1), Some(1));
        assert_eq!(routes.route("example.org", 1), None);
        assert_eq!(routes.route("com", 1), None);
        // not a suffix by labels
        assert_eq!(routes.route("myexample.com", 1), None);
        // DS at a zone's apex: the parent's
        assert_eq!(routes.route("corp.example.com", TYPE_DS), Some(0));
        assert_eq!(routes.route("example.com", TYPE_DS), None);
        assert_eq!(routes.route("internal", TYPE_DS), None);
        assert_eq!(routes.route("x.corp.example.com", TYPE_DS), Some(1));
    }
}
