//! The TOML configuration file.

use std::{
    collections::BTreeMap,
    fmt, io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Deserializer, de::Error};
use zeroize::Zeroizing;

use crate::node::interfaces::LocalDiscovery;
use crate::{
    controlplane::{
        cert::{Blocklist, MAX_SEGMENT_NAME, valid_segments},
        control::{DEFAULT_REPORT_INTERVAL, MAX_REPORT_INTERVAL},
        hosts::Hosts,
        kem::Suite,
        message::{MAX_ADDRS, is_usable},
    },
    dataplane::aead::AeadAlgorithm,
    dataplane::firewall::{self, Peers, PortRange, Rule, Rules},
    dataplane::multicast::{Configured, Forward},
    node::files,
    util::prefix::{Prefix, to_mapped},
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Underlay address to listen on.
    pub listen: SocketAddr,
    /// Both required, unless `enrollment` provides them.
    pub certificate: Option<Source>,
    pub key: Option<Source>,
    /// An enrolled device's state directory (see docs/enrollment.md): the
    /// certificate, key, CAs, blocklist, lighthouses, relays and their
    /// hosts come from its bundle, not from this file.
    pub enrollment: Option<PathBuf>,
    /// The enrollment's files, once read (see `read_files`).
    #[serde(skip)]
    pub enrolled: Option<Enrolled>,
    /// The bundle's routes, and what became of them (see
    /// `add_bundle_routes`).
    #[serde(skip)]
    pub offered_routes: Vec<crate::controlplane::status::OfferedRoute>,
    /// What the bundle's segments carry, and what became of it (see
    /// `add_bundle_segments`).
    #[serde(skip)]
    pub offered_segments: Vec<crate::controlplane::status::OfferedDestination>,
    /// The bundle's split-DNS zones, and what became of them (see
    /// `add_bundle_zones`).
    #[serde(skip)]
    pub offered_zones: Vec<crate::controlplane::status::OfferedZone>,
    /// Why Weft's resolver can't run on this system (see
    /// `resolver::check`), if so: from whoever reads the configuration,
    /// before `read_files`. The sandboxed node couldn't find out itself.
    #[serde(skip)]
    pub no_resolver: Option<String>,
    /// Why the system can't have a default route through Weft, if so (see
    /// `sys::default_route`; set by whoever creates the TUN device).
    #[serde(skip)]
    pub no_default_route: Option<String>,
    /// Whether we set up the system's DNS ourselves (see
    /// `set_system_dns`), not an app that hands us its TUN device.
    #[serde(skip)]
    sets_system_dns: bool,
    /// The enrollment is a machine's (see `enroll::state::Decisions`): the
    /// bundle's firewall rules are among `inbound`.
    #[serde(skip)]
    pub machine: bool,
    /// Trusted CAs.
    #[serde(default)]
    pub ca: Vec<Source>,
    /// IDs of certificates trusted without a CA (pinned), signed or not.
    #[serde(default, deserialize_with = "hashes")]
    pub trusted: Vec<[u8; 32]>,
    /// Certificates and keys that are not trusted, even if a CA signed them.
    #[serde(default)]
    pub blocked: Vec<Blocked>,
    pub tun_name: Option<String>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// Addresses of the lighthouses (any of theirs; IPv4 as IPv4-mapped,
    /// like everywhere inside Weft).
    #[serde(default, deserialize_with = "addresses")]
    pub lighthouses: Vec<Ipv6Addr>,
    #[serde(default)]
    pub am_lighthouse: bool,
    /// Seconds between Reports to the lighthouses; 0: no Reports (we only
    /// ask them where peers are).
    #[serde(default = "default_report_interval")]
    pub report_interval: u64,
    /// Addresses of our relays: nodes that can't be reached directly (e.g.
    /// mobile devices) choose relays to be reached through.
    #[serde(default, deserialize_with = "addresses")]
    pub relays: Vec<Ipv6Addr>,
    /// Whether we relay for nodes that chose us.
    #[serde(default)]
    pub am_relay: bool,
    /// Underlay addresses to report to the lighthouses, in addition to the
    /// one they see (e.g. port forwardings).
    #[serde(default)]
    pub advertise: Vec<SocketAddr>,
    /// Finding our addresses in local networks, to report them, too.
    #[serde(default)]
    pub local_discovery: LocalDiscovery,
    /// Networks behind other nodes, which we route through them.
    #[serde(default)]
    pub routes: Vec<Route>,
    /// Reach the networks we serve (`local_cidrs`) through Weft's own proxy
    /// (see `node::gateway`) rather than the TUN device and the system's
    /// forwarding. Linux only; read at startup. Unless given: only for
    /// machines (see `uses_gateway_proxy`).
    pub gateway_proxy: Option<bool>,
    /// Our segments (broadcast domains, from the certificate) by name: the
    /// multicast and broadcast destinations each one carries.
    #[serde(default)]
    pub segments: BTreeMap<String, SegmentConfig>,
    #[serde(default = "one")]
    pub threads: usize,
    #[serde(default = "one")]
    pub udp_sockets: usize,
    #[serde(default = "one")]
    pub tun_queues: usize,
    /// Lock all memory, so that keys and decrypted packets never end up in
    /// swap. Only for machines where that is acceptable (no swap, or
    /// encrypted swap) may this be turned off.
    #[serde(default = "yes")]
    pub lock_memory: bool,
    /// Run the node in a separate, sandboxed process (see
    /// `node::privsep`). Only for debugging may this be turned off.
    #[serde(default, deserialize_with = "sandbox")]
    pub sandbox: Sandbox,
    /// Windows only: let everything inbound on the adapter past Defender,
    /// so that only the inbound rules filter the overlay.
    #[serde(default = "yes")]
    pub windows_firewall_bypass: bool,
    /// Windows only: the adapter's network category.
    #[serde(default)]
    pub windows_network_category: NetworkCategory,
    /// The local API's Unix socket, or on Windows its named pipe, for
    /// `weft reload`. Unused on Android and iOS.
    #[serde(default = "default_local_api")]
    pub local_api: String,
    /// Least severe log messages to show: error, warn, info or debug.
    #[serde(default = "default_log_level", deserialize_with = "log_level")]
    pub log_level: log::LevelFilter,
    /// How long a tunnel lives before it's replaced, in seconds.
    #[serde(default = "default_tunnel_lifetime")]
    pub tunnel_lifetime: u64,
    /// KEM suite for handshakes we start.
    #[serde(default = "default_suite", deserialize_with = "suite")]
    pub suite: Suite,
    /// KEM suites accepted for handshakes peers start.
    #[serde(default = "default_accepted_suites", deserialize_with = "suites")]
    pub accepted_suites: Vec<Suite>,
    /// AEADs for data packets, in order of preference: offered in this
    /// order for handshakes we start, and accepted for handshakes peers
    /// start.
    #[serde(default = "AeadAlgorithm::defaults", deserialize_with = "aeads")]
    pub aeads: Vec<AeadAlgorithm>,
    /// The network's pre-shared key file, sent in handshakes we start (and
    /// accepted in handshakes peers start).
    pub psk: Option<Source>,
    /// Further pre-shared keys accepted in handshakes peers start, e.g.
    /// while the network changes its PSK.
    #[serde(default)]
    pub accepted_psks: Vec<Source>,
    /// Never complete a handshake without a PSK (by default, tunnels with
    /// peers that lack it go without).
    #[serde(default)]
    require_psk: bool,
    /// DNS servers for host names in `[hosts]` (IP addresses, port 53 unless
    /// given); without any, those in /etc/resolv.conf at startup.
    #[serde(default, deserialize_with = "dns_servers")]
    pub dns_servers: Vec<SocketAddr>,
    /// Weft's own DNS resolver.
    #[serde(default)]
    pub dns: DnsSettings,
    /// Static underlay addresses of peers (all are tried at once): IP
    /// addresses, or host names that are resolved again and again; and for
    /// lighthouses and relays, a WebSocket URL (see docs/wire-format.md,
    /// WebSocket Paths).
    #[serde(default, deserialize_with = "hosts")]
    pub hosts: BTreeMap<Ipv6Addr, Vec<HostAddr>>,
    /// When WebSocket URLs in `[hosts]` are used.
    #[serde(default)]
    pub websocket: WebSocketMode,
    /// An HTTP proxy for WebSocket connections (`CONNECT`): `"http://"`,
    /// then an IP address or host name, and a port.
    #[serde(default, deserialize_with = "proxy")]
    pub proxy: Option<HostAddr>,
    /// As a lighthouse or relay: where to accept WebSocket connections,
    /// usually from a reverse proxy on the same host that terminates TLS
    /// (e.g. `127.0.0.1:8080`), and the path of the URL nodes use.
    pub websocket_listen: Option<SocketAddr>,
    #[serde(default = "default_websocket_path")]
    pub websocket_path: String,
    /// Inbound firewall rules: everything else is denied.
    #[serde(default)]
    pub inbound: Vec<FirewallRule>,
    /// Outbound firewall rules: without any, everything is allowed; with
    /// some, everything else is denied. `port` is the peer's port.
    #[serde(default)]
    pub outbound: Vec<FirewallRule>,
    /// ICMP (pings) from every peer to this node's own addresses, as an
    /// inbound rule after the configured ones.
    #[serde(default = "yes")]
    pub allow_icmp: bool,
    /// What happens to packets the inbound rules don't allow.
    #[serde(default)]
    pub inbound_action: Action,
    /// What happens to packets the outbound rules don't allow.
    #[serde(default)]
    pub outbound_action: Action,
}

/// Where a certificate, key, CA or PSK comes from: a file, or PEM text
/// right in the configuration (a value starting with `-----BEGIN`, which
/// no sensible path does).
#[derive(PartialEq, Eq)]
pub enum Source {
    File(PathBuf),
    Inline(Zeroizing<String>),
    /// A file's text, read earlier (see `Config::read_files`).
    Read {
        path: PathBuf,
        text: Zeroizing<String>,
    },
}

impl Source {
    /// The file's path (also once read), or `None` if inline.
    pub fn path(&self) -> Option<&Path> {
        match self {
            Source::File(path) | Source::Read { path, .. } => Some(path),
            Source::Inline(_) => None,
        }
    }

    /// For messages: the path, or `inline <what>`.
    pub fn describe(&self, what: &str) -> String {
        match self {
            Source::File(path) | Source::Read { path, .. } => path.display().to_string(),
            Source::Inline(_) => format!("inline {what}"),
        }
    }

    /// The text, from the file or the configuration.
    pub fn read(&self) -> io::Result<String> {
        match self {
            Source::File(path) => files::read(path),
            Source::Inline(text) | Source::Read { text, .. } => Ok(text.to_string()),
        }
    }

    /// The text of a secret, wiped when dropped.
    pub fn read_secret(&self) -> io::Result<Zeroizing<String>> {
        match self {
            Source::File(path) => files::read_secret(path),
            Source::Inline(text) | Source::Read { text, .. } => Ok(text.clone()),
        }
    }
}

// inline secrets must not end up in debug output
impl fmt::Debug for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Source::File(path) | Source::Read { path, .. } => path.fmt(f),
            Source::Inline(_) => f.write_str("<inline>"),
        }
    }
}

impl<'de> Deserialize<'de> for Source {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = Zeroizing::new(String::deserialize(d)?);
        if text.trim_start().starts_with("-----BEGIN") {
            Ok(Source::Inline(text))
        } else {
            Ok(Source::File(PathBuf::from(text.as_str())))
        }
    }
}

/// An enrolled device's files (see `enroll::state`): the bundle, the key,
/// and during a renewal the new key. The certificate is the bundle's.
pub struct Enrolled {
    pub dir: PathBuf,
    pub bundle: crate::enroll::message::SignedBundle,
    /// The key the certificate is for.
    pub key: Zeroizing<String>,
    /// A renewal's new key, not certified yet.
    pub new_key: Option<Zeroizing<String>>,
}

impl Enrolled {
    /// Whether the enrollment server is given by a host name (which the
    /// node looks up itself, see `dns::Blocking`).
    pub fn server_is_name(&self) -> bool {
        crate::enroll::message::server_host_port(&self.bundle.bundle().server).is_some_and(
            |(host, _)| !host.starts_with('[') && host.parse::<std::net::IpAddr>().is_err(),
        )
    }
}

impl fmt::Debug for Enrolled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Enrolled")
            .field("dir", &self.dir)
            .field("serial", &self.bundle.bundle().serial)
            .finish_non_exhaustive()
    }
}

/// A blocklist entry: a certificate ID or a key fingerprint (both as shown
/// by `weft print`), and optionally when the blocked certificate expires.
#[derive(Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Blocked {
    pub certificate: Option<String>,
    pub key: Option<String>,
    /// Only informational: after this, the entry is no longer needed, and
    /// Weft says so. It never unblocks anything.
    pub not_after: Option<toml::value::Datetime>,
}

impl Blocked {
    /// The entry as text, for messages.
    pub fn describe(&self) -> String {
        match (&self.certificate, &self.key) {
            (Some(id), _) => format!("certificate {id}"),
            (None, Some(fingerprint)) => format!("key {fingerprint}"),
            (None, None) => "(empty)".into(),
        }
    }
}

/// The addresses an enrolled device reaches the network through, as far as
/// its bundle gives them as such: the enrollment server's, and those of the
/// lighthouses and relays. Names aren't looked up.
fn underlay(bundle: &crate::enroll::message::Bundle) -> Vec<IpAddr> {
    let server = crate::enroll::message::server_host_port(&bundle.server)
        .and_then(|(host, _)| host.trim_matches(['[', ']']).parse().ok());
    let hosts = bundle.network.iter().flat_map(|n| &n.hosts);
    let endpoints =
        hosts.flat_map(|(_, endpoints)| endpoints).filter_map(|e| {
            match HostAddr::parse(e).ok()? {
                HostAddr::Ip(addr) => Some(addr.ip()),
                HostAddr::Name(_) => None,
                HostAddr::WebSocket(url) => url.host.trim_matches(['[', ']']).parse().ok(),
            }
        });
    server
        .into_iter()
        .chain(endpoints)
        .map(|a| a.to_canonical())
        .collect()
}

fn hashes<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 32]>, D::Error> {
    Vec::<String>::deserialize(d)?
        .iter()
        .map(|hex| parse_hash(hex).map_err(D::Error::custom))
        .collect()
}

fn parse_hash(hex: &str) -> Result<[u8; 32], String> {
    let invalid = || format!("{hex:?} is not 64 hexadecimal digits");
    // from_str_radix alone would accept a sign, e.g. "+1"
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let mut out = [0; 32];
    for (byte, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).unwrap();
        *byte = u8::from_str_radix(pair, 16).map_err(|_| invalid())?;
    }
    Ok(out)
}

/// Unix seconds of a TOML date (midnight UTC) or date and time with offset.
/// A time without an offset is ambiguous, and an error.
fn unix_time(t: &toml::value::Datetime) -> Result<u64, String> {
    use toml::value::Offset;
    let date = t.date.ok_or_else(|| format!("{t} has no date"))?;
    let seconds = match (t.time, t.offset) {
        (None, _) => 0,
        (Some(_), None) => return Err(format!("{t} needs a time zone, e.g. Z for UTC")),
        (Some(time), Some(offset)) => {
            let offset = match offset {
                Offset::Z => 0,
                Offset::Custom { minutes } => i64::from(minutes) * 60,
            };
            i64::from(time.hour) * 3600
                + i64::from(time.minute) * 60
                + i64::from(time.second.unwrap_or(0))
                - offset
        }
    };
    // days since 1970-01-01 (Howard Hinnant's algorithm)
    let (month, day) = (i64::from(date.month), i64::from(date.day));
    let year = i64::from(date.year) - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + seconds).map_err(|_| format!("{t} is before 1970"))
}

/// What happens to packets the firewall doesn't allow.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Drop them silently.
    Drop,
    /// Drop them, and answer with an ICMPv6 Destination Unreachable
    /// (administratively prohibited), so that applications fail right away.
    /// The default: a peer that completed a handshake already knows we
    /// exist, so silence hides nothing.
    #[default]
    Reject,
}

/// A firewall rule (inbound or outbound). It applies to peers with any of the `groups`, or with
/// an overlay address in any of the `cidrs`, or to all peers if neither is
/// given. Both in one rule is an error: write two rules instead, so that
/// nobody expects both to be required.
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FirewallRule {
    pub proto: Protocol,
    /// A port (`22`) or an inclusive range (`"8000-8999"`).
    #[serde(default, deserialize_with = "port_range")]
    pub port: Option<PortRange>,
    pub groups: Option<Vec<String>>,
    pub cidrs: Option<Vec<String>>,
    /// Our side's address must be in one of these prefixes (inbound: the
    /// destination, outbound: the source). Absent: one of our own
    /// addresses. Other prefixes are networks behind us, which we serve:
    /// peers may send to them through us, and we from them.
    pub local_cidrs: Option<Vec<String>>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Any,
    Icmp,
    Tcp,
    Udp,
}

/// A rule's `port`: an integer, or a string with one (`"22"`) or an
/// inclusive range (`"8000-8999"`).
fn port_range<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<PortRange>, D::Error> {
    struct Visitor;
    impl serde::de::Visitor<'_> for Visitor {
        type Value = PortRange;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a port (22) or a range of ports (\"8000-8999\")")
        }

        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<PortRange, E> {
            u16::try_from(v)
                .map(PortRange::from)
                .map_err(|_| E::custom(format!("port {v} is not between 0 and 65535")))
        }

        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<PortRange, E> {
            self.visit_i64(i64::try_from(v).unwrap_or(-1))
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<PortRange, E> {
            let invalid = || {
                E::custom(format!(
                    "{v:?} is neither a port (\"22\") nor a range of ports (\"8000-8999\")"
                ))
            };
            let port = |p: &str| {
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(invalid());
                }
                p.parse::<u16>().map_err(|_| invalid())
            };
            let (first, last) = match v.split_once('-') {
                Some((first, last)) => (port(first)?, port(last)?),
                None => (port(v)?, port(v)?),
            };
            if first > last {
                return Err(E::custom(format!("port range {v:?} ends before it starts")));
            }
            Ok(PortRange { first, last })
        }
    }
    d.deserialize_any(Visitor).map(Some)
}

pub use crate::weft_enroll::host::HostAddr;

/// The `websocket` setting (see docs/wire-format.md, Using WebSocket
/// Paths).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebSocketMode {
    /// When UDP gets no answer.
    #[default]
    Auto,
    /// Right away, alongside UDP.
    Always,
    Never,
}

fn default_websocket_path() -> String {
    "/".into()
}

fn proxy<'de, D: Deserializer<'de>>(d: D) -> Result<Option<HostAddr>, D::Error> {
    let text = String::deserialize(d)?;
    let invalid = || {
        D::Error::custom(format!(
            "proxy: {text:?} isn't \"http://\" with an IP address or host name and a port \
             (\"http://proxy.example.org:3128\")"
        ))
    };
    let rest = text.strip_prefix("http://").ok_or_else(invalid)?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    HostAddr::parse_udp(rest).map(Some).map_err(|_| invalid())
}

fn dns_servers<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<SocketAddr>, D::Error> {
    Vec::<String>::deserialize(d)?
        .iter()
        .map(|text| {
            text.parse()
                .or_else(|_| text.parse().map(|ip| SocketAddr::new(ip, 53)))
                .map_err(|_| {
                    D::Error::custom(format!(
                        "dns_servers: {text:?} is not an IP address (with an optional port)"
                    ))
                })
        })
        .collect()
}

/// `[dns]`: Weft's own DNS resolver (see `node::resolver`).
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DnsSettings {
    /// Be the system's DNS resolver, on fixed addresses routed into the TUN
    /// device, forwarding every query to the underlying network's
    /// resolvers (Android and iOS only, for now).
    #[serde(default)]
    pub resolver: bool,
    /// Split DNS: zones whose queries go to servers of their own.
    #[serde(default)]
    pub forward: Vec<crate::node::resolver::zones::Forward>,
    /// As a lighthouse: answer peers' DNS queries for the nodes' hostnames.
    pub serve: Option<ServeSettings>,
}

/// `[dns.serve]`: a lighthouse's DNS server (see `node::serve`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServeSettings {
    /// What follows the hostnames, e.g. `internal`.
    pub zone: String,
}

/// A network behind another node: packets for `prefix` go to `via` (any of
/// the node's addresses), which forwards them. With several, to the first
/// one that works.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Route {
    #[serde(deserialize_with = "prefix")]
    pub prefix: Prefix,
    #[serde(deserialize_with = "one_or_more")]
    pub via: Vec<Ipv6Addr>,
    /// A route of the network's that nobody here decided on (a machine's):
    /// another of this system's routes to the same prefix wins, e.g. to a
    /// LAN it's connected to.
    #[serde(skip)]
    pub yields: bool,
}

/// A segment: the UDP destinations (multicast or broadcast addresses, with
/// or without a port) that go to its members, and that its members may
/// send us.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SegmentConfig {
    #[serde(default, deserialize_with = "forward")]
    pub forward: Vec<Forward>,
    /// What it forwards needs no `inbound` rule: it's from the bundle, and
    /// accepting it allowed it (see `add_bundle_segments`).
    #[serde(skip)]
    pub open: bool,
}

fn forward<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Forward>, D::Error> {
    Vec::<String>::deserialize(d)?
        .iter()
        .map(|f| f.parse().map_err(D::Error::custom))
        .collect()
}

fn prefix<'de, D: Deserializer<'de>>(d: D) -> Result<Prefix, D::Error> {
    String::deserialize(d)?.parse().map_err(D::Error::custom)
}

/// Like `addresses`, or a single one by itself.
fn one_or_more<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Ipv6Addr>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged, expecting = "expected an IP address, or a list of them")]
    enum OneOrMore {
        One(IpAddr),
        More(Vec<IpAddr>),
    }
    let addresses = match OneOrMore::deserialize(d)? {
        OneOrMore::One(address) => vec![address],
        OneOrMore::More(addresses) => addresses,
    };
    Ok(addresses.into_iter().map(to_mapped).collect())
}

/// Peers' addresses, IPv4 or IPv6, in the 16-byte form used inside Weft.
fn addresses<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Ipv6Addr>, D::Error> {
    Ok(Vec::<IpAddr>::deserialize(d)?
        .into_iter()
        .map(to_mapped)
        .collect())
}

fn hosts<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<Ipv6Addr, Vec<HostAddr>>, D::Error> {
    BTreeMap::<IpAddr, Vec<String>>::deserialize(d)?
        .into_iter()
        .map(|(peer, entries)| {
            let peer = to_mapped(peer);
            let addrs = entries
                .iter()
                .map(|e| HostAddr::parse(e))
                .collect::<Result<_, _>>()
                .map_err(D::Error::custom)?;
            Ok((peer, addrs))
        })
        .collect()
}

fn default_log_level() -> log::LevelFilter {
    log::LevelFilter::Info
}

/// The `windows_network_category` setting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkCategory {
    #[default]
    Private,
    Public,
    /// Left to Windows (usually Public for a new network, or what the
    /// user chose).
    Unset,
}

/// The `sandbox` setting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Sandbox {
    /// `false`: no sandbox at all.
    Off,
    /// `true`: system calls outside the allowlist kill the process.
    #[default]
    On,
    /// `"log"`: like `On`, but system calls outside the allowlist are
    /// logged and then carried out, to try the allowlist in production.
    Log,
}

impl Sandbox {
    pub fn enabled(self) -> bool {
        self != Sandbox::Off
    }
}

fn sandbox<'de, D: Deserializer<'de>>(d: D) -> Result<Sandbox, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Bool(bool),
        Str(String),
    }
    match Raw::deserialize(d) {
        Ok(Raw::Bool(true)) => Ok(Sandbox::On),
        Ok(Raw::Bool(false)) => Ok(Sandbox::Off),
        Ok(Raw::Str(s)) if s == "log" => Ok(Sandbox::Log),
        _ => Err(D::Error::custom(
            "invalid sandbox, expected true, false or \"log\"",
        )),
    }
}

fn log_level<'de, D: Deserializer<'de>>(d: D) -> Result<log::LevelFilter, D::Error> {
    use log::LevelFilter;
    match String::deserialize(d)?.as_str() {
        "error" => Ok(LevelFilter::Error),
        "warn" => Ok(LevelFilter::Warn),
        "info" => Ok(LevelFilter::Info),
        "debug" => Ok(LevelFilter::Debug),
        other => Err(D::Error::custom(format!(
            "unknown log_level {other:?}, expected \"error\", \"warn\", \"info\" or \"debug\""
        ))),
    }
}

fn default_mtu() -> u16 {
    1420
}

fn default_report_interval() -> u64 {
    DEFAULT_REPORT_INTERVAL.as_secs()
}

fn default_tunnel_lifetime() -> u64 {
    15 * 60
}

fn one() -> usize {
    1
}

fn default_local_api() -> String {
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    return crate::sys::api::DEFAULT.into();
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    )))]
    String::new()
}

fn yes() -> bool {
    true
}

fn default_suite() -> Suite {
    Suite::MlKem1024P384
}

fn default_accepted_suites() -> Vec<Suite> {
    Suite::ALL.to_vec()
}

fn parse_suite<E: Error>(name: &str) -> Result<Suite, E> {
    Suite::from_name(name).ok_or_else(|| {
        let known: Vec<_> = Suite::ALL.iter().map(|s| s.name()).collect();
        E::custom(format!("unknown suite {name:?}, expected one of {known:?}"))
    })
}

fn suite<'de, D: Deserializer<'de>>(d: D) -> Result<Suite, D::Error> {
    parse_suite(&String::deserialize(d)?)
}

fn aeads<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<AeadAlgorithm>, D::Error> {
    Vec::<String>::deserialize(d)?
        .iter()
        .map(|name| {
            AeadAlgorithm::from_name(name).ok_or_else(|| {
                let known: Vec<_> = AeadAlgorithm::ALL.iter().map(|a| a.name()).collect();
                D::Error::custom(format!("unknown AEAD {name:?}, expected one of {known:?}"))
            })
        })
        .collect()
}

/// Check the `aeads` setting: ChaCha20-Poly1305 is mandatory (for now),
/// no duplicates, and only algorithms this CPU runs in hardware.
fn validate_aeads(
    aeads: &[AeadAlgorithm],
    hardware_supported: impl Fn(AeadAlgorithm) -> bool,
) -> Result<(), String> {
    if !aeads.contains(&AeadAlgorithm::ChaCha20Poly1305) {
        return Err("aeads must contain \"chacha20-poly1305\"".into());
    }
    for (i, a) in aeads.iter().enumerate() {
        if aeads[..i].contains(a) {
            return Err(format!("aeads lists {:?} twice", a.name()));
        }
        if !hardware_supported(*a) {
            return Err(format!(
                "{:?} needs hardware support, which this CPU doesn't have",
                a.name()
            ));
        }
    }
    Ok(())
}

fn suites<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Suite>, D::Error> {
    Vec::<String>::deserialize(d)?
        .iter()
        .map(|name| parse_suite(name))
        .collect()
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        let config: Config =
            toml::from_str(text).map_err(|e| crate::util::text::toml_error(text, &e))?;
        config.validate()?;
        // with an enrollment, the network's part comes with the bundle
        if config.enrollment.is_none() {
            config.validate_network()?;
        }
        Ok(config)
    }

    pub fn load(path: &Path) -> Result<Config, String> {
        // may hold inline secrets
        let text = Zeroizing::new(
            std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?,
        );
        Config::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    fn validate(&self) -> Result<(), String> {
        if self.enrollment.is_some() {
            let from_bundle = [
                ("certificate", self.certificate.is_some()),
                ("key", self.key.is_some()),
                ("ca", !self.ca.is_empty()),
                ("blocked", !self.blocked.is_empty()),
                ("lighthouses", !self.lighthouses.is_empty()),
                ("relays", !self.relays.is_empty()),
            ];
            if let Some((name, _)) = from_bundle.iter().find(|(_, set)| *set) {
                return Err(format!(
                    "{name} comes from the enrollment's bundle: remove it from the configuration"
                ));
            }
        } else if self.certificate.is_none() || self.key.is_none() {
            return Err("certificate and key are required (or an enrollment)".into());
        }
        // the system has the last word on a device's name (its length,
        // above all); this is what no system takes, and what Weft's own
        // use of it needs: it's an argument of ifconfig, route and
        // resolvectl, and goes into messages
        if let Some(name) = &self.tun_name
            && (name.is_empty()
                || name.len() > 255
                || name.starts_with('-')
                || name
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '/' | '\\')))
        {
            return Err(format!(
                "tun_name {name:?} is not a device's name: not empty, not starting with -, and \
                 without / or \\"
            ));
        }
        if !self.dns.forward.is_empty() && !self.dns.resolver {
            return Err(
                "[[dns.forward]] needs Weft's resolver: set resolver = true in [dns]".into(),
            );
        }
        if let Some(serve) = &self.dns.serve {
            if !self.am_lighthouse {
                return Err(
                    "[dns.serve] is for lighthouses: only they know which nodes there are".into(),
                );
            }
            if !crate::node::resolver::zones::is_valid(&serve.zone) {
                return Err(format!(
                    "[dns.serve] zone {:?} is not a zone name (lowercase, without a trailing \
                     dot)",
                    serve.zone
                ));
            }
        }
        let resolvers = [
            crate::node::resolver::IPV6.into(),
            crate::node::resolver::IPV4.into(),
        ];
        crate::node::resolver::zones::validate(&self.dns.forward, &resolvers)?;
        for (peer, entries) in &self.hosts {
            let urls = entries
                .iter()
                .filter(|e| matches!(e, HostAddr::WebSocket(_)));
            if urls.count() > 1 {
                return Err(format!(
                    "[hosts] has more than one WebSocket URL for {peer}"
                ));
            }
        }
        if self.websocket_listen.is_some() {
            if !self.am_lighthouse && !self.am_relay {
                return Err("websocket_listen is for lighthouses and relays \
                            (am_lighthouse, am_relay)"
                    .into());
            }
            if !cfg!(unix) || cfg!(any(target_os = "android", target_os = "ios")) {
                return Err("websocket_listen isn't supported on this system yet".into());
            }
        }
        if !self.websocket_path.starts_with('/')
            || self
                .websocket_path
                .bytes()
                .any(|b| !b.is_ascii_graphic() || b == b'?')
        {
            return Err(format!(
                "websocket_path {:?} must start with / and be printable ASCII without spaces or ?",
                self.websocket_path
            ));
        }
        for (i, route) in self.routes.iter().enumerate() {
            if self.routes[..i].iter().any(|r| r.prefix == route.prefix) {
                return Err(format!(
                    "routes has {} twice (for several gateways, list them all in via)",
                    route.prefix
                ));
            }
            if route.via.is_empty() {
                return Err(format!("routes: {} has no gateway (via)", route.prefix));
            }
            if let Some(via) = (1..route.via.len())
                .find(|&i| route.via[..i].contains(&route.via[i]))
                .map(|i| route.via[i].to_canonical())
            {
                return Err(format!(
                    "routes: {} has the gateway {via} twice",
                    route.prefix
                ));
            }
        }
        // the kernel only takes routes to networks
        for prefix in self.routes.iter().map(|r| r.prefix) {
            if prefix.network() != prefix {
                return Err(format!(
                    "{prefix} isn't a network (host bits are set): did you mean {}?",
                    prefix.network()
                ));
            }
        }
        for entry in &self.blocked {
            match (&entry.certificate, &entry.key) {
                (Some(hash), None) | (None, Some(hash)) => {
                    parse_hash(hash).map_err(|e| format!("blocked: {e}"))?;
                }
                _ => {
                    return Err(
                        "a blocked entry has either certificate or key; for both, write two entries"
                            .into(),
                    );
                }
            }
            if let Some(t) = &entry.not_after {
                unix_time(t).map_err(|e| format!("blocked: {e}"))?;
            }
        }
        if self.tunnel_lifetime < 10 {
            return Err("tunnel_lifetime must be at least 10 seconds".into());
        }
        if self.report_interval > MAX_REPORT_INTERVAL.as_secs() {
            return Err(format!(
                "report_interval must be at most {} seconds",
                MAX_REPORT_INTERVAL.as_secs()
            ));
        }
        if self.accepted_suites.is_empty() {
            return Err("accepted_suites must not be empty".into());
        }
        if self.require_psk && self.psk.is_none() {
            return Err("require_psk needs a psk to send".into());
        }
        validate_aeads(&self.aeads, AeadAlgorithm::hardware_supported)?;
        if self.threads == 0 || self.udp_sockets == 0 || self.tun_queues == 0 {
            return Err("threads, udp_sockets and tun_queues must be at least 1".into());
        }
        if self.advertise.len() > MAX_ADDRS {
            return Err(format!("at most {MAX_ADDRS} addresses can be advertised"));
        }
        if let Some(addr) = self.advertise.iter().find(|a| !is_usable(a)) {
            return Err(format!(
                "{addr} can't be advertised: no node could send to it"
            ));
        }
        for (name, segment) in &self.segments {
            if !valid_segments(std::slice::from_ref(name)) {
                return Err(format!(
                    "segment {name:?}: names have 1 to {MAX_SEGMENT_NAME} bytes"
                ));
            }
            for (i, f) in segment.forward.iter().enumerate() {
                // broadcast addresses of our networks are checked against
                // the certificate at startup
                let possible = match f.addr {
                    IpAddr::V4(_) => true,
                    IpAddr::V6(v6) => v6.is_multicast(),
                };
                if !possible {
                    return Err(format!(
                        "segment {name:?}: {f} is neither a multicast nor a broadcast address"
                    ));
                }
                if segment.forward[..i].contains(f) {
                    return Err(format!("segment {name:?} forwards {f} twice"));
                }
            }
        }
        for rule in self.inbound.iter().chain(&self.outbound) {
            if rule.port.is_some() && matches!(rule.proto, Protocol::Any | Protocol::Icmp) {
                return Err(format!(
                    "a port only makes sense for tcp or udp rules: {rule:?}"
                ));
            }
            if rule.groups.is_some() && rule.cidrs.is_some() {
                return Err(format!(
                    "a rule has either groups or cidrs; for both, write two rules: {rule:?}"
                ));
            }
            for cidr in rule.cidrs.iter().chain(&rule.local_cidrs).flatten() {
                cidr.parse::<Prefix>()?;
            }
        }
        Ok(())
    }

    /// What depends on the network's part of the configuration, which comes
    /// from the bundle with an enrollment: checked after applying it.
    fn validate_network(&self) -> Result<(), String> {
        if self.ca.is_empty() && self.trusted.is_empty() {
            return Err(
                "nothing is trusted: configure a CA (ca) or certificate IDs (trusted)".into(),
            );
        }
        if self.report_interval == 0 && !self.lighthouses.is_empty() {
            // both only reach the peers through Reports
            if !self.relays.is_empty() {
                return Err(
                    "relays are announced in Reports to the lighthouses: they need a \
                            report_interval other than 0"
                        .into(),
                );
            }
            if !self.advertise.is_empty() {
                return Err("advertise is for Reports to the lighthouses: it needs a \
                            report_interval other than 0"
                    .into());
            }
        }
        if self.relays.len() > MAX_ADDRS {
            return Err(format!("at most {MAX_ADDRS} relays can be configured"));
        }
        if self.uses_gateway_proxy() && !cfg!(target_os = "linux") {
            return Err("gateway_proxy is only supported on Linux".into());
        }
        if self.am_relay && !self.relays.is_empty() {
            // nothing relayed travels through a relayed tunnel: a relay
            // others can only reach through relays relays for nobody
            return Err(
                "a relay (am_relay) must be reachable directly: it can't have relays".into(),
            );
        }
        if self.lighthouses.is_empty()
            && let Some(relay) = self.relays.iter().find(|r| !self.hosts.contains_key(r))
        {
            return Err(format!(
                "relay {relay} needs an entry in [hosts], or lighthouses to find it"
            ));
        }
        if !self.am_lighthouse {
            for lighthouse in &self.lighthouses {
                if !self.hosts.contains_key(lighthouse) {
                    return Err(format!("lighthouse {lighthouse} needs an entry in [hosts]"));
                }
            }
        }
        Ok(())
    }

    /// The certificate, key, CAs and PSKs: where each comes from.
    pub fn sources(&self) -> impl Iterator<Item = &Source> {
        self.certificate
            .iter()
            .chain(&self.key)
            .chain(&self.ca)
            .chain(&self.psk)
            .chain(&self.accepted_psks)
    }

    /// Read the files the configuration refers to now, with `read` (e.g.
    /// `files::read_secret`): afterwards, nothing in it needs the file
    /// system. Their texts are wiped when dropped, since keys are among
    /// them.
    pub fn read_files(
        &mut self,
        read: impl FnMut(&Path) -> io::Result<Zeroizing<String>>,
    ) -> io::Result<()> {
        self.read_with(true, read)
    }

    /// What `read_files` makes of an enrollment (the network's routes,
    /// rules and what it offers), without reading a key or PSK: for who
    /// only shows the network (the desktop service, asked by any user,
    /// again and again), and has no business holding its keys. The
    /// certificate and CAs of a configuration without enrollment stay
    /// files, and `enrolled` stays empty: no node starts from this.
    pub fn read_without_secrets(
        &mut self,
        read: impl FnMut(&Path) -> io::Result<Zeroizing<String>>,
    ) -> io::Result<()> {
        self.read_with(false, read)
    }

    fn read_with(
        &mut self,
        secrets: bool,
        mut read: impl FnMut(&Path) -> io::Result<Zeroizing<String>>,
    ) -> io::Result<()> {
        // the network's are left out instead (see `add_bundle_routes`)
        if let Some(reason) = &self.no_default_route
            && let Some(route) = self.routes.iter().find(|r| r.prefix.len() == 0)
        {
            return Err(io::Error::other(format!(
                "[[routes]] can't have {}: {reason}",
                route.prefix
            )));
        }
        if let Some(dir) = self.enrollment.clone() {
            self.apply_enrollment(&dir, secrets, &mut read)?;
        }
        if !secrets {
            return Ok(());
        }
        let sources = self
            .certificate
            .iter_mut()
            .chain(&mut self.key)
            .chain(&mut self.ca)
            .chain(&mut self.psk)
            .chain(&mut self.accepted_psks);
        for source in sources {
            if let Source::File(path) = source {
                let text = read(path)?;
                let path = std::mem::take(path);
                *source = Source::Read { path, text };
            }
        }
        Ok(())
    }

    /// Warn about key and PSK files others may read or change (see
    /// `files::warn_if_exposed`). Where the files are read from disk: the
    /// sandboxed node can't look at them.
    pub fn warn_exposed_secrets(&self) {
        let secrets = self.key.iter().chain(&self.psk).chain(&self.accepted_psks);
        for path in secrets.filter_map(Source::path) {
            files::warn_if_exposed_path(path);
        }
    }

    /// Forget the texts `read_files` read (wiping them), once they're
    /// loaded: what's left refers to the files again.
    pub fn forget_files(&mut self) {
        let sources = self
            .certificate
            .iter_mut()
            .chain(&mut self.key)
            .chain(&mut self.ca)
            .chain(&mut self.psk)
            .chain(&mut self.accepted_psks);
        for source in sources {
            if let Source::Read { path, .. } = source {
                *source = Source::File(std::mem::take(path));
            }
        }
    }

    /// With an enrollment: finish a renewal that was interrupted after its
    /// bundle was stored (see `enroll::state`), so that the key file is
    /// the certified one. Errors show up when the files are read.
    pub fn finish_renewal(&self) {
        if let Some(dir) = &self.enrollment {
            let _ = crate::enroll::state::load(dir);
        }
    }

    /// The files of an enrollment's state directory (see `enroll::state`),
    /// which `read_files` reads.
    pub fn enrollment_files(&self) -> Vec<PathBuf> {
        self.enrollment
            .iter()
            .flat_map(|dir| crate::enroll::state::FILES.map(|name| dir.join(name)))
            .collect()
    }

    /// Read the enrollment's files, and apply its bundle: the certificate
    /// and key, and the network's part of the configuration. A missing
    /// `new-key` is no error (`read` reports it as `NotFound`).
    fn apply_enrollment(
        &mut self,
        dir: &Path,
        secrets: bool,
        read: &mut impl FnMut(&Path) -> io::Result<Zeroizing<String>>,
    ) -> io::Result<()> {
        use crate::enroll::{message::hex, state};
        let invalid = |e: String| io::Error::new(io::ErrorKind::InvalidData, e);
        let optional = |result: io::Result<Zeroizing<String>>| match result {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        };
        let bundle_path = dir.join(state::BUNDLE);
        let bundle = state::decode_bundle(&read(&bundle_path)?)
            .map_err(|e| invalid(format!("{}: {e}", bundle_path.display())))?;
        let Some(network) = bundle.bundle().network.clone() else {
            return Err(invalid(format!(
                "{}: the server removed this device from the network",
                dir.display()
            )));
        };
        let keys = match secrets {
            true => Some(Self::enrolled_keys(dir, &network, read)?),
            false => None,
        };
        self.ca = network
            .cas
            .iter()
            .map(|ca| Source::Inline(Zeroizing::new(crate::node::files::encode_ca(ca))))
            .collect();
        self.blocked = network
            .blocked
            .iter()
            .map(|entry| {
                let (certificate, key) = match entry.what {
                    crate::enroll::message::Blocked::Certificate(id) => (Some(hex(&id)), None),
                    crate::enroll::message::Blocked::Key(f) => (None, Some(hex(&f))),
                };
                Blocked {
                    certificate,
                    key,
                    not_after: None,
                }
            })
            .collect();
        self.lighthouses = network.lighthouses.clone();
        self.relays = network.relays.clone();
        let decisions = match optional(read(&dir.join(state::DECISIONS)))? {
            Some(text) => state::Decisions::parse(&text).unwrap_or_else(|e| {
                log::warn!(
                    error:% = e;
                    "can't read accepted.toml: using none of the network's routes, \
                     segments and DNS zones, nor a machine's firewall rules"
                );
                state::Decisions::default()
            }),
            None => state::Decisions::default(),
        };
        self.add_bundle_routes(&network.routes, &decisions, &underlay(bundle.bundle()));
        self.add_bundle_segments(
            &network.segments,
            &decisions,
            &network.certificate.tbs().addresses,
        );
        // after the routes: a zone's servers may be behind them, and they
        // may cover the resolver's addresses
        self.add_bundle_zones(
            &network.dns_forward,
            &decisions,
            &network.certificate.tbs().addresses,
        );
        self.add_bundle_rules(network.machine.as_ref(), &decisions);
        for (address, endpoints) in &network.hosts {
            let entries = self.hosts.entry(*address).or_default();
            for endpoint in endpoints {
                // checked when the bundle was decoded
                let entry = HostAddr::parse(endpoint).map_err(invalid)?;
                if !entries.contains(&entry) {
                    entries.push(entry);
                }
            }
        }
        self.validate_network()
            .map_err(|e| invalid(format!("{}: {e}", bundle_path.display())))?;
        self.enrolled = keys.map(|(key, new_key)| Enrolled {
            dir: dir.to_path_buf(),
            bundle,
            key,
            new_key,
        });
        Ok(())
    }

    /// The enrollment's key, which the certificate of `network` is for, and
    /// a renewal's new one, not certified yet.
    fn enrolled_keys(
        dir: &Path,
        network: &crate::enroll::message::Network,
        read: &mut impl FnMut(&Path) -> io::Result<Zeroizing<String>>,
    ) -> io::Result<(Zeroizing<String>, Option<Zeroizing<String>>)> {
        use crate::enroll::state;
        let optional = |result: io::Result<Zeroizing<String>>| match result {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        };
        let key = optional(read(&dir.join(state::KEY)))?;
        let new_key = optional(read(&dir.join(state::NEW_KEY)))?;
        // the key the certificate is for; the other one is a renewal's
        let certified = &network.certificate.tbs().public_key;
        let is_certified = |text: &Zeroizing<String>| {
            crate::node::files::decode_key(crate::node::files::LABEL_PRIVATE_KEY, text)
                .is_ok_and(|k| k.public_key() == certified)
        };
        match (key, new_key) {
            (Some(key), new_key) if is_certified(&key) => Ok((key, new_key)),
            (_, Some(new_key)) if is_certified(&new_key) => Ok((new_key, None)),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{}: the bundle's certificate isn't for the stored key",
                    dir.display()
                ),
            )),
        }
    }

    /// Add the bundle's routes the user accepted to our own, which win
    /// (see `enroll::state::Decisions`). Default routes are left out where
    /// the system can't have them (see `no_default_route`).
    ///
    /// A machine takes those it hasn't rejected, unless they cover one of
    /// `underlay`, the addresses it reaches the network itself through: it
    /// would lose the network, and with it whoever could undo that. Nor a
    /// default route: whoever reaches the machine from the Internet would
    /// lose it, since its answers would go into the tunnel. Android
    /// and iOS never send Weft's own packets into its tunnel.
    fn add_bundle_routes(
        &mut self,
        routes: &[crate::enroll::message::Route],
        decisions: &crate::enroll::state::Decisions,
        underlay: &[IpAddr],
    ) {
        use crate::{
            controlplane::status::{OfferedRoute, RouteState},
            enroll::state::Decision,
        };
        self.offered_routes.clear();
        for route in routes {
            let undecided_machine = decisions.machine
                && decisions.route(route.prefix) == Decision::Undecided
                && !cfg!(any(target_os = "android", target_os = "ios"));
            let no_default = self.no_default_route.as_deref();
            let left_out = if let Some(reason) = no_default
                && route.prefix.len() == 0
            {
                Some(reason)
            } else if self.routes.iter().any(|r| r.prefix == route.prefix) {
                Some("the configuration routes it itself")
            } else if undecided_machine && route.prefix.len() == 0 {
                Some(
                    "all of this machine's traffic would go through the network, and it couldn't \
                     be reached from the Internet anymore; weft accept uses it anyway",
                )
            } else if undecided_machine && underlay.iter().any(|&a| route.prefix.contains(a)) {
                Some(
                    "the enrollment server, a lighthouse or a relay is in it, which this device \
                     would lose; weft accept uses it anyway",
                )
            } else {
                None
            };
            let reason = left_out.map(str::to_string);
            let mut take = |yields| {
                self.routes.push(Route {
                    prefix: route.prefix,
                    via: route.gateways().collect(),
                    yields,
                });
                RouteState::Accepted
            };
            let state = match (&reason, decisions.route(route.prefix)) {
                (Some(_), _) => RouteState::LeftOut,
                (None, Decision::Accepted) => take(false),
                (None, Decision::Rejected) => RouteState::Rejected,
                (None, Decision::Undecided) if decisions.machine => take(true),
                (None, Decision::Undecided) => RouteState::Undecided,
            };
            self.offered_routes.push(OfferedRoute {
                prefix: route.prefix.to_string(),
                via: route.via.to_canonical().to_string(),
                backups: route
                    .backups
                    .iter()
                    .map(|b| b.to_canonical().to_string())
                    .collect(),
                state,
                public: !crate::enroll::message::is_private(route.prefix),
                reason,
            });
        }
    }

    /// Add what the bundle's segments carry, as far as the user accepted it
    /// (see `enroll::state::Decisions`); a machine takes what it hasn't
    /// rejected. A segment of the configuration's own stays as it is, and
    /// destinations segments can't carry, with our `addresses`, are left
    /// out. What's taken also passes the firewall, from the segment's
    /// members.
    fn add_bundle_segments(
        &mut self,
        segments: &[crate::enroll::segments::Segment],
        decisions: &crate::enroll::state::Decisions,
        addresses: &[Prefix],
    ) {
        use crate::{
            controlplane::status::{OfferedDestination, RouteState},
            enroll::state::{Carried, Decision},
        };
        self.offered_segments.clear();
        for segment in segments {
            let own = self.segments.contains_key(&segment.name);
            let mut used = Vec::new();
            for &destination in &segment.forward {
                let left_out = if own {
                    Some("the configuration has the segment itself")
                } else if !destination.is_possible(addresses) {
                    Some("neither a multicast address nor a broadcast address of this device's")
                } else {
                    None
                };
                let carried = Carried {
                    segment: segment.name.clone(),
                    destination,
                };
                let state = match (left_out, decisions.carried(&carried)) {
                    (Some(_), _) => RouteState::LeftOut,
                    (None, Decision::Accepted) => RouteState::Accepted,
                    (None, Decision::Rejected) => RouteState::Rejected,
                    (None, Decision::Undecided) if decisions.machine => RouteState::Accepted,
                    (None, Decision::Undecided) => RouteState::Undecided,
                };
                if state == RouteState::Accepted {
                    used.push(destination);
                }
                self.offered_segments.push(OfferedDestination {
                    segment: segment.name.clone(),
                    destination: destination.to_string(),
                    state,
                    reason: left_out.map(str::to_string),
                });
            }
            if !used.is_empty() {
                let config = SegmentConfig {
                    forward: used,
                    open: true,
                };
                self.segments.insert(segment.name.clone(), config);
            }
        }
    }

    /// Add the bundle's firewall rules (`machine`) to our own `inbound`
    /// ones: only if whoever enrolled this device agreed to that (see
    /// `enroll::state::Decisions`), whatever the server says.
    fn add_bundle_rules(
        &mut self,
        machine: Option<&crate::enroll::message::Machine>,
        decisions: &crate::enroll::state::Decisions,
    ) {
        use crate::enroll::message::Proto;
        let Some(machine) = machine else {
            return;
        };
        if !decisions.machine {
            log::warn!(
                "the enrollment server has firewall rules for this device, which wasn't enrolled \
                 as a machine: ignoring them"
            );
            return;
        }
        self.machine = true;
        if machine.left_out > 0 {
            log::warn!(
                rules = machine.left_out;
                "left out firewall rules from the enrollment server that this version doesn't know"
            );
        }
        let texts = |list: &[Prefix]| {
            (!list.is_empty()).then(|| list.iter().map(Prefix::to_string).collect())
        };
        for rule in &machine.inbound {
            self.inbound.push(FirewallRule {
                proto: match rule.proto {
                    Proto::Any => Protocol::Any,
                    Proto::Icmp => Protocol::Icmp,
                    Proto::Tcp => Protocol::Tcp,
                    Proto::Udp => Protocol::Udp,
                },
                port: rule.ports.map(|(first, last)| PortRange { first, last }),
                groups: (!rule.groups.is_empty()).then(|| rule.groups.clone()),
                cidrs: texts(&rule.cidrs),
                local_cidrs: texts(&rule.local_cidrs),
            });
        }
    }

    /// Whether the networks we serve are reached through Weft's own proxy:
    /// if the configuration says so, and for machines by default, whose
    /// enrollment server can give them networks to serve at any time (the
    /// proxy only starts with the node, and needs no setup on the system).
    pub fn uses_gateway_proxy(&self) -> bool {
        self.gateway_proxy
            .unwrap_or(self.machine && cfg!(target_os = "linux"))
    }

    /// The routes to the TUN device, but default routes, which take more
    /// than that (see `node::full_tunnel`).
    pub fn device_routes(&self) -> Vec<crate::sys::tun::Route> {
        self.routes
            .iter()
            .filter(|r| r.prefix.len() > 0)
            .map(|r| crate::sys::tun::Route {
                prefix: r.prefix,
                yields: r.yields,
            })
            .collect()
    }

    /// Whether the node runs its resolver: with `[dns] resolver`, which
    /// accepted zones turn on, and where we set up the system's DNS for an
    /// enrolled node anyway, so that it's there when its user accepts a
    /// zone. The apps start the node anew then.
    pub fn runs_resolver(&self) -> bool {
        let standby =
            self.sets_system_dns && self.enrollment.is_some() && self.no_resolver.is_none();
        self.dns.resolver || standby
    }

    /// Whether we set up the system's DNS ourselves.
    pub fn sets_system_dns(&self) -> bool {
        self.sets_system_dns
    }

    /// We set up the system's DNS ourselves, unless we can't
    /// (`no_resolver`, from `resolver::check`). Before `read_files`.
    pub fn set_system_dns(&mut self, no_resolver: Option<String>) {
        self.sets_system_dns = true;
        self.no_resolver = no_resolver;
    }

    /// Add the bundle's split-DNS zones (`forwards`) the user accepted to
    /// our own, which win (see `enroll::state::Decisions`): they turn the
    /// resolver on, where it can run (see `no_resolver`). A machine takes those it hasn't
    /// rejected. Left out, whatever the decision: zones we have ourselves,
    /// those with servers we can't use (one of our `addresses`, or in the
    /// overlay without an address of ours of its family), what doesn't fit
    /// into the limits anymore, and all of them if the resolver can't run
    /// (an overlay network or route covers its addresses).
    fn add_bundle_zones(
        &mut self,
        forwards: &[crate::node::resolver::zones::Forward],
        decisions: &crate::enroll::state::Decisions,
        addresses: &[Prefix],
    ) {
        use crate::{
            controlplane::status::{OfferedZone, RouteState},
            enroll::state::Decision,
            node::resolver::{self, zones},
        };
        self.offered_zones.clear();
        let routes: Vec<Prefix> = self.routes.iter().map(|r| r.prefix).collect();
        let resolver = match &self.no_resolver {
            None => resolver::addresses(addresses, &routes).map(|_| ()),
            Some(reason) => Err(reason.clone()),
        };
        let ours: Vec<String> = self
            .dns
            .forward
            .iter()
            .flat_map(|f| f.zones.clone())
            .collect();
        let mut count = ours.len();
        for forward in forwards {
            let usable = resolver.clone().and_then(|()| {
                resolver::overlay_servers(std::slice::from_ref(forward), addresses, &routes)
                    .map(|_| ())
            });
            let mut used = Vec::new();
            for zone in &forward.zones {
                let mut take = || {
                    if (used.is_empty() && self.dns.forward.len() >= zones::MAX_FORWARDS)
                        || count >= zones::MAX_ZONES
                    {
                        return Err("too many zones with the configuration's own".to_string());
                    }
                    count += 1;
                    used.push(zone.clone());
                    Ok(RouteState::Accepted)
                };
                let state = match &usable {
                    Err(e) => Err(e.clone()),
                    Ok(()) if ours.contains(zone) => {
                        Err("the configuration has it itself".to_string())
                    }
                    Ok(()) => match decisions.zone(zone) {
                        Decision::Accepted => take(),
                        Decision::Undecided if decisions.machine => take(),
                        Decision::Undecided => Ok(RouteState::Undecided),
                        Decision::Rejected => Ok(RouteState::Rejected),
                    },
                };
                let (state, reason) = match state {
                    Ok(state) => (state, None),
                    Err(reason) => (RouteState::LeftOut, Some(reason)),
                };
                self.offered_zones.push(OfferedZone {
                    zone: zone.clone(),
                    servers: forward.servers.iter().map(|s| s.to_string()).collect(),
                    state,
                    public: !zones::is_private(zone),
                    reason,
                });
            }
            if !used.is_empty() {
                self.dns.forward.push(zones::Forward {
                    zones: used,
                    ..forward.clone()
                });
                self.dns.resolver = true;
            }
        }
    }

    /// Whether the configuration itself holds a secret: an inline key or PSK.
    pub fn has_inline_secrets(&self) -> bool {
        self.key
            .iter()
            .chain(&self.psk)
            .chain(&self.accepted_psks)
            .any(|s| s.path().is_none())
    }

    /// The networks behind other nodes, for the data plane.
    pub fn routes(&self) -> crate::dataplane::addressing::Routes {
        crate::dataplane::addressing::Routes::new(
            self.routes.iter().map(|r| (r.prefix, r.via.clone())),
        )
    }

    /// The configured segments and what they forward, for the control
    /// thread (which keeps those our certificate lists).
    pub fn segments(&self) -> Vec<Configured> {
        self.segments
            .iter()
            .map(|(name, s)| Configured {
                name: name.clone(),
                forward: s.forward.clone(),
                open: s.open,
            })
            .collect()
    }

    /// Whether handshakes need a PSK (only if `require_psk` says so).
    pub fn require_psk(&self) -> bool {
        self.require_psk
    }

    /// The blocklist.
    pub fn blocklist(&self) -> Blocklist {
        let mut blocklist = Blocklist::default();
        for entry in &self.blocked {
            // validated when loading
            if let Some(id) = &entry.certificate {
                blocklist.certificates.insert(parse_hash(id).unwrap());
            }
            if let Some(fingerprint) = &entry.key {
                blocklist.keys.insert(parse_hash(fingerprint).unwrap());
            }
        }
        blocklist
    }

    /// Blocklist entries whose `not_after` passed at `now` (Unix seconds):
    /// they could be removed.
    pub fn expired_blocks(&self, now: u64) -> impl Iterator<Item = &Blocked> {
        self.blocked.iter().filter(move |entry| {
            entry
                .not_after
                .as_ref()
                .is_some_and(|t| unix_time(t).is_ok_and(|t| t < now))
        })
    }

    /// The `[hosts]` section, split into IP addresses and host names.
    pub fn hosts(&self) -> Hosts {
        let mut hosts = Hosts::default();
        for (&peer, entries) in &self.hosts {
            for entry in entries {
                match entry {
                    HostAddr::Ip(addr) => hosts.addrs.entry(peer).or_default().push(*addr),
                    HostAddr::Name(name) => hosts.names.entry(peer).or_default().push(name.clone()),
                    HostAddr::WebSocket(url) => {
                        hosts.websockets.insert(peer, url.clone());
                    }
                }
            }
        }
        hosts
    }

    /// Whether the node uses WebSocket connections: it accepts them, or
    /// may open them to URLs in `[hosts]`.
    pub fn uses_websocket(&self) -> bool {
        self.websocket_listen.is_some() || self.opens_websockets()
    }

    /// Whether the node may open WebSocket connections (through the `proxy`,
    /// if there's one).
    pub fn opens_websockets(&self) -> bool {
        let is_url = |e: &HostAddr| matches!(e, HostAddr::WebSocket(_));
        self.websocket != WebSocketMode::Never && self.hosts.values().flatten().any(is_url)
    }

    /// The `proxy` setting as a URL, for the enrollment client (see
    /// `enroll::https::Proxy`).
    pub fn enrollment_proxy(&self) -> crate::enroll::https::Proxy {
        crate::enroll::https::Proxy::Configured(self.proxy.as_ref().map(|p| format!("http://{p}")))
    }

    /// Whether `[hosts]` (or the proxy) has host names, which need the DNS
    /// client.
    pub fn has_host_names(&self) -> bool {
        self.hosts
            .values()
            .flatten()
            .chain(&self.proxy)
            .any(|e| match e {
                HostAddr::Name(_) => true,
                HostAddr::WebSocket(url) => url.host.parse::<IpAddr>().is_err(),
                HostAddr::Ip(_) => false,
            })
    }

    /// The rules for the firewall.
    pub fn rules(&self) -> Rules {
        let convert = |rules: &[FirewallRule]| {
            rules
                .iter()
                .map(|r| Rule {
                    protocol: match r.proto {
                        Protocol::Any => firewall::Protocol::Any,
                        Protocol::Icmp => firewall::Protocol::Icmp,
                        Protocol::Tcp => firewall::Protocol::Tcp,
                        Protocol::Udp => firewall::Protocol::Udp,
                    },
                    port: r.port,
                    peers: match (&r.groups, &r.cidrs) {
                        (Some(groups), _) => Peers::Groups(groups.clone()),
                        (None, Some(cidrs)) => Peers::Cidrs(
                            // validated when loading
                            cidrs.iter().map(|c| c.parse().unwrap()).collect(),
                        ),
                        (None, None) => Peers::All,
                    },
                    // validated when loading
                    local: r
                        .local_cidrs
                        .as_ref()
                        .map(|c| c.iter().map(|c| c.parse().unwrap()).collect()),
                })
                .collect()
        };
        let mut inbound: Vec<Rule> = convert(&self.inbound);
        let icmp = Rule {
            protocol: firewall::Protocol::Icmp,
            port: None,
            peers: Peers::All,
            local: None,
        };
        let dns = [firewall::Protocol::Udp, firewall::Protocol::Tcp].map(|protocol| Rule {
            protocol,
            port: Some(53.into()),
            peers: Peers::All,
            local: None,
        });
        let implicit = (self.allow_icmp.then_some(icmp).into_iter())
            .chain(dns.into_iter().filter(|_| self.dns.serve.is_some()));
        for rule in implicit {
            // not twice, where a rule already says the same
            if !inbound.contains(&rule) {
                inbound.push(rule);
            }
        }
        Rules {
            inbound,
            outbound: convert(&self.outbound),
            reject_inbound: self.inbound_action == Action::Reject,
            reject_outbound: self.outbound_action == Action::Reject,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = r#"
listen = "[::]:4242"
certificate = "/etc/weft/host.crt"
key = "/etc/weft/host.key"
ca = ["/etc/weft/ca.crt"]
tun_name = "weft0"
mtu = 1420
lighthouses = ["fd00::1"]
am_lighthouse = false
advertise = ["203.0.113.5:4242"]
relays = ["fd00::1"]
inbound_action = "reject"
threads = 4
log_level = "debug"
dns_servers = ["192.0.2.53", "[2001:db8::53]:5353"]
udp_sockets = 1
tun_queues = 1

[hosts]
"fd00::1" = ["203.0.113.10:4242"]
"fd00::2" = ["198.51.100.7:4242", "[2001:db8::7]:4242"]
"fd00::3" = ["weft.example.org:4242"]

[[inbound]]
proto = "tcp"
port = 22
groups = ["admins"]

[[inbound]]
proto = "udp"
port = 53
cidrs = ["fd00::/120"]

# from all peers
[[inbound]]
proto = "icmp"

# once there's an outbound rule, everything else is denied outbound
[[outbound]]
proto = "tcp"
port = 5432
groups = ["databases"]
"#;

    #[test]
    fn host_addresses() {
        let ok = |text: &str| HostAddr::parse(text).unwrap();
        assert_eq!(
            ok("192.0.2.1:4242"),
            HostAddr::Ip("192.0.2.1:4242".parse().unwrap())
        );
        assert_eq!(
            ok("[2001:db8::1]:4242"),
            HostAddr::Ip("[2001:db8::1]:4242".parse().unwrap())
        );
        assert_eq!(
            ok("Weft.Example.org:4242"),
            HostAddr::Name(("weft.example.org".into(), 4242))
        );
        assert_eq!(ok("localhost:1"), HostAddr::Name(("localhost".into(), 1)));
        assert_eq!(
            ok("wss://Relay.Example.org/weft"),
            HostAddr::WebSocket(
                crate::weft_enroll::host::WsUrl::parse("wss://relay.example.org/weft").unwrap()
            )
        );
        assert!(HostAddr::parse("wss://relay example/").is_err());
        assert!(HostAddr::parse_udp("wss://relay.example.org/").is_err());
        for bad in [
            "weft.example.org",
            "weft.example.org:",
            "weft.example.org:0",
            "weft.example.org:70000",
            "2001:db8::1:4242",
            "192.0.2.300:4242",
            "192.0.2.1",
            "we ft:4242",
            ":4242",
        ] {
            assert!(HostAddr::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parses_the_documented_example() {
        let c = Config::parse(EXAMPLE).unwrap();
        assert_eq!(c.listen, "[::]:4242".parse().unwrap());
        assert_eq!(c.ca, [Source::File(PathBuf::from("/etc/weft/ca.crt"))]);
        assert_eq!(c.threads, 4);
        assert_eq!(c.log_level, log::LevelFilter::Debug);
        assert_eq!(
            c.dns_servers,
            [
                "192.0.2.53:53".parse::<SocketAddr>().unwrap(),
                "[2001:db8::53]:5353".parse().unwrap()
            ]
        );
        assert_eq!(c.lighthouses, ["fd00::1".parse::<Ipv6Addr>().unwrap()]);
        assert_eq!(c.advertise, ["203.0.113.5:4242".parse().unwrap()]);
        assert_eq!(c.hosts[&"fd00::2".parse().unwrap()].len(), 2);
        assert_eq!(
            c.hosts[&"fd00::3".parse().unwrap()],
            [HostAddr::Name(("weft.example.org".into(), 4242))]
        );
        assert!(c.has_host_names());
        let hosts = c.hosts();
        assert_eq!(hosts.addrs.len(), 2);
        assert_eq!(hosts.names.len(), 1);
        assert_eq!(
            c.inbound[0],
            FirewallRule {
                proto: Protocol::Tcp,
                port: Some(22.into()),
                groups: Some(vec!["admins".into()]),
                cidrs: None,
                local_cidrs: None,
            }
        );
        let rules = c.rules().inbound;
        assert_eq!(rules[0].peers, Peers::Groups(vec!["admins".into()]));
        assert_eq!(
            rules[1].peers,
            Peers::Cidrs(vec!["fd00::/120".parse().unwrap()])
        );
        let Rules {
            inbound, outbound, ..
        } = c.rules();
        assert_eq!(inbound[2].peers, Peers::All);
        assert_eq!(inbound[2].port, None);
        assert_eq!(outbound[0].port, Some(5432.into()));
        assert_eq!(
            (c.inbound_action, c.outbound_action),
            (Action::Reject, Action::Reject)
        );
        assert!(c.rules().reject_inbound && c.rules().reject_outbound);
    }

    #[test]
    fn local_cidrs() {
        let c = Config::parse(
            r#"
listen = "0.0.0.0:4242"
certificate = "a.crt"
key = "a.key"
ca = ["ca.crt"]

[[inbound]]
proto = "tcp"
port = 443
local_cidrs = ["192.168.1.0/24"]
"#,
        )
        .unwrap();
        let rules = c.rules().inbound;
        assert_eq!(
            rules[0].local,
            Some(vec!["192.168.1.0/24".parse().unwrap()])
        );
        assert!(
            Config::parse(&EXAMPLE.replace("cidrs = [\"fd00::/120\"]", "local_cidrs = [\"x\"]"))
                .is_err()
        );
    }

    #[test]
    fn icmp_and_reject_by_default() {
        let base = r#"
listen = "0.0.0.0:4242"
certificate = "a.crt"
key = "a.key"
ca = ["ca.crt"]
"#;
        let icmp = Rule {
            protocol: firewall::Protocol::Icmp,
            port: None,
            peers: Peers::All,
            local: None,
        };
        let rules = Config::parse(base).unwrap().rules();
        assert_eq!(rules.inbound, vec![icmp.clone()]);
        assert!(rules.reject_inbound && rules.reject_outbound);
        let off = Config::parse(&format!(
            "{base}allow_icmp = false\ninbound_action = \"drop\"\n"
        ))
        .unwrap()
        .rules();
        assert!(off.inbound.is_empty() && !off.reject_inbound);
        // after the configured rules, and not twice
        let tcp = format!("{base}[[inbound]]\nproto = \"tcp\"\n");
        let rules = Config::parse(&tcp).unwrap().rules().inbound;
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[1], icmp);
        let same = format!("{base}[[inbound]]\nproto = \"icmp\"\n");
        assert_eq!(Config::parse(&same).unwrap().rules().inbound, vec![icmp]);
    }

    #[test]
    fn serving_dns() {
        let config = |text: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n{text}"
            ))
        };
        let serve = |zone: &str| format!("am_lighthouse = true\n[dns.serve]\nzone = \"{zone}\"\n");
        // it opens port 53 to every peer, after the other rules
        let rules = config(&serve("internal")).unwrap().rules().inbound;
        let opened: Vec<_> = rules.iter().map(|r| (r.protocol, r.port)).collect();
        assert_eq!(
            opened,
            [
                (firewall::Protocol::Icmp, None),
                (firewall::Protocol::Udp, Some(53.into())),
                (firewall::Protocol::Tcp, Some(53.into())),
            ]
        );
        assert!(
            rules
                .iter()
                .all(|r| r.peers == Peers::All && r.local.is_none())
        );
        assert!(config(&serve("weft.example.org")).is_ok());
        for bad in ["", ".", "Internal", "internal."] {
            assert!(config(&serve(bad)).is_err(), "{bad}");
        }
        assert!(config("[dns.serve]\nzone = \"internal\"\n").is_err());
        assert!(config("am_lighthouse = true\n[dns.serve]\n").is_err());
    }

    #[test]
    fn peers_by_ipv4_addresses() {
        let c = Config::parse(
            r#"
listen = "0.0.0.0:4242"
certificate = "a.crt"
key = "a.key"
ca = ["ca.crt"]
lighthouses = ["10.42.0.1"]
relays = ["10.42.0.5", "fd00::6"]

[hosts]
"10.42.0.1" = ["198.51.100.1:4242"]
"#,
        )
        .unwrap();
        let mapped = |s: &str| format!("::ffff:{s}").parse::<Ipv6Addr>().unwrap();
        assert_eq!(c.lighthouses, [mapped("10.42.0.1")]);
        assert_eq!(c.relays, [mapped("10.42.0.5"), "fd00::6".parse().unwrap()]);
        assert!(c.hosts.contains_key(&mapped("10.42.0.1")));
    }

    #[test]
    fn minimal_config_uses_defaults() {
        let c = Config::parse(
            r#"
listen = "0.0.0.0:4242"
certificate = "a.crt"
key = "a.key"
ca = ["ca.crt"]
"#,
        )
        .unwrap();
        assert_eq!(
            (c.mtu, c.threads, c.udp_sockets, c.tun_queues),
            (1420, 1, 1, 1)
        );
        assert!(c.hosts.is_empty() && c.inbound.is_empty() && !c.am_lighthouse);
        assert_eq!(c.log_level, log::LevelFilter::Info);
        assert_eq!(c.suite, Suite::MlKem1024P384);
        assert_eq!(c.accepted_suites, Suite::ALL);
        // memory is locked and the sandbox entered unless explicitly turned off
        assert!(c.lock_memory && c.sandbox == Sandbox::On);
    }

    #[test]
    fn sandbox_values() {
        let parse = |value: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\nsandbox = {value}\n"
            ))
            .map(|c| c.sandbox)
        };
        assert_eq!(parse("true").unwrap(), Sandbox::On);
        assert_eq!(parse("false").unwrap(), Sandbox::Off);
        assert_eq!(parse("\"log\"").unwrap(), Sandbox::Log);
        for bad in ["\"kill\"", "1"] {
            let e = parse(bad).unwrap_err();
            assert!(e.contains("true, false or \"log\""), "{e}");
        }
    }

    #[test]
    fn websocket_settings() {
        let parse = |extra: &str, hosts: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\nlighthouses = [\"fd00::1\"]\n{extra}\n\
                 [hosts]\n\"fd00::1\" = [\"203.0.113.10:4242\"{hosts}]\n"
            ))
        };
        let c = parse("", ", \"wss://lh.example.org/weft\"").unwrap();
        assert_eq!(c.websocket, WebSocketMode::Auto);
        assert_eq!(c.proxy, None);
        assert!(c.has_host_names());
        let url = &c.hosts().websockets[&"fd00::1".parse::<Ipv6Addr>().unwrap()];
        assert_eq!(url.to_string(), "wss://lh.example.org/weft");
        assert!(c.opens_websockets());
        assert!(c.uses_websocket());
        // nothing to connect to, or never
        assert!(!parse("", "").unwrap().uses_websocket());
        let c = parse("websocket = \"never\"", ", \"wss://lh.example.org/weft\"").unwrap();
        assert!(!c.opens_websockets() && !c.uses_websocket());
        // through the proxy only
        let c = parse(
            "proxy = \"http://proxy.example.org:3128/\"",
            ", \"ws://lh.example.org:8080/\"",
        )
        .unwrap();
        assert!(c.opens_websockets());
        // an address needs no DNS
        assert!(
            !parse("", ", \"wss://203.0.113.10/weft\"")
                .unwrap()
                .has_host_names()
        );
        let e = parse("", ", \"wss://a.example.org/\", \"wss://b.example.org/\"").unwrap_err();
        assert!(e.contains("more than one WebSocket URL"), "{e}");

        let c = parse(
            "websocket = \"always\"\nproxy = \"http://proxy.example.org:3128/\"",
            "",
        )
        .unwrap();
        assert_eq!(c.websocket, WebSocketMode::Always);
        assert_eq!(
            c.proxy,
            Some(HostAddr::Name(("proxy.example.org".into(), 3128)))
        );
        assert!(c.has_host_names());
        let c = parse("proxy = \"http://192.0.2.8:8080\"", "").unwrap();
        assert_eq!(
            c.proxy,
            Some(HostAddr::Ip("192.0.2.8:8080".parse().unwrap()))
        );
        for bad in [
            "proxy.example.org:3128",
            "http://proxy.example.org",
            "https://p:1",
        ] {
            let e = parse(&format!("proxy = \"{bad}\""), "").unwrap_err();
            assert!(e.contains("proxy:"), "{e}");
        }

        let listen = "websocket_listen = \"127.0.0.1:8080\"\nwebsocket_path = \"/weft\"";
        let e = parse(listen, "").unwrap_err();
        assert!(e.contains("for lighthouses and relays"), "{e}");
        if cfg!(all(
            unix,
            not(any(target_os = "android", target_os = "ios"))
        )) {
            let c = parse(&format!("am_relay = true\n{listen}"), "").unwrap();
            assert_eq!(c.websocket_path, "/weft");
        }
        let e = parse("websocket_path = \"weft\"", "").unwrap_err();
        assert!(e.contains("must start with /"), "{e}");
    }

    #[test]
    fn report_intervals() {
        let parse = |extra: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\nlighthouses = [\"fd00::1\"]\n{extra}\n\
                 [hosts]\n\"fd00::1\" = [\"203.0.113.10:4242\"]\n"
            ))
        };
        assert_eq!(parse("").unwrap().report_interval, 10);
        assert_eq!(parse("report_interval = 0").unwrap().report_interval, 0);
        assert_eq!(parse("report_interval = 600").unwrap().report_interval, 600);
        let e = parse("report_interval = 601").unwrap_err();
        assert!(e.contains("at most 600"), "{e}");
        // what only Reports tell the lighthouses
        for extra in [
            "relays = [\"fd00::5\"]",
            "advertise = [\"203.0.113.5:4242\"]",
        ] {
            assert!(parse(extra).is_ok());
            let e = parse(&format!("report_interval = 0\n{extra}")).unwrap_err();
            assert!(e.contains("report_interval other than 0"), "{e}");
        }
        assert!(parse("am_relay = true").is_ok());
        let e = parse("am_relay = true\nrelays = [\"fd00::5\"]").unwrap_err();
        assert!(e.contains("can't have relays"), "{e}");
    }

    #[test]
    fn tun_names_that_no_system_takes_are_refused() {
        let parse = |extra: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n{extra}\n"
            ))
        };
        parse("tun_name = \"weft0\"").unwrap();
        parse("tun_name = \"Weft VPN\"").unwrap();
        for name in ["", "-weft", "a/b", "a\\\\b", "a\\nb"] {
            let e = parse(&format!("tun_name = \"{name}\"")).unwrap_err();
            assert!(e.contains("is not a device's name"), "{e}");
        }
    }

    #[test]
    fn routes_have_one_or_more_gateways() {
        let parse = |via: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n[[routes]]\nprefix = \"10.1.0.0/16\"\n{via}\n"
            ))
        };
        let via = |text: &str| -> Vec<String> {
            let config = parse(text).unwrap();
            let routes = config.routes[0].via.iter();
            routes.map(|v| v.to_canonical().to_string()).collect()
        };
        assert_eq!(via("via = \"fd00::5\""), ["fd00::5"]);
        assert_eq!(
            via("via = [\"fd00::5\", \"10.42.0.6\"]"),
            ["fd00::5", "10.42.0.6"]
        );
        for bad in [
            "",
            "via = []",
            "via = \"x\"",
            "via = [\"fd00::5\", \"fd00::5\"]",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn bundle_routes() {
        use crate::{
            controlplane::status::RouteState,
            enroll::{message::Route, state::Decisions},
        };
        let mut config = Config::parse(
            "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
             ca = [\"ca.crt\"]\n[[routes]]\nprefix = \"10.1.0.0/16\"\nvia = \"fd00::9\"\n",
        )
        .unwrap();
        let via: Ipv6Addr = "fd00::1".parse().unwrap();
        let route = |prefix: &str| Route {
            prefix: prefix.parse().unwrap(),
            via,
            backups: vec!["fd00::2".parse().unwrap()],
        };
        let bundle = [
            route("10.77.0.0/16"),
            route("10.78.0.0/16"),
            route("8.8.8.0/24"),
            // the configuration's own wins
            route("10.1.0.0/16"),
            route("0.0.0.0/0"),
        ];
        let mut decisions = Decisions::default();
        decisions.decide_route("10.78.0.0/16".parse().unwrap(), false);
        decisions.decide_route("10.77.0.0/16".parse().unwrap(), false);
        decisions.decide_route("10.77.0.0/16".parse().unwrap(), true);
        decisions.decide_route("8.8.8.0/24".parse().unwrap(), true);
        decisions.decide_route("10.1.0.0/16".parse().unwrap(), true);
        decisions.decide_route("0.0.0.0/0".parse().unwrap(), true);
        config.add_bundle_routes(&bundle, &decisions, &[]);
        let used: Vec<String> = config.routes.iter().map(|r| r.prefix.to_string()).collect();
        assert_eq!(
            used,
            ["10.1.0.0/16", "10.77.0.0/16", "8.8.8.0/24", "0.0.0.0/0"]
        );
        assert_eq!(config.routes[1].via, [via, "fd00::2".parse().unwrap()]);
        assert_eq!(config.offered_routes[0].through(), "fd00::1, then fd00::2");
        let states: Vec<(RouteState, bool)> = config
            .offered_routes
            .iter()
            .map(|r| (r.state, r.public))
            .collect();
        assert_eq!(
            states,
            [
                (RouteState::Accepted, false),
                (RouteState::Rejected, false),
                (RouteState::Accepted, true),
                (RouteState::LeftOut, false),
                (RouteState::Accepted, true),
            ]
        );
        // where the system can't have it
        config.routes.truncate(1);
        config.no_default_route = Some("not here".into());
        config.add_bundle_routes(&bundle, &decisions, &[]);
        assert!(config.routes.iter().all(|r| r.prefix.len() > 0));
        assert_eq!(config.offered_routes[4].state, RouteState::LeftOut);
        assert_eq!(config.offered_routes[4].reason.as_deref(), Some("not here"));
        // nor in the configuration itself
        config.routes[0].prefix = "::/0".parse().unwrap();
        let refused = config.read_files(|_| unreachable!()).unwrap_err();
        assert_eq!(refused.to_string(), "[[routes]] can't have ::/0: not here");
        // nothing decided: nothing used
        let mut config = Config::parse(
            "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
             ca = [\"ca.crt\"]\n",
        )
        .unwrap();
        config.add_bundle_routes(&bundle[..1], &Decisions::default(), &[]);
        assert!(config.routes.is_empty());
        assert_eq!(config.offered_routes[0].state, RouteState::Undecided);
    }

    #[test]
    fn bundle_segments() {
        use crate::{
            controlplane::status::RouteState::{self, *},
            enroll::{segments::Segment, state::Decisions},
        };
        let segment = |name: &str, forward: &[&str]| Segment {
            name: name.into(),
            forward: forward.iter().map(|f| f.parse().unwrap()).collect(),
        };
        let bundle = [
            segment("friends", &["224.0.0.167:53317", "224.0.0.251:5353"]),
            segment("tv", &["224.0.0.167:53317", "10.42.0.255", "192.0.2.1"]),
            segment("own", &["224.0.0.167:53317"]),
        ];
        let addresses = ["10.42.0.7/24".parse().unwrap()];
        let read = |decisions: &Decisions| {
            let mut config = Config::parse(&format!(
                "{EXAMPLE}\n[segments.own]\nforward = [\"224.0.0.1\"]\n"
            ))
            .unwrap();
            config.add_bundle_segments(&bundle, decisions, &addresses);
            let states: Vec<RouteState> = config.offered_segments.iter().map(|s| s.state).collect();
            let segments = config.segments();
            // accepting opens the firewall, the configuration doesn't
            assert!(segments.iter().all(|s| s.open == (s.name != "own")));
            let used: Vec<String> = segments
                .iter()
                .flat_map(|s| s.forward.iter().map(move |f| format!("{}={f}", s.name)))
                .collect();
            (states, used)
        };
        // nothing without a decision, but on a machine
        let mut decisions = Decisions::default();
        assert_eq!(
            read(&decisions),
            (
                vec![Undecided, Undecided, Undecided, Undecided, LeftOut, LeftOut],
                vec!["own=224.0.0.1".to_string()]
            )
        );
        // by segment and destination
        decisions.decide_carried("friends=224.0.0.167:53317".parse().unwrap(), true);
        decisions.decide_carried("tv=10.42.0.255".parse().unwrap(), false);
        decisions.decide_carried("own=224.0.0.167:53317".parse().unwrap(), true);
        let (states, used) = read(&decisions);
        assert_eq!(
            states,
            [Accepted, Undecided, Undecided, Rejected, LeftOut, LeftOut]
        );
        assert_eq!(used, ["friends=224.0.0.167:53317", "own=224.0.0.1"]);
        decisions.machine = true;
        let (states, used) = read(&decisions);
        assert_eq!(
            states,
            [Accepted, Accepted, Accepted, Rejected, LeftOut, LeftOut]
        );
        assert_eq!(used.len(), 4);
    }

    /// A machine takes the server's rules and routes; any other device
    /// doesn't, whatever the server sends.
    #[test]
    fn machines_take_rules_and_routes() {
        use crate::{
            controlplane::status::RouteState,
            enroll::{
                message::{Machine, Proto, Route, Rule},
                state::Decisions,
            },
        };
        let parse = |more: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n{more}[[inbound]]\nproto = \"icmp\"\n"
            ))
            .unwrap()
        };
        let rule = |ports: Option<(u16, u16)>, groups: &[&str], local: &[&str]| Rule {
            proto: if ports.is_none() {
                Proto::Any
            } else {
                Proto::Tcp
            },
            ports,
            groups: groups.iter().map(|g| g.to_string()).collect(),
            cidrs: vec![],
            local_cidrs: local.iter().map(|p| p.parse().unwrap()).collect(),
        };
        let machine = Machine {
            inbound: vec![
                rule(Some((22, 22)), &["admins"], &[]),
                rule(None, &[], &["192.168.1.0/24"]),
            ],
            left_out: 0,
        };
        let mut config = parse("");
        config.add_bundle_rules(Some(&machine), &Decisions::default());
        assert_eq!(config.inbound.len(), 1);
        assert!(!config.machine && !config.uses_gateway_proxy());

        config.add_bundle_rules(Some(&machine), &Decisions::machine());
        // besides our own
        assert_eq!(config.inbound.len(), 3);
        assert_eq!(
            config.inbound[1].groups.as_deref(),
            Some(&["admins".to_string()][..])
        );
        assert_eq!(config.inbound[1].port, Some(22.into()));
        assert_eq!(config.inbound[2].groups, None);
        assert!(
            config
                .rules()
                .served()
                .contains("192.168.1.7".parse().unwrap())
        );
        assert_eq!(config.uses_gateway_proxy(), cfg!(target_os = "linux"));
        // unless the configuration says otherwise
        let mut own = parse("gateway_proxy = false\n");
        own.add_bundle_rules(Some(&machine), &Decisions::machine());
        assert!(!own.uses_gateway_proxy());

        let via: Ipv6Addr = "fd00::1".parse().unwrap();
        let route = |prefix: &str| Route {
            prefix: prefix.parse().unwrap(),
            via,
            backups: Vec::new(),
        };
        let routes = [
            route("10.77.0.0/16"),
            route("10.78.0.0/16"),
            route("203.0.113.0/24"),
            route("198.51.100.0/24"),
            route("0.0.0.0/0"),
        ];
        let mut decisions = Decisions::machine();
        decisions.decide_route("10.78.0.0/16".parse().unwrap(), false);
        let server = ["203.0.113.5".parse().unwrap()];
        config.add_bundle_routes(&routes, &decisions, &server);
        let states: Vec<RouteState> = config.offered_routes.iter().map(|r| r.state).collect();
        let cut_off = match cfg!(any(target_os = "android", target_os = "ios")) {
            true => RouteState::Accepted,
            false => RouteState::LeftOut,
        };
        assert_eq!(
            states,
            [
                RouteState::Accepted,
                RouteState::Rejected,
                cut_off,
                RouteState::Accepted,
                // only once someone decided
                cut_off,
            ]
        );
        assert!(config.device_routes().iter().all(|r| r.yields));
        // decided here: used, and before others
        decisions.decide_route("0.0.0.0/0".parse().unwrap(), true);
        decisions.decide_route("203.0.113.0/24".parse().unwrap(), true);
        config.routes.clear();
        config.add_bundle_routes(&routes, &decisions, &server);
        assert_eq!(config.offered_routes[2].state, RouteState::Accepted);
        assert_eq!(config.offered_routes[4].state, RouteState::Accepted);
        let route = &config.device_routes()[1];
        assert_eq!(
            (route.prefix.to_string().as_str(), route.yields),
            ("203.0.113.0/24", false)
        );
    }

    #[test]
    fn bundle_zones() {
        use crate::{
            controlplane::status::RouteState::{self, Accepted, LeftOut, Rejected, Undecided},
            enroll::state::Decisions,
            node::resolver::zones::{Forward, MAX_ZONES},
        };
        let forward = |zones: &[&str], servers: &[&str]| Forward {
            zones: zones.iter().map(|z| z.to_string()).collect(),
            servers: servers.iter().map(|s| s.parse().unwrap()).collect(),
            fallback: true,
        };
        let base = |dns: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n{dns}"
            ))
            .unwrap()
        };
        let accepting = |zones: &[&str]| {
            let mut decisions = Decisions::default();
            for zone in zones {
                decisions.decide_zone(zone.parse().unwrap(), true);
            }
            decisions
        };
        let states = |config: &Config| -> Vec<RouteState> {
            config.offered_zones.iter().map(|z| z.state).collect()
        };
        let used = |config: &Config| -> Vec<Vec<String>> {
            config.dns.forward.iter().map(|f| f.zones.clone()).collect()
        };
        let ours = [Prefix::new("fd42::2".parse().unwrap(), 64).unwrap()];
        let bundle = [
            forward(&["internal", "lab"], &["fd42::53"]),
            // not usable here: our own address
            forward(&["own"], &["fd42::2"]),
            forward(&["example.org"], &["192.0.2.53"]),
        ];
        let all = accepting(&["internal", "lab", "own", "example.org"]);
        // the profile's own zones win
        let mut config = base(
            "[dns]\nresolver = true\n[[dns.forward]]\nzones = [\"lab\"]\nservers = [\"192.0.2.1\"]\n",
        );
        config.add_bundle_zones(&bundle, &all, &ours);
        assert_eq!(used(&config), [["lab"], ["internal"], ["example.org"]]);
        assert_eq!(states(&config), [Accepted, LeftOut, LeftOut, Accepted]);
        let reason = |i: usize| config.offered_zones[i].reason.as_deref().unwrap();
        assert!(reason(1).contains("the configuration has it"));
        assert!(reason(2).contains("our own address"));
        let public: Vec<bool> = config.offered_zones.iter().map(|z| z.public).collect();
        assert_eq!(public, [false, true, true, true]);
        // not decided on: not used, and the resolver stays off
        let mut config = base("");
        config.add_bundle_zones(&bundle, &Decisions::default(), &ours);
        assert!(config.dns.forward.is_empty() && !config.dns.resolver);
        assert_eq!(states(&config), [Undecided, Undecided, LeftOut, Undecided]);
        // one of an entry's zones: only that one, which turns it on
        let mut decisions = accepting(&["internal"]);
        decisions.decide_zone("lab".parse().unwrap(), false);
        let mut config = base("");
        config.add_bundle_zones(&bundle, &decisions, &ours);
        assert_eq!(used(&config), [["internal"]]);
        assert_eq!(config.dns.forward[0].servers, bundle[0].servers);
        assert!(config.dns.resolver);
        assert_eq!(states(&config), [Accepted, Rejected, LeftOut, Undecided]);
        // a machine: all but those rejected
        let mut decisions = Decisions::machine();
        decisions.decide_zone("lab".parse().unwrap(), false);
        let mut config = base("");
        config.add_bundle_zones(&bundle, &decisions, &ours);
        assert_eq!(states(&config), [Accepted, Rejected, LeftOut, Accepted]);
        // where the resolver doesn't run, or can't: nothing
        let mut config = base("");
        config.no_resolver = Some("no DNS".into());
        config.add_bundle_zones(&bundle, &all, &ours);
        assert!(config.dns.forward.is_empty() && !config.dns.resolver);
        assert_eq!(states(&config), [LeftOut; 4]);
        let mut config = base("");
        let covering = [Prefix::new("100.100.0.2".parse().unwrap(), 16).unwrap()];
        config.add_bundle_zones(&bundle, &all, &covering);
        assert!(config.dns.forward.is_empty() && !config.dns.resolver);
        assert_eq!(states(&config), [LeftOut; 4]);
        // no more than fit, with the configuration's own
        let names: Vec<String> = (0..MAX_ZONES).map(|i| format!("z{i}.internal")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut config = base(
            "[dns]\nresolver = true\n[[dns.forward]]\nzones = [\"lab\"]\nservers = [\"192.0.2.1\"]\n",
        );
        config.add_bundle_zones(&[forward(&names, &["fd42::53"])], &accepting(&names), &ours);
        assert_eq!(config.dns.forward[1].zones.len(), MAX_ZONES - 1);
        assert_eq!(states(&config).last(), Some(&LeftOut));
    }

    #[test]
    fn split_dns() {
        let parse = |dns: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n{dns}"
            ))
        };
        let config = parse(
            "[dns]\nresolver = true\n[[dns.forward]]\nzones = [\"internal\"]\n\
             servers = [\"fd42::53\", \"192.0.2.53\"]\n\
             [[dns.forward]]\nzones = [\"corp.example.com\"]\nservers = [\"10.0.0.53\"]\n\
             fallback = false\n",
        )
        .unwrap();
        let forward = &config.dns.forward;
        assert_eq!(forward.len(), 2);
        assert_eq!(
            forward[0].servers[1],
            "192.0.2.53".parse::<std::net::IpAddr>().unwrap()
        );
        assert!(forward[0].fallback && !forward[1].fallback);
        let forward = "[[dns.forward]]\nzones = [\"internal\"]\nservers = [\"fd42::53\"]\n";
        let e = parse(&format!("[dns]\n{forward}")).unwrap_err();
        assert!(e.contains("resolver = true"), "{e}");
        let e =
            parse("[dns]\nresolver = true\n[[dns.forward]]\nzones = [\"x\"]\nservers = [\"x\"]\n")
                .unwrap_err();
        assert!(e.contains("not an IP address"), "{e}");
        let e = parse(
            "[dns]\nresolver = true\n[[dns.forward]]\nzones = [\".\"]\nservers = [\"::1\"]\n",
        )
        .unwrap_err();
        assert!(e.contains("not a zone name"), "{e}");
    }

    #[test]
    fn firewall_prefixes() {
        let parse = |cidr: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n[[inbound]]\nproto = \"any\"\ncidrs = [\"{cidr}\"]"
            ))
        };
        assert!(parse("fd00::/120").is_ok());
        assert!(parse("10.0.0.0/8").is_ok());
        assert!(parse("fd00::/129").is_err());
        assert!(parse("10.0.0.0/33").is_err());
    }

    #[test]
    fn suites_by_name() {
        let parse = |extra: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n{extra}"
            ))
        };
        let c =
            parse("suite = \"efrodo976-p384\"\naccepted_suites = [\"efrodo976-p384\"]").unwrap();
        assert_eq!(c.suite, Suite::EFrodo976P384);
        assert_eq!(c.accepted_suites, [Suite::EFrodo976P384]);
        let err = parse("suite = \"efrodo976\"").unwrap_err();
        assert!(
            err.contains("mlkem768-x25519"),
            "lists the known suites: {err}"
        );
        assert!(parse("suite = 1").is_err());
        assert!(parse("accepted_suites = [\"mlkem768-x25519\", \"x\"]").is_err());
        assert!(parse("accepted_suites = []").is_err());
    }

    #[test]
    fn psk_settings() {
        let parse = |extra: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n{extra}"
            ))
        };
        // without a PSK, nothing is required
        let c = parse("").unwrap();
        assert!(c.psk.is_none() && c.accepted_psks.is_empty() && !c.require_psk());
        // accepting PSKs alone (e.g. while one is rolled out) requires nothing
        assert!(
            !parse("accepted_psks = [\"new.psk\"]")
                .unwrap()
                .require_psk()
        );
        // with a PSK, it's used where the peer has it, but required only on request
        assert!(!parse("psk = \"n.psk\"").unwrap().require_psk());
        assert!(
            parse("psk = \"n.psk\"\nrequire_psk = true")
                .unwrap()
                .require_psk()
        );
        // requiring a PSK without having one to send can't work
        assert!(parse("require_psk = true").is_err());
        assert!(!parse("require_psk = false").unwrap().require_psk());
    }

    #[test]
    fn aeads() {
        use AeadAlgorithm::{Aes256Gcm as Aes, ChaCha20Poly1305 as ChaCha};
        let parse = |extra: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n{extra}"
            ))
        };
        // by default, whatever runs in hardware, AES first
        assert_eq!(parse("").unwrap().aeads, AeadAlgorithm::defaults());
        let c = parse("aeads = [\"chacha20-poly1305\"]").unwrap();
        assert_eq!(c.aeads, [ChaCha]);
        let err = parse("aeads = [\"aes-128-gcm\"]").unwrap_err();
        assert!(err.contains("aes-256-gcm"), "lists the known AEADs: {err}");

        let all = |_| true;
        assert_eq!(validate_aeads(&[Aes, ChaCha], all), Ok(()));
        assert_eq!(validate_aeads(&[ChaCha, Aes], all), Ok(()));
        // ChaCha20-Poly1305 is mandatory
        assert!(validate_aeads(&[Aes], all).is_err());
        assert!(validate_aeads(&[], all).is_err());
        assert!(validate_aeads(&[ChaCha, Aes, ChaCha], all).is_err());
        // AES-GCM without hardware support refuses to start
        let no_aes = |a| a != Aes;
        let err = validate_aeads(&[Aes, ChaCha], no_aes).unwrap_err();
        assert!(err.contains("hardware"), "{err}");
        assert_eq!(validate_aeads(&[ChaCha], no_aes), Ok(()));
    }

    #[test]
    fn blocklist() {
        let id = "9c".repeat(32);
        let key = "0A".repeat(32);
        let c = Config::parse(&format!(
            r#"
listen = "0.0.0.0:4242"
certificate = "a.crt"
key = "a.key"
ca = ["ca.crt"]

[[blocked]]
certificate = "{id}"
not_after = 2027-06-01

[[blocked]]
key = "{key}"
not_after = 2027-06-01T12:00:00+02:00
"#
        ))
        .unwrap();
        let blocklist = c.blocklist();
        assert_eq!(blocklist.certificates, [[0x9c; 32]].into());
        assert_eq!(blocklist.keys, [[0x0a; 32]].into());
        // 2027-06-01 is 1_811_808_000
        let expired: Vec<_> = c.expired_blocks(1_811_808_001).collect();
        assert_eq!(expired, [&c.blocked[0]]);
        assert_eq!(c.expired_blocks(1_811_808_000 + 10 * 3600 + 1).count(), 2);
        assert_eq!(c.expired_blocks(1_811_808_000).count(), 0);

        let with = |entry: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n[[blocked]]\n{entry}"
            ))
        };
        assert!(with(&format!("certificate = \"{id}\"")).is_ok());
        // both, neither, wrong length, not hex
        assert!(with(&format!("certificate = \"{id}\"\nkey = \"{key}\"")).is_err());
        assert!(with("not_after = 2027-06-01").is_err());
        assert!(with(&format!("key = \"{}\"", &key[2..])).is_err());
        assert!(with(&format!("key = \"{}zz\"", &key[2..])).is_err());
        assert!(with(&format!("key = \"{}+1\"", &key[2..])).is_err());
        // a time without time zone, a time without date
        assert!(with(&format!("key = \"{key}\"\nnot_after = 2027-06-01T12:00:00")).is_err());
        assert!(with(&format!("key = \"{key}\"\nnot_after = 12:00:00")).is_err());
        assert!(
            with(&format!(
                "key = \"{key}\"\nnot_after = 2027-06-01T12:00:00Z"
            ))
            .is_ok()
        );
        assert!(with(&format!("key = \"{key}\"\ncomment = \"x\"")).is_err());
    }

    #[test]
    fn unix_times() {
        let t = |s: &str| unix_time(&s.parse().unwrap());
        assert_eq!(t("1970-01-01"), Ok(0));
        assert_eq!(t("2000-03-01"), Ok(951_868_800));
        assert_eq!(t("2024-02-29T23:59:59Z"), Ok(1_709_251_199));
        assert_eq!(t("2024-03-01T01:00:00+01:00"), Ok(1_709_251_200));
        assert_eq!(t("2024-02-29T23:30:00-00:30"), Ok(1_709_251_200));
        assert!(t("1969-12-31").is_err());
        for unix in [0, 951_868_800, 1_709_251_199, 4_102_444_800 + 12_345] {
            let formatted = crate::node::files::format_time(unix);
            let iso = formatted.trim_end_matches(" UTC").replace(' ', "T") + "Z";
            assert_eq!(t(&iso), Ok(unix), "{formatted}");
        }
    }

    #[test]
    fn segments() {
        let with = |extra: &str| Config::parse(&format!("{EXAMPLE}\n{extra}"));
        let c = with(
            r#"
[segments.friends]
forward = ["224.0.0.167:53317", "10.42.0.255"]

[segments.printer]
forward = ["[ff02::fb]:5353"]
"#,
        )
        .unwrap();
        assert_eq!(
            c.segments(),
            [
                Configured {
                    name: "friends".into(),
                    forward: vec![
                        "224.0.0.167:53317".parse().unwrap(),
                        "10.42.0.255".parse().unwrap()
                    ],
                    open: false,
                },
                Configured {
                    name: "printer".into(),
                    forward: vec!["[ff02::fb]:5353".parse().unwrap()],
                    open: false,
                },
            ]
        );
        assert!(Config::parse(EXAMPLE).unwrap().segments().is_empty());
        for wrong in [
            // IPv6 has no broadcast
            "[segments.a]\nforward = [\"fd00::ff\"]",
            "[segments.a]\nforward = [\"224.0.0.1:x\"]",
            "[segments.a]\nforward = [\"224.0.0.1\", \"224.0.0.1\"]",
            "[segments.a]\nforwards = []",
            "[segments.\"\"]\nforward = []",
        ] {
            assert!(with(wrong).is_err(), "{wrong}");
        }
        assert!(with(&format!("[segments.{}]", "x".repeat(65))).is_err());
    }

    #[test]
    fn rejects_mistakes() {
        let with = |extra: &str| Config::parse(&format!("{EXAMPLE}\n{extra}"));
        // typo in a key
        assert!(Config::parse(&EXAMPLE.replace("threads", "thread")).is_err());
        // lighthouse without host entry
        assert!(
            Config::parse(
                &EXAMPLE.replace("lighthouses = [\"fd00::1\"]", "lighthouses = [\"fd00::9\"]")
            )
            .is_err()
        );
        // port on an icmp rule
        assert!(with("[[inbound]]\nproto = \"icmp\"\nport = 1\ngroups = []").is_err());
        assert!(with("[[inbound]]\nproto = \"sctp\"\ngroups = []").is_err());
        // ports: integers or strings with one port or a range
        let port = |port: &str| {
            with(&format!("[[inbound]]\nproto = \"tcp\"\nport = {port}"))
                .map(|c| c.inbound.last().unwrap().port.unwrap())
        };
        let range = |first, last| PortRange { first, last };
        assert_eq!(port("22"), Ok(range(22, 22)));
        assert_eq!(port("\"22\""), Ok(range(22, 22)));
        assert_eq!(port("\"8000-8999\""), Ok(range(8000, 8999)));
        assert_eq!(port("\"0-65535\""), Ok(range(0, 65535)));
        assert_eq!(port("\"5-5\""), Ok(range(5, 5)));
        for bad in [
            "65536",
            "-1",
            "\"9-8\"",
            "\"8000-\"",
            "\"-8999\"",
            "\" 1-2\"",
            "\"1 - 2\"",
            "\"1-2-3\"",
            "\"+1-2\"",
            "\"1-65536\"",
            "\"\"",
            "1.5",
            "[1, 2]",
        ] {
            assert!(port(bad).is_err(), "{bad}");
        }
        assert!(with("[[inbound]]\nproto = \"icmp\"\nport = \"1-2\"").is_err());
        // groups and cidrs in one rule, invalid prefix
        assert!(
            with("[[inbound]]\nproto = \"tcp\"\ngroups = [\"a\"]\ncidrs = [\"fd00::/64\"]")
                .is_err()
        );
        assert!(with("[[inbound]]\nproto = \"tcp\"\ncidrs = [\"fd00::/200\"]").is_err());
        assert!(Config::parse(&EXAMPLE.replace("threads = 4", "threads = 0")).is_err());
        // advertised addresses nobody can send to, too many of them
        let advertise = |list: &str| {
            Config::parse(&EXAMPLE.replace(r#"advertise = ["203.0.113.5:4242"]"#, list))
        };
        assert!(advertise(r#"advertise = ["127.0.0.1:4242", "[::1]:4242"]"#).is_ok());
        for bad in [
            "0.0.0.0:4242",
            "[ff02::1]:4242",
            "255.255.255.255:4242",
            "10.0.0.1:0",
        ] {
            assert!(
                advertise(&format!(r#"advertise = ["{bad}"]"#)).is_err(),
                "{bad}"
            );
        }
        let many: Vec<String> = (0..=MAX_ADDRS)
            .map(|i| format!(r#""10.0.0.{i}:4242""#))
            .collect();
        assert!(advertise(&format!("advertise = [{}]", many.join(", "))).is_err());
    }

    #[test]
    fn trusted_certificates() {
        let id = "9c".repeat(32);
        let with = |trust: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n{trust}"
            ))
        };
        // pins without any CA
        let c = with(&format!("trusted = [\"{id}\"]")).unwrap();
        assert!(c.ca.is_empty());
        assert_eq!(c.trusted, [[0x9c; 32]]);
        // CAs and pins together
        let c = with(&format!("ca = [\"ca.crt\"]\ntrusted = [\"{id}\"]")).unwrap();
        assert_eq!(c.ca.len(), 1);
        // nothing trusted at all, or not a certificate ID
        assert!(with("").is_err());
        assert!(with("trusted = []").is_err());
        assert!(with(&format!("trusted = [\"{}\"]", &id[2..])).is_err());
        assert!(with("trusted = [\"not hex\"]").is_err());
    }

    #[test]
    fn inline_values_or_paths() {
        let pem = "-----BEGIN WEFT CERTIFICATE-----\nAAAA\n-----END WEFT CERTIFICATE-----\n";
        let c = Config::parse(&format!(
            "listen = \"[::]:4242\"\ncertificate = \"\"\"\n{pem}\"\"\"\nkey = \"a.key\"\n\
             ca = [\"ca.crt\", \"\"\"\n  {pem}\"\"\"]\naccepted_psks = [\"old.psk\"]\n"
        ))
        .unwrap();
        assert_eq!(c.certificate.as_ref().unwrap().read().unwrap(), pem);
        assert_eq!(c.key, Some(Source::File("a.key".into())));
        assert_eq!(c.ca[0], Source::File("ca.crt".into()));
        assert!(c.ca[1].path().is_none());
        assert_eq!(c.ca[1].describe("CA"), "inline CA");
        // an inline certificate or CA isn't a secret
        assert!(!c.has_inline_secrets());
        let c = Config::parse(&format!(
            "listen = \"[::]:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\nca = [\"ca.crt\"]\n\
             accepted_psks = [\"old.psk\", \"{}\"]\n",
            pem.replace('\n', "\\n")
        ))
        .unwrap();
        assert!(c.has_inline_secrets());
    }

    #[test]
    fn files_read_up_front() {
        let pem = "-----BEGIN WEFT CERTIFICATE-----\nAAAA\n-----END WEFT CERTIFICATE-----\n";
        let mut c = Config::parse(&format!(
            "listen = \"[::]:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
             ca = [\"ca.crt\", \"\"\"\n{pem}\"\"\"]\npsk = \"a.psk\"\n"
        ))
        .unwrap();
        let mut asked = Vec::new();
        c.read_files(|path| {
            asked.push(path.to_path_buf());
            Ok(Zeroizing::new(format!("text of {}", path.display())))
        })
        .unwrap();
        // each file once, inline values not at all
        assert_eq!(
            asked,
            ["a.crt", "a.key", "ca.crt", "a.psk"].map(PathBuf::from)
        );
        assert_eq!(
            c.key.as_ref().unwrap().read_secret().unwrap().as_str(),
            "text of a.key"
        );
        assert_eq!(c.ca[1].read().unwrap(), pem);
        // still files for messages, the sandbox's checks and reloads, and
        // not secrets in the configuration
        assert_eq!(c.key.as_ref().unwrap().path(), Some(Path::new("a.key")));
        assert_eq!(c.psk.as_ref().unwrap().describe("PSK"), "a.psk");
        assert!(!c.has_inline_secrets());
        assert!(!format!("{c:?}").contains("text of"));
        c.forget_files();
        assert_eq!(c.key, Some(Source::File("a.key".into())));
        assert_eq!(c.ca[1].read().unwrap(), pem);
        // a file that can't be read fails it
        let mut c = Config::parse(
            "listen = \"[::]:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\nca = [\"ca.crt\"]\n",
        )
        .unwrap();
        assert!(
            c.read_files(|_| Err(io::ErrorKind::NotFound.into()))
                .is_err()
        );
    }
}
