//! What `weft status` shows: a snapshot of the node and its peers, taken
//! by the control thread (see `Control::status`) and sent as JSON through
//! the local API.
//!
//! The JSON isn't stable yet: fields may still change between releases.
//! Readers ignore fields they don't know, so that newer nodes can add some.
//! Times are seconds: ages relative to the snapshot (`*_ago`, `uptime`),
//! expiries as Unix time.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::dataplane::{rx::RxStats, tx::TxStats, websocket::WebSocketStats};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    /// Seconds since the node started.
    pub uptime: u64,
    pub node: NodeInfo,
    /// Over all tunnels since the start, including removed ones.
    #[serde(default)]
    pub traffic: Traffic,
    #[serde(default)]
    pub counters: Counters,
    #[serde(default)]
    pub firewall: FirewallStatus,
    /// Seconds since the last reload that worked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reloaded: Option<u64>,
    /// The last reload tried, if it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reload_failed: Option<ReloadFailure>,
    /// With an enrollment: its server and the bundle's notices.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment: Option<EnrollmentStatus>,
    /// The routes with several gateways, and which one they go through.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<RouteStatus>,
    /// With `[dns] resolver`: its zones and counters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsStatus>,
    /// Every peer we have or want a tunnel with, and our lighthouses and
    /// relays, ordered by address.
    pub peers: Vec<PeerStatus>,
}

/// A route with several gateways, the preferred ones first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteStatus {
    pub prefix: String,
    pub gateways: Vec<GatewayStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayStatus {
    pub address: String,
    /// The route goes through it.
    pub active: bool,
    pub state: GatewayState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GatewayState {
    /// There's a tunnel to it.
    Up,
    /// No tunnel to it, as nothing needed one.
    Idle,
    Failed,
    /// Failed, but answers again: used once it did for a while, or if no
    /// other one works.
    Recovering,
}

/// Weft's DNS resolver (see `node::resolver`), from its thread.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsStatus {
    /// `[[dns.forward]]`, the bundle's accepted ones included, in order.
    pub zones: Vec<ZoneStatus>,
    pub counters: DnsCounters,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ZoneStatus {
    pub zones: Vec<String>,
    pub servers: Vec<ZoneServerStatus>,
    pub fallback: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ZoneServerStatus {
    pub address: String,
    /// Asked through the overlay, rather than the underlying network.
    pub overlay: bool,
}

/// The resolver's queries since the start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsCounters {
    /// Queries that came in (those it answers itself, e.g. malformed ones,
    /// left out).
    pub queries: u64,
    /// Answered with a zone's server's reply.
    pub zone_answers: u64,
    /// Answered with the underlying network's resolvers' reply (fallbacks
    /// included).
    pub upstream_answers: u64,
    /// Answered with SERVFAIL: nobody answered in time, or too many
    /// queries waited.
    pub servfail: u64,
    /// Replies of zones' servers that passed the query on to the next
    /// (REFUSED, SERVFAIL, a referral).
    pub passed_on: u64,
    /// Zones' servers that didn't answer in time, or couldn't be asked
    /// (e.g. a TCP connection that failed).
    pub silent: u64,
    /// Queries for a zone that went to the underlying network's resolvers
    /// after its servers (`fallback`).
    pub fallbacks: u64,
}

/// An enrolled node's enrollment, from its bundle.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentStatus {
    pub server: String,
    /// When the bundle expires (Unix seconds); the node keeps using it.
    pub bundle_expires: u64,
    /// The server's messages for the user, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notices: Vec<NoticeStatus>,
    /// The enrollment's state directory, where `weft accept` and `weft
    /// reject` write.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dir: String,
    /// The server wants the user to sign in again: until then, the device
    /// gets no new certificate.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sign_in: bool,
    /// The device is a machine: the server manages its firewall, routes and DNS
    /// zones.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub machine: bool,
    /// The bundle's routes, and whether the device uses them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<OfferedRoute>,
    /// What the device's segments carry, and whether it takes part.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub segments: Vec<OfferedDestination>,
    /// The bundle's split-DNS zones, and whether the device uses them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<OfferedZone>,
}

/// A multicast or broadcast destination a segment in the bundle carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfferedDestination {
    pub segment: String,
    /// E.g. `224.0.0.167:53317`.
    pub destination: String,
    pub state: RouteState,
    /// Why it's left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// A route the network offers in the bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfferedRoute {
    pub prefix: String,
    /// The gateway (IPv4 addresses as such).
    pub via: String,
    /// The gateways to use if that one doesn't work, in this order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backups: Vec<String>,
    pub state: RouteState,
    /// Public addresses: what the device sends to them goes through the
    /// network instead of the Internet.
    #[serde(default)]
    pub public: bool,
    /// Why it's left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl OfferedRoute {
    /// The gateways, as text.
    pub fn through(&self) -> String {
        let gateways = std::iter::once(&self.via).chain(&self.backups);
        gateways.cloned().collect::<Vec<_>>().join(", then ")
    }
}

/// A split-DNS zone the network offers in the bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfferedZone {
    pub zone: String,
    /// The DNS servers for it.
    pub servers: Vec<String>,
    pub state: RouteState,
    /// Names that may exist on the Internet: the network's servers answer
    /// for them instead (see `zones::is_private`).
    #[serde(default)]
    pub public: bool,
    /// Why it's left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// What became of a route, of a segment's destination, or of a zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteState {
    /// Accepted, and used.
    Accepted,
    Rejected,
    /// Not decided on yet: not used.
    Undecided,
    /// Not used, whatever the decision (see `reason`).
    LeftOut,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoticeStatus {
    pub id: u64,
    /// Unix seconds.
    pub time: u64,
    pub text: String,
}

/// A reload that failed: the node runs with what it had before (or, if
/// only applying the TUN device's settings failed, with the new
/// configuration but the device's old MTU or routes).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadFailure {
    /// Seconds since.
    pub ago: u64,
    pub error: String,
}

/// The node itself, from its certificate and configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInfo {
    pub name: String,
    /// With prefix lengths, the first one identifies the node.
    pub addresses: Vec<String>,
    pub groups: Vec<String>,
    pub certificate_id: String,
    /// Unix seconds.
    pub certificate_expires: u64,
    pub lighthouse: bool,
    pub relay: bool,
    /// The address the UDP sockets are bound to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    /// `advertise`: what our Reports tell the lighthouses besides where
    /// they come from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertised: Vec<String>,
    /// The ID of the PSK we send, if any, and whether we require one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psk: Option<String>,
    #[serde(default)]
    pub require_psk: bool,
    /// Whether we send Reports to lighthouses, and every how many seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_interval: Option<u64>,
}

/// What the firewall rules let through since they were loaded (counted
/// anew on every reload): packets and bytes of the IP packets.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FirewallStatus {
    /// Seconds since the rules were loaded.
    pub since: u64,
    pub inbound: Vec<RuleStatus>,
    pub outbound: Vec<RuleStatus>,
    /// Whether everything from our own addresses may go out (no outbound
    /// rules for them).
    pub open_outbound: bool,
    pub reject_inbound: bool,
    pub reject_outbound: bool,
    /// Without a rule: ICMP errors about our own packets, fragments after
    /// the first, and outbound with `open_outbound` (with the replies to
    /// those connections).
    pub implicit_inbound: RuleCounts,
    pub implicit_outbound: RuleCounts,
    /// Replies to connections opened before the last reload (their rule
    /// may be gone or numbered differently), counted as replies.
    pub earlier_inbound: RuleCounts,
    pub earlier_outbound: RuleCounts,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleStatus {
    /// The rule as text, e.g. `tcp port 22 groups admins`.
    pub rule: String,
    #[serde(flatten)]
    pub counts: RuleCounts,
}

/// Packets a rule let through in its direction, and replies to the
/// connections it allowed (through conntrack, the other way).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleCounts {
    pub packets: u64,
    pub bytes: u64,
    pub reply_packets: u64,
    pub reply_bytes: u64,
}

impl From<&crate::dataplane::firewall::HitCounts> for RuleCounts {
    fn from(c: &crate::dataplane::firewall::HitCounts) -> RuleCounts {
        use std::sync::atomic::Ordering::Relaxed;
        RuleCounts {
            packets: c.packets.load(Relaxed),
            bytes: c.bytes.load(Relaxed),
            reply_packets: c.reply_packets.load(Relaxed),
            reply_bytes: c.reply_bytes.load(Relaxed),
        }
    }
}

/// The node's counters since the start: mostly drops and their reasons.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Counters {
    /// From UDP to TUN, over all workers (and the control thread).
    pub receive: RxStats,
    /// From TUN to UDP.
    pub send: TxStats,
    /// UDP messages sent (with GSO, several datagrams each), and sends
    /// that failed (the datagrams are lost, e.g. on ENOBUFS).
    pub udp_sent: u64,
    pub udp_errors: u64,
    /// Packets written to the TUN device, and writes that failed.
    pub tun_written: u64,
    pub tun_errors: u64,
    pub conntrack: ConntrackCounters,
    pub handshakes: HandshakeCounters,
    /// WebSocket connections (see docs/wire-format.md, WebSocket Paths).
    pub websocket: WebSocketStats,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConntrackCounters {
    pub entries: u64,
    pub max: u64,
    /// Packets dropped because the table (or a peer's share) was full.
    pub full: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HandshakeCounters {
    /// Started by us, and tunnels established (either way, rekeys
    /// included).
    pub started: u64,
    pub established: u64,
    /// Ours that failed, by reason.
    pub failed: BTreeMap<String, u64>,
    /// Others' that we turned down or that didn't finish, by reason
    /// (anyone can send message 1).
    pub refused: BTreeMap<String, u64>,
    /// Cookies sent while under load.
    pub cookies_sent: u64,
}

impl HandshakeCounters {
    pub fn fail(&mut self, reason: impl Into<String>) {
        *self.failed.entry(reason.into()).or_default() += 1;
    }

    pub fn refuse(&mut self, reason: impl Into<String>) {
        *self.refused.entry(reason.into()).or_default() += 1;
    }
}

/// Datagrams through tunnels: header, encrypted payload with padding, and
/// tag, without UDP and IP headers. Keepalives and control messages
/// count, and a relay's tunnel carries what it relays, too.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Traffic {
    pub sent_packets: u64,
    pub sent_bytes: u64,
    pub received_packets: u64,
    pub received_bytes: u64,
    /// IP packets the firewall dropped (see `weft status firewall`):
    /// received ones, and ones we'd have sent.
    #[serde(default)]
    pub firewall_dropped_received: u64,
    #[serde(default)]
    pub firewall_dropped_sent: u64,
}

impl From<crate::dataplane::tunnel::Traffic> for Traffic {
    fn from(t: crate::dataplane::tunnel::Traffic) -> Traffic {
        Traffic {
            sent_packets: t.sent_packets,
            sent_bytes: t.sent_bytes,
            received_packets: t.received_packets,
            received_bytes: t.received_bytes,
            firewall_dropped_received: t.firewall_dropped_received,
            firewall_dropped_sent: t.firewall_dropped_sent,
        }
    }
}

/// Where a peer's tunnel stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerState {
    /// At least one tunnel.
    Up,
    /// No tunnel yet, but a handshake is running.
    Connecting,
    /// The last attempt failed (no address, no answer, rejected).
    Unreachable,
    /// None of the above, e.g. a lighthouse not tried yet.
    #[default]
    Down,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerStatus {
    /// The overlay address it's known by (its certificate's first).
    pub address: String,
    pub state: PeerState,
    /// From its certificate, once there's a tunnel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_id: Option<String>,
    /// Unix seconds: the end of the certificate's or its CA's validity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_expires: Option<u64>,
    /// One of our lighthouses / relays.
    #[serde(default)]
    pub lighthouse: bool,
    #[serde(default)]
    pub relay: bool,
    /// A lighthouse of ours: seconds since it last acknowledged a Report
    /// (older lighthouses never do), and where it saw it come from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_acknowledged: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seen_as: Option<String>,
    /// Where the tunnel we send through goes: the peer's underlay address,
    /// or `relay <overlay address>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Looking for a direct path, while relayed.
    #[serde(default)]
    pub probing: bool,
    /// The largest payload on the path, as path MTU discovery found it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_mtu: Option<usize>,
    /// Where the peer was last known to be reachable (configuration or
    /// lighthouses), and the relays it named.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_relays: Vec<String>,
    /// Tunnels (more than one while rekeying).
    #[serde(default)]
    pub tunnels: usize,
    /// Of the tunnel we send through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suite: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aead: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psk: Option<bool>,
    /// Whether we started its handshake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator: Option<bool>,
    /// Since when the peer has had a tunnel without a break.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_for: Option<u64>,
    /// The newest tunnel's handshake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake_ago: Option<u64>,
    /// Since the peer's tunnels came up (see `up_for`), rekeys included.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic: Option<Traffic>,
    /// The last packet of any kind (keepalives included), over all of the
    /// peer's tunnels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_ago: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_ago: Option<u64>,
}

/// A lighthouse's view of the network, for `weft status hostmap`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Hostmap {
    /// Whether we are a lighthouse (otherwise there are no nodes).
    pub lighthouse: bool,
    /// Every node's latest report, ordered by address.
    pub nodes: Vec<HostmapEntry>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostmapEntry {
    pub address: String,
    /// From the node's certificate, if we have a tunnel to it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Where it can be reached, as the lighthouse answers queries: where
    /// its tunnel to us is, what it reported, and its `[hosts]` entries.
    pub addresses: Vec<String>,
    pub relays: Vec<String>,
    /// Seconds until the report is forgotten without a new one.
    pub expires_in: u64,
}

/// A peer's tracked connections, for `weft status conntrack`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConntrackStatus {
    pub peer: String,
    pub connections: Vec<Connection>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Connection {
    /// `tcp`, `udp`, `icmp`, `icmpv6`, or the protocol number.
    pub protocol: String,
    /// Our end and the peer's: addresses, with ports for TCP and UDP.
    pub local: String,
    pub remote: String,
    /// ICMP echo's identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<u16>,
    /// Who opened it: `us` or `peer`.
    pub opened_by: String,
    /// What it has seen: `unanswered`, `answered`, `stream` (UDP and
    /// others: more after the answer), `established`, `closing`, `closed`,
    /// `reset`.
    pub state: String,
    /// The rule that allowed it (as in `weft status firewall`), `implicit`
    /// if it needed none, or `earlier` if that was before the last reload.
    pub rule: String,
    /// Seconds since the last packet in the opening direction, and until
    /// the entry goes without another.
    pub idle: u64,
    pub expires_in: u64,
}

/// A relay's view, for `weft status relay`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RelayStatus {
    /// Whether we relay for others (otherwise there's nothing below).
    pub relay: bool,
    /// The nodes that registered with us, ordered by address.
    pub registered: Vec<Registered>,
    /// Who sends to whom through us: (opener, registered target), ordered.
    pub connections: Vec<RelayConnection>,
    /// Datagrams forwarded and dropped since the start.
    pub forwarded: u64,
    pub dropped: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Registered {
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Seconds since its last registration.
    pub registered_ago: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RelayConnection {
    pub from: String,
    pub to: String,
    /// Seconds since a datagram went either way.
    pub idle: u64,
}
