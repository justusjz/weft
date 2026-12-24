//! The control thread: runs handshakes, installs and removes tunnels, and
//! manages their lifecycle (see `docs/wire-format.md`, "Handshake").
//!
//! It is the only writer of the tunnel table. Workers pass it handshake
//! packets, control messages and requests for tunnels through a channel;
//! everything else is driven by timers.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crossbeam_channel::{Receiver, Sender};

use crate::{
    controlplane::{
        cert::{Certificate, Tbs},
        claims::Claims,
        handshake::{
            Established, HandshakeError, Identity, Initiator, REJECT_CERTIFICATE, Responder,
            reject_reason_text, respond,
        },
        hosts::{DnsReply, Hosts, Lookups, Name, Names},
        kem::Suite,
        message::{MAX_ADDRS, Message, is_usable},
        packet::{Body, HandshakeId, Header, MIN_FRAGMENT_PAYLOAD, NO_TOKEN, Packet},
        pmtu::{self, PathMtu, RoundResult},
        sign::Fingerprint,
        status::{
            Connection, ConntrackCounters, ConntrackStatus, Counters, EnrollmentStatus,
            FirewallStatus, HandshakeCounters, Hostmap, HostmapEntry, NodeInfo, PeerState,
            PeerStatus, Registered, RelayConnection, RelayStatus, ReloadFailure, RuleStatus,
            Status,
        },
        token::TokenJar,
        transport::{self, BudgetCharge, HandshakeTransport, MAX_ENDPOINTS, ReassemblyBudget},
    },
    dataplane::{
        addressing::Routes,
        aead::{AeadAlgorithm, TAG_LEN},
        endpoint::{Direct, Endpoint, StreamId, UdpEndpoint},
        firewall::{HitCounts, RuleCounters, Rules},
        fragment::Reassembly,
        gro::Coalescer,
        multicast::Configured,
        pipeline::Drainer,
        pipeline::{ControlEvent, Output, Sink},
        relay::{FORWARD, OVERHEAD as RELAY_OVERHEAD, RELAY_HEADER_LEN, push_wrapped},
        rx::{RxContext, RxDrainer, RxStats, handle_datagram},
        stream::{CommandSender, StreamCommand, StreamSender},
        table::IdAllocator,
        tun::{TunSink, TunSinkStats},
        tunnel::{
            DataTunnel, DataTunnelParams, OUTER_PACKET_TYPE_DATA, OUTER_PACKET_TYPE_PUNCH,
            OVERHEAD as DATA_OVERHEAD, Traffic, TunnelId,
        },
        tx::{
            FRAGMENT_SCRATCH, SEND_HEADER_LEN, TxContext, TxStats, process_tun_message_to,
            seal_payload, seal_payload_to, write_send_header,
        },
        udp::{UdpSink, UdpSinkStats},
        websocket::{
            SharedWebSocketStats,
            client::{Target, WsUrl},
        },
        worker::{Shared, TICK},
    },
    util::prefix::to_mapped,
};

/// The most tunnels kept to one peer (see `Control::cap_tunnels`).
const MAX_TUNNELS_PER_PEER: usize = 8;

/// Timers and limits of the tunnel lifecycle.
#[derive(Clone, Debug)]
pub struct Timers {
    /// How long a tunnel lives.
    pub lifetime: Duration,
    /// How long before the end of its lifetime the initiator rekeys; a
    /// tunnel counts as used if it carried data within this time.
    pub rekey_margin: Duration,
    /// Send a keepalive if data was received but nothing sent for this long.
    pub keepalive: Duration,
    /// A tunnel is dead if sent data stays unanswered for this long.
    pub dead: Duration,
    /// How often the lifecycle of all tunnels is checked.
    pub scan: Duration,
    /// How long a finished responder handshake keeps answering duplicates.
    pub linger: Duration,
    /// Above this many incomplete responder handshakes, cookies are demanded.
    pub max_responders: usize,
    /// How often nodes register with their relays.
    pub registration: Duration,
    /// How long a relay keeps a registration.
    pub registration_expiry: Duration,
    /// How often a lookup queries the lighthouses again.
    pub query_retry: Duration,
    /// How long a lookup waits for an answer.
    pub lookup_timeout: Duration,
    /// How many hole punching packets to send to each address, and how far
    /// apart.
    pub punches: u32,
    pub punch_interval: Duration,
    /// Looking for a direct path while a tunnel is relayed: this many
    /// Probes to each address per round, this far apart.
    pub probes: u32,
    pub probe_interval: Duration,
    /// The first round starts right away, the next after this long, and
    /// the interval doubles up to the maximum.
    pub probe_round: Duration,
    pub probe_round_max: Duration,
    /// How often timed out connections are removed from conntrack.
    pub conntrack_expiry: Duration,
    /// Routes with several gateways (see `gateways`): a gateway failed if
    /// it didn't answer for this long, works again once it answered for
    /// this long, and is tried this often while another one works.
    pub gateway_dead: Duration,
    pub gateway_stable: Duration,
    pub gateway_retry: Duration,
}

impl Default for Timers {
    fn default() -> Self {
        Timers {
            lifetime: Duration::from_secs(15 * 60),
            rekey_margin: Duration::from_secs(60),
            keepalive: Duration::from_secs(10),
            dead: Duration::from_secs(15),
            scan: Duration::from_secs(1),
            linger: Duration::from_secs(10),
            max_responders: 1024,
            registration: Duration::from_secs(30),
            registration_expiry: Duration::from_secs(90),
            query_retry: Duration::from_secs(1),
            lookup_timeout: Duration::from_secs(5),
            punches: 3,
            punch_interval: Duration::from_secs(1),
            probes: 10,
            probe_interval: Duration::from_secs(1),
            probe_round: Duration::from_secs(30),
            probe_round_max: Duration::from_secs(8 * 60),
            conntrack_expiry: Duration::from_secs(10),
            gateway_dead: Duration::from_secs(5),
            gateway_stable: Duration::from_secs(60),
            gateway_retry: Duration::from_secs(30),
        }
    }
}

impl Timers {
    /// Default timers with a different tunnel lifetime. The rekey margin is
    /// at most a quarter of the lifetime.
    pub fn with_lifetime(lifetime: Duration) -> Timers {
        let default = Timers::default();
        Timers {
            lifetime,
            rekey_margin: default.rekey_margin.min(lifetime / 4),
            ..default
        }
    }
}

/// Lighthouse configuration.
#[derive(Clone, Debug)]
pub struct Lighthouses {
    /// Overlay addresses of the lighthouses.
    pub lighthouses: Vec<Ipv6Addr>,
    /// Whether we are a lighthouse ourselves.
    pub am_lighthouse: bool,
    /// Underlay addresses we report in addition to the one the lighthouses
    /// see (e.g. port forwardings).
    pub advertise: Vec<SocketAddr>,
    /// How often we report to the lighthouses (at most
    /// `MAX_REPORT_INTERVAL`); `None`: never, we only ask them.
    pub report_interval: Option<Duration>,
}

impl Default for Lighthouses {
    fn default() -> Self {
        Lighthouses {
            lighthouses: Vec::new(),
            am_lighthouse: false,
            advertise: Vec::new(),
            report_interval: Some(DEFAULT_REPORT_INTERVAL),
        }
    }
}

/// How often nodes report to the lighthouses by default.
pub const DEFAULT_REPORT_INTERVAL: Duration = Duration::from_secs(10);
/// The longest interval between Reports a lighthouse believes.
pub const MAX_REPORT_INTERVAL: Duration = Duration::from_secs(600);
/// A lighthouse keeps a Report for this many of the sender's intervals.
const REPORTS_UNTIL_EXPIRY: u32 = 3;

mod gateways;
pub mod hostnames;
mod local;
mod segments;
use gateways::Gateways;
pub use local::LocalAddresses;
pub use local::is_private;
use local::{Failed, Path};
use segments::SegmentState;

/// Relay configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Relays {
    /// Overlay addresses of our relays, through which peers that can't
    /// reach us directly get through.
    pub relays: Vec<Ipv6Addr>,
    /// Whether we relay for others.
    pub am_relay: bool,
}

/// A server to connect to: an address, or a host name and port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Server {
    Addr(SocketAddr),
    Name(Name),
}

/// When and how WebSocket URLs are used (see docs/wire-format.md, Using
/// WebSocket Paths). The URLs themselves are in `Hosts::websockets`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebSocketSettings {
    /// Right away, alongside UDP, rather than once UDP got no answer.
    pub always: bool,
    /// An HTTP proxy to connect through (`CONNECT`).
    pub proxy: Option<Server>,
}

/// How long a handshake to a lighthouse or relay goes unanswered before
/// its WebSocket URL is used too.
const WEBSOCKET_AFTER: Duration = Duration::from_secs(5);

/// One of our WebSocket connections.
struct OurStream {
    /// The lighthouse or relay it goes to.
    peer: Ipv6Addr,
    /// The host name we connected to (the URL's or the proxy's), to look
    /// it up again once the connection closes.
    name: Option<Name>,
    /// A handshake failed on it: no other goes there before this.
    not_before: Option<Instant>,
}

/// Everything configurable about the control thread.
pub struct Settings {
    /// Static underlay addresses and host names of peers, and WebSocket
    /// URLs of lighthouses and relays.
    pub hosts: Hosts,
    pub websocket: WebSocketSettings,
    pub lighthouse: Lighthouses,
    pub relay: Relays,
    /// Inbound firewall rules.
    pub rules: Rules,
    pub timers: Timers,
    /// The largest ciphertext the data plane sends.
    pub max_ciphertext_len: usize,
    /// The networks behind other nodes.
    pub routes: Routes,
    /// The configured segments and what they forward.
    pub segments: Vec<Configured>,
    /// With `[dns.serve]`: the zone of the hostnames we answer for (see
    /// `hostnames`).
    pub dns_zone: Option<String>,
    /// With an enrollment, for `status`.
    pub enrollment: Option<EnrollmentStatus>,
}

/// A new configuration for `Control::reload`.
pub struct Reload {
    pub identity: Identity,
    pub settings: Settings,
}

/// What the node tells the control thread.
pub enum Command {
    Reload(Box<Reload>),
    /// The network under the node changed (see `Control::network_changed`);
    /// host names are looked up with `dns_servers` from now on (unless
    /// empty).
    NetworkChanged {
        dns_servers: Vec<SocketAddr>,
    },
    /// Our addresses in local networks (see `Control::set_local`).
    Local {
        local: LocalAddresses,
        moved: bool,
    },
    /// Close all tunnels (telling the peers), then stop.
    Shutdown,
    /// A reload was tried (whether or not it got as far as `Reload`): for
    /// `weft status`, with the reason if it failed.
    Reloaded(Result<(), String>),
    /// Send a snapshot for `weft status`.
    Status(Sender<Status>),
    /// The same for `weft status hostmap`, `weft status relay` and `weft
    /// status conntrack` (a peer's connections, by any of its addresses).
    Hostmap(Sender<Hostmap>),
    Conntrack(Ipv6Addr, Sender<ConntrackStatus>),
    Relay(Sender<RelayStatus>),
}

/// A lighthouse's latest answer to our Reports.
struct ReportAck {
    at: Instant,
    /// Where it saw the Report come from.
    addr: Option<SocketAddr>,
}

/// A node's report, kept by a lighthouse.
struct Record {
    addrs: Vec<SocketAddr>,
    relays: Vec<Ipv6Addr>,
    /// When it's forgotten, without a new one.
    expires: Instant,
}

/// Peers remembered as unreachable at most (see `Control::unreachable`).
const MAX_UNREACHABLE: usize = 4096;

/// Aliases remembered at most (see `Control::aliases`). Each peer adds at
/// most `MAX_ADDRESSES - 1`; this only bounds memory over a long time with
/// many peers coming and going.
const MAX_ALIASES: usize = 65_536;

/// Lookups in progress at most: each answer may lead to a handshake, so
/// this also bounds how many a lighthouse's answers can start at once.
const MAX_LOOKUPS: usize = 256;

/// Peers whose last direct endpoint we remember at most (see
/// `Control::last_direct`).
const MAX_LAST_DIRECT: usize = 4096;

/// At most this many addresses are being punched at once.
const MAX_PUNCHES: usize = 1024;

/// Per round of the control thread's loop: events (the channel's capacity)
/// and handshake packets (see `Control::run`).
const EVENTS_PER_ROUND: usize = 1024;
const HANDSHAKES_PER_ROUND: usize = 64;
const ERRORS_PER_ROUND: usize = 16;

/// The channel for ICMP errors (see `Control::run`): routers repeat them
/// for every datagram that's too big, so a few in flight are enough.
pub const ERRORS_CAPACITY: usize = 64;

/// Incomplete responder sessions for handshakes through a relay: per sender
/// the relay names, and per relay (see "Relayed Handshakes" in
/// docs/wire-format.md).
const MAX_RESPONDERS_PER_RELAYED_SENDER: usize = 4;
const MAX_RESPONDERS_PER_RELAY: usize = 64;

/// Limits for incomplete responder sessions (see "Responder Limits" in
/// docs/wire-format.md): in total, and per source while under load.
const MAX_INCOMPLETE_RESPONDERS: usize = 4096;
const MAX_RESPONDERS_PER_SOURCE: usize = 16;
/// Incomplete responder handshakes started through one WebSocket
/// connection, always: a token proves nothing about a connection the
/// sender opened itself (like through a relay).
const MAX_RESPONDERS_PER_STREAM: usize = 4;
/// Incomplete responder handshakes through all WebSocket connections
/// together: however many connections an attacker opens, handshakes over
/// UDP and through relays keep the rest of `MAX_INCOMPLETE_RESPONDERS`.
const MAX_RESPONDERS_THROUGH_STREAMS: usize = 1024;
/// Memory for incoming handshake messages that are still being received,
/// across all responder sessions (what arrived, not what was announced).
const REASSEMBLY_BUDGET: usize = 64 << 20;

/// What counts as one source for the per-source limit: an IPv4 address, or
/// an IPv6 /64 (what a single host typically gets).
fn source_of(addr: SocketAddr) -> Ipv6Addr {
    match addr.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => v6,
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX)),
    }
}

/// Hole punching packets still to send to an address.
struct Punch {
    addr: SocketAddr,
    next: Instant,
    left: u32,
}

/// Asking the lighthouses for a peer's endpoints.
struct Lookup {
    deadline: Instant,
    next_query: Instant,
    /// Whether a tunnel through the peer's relays is any use (see
    /// `Control::need_tunnel_via`): not if anything wants the peer as a
    /// relay.
    relayed: bool,
    /// Lighthouses that answered they don't know the peer.
    unknown_to: BTreeSet<Ipv6Addr>,
    /// A reverse connect: a lighthouse answered, and we wait (until
    /// `deadline`) for the peer to connect to us (see `reverse_connects`).
    waiting: bool,
}

/// How long a reverse connect waits for the peer (see "Reverse Connects"
/// in docs/wire-format.md), and how long a peer doesn't connect again to
/// the same requester.
const REVERSE_CONNECT_WAIT: Duration = Duration::from_secs(10);
/// The most reverse connects a peer runs at once; further Punches with
/// `connect` only punch.
const MAX_REVERSE_CONNECTS: usize = 16;

/// Lighthouse: Punches a Query may cause, per requester and per target
/// (see "Hole Punching" in docs/wire-format.md): at most `PUNCH_BURST` at
/// once, `PUNCH_PER_SECOND` more each second. A Punch makes its target send
/// to addresses the requester reported, or connect to it: without a limit,
/// one node could make the whole network send wherever it liked. Queries
/// are still answered beyond it.
const PUNCH_BURST: u32 = 64;
const PUNCH_PER_SECOND: u32 = 4;

/// A token bucket for Punches (see `PUNCH_BURST`).
#[derive(Clone, Copy)]
struct PunchBudget {
    tokens: u32,
    at: Instant,
}

impl PunchBudget {
    fn refilled(&self, now: Instant) -> u32 {
        let secs = now.saturating_duration_since(self.at).as_secs();
        let refill = u32::try_from(secs)
            .unwrap_or(u32::MAX)
            .saturating_mul(PUNCH_PER_SECOND);
        self.tokens.saturating_add(refill).min(PUNCH_BURST)
    }
}

/// Take a token from `node`'s bucket in `budgets`, if there is one.
fn take_punch(budgets: &mut HashMap<Ipv6Addr, PunchBudget>, node: Ipv6Addr, now: Instant) -> bool {
    let budget = budgets.entry(node).or_insert(PunchBudget {
        tokens: PUNCH_BURST,
        at: now,
    });
    let tokens = budget.refilled(now);
    // a full bucket counts from now; else whole seconds only, the rest of
    // a second counts towards the next refill
    budget.at = if tokens == PUNCH_BURST {
        now
    } else {
        budget.at + Duration::from_secs(now.saturating_duration_since(budget.at).as_secs())
    };
    budget.tokens = tokens.saturating_sub(1);
    tokens > 0
}

fn ticks(d: Duration) -> u64 {
    (d.as_nanos() / TICK.as_nanos()) as u64
}

/// Whole seconds in `ticks` data-plane ticks.
fn ticks_to_secs(ticks: u64) -> u64 {
    (u128::from(ticks) * TICK.as_nanos() / 1_000_000_000) as u64
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Where the control plane's Unix time (for handshake timestamps and
/// certificates' validity) comes from.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Clock {
    /// The system's clock, read each time. Not derived from `Instant`s:
    /// the monotonic clock stops while the system is suspended (on Linux),
    /// and doesn't follow corrections, so after a night in suspend a node
    /// would think it's still the evening before, and fail handshakes with
    /// peers whose clocks are right.
    System,
    /// Derived from the `now` passed in: an instant, and the Unix time at
    /// that instant. For tests, which control time.
    #[cfg_attr(not(any(test, fuzzing)), allow(dead_code))]
    Derived(Instant, u64),
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before 1970")
        .as_secs()
}

/// Whether a handshake from `address` may run over `endpoint`: through a
/// relay, the initiator must be the sender the relay names, since answers go
/// back to that name (see "Relayed Datagrams" in docs/wire-format.md).
/// Whether a tunnel at `endpoint` looks for a direct path over UDP: it's
/// relayed, or uses a WebSocket connection (see "Path Migration" in
/// docs/wire-format.md).
fn is_indirect(endpoint: &Endpoint) -> bool {
    !matches!(endpoint, Endpoint::Udp(_))
}

/// The host names among WebSocket URLs and the proxy, to look up: only the
/// proxy's if there is one, since connections go to it then.
fn websocket_names(urls: &BTreeMap<Ipv6Addr, WsUrl>, settings: &WebSocketSettings) -> Vec<Name> {
    if urls.is_empty() {
        return Vec::new();
    }
    let servers = match &settings.proxy {
        Some(proxy) => vec![proxy.clone()],
        None => urls.values().map(url_server).collect(),
    };
    let mut names: Vec<Name> = servers
        .into_iter()
        .filter_map(|server| match server {
            Server::Name(name) => Some(name),
            Server::Addr(_) => None,
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Where a connection to `url` goes without a proxy.
fn url_server(url: &WsUrl) -> Server {
    match url.host.parse::<IpAddr>() {
        Ok(ip) => Server::Addr(SocketAddr::new(ip, url.port)),
        Err(_) => Server::Name((url.host.clone(), url.port)),
    }
}

fn relay_allows(endpoint: &Endpoint, address: Ipv6Addr) -> bool {
    match endpoint {
        Endpoint::Relay { peer, .. } => *peer == address,
        Endpoint::Udp(_) | Endpoint::Stream(_) => true,
    }
}

/// Whether a peer's certificate may be trusted beyond its signature: no
/// newer certificate claims its addresses (see `Claims`), and it doesn't
/// claim ours.
fn trust_check(
    claims: &Claims,
    identity: &Identity,
    certificate: &Certificate,
) -> Result<(), HandshakeError> {
    let ours = identity.certificate.tbs();
    if certificate
        .tbs()
        .ips()
        .any(|a| ours.has_address(to_mapped(a)))
    {
        return Err(HandshakeError::PeerNotAllowed);
    }
    if !claims.allows(certificate, &identity.anchors) {
        return Err(HandshakeError::Superseded);
    }
    Ok(())
}

/// Why the handshake that set up a tunnel wouldn't pass under `identity`
/// (anymore): what a reload no longer allows also ends where it's in use,
/// like a certificate that isn't trusted anymore. Otherwise `require_psk`,
/// or dropping a KEM suite or a cipher, would leave what it's meant to
/// rule out running for up to a tunnel lifetime, and an attacker the
/// change is aimed at wouldn't answer a rekey. Which PSK a tunnel used
/// isn't known here: one that was dropped goes with the tunnel's lifetime.
fn unmet_policy(identity: &Identity, info: &TunnelInfo) -> Option<&'static str> {
    // our own suite needn't be one we accept from others
    let suite = identity.accepted_suites.contains(&info.suite)
        || (info.initiator && info.suite == identity.suite);
    if identity.psk.require && !info.psk {
        Some("set up without a pre-shared key, which is required now")
    } else if !suite {
        Some("its KEM suite isn't accepted anymore")
    } else if !identity.aeads.contains(&info.aead) {
        Some("its cipher isn't accepted anymore")
    } else {
        None
    }
}

/// How to log that a handshake failed: at a private address, there's often
/// someone else.
fn failure_level(isolated: bool) -> log::Level {
    match isolated {
        true => log::Level::Debug,
        false => log::Level::Warn,
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data);
    hash.as_ref().try_into().expect("32 bytes")
}

fn random_id() -> [u8; 8] {
    loop {
        let mut id = [0u8; 8];
        aws_lc_rs::rand::fill(&mut id).expect("system randomness unavailable");
        if id != [0; 8] {
            return id;
        }
    }
}

enum Role {
    Initiating {
        peer: Ipv6Addr,
        /// All candidate endpoints, for retrying without one that turned
        /// out to be wrong.
        candidates: Vec<Endpoint>,
        /// Its only candidate is a private address, which may be a
        /// stranger's here (see `start_handshake`).
        isolated: bool,
    },
    Responding,
}

/// A handshake's transport, with an ID of its own. An initiator may send the
/// same message 1 through several of them (see `Control::start_handshake`):
/// those share its state (`Control::initiators`), as they do at the
/// responder (`Control::responders`), and the first one to complete ends the
/// others.
struct Session {
    /// Also keeps the handshake's endpoints: an initiator sends message 1
    /// to all candidate endpoints of the peer at once, directly and through
    /// relays, and the first one that answers is the only one it sends to
    /// from then on. A responder answers on every path message 1 arrived
    /// on, until the first proof of an address after message 2.
    transport: HandshakeTransport,
    role: Role,
    /// Our tunnel ID, until the tunnel is installed: the same for all
    /// sessions of a handshake, which it identifies.
    tunnel_id: Option<TunnelId>,
    /// Responder: the hash of message 1, once it was answered.
    message_1: Option<[u8; 32]>,
    finished_at: Option<Instant>,
    /// Which of our certificates the handshake uses (see
    /// `Control::certificate_generation`): the initiator's from the start,
    /// the responder's from message 1 on.
    generation: u64,
    /// Initiator: whether it got a WebSocket path (or it was refused).
    websocket_added: bool,
    /// Responder: its copies of messages 1 and 2, charged to the budget
    /// until the session goes (see "Responder Limits").
    charge: Option<BudgetCharge>,
    /// Responder: the handshake failed (see `Control::spend`), and only
    /// keeps its place until it would have given up.
    spent: bool,
}

struct TunnelInfo {
    tunnel: Arc<DataTunnel>,
    timestamp: u64,
    /// Tiebreaker for equal timestamps (see `rank`).
    transcript_hash: Vec<u8>,
    handshake_id: HandshakeId,
    initiator: bool,
    /// What the handshake agreed on, for `status`.
    suite: Suite,
    aead: AeadAlgorithm,
    psk: bool,
    established: Instant,
    rekeyed: bool,
    /// The peer's certificate, to check it again when the CAs change.
    peer_certificate: Certificate,
    /// Unix seconds: the end of the certificate's or its CA's validity.
    valid_until: u64,
    /// The tunnel lifetime when it was established.
    lifetime: Duration,
    /// The rekey margin for that lifetime.
    rekey_margin: Duration,
    /// Since when sent data is unanswered (in ticks), for dead peer
    /// detection.
    unanswered_since: Option<u64>,
    /// Whether this tunnel may be used for sending. On a rekey, the
    /// initiator keeps sending through the old tunnel until the responder
    /// confirmed message 3 (by acknowledging it or by sending data), since
    /// at high rates more packets could overtake message 3 than the
    /// responder's early queue holds. A first tunnel is used right away.
    confirmed: bool,
    /// The tunnel's send counter at the last `QUOTE_WINDOW` scans, oldest
    /// first: a Packet Too Big must quote a counter from since then.
    counter_marks: [u64; QUOTE_WINDOW],
}

impl TunnelInfo {
    /// The order for choosing the sending tunnel: by timestamp, then by
    /// transcript hash (compared lexicographically). Both are authenticated
    /// by the handshake, so both peers choose the same tunnel. Nothing else
    /// may count: the handshake ID isn't authenticated, and the path a
    /// tunnel takes is each peer's own view, which changes as the tunnel
    /// moves between relays and direct paths (see "Tunnel Selection" in
    /// docs/wire-format.md).
    fn rank(&self) -> (u64, &[u8]) {
        (self.timestamp, &self.transcript_hash)
    }
}

#[derive(Default)]
struct Peer {
    tunnels: Vec<TunnelInfo>,
    /// The sessions we're running as initiator (of one handshake at a time,
    /// over all paths, except while a rekey and a reconnect overlap, or
    /// some of its sessions started over without a wrong candidate).
    initiating: Vec<HandshakeId>,
    /// How the peer was last known to be reachable (from the configuration
    /// or a lighthouse), for rekeys, probing and falling back to a relay.
    addrs: Vec<SocketAddr>,
    relays: Vec<Ipv6Addr>,
    /// Looking for a direct path, while the tunnel is relayed.
    probing: Option<Probing>,
    /// After a handshake as initiator failed: no new one before this, as if
    /// it had run until it gave up. A rejection ends a handshake at once,
    /// and whatever asked for the tunnel (e.g. lookups, every second)
    /// would start the next one right away.
    retry_at: Option<Instant>,
    /// Path MTU discovery towards the peer.
    pmtu: PeerPmtu,
    /// The fragment size (payload) for our next handshakes, after one
    /// went unanswered over IPv4 (see `shrink_handshake`).
    handshake_fragment: Option<usize>,
    /// Since when the peer has had at least one tunnel.
    up_since: Option<Instant>,
    /// Since when our handshakes to the peer get no tunnel up: after
    /// `WEBSOCKET_AFTER`, its WebSocket URL is used too. Kept across
    /// handshakes that start over (e.g. with smaller fragments).
    connecting_since: Option<Instant>,
    /// No new WebSocket connection to the peer before this: one per
    /// handshake time (until a tunnel comes up), and a second after its
    /// host name wasn't resolved yet.
    websocket_next: Option<Instant>,
    /// What its removed tunnels carried since then.
    retired: Traffic,
}

impl Peer {
    /// The tunnel we send through: the best confirmed one, or the best
    /// one if none is confirmed yet (see `TunnelInfo::rank`).
    fn sending(&self) -> Option<&TunnelInfo> {
        self.tunnels
            .iter()
            .filter(|t| t.confirmed)
            .max_by(|a, b| a.rank().cmp(&b.rank()))
            .or_else(|| self.tunnels.iter().max_by(|a, b| a.rank().cmp(&b.rank())))
    }
}

/// Initiator: after this many retransmissions of message 1 without any
/// answer, a handshake over IPv4 starts over with smaller fragments (with
/// the default timers, after 3.5 s).
const UNANSWERED_BEFORE_SHRINKING: u32 = 3;

/// The smaller fragment size to try after `size` went unanswered: first one
/// that leaves room for tunnels in the path (a 1100-byte IPv4 path), then
/// the smallest, which fits into IPv4's minimum of 576 bytes. `None` if
/// `size` is the smallest already.
fn smaller_fragment(size: usize) -> Option<usize> {
    const STEP: usize = 1000;
    if size > STEP {
        Some(STEP)
    } else if size > MIN_FRAGMENT_PAYLOAD {
        Some(MIN_FRAGMENT_PAYLOAD)
    } else {
        None
    }
}

/// Paths whose path MTU we remember per peer, the most recent ones.
const MAX_PMTU_PATHS: usize = 4;
/// Path MTU discovery towards one peer (see `pmtu`).
#[derive(Default)]
struct PeerPmtu {
    /// By path (see `path_key`), the most recently used last.
    paths: Vec<PmtuPath>,
}

struct PmtuPath {
    key: Endpoint,
    mtu: PathMtu,
}

impl PeerPmtu {
    fn path(&mut self, key: &Endpoint) -> Option<&mut PmtuPath> {
        self.paths.iter_mut().find(|p| p.key == *key)
    }
}

/// For how many scans (seconds) a sent counter may be quoted by a Packet
/// Too Big (see `too_big`).
const QUOTE_WINDOW: usize = 10;

/// What identifies a path for path MTU discovery: the peer's address (our
/// own local address doesn't matter), or the relay.
fn path_key(endpoint: Endpoint) -> Endpoint {
    match endpoint {
        Endpoint::Udp(udp) => Endpoint::from(udp.remote),
        relayed => relayed,
    }
}

/// Looking for a direct path while the tunnel to a peer is relayed, or for
/// one within a local network while it's direct (see "Path Migration" in
/// docs/wire-format.md).
struct Probing {
    /// The peer's direct addresses to probe.
    addrs: Vec<SocketAddr>,
    /// Probes left to send to each address in this round, and when.
    left: u32,
    next_probe: Instant,
    /// When the next round starts, and the interval to the one after.
    next_round: Instant,
    interval: Duration,
    /// The tunnel is direct, and only the peer's local addresses would be
    /// better: this many more rounds.
    local_rounds: Option<u32>,
}

/// Where the control thread's packets go. In production, that's the UDP
/// socket and the TUN device; tests collect them instead.
pub trait ControlIo<'a>: Send {
    /// Send a single UDP packet (handshake or hole punching).
    fn send_udp(&self, packet: &[u8], to: UdpEndpoint);
    /// Send encrypted data (send groups, as built by the send path, also
    /// to WebSocket connections).
    fn send_data(&self, output: Output<'a>);
    /// Deliver decrypted packets to TUN (records with virtio-net headers).
    fn deliver(&self, output: Output<'a>);
    /// Tell the WebSocket thread `command`. Returns `false` if it can't
    /// take it (or there is no WebSocket thread).
    fn stream_command(&self, command: StreamCommand) -> bool;
}

/// The production I/O: a UDP socket, the WebSocket connections (if there
/// are any) and a TUN queue.
pub struct NetIo<'a> {
    sink: UdpSink,
    /// Only the control thread uses them.
    streams: RefCell<Option<StreamSender<'a>>>,
    commands: RefCell<Option<CommandSender>>,
    tun: TunSink,
}

impl<'a> NetIo<'a> {
    pub fn new(
        socket: UdpSocket,
        streams: Option<(StreamSender<'a>, CommandSender)>,
        tun: TunSink,
    ) -> NetIo<'a> {
        let (streams, commands) = streams.unzip();
        NetIo {
            // single datagrams only
            sink: UdpSink::new(socket, false),
            streams: RefCell::new(streams),
            commands: RefCell::new(commands),
            tun,
        }
    }
}

impl<'a> ControlIo<'a> for NetIo<'a> {
    fn send_udp(&self, packet: &[u8], to: UdpEndpoint) {
        self.sink.send_datagram(packet, to);
    }

    fn send_data(&self, output: Output<'a>) {
        let mut streams = self.streams.borrow_mut();
        self.sink
            .write(&mut std::iter::once(output), streams.as_mut());
    }

    fn deliver(&self, output: Output<'a>) {
        self.tun.write(&mut std::iter::once(output), None);
    }

    fn stream_command(&self, command: StreamCommand) -> bool {
        self.commands
            .borrow_mut()
            .as_mut()
            .is_some_and(|commands| commands.send(command))
    }
}

pub struct Control<'n, 'a> {
    identity: Identity,
    shared: &'n Shared<'a>,
    io: Box<dyn ControlIo<'a> + 'a>,
    /// Where the Unix time comes from.
    clock: Clock,
    /// Static underlay addresses of peers, from `[hosts]`.
    hosts: BTreeMap<Ipv6Addr, Vec<SocketAddr>>,
    /// Host names of peers, from `[hosts]`, and those of WebSocket URLs
    /// and the proxy.
    names: Names,
    /// WebSocket URLs of lighthouses and relays, from `[hosts]` (which may
    /// name them by any of their addresses).
    websockets: BTreeMap<Ipv6Addr, WsUrl>,
    websocket: WebSocketSettings,
    /// Our WebSocket connections, at most one per lighthouse or relay.
    streams: HashMap<StreamId, OurStream>,
    /// Accepted WebSocket connections that a tunnel used, told to the
    /// WebSocket thread to keep (`StreamCommand::Keep`): `scan` closes them
    /// once nothing uses them anymore, or one peer could keep piling them
    /// up (a new tunnel on a new connection replacing the old one).
    kept_streams: HashSet<StreamId>,
    /// Counts the connections we opened, to take turns among a host name's
    /// addresses.
    stream_attempts: usize,
    lighthouse: Lighthouses,
    local: LocalAddresses,
    failed_paths: Failed,
    relay: Relays,
    rules: Rules,
    timers: Timers,
    transport_config: transport::Config,
    pmtu_config: pmtu::Config,
    /// The sequence number of the next Probe for path MTU discovery.
    next_probe_seq: u32,
    /// Shared by all responder sessions.
    budget: ReassemblyBudget,
    max_ciphertext_len: usize,
    sessions: HashMap<HandshakeId, Session>,
    /// The state of our handshakes until they complete, by `Session::
    /// tunnel_id`: as initiator between messages 1 and 2, as responder
    /// between 2 and 3.
    initiators: HashMap<TunnelId, Initiator>,
    responders: HashMap<TunnelId, Responder>,
    peers: HashMap<Ipv6Addr, Peer>,
    allocator: IdAllocator,
    tokens: TokenJar,
    next_scan: Instant,
    next_expiry: Instant,
    /// Lighthouse: the latest report of every node.
    records: HashMap<Ipv6Addr, Record>,
    /// Node: lookups in progress.
    lookups: HashMap<Ipv6Addr, Lookup>,
    punches: Vec<Punch>,
    /// Lighthouse: the Punches each requester may cause, and each target
    /// may get (see `PUNCH_BURST`).
    punches_from: HashMap<Ipv6Addr, PunchBudget>,
    punches_to: HashMap<Ipv6Addr, PunchBudget>,
    /// Requesters we connected to for their reverse connects, and when.
    reverse_connects: HashMap<Ipv6Addr, Instant>,
    next_report: Instant,
    /// Counts our certificate's changes on reloads. A handshake keeps the
    /// certificate it started with, so one that was running during a
    /// reload brings up a tunnel with the old one, which is rekeyed at once
    /// (see `install`).
    certificate_generation: u64,
    /// Relay: when each node last registered with us.
    registrations: HashMap<Ipv6Addr, Instant>,
    /// Node: when to register with our relays next.
    next_registration: Instant,
    tx_stats: TxStats,
    rx_stats: RxStats,
    /// See `TxContext::scratch`.
    tx_scratch: Vec<u8>,
    /// Reassembly of fragments among data that arrived before its tunnel
    /// was installed (see `RxDrainer`).
    early_reassembly: Box<Reassembly>,
    /// Peers we said are unreachable (see `unreachable`).
    unreachable: HashSet<Ipv6Addr>,
    /// The direct address a removed tunnel to each peer last used: where a
    /// large message 1 goes in full next time (see `preferred`).
    last_direct: HashMap<Ipv6Addr, SocketAddr>,
    /// Relays we warned about not being relays.
    not_relays: HashSet<Ipv6Addr>,
    /// Peers' other addresses (in the 16-byte form, IPv4 as IPv4-mapped),
    /// each to the overlay address of the peer it belongs to: from the
    /// certificates of our tunnels, and from lighthouses' answers. A peer
    /// can be named by any of its addresses (in `[hosts]`, as a lighthouse
    /// or relay, or by sending to it), but is kept by its overlay address.
    aliases: HashMap<Ipv6Addr, Ipv6Addr>,
    /// The aliases that are only a lighthouse's word so far (see
    /// `add_unconfirmed_alias`): they say where to connect, never who is
    /// our lighthouse or relay, and go when connecting there fails.
    unconfirmed: HashSet<Ipv6Addr>,
    /// Which certificate each address belongs to, when several claim it.
    claims: Claims,
    /// When the node started, for `status`.
    started: Instant,
    /// What all removed tunnels carried.
    retired: Traffic,
    handshake_counters: HandshakeCounters,
    /// What the rules let through since `rules_since` (the last reload).
    rule_counters: Arc<RuleCounters>,
    rules_since: Instant,
    /// When the last reload worked, and when the last one failed if it was
    /// the last one tried, with why.
    reloaded: Option<Instant>,
    reload_failed: Option<(Instant, String)>,
    /// Our lighthouses' latest answers to our Reports, for `weft status`.
    report_acks: HashMap<Ipv6Addr, ReportAck>,
    /// The data plane's sinks, for their counters (see `watch_sinks`).
    udp_sinks: Vec<Arc<UdpSinkStats>>,
    tun_sinks: Vec<Arc<TunSinkStats>>,
    /// The WebSocket thread's counters, if there is one.
    websocket_stats: Option<Arc<SharedWebSocketStats>>,
    /// Our segments, and as a lighthouse, everyone's.
    segments: SegmentState,
    /// The gateways of routes with several.
    gateways: Gateways,
    /// With `[dns.serve]`: its zone, and where the names go.
    dns_zone: Option<String>,
    hostnames: Option<hostnames::Published>,
    enrollment: Option<EnrollmentStatus>,
}

impl<'n, 'a> Control<'n, 'a> {
    pub fn new(
        identity: Identity,
        shared: &'n Shared<'a>,
        io: Box<dyn ControlIo<'a> + 'a>,
        settings: Settings,
        lookups: Option<Box<dyn Lookups>>,
        now: Instant,
    ) -> Control<'n, 'a> {
        let Settings {
            hosts,
            websocket,
            lighthouse,
            relay,
            rules,
            timers,
            max_ciphertext_len,
            // in `shared.addressing` from the start
            routes: _,
            segments,
            dns_zone,
            enrollment,
        } = settings;
        let mut names = Names::new(lookups, hosts.names, now);
        names.set_others(websocket_names(&hosts.websockets, &websocket), now);

        let rule_counters = Arc::new(RuleCounters::new(&rules, 0));
        let mut control = Control {
            identity,
            shared,
            io,
            clock: Clock::System,
            hosts: hosts.addrs,
            names,
            websockets: hosts.websockets,
            websocket,
            streams: HashMap::new(),
            kept_streams: HashSet::new(),
            stream_attempts: 0,
            lighthouse,
            local: LocalAddresses::default(),
            failed_paths: Failed::default(),
            relay,
            rules,
            certificate_generation: 0,
            registrations: HashMap::new(),
            next_registration: now,
            next_scan: now + timers.scan,
            next_expiry: now + timers.conntrack_expiry,
            records: HashMap::new(),
            lookups: HashMap::new(),
            punches: Vec::new(),
            punches_from: HashMap::new(),
            punches_to: HashMap::new(),
            reverse_connects: HashMap::new(),
            // connect to the lighthouses right away
            next_report: now,
            timers,
            transport_config: transport::Config::default(),
            pmtu_config: pmtu::Config::default(),
            next_probe_seq: 0,
            budget: ReassemblyBudget::new(REASSEMBLY_BUDGET),
            max_ciphertext_len,
            sessions: HashMap::new(),
            initiators: HashMap::new(),
            responders: HashMap::new(),
            peers: HashMap::new(),
            allocator: IdAllocator::new(),
            tokens: TokenJar::new(now),
            tx_stats: TxStats::default(),
            rx_stats: RxStats::default(),
            tx_scratch: vec![0; FRAGMENT_SCRATCH],
            early_reassembly: Reassembly::new(),
            unreachable: HashSet::new(),
            last_direct: HashMap::new(),
            not_relays: HashSet::new(),
            aliases: HashMap::new(),
            unconfirmed: HashSet::new(),
            claims: Claims::default(),
            started: now,
            retired: Traffic::default(),
            handshake_counters: HandshakeCounters::default(),
            rule_counters,
            rules_since: now,
            reloaded: None,
            reload_failed: None,
            report_acks: HashMap::new(),
            udp_sinks: Vec::new(),
            tun_sinks: Vec::new(),
            websocket_stats: None,
            segments: SegmentState::default(),
            gateways: Gateways::default(),
            dns_zone,
            hostnames: None,
            enrollment: None,
        };
        control.set_enrollment(enrollment);
        control.update_accepted_relays();
        control.configure_segments(segments);
        control.configure_gateways();
        control
    }

    /// The overlay address of the peer `addr` belongs to, as far as we
    /// know: `addr` itself if it's not one of a peer's other addresses.
    fn resolve(&self, addr: Ipv6Addr) -> Ipv6Addr {
        self.aliases.get(&addr).copied().unwrap_or(addr)
    }

    /// `resolve`, but only by what certificates say: for the roles the
    /// configuration gives peers by any of their addresses. A lighthouse
    /// that names a node for such an address must not make that node our
    /// lighthouse or relay, nor keep the real one from being it.
    fn resolve_confirmed(&self, addr: Ipv6Addr) -> Ipv6Addr {
        match self.unconfirmed.contains(&addr) {
            true => addr,
            false => self.resolve(addr),
        }
    }

    /// Remember that `alias` belongs to the peer `peer`, as its certificate
    /// says.
    fn add_alias(&mut self, alias: Ipv6Addr, peer: Ipv6Addr) {
        if alias == peer {
            return;
        }
        if self.aliases.len() >= MAX_ALIASES {
            self.aliases.clear();
            self.unconfirmed.clear();
        }
        self.aliases.insert(alias, peer);
        self.unconfirmed.remove(&alias);
        // a peer's overlay address is no alias of another one
        self.aliases.remove(&peer);
        self.unconfirmed.remove(&peer);
    }

    /// Remember that `alias` belongs to the peer `peer`, as a lighthouse
    /// says: until `peer`'s certificate confirms it (or not, see
    /// `learn_aliases`), or connecting to `peer` fails (see `unreachable`).
    /// Returns `false` if a certificate says otherwise already.
    fn add_unconfirmed_alias(&mut self, alias: Ipv6Addr, peer: Ipv6Addr) -> bool {
        let confirmed =
            |a: &Ipv6Addr| self.aliases.contains_key(a) && !self.unconfirmed.contains(a);
        if confirmed(&alias) || confirmed(&peer) {
            return self.aliases.get(&alias) == Some(&peer);
        }
        if self.aliases.len() >= MAX_ALIASES {
            self.aliases.clear();
            self.unconfirmed.clear();
        }
        self.aliases.insert(alias, peer);
        self.unconfirmed.insert(alias);
        // a peer's overlay address is no alias of another one
        if self.unconfirmed.remove(&peer) {
            self.aliases.remove(&peer);
        }
        true
    }

    /// Forget what only lighthouses said belongs to `peer`: connecting to
    /// it failed. Else a lighthouse that names a node nobody can reach for
    /// an address would keep us from ever asking for that address again.
    fn forget_unconfirmed_aliases(&mut self, peer: Ipv6Addr) {
        let (aliases, unconfirmed) = (&mut self.aliases, &mut self.unconfirmed);
        unconfirmed.retain(|alias| {
            let keep = aliases.get(alias) != Some(&peer);
            if !keep {
                aliases.remove(alias);
            }
            keep
        });
    }

    /// Learn a peer's addresses from its certificate, forgetting those it
    /// doesn't have anymore.
    fn learn_aliases(&mut self, tbs: &Tbs) {
        let peer = tbs.address();
        self.aliases
            .retain(|&alias, &mut p| p != peer || tbs.has_address(alias));
        let aliases = &self.aliases;
        self.unconfirmed.retain(|alias| aliases.contains_key(alias));
        for addr in tbs.ips() {
            self.add_alias(to_mapped(addr), peer);
        }
    }

    /// Whether `peer` (an overlay address) is one of our lighthouses, which
    /// the configuration may name by any of their addresses.
    fn is_lighthouse(&self, peer: Ipv6Addr) -> bool {
        self.lighthouse
            .lighthouses
            .iter()
            .any(|&l| self.resolve_confirmed(l) == peer)
    }

    /// The same for our relays.
    fn is_relay(&self, peer: Ipv6Addr) -> bool {
        self.relay
            .relays
            .iter()
            .any(|&r| self.resolve_confirmed(r) == peer)
    }

    /// Our relays by their overlay addresses, as far as we know them.
    fn our_relays(&self) -> Vec<Ipv6Addr> {
        self.relay
            .relays
            .iter()
            .map(|&r| self.resolve_confirmed(r))
            .collect()
    }

    /// Move the packets waiting for `from` to `to`, one of the peer's
    /// other addresses to its overlay address.
    fn move_pending(&mut self, from: Ipv6Addr, to: Ipv6Addr) {
        for buf in self.shared.pending.take(&from) {
            self.shared.pending.enqueue(to, &buf);
        }
    }

    /// Unix seconds at `now`.
    fn unix(&self, now: Instant) -> u64 {
        match self.clock {
            Clock::System => unix_now(),
            Clock::Derived(base, unix) => unix + now.saturating_duration_since(base).as_secs(),
        }
    }

    /// The data plane's coarse timestamp at `now`.
    fn tick(&self, now: Instant) -> u64 {
        ticks(now.saturating_duration_since(self.shared.epoch))
    }

    /// Handle events, handshake packets, ICMP errors, reloads and timers
    /// until a channel is closed. Events (control messages, limited per
    /// tunnel, and our own requests) come first. Handshake packets and ICMP
    /// errors, which anyone can send, have channels of their own: a flood
    /// of them only delays others of their kind. Each round handles at most
    /// a channel's worth of events and a batch of each of the others, so
    /// none can starve the rest.
    pub fn run(
        mut self,
        events: Receiver<ControlEvent>,
        handshakes: Receiver<ControlEvent>,
        errors: Receiver<ControlEvent>,
        commands: Receiver<Command>,
        mut dns_replies: Receiver<DnsReply>,
    ) {
        loop {
            self.round(&events, &handshakes, &errors);
            let timeout = self
                .next_deadline()
                .saturating_duration_since(Instant::now());
            crossbeam_channel::select! {
                recv(events) -> event => match event {
                    Ok(event) => self.handle_event(event, Instant::now()),
                    Err(_) => return,
                },
                recv(handshakes) -> event => match event {
                    Ok(event) => self.handle_event(event, Instant::now()),
                    Err(_) => return,
                },
                recv(errors) -> event => match event {
                    Ok(event) => self.handle_event(event, Instant::now()),
                    Err(_) => return,
                },
                recv(commands) -> command => match command {
                    Ok(Command::Reload(reload)) => self.reload(*reload, Instant::now()),
                    Ok(Command::NetworkChanged { dns_servers }) => {
                        let now = Instant::now();
                        self.names.set_servers(dns_servers, now);
                        self.network_changed(now);
                    }
                    Ok(Command::Local { local, moved }) => {
                        self.set_local(local, moved, Instant::now());
                    }
                    Ok(Command::Shutdown) => {
                        self.shutdown(Instant::now());
                        return;
                    }
                    Ok(Command::Reloaded(result)) => {
                        let now = Instant::now();
                        match result {
                            Ok(()) => {
                                self.reloaded = Some(now);
                                self.reload_failed = None;
                            }
                            Err(e) => self.reload_failed = Some((now, e)),
                        }
                    }
                    Ok(Command::Status(answer)) => {
                        let _ = answer.try_send(self.status(Instant::now()));
                    }
                    Ok(Command::Conntrack(peer, answer)) => {
                        let _ = answer.try_send(self.conntrack_status(peer, Instant::now()));
                    }
                    Ok(Command::Hostmap(answer)) => {
                        let _ = answer.try_send(self.hostmap(Instant::now()));
                    }
                    Ok(Command::Relay(answer)) => {
                        let _ = answer.try_send(self.relay_status(Instant::now()));
                    }
                    // every handle to the node is gone
                    Err(_) => return,
                },
                recv(dns_replies) -> reply => match reply {
                    Ok(reply) => {
                        let now = Instant::now();
                        let changed = self.names.reply(reply, now);
                        self.addresses_changed(changed, now);
                    }
                    Err(_) => {
                        // no DNS client
                        self.names.lost();
                        dns_replies = crossbeam_channel::never();
                    }
                },
                default(timeout) => {}
            }
            self.handle_timeouts(Instant::now());
        }
    }

    /// Handle what's waiting, in priority order (see `run`), then timers.
    fn round(
        &mut self,
        events: &Receiver<ControlEvent>,
        handshakes: &Receiver<ControlEvent>,
        errors: &Receiver<ControlEvent>,
    ) {
        for event in events.try_iter().take(EVENTS_PER_ROUND) {
            self.handle_event(event, Instant::now());
        }
        for event in handshakes.try_iter().take(HANDSHAKES_PER_ROUND) {
            self.handle_event(event, Instant::now());
        }
        for event in errors.try_iter().take(ERRORS_PER_ROUND) {
            self.handle_event(event, Instant::now());
        }
        self.handle_timeouts(Instant::now());
    }

    /// The enrollment from now on: routes and DNS zones the network offers,
    /// and what its segments carry, that wait for the user's decision, and weren't
    /// waiting before, are logged once.
    fn set_enrollment(&mut self, enrollment: Option<EnrollmentStatus>) {
        use crate::controlplane::status::RouteState;
        let routes = |e: &Option<EnrollmentStatus>| -> Vec<String> {
            let routes = e.iter().flat_map(|e| &e.routes);
            routes
                .filter(|r| r.state == RouteState::Undecided)
                .map(|r| r.prefix.clone())
                .collect()
        };
        let segments = |e: &Option<EnrollmentStatus>| -> Vec<String> {
            let segments = e.iter().flat_map(|e| &e.segments);
            segments
                .filter(|s| s.state == RouteState::Undecided)
                .map(|s| format!("{}={}", s.segment, s.destination))
                .collect()
        };
        let zones = |e: &Option<EnrollmentStatus>| -> Vec<String> {
            let zones = e.iter().flat_map(|e| &e.zones);
            zones
                .filter(|z| z.state == RouteState::Undecided)
                .map(|z| z.zone.clone())
                .collect()
        };
        let how = match cfg!(any(target_os = "android", target_os = "ios")) {
            true => "in the app",
            false => "weft accept (or weft reject)",
        };
        let new = |mut now: Vec<String>, before: Vec<String>| {
            now.retain(|p| !before.contains(p));
            now
        };
        let waiting = new(segments(&enrollment), segments(&self.enrollment));
        if !waiting.is_empty() {
            log::info!(
                segments = waiting.join(",").as_str();
                "the network's segments carry multicast or broadcast this device doesn't take \
                 part in until it's accepted: {how}"
            );
        }
        let waiting = new(zones(&enrollment), zones(&self.enrollment));
        if !waiting.is_empty() {
            log::info!(
                zones = waiting.join(",").as_str();
                "the network has DNS servers for zones this device doesn't use until they're \
                 accepted: {how}"
            );
        }
        let new = new(routes(&enrollment), routes(&self.enrollment));
        if !new.is_empty() {
            log::info!(
                routes = new.join(",").as_str();
                "the network offers routes this device doesn't use until they're accepted: {how}"
            );
        }
        self.enrollment = enrollment;
    }

    /// Apply a new configuration. Settings that need a restart (the
    /// largest ciphertext, from the MTU) are ignored.
    pub fn reload(&mut self, reload: Reload, now: Instant) {
        let Reload { identity, settings } = reload;
        let Settings {
            hosts,
            websocket,
            lighthouse,
            relay,
            rules,
            timers,
            max_ciphertext_len,
            routes,
            segments,
            dns_zone,
            enrollment,
        } = settings;
        self.set_enrollment(enrollment);
        let certificate_changed =
            identity.certificate.as_bytes() != self.identity.certificate.as_bytes();
        // a new MTU: new tunnels, and path MTU discovery, take it from here
        let mtu_changed = max_ciphertext_len != self.max_ciphertext_len;
        self.max_ciphertext_len = max_ciphertext_len;
        if certificate_changed {
            self.certificate_generation += 1;
        }
        let lighthouses_changed = lighthouse.lighthouses != self.lighthouse.lighthouses
            || lighthouse.am_lighthouse != self.lighthouse.am_lighthouse
            || lighthouse.advertise != self.lighthouse.advertise
            || lighthouse.report_interval != self.lighthouse.report_interval;
        self.identity = identity;
        self.hosts = hosts.addrs;
        self.names.set(hosts.names, now);
        // connections that are open stay, until unused
        self.names
            .set_others(websocket_names(&hosts.websockets, &websocket), now);
        self.websockets = hosts.websockets;
        self.websocket = websocket;
        self.shared.addressing.set_routes(routes);
        self.configure_gateways();
        let served = rules.served();
        if **self.shared.addressing.served() != served {
            log::info!(networks:% = served; "serving other networks now");
            self.shared.addressing.set_served(served);
        }
        // counted from scratch: the rules may be others now
        let generation = self.rule_counters.generation.wrapping_add(1);
        self.rule_counters = Arc::new(RuleCounters::new(&rules, generation));
        self.rules_since = now;
        self.rules = rules;
        // existing tunnels keep their lifetime
        self.timers = timers;
        if lighthouses_changed {
            if !lighthouse.am_lighthouse {
                self.records.clear();
            }
            // report to the (new) lighthouses right away
            self.next_report = now;
        }
        self.lighthouse = lighthouse;
        if relay != self.relay {
            if !relay.am_relay {
                self.registrations.clear();
                self.shared.relay.targets.pin().clear();
            }
            // register with the (new) relays right away
            self.next_registration = now;
        }
        self.relay = relay;
        self.not_relays.clear();
        self.update_accepted_relays();
        // also with a new certificate, which may list other segments
        self.configure_segments(segments);
        self.dns_zone = dns_zone;

        // handshakes that failed may work now (e.g. with new pins, CAs or
        // PSKs): don't wait for the retry time
        for p in self.peers.values_mut() {
            p.retry_at = None;
        }

        // check every peer again: its certificate may not be valid with
        // the new CAs anymore, and its rules may have changed
        let unix = self.unix(now);
        self.claims.recheck(&self.identity.anchors, unix);
        let peers: Vec<Ipv6Addr> = self.peers.keys().copied().collect();
        for peer in peers {
            let count = self.peers[&peer].tunnels.len();
            for index in (0..count).rev() {
                let info = &mut self.peers.get_mut(&peer).unwrap().tunnels[index];
                let certificate = &info.peer_certificate;
                // the same checks as at the handshake: also whether our
                // (new) certificate has one of its addresses now, or the
                // new CAs or pins make a newer certificate count
                let invalid = match certificate.verify(&self.identity.anchors, unix) {
                    Err(e) => Some(format!("peer certificate no longer valid ({e:?})")),
                    Ok(_) => trust_check(&self.claims, &self.identity, certificate)
                        .err()
                        .map(|e| format!("peer certificate no longer trusted ({e:?})")),
                }
                .or_else(|| unmet_policy(&self.identity, info).map(str::to_owned));
                if let Some(why) = invalid {
                    let id = info.tunnel.id();
                    self.send_close(id, now);
                    self.remove_tunnel(peer, index, &why);
                    continue;
                }
                info.valid_until = certificate.valid_until(&self.identity.anchors);
                let tbs = certificate.tbs();
                let addresses: Vec<IpAddr> = tbs.ips().collect();
                info.tunnel.set_rules(self.rules.counted_for(
                    &addresses,
                    &tbs.groups,
                    &self.shared.addressing.own,
                    &self.rule_counters,
                ));
                // and the networks we route through it may have changed
                let routed = self
                    .shared
                    .addressing
                    .routes()
                    .through(|via| tbs.has_address(via));
                info.tunnel.set_routed(&routed);
            }
        }

        // peers only learn our new certificate from a handshake; and a
        // tunnel's largest packet is fixed when it's set up (for AES-GCM,
        // so is the key's limit, which a larger one would exceed). Handshakes
        // running now bring up tunnels with the new MTU, and are rekeyed for
        // the new certificate once they're up (see `install`).
        if certificate_changed || mtu_changed {
            let peers: Vec<Ipv6Addr> = self.peers.keys().copied().collect();
            for peer in peers {
                self.rekey_now(peer, now);
            }
        }
        match (certificate_changed, mtu_changed) {
            (true, _) => {
                log::info!("configuration reloaded, rekeying all tunnels for the new certificate")
            }
            (false, true) => {
                log::info!("configuration reloaded, rekeying all tunnels for the new MTU")
            }
            (false, false) => log::info!("configuration reloaded"),
        }
    }

    pub fn next_deadline(&self) -> Instant {
        self.sessions
            .values()
            .filter_map(|s| s.transport.next_deadline())
            .chain(
                self.sessions
                    .values()
                    .filter_map(|s| s.finished_at.map(|t| t + self.timers.linger)),
            )
            .chain(self.lookups.values().map(|l| l.next_query.min(l.deadline)))
            .chain(self.reports_to_lighthouses().then_some(self.next_report))
            .chain(self.punches.iter().map(|p| p.next))
            .chain(self.peers.values().filter_map(|p| {
                let probing = p.probing.as_ref()?;
                let probe = (probing.left > 0).then_some(probing.next_probe);
                Some(probe.map_or(probing.next_round, |t| t.min(probing.next_round)))
            }))
            .chain(self.peers.values().filter_map(|p| {
                // only the current path is probed (the last one used)
                p.pmtu.paths.last().and_then(|path| path.mtu.deadline())
            }))
            .chain(self.sessions.keys().filter_map(|id| self.websocket_due(id)))
            .chain((!self.relay.relays.is_empty()).then_some(self.next_registration))
            .chain(self.names.next_deadline())
            // in the past: right away
            .chain(self.gateways.due.then_some(self.started))
            .fold(self.next_scan.min(self.next_expiry), Instant::min)
    }

    /// Whether we ask lighthouses where peers are.
    fn uses_lighthouses(&self) -> bool {
        !self.lighthouse.am_lighthouse && !self.lighthouse.lighthouses.is_empty()
    }

    /// Whether we also report to them (and keep tunnels to them for that).
    fn reports_to_lighthouses(&self) -> bool {
        self.uses_lighthouses() && self.lighthouse.report_interval.is_some()
    }

    pub fn handle_event(&mut self, event: ControlEvent, now: Instant) {
        match event {
            ControlEvent::Handshake { src, packet } => {
                self.handle_handshake_packet(src, &packet, now)
            }
            ControlEvent::NeedTunnel { overlay } => {
                self.gateways.wanted(overlay, now);
                self.need_tunnel(overlay, now)
            }
            ControlEvent::StreamClosed { id } => self.stream_closed(id, now),
            ControlEvent::Message { tunnel, message } => {
                self.handle_message_event(TunnelId::from_raw(tunnel), &message, now)
            }
            ControlEvent::TooBig {
                dst,
                mtu,
                quote,
                local,
            } => self.too_big(dst, mtu, &quote, local, now),
            ControlEvent::Probe { tunnel, src, seq } => {
                self.answer_probe(TunnelId::from_raw(tunnel), src, seq, now)
            }
        }
    }

    // --- handshakes ---------------------------------------------------

    /// Send a handshake packet, directly or through a relay.
    fn send_packet(&self, packet: &[u8], endpoint: Endpoint, now: Instant) {
        match endpoint {
            Endpoint::Udp(dst) => self.io.send_udp(packet, dst),
            Endpoint::Stream(id) => {
                // a send group of one datagram, like the send path's
                let Some(mut output) = Output::new(self.shared.output_pool) else {
                    return;
                };
                let Some(record) = output.push(SEND_HEADER_LEN + packet.len()) else {
                    return;
                };
                let (header, datagram) = record.split_at_mut(SEND_HEADER_LEN);
                write_send_header(header, Direct::Stream(id), packet.len());
                datagram.copy_from_slice(packet);
                self.io.send_data(output);
            }
            Endpoint::Relay { relay, peer } => {
                let tick = self.tick(now);
                let sent = self.shared.table.with_overlay(&relay, |tunnel| {
                    let dst = tunnel.endpoint().direct()?;
                    let mut output = Output::new(self.shared.output_pool)?;
                    push_wrapped(&mut output, tunnel, dst, FORWARD, peer, packet, tick)
                        .then_some(output)
                });
                if let Some(Some(output)) = sent {
                    self.io.send_data(output);
                }
            }
        }
    }

    fn flush(&mut self, id: &HandshakeId, now: Instant) {
        let Some(session) = self.sessions.get_mut(id) else {
            return;
        };
        let mut packets = Vec::new();
        while let Some(packet) = session.transport.poll_transmit() {
            packets.push(packet);
        }
        for (endpoint, packet) in packets {
            self.send_packet(&packet, endpoint, now);
        }
    }

    fn handle_handshake_packet(&mut self, src: Endpoint, bytes: &[u8], now: Instant) {
        let Some(packet) = Packet::parse(bytes) else {
            return;
        };
        let id = packet.header.handshake_id;
        match self.sessions.get(&id) {
            None => {
                if !self.accept_new(src, &packet, now) {
                    return;
                }
            }
            // it only keeps its place
            Some(session) if session.spent => return,
            Some(session) if !session.transport.has_endpoint(&src) => {
                if !self.join(src, &packet, now) {
                    return;
                }
            }
            Some(_) => {}
        }
        let session = self.sessions.get_mut(&id).unwrap();
        if let Body::Reject { reason } = packet.body {
            if let Role::Initiating { isolated, .. } = session.role
                && session.tunnel_id.is_some()
                && packet.header.token == NO_TOKEN
            {
                crate::limited!(
                    failure_level(isolated),
                    addr:% = src,
                    reason = reject_reason_text(reason);
                    "handshake rejected"
                );
                if !session.transport.is_locked() && session.transport.endpoints().count() > 1 {
                    // just a wrong candidate: go on with the others
                    session.transport.remove_endpoint(&src);
                    if let Role::Initiating { candidates, .. } = &mut session.role {
                        candidates.retain(|c| !c.same_path(&src));
                    }
                } else {
                    self.count_failure(&id, format!("rejected: {}", reject_reason_text(reason)));
                    self.fail(&id, Some(src), now);
                }
            }
            return;
        }
        let received = session.transport.handle_packet(src, bytes, now);
        // handle a completed message before sending anything: the
        // acknowledgement of message 3 must only go out once the tunnel is
        // installed, since the initiator starts sending when it arrives
        if let Some(received) = received {
            self.handle_message(&id, received.message, &received.data, now);
        }
        self.flush(&id, now);
    }

    /// A fragment of message 1 arrives on a new path for a handshake we're
    /// responding to (see "Endpoints" in docs/wire-format.md). Returns
    /// `true` if the path was added.
    fn join(&mut self, src: Endpoint, packet: &Packet, now: Instant) -> bool {
        let id = packet.header.handshake_id;
        if packet.header.message != 1 || !matches!(packet.body, Body::Fragment { .. }) {
            return false;
        }
        let Some(token) = self.check_token(src, &packet.header, now) else {
            return false;
        };
        let session = self.sessions.get_mut(&id).unwrap();
        if !matches!(session.role, Role::Responding) {
            return false;
        }
        let responder = session.tunnel_id.and_then(|t| self.responders.get(&t));
        // once message 2 is made, the initiator is known: a relay must name
        // it as the sender, as on the first path
        if let Some(responder) = responder
            && !relay_allows(&src, responder.peer().tbs().address())
        {
            self.send_reject(id, REJECT_CERTIFICATE, src, now);
            return false;
        }
        session.transport.add_endpoint(src, token)
    }

    /// The token for a fragment of message 1 from `src`: the one it
    /// carries if that is valid, or a new one if it carries none. A wrong
    /// token (e.g. an expired one) is answered with a new one in a `COOKIE`
    /// packet, and gets `None`.
    fn check_token(&mut self, src: Endpoint, header: &Header, now: Instant) -> Option<[u8; 16]> {
        let id = header.handshake_id;
        if header.token == NO_TOKEN {
            return Some(self.tokens.make(now, &src, &id));
        }
        if self.tokens.check(now, &src, &id, &header.token) {
            return Some(header.token);
        }
        self.send_cookie(id, src, now);
        None
    }

    /// Answer with a `COOKIE` packet: the token for `src`, without keeping
    /// any state.
    fn send_cookie(&mut self, id: HandshakeId, src: Endpoint, now: Instant) {
        self.handshake_counters.cookies_sent += 1;
        let reply = Packet {
            header: Header {
                message: 1,
                handshake_id: id,
                token: self.tokens.make(now, &src, &id),
            },
            body: Body::Cookie,
        };
        self.send_packet(&reply.to_vec(), src, now);
    }

    /// Decide whether an unknown handshake ID starts a new responder
    /// handshake. Returns `true` if a session was created.
    fn accept_new(&mut self, src: Endpoint, packet: &Packet, now: Instant) -> bool {
        if !matches!(packet.body, Body::Fragment { .. }) || packet.header.message != 1 {
            return false;
        }
        let Body::Fragment { payload, .. } = packet.body else {
            return false;
        };
        let id = packet.header.handshake_id;
        let source = src.remote().map(source_of);
        let (mut responding, mut via_relay, mut from_sender, mut from_source) = (0, 0, 0, 0);
        let (mut through_streams, mut from_stream) = (0, 0);
        for session in self.sessions.values() {
            if !matches!(session.role, Role::Responding) || session.finished_at.is_some() {
                continue;
            }
            responding += 1;
            // a handshake counts for the path that started it; one without
            // paths lost its WebSocket connection (see `stream_closed`)
            let Some(first) = session.transport.endpoints().next() else {
                through_streams += 1;
                continue;
            };
            if let (Endpoint::Relay { relay, .. }, Endpoint::Relay { relay: r, .. }) = (src, first)
                && r == relay
            {
                via_relay += 1;
                from_sender += usize::from(first == src);
            }
            if source.is_some() && first.remote().map(source_of) == source {
                from_source += 1;
            }
            if let Endpoint::Stream(_) = first {
                through_streams += 1;
                from_stream += usize::from(first == src);
            }
        }
        // hard limits, whoever sends: beyond these, new handshakes are
        // dropped until others complete or give up
        if responding >= MAX_INCOMPLETE_RESPONDERS || !self.budget.fits(payload.len()) {
            return false;
        }
        // through a relay, the initiator's address is authenticated by the
        // relay's tunnel, so cookies prove nothing there. But we know the
        // sender (relays only deliver for senders they have tunnels with),
        // so each one only gets a few handshakes at a time, and each relay
        // a few more in total (it can make up senders). Others are dropped;
        // the initiator's retransmissions get in once a slot is free.
        if via_relay >= MAX_RESPONDERS_PER_RELAY || from_sender >= MAX_RESPONDERS_PER_RELAYED_SENDER
        {
            return false;
        }
        // through a WebSocket connection, a token only proves that the
        // sender holds the connection, which it opened itself: each one
        // only gets a few handshakes at a time, and all of them together a
        // part of the total
        if matches!(src, Endpoint::Stream(_))
            && (from_stream >= MAX_RESPONDERS_PER_STREAM
                || through_streams >= MAX_RESPONDERS_THROUGH_STREAMS)
        {
            return false;
        }
        // under load, only a valid token (proving the source address)
        // starts a handshake; tokens prove nothing through relays, see above.
        // A wrong token, e.g. an expired one, gets a new one either way.
        let under_load = responding >= self.timers.max_responders;
        let token = packet.header.token;
        let valid = token != NO_TOKEN && self.tokens.check(now, &src, &id, &token);
        if !valid && (token != NO_TOKEN || (under_load && src.remote().is_some())) {
            self.send_cookie(id, src, now);
            return false;
        }
        // under load, the token proved the source address, so each source
        // only gets a few handshakes at a time (only under load: many
        // nodes behind one NAT may connect at once)
        if source.is_some() && under_load && from_source >= MAX_RESPONDERS_PER_SOURCE {
            return false;
        }
        let token = if valid {
            token
        } else {
            self.tokens.make(now, &src, &id)
        };
        let mut transport = HandshakeTransport::responder(
            id,
            self.transport_config.clone(),
            self.budget.clone(),
            now,
        );
        transport.add_endpoint(src, token);
        self.sessions.insert(
            id,
            Session {
                transport,
                role: Role::Responding,
                tunnel_id: None,
                message_1: None,
                finished_at: None,
                // set with message 1
                generation: self.certificate_generation,
                websocket_added: false,
                charge: None,
                spent: false,
            },
        );
        true
    }

    /// A responder's handshake failed before it gave up, after it cost us
    /// something: message 1 failed once we had started to verify its
    /// certificate's signature, or message 3 didn't verify (after our
    /// signature). Its state goes, but the session keeps its place (and
    /// its paths, by which the limits count it) until it would have given
    /// up, and takes no more packets. If it went at once, whoever sent it
    /// could have the next one right away, and the limits on incomplete
    /// handshakes wouldn't bound the certificates we verify and the
    /// signatures we make for anyone who asks (see "Responder Limits" in
    /// docs/wire-format.md).
    fn spend(&mut self, id: &HandshakeId, now: Instant) {
        let Some(session) = self.sessions.get_mut(id) else {
            return;
        };
        // a new transport, as old as this one: without the messages, and
        // with nothing left to send
        let mut transport = HandshakeTransport::responder(
            *id,
            self.transport_config.clone(),
            self.budget.clone(),
            session.transport.started(),
        );
        for endpoint in session.transport.endpoints() {
            transport.add_endpoint(endpoint, self.tokens.make(now, &endpoint, id));
        }
        session.transport = transport;
        session.spent = true;
        session.message_1 = None;
        session.charge = None;
        if let Some(tunnel_id) = session.tunnel_id.take() {
            self.session_ended(tunnel_id);
        }
    }

    fn send_reject(&self, id: HandshakeId, reason: u8, endpoint: Endpoint, now: Instant) {
        let packet = Packet {
            header: Header {
                message: 1,
                handshake_id: id,
                token: NO_TOKEN,
            },
            body: Body::Reject { reason },
        };
        self.send_packet(&packet.to_vec(), endpoint, now);
    }

    fn handle_message(&mut self, id: &HandshakeId, message: u8, data: &[u8], now: Instant) {
        let Some(session) = self.sessions.get(id) else {
            return;
        };
        // the path the handshake is locked to (initiator: the first that
        // answered; responder: the first to prove its address after
        // message 2), or the first one
        let Some(endpoint) = session
            .transport
            .endpoint()
            .or_else(|| session.transport.endpoints().next())
        else {
            return;
        };
        match (&session.role, message) {
            (Role::Responding, 1) => self.handle_message_1(id, endpoint, data, now),
            (&Role::Initiating { peer, isolated, .. }, 2) => {
                self.handle_message_2(id, peer, isolated, endpoint, data, now)
            }
            (Role::Responding, 3) => self.handle_message_3(id, endpoint, data, now),
            _ => {}
        }
    }

    fn handle_message_1(
        &mut self,
        id: &HandshakeId,
        endpoint: Endpoint,
        data: &[u8],
        now: Instant,
    ) {
        let unix = self.unix(now);
        let hash = sha256(data);
        let twin = self
            .sessions
            .iter()
            .find(|&(other, s)| other != id && s.message_1 == Some(hash))
            .map(|(_, s)| (s.tunnel_id, s.generation));
        let session = self.sessions.get_mut(id).expect("checked");
        let endpoints: Vec<Endpoint> = session.transport.endpoints().collect();
        let allocator = &mut self.allocator;
        // room for what we'll keep (about: a KEM's ciphertext is no larger
        // than message 1, more or less), before the expensive part (the
        // signature): `allocate` comes right before that
        let budget = &self.budget;
        let expected = data.len()
            + 2 * (self.identity.certificate.as_bytes().len()
                + self.identity.key.public_key().signature_len()
                + data.len());
        let mut full = false;
        let (claims, identity) = (&self.claims, &self.identity);
        let mut allocated = None;
        // whether we got as far as checking the certificate's signature:
        // what is refused before that costs nothing, and leaves nothing
        // (see `spend`)
        let mut costly = false;
        // through a relay, the initiator must be the sender the relay
        // names: answers go back to that name. Paths that don't fit are
        // dropped below.
        let fits = |address| endpoints.iter().any(|e| relay_allows(e, address));
        let (result, generation) = match twin {
            // the same handshake, through another of the initiator's
            // transports: the same answer
            Some((Some(tunnel_id), generation)) => {
                let state = &self.responders[&tunnel_id];
                let address = state.peer().tbs().address();
                let answer = (tunnel_id, address, state.message_2().to_vec());
                let result = match fits(address) {
                    true => Ok(answer),
                    false => Err(HandshakeError::PeerNotAllowed),
                };
                (result, generation)
            }
            // and that one completed already
            Some((None, _)) => {
                self.sessions.remove(id);
                return;
            }
            // without room for what we'd keep, nothing is spent on it: the
            // initiator's retransmission gets in once there is room
            None if !budget.fits(expected) => {
                self.handshake_counters.refuse("responder memory full");
                self.sessions.remove(id);
                return;
            }
            None => {
                let result = respond(
                    identity,
                    data,
                    unix,
                    |cert| {
                        costly = fits(cert.tbs().address())
                            && trust_check(claims, identity, cert).is_ok();
                        costly
                    },
                    || {
                        // given back at once: nothing else takes it until
                        // we know how much it is
                        full = budget.try_charge(expected).is_none();
                        if full {
                            return None;
                        }
                        let id = allocator.allocate()?;
                        allocated = Some(id);
                        Some(id.raw())
                    },
                );
                let result = result.map(|(state, message_2)| {
                    let tunnel_id = allocated.expect("allocated with success");
                    let address = state.peer().tbs().address();
                    self.responders.insert(tunnel_id, state);
                    (tunnel_id, address, message_2)
                });
                (result, self.certificate_generation)
            }
        };
        let (tunnel_id, address, message_2) = match result {
            Ok(answer) => answer,
            // the room went in the meantime (to data that arrived early
            // for another handshake), after the certificate was verified
            Err(_) if full => {
                self.handshake_counters.refuse("responder memory full");
                self.spend(id, now);
                return;
            }
            Err(e) => {
                // anyone can send message 1
                crate::limited!(
                    log::Level::Debug,
                    addr:% = endpoint,
                    error:? = e;
                    "handshake from an unknown peer failed"
                );
                self.handshake_counters.refuse(format!("{e:?}"));
                if let Some(reason) = e.reject_reason() {
                    for endpoint in endpoints {
                        self.send_reject(*id, reason, endpoint, now);
                    }
                }
                match costly {
                    true => self.spend(id, now),
                    false => drop(self.sessions.remove(id)),
                }
                return;
            }
        };
        // what the responder keeps until message 3: its copy of message 1,
        // and message 2 twice (its own and the transport's). Without room,
        // no message 2: dropped like a message 1 beyond the limits (the
        // initiator tries again)
        let Some(charge) = self.budget.try_charge(data.len() + 2 * message_2.len()) else {
            self.handshake_counters.refuse("responder memory full");
            // a twin cost nothing, and its retransmission may get in
            // later; the other cost a signature
            match twin {
                Some(_) => drop(self.sessions.remove(id)),
                None => self.spend(id, now),
            }
            self.session_ended(tunnel_id);
            return;
        };
        session.charge = Some(charge);
        let wrong: Vec<Endpoint> = endpoints
            .into_iter()
            .filter(|e| !relay_allows(e, address))
            .collect();
        for e in &wrong {
            session.transport.remove_endpoint(e);
        }
        session.message_1 = Some(hash);
        session.tunnel_id = Some(tunnel_id);
        session.generation = generation;
        if twin.is_none() {
            let budget = Some(self.budget.clone());
            self.shared.table.reserve_early(tunnel_id, budget);
        }
        session.transport.send(message_2, now);
        for e in wrong {
            self.send_reject(*id, REJECT_CERTIFICATE, e, now);
        }
        self.flush(id, now);
    }

    fn handle_message_2(
        &mut self,
        id: &HandshakeId,
        peer: Ipv6Addr,
        isolated: bool,
        endpoint: Endpoint,
        data: &[u8],
        now: Instant,
    ) {
        let unix = self.unix(now);
        let Some(tunnel_id) = self.sessions.get(id).and_then(|s| s.tunnel_id) else {
            return;
        };
        let Some(state) = self.initiators.get(&tunnel_id) else {
            return;
        };
        // a message 2 that fails only ends its own session: it may be a
        // stranger's
        let checked = state
            .check_message_2(&self.identity, data, unix)
            .and_then(|checked| {
                trust_check(&self.claims, &self.identity, &checked.peer)?;
                Ok(checked)
            });
        // from here on, it's the peer's, and the handshake ends with it:
        // the ephemeral key is only used once
        let result = checked.and_then(|checked| {
            let others = self.end_others(tunnel_id, id);
            let state = self.initiators.remove(&tunnel_id).expect("checked");
            let result = state.accept(checked);
            if result.is_err()
                && let Some(session) = self.sessions.get_mut(id)
                && let Role::Initiating { candidates, .. } = &mut session.role
            {
                // for the next attempt
                candidates.extend(others);
            }
            result
        });
        match result {
            Ok((message_3, established)) => {
                let session = self.sessions.get_mut(id).expect("checked");
                session.transport.send(message_3, now);
                session.tunnel_id = None;
                self.flush(id, now);
                self.install(established, tunnel_id, endpoint, *id, true, now);
            }
            Err(e) => {
                crate::limited!(
                    failure_level(isolated),
                    peer:% = peer.to_canonical(),
                    addr:% = endpoint,
                    error:? = e;
                    "handshake failed"
                );
                self.count_failure(id, format!("{e:?}"));
                self.fail(id, Some(endpoint), now);
            }
        }
    }

    fn handle_message_3(
        &mut self,
        id: &HandshakeId,
        endpoint: Endpoint,
        data: &[u8],
        now: Instant,
    ) {
        let unix = self.unix(now);
        let Some(tunnel_id) = self.sessions.get(id).and_then(|s| s.tunnel_id) else {
            return;
        };
        let Some(state) = self.responders.get(&tunnel_id) else {
            return;
        };
        // the configuration may have changed since message 1 (see
        // `reload`), e.g. the peer's certificate may be blocked now
        let result = state.check_message_3(data).and_then(|()| {
            state
                .peer()
                .verify(&self.identity.anchors, unix)
                .map_err(HandshakeError::Certificate)?;
            trust_check(&self.claims, &self.identity, state.peer())
        });
        match result {
            Ok(()) => {
                self.end_others(tunnel_id, id);
                let state = self.responders.remove(&tunnel_id).expect("checked");
                let session = self.sessions.get_mut(id).expect("checked");
                // its copies go with the state (message 3 acknowledges
                // message 2, which the transport needn't send again)
                session.charge = None;
                session.tunnel_id = None;
                session.finished_at = Some(now);
                self.flush(id, now);
                self.install(state.accept(), tunnel_id, endpoint, *id, false, now);
                self.deliver_early(tunnel_id, now);
            }
            Err(e) => {
                crate::limited!(
                    log::Level::Debug,
                    addr:% = endpoint,
                    error:? = e;
                    "handshake from an unknown peer failed"
                );
                self.handshake_counters.refuse(format!("{e:?}"));
                self.spend(id, now);
            }
        }
    }

    /// One of the handshake `tunnel_id`'s sessions was removed: with the
    /// last one, its state goes, and the tunnel ID is free again.
    fn session_ended(&mut self, tunnel_id: TunnelId) {
        if self
            .sessions
            .values()
            .any(|s| s.tunnel_id == Some(tunnel_id))
        {
            return;
        }
        self.initiators.remove(&tunnel_id);
        self.responders.remove(&tunnel_id);
        // a responder that never got message 3: nothing will arrive for
        // this ID anymore
        drop(self.shared.table.take_early(tunnel_id));
        self.allocator.release(tunnel_id);
    }

    /// The handshake `tunnel_id` completed with session `winner`: remove
    /// its others. Returns an initiator's candidates from them.
    fn end_others(&mut self, tunnel_id: TunnelId, winner: &HandshakeId) -> Vec<Endpoint> {
        let others: Vec<HandshakeId> = self
            .sessions
            .iter()
            .filter(|&(id, s)| s.tunnel_id == Some(tunnel_id) && id != winner)
            .map(|(&id, _)| id)
            .collect();
        let mut endpoints = Vec::new();
        for id in others {
            if let Some(session) = self.sessions.remove(&id)
                && let Role::Initiating {
                    peer, candidates, ..
                } = session.role
            {
                endpoints.extend(candidates);
                if let Some(p) = self.peers.get_mut(&peer) {
                    p.initiating.retain(|h| *h != id);
                }
            }
        }
        endpoints
    }

    /// There's a tunnel to `peer` now: end our sessions with private
    /// addresses that are left from other handshakes with it. Probes look
    /// for a local path from now on.
    fn end_isolated(&mut self, peer: Ipv6Addr) {
        let left: Vec<(HandshakeId, Ipv6Addr, TunnelId)> = self
            .sessions
            .iter()
            .filter_map(|(&id, s)| match s.role {
                Role::Initiating {
                    peer: p,
                    isolated: true,
                    ..
                } if self.resolve(p) == peer => Some((id, p, s.tunnel_id?)),
                _ => None,
            })
            .collect();
        for (id, name, tunnel_id) in left {
            self.sessions.remove(&id);
            if let Some(p) = self.peers.get_mut(&name) {
                p.initiating.retain(|h| *h != id);
            }
            self.session_ended(tunnel_id);
        }
    }

    /// Count our handshake's failure, unless it only failed at a private
    /// address and goes on elsewhere.
    fn count_failure(&mut self, id: &HandshakeId, reason: impl Into<String>) {
        let goes_on = self.sessions.get(id).is_some_and(|session| {
            matches!(session.role, Role::Initiating { isolated: true, .. })
                && self
                    .sessions
                    .iter()
                    .any(|(other, s)| other != id && s.tunnel_id == session.tunnel_id)
        });
        if !goes_on {
            self.handshake_counters.fail(reason);
        }
    }

    /// A handshake's transport completed (for the initiator: the responder
    /// acknowledged message 3).
    fn finish(&mut self, id: &HandshakeId) {
        let Some(session) = self.sessions.remove(id) else {
            return;
        };
        if let Role::Initiating { peer, .. } = session.role {
            if let Some(p) = self.peers.get_mut(&peer) {
                p.initiating.retain(|h| h != id);
            }
            // started for another of the peer's addresses: what we knew
            // under it belongs to the peer now
            let overlay = self.resolve(peer);
            if overlay != peer
                && let Some(alias) = self.peers.remove_entry(&peer).map(|(_, p)| p)
            {
                if alias.initiating.is_empty() && alias.tunnels.is_empty() {
                    let p = self.peers.entry(overlay).or_default();
                    if p.addrs.is_empty() {
                        p.addrs = alias.addrs;
                    }
                    if p.relays.is_empty() {
                        p.relays = alias.relays;
                    }
                } else {
                    self.peers.insert(peer, alias);
                }
            }
            self.confirm(overlay, *id);
        }
    }

    /// Abort a handshake. If an initiator's handshake failed because of a
    /// `bad` endpoint (a rejection, or an invalid message 2, e.g. from a
    /// different node behind a stale address), it starts over with the
    /// remaining candidates.
    fn fail(&mut self, id: &HandshakeId, bad: Option<Endpoint>, now: Instant) {
        // the initiator's tunnel is installed once it sent message 3; if
        // the acknowledgement never arrives, the tunnel's own lifecycle
        // takes care of a dead peer
        if self
            .sessions
            .get(id)
            .is_some_and(|s| matches!(s.role, Role::Initiating { .. }) && s.tunnel_id.is_none())
        {
            self.finish(id);
            return;
        }
        let Some(session) = self.sessions.remove(id) else {
            return;
        };
        if let Some(tunnel_id) = session.tunnel_id {
            self.session_ended(tunnel_id);
        }
        if let Role::Initiating {
            peer, candidates, ..
        } = session.role
        {
            let retry_at = session.transport.started() + self.transport_config.give_up;
            // whoever is at the other end (e.g. a reverse proxy) could have
            // us start over as fast as it answers
            if let Some(Endpoint::Stream(stream)) = bad
                && let Some(stream) = self.streams.get_mut(&stream)
            {
                stream.not_before = Some(now + self.transport_config.give_up);
            }
            if let Some(p) = self.peers.get_mut(&peer) {
                p.initiating.retain(|h| h != id);
                p.retry_at = Some(retry_at);
            }
            let remaining: Vec<Endpoint> = match bad {
                Some(bad) => candidates
                    .into_iter()
                    .filter(|c| !c.same_path(&bad))
                    .collect(),
                None => Vec::new(),
            };
            if !remaining.is_empty() {
                self.start_handshake(peer, remaining, now);
            } else if self
                .peers
                .get(&peer)
                .is_none_or(|p| p.tunnels.is_empty() && p.initiating.is_empty())
            {
                self.unreachable(peer, "handshake failed");
                // its host names may point somewhere else by now
                self.names.refresh(peer, now);
            }
        }
    }

    /// Whether a handshake we started with `peer` is still on its way to a
    /// tunnel. Once it installed its tunnel, it only retransmits message 3
    /// until the responder acknowledges it, and doesn't count: it won't
    /// create another tunnel, nor send packets that wait for one. Waiting
    /// for it would mean waiting for nothing, e.g. when its tunnel was
    /// removed before the acknowledgement arrived (the responder was killed
    /// right after message 3).
    fn connecting(&self, peer: Ipv6Addr) -> bool {
        self.peers.get(&peer).is_some_and(|p| {
            p.initiating
                .iter()
                .any(|id| self.sessions.get(id).is_some_and(|s| s.tunnel_id.is_some()))
        })
    }

    /// Peers with queued packets that nothing will send or drop: no tunnel
    /// is on its way to them (no handshake, no lookup). The data plane only
    /// asks for a tunnel with a peer's first queued packet (see
    /// `dataplane::pending`), so such a peer would stay unreachable for
    /// good: every later packet just joins the queue. The simulation checks
    /// that there are none whenever the control thread is idle.
    #[cfg(any(test, fuzzing))]
    pub(crate) fn orphaned_pending(&self) -> Vec<Ipv6Addr> {
        self.shared
            .pending
            .peers()
            .into_iter()
            .filter(|&addr| {
                let peer = self.resolve(addr);
                ![addr, peer]
                    .iter()
                    .any(|&p| self.connecting(p) || self.lookups.contains_key(&p))
            })
            .collect()
    }

    /// `peer`'s relays, as a lighthouse says, without us and itself: nothing
    /// gets to it that way.
    fn usable_relays(&self, peer: Ipv6Addr, relays: Vec<Ipv6Addr>) -> Vec<Ipv6Addr> {
        let us = self.shared.our_overlay;
        let relays = relays.into_iter().map(|r| self.resolve(r));
        relays.filter(|&r| r != us && r != peer).collect()
    }

    fn need_tunnel(&mut self, addr: Ipv6Addr, now: Instant) {
        self.need_tunnel_via(addr, true, now);
    }

    /// `need_tunnel`, but through the peer's relays only if `relayed`.
    /// Without, for a tunnel to a relay we want to send through: nothing
    /// relayed travels through a relayed tunnel (see `dataplane::rx`), so
    /// only a direct one is any use. That also bounds the recursion of
    /// `connect` on a lighthouse, which knows the relays of the relays, and
    /// elsewhere keeps the relays a lighthouse names for a relay from being
    /// followed, from relay to relay.
    fn need_tunnel_via(&mut self, addr: Ipv6Addr, relayed: bool, now: Instant) {
        if self.shared.table.with_overlay(&addr, |_| ()).is_some() {
            // the tunnel came up since the packets were queued
            self.flush_pending(addr, now);
            return;
        }
        let mut peer = self.resolve(addr);
        if peer != addr {
            if self.shared.table.with_overlay(&peer, |_| ()).is_some() {
                // a tunnel to the peer without this address: it's no
                // longer the peer's
                self.aliases.remove(&addr);
                self.unconfirmed.remove(&addr);
                peer = addr;
            } else {
                self.move_pending(addr, peer);
            }
        }
        if self.connecting(peer) {
            // its tunnel takes the queued packets
            return;
        }
        if self
            .peers
            .get(&peer)
            .and_then(|p| p.retry_at)
            .is_some_and(|t| now < t)
        {
            // its queued packets are dropped: nothing would ask again
            self.unreachable(peer, "handshake failed recently");
            return;
        }
        let mut addrs = self.host_addrs(peer);
        let mut relays = Vec::new();
        let mut same_place = false;
        if self.lighthouse.am_lighthouse {
            let known = self.locate(peer);
            same_place = self.same_place_as_us(&known);
            for addr in known {
                if !addrs.contains(&addr) {
                    addrs.push(addr);
                }
            }
            if relayed {
                relays = self.relays_of(peer);
            }
        }
        if !addrs.is_empty() || !relays.is_empty() {
            self.connect(peer, addrs, relays, same_place, now);
        } else if self.uses_lighthouses() && !self.is_lighthouse(peer) {
            if let Some(lookup) = self.lookups.get_mut(&peer) {
                lookup.relayed &= relayed;
            } else if self.lookups.len() >= MAX_LOOKUPS {
                self.unreachable(peer, "too many lookups in progress");
            } else {
                self.lookups.insert(
                    peer,
                    Lookup {
                        deadline: now + self.timers.lookup_timeout,
                        next_query: now,
                        relayed,
                        unknown_to: BTreeSet::new(),
                        waiting: false,
                    },
                );
                self.query(peer, now);
            }
        } else if self.names.unresolved(peer) {
            self.unreachable(peer, "host names not resolved yet");
        } else {
            self.unreachable(peer, "no known address");
        }
    }

    /// No tunnel to `peer` for now: drop the packets waiting for one. Said
    /// once at info, until a tunnel to it is up again: a peer that's down
    /// would otherwise fill the log with every packet sent to it.
    fn unreachable(&mut self, peer: Ipv6Addr, reason: &'static str) {
        drop(self.shared.pending.take(&peer));
        self.forget_unconfirmed_aliases(peer);
        self.gateway_gone(peer);
        if self.unreachable.len() >= MAX_UNREACHABLE {
            // only bounds memory: local programs can send to any address
            self.unreachable.clear();
        }
        if self.unreachable.insert(peer) {
            log::info!(peer:% = peer.to_canonical(), reason; "peer unreachable");
        } else {
            log::debug!(peer:% = peer.to_canonical(), reason; "peer still unreachable");
        }
    }

    /// `peer`'s addresses from `[hosts]`: IP addresses, then what its host
    /// names resolved to.
    /// `[hosts]` may name the peer by any of its addresses.
    fn host_addrs(&self, peer: Ipv6Addr) -> Vec<SocketAddr> {
        let names = std::iter::once(peer).chain(
            self.aliases
                .iter()
                .filter(|&(_, &p)| p == peer)
                .map(|(&alias, _)| alias),
        );
        let mut addrs = Vec::new();
        for name in names {
            let configured = self.hosts.get(&name).into_iter().flatten().copied();
            for addr in configured.chain(self.names.addrs(name)) {
                if !addrs.contains(&addr) {
                    addrs.push(addr);
                }
            }
        }
        addrs
    }

    /// A host name lookup finished, as if the DNS client had finished it.
    #[cfg(test)]
    pub fn handle_resolved(
        &mut self,
        resolved: crate::controlplane::hosts::Resolved,
        now: Instant,
    ) {
        let changed = self.names.resolved(resolved, now);
        self.addresses_changed(changed, now);
    }

    /// The host names of `peers` resolved to new addresses. Lighthouses and
    /// relays among them are connected to right away if there's no tunnel
    /// to them (we'd only try again at the next report or registration);
    /// other peers once there's traffic for them.
    fn addresses_changed(&mut self, peers: Vec<Ipv6Addr>, now: Instant) {
        for peer in peers {
            let wanted =
                self.lighthouse.lighthouses.contains(&peer) || self.relay.relays.contains(&peer);
            if wanted && self.shared.table.with_overlay(&peer, |_| ()).is_none() {
                self.need_tunnel(peer, now);
            }
        }
    }

    /// Start a handshake with `peer`, sent to all of its direct addresses
    /// and through all of its relays at once: whichever path answers first
    /// carries the tunnel (see "Connecting" in docs/wire-format.md). To
    /// private addresses only if they're from `[hosts]`, or the peer is
    /// likely in the `same_place` as we are (see `local`).
    fn connect(
        &mut self,
        peer: Ipv6Addr,
        mut addrs: Vec<SocketAddr>,
        relays: Vec<Ipv6Addr>,
        same_place: bool,
        now: Instant,
    ) {
        let configured = self.host_addrs(peer);
        addrs.retain(|a| configured.contains(a) || self.reachable(*a));
        // a path that keeps failing gets another chance if nothing else
        // worked
        let failed = self.peers.get(&peer).is_some_and(|p| p.retry_at.is_some());
        let candidates: Vec<SocketAddr> = addrs
            .iter()
            .copied()
            .filter(|&a| {
                !is_private(a.ip())
                    || configured.contains(&a)
                    || (same_place && (failed || !self.failed_paths.avoid(peer, a, now)))
            })
            .collect();
        let relays = self.usable_relays(peer, relays);
        let p = self.peers.entry(peer).or_default();
        p.addrs = addrs;
        p.relays = relays.clone();
        let endpoints: Vec<Endpoint> = candidates
            .into_iter()
            .map(Endpoint::from)
            .chain(relays.iter().map(|&relay| Endpoint::Relay { relay, peer }))
            .collect();
        if endpoints.is_empty() {
            // e.g. its only relay is the peer itself, or us
            self.nothing_on_the_way(peer, "no usable address");
            return;
        }
        self.start_handshake(peer, endpoints, now);
        // Until the tunnel to a relay is up, the handshake's
        // retransmissions through it go nowhere: connect to the relays,
        // directly (see `need_tunnel_via`). Only once the handshake is on
        // its way, so that anything the relay's need_tunnel leads back to
        // finds this peer connecting.
        if !self.connecting(peer) {
            return;
        }
        for relay in relays {
            if self.shared.table.with_overlay(&relay, |_| ()).is_none() {
                self.need_tunnel_via(relay, false, now);
            }
        }
    }

    /// A tunnel to `peer` was asked for, but none is on its way: drop the
    /// packets waiting for it, so that the next packet asks again (only a
    /// peer's first queued packet asks, see `dataplane::pending`).
    fn nothing_on_the_way(&mut self, peer: Ipv6Addr, reason: &'static str) {
        if !self.connecting(peer) && self.shared.table.with_overlay(&peer, |_| ()).is_none() {
            self.unreachable(peer, reason);
        }
    }

    /// Replace all tunnels to `peer` right away (after a reload: for our new
    /// certificate or MTU), unless a handshake with it is on its way. One
    /// that only waits for the acknowledgement of message 3 doesn't count
    /// (see `connecting`).
    fn rekey_now(&mut self, peer: Ipv6Addr, now: Instant) {
        if self.connecting(peer) {
            return;
        }
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        if p.tunnels.is_empty() {
            return;
        }
        for info in &mut p.tunnels {
            info.rekeyed = true;
        }
        if let Some(endpoint) = self.shared.table.with_overlay(&peer, |t| t.endpoint()) {
            self.rekey(peer, endpoint, now);
        }
    }

    /// Rekey the tunnel at `current`, with a single handshake to the
    /// current endpoint, the peer's known direct addresses and its relays.
    /// Not to its other private addresses: which of them are the peer's
    /// here, Probes find out (see `local`).
    fn rekey(&mut self, peer: Ipv6Addr, current: Endpoint, now: Instant) {
        let (known, relays) = self
            .peers
            .get(&peer)
            .map(|p| (p.addrs.clone(), p.relays.clone()))
            .unwrap_or_default();
        let endpoints: Vec<Endpoint> = std::iter::once(current)
            .chain(
                self.host_addrs(peer)
                    .into_iter()
                    .chain(known.into_iter().filter(|a| !is_private(a.ip())))
                    .map(Endpoint::from),
            )
            .chain(
                relays
                    .into_iter()
                    .map(|relay| Endpoint::Relay { relay, peer }),
            )
            .collect();
        self.start_handshake(peer, endpoints, now);
    }

    /// Start a handshake with `peer` over `endpoints` (duplicates are
    /// dropped, and those beyond the limit).
    ///
    /// Private addresses that aren't from `[hosts]` may be a stranger's in
    /// our network, who sees the handshake's ID and can spoil its transport
    /// with a forged packet. So each of them gets a transport of its own:
    /// all send the same message 1, and the first one that brings a valid
    /// message 2 carries the tunnel. The other candidates share one.
    fn start_handshake(&mut self, peer: Ipv6Addr, endpoints: Vec<Endpoint>, now: Instant) {
        let mut unique: Vec<Endpoint> = Vec::new();
        for endpoint in endpoints {
            if !unique.iter().any(|u| u.same_path(&endpoint)) {
                unique.push(endpoint);
            }
        }
        unique.truncate(MAX_ENDPOINTS);
        if unique.is_empty() {
            self.nothing_on_the_way(peer, "no usable address");
            return;
        }
        let Some(tunnel_id) = self.allocator.allocate() else {
            crate::limited!(log::Level::Error, peer:% = peer.to_canonical(); "no tunnel: out of tunnel IDs");
            self.nothing_on_the_way(peer, "out of tunnel IDs");
            return;
        };
        let (initiator, message_1) = Initiator::start(
            &self.identity,
            self.identity.suite,
            peer,
            tunnel_id.raw(),
            self.unix(now),
        );
        self.initiators.insert(tunnel_id, initiator);
        self.handshake_counters.started += 1;
        let configured = self.host_addrs(peer);
        // a transport for a WebSocket path to join later must exist; only
        // lighthouses and relays have a URL, never found by private
        // addresses alone
        let isolate = self.websocket_url(peer).is_none();
        let (isolated, shared): (Vec<Endpoint>, Vec<Endpoint>) =
            unique.into_iter().partition(|e| match e {
                Endpoint::Udp(udp) => {
                    isolate && is_private(udp.remote.ip()) && !configured.contains(&udp.remote)
                }
                Endpoint::Relay { .. } | Endpoint::Stream(_) => false,
            });
        let alone = isolated.into_iter().map(|e| (vec![e], true));
        let mut ids = Vec::new();
        for (endpoints, isolated) in alone.chain(std::iter::once((shared, false))) {
            if endpoints.is_empty() {
                continue;
            }
            let id = random_id();
            ids.push(id);
            let max_fragment = self.handshake_fragment(peer, &endpoints);
            let preferred = self.preferred(peer, &endpoints);
            self.sessions.insert(
                id,
                Session {
                    role: Role::Initiating {
                        peer,
                        // the address each answer arrives at isn't known yet
                        candidates: endpoints
                            .iter()
                            .map(|e| match *e {
                                Endpoint::Udp(udp) => Endpoint::from(udp.remote),
                                relay => relay,
                            })
                            .collect(),
                        isolated,
                    },
                    transport: HandshakeTransport::initiator_with(
                        id,
                        message_1.clone(),
                        endpoints,
                        &preferred,
                        max_fragment,
                        self.transport_config.clone(),
                        now,
                    ),
                    tunnel_id: Some(tunnel_id),
                    message_1: None,
                    finished_at: None,
                    generation: self.certificate_generation,
                    websocket_added: false,
                    charge: None,
                    spent: false,
                },
            );
        }
        let p = self.peers.entry(peer).or_default();
        p.initiating.extend(&ids);
        p.connecting_since.get_or_insert(now);
        self.update_accepted_relays();
        for id in ids {
            self.flush(&id, now);
            self.add_websocket(&id, now);
        }
    }

    /// The candidates among `endpoints` that get all of a large message 1
    /// (the others only its first fragment): one direct and one relayed,
    /// the current tunnel's endpoint where it is one of them, otherwise
    /// the direct address the last tunnel used and a relay we have a tunnel
    /// to, otherwise the first of each (see "Endpoints" in
    /// docs/wire-format.md).
    fn preferred(&self, peer: Ipv6Addr, endpoints: &[Endpoint]) -> Vec<Endpoint> {
        let current = self.shared.table.with_overlay(&peer, |t| t.endpoint());
        let find = |want: &Endpoint| endpoints.iter().find(|e| e.same_path(want)).copied();
        let current = current.and_then(|c| find(&c));
        let direct = current
            .filter(|c| !c.is_relayed())
            .or_else(|| {
                let last = Endpoint::from(*self.last_direct.get(&peer)?);
                find(&last)
            })
            .or_else(|| endpoints.iter().find(|e| !e.is_relayed()).copied());
        let relayed = current
            .filter(Endpoint::is_relayed)
            .or_else(|| {
                endpoints.iter().copied().find(|e| match e {
                    Endpoint::Relay { relay, .. } => {
                        self.shared.table.with_overlay(relay, |_| ()).is_some()
                    }
                    Endpoint::Udp(_) | Endpoint::Stream(_) => false,
                })
            })
            .or_else(|| endpoints.iter().find(|e| e.is_relayed()).copied());
        direct.into_iter().chain(relayed).collect()
    }

    /// The largest fragment payload for a handshake with `peer` over
    /// `endpoints`: what the paths are known to take (a fragment is as
    /// large as the payload of a data packet that fits, see `pmtu`), and
    /// smaller after a handshake went unanswered over IPv4.
    fn handshake_fragment(&self, peer: Ipv6Addr, endpoints: &[Endpoint]) -> usize {
        let Some(p) = self.peers.get(&peer) else {
            return usize::MAX;
        };
        let known = endpoints.iter().filter_map(|e| {
            let key = path_key(*e);
            let path = p.pmtu.paths.iter().find(|path| path.key == key)?;
            path.mtu.limit()
        });
        known
            .chain(p.handshake_fragment)
            .min()
            .unwrap_or(usize::MAX)
    }

    /// Whether a handshake over `endpoints` may use a path over IPv4,
    /// directly or to a relay: only IPv4 paths may be too small for the
    /// usual fragments, since IPv6 guarantees 1280 bytes.
    fn has_ipv4_path(&self, endpoints: &[Endpoint]) -> bool {
        endpoints.iter().any(|e| match e {
            Endpoint::Udp(udp) => udp.remote.is_ipv4(),
            // TCP carries datagrams of any size
            Endpoint::Stream(_) => false,
            Endpoint::Relay { relay, .. } => self
                .shared
                .table
                .with_overlay(relay, |t| {
                    t.endpoint().remote().is_some_and(|r| r.is_ipv4())
                })
                .unwrap_or(false),
        })
    }

    /// An initiator's message 1 went unanswered for a while: if a path is
    /// IPv4, its fragments may be too large for it. Start over with smaller
    /// ones (a new handshake, since a message's fragments can't change
    /// size), unless they are as small as they get: with the candidates of
    /// all of the handshake's sessions, except any that are answered, which
    /// go on.
    fn shrink_handshake(&mut self, id: &HandshakeId, now: Instant) -> bool {
        let Some(session) = self.sessions.get(id) else {
            return false;
        };
        let (Role::Initiating { peer, .. }, Some(tunnel_id)) = (&session.role, session.tunnel_id)
        else {
            return false;
        };
        let peer = *peer;
        if session.transport.unanswered_timeouts() < UNANSWERED_BEFORE_SHRINKING {
            return false;
        }
        let Some(smaller) = smaller_fragment(session.transport.fragment_payload()) else {
            return false;
        };
        let mut unanswered = Vec::new();
        let mut candidates = Vec::new();
        for (&id, s) in &self.sessions {
            if s.tunnel_id == Some(tunnel_id)
                && s.transport.unanswered_timeouts() > 0
                && let Role::Initiating { candidates: c, .. } = &s.role
            {
                unanswered.push(id);
                candidates.extend(c.iter().copied());
            }
        }
        if !self.has_ipv4_path(&candidates) {
            return false;
        }
        for id in &unanswered {
            self.sessions.remove(id);
        }
        self.session_ended(tunnel_id);
        let p = self.peers.entry(peer).or_default();
        p.initiating.retain(|h| !unanswered.contains(h));
        p.handshake_fragment = Some(smaller);
        log::debug!(
            peer:% = peer.to_canonical(),
            fragment = smaller;
            "no answer to the handshake, trying smaller fragments"
        );
        self.start_handshake(peer, candidates, now);
        true
    }

    // --- WebSocket paths -------------------------------------------------

    /// The WebSocket URL of `peer`, which `[hosts]` may name by any of its
    /// addresses.
    fn websocket_url(&self, peer: Ipv6Addr) -> Option<&WsUrl> {
        self.websockets
            .iter()
            .find(|&(&name, _)| self.resolve(name) == peer)
            .map(|(_, url)| url)
    }

    /// When handshake `id` gets a WebSocket path, if it may get one: an
    /// initiator's that isn't locked to a path yet, to a peer with a URL,
    /// and without one so far. Right away with `always` or with a
    /// connection to the peer open, otherwise once our handshakes went
    /// unanswered for `WEBSOCKET_AFTER`.
    fn websocket_due(&self, id: &HandshakeId) -> Option<Instant> {
        if self.websockets.is_empty() {
            return None;
        }
        let session = self.sessions.get(id)?;
        let Role::Initiating {
            peer,
            candidates,
            isolated: false,
        } = &session.role
        else {
            return None;
        };
        if session.websocket_added
            || session.transport.is_locked()
            || session.tunnel_id.is_none()
            || candidates.iter().any(|c| matches!(c, Endpoint::Stream(_)))
        {
            return None;
        }
        self.websocket_url(*peer)?;
        if let Some(stream) = self.streams.values().find(|s| s.peer == *peer) {
            let started = session.transport.started();
            return Some(stream.not_before.map_or(started, |t| started.max(t)));
        }
        // a new connection: one per handshake time at most, until a tunnel
        // comes up (handshakes start over, e.g. with smaller fragments)
        let p = self.peers.get(peer);
        let retry = p.and_then(|p| p.websocket_next);
        let since = p
            .and_then(|p| p.connecting_since)
            .unwrap_or(session.transport.started());
        let due = if self.websocket.always {
            session.transport.started()
        } else {
            since + WEBSOCKET_AFTER
        };
        Some(retry.map_or(due, |r| due.max(r)))
    }

    /// Add a WebSocket path to handshake `id` if it's due (see
    /// `websocket_due`), sending message 1 there in full.
    fn add_websocket(&mut self, id: &HandshakeId, now: Instant) {
        if self.websocket_due(id).is_none_or(|due| now < due) {
            return;
        }
        let Some(Role::Initiating { peer, .. }) = self.sessions.get(id).map(|s| &s.role) else {
            return;
        };
        let peer = *peer;
        // an unresolved host name may resolve by the next timeout
        let Some(stream) = self.websocket_to(peer, now) else {
            return;
        };
        let session = self.sessions.get_mut(id).expect("checked");
        session.websocket_added = true;
        let endpoint = Endpoint::Stream(stream);
        if !session.transport.add_candidate(endpoint) {
            return;
        }
        if let Role::Initiating { candidates, .. } = &mut session.role {
            candidates.push(endpoint);
        }
        log::debug!(peer:% = peer.to_canonical(), path:% = endpoint; "handshake through WebSocket");
        self.flush(id, now);
    }

    /// Our WebSocket connection to `peer`, opening one to its URL if there
    /// is none. `None` if it has no URL, its host name (or the proxy's)
    /// isn't resolved yet, or the WebSocket thread can't take more.
    fn websocket_to(&mut self, peer: Ipv6Addr, now: Instant) -> Option<StreamId> {
        if let Some((&id, _)) = self.streams.iter().find(|(_, s)| s.peer == peer) {
            return Some(id);
        }
        let url = self.websocket_url(peer)?.clone();
        // whatever keeps us from connecting now: not again right away
        self.peers.entry(peer).or_default().websocket_next = Some(now + Duration::from_secs(1));
        let (server, proxy) = match &self.websocket.proxy {
            Some(proxy) => (proxy.clone(), true),
            None => (url_server(&url), false),
        };
        let (addr, name) = match server {
            Server::Addr(addr) => (addr, None),
            Server::Name(name) => {
                let addrs = self.names.name_addrs(&name);
                if addrs.is_empty() {
                    self.names.refresh_name(&name, now);
                    crate::limited!(
                        log::Level::Info,
                        name = name.0.as_str();
                        "WebSocket: host name not resolved yet"
                    );
                    return None;
                }
                (addrs[self.stream_attempts % addrs.len()], Some(name))
            }
        };
        self.stream_attempts = self.stream_attempts.wrapping_add(1);
        let id = self.shared.stream_ids.next();
        let target = Target { url, addr, proxy };
        log::debug!(
            peer:% = peer.to_canonical(),
            url:% = target.url,
            addr:% = addr,
            proxy;
            "opening a WebSocket connection"
        );
        if !self
            .io
            .stream_command(StreamCommand::Connect { id, target })
        {
            return None;
        }
        let stream = OurStream {
            peer,
            name,
            not_before: None,
        };
        self.streams.insert(id, stream);
        self.peers.entry(peer).or_default().websocket_next =
            Some(now + self.transport_config.give_up);
        Some(id)
    }

    /// WebSocket connection `id` closed (ours or an accepted one): drop it
    /// from the handshakes, and remove the tunnels that used it. Tunnels to
    /// lighthouses and relays come back with a new handshake, which tries
    /// UDP first again.
    fn stream_closed(&mut self, id: StreamId, now: Instant) {
        // ours: one we opened, or an accepted one a tunnel was installed on
        let ours = self.kept_streams.remove(&id) | self.streams.contains_key(&id);
        if let Some(stream) = self.streams.remove(&id) {
            log::debug!(peer:% = stream.peer.to_canonical(), path:% = Endpoint::Stream(id); "WebSocket connection closed");
            // it may point somewhere else by now
            if let Some(name) = &stream.name {
                self.names.refresh_name(name, now);
            }
        }
        let endpoint = Endpoint::Stream(id);
        let handshakes: Vec<HandshakeId> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.transport.has_endpoint(&endpoint))
            .map(|(&h, _)| h)
            .collect();
        for h in handshakes {
            let session = self.sessions.get_mut(&h).expect("listed");
            let left = session.transport.remove_endpoint(&endpoint);
            let responding = match &mut session.role {
                Role::Initiating { candidates, .. } => {
                    candidates.retain(|c| *c != endpoint);
                    false
                }
                Role::Responding => true,
            };
            // a responder without paths stays until it gives up, as if the
            // initiator had gone quiet: closing the connection (and opening
            // a new one) mustn't free its place early, or the rate of
            // handshakes (and signatures) through connections would be
            // unbounded. Message 3 may still arrive on another path
            if left == 0 && !responding {
                self.fail(&h, None, now);
            }
        }
        // a tunnel may also have roamed onto a connection anyone could have
        // opened, with a recorded packet: closing that mustn't remove it
        // (see Roaming in docs/wire-format.md). It stays, and the peer's
        // next packet moves it back, or it expires like any silent tunnel
        if !ours {
            return;
        }
        let peers: Vec<Ipv6Addr> = self
            .peers
            .iter()
            .filter(|(_, p)| p.tunnels.iter().any(|t| t.tunnel.endpoint() == endpoint))
            .map(|(&peer, _)| peer)
            .collect();
        for peer in peers {
            while let Some(index) = self.peers.get(&peer).and_then(|p| {
                p.tunnels
                    .iter()
                    .position(|t| t.tunnel.endpoint() == endpoint)
            }) {
                self.remove_tunnel(peer, index, "WebSocket connection closed");
            }
            let wanted = self.is_lighthouse(peer) || self.is_relay(peer);
            if wanted && self.shared.table.with_overlay(&peer, |_| ()).is_none() {
                self.need_tunnel_via(peer, false, now);
            }
        }
    }

    // --- tunnels -------------------------------------------------------

    fn install(
        &mut self,
        established: Established,
        tunnel_id: TunnelId,
        endpoint: Endpoint,
        handshake_id: HandshakeId,
        initiator: bool,
        now: Instant,
    ) {
        // the handshake ran across a reload that changed our certificate
        let outdated = self
            .sessions
            .get(&handshake_id)
            .is_some_and(|s| s.generation != self.certificate_generation);
        self.handshake_counters.established += 1;
        let superseded = self.claims.claim(&established.peer, &self.identity.anchors);
        let tbs = established.peer.tbs();
        let peer = tbs.address();
        let addresses: Vec<IpAddr> = tbs.ips().collect();
        self.learn_aliases(tbs);
        self.end_isolated(peer);
        debug_assert_eq!(established.local_tunnel_id, tunnel_id.raw());
        let rekey = self
            .peers
            .get(&peer)
            .is_some_and(|p| p.tunnels.iter().any(|t| t.confirmed));
        let first = self.peers.get(&peer).is_none_or(|p| p.tunnels.is_empty());
        let tunnel = Arc::new(DataTunnel::new(DataTunnelParams {
            id: tunnel_id,
            remote_id: TunnelId::from_raw(established.remote_tunnel_id),
            peer_overlay: peer,
            rules: self.rules.counted_for(
                &addresses,
                &tbs.groups,
                &self.shared.addressing.own,
                &self.rule_counters,
            ),
            addresses: addresses.clone(),
            routed: self
                .shared
                .addressing
                .routes()
                .through(|via| tbs.has_address(via)),
            endpoint,
            algorithm: established.aead,
            send_key: established.send_key,
            recv_key: established.recv_key,
            max_ciphertext_len: self.max_ciphertext_len,
            segments: tbs.segments.clone(),
        }));
        // the handshake counts as activity in both directions
        let tick = self.tick(now);
        tunnel.touch_rx(tick, false);
        tunnel.touch_tx(tick, false);
        self.shared.table.insert(tunnel.clone());
        // an accepted WebSocket connection outlives its first handshake now
        if let Endpoint::Stream(id) = endpoint
            && !self.streams.contains_key(&id)
            && self.kept_streams.insert(id)
        {
            self.io.stream_command(StreamCommand::Keep { id });
        }
        let p = self.peers.entry(peer).or_default();
        p.retry_at = None;
        p.handshake_fragment = None;
        p.connecting_since = None;
        p.websocket_next = None;
        p.up_since.get_or_insert(now);
        p.tunnels.push(TunnelInfo {
            tunnel,
            timestamp: established.timestamp,
            transcript_hash: established.transcript_hash,
            handshake_id,
            initiator,
            suite: established.suite,
            aead: established.aead,
            psk: established.psk,
            established: now,
            rekeyed: false,
            valid_until: established.peer.valid_until(&self.identity.anchors),
            lifetime: self.timers.lifetime,
            rekey_margin: self.timers.rekey_margin,
            peer_certificate: established.peer.clone(),
            unanswered_since: None,
            counter_marks: [0; QUOTE_WINDOW],
            confirmed: !(initiator && rekey),
        });
        // a peer's first tunnel at info, rekeys and further tunnels at debug
        let level = if first {
            log::Level::Info
        } else {
            log::Level::Debug
        };
        log::log!(
            level,
            peer:% = peer.to_canonical(),
            name = established.peer.tbs().name.as_str(),
            addr:% = endpoint,
            role = if initiator { "initiator" } else { "responder" };
            "tunnel established"
        );
        self.unreachable.remove(&peer);
        self.gateway_changed(peer);
        // e.g. a reverse connect waiting for the peer: here it is
        self.lookups.remove(&peer);
        self.update_route(peer);
        self.cap_tunnels(peer, now);
        if !superseded.is_empty() {
            self.close_superseded(&superseded, now);
        }
        self.update_accepted_relays();
        // through a relay: look for a direct path right away
        self.start_probing(peer, now, now);
        if initiator {
            self.look_for_local_path(peer, now);
        }
        self.update_pmtu(peer, now);
        // packets may wait under any of the peer's addresses
        for addr in addresses {
            self.flush_pending(to_mapped(addr), now);
        }
        if !rekey && self.is_relay(peer) {
            self.send_message(peer, &Message::RelayRegister, now);
        }
        if !rekey && self.uses_lighthouses() && self.is_lighthouse(peer) {
            if self.reports_to_lighthouses() {
                self.report_to(peer, now);
            }
            let waiting: Vec<Ipv6Addr> = self.lookups.keys().copied().collect();
            for overlay in waiting {
                let connect = self.reverse_connects();
                self.send_message(peer, &Message::Query { overlay, connect }, now);
            }
        }
        if outdated {
            // the peer has our old certificate: it only learns the new one
            // from a handshake, as the reload's rekeys gave the others
            log::debug!(
                peer:% = peer.to_canonical();
                "tunnel with our previous certificate, rekeying"
            );
            self.rekey_now(peer, now);
        }
        // the handshake ran across a reload that asks for more than it
        // agreed on (each side holds to what it started with)
        let unmet = self.peers.get(&peer).and_then(|p| {
            let index = p.tunnels.iter().position(|t| t.tunnel.id() == tunnel_id)?;
            Some((index, unmet_policy(&self.identity, &p.tunnels[index])?))
        });
        if let Some((index, why)) = unmet {
            self.send_close(tunnel_id, now);
            self.remove_tunnel(peer, index, why);
        }
    }

    /// The tunnel we sent through to `peer` went dead: remove its other
    /// tunnels that haven't received anything since `since` (in ticks)
    /// either. They carry no data we send, so they'd never go dead
    /// themselves, only one after another as each becomes the one we send
    /// through. Those that still receive something stay.
    fn remove_silent(&mut self, peer: Ipv6Addr, since: u64) {
        while let Some(index) = self
            .peers
            .get(&peer)
            .and_then(|p| p.tunnels.iter().position(|t| t.tunnel.last_rx() <= since))
        {
            self.remove_tunnel(peer, index, "peer not responding");
        }
    }

    /// Remove `peer`'s lowest-ranked tunnels beyond `MAX_TUNNELS_PER_PEER`,
    /// telling the peer. A peer has two or three at most (the current one,
    /// one being replaced, rarely one from simultaneous handshakes), but a
    /// misbehaving one could complete handshakes to make us hold more.
    fn cap_tunnels(&mut self, peer: Ipv6Addr, now: Instant) {
        while let Some(p) = self.peers.get(&peer)
            && p.tunnels.len() > MAX_TUNNELS_PER_PEER
        {
            let (index, id) = p
                .tunnels
                .iter()
                .enumerate()
                .min_by(|(_, a), (_, b)| a.rank().cmp(&b.rank()))
                .map(|(i, t)| (i, t.tunnel.id()))
                .unwrap();
            self.send_close(id, now);
            self.remove_tunnel(peer, index, "too many tunnels");
        }
    }

    /// Send through the confirmed tunnel with the highest rank (see
    /// `TunnelInfo::rank`). If none is confirmed (e.g. the acknowledgement
    /// of a rekey got lost and the old tunnel expired), use the best
    /// unconfirmed one rather than none.
    fn update_route(&mut self, peer: Ipv6Addr) {
        let Some(p) = self.peers.get(&peer) else {
            return;
        };
        if let Some(best) = p.sending() {
            self.shared.table.route(best.tunnel.clone());
        }
    }

    /// Close the tunnels whose peers' certificates a newer one superseded
    /// (see `Claims`), telling the peers.
    fn close_superseded(&mut self, superseded: &[Fingerprint], now: Instant) {
        let doomed: Vec<(Ipv6Addr, TunnelId)> = self
            .peers
            .iter()
            .flat_map(|(&peer, p)| {
                p.tunnels
                    .iter()
                    .filter(|t| superseded.contains(t.peer_certificate.id()))
                    .map(move |t| (peer, t.tunnel.id()))
            })
            .collect();
        for (peer, id) in doomed {
            let Some(index) = self
                .peers
                .get(&peer)
                .and_then(|p| p.tunnels.iter().position(|t| t.tunnel.id() == id))
            else {
                continue;
            };
            self.send_close(id, now);
            self.remove_tunnel(peer, index, "certificate superseded by a newer one");
        }
    }

    fn remove_tunnel(&mut self, peer: Ipv6Addr, index: usize, why: &str) {
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        let info = p.tunnels.swap_remove(index);
        let traffic = info.tunnel.traffic();
        self.retired += traffic;
        p.retired += traffic;
        if p.tunnels.is_empty() {
            p.up_since = None;
            p.retired = Traffic::default();
        }
        if let Some(remote) = info.tunnel.endpoint().remote() {
            if self.last_direct.len() >= MAX_LAST_DIRECT && !self.last_direct.contains_key(&peer) {
                // rarely reached; forgetting only costs a round trip
                self.last_direct.clear();
            }
            self.last_direct.insert(peer, remote);
        }
        let id = info.tunnel.id();
        self.shared.table.remove(id);
        self.allocator.release(id);
        // a peer's last tunnel at info, the others at debug
        let level = if p.tunnels.is_empty() {
            log::Level::Info
        } else {
            log::Level::Debug
        };
        log::log!(level, peer:% = peer.to_canonical(), reason = why; "tunnel removed");
        self.update_route(peer);
        // the handshake that built it may still wait for the acknowledgement
        // of message 3 (e.g. the peer was killed before it sent one): it
        // can't do anything for the peer anymore, so it ends here, and the
        // next packet starts a new one (see `connecting`)
        if info.initiator && self.sessions.contains_key(&info.handshake_id) {
            self.finish(&info.handshake_id);
        }
        if self
            .peers
            .get(&peer)
            .is_some_and(|p| p.tunnels.is_empty() && p.initiating.is_empty())
        {
            self.peers.remove(&peer);
        }
        self.update_accepted_relays();
    }

    /// The responder confirmed a rekeyed tunnel we initiated: send through it.
    fn confirm(&mut self, peer: Ipv6Addr, handshake_id: HandshakeId) {
        // also stops retransmitting message 3, if its acknowledgement got
        // lost (the transport finishes with the next timeout check)
        if let Some(session) = self.sessions.get_mut(&handshake_id) {
            session.transport.confirm();
        }
        let Some(info) = self.peers.get_mut(&peer).and_then(|p| {
            p.tunnels
                .iter_mut()
                .find(|t| t.handshake_id == handshake_id)
        }) else {
            return;
        };
        if !info.confirmed {
            info.confirmed = true;
            self.update_route(peer);
        }
    }

    /// Deliver data that arrived for a tunnel before it was installed.
    fn deliver_early(&mut self, tunnel_id: TunnelId, now: Instant) {
        let packets = self.shared.table.take_early(tunnel_id);
        if packets.is_empty() {
            return;
        }
        let Some(mut output) = Output::new(self.shared.output_pool) else {
            return;
        };
        let mut gro = Coalescer::new(self.shared.tun_offload);
        let mut ctx = RxContext {
            table: &self.shared.table,
            conntrack: &self.shared.conntrack,
            output_pool: self.shared.output_pool,
            control: &self.shared.control,
            handshakes: &self.shared.handshakes,
            relay: &self.shared.relay,
            addressing: &self.shared.addressing,
            forward: None,
            tick: self.tick(now),
            tun_offload: self.shared.tun_offload,
            stats: &mut self.rx_stats,
            received: Default::default(),
            rule_hits: Default::default(),
            peer: Default::default(),
            inbound_run: Default::default(),
            zone_tap: self.shared.zone_tap.as_ref(),
            serve_tap: self.shared.serve_tap.as_ref(),
            gateway_tap: self.shared.gateway_tap.as_ref(),
        };
        for mut packet in packets {
            // the ECN mark of early packets isn't kept
            handle_datagram(
                packet.src,
                false,
                &mut packet.datagram,
                &mut output,
                &mut gro,
                &mut ctx,
            );
        }
        ctx.received.flush(ctx.table);
        // fragments among them: like a pipeline's drainer, with our own
        // reassembly
        let mut drainer = RxDrainer::new(&mut ctx);
        let output = if output.has_fragments() {
            drainer.reassemble(&mut self.early_reassembly, output)
        } else {
            Some(output)
        };
        let forward = drainer.side();
        if let Some(output) = output {
            self.io.deliver(output);
        }
        if let Some(forward) = forward {
            self.io.send_data(forward);
        }
    }

    /// Send packets that were queued while there was no tunnel.
    fn flush_pending(&mut self, peer: Ipv6Addr, now: Instant) {
        let tick = self.tick(now);
        for mut buf in self.shared.pending.take(&peer) {
            let Some(mut output) = Output::new(self.shared.output_pool) else {
                break;
            };
            let mut ctx = TxContext {
                table: &self.shared.table,
                conntrack: &self.shared.conntrack,
                pending: &self.shared.pending,
                output_pool: self.shared.output_pool,
                control: &self.shared.control,
                addressing: &self.shared.addressing,
                side: None,
                scratch: &mut self.tx_scratch,
                tick,
                stats: &mut self.tx_stats,
                rule_hits: Default::default(),
                // queued packets were for the overlay
                resolver: None,
            };
            process_tun_message_to(&mut buf, &mut output, &mut ctx, Some(peer));
            let side = ctx.side.take();
            self.io.send_data(output);
            // Packet Too Big
            if let Some(side) = side {
                self.io.deliver(side);
            }
        }
    }

    // --- path migration ------------------------------------------------

    /// Start looking for a direct path to `peer` if the tunnel we send
    /// through is relayed or uses a WebSocket connection, with the first
    /// round at `first_round`.
    fn start_probing(&mut self, peer: Ipv6Addr, first_round: Instant, now: Instant) {
        if self.path_to(peer) != Some(Path::Indirect) {
            return;
        }
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        if p.probing.as_ref().is_some_and(|b| b.local_rounds.is_none()) {
            return;
        }
        log::debug!(peer:% = peer.to_canonical(); "tunnel isn't over UDP directly, looking for a direct path");
        p.probing = Some(Probing {
            addrs: Vec::new(),
            left: 0,
            next_probe: now,
            next_round: first_round,
            interval: self.timers.probe_round,
            local_rounds: None,
        });
        self.probe_timeouts(now);
    }

    /// Whether local addresses of `peer`, to which the tunnel is direct, are
    /// worth a round of Probes now: starts one without asking lighthouses.
    fn probe_local(&mut self, peer: Ipv6Addr, now: Instant) -> bool {
        let end = now + self.timers.probe_interval * (self.timers.probes + 1);
        let interval = self.timers.probe_round;
        let Some(p) = self.peers.get_mut(&peer) else {
            return false;
        };
        p.probing.get_or_insert(Probing {
            addrs: Vec::new(),
            left: 0,
            next_probe: now,
            next_round: end,
            interval,
            local_rounds: Some(0),
        });
        true
    }

    /// Probe `addrs` of `peer` (in addition to those already known), for
    /// a round of Probes starting now.
    fn probe_addrs(&mut self, peer: Ipv6Addr, addrs: Vec<SocketAddr>, now: Instant) {
        let (probes, round) = (self.timers.probes, self.timers.probe_round);
        let configured = self.host_addrs(peer);
        let addrs: Vec<SocketAddr> = addrs
            .into_iter()
            .filter(|&a| {
                configured.contains(&a)
                    || (self.reachable(a) && !self.failed_paths.avoid(peer, a, now))
            })
            .collect();
        let Some(probing) = self.peers.get_mut(&peer).and_then(|p| p.probing.as_mut()) else {
            return;
        };
        let had_addrs = !probing.addrs.is_empty();
        let mut changed = false;
        for addr in addrs {
            let better = probing.local_rounds.is_none() || is_private(addr.ip());
            if better
                && is_usable(&addr)
                && !probing.addrs.contains(&addr)
                && probing.addrs.len() < MAX_ADDRS
            {
                probing.addrs.push(addr);
                changed = true;
            }
        }
        // new addresses: the rounds start over with short intervals
        if had_addrs && changed {
            probing.interval = round;
            probing.next_round = probing.next_round.min(now + round);
        }
        probing.left = probes;
        probing.next_probe = now;
        self.send_probes(peer, now);
    }

    /// Start probing rounds that are due, and send the Probes that are due.
    /// Probing ends once the tunnel is over UDP directly, or soon after, if
    /// the peer has local addresses that may work, too.
    fn probe_timeouts(&mut self, now: Instant) {
        let peers: Vec<Ipv6Addr> = self
            .peers
            .iter()
            .filter(|(_, p)| p.probing.is_some())
            .map(|(&peer, _)| peer)
            .collect();
        for peer in peers {
            let path = self.path_to(peer);
            let interval = self.timers.probe_interval;
            let Some(p) = self.peers.get_mut(&peer) else {
                continue;
            };
            let Some(probing) = p.probing.as_mut() else {
                continue;
            };
            match (path, probing.local_rounds) {
                (Some(Path::Indirect), None) | (Some(Path::Direct), Some(_)) => {}
                (Some(Path::Direct), None) => {
                    log::debug!(peer:% = peer.to_canonical(); "tunnel moved to a direct path");
                    // whichever answered first: a local address may still
                    probing.addrs.retain(|a| is_private(a.ip()));
                    if probing.addrs.is_empty() || probing.left == 0 {
                        p.probing = None;
                        continue;
                    }
                    probing.local_rounds = Some(0);
                    probing.next_round = now + interval * (probing.left + 1);
                }
                (Some(Path::Indirect), Some(_)) => {
                    // no longer direct: look for any direct path, with a
                    // round right away (below). Not through `start_probing`,
                    // which would come back here in the middle of this loop
                    // and end the probing of peers it has yet to get to
                    log::debug!(peer:% = peer.to_canonical(); "tunnel isn't over UDP directly, looking for a direct path");
                    *probing = Probing {
                        addrs: Vec::new(),
                        left: 0,
                        next_probe: now,
                        next_round: now,
                        interval: self.timers.probe_round,
                        local_rounds: None,
                    };
                }
                _ => {
                    if path == Some(Path::Local) {
                        log::debug!(peer:% = peer.to_canonical(); "tunnel moved to a local path");
                    }
                    p.probing = None;
                    continue;
                }
            }
            if now >= probing.next_round {
                if probing.local_rounds == Some(0) {
                    p.probing = None;
                    continue;
                }
                probing.next_round = now + probing.interval;
                probing.interval = (probing.interval * 2).min(self.timers.probe_round_max);
                if let Some(rounds) = &mut probing.local_rounds {
                    *rounds -= 1;
                    if *rounds == 0 {
                        // until this last round is over
                        probing.next_round = now + interval * (self.timers.probes + 1);
                    }
                }
                // the addresses we know, and fresh ones from the
                // lighthouses, which also tell the peer to probe us
                let known = p.addrs.clone();
                let addrs: Vec<SocketAddr> =
                    self.host_addrs(peer).into_iter().chain(known).collect();
                // a lighthouse itself is no node to ask lighthouses for
                if self.uses_lighthouses() && !self.is_lighthouse(peer) {
                    for lighthouse in self.lighthouse.lighthouses.clone() {
                        let query = Message::Query {
                            overlay: peer,
                            connect: false,
                        };
                        self.send_message(lighthouse, &query, now);
                    }
                }
                self.probe_addrs(peer, addrs, now);
            }
            self.send_probes(peer, now);
        }
    }

    /// Send a Probe to each address of `peer` if one is due.
    fn send_probes(&mut self, peer: Ipv6Addr, now: Instant) {
        let interval = self.timers.probe_interval;
        let Some(probing) = self.peers.get_mut(&peer).and_then(|p| p.probing.as_mut()) else {
            return;
        };
        if probing.left == 0 || now < probing.next_probe {
            return;
        }
        probing.left -= 1;
        probing.next_probe = now + interval;
        let addrs = probing.addrs.clone();
        let tick = self.tick(now);
        let payload = Message::Probe { seq: None }.encode();
        for addr in addrs {
            let Some(mut output) = Output::new(self.shared.output_pool) else {
                return;
            };
            // through the tunnel, but straight to the address
            let sealed = self.shared.table.with_overlay(&peer, |t| {
                seal_payload_to(
                    &self.shared.table,
                    t,
                    addr.into(),
                    &payload,
                    false,
                    &mut output,
                    tick,
                )
            });
            if sealed == Some(true) {
                self.io.send_data(output);
            }
        }
    }

    /// Answer a Probe that arrived through `tunnel` from `src` back along
    /// that path, without moving the tunnel there: with a keepalive, or a
    /// ProbeAck if it has a sequence number. The answer is small whatever
    /// the Probe's size, so Probes can't be used to amplify traffic.
    fn answer_probe(&mut self, tunnel: TunnelId, src: Endpoint, seq: Option<u32>, now: Instant) {
        let tick = self.tick(now);
        let Some(mut output) = Output::new(self.shared.output_pool) else {
            return;
        };
        let payload = match seq {
            Some(seq) => Message::ProbeAck { seq }.encode(),
            None => Vec::new(),
        };
        let sealed = self.shared.table.with_id(tunnel, |t| {
            seal_payload_to(
                &self.shared.table,
                t,
                src,
                &payload,
                false,
                &mut output,
                tick,
            )
        });
        if sealed == Some(true) {
            self.io.send_data(output);
        }
    }

    /// A direct tunnel to `peer` would be dead: move it to one of the
    /// peer's relays, where the peer is registered, if we know one and
    /// have a tunnel to it. Returns `false` if it can't fall back.
    fn fall_back(&mut self, peer: Ipv6Addr, tunnel: &DataTunnel, now: Instant) -> bool {
        if is_indirect(&tunnel.endpoint()) {
            return false;
        }
        let relays = self
            .peers
            .get(&peer)
            .map(|p| p.relays.clone())
            .unwrap_or_default();
        let Some(relay) = relays.into_iter().find(|relay| {
            self.shared
                .table
                .with_overlay(relay, |t| !t.endpoint().is_relayed())
                == Some(true)
        }) else {
            return false;
        };
        tunnel.set_endpoint(Endpoint::Relay { relay, peer });
        log::debug!(peer:% = peer.to_canonical(), relay:% = relay.to_canonical(); "direct path not responding, falling back to a relay");
        self.update_accepted_relays();
        self.start_probing(peer, now, now);
        true
    }

    // --- path MTU --------------------------------------------------------

    /// The largest payload worth trying on the path to `endpoint`: what we
    /// send at all, and through a relay, what fits into the tunnel to the
    /// relay with the relaying overhead.
    fn path_max(&self, endpoint: &Endpoint) -> usize {
        let max = self.max_ciphertext_len.saturating_sub(TAG_LEN);
        match endpoint {
            Endpoint::Udp(_) | Endpoint::Stream(_) => max,
            Endpoint::Relay { relay, .. } => {
                let relay_cap = self
                    .shared
                    .table
                    .with_overlay(relay, |t| t.payload_cap())
                    .unwrap_or(max);
                max.min(relay_cap).saturating_sub(RELAY_OVERHEAD)
            }
        }
    }

    /// Path MTU discovery for `peer`: follow the tunnel to its current
    /// path, finish a round that's done, start one that's due, and give the
    /// data plane the limits.
    fn update_pmtu(&mut self, peer: Ipv6Addr, now: Instant) {
        let Some((endpoint, used)) = self.shared.table.with_overlay(&peer, |t| {
            (t.endpoint(), t.last_rx_data().max(t.last_tx_data()))
        }) else {
            // no tunnel (anymore): nothing to probe, and nothing may be
            // due; the next tunnel starts over (its path may have changed
            // anyway, since this one went away)
            if let Some(p) = self.peers.get_mut(&peer) {
                p.pmtu.paths.clear();
            }
            return;
        };
        let key = path_key(endpoint);
        let max = self.path_max(&endpoint);
        let (config, tick) = (self.pmtu_config.clone(), self.tick(now));
        let active = used > 0 && used + ticks(config.recheck) >= tick;
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        let pmtu = &mut p.pmtu;
        // the current path is the last one
        match pmtu.paths.iter().position(|path| path.key == key) {
            Some(i) => {
                let path = pmtu.paths.remove(i);
                pmtu.paths.push(path);
            }
            None => {
                if pmtu.paths.len() >= MAX_PMTU_PATHS {
                    pmtu.paths.remove(0);
                }
                // TCP carries datagrams of any size: nothing to probe
                let mtu = match key {
                    Endpoint::Stream(_) => PathMtu::fixed(config, max),
                    _ => PathMtu::new(config, max, now),
                };
                pmtu.paths.push(PmtuPath { key, mtu });
            }
        }
        let path = pmtu.paths.last_mut().unwrap();
        path.mtu.set_max(max);
        let mut changed = false;
        if path.mtu.round_done(now)
            && let Some((RoundResult::Answered, limit_changed)) = path.mtu.finish_round(now)
        {
            changed = limit_changed;
        }
        let before = path.mtu.limit();
        let probes = path.mtu.poll(now, active, &mut self.next_probe_seq);
        changed |= path.mtu.limit() != before;
        if changed {
            log::debug!(
                peer:% = peer.to_canonical(),
                addr:% = endpoint,
                limit:? = path.mtu.limit();
                "path MTU changed"
            );
        }
        self.apply_pmtu(peer, now);
        if !probes.is_empty() {
            self.send_pmtu_probes(peer, endpoint, &probes, now);
        }
    }

    /// Give each of `peer`'s tunnels the limit of its path. As a relay, tell
    /// the nodes that send to `peer` through us when the limit dropped.
    fn apply_pmtu(&mut self, peer: Ipv6Addr, now: Instant) {
        let cap = |control: &Self| {
            control
                .shared
                .table
                .with_overlay(&peer, |t| t.payload_cap())
        };
        let before = cap(self);
        self.set_path_limits(peer);
        if let (true, Some(before), Some(after)) = (self.relay.am_relay, before, cap(self))
            && after < before
        {
            self.report_relay_too_big(peer, after, now);
        }
    }

    /// As a relay: our tunnel to `peer` now takes payloads of at most
    /// `cap` bytes. Tell the nodes with a relay connection to or from it
    /// right away, without waiting for a datagram that's too big (see
    /// "Through Relays" in docs/wire-format.md).
    fn report_relay_too_big(&mut self, peer: Ipv6Addr, cap: usize, now: Instant) {
        let message = Message::RelayTooBig {
            overlay: peer,
            size: u16::try_from(cap.saturating_sub(RELAY_HEADER_LEN)).unwrap_or(u16::MAX),
        };
        for partner in self.shared.relay.partners(peer) {
            self.send_message(partner, &message, now);
        }
    }

    fn set_path_limits(&self, peer: Ipv6Addr) {
        let Some(p) = self.peers.get(&peer) else {
            return;
        };
        for info in &p.tunnels {
            let endpoint = info.tunnel.endpoint();
            let key = path_key(endpoint);
            let limit = p
                .pmtu
                .paths
                .iter()
                .find(|path| path.key == key)
                .and_then(|path| path.mtu.limit());
            info.tunnel.set_path_limit(&endpoint, limit);
        }
    }

    /// Send a round of Probes through the tunnel to `peer`, at `endpoint`,
    /// each padded to its size.
    fn send_pmtu_probes(
        &mut self,
        peer: Ipv6Addr,
        endpoint: Endpoint,
        probes: &[pmtu::Probe],
        now: Instant,
    ) {
        let tick = self.tick(now);
        let Some(mut output) = Output::new(self.shared.output_pool) else {
            return;
        };
        self.shared.table.with_overlay(&peer, |t| {
            for probe in probes {
                let mut payload = Message::Probe {
                    seq: Some(probe.seq),
                }
                .encode();
                if probe.size > payload.len() {
                    payload.resize(probe.size, 0);
                }
                seal_payload_to(
                    &self.shared.table,
                    t,
                    endpoint,
                    &payload,
                    false,
                    &mut output,
                    tick,
                );
            }
        });
        self.io.send_data(output);
    }

    /// `peer` acknowledged the Probe `seq`.
    fn probe_acked(&mut self, peer: Ipv6Addr, seq: u32, now: Instant) {
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        let done = p
            .pmtu
            .paths
            .last_mut()
            .is_some_and(|path| path.mtu.ack(seq, now) && path.mtu.round_done(now));
        if done {
            // on to the next round right away
            self.update_pmtu(peer, now);
        }
    }

    /// Rounds of path MTU discovery that are due.
    fn pmtu_timeouts(&mut self, now: Instant) {
        let due: Vec<Ipv6Addr> = self
            .peers
            .iter()
            .filter(|(_, p)| {
                p.pmtu
                    .paths
                    .last()
                    .and_then(|path| path.mtu.deadline())
                    .is_some_and(|t| now >= t)
            })
            .map(|(&peer, _)| peer)
            .collect();
        for peer in due {
            self.update_pmtu(peer, now);
        }
    }

    /// A datagram we sent to `dst` was too big for a path that takes IP
    /// packets of at most `mtu` bytes (see `ControlEvent::TooBig`). Errors
    /// from our own interface count right away. One from the network can't
    /// be authenticated: it only starts a round of Probes early (see
    /// `PathMtu::suspect`), and only if it quotes a packet of one of our
    /// tunnels to `dst`, which keeps strangers from starting rounds on
    /// every tunnel.
    fn too_big(&mut self, dst: SocketAddr, mtu: usize, quote: &[u8], local: bool, now: Instant) {
        let quoted = (quote.len() >= 16 && quote[0] == OUTER_PACKET_TYPE_DATA).then(|| {
            (
                u32::from_le_bytes(quote[4..8].try_into().unwrap()),
                u64::from_le_bytes(quote[8..16].try_into().unwrap()),
            )
        });
        // IPv4 errors that arose locally have no port
        let to_dst = |remote: SocketAddr| {
            remote == dst || (local && dst.port() == 0 && remote.ip() == dst.ip())
        };
        let headers = if dst.is_ipv4() { 20 + 8 } else { 40 + 8 };
        let limit = mtu.saturating_sub(headers + DATA_OVERHEAD);
        let mut hit: Vec<(Ipv6Addr, Endpoint)> = Vec::new();
        for (&peer, p) in &self.peers {
            for info in &p.tunnels {
                let t = &info.tunnel;
                let endpoint = t.endpoint();
                let Some(remote) = endpoint.remote() else {
                    continue;
                };
                // a counter sent in the last few seconds: what a router
                // quotes is a packet that just passed it
                let ours = local
                    || quoted.is_some_and(|(id, counter)| {
                        id == t.remote_id().raw()
                            && (info.counter_marks[0]..t.next_counter()).contains(&counter)
                    });
                if to_dst(remote) && ours && !hit.iter().any(|(q, _)| *q == peer) {
                    hit.push((peer, endpoint));
                }
            }
        }
        for (peer, endpoint) in hit {
            if local {
                self.path_too_big(peer, endpoint, limit, now);
            } else {
                self.path_suspect(peer, endpoint, limit, now);
            }
        }
    }

    /// A Packet Too Big from the network says the path to `peer` at
    /// `endpoint` takes payloads of at most `limit`: probe it soon.
    fn path_suspect(&mut self, peer: Ipv6Addr, endpoint: Endpoint, limit: usize, now: Instant) {
        let key = path_key(endpoint);
        let Some(path) = self.peers.get_mut(&peer).and_then(|p| p.pmtu.path(&key)) else {
            // a path we never probed: its first round comes anyway
            return;
        };
        if path.mtu.suspect(limit, now) {
            log::debug!(
                peer:% = peer.to_canonical(),
                addr:% = endpoint,
                limit = limit;
                "packet too big, probing"
            );
            self.update_pmtu(peer, now);
        }
    }

    /// The relay `relay` says that its tunnel to `peer` takes inner
    /// datagrams of at most `size` bytes. It counts if our tunnel to `peer`
    /// goes through that relay: like a Packet Too Big, which the relay
    /// tunnel authenticates (and the relay could drop the datagrams anyway).
    fn relay_too_big(&mut self, relay: Ipv6Addr, peer: Ipv6Addr, size: usize, now: Instant) {
        let endpoint = self.shared.table.with_overlay(&peer, |t| t.endpoint());
        let Some(endpoint @ Endpoint::Relay { relay: r, peer: p }) = endpoint else {
            return;
        };
        if r == relay && p == peer {
            self.path_too_big(peer, endpoint, size.saturating_sub(DATA_OVERHEAD), now);
        }
    }

    /// The path to `peer` at `endpoint` takes payloads of at most `limit`.
    fn path_too_big(&mut self, peer: Ipv6Addr, endpoint: Endpoint, limit: usize, now: Instant) {
        let key = path_key(endpoint);
        let max = self.path_max(&endpoint);
        let config = self.pmtu_config.clone();
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        if p.pmtu.path(&key).is_none() {
            if p.pmtu.paths.len() >= MAX_PMTU_PATHS {
                p.pmtu.paths.remove(0);
            }
            // not the current path: the next update moves it last
            p.pmtu.paths.insert(
                0,
                PmtuPath {
                    key,
                    mtu: PathMtu::new(config, max, now),
                },
            );
        }
        let path = p.pmtu.path(&key).unwrap();
        if path.mtu.hint(limit, now) {
            log::debug!(
                peer:% = peer.to_canonical(),
                addr:% = endpoint,
                limit = limit;
                "packet too big"
            );
            self.apply_pmtu(peer, now);
            self.update_pmtu(peer, now);
        }
    }

    // --- timers --------------------------------------------------------

    pub fn handle_timeouts(&mut self, now: Instant) {
        let changed = self.names.poll(now);
        self.addresses_changed(changed, now);
        let ids: Vec<HandshakeId> = self.sessions.keys().copied().collect();
        for id in ids {
            // it may have gone with another one
            let Some(session) = self.sessions.get_mut(&id) else {
                continue;
            };
            session.transport.handle_timeout(now);
            if self.shrink_handshake(&id, now) {
                continue;
            }
            self.add_websocket(&id, now);
            let session = self.sessions.get_mut(&id).unwrap();
            let failed = session.transport.has_failed();
            let finished = match session.role {
                Role::Initiating { .. } => session.transport.is_done(),
                Role::Responding => session
                    .finished_at
                    .is_some_and(|t| now >= t + self.timers.linger),
            };
            self.flush(&id, now);
            if failed {
                let session = &self.sessions[&id];
                // a candidate that acknowledged message 1 and went quiet:
                // go on with the others (see `HandshakeTransport::stalled`)
                let stalled = session.transport.stalled();
                match session.role {
                    Role::Initiating { .. } if session.tunnel_id.is_some() => {
                        self.count_failure(&id, "no answer");
                    }
                    // the tunnel is up, only the acknowledgement of message 3
                    // is missing (see `fail`)
                    Role::Initiating { .. } => {}
                    // counted when it failed
                    Role::Responding if session.spent => {}
                    Role::Responding => self.handshake_counters.refuse("no message 3"),
                }
                if let Some(endpoint) = stalled {
                    log::debug!(addr:% = endpoint; "handshake: no answer after the acknowledgement");
                }
                self.fail(&id, stalled, now);
            } else if finished {
                self.finish(&id);
            }
        }
        self.lighthouse_timeouts(now);
        self.relay_timeouts(now);
        self.probe_timeouts(now);
        self.pmtu_timeouts(now);
        if now >= self.next_expiry {
            let conntrack = &self.shared.conntrack;
            for dropped in conntrack.expire(self.tick(now)) {
                crate::limited!(
                    log::Level::Warn,
                    peer:% = dropped.peer.to_canonical(),
                    packets = dropped.packets,
                    tracked = conntrack.len(),
                    max = conntrack.max(),
                    opened_by_peer = dropped.opened,
                    max_per_peer = conntrack.max_per_peer();
                    "connection tracking full, new connections dropped"
                );
            }
            self.shared.relay.expire(self.tick(now));
            self.next_expiry = now + self.timers.conntrack_expiry;
        }
        if self.gateways.due || now >= self.next_scan {
            self.check_gateways(now);
        }
        if now >= self.next_scan {
            self.scan(now);
            self.update_hostnames();
            self.next_scan = now + self.timers.scan;
        }
    }

    // --- lighthouses ----------------------------------------------------

    /// Send a control message through the current tunnel to `peer`.
    /// Returns `false` if there is none.
    fn send_message(&mut self, peer: Ipv6Addr, message: &Message, now: Instant) -> bool {
        let tick = self.tick(now);
        let payload = message.encode();
        let Some(mut output) = Output::new(self.shared.output_pool) else {
            return false;
        };
        let sealed = self.shared.table.with_overlay(&peer, |t| {
            seal_payload(&self.shared.table, t, &payload, &mut output, tick)
        });
        if sealed == Some(true) {
            self.io.send_data(output);
            true
        } else {
            false
        }
    }

    fn handle_message_event(&mut self, tunnel: TunnelId, body: &[u8], now: Instant) {
        let Some(from) = self.shared.table.with_id(tunnel, |t| t.peer_overlay()) else {
            return;
        };
        let Some(message) = Message::decode(body) else {
            return;
        };
        match message {
            Message::Report {
                addrs,
                relays,
                interval,
            } if self.lighthouse.am_lighthouse => {
                // a few missed Reports, then the node is gone
                let lasts = Duration::from_secs(interval.into())
                    .clamp(Duration::from_secs(1), MAX_REPORT_INTERVAL)
                    * REPORTS_UNTIL_EXPIRY;
                self.records.insert(
                    from,
                    Record {
                        addrs,
                        relays,
                        expires: now + lasts,
                    },
                );
                self.index_segments(from);
                // where the Report came from (each authenticated datagram
                // moves the tunnel's endpoint there)
                let addr = self
                    .shared
                    .table
                    .with_id(tunnel, |t| t.endpoint().remote())
                    .flatten();
                self.send_message(from, &Message::ReportAck { addr }, now);
            }
            Message::SegmentQuery { segment } if self.lighthouse.am_lighthouse => {
                self.answer_segment_query(from, segment, now);
            }
            Message::SegmentAnswer { segment, members } if self.is_lighthouse(from) => {
                self.segment_answer(from, segment, members, now);
            }
            Message::ReportAck { addr } if self.is_lighthouse(from) => {
                self.report_acks.insert(from, ReportAck { at: now, addr });
            }
            Message::Query { overlay, connect } if self.lighthouse.am_lighthouse => {
                // asked for any of the node's addresses
                let node = self.resolve(overlay);
                let addrs = self.locate(node);
                let relays = self.relays_of(node);
                let direct = !addrs.is_empty();
                let known = direct || !relays.is_empty();
                let answer = Message::Answer {
                    overlay,
                    node,
                    addrs,
                    relays,
                };
                self.send_message(from, &answer, now);
                // the requester's handshake is on its way: let the target
                // open its NAT for it; or, with `connect`, the requester
                // can't reach it: have the target connect (see "Reverse
                // Connects")
                if ((direct && !connect) || (known && connect))
                    && node != self.shared.our_overlay
                    && self.punch_budget(from, node, now)
                {
                    // a requester that asks to be connected to can't take
                    // UDP: only its relays are any use, and its addresses
                    // would only be somewhere to send to
                    let (addrs, relays) = if connect {
                        (Vec::new(), self.relays_of(from))
                    } else {
                        (self.locate(from), Vec::new())
                    };
                    let punch = Message::Punch {
                        overlay: from,
                        addrs,
                        relays,
                        connect,
                    };
                    self.send_message(node, &punch, now);
                }
            }
            Message::Answer {
                overlay,
                node,
                addrs,
                relays,
            } if self.is_lighthouse(from) => {
                self.handle_answer(from, overlay, node, addrs, relays, now);
            }
            Message::RelayRegister if self.relay.am_relay => {
                if self.registrations.insert(from, now).is_none() {
                    self.shared.relay.targets.pin().insert(from);
                }
            }
            Message::RelayRegister => {
                self.send_message(from, &Message::NotARelay, now);
            }
            Message::NotARelay if self.is_relay(from) => {
                // once, not on every registration
                if self.not_relays.insert(from) {
                    log::warn!(
                        relay:% = from.to_canonical();
                        "configured as our relay, but isn't one (am_relay is off there)"
                    );
                }
            }
            Message::Close => self.handle_close(from, tunnel, now),
            Message::ProbeAck { seq } => {
                self.probe_acked(from, seq, now);
                self.gateway_changed(from);
            }
            Message::RelayTooBig { overlay, size } => {
                self.relay_too_big(from, overlay, size.into(), now);
            }
            Message::Punch {
                overlay,
                addrs,
                relays,
                connect,
            } if self.is_lighthouse(from) => {
                // with a tunnel: the requester looks for a direct path, or a
                // local one if it's direct already, and authenticated Probes
                // open our NAT (or firewall) as well as PUNCH packets (see
                // "Hole Punching")
                match self.path_to(overlay) {
                    // a requester that asks to be connected to can't take
                    // UDP: its relays only (lighthouses up to 0.2.2 still
                    // send addresses)
                    None if connect => self.reverse_connect(overlay, relays, now),
                    None => self.punch(addrs, now),
                    Some(Path::Indirect) => {
                        // our own rounds come later: the requester's Query
                        // just did what a round would
                        self.start_probing(overlay, now + self.timers.probe_round, now);
                        self.probe_addrs(overlay, addrs, now);
                    }
                    Some(Path::Direct) => {
                        if self.probe_local(overlay, now) {
                            self.probe_addrs(overlay, addrs, now);
                        }
                    }
                    Some(Path::Local) => {}
                }
            }
            _ => {}
        }
    }

    /// `from` removed `tunnel`: remove it too. Without any tunnel left to
    /// it, a lighthouse forgets its report and a relay its registration
    /// (a restarted node reports and registers again).
    fn handle_close(&mut self, from: Ipv6Addr, tunnel: TunnelId, now: Instant) {
        let Some(index) = self
            .peers
            .get(&from)
            .and_then(|p| p.tunnels.iter().position(|t| t.tunnel.id() == tunnel))
        else {
            return;
        };
        let t = &self.peers[&from].tunnels[index].tunnel;
        // one that carried nothing may just have expired there
        let used = t.last_tx_data().max(t.last_rx_data()) + ticks(self.timers.rekey_margin)
            >= self.tick(now);
        self.remove_tunnel(from, index, "closed by the peer");
        if used && self.peers.get(&from).is_none_or(|p| p.tunnels.is_empty()) {
            self.gateway_gone(from);
        }
        if self.peers.get(&from).is_none_or(|p| p.tunnels.is_empty()) {
            self.records.remove(&from);
            if self.registrations.remove(&from).is_some() {
                self.shared.relay.targets.pin().remove(&from);
            }
        }
    }

    /// Tell the peer of `tunnel` that we're removing it (see
    /// `Message::Close`). Sent once: if it's lost, the peer finds out when
    /// the tunnel goes dead.
    fn send_close(&mut self, tunnel: TunnelId, now: Instant) {
        let tick = self.tick(now);
        let payload = Message::Close.encode();
        let Some(mut output) = Output::new(self.shared.output_pool) else {
            return;
        };
        let sealed = self.shared.table.with_id(tunnel, |t| {
            seal_payload(&self.shared.table, t, &payload, &mut output, tick)
        });
        if sealed == Some(true) {
            self.io.send_data(output);
        }
    }

    /// The network under the node changed, e.g. a phone moved from Wi-Fi
    /// to mobile data, and our address with it:
    /// - packets leave from the address the kernel chooses, not one that
    ///   may be gone (the peer's answers show which one it reaches);
    /// - every tunnel carries a keepalive, which moves it to our new
    ///   address on the peer's side (it follows authenticated packets)
    ///   now, not only when we next send data;
    /// - path MTU discovery starts over, the paths being new;
    /// - better paths are looked for afresh, e.g. to peers in the network
    ///   we joined;
    /// - the lighthouses hear of our new address.
    pub fn network_changed(&mut self, now: Instant) {
        let tick = self.tick(now);
        let mut tunnels = 0;
        for peer in self.peers.keys().copied().collect::<Vec<_>>() {
            let p = self.peers.get_mut(&peer).unwrap();
            p.pmtu.paths.clear();
            p.probing = None;
            for info in &p.tunnels {
                let t = &info.tunnel;
                if let Endpoint::Udp(udp) = t.endpoint()
                    && udp.local.is_some()
                {
                    t.set_endpoint(Endpoint::Udp(UdpEndpoint::from(udp.remote)));
                }
                if let Some(mut output) = Output::new(self.shared.output_pool)
                    && seal_payload(&self.shared.table, t, &[], &mut output, tick)
                {
                    self.io.send_data(output);
                    tunnels += 1;
                }
            }
            self.update_pmtu(peer, now);
        }
        // our WebSocket connections went out through the old network: they
        // close, and their tunnels come back over the new one (UDP first)
        for &id in self.streams.keys() {
            self.io.stream_command(StreamCommand::Close { id });
        }
        self.next_report = now;
        // where the lighthouses saw us was the old network
        self.report_acks.clear();
        self.failed_paths.clear();
        // before we ask for the peers: they hear from the lighthouses where
        // we are, and open their firewalls for us there
        self.lighthouse_timeouts(now);
        for peer in self.peers.keys().copied().collect::<Vec<_>>() {
            self.start_probing(peer, now, now);
            self.look_for_local_path(peer, now);
        }
        self.gateways.network_changed();
        log::debug!(tunnels; "network changed: told the peers");
    }

    /// Show the WebSocket thread's counters in `status`.
    pub fn watch_websocket(&mut self, stats: Arc<SharedWebSocketStats>) {
        self.websocket_stats = Some(stats);
    }

    /// Show these sinks' counters in `status`.
    pub fn watch_sinks(&mut self, udp: Vec<Arc<UdpSinkStats>>, tun: Vec<Arc<TunSinkStats>>) {
        self.udp_sinks = udp;
        self.tun_sinks = tun;
    }

    fn counters(&self) -> Counters {
        let mut receive = self.rx_stats;
        let mut send = self.tx_stats;
        for worker in self.shared.counters.iter() {
            receive += worker.rx.load();
            send += worker.tx.load();
        }
        let load = |a: &std::sync::atomic::AtomicU64| a.load(std::sync::atomic::Ordering::Relaxed);
        let conntrack = &self.shared.conntrack;
        Counters {
            receive,
            send,
            udp_sent: self.udp_sinks.iter().map(|s| load(&s.sent_groups)).sum(),
            udp_errors: self.udp_sinks.iter().map(|s| load(&s.errors)).sum(),
            tun_written: self.tun_sinks.iter().map(|s| load(&s.written)).sum(),
            tun_errors: self.tun_sinks.iter().map(|s| load(&s.errors)).sum(),
            conntrack: ConntrackCounters {
                entries: conntrack.len() as u64,
                max: conntrack.max() as u64,
                full: load(&conntrack.full),
            },
            handshakes: self.handshake_counters.clone(),
            websocket: self
                .websocket_stats
                .as_ref()
                .map(|s| s.load())
                .unwrap_or_default(),
        }
    }

    fn firewall_status(&self, now: Instant) -> FirewallStatus {
        let c = &self.rule_counters;
        let rules = |rules: &[crate::dataplane::firewall::Rule], counts: &[HitCounts]| {
            rules
                .iter()
                .zip(counts)
                .map(|(rule, counts)| RuleStatus {
                    rule: rule.to_string(),
                    counts: counts.into(),
                })
                .collect()
        };
        FirewallStatus {
            since: now.saturating_duration_since(self.rules_since).as_secs(),
            inbound: rules(&self.rules.inbound, &c.inbound),
            outbound: rules(&self.rules.outbound, &c.outbound),
            open_outbound: !self.rules.outbound.iter().any(|r| r.local.is_none()),
            reject_inbound: self.rules.reject_inbound,
            reject_outbound: self.rules.reject_outbound,
            implicit_inbound: (&c.implicit[0]).into(),
            implicit_outbound: (&c.implicit[1]).into(),
            earlier_inbound: (&c.earlier[0]).into(),
            earlier_outbound: (&c.earlier[1]).into(),
        }
    }

    /// The name in the certificate of `peer`'s tunnel, if there is one.
    fn peer_name(&self, peer: Ipv6Addr) -> Option<String> {
        let p = self.peers.get(&peer)?;
        Some(p.sending()?.peer_certificate.tbs().name.clone())
    }

    /// The lighthouse's records, for `weft status hostmap`.
    pub fn hostmap(&self, now: Instant) -> Hostmap {
        let mut nodes: Vec<(Ipv6Addr, &Record)> =
            self.records.iter().map(|(&a, r)| (a, r)).collect();
        nodes.sort_by_key(|&(a, _)| a);
        Hostmap {
            lighthouse: self.lighthouse.am_lighthouse,
            nodes: nodes
                .into_iter()
                .map(|(address, record)| HostmapEntry {
                    address: address.to_canonical().to_string(),
                    name: self.peer_name(address),
                    // what queries get: also where the node's tunnel is
                    addresses: self
                        .locate(address)
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                    relays: record
                        .relays
                        .iter()
                        .map(|r| r.to_canonical().to_string())
                        .collect(),
                    expires_in: record.expires.saturating_duration_since(now).as_secs(),
                })
                .collect(),
        }
    }

    /// `peer`'s connections in conntrack, for `weft status conntrack`.
    pub fn conntrack_status(&self, peer: Ipv6Addr, now: Instant) -> ConntrackStatus {
        use crate::dataplane::firewall::{EARLIER, IMPLICIT};
        let peer = self.resolve(peer);
        let generation = self.rule_counters.generation;
        let connections = self
            .shared
            .conntrack
            .connections(peer, self.tick(now), generation)
            .into_iter()
            .map(|t| {
                let ports = matches!(t.proto, 6 | 17);
                let end = |addr: std::net::IpAddr, port: u16| {
                    if ports {
                        SocketAddr::new(addr, port).to_string()
                    } else {
                        addr.to_string()
                    }
                };
                let rules = if t.by_peer {
                    &self.rules.inbound
                } else {
                    &self.rules.outbound
                };
                let rule = match t.rule {
                    None | Some(EARLIER) => "earlier".into(),
                    Some(IMPLICIT) => "implicit".into(),
                    Some(slot) => rules
                        .get(usize::from(slot))
                        .map_or("earlier".into(), ToString::to_string),
                };
                Connection {
                    protocol: match t.proto {
                        6 => "tcp".into(),
                        17 => "udp".into(),
                        1 => "icmp".into(),
                        58 => "icmpv6".into(),
                        n => n.to_string(),
                    },
                    local: end(t.ends.local, t.local_port),
                    remote: end(t.ends.remote, t.remote_port),
                    id: matches!(t.proto, 1 | 58).then_some(t.local_port),
                    opened_by: if t.by_peer { "peer" } else { "us" }.into(),
                    state: t.state.into(),
                    rule,
                    idle: t.idle.into(),
                    expires_in: t.expires_in.into(),
                }
            })
            .collect();
        ConntrackStatus {
            peer: peer.to_canonical().to_string(),
            connections,
        }
    }

    /// The relay's registrations and connections, for `weft status relay`.
    pub fn relay_status(&self, now: Instant) -> RelayStatus {
        let mut registered: Vec<(Ipv6Addr, Instant)> =
            self.registrations.iter().map(|(&a, &t)| (a, t)).collect();
        registered.sort_by_key(|&(a, _)| a);
        let second = self.tick(now) / crate::dataplane::firewall::TICKS_PER_SECOND;
        let mut connections = self.shared.relay.connections();
        connections.sort();
        let counters = self.counters();
        RelayStatus {
            relay: self.relay.am_relay,
            registered: registered
                .into_iter()
                .map(|(address, at)| Registered {
                    address: address.to_canonical().to_string(),
                    name: self.peer_name(address),
                    registered_ago: now.saturating_duration_since(at).as_secs(),
                })
                .collect(),
            connections: connections
                .into_iter()
                .map(|(from, to, seen)| RelayConnection {
                    from: from.to_canonical().to_string(),
                    to: to.to_canonical().to_string(),
                    idle: second.saturating_sub(u64::from(seen)),
                })
                .collect(),
            forwarded: counters.receive.relayed,
            dropped: counters.receive.relay_dropped,
        }
    }

    /// A snapshot of the node and its peers, for `weft status`.
    pub fn status(&self, now: Instant) -> Status {
        let tick = self.tick(now);
        // seconds since a data-plane tick
        let ago = |then: u64| ticks_to_secs(tick.saturating_sub(then));
        let seconds = |since: Instant| now.saturating_duration_since(since).as_secs();
        let tbs = self.identity.certificate.tbs();
        let node = NodeInfo {
            name: tbs.name.clone(),
            addresses: tbs.addresses.iter().map(ToString::to_string).collect(),
            groups: tbs.groups.clone(),
            certificate_id: hex(self.identity.certificate.id()),
            certificate_expires: self
                .identity
                .certificate
                .valid_until(&self.identity.anchors),
            lighthouse: self.lighthouse.am_lighthouse,
            relay: self.relay.am_relay,
            listen: None,
            advertised: self
                .reported_addrs()
                .iter()
                .map(ToString::to_string)
                .collect(),
            psk: self.identity.psk.send.as_ref().map(|p| hex(p.id())),
            require_psk: self.identity.psk.require,
            report_interval: self
                .reports_to_lighthouses()
                .then_some(self.lighthouse.report_interval)
                .flatten()
                .map(|i| i.as_secs()),
        };
        // our lighthouses and relays even without a tunnel
        let addrs: BTreeSet<Ipv6Addr> = self
            .peers
            .keys()
            .copied()
            .chain(self.lighthouse.lighthouses.iter().map(|&l| self.resolve(l)))
            .chain(self.relay.relays.iter().map(|&r| self.resolve(r)))
            .collect();
        let peers = addrs
            .into_iter()
            .map(|addr| {
                let ack = self.report_acks.get(&addr);
                let mut status = PeerStatus {
                    address: addr.to_canonical().to_string(),
                    report_acknowledged: ack.map(|a| seconds(a.at)),
                    seen_as: ack.and_then(|a| a.addr).map(|a| a.to_string()),
                    lighthouse: self.is_lighthouse(addr),
                    relay: self.is_relay(addr),
                    state: if self.unreachable.contains(&addr) {
                        PeerState::Unreachable
                    } else {
                        PeerState::Down
                    },
                    ..PeerStatus::default()
                };
                let Some(p) = self.peers.get(&addr) else {
                    return status;
                };
                if !p.tunnels.is_empty() {
                    status.state = PeerState::Up;
                } else if !p.initiating.is_empty() {
                    status.state = PeerState::Connecting;
                }
                status.known_addresses = p.addrs.iter().map(ToString::to_string).collect();
                status.known_relays = p
                    .relays
                    .iter()
                    .map(|r| r.to_canonical().to_string())
                    .collect();
                status.probing = p.probing.is_some();
                status.tunnels = p.tunnels.len();
                status.up_for = p.up_since.map(seconds);
                status.handshake_ago = p.tunnels.iter().map(|t| seconds(t.established)).min();
                status.received_ago = p.tunnels.iter().map(|t| ago(t.tunnel.last_rx())).min();
                status.sent_ago = p.tunnels.iter().map(|t| ago(t.tunnel.last_tx())).min();
                if !p.tunnels.is_empty() {
                    let mut traffic = p.retired;
                    for t in &p.tunnels {
                        traffic += t.tunnel.traffic();
                    }
                    status.traffic = Some(traffic.into());
                }
                if let Some(t) = p.sending() {
                    let tbs = t.peer_certificate.tbs();
                    status.name = Some(tbs.name.clone());
                    status.addresses = tbs.addresses.iter().map(ToString::to_string).collect();
                    status.groups = tbs.groups.clone();
                    status.certificate_id = Some(hex(t.peer_certificate.id()));
                    status.certificate_expires = Some(t.valid_until);
                    status.path = Some(t.tunnel.endpoint().to_string());
                    status.path_mtu = t.tunnel.path_limit();
                    status.suite = Some(t.suite.name().into());
                    status.aead = Some(t.aead.name().into());
                    status.psk = Some(t.psk);
                    status.initiator = Some(t.initiator);
                }
                status
            })
            .collect();
        let mut traffic = self.retired;
        for t in self.peers.values().flat_map(|p| &p.tunnels) {
            traffic += t.tunnel.traffic();
        }
        Status {
            version: env!("CARGO_PKG_VERSION").into(),
            uptime: seconds(self.started),
            node,
            traffic: traffic.into(),
            counters: self.counters(),
            firewall: self.firewall_status(now),
            reloaded: self.reloaded.map(seconds),
            reload_failed: self.reload_failed.as_ref().map(|(at, e)| ReloadFailure {
                ago: seconds(*at),
                error: e.clone(),
            }),
            enrollment: self.enrollment.clone(),
            routes: self.gateway_status(),
            // the resolver's thread adds it (see `Node::status`)
            dns: None,
            peers,
        }
    }

    /// Shutting down: tell the peer of every tunnel, so that they don't
    /// keep sending into them until they go dead (with a restart, their
    /// packets would get lost for that long). The tunnels stay until the
    /// process exits.
    ///
    /// The relayed ones first: a relay forwards nothing for us any more
    /// once it got the Close for its own tunnel.
    pub fn shutdown(&mut self, now: Instant) {
        let (relayed, direct): (Vec<_>, Vec<_>) = self
            .peers
            .values()
            .flat_map(|p| p.tunnels.iter().map(|t| &t.tunnel))
            .partition(|t| t.endpoint().is_relayed());
        let tunnels: Vec<TunnelId> = relayed.iter().chain(&direct).map(|t| t.id()).collect();
        for &id in &tunnels {
            self.send_close(id, now);
        }
        log::debug!(count = tunnels.len(); "closed all tunnels");
    }

    /// Lighthouse: where a node can be reached. First the endpoint of our
    /// tunnel to it (what its NAT shows to the world), then its reported
    /// addresses, then static ones.
    fn locate(&self, overlay: Ipv6Addr) -> Vec<SocketAddr> {
        let mut addrs = Vec::new();
        let mut add = |addr: SocketAddr| {
            if !addrs.contains(&addr) && addrs.len() < MAX_ADDRS {
                addrs.push(addr);
            }
        };
        if let Some(endpoint) = self.shared.table.with_overlay(&overlay, |t| t.endpoint())
            && let Some(remote) = endpoint.remote()
        {
            add(remote);
        }
        for &addr in self
            .records
            .get(&overlay)
            .into_iter()
            .flat_map(|r| &r.addrs)
        {
            add(addr);
        }
        for addr in self.host_addrs(overlay) {
            add(addr);
        }
        addrs
    }

    /// Ask all lighthouses for `overlay`; connect to those we have no
    /// tunnel to (the query is sent once the tunnel is up).
    fn query(&mut self, overlay: Ipv6Addr, now: Instant) {
        if let Some(lookup) = self.lookups.get_mut(&overlay) {
            lookup.next_query = now + self.timers.query_retry;
        }
        // only for a peer we'd reach through its relays: a relay is only
        // reached directly (see `need_tunnel_via`)
        let connect =
            self.reverse_connects() && self.lookups.get(&overlay).is_some_and(|l| l.relayed);
        for lighthouse in self.lighthouse.lighthouses.clone() {
            if !self.send_message(lighthouse, &Message::Query { overlay, connect }, now) {
                self.need_tunnel(lighthouse, now);
            }
        }
    }

    fn handle_answer(
        &mut self,
        lighthouse: Ipv6Addr,
        overlay: Ipv6Addr,
        node: Ipv6Addr,
        addrs: Vec<SocketAddr>,
        relays: Vec<Ipv6Addr>,
        now: Instant,
    ) {
        if node != overlay && self.lookups.contains_key(&overlay) {
            // a lighthouse's word only, until the node's certificate shows
            // the address (`learn_aliases` drops the alias at the handshake
            // otherwise): with a tunnel up, we have the certificate already.
            // Else a lighthouse could make another node stand in for a
            // relay or lighthouse we name by such an address
            if self
                .shared
                .table
                .with_overlay(&node, |t| {
                    !t.addresses().iter().any(|&a| to_mapped(a) == overlay)
                })
                .unwrap_or(false)
            {
                crate::limited!(
                    log::Level::Warn,
                    lighthouse:% = lighthouse.to_canonical(),
                    addr:% = overlay.to_canonical(),
                    node:% = node.to_canonical();
                    "lighthouse named a node for an address its certificate doesn't have"
                );
                return;
            }
            // we asked for another of the node's addresses: from now on,
            // it's handled by its overlay address
            if !self.add_unconfirmed_alias(overlay, node) {
                return;
            }
            self.move_pending(overlay, node);
            let lookup = self.lookups.remove(&overlay).unwrap();
            self.lookups
                .entry(node)
                .and_modify(|l| l.relayed &= lookup.relayed)
                .or_insert(lookup);
        }
        let overlay = node;
        let reverse = self.reverse_connects() && !self.connecting(overlay);
        let Some(lookup) = self.lookups.get_mut(&overlay) else {
            // not a lookup: a probing round asked for fresh addresses
            if self
                .peers
                .get(&overlay)
                .is_some_and(|p| p.probing.is_some())
            {
                let relays = self.usable_relays(overlay, relays);
                let p = self.peers.get_mut(&overlay).unwrap();
                if !relays.is_empty() {
                    p.relays = relays;
                }
                self.probe_addrs(overlay, addrs, now);
            }
            return;
        };
        // a relay is only reached directly, never through relays of its
        // own (see `need_tunnel_via`): an answer with only relays is no
        // better than none
        let relays = if lookup.relayed { relays } else { Vec::new() };
        if lookup.waiting {
            // another lighthouse's answer: the peer is on its way
            return;
        }
        if addrs.is_empty() && relays.is_empty() {
            lookup.unknown_to.insert(lighthouse);
            if lookup.unknown_to.len() == self.lighthouse.lighthouses.len() {
                self.lookups.remove(&overlay);
                self.unreachable(overlay, "unknown to the lighthouses");
            }
            return;
        }
        if lookup.relayed && reverse {
            // we can't reach the peer: the lighthouse asked it to connect to
            // us, which takes the queued packets once the tunnel is up
            lookup.waiting = true;
            lookup.deadline = now + REVERSE_CONNECT_WAIT;
            lookup.next_query = lookup.deadline;
            return;
        }
        self.lookups.remove(&overlay);
        if self.connecting(overlay) {
            return;
        }
        if self.shared.table.with_overlay(&overlay, |_| ()).is_some() {
            // the peer contacted us in the meantime
            self.flush_pending(overlay, now);
            return;
        }
        let same_place = self.same_place_as(lighthouse, &addrs);
        self.connect(overlay, addrs, relays, same_place, now);
    }

    /// Whether we ask peers to connect to us rather than connecting to
    /// them (see "Reverse Connects" in docs/wire-format.md): while all of
    /// our tunnels to lighthouses use WebSocket connections, so that we
    /// most likely can't send UDP at all.
    fn reverse_connects(&self) -> bool {
        let mut any = false;
        for &lighthouse in &self.lighthouse.lighthouses {
            let lighthouse = self.resolve(lighthouse);
            let stream = self
                .shared
                .table
                .with_overlay(&lighthouse, |t| matches!(t.endpoint(), Endpoint::Stream(_)));
            match stream {
                Some(true) => any = true,
                Some(false) => return false,
                None => {}
            }
        }
        any
    }

    /// A lighthouse asks us to connect to `requester`, which can't reach
    /// us, at `addrs` and through `relays` (its relays): as if we had asked
    /// for it and got them as the answer. Once per requester in
    /// `REVERSE_CONNECT_WAIT`, for at most `MAX_REVERSE_CONNECTS` at once.
    fn reverse_connect(&mut self, requester: Ipv6Addr, relays: Vec<Ipv6Addr>, now: Instant) {
        if relays.is_empty() {
            return;
        }
        if requester == self.shared.our_overlay || self.connecting(requester) {
            return;
        }
        if self
            .peers
            .get(&requester)
            .is_some_and(|p| !p.initiating.is_empty())
        {
            return;
        }
        // those that ended (handshakes included) don't count anymore
        let peers = &self.peers;
        self.reverse_connects.retain(|peer, &mut at| {
            now < at + REVERSE_CONNECT_WAIT
                || peers.get(peer).is_some_and(|p| !p.initiating.is_empty())
        });
        if self.reverse_connects.contains_key(&requester)
            || self.reverse_connects.len() >= MAX_REVERSE_CONNECTS
        {
            return;
        }
        self.reverse_connects.insert(requester, now);
        log::debug!(peer:% = requester.to_canonical(); "connecting to a peer that asked for it");
        self.connect(requester, Vec::new(), relays, false, now);
    }

    /// Lighthouse: whether `requester`'s Query may cause a Punch for
    /// `target` (see `PUNCH_BURST`).
    fn punch_budget(&mut self, requester: Ipv6Addr, target: Ipv6Addr, now: Instant) -> bool {
        let from = self.punches_from.get(&requester).map(|b| b.refilled(now));
        let to = self.punches_to.get(&target).map(|b| b.refilled(now));
        if from == Some(0) || to == Some(0) {
            crate::limited!(
                log::Level::Debug,
                requester:% = requester.to_canonical(),
                target:% = target.to_canonical();
                "too many Punches: answering without"
            );
            return false;
        }
        take_punch(&mut self.punches_from, requester, now)
            && take_punch(&mut self.punches_to, target, now)
    }

    /// Lighthouse: the relays a node reported, by their overlay addresses
    /// as far as we know them (the node may name them by other addresses,
    /// and report before it knows theirs). Others need the overlay
    /// addresses, which relayed datagrams carry.
    fn relays_of(&self, overlay: Ipv6Addr) -> Vec<Ipv6Addr> {
        self.records
            .get(&overlay)
            .into_iter()
            .flat_map(|r| &r.relays)
            .map(|&relay| self.resolve(relay))
            .collect()
    }

    /// Close the accepted WebSocket connections we kept that no tunnel
    /// or handshake uses anymore (see `kept_streams`): e.g. the tunnel was
    /// replaced, removed, or moved to UDP.
    fn close_unused_streams(&mut self) {
        if self.kept_streams.is_empty() {
            return;
        }
        let mut used: HashSet<StreamId> = HashSet::new();
        for p in self.peers.values() {
            for info in &p.tunnels {
                if let Endpoint::Stream(id) = info.tunnel.endpoint() {
                    used.insert(id);
                }
            }
        }
        for session in self.sessions.values() {
            for endpoint in session.transport.endpoints() {
                if let Endpoint::Stream(id) = endpoint {
                    used.insert(id);
                }
            }
        }
        let unused: Vec<StreamId> = self
            .kept_streams
            .iter()
            .filter(|id| !used.contains(id))
            .copied()
            .collect();
        for id in unused {
            // kept until the command is through: the WebSocket thread keeps
            // a connection marked kept open, and nothing else would close it
            // (the next scan tries again if the queue is full)
            if self.io.stream_command(StreamCommand::Close { id }) {
                self.kept_streams.remove(&id);
            }
        }
    }

    /// Tell the data plane which relayed datagrams we accept: anything
    /// through our own relays, and from the peers our handshakes and
    /// tunnels reach through a relay, through that relay.
    fn update_accepted_relays(&self) {
        let state = &self.shared.relay;
        let ours = self.our_relays();
        if **state.ours.load() != ours {
            state.ours.store(ours.into());
        }
        let mut paths = Vec::new();
        let session_paths = self
            .sessions
            .values()
            .flat_map(|s| s.transport.endpoints().collect::<Vec<_>>());
        let tunnel_paths = self
            .peers
            .values()
            .flat_map(|p| p.tunnels.iter().map(|t| t.tunnel.endpoint()));
        for path in session_paths.chain(tunnel_paths) {
            if let Endpoint::Relay { relay, peer } = path
                && !paths.contains(&(relay, peer))
            {
                paths.push((relay, peer));
            }
        }
        if **state.paths.load() != paths {
            state.paths.store(paths.into());
        }
    }

    /// Register with our relays periodically (which also keeps the tunnels
    /// to them in use); as a relay, forget nodes that stopped registering.
    fn relay_timeouts(&mut self, now: Instant) {
        if !self.relay.relays.is_empty() && now >= self.next_registration {
            let mut all = true;
            for relay in self.relay.relays.clone() {
                if !self.send_message(relay, &Message::RelayRegister, now) {
                    // registered once the tunnel is up
                    self.need_tunnel(relay, now);
                    all = false;
                }
            }
            // a relay we can't reach yet (e.g. not known to the lighthouses
            // yet, as it started after us) is tried again soon
            self.next_registration = now
                + if all {
                    self.timers.registration
                } else {
                    self.timers.lookup_timeout
                };
        }
        let expiry = self.timers.registration_expiry;
        let targets = self.shared.relay.targets.pin();
        self.registrations.retain(|node, registered| {
            let keep = now < *registered + expiry;
            if !keep {
                targets.remove(node);
            }
            keep
        });
    }

    /// Schedule hole punching packets to `addrs`.
    fn punch(&mut self, addrs: Vec<SocketAddr>, now: Instant) {
        for addr in addrs {
            if self.punches.len() >= MAX_PUNCHES {
                break;
            }
            if self.punches.iter().any(|p| p.addr == addr) {
                continue;
            }
            self.punches.push(Punch {
                addr,
                next: now,
                left: self.timers.punches,
            });
        }
        self.send_punches(now);
    }

    fn send_punches(&mut self, now: Instant) {
        for p in &mut self.punches {
            if now >= p.next && p.left > 0 {
                self.io.send_udp(&[OUTER_PACKET_TYPE_PUNCH], p.addr.into());
                p.left -= 1;
                p.next = now + self.timers.punch_interval;
            }
        }
        self.punches.retain(|p| p.left > 0);
    }

    fn report_to(&mut self, lighthouse: Ipv6Addr, now: Instant) {
        // only called when we report
        let Some(interval) = self.lighthouse.report_interval else {
            return;
        };
        let report = Message::Report {
            addrs: self.reported_addrs(),
            relays: self.our_relays(),
            // the lighthouse forgets us after a few missed Reports
            interval: u32::try_from(interval.as_secs()).unwrap_or(u32::MAX),
        };
        self.send_message(lighthouse, &report, now);
        self.query_segments(lighthouse, now);
    }

    fn lighthouse_timeouts(&mut self, now: Instant) {
        self.expire_segment_members(now);
        if let Some(interval) = self.lighthouse.report_interval
            && self.reports_to_lighthouses()
            && now >= self.next_report
        {
            self.next_report = now + interval;
            for lighthouse in self.lighthouse.lighthouses.clone() {
                if self
                    .shared
                    .table
                    .with_overlay(&lighthouse, |_| ())
                    .is_some()
                {
                    self.report_to(lighthouse, now);
                } else {
                    // reported once the tunnel is up
                    self.need_tunnel(lighthouse, now);
                }
            }
        }
        let expired: Vec<(Ipv6Addr, bool)> = self
            .lookups
            .iter()
            .filter(|(_, l)| now >= l.deadline)
            .map(|(&o, l)| (o, l.waiting))
            .collect();
        for (overlay, waiting) in expired {
            self.lookups.remove(&overlay);
            let reason = if waiting {
                "asked it to connect, but it didn't"
            } else {
                "no answer from the lighthouses"
            };
            self.unreachable(overlay, reason);
        }
        let retry: Vec<Ipv6Addr> = self
            .lookups
            .iter()
            .filter(|(_, l)| now >= l.next_query)
            .map(|(&o, _)| o)
            .collect();
        for overlay in retry {
            self.query(overlay, now);
        }
        self.send_punches(now);
        self.records.retain(|_, r| now < r.expires);
    }

    /// Check the lifecycle of all tunnels.
    fn scan(&mut self, now: Instant) {
        // full buckets are the same as none
        for budgets in [&mut self.punches_from, &mut self.punches_to] {
            budgets.retain(|_, b| b.refilled(now) < PUNCH_BURST);
        }
        self.update_accepted_relays();
        self.close_unused_streams();
        let unix = self.unix(now);
        self.claims.expire(unix);
        let tick = self.tick(now);
        let keepalive = ticks(self.timers.keepalive);
        let dead = ticks(self.timers.dead);
        let peers: Vec<Ipv6Addr> = self.peers.keys().copied().collect();
        for p in self.peers.values_mut() {
            for info in &mut p.tunnels {
                info.counter_marks.rotate_left(1);
                info.counter_marks[QUOTE_WINDOW - 1] = info.tunnel.next_counter();
            }
        }
        for &peer in &peers {
            // e.g. the peer fell back to a relay, and we followed
            self.start_probing(peer, now, now);
            // e.g. the tunnel moved to another path
            self.update_pmtu(peer, now);
        }
        for peer in peers {
            let mut index = self.peers.get(&peer).map_or(0, |p| p.tunnels.len());
            while index > 0 {
                index -= 1;
                // a handshake that only waits for the acknowledgement of
                // message 3 doesn't hold up a rekey
                let connecting = self.connecting(peer);
                let Some(p) = self.peers.get_mut(&peer) else {
                    break;
                };
                let info = &mut p.tunnels[index];
                let t = info.tunnel.clone();

                if now >= info.established + info.lifetime {
                    // the peer's lifetime may be longer: it would keep the
                    // tunnel (and every later one) until then
                    self.send_close(t.id(), now);
                    self.remove_tunnel(peer, index, "expired");
                    continue;
                }
                if unix > info.valid_until {
                    // the peer's clock may be behind: it would keep sending
                    // into a tunnel we no longer have
                    self.send_close(t.id(), now);
                    self.remove_tunnel(peer, index, "peer certificate expired");
                    continue;
                }
                if t.is_closed() {
                    self.remove_tunnel(peer, index, "closed");
                    continue;
                }

                // data from the responder confirms a rekeyed tunnel as well,
                // and acknowledges message 3 of any tunnel we initiated
                let awaiting_ack = info.initiator && self.sessions.contains_key(&info.handshake_id);
                if (!info.confirmed || awaiting_ack) && t.last_rx_data() > 0 {
                    let handshake_id = info.handshake_id;
                    self.confirm(peer, handshake_id);
                    continue;
                }

                // dead peer detection: data sent, but nothing came back
                if t.last_tx_data() > t.last_rx() {
                    match info.unanswered_since {
                        // nothing received since we started waiting
                        Some(since) if t.last_rx() < since => {
                            if tick >= since + dead {
                                self.path_failed(peer, t.endpoint(), now);
                                // a direct path may just have broken: try a
                                // relay first, for as long again
                                if self.fall_back(peer, &t, now) {
                                    let p = self.peers.get_mut(&peer).unwrap();
                                    p.tunnels[index].unanswered_since = Some(tick);
                                    continue;
                                }
                                self.remove_tunnel(peer, index, "peer not responding");
                                // the indices changed: the rest is checked
                                // in the next scan
                                self.remove_silent(peer, tick.saturating_sub(dead));
                                break;
                            }
                        }
                        // first unanswered data, or the peer sent something
                        // since: (re)start waiting
                        _ => info.unanswered_since = Some(tick),
                    }
                } else {
                    info.unanswered_since = None;
                }

                // keepalive: data received, but we've been silent
                if t.last_rx_data() > t.last_tx()
                    && tick >= t.last_tx() + keepalive
                    && let Some(mut output) = Output::new(self.shared.output_pool)
                    && seal_payload(&self.shared.table, &t, &[], &mut output, tick)
                {
                    self.io.send_data(output);
                }

                // rekey: the initiator, shortly before the end, if used;
                // either side when a key limit is close (see needs_rekey)
                let ending = now + info.rekey_margin >= info.established + info.lifetime;
                let used =
                    t.last_rx_data().max(t.last_tx_data()) + ticks(info.rekey_margin) >= tick;
                if !info.rekeyed
                    && !connecting
                    && ((info.initiator && ending && used) || t.needs_rekey(info.initiator))
                {
                    info.rekeyed = true;
                    // the current endpoint keeps its local address
                    self.rekey(peer, t.endpoint(), now);
                }
            }
        }
        // peers whose handshakes failed, once they may be tried again:
        // what we knew about them only served connecting, and the next
        // attempt looks it up afresh (`[hosts]`, lighthouses). Peers whose
        // last tunnel went are forgotten at once (`remove_tunnel`).
        self.peers.retain(|_, p| {
            !p.tunnels.is_empty()
                || !p.initiating.is_empty()
                || p.probing.is_some()
                || p.retry_at.is_some_and(|t| now < t)
        });
    }
}

// also for the stateful network fuzz target (tests/sim_fuzz.rs)
#[cfg(any(test, fuzzing))]
pub(crate) mod tests;
