//! The control thread: runs handshakes, installs and removes tunnels, and
//! manages their lifecycle (see `docs/wire-format.md`, "Handshake").
//!
//! It is the only writer of the tunnel table. Workers pass it handshake
//! packets, control messages and requests for tunnels through a channel;
//! everything else is driven by timers.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crossbeam_channel::Receiver;

use crate::{
    controlplane::{
        cert::Certificate,
        cookie::CookieJar,
        handshake::{
            Established, HandshakeError, Identity, Initiator, Responder, reject_reason_text,
            respond,
        },
        hosts::{Hosts, Lookups, Names, Resolved},
        message::{MAX_ADDRS, Message},
        packet::{
            Body, FRAGMENT_PAYLOAD, HandshakeId, Header, NO_COOKIE, NO_RESPONDER_ID, Packet,
            ResponderId,
        },
        transport::{self, HandshakeTransport},
    },
    dataplane::{
        endpoint::{Endpoint, UdpEndpoint},
        firewall::Rules,
        gro::Coalescer,
        pipeline::{ControlEvent, Output, Sink},
        relay::{FORWARD, push_wrapped},
        rx::{RxContext, RxStats, handle_datagram},
        table::IdAllocator,
        tun::TunSink,
        tunnel::{DataTunnel, DataTunnelParams, OUTER_PACKET_TYPE_PUNCH, TunnelId},
        tx::{TxContext, TxStats, process_tun_message, seal_payload},
        udp::UdpSink,
        worker::{Shared, TICK},
    },
};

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
    /// How often nodes report to the lighthouses.
    pub report: Duration,
    /// How long a lighthouse keeps a node's report.
    pub report_expiry: Duration,
    /// How often a lookup queries the lighthouses again.
    pub query_retry: Duration,
    /// How long a lookup waits for an answer.
    pub lookup_timeout: Duration,
    /// How many hole punching packets to send to each address, and how far
    /// apart.
    pub punches: u32,
    pub punch_interval: Duration,
    /// How often timed out connections are removed from conntrack.
    pub conntrack_expiry: Duration,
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
            report: Duration::from_secs(30),
            report_expiry: Duration::from_secs(90),
            query_retry: Duration::from_secs(1),
            lookup_timeout: Duration::from_secs(5),
            punches: 3,
            punch_interval: Duration::from_secs(1),
            conntrack_expiry: Duration::from_secs(10),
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
#[derive(Clone, Debug, Default)]
pub struct Lighthouses {
    /// Overlay addresses of the lighthouses.
    pub lighthouses: Vec<Ipv6Addr>,
    /// Whether we are a lighthouse ourselves.
    pub am_lighthouse: bool,
    /// Underlay addresses we report in addition to the one the lighthouses
    /// see (e.g. port forwardings).
    pub advertise: Vec<SocketAddr>,
}

/// Relay configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Relays {
    /// Overlay addresses of our relays, through which peers that can't
    /// reach us directly get through.
    pub relays: Vec<Ipv6Addr>,
    /// Whether we relay for others.
    pub am_relay: bool,
}

/// Everything configurable about the control thread.
pub struct Settings {
    /// Static underlay addresses and host names of peers.
    pub hosts: Hosts,
    pub lighthouse: Lighthouses,
    pub relay: Relays,
    /// Inbound firewall rules.
    pub rules: Rules,
    pub timers: Timers,
    /// The largest ciphertext the data plane sends.
    pub max_ciphertext_len: usize,
}

/// A new configuration for `Control::reload`.
pub struct Reload {
    pub identity: Identity,
    pub settings: Settings,
}

/// What the main thread tells the control thread.
pub enum Command {
    Reload(Box<Reload>),
    /// Close all tunnels (telling the peers), then say so and stop.
    Shutdown(crossbeam_channel::Sender<()>),
}

/// A node's report, kept by a lighthouse.
struct Record {
    addrs: Vec<SocketAddr>,
    relays: Vec<Ipv6Addr>,
    updated: Instant,
}

/// Peers remembered as unreachable at most (see `Control::unreachable`).
const MAX_UNREACHABLE: usize = 4096;

/// At most this many addresses are being punched at once.
const MAX_PUNCHES: usize = 1024;

/// Per round of the control thread's loop: events (the channel's capacity)
/// and handshake packets (see `Control::run`).
const EVENTS_PER_ROUND: usize = 1024;
const HANDSHAKES_PER_ROUND: usize = 64;

/// Incomplete responder sessions for handshakes through a relay: per sender
/// the relay names, and per relay (see "Relayed Handshakes" in
/// docs/wire-format.md).
const MAX_RESPONDERS_PER_RELAYED_SENDER: usize = 4;
const MAX_RESPONDERS_PER_RELAY: usize = 64;

/// Limits for incomplete responder sessions (see "Responder Limits" in
/// docs/wire-format.md): in total, and per source while under load.
const MAX_INCOMPLETE_RESPONDERS: usize = 4096;
const MAX_RESPONDERS_PER_SOURCE: usize = 16;
/// Memory reserved for incoming handshake messages that are still being
/// received, across all sessions.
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
    /// Lighthouses that answered they don't know the peer.
    unknown_to: BTreeSet<Ipv6Addr>,
}

fn ticks(d: Duration) -> u64 {
    (d.as_nanos() / TICK.as_nanos()) as u64
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before 1970")
        .as_secs()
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
        initiator: Option<Initiator>,
        peer: Ipv6Addr,
        /// All candidate endpoints, for retrying without one that turned
        /// out to be wrong.
        candidates: Vec<Endpoint>,
    },
    Responding {
        responder: Option<Responder>,
    },
}

struct Session {
    transport: HandshakeTransport,
    /// Where the handshake's packets go. An initiator sends message 1 to
    /// all candidate endpoints of the peer at once; the first one that
    /// answers is the only one from then on (with the local address its
    /// answer arrived at). A responder has exactly one.
    endpoints: Vec<Endpoint>,
    /// Whether a packet (other than a rejection) came back, which fixed the
    /// endpoint.
    locked: bool,
    role: Role,
    /// Our tunnel ID, until the tunnel is installed.
    tunnel_id: Option<TunnelId>,
    finished_at: Option<Instant>,
}

struct TunnelInfo {
    tunnel: Arc<DataTunnel>,
    timestamp: u64,
    /// Tiebreaker for equal timestamps (see `rank`).
    transcript_hash: Vec<u8>,
    handshake_id: HandshakeId,
    initiator: bool,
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
}

impl TunnelInfo {
    /// The order for choosing the sending tunnel: direct tunnels first,
    /// then by timestamp and transcript hash. Both are authenticated by the
    /// handshake, so both peers choose the same tunnel (the handshake ID
    /// is not: it only serves the transport).
    fn rank(&self) -> (bool, u64, &[u8]) {
        (
            !self.tunnel.endpoint().is_relayed(),
            self.timestamp,
            &self.transcript_hash,
        )
    }
}

#[derive(Default)]
struct Peer {
    tunnels: Vec<TunnelInfo>,
    /// The handshakes we're running as initiator: at most one directly and
    /// one through relays.
    initiating: Vec<HandshakeId>,
    /// How the peer was last known to be reachable (from the configuration
    /// or a lighthouse), for rekeys.
    addrs: Vec<SocketAddr>,
    relays: Vec<Ipv6Addr>,
}

/// Where the control thread's packets go. In production, that's the UDP
/// socket and the TUN device; tests collect them instead.
pub trait ControlIo: Send {
    /// Send a single UDP packet (handshake or hole punching).
    fn send_udp(&self, packet: &[u8], to: UdpEndpoint);
    /// Send encrypted data (send groups, as built by the send path).
    fn send_data(&self, output: Output);
    /// Deliver decrypted packets to TUN (records with virtio-net headers).
    fn deliver(&self, output: Output);
}

/// The production I/O: a UDP socket and a TUN queue.
pub struct NetIo {
    sink: UdpSink,
    tun: TunSink,
}

impl NetIo {
    pub fn new(socket: UdpSocket, tun: TunSink) -> NetIo {
        NetIo {
            sink: UdpSink::new(socket),
            tun,
        }
    }
}

impl ControlIo for NetIo {
    fn send_udp(&self, packet: &[u8], to: UdpEndpoint) {
        self.sink.send_datagram(packet, to);
    }

    fn send_data(&self, output: Output) {
        self.sink.write(&mut std::iter::once(output));
    }

    fn deliver(&self, output: Output) {
        self.tun.write(&mut std::iter::once(output));
    }
}

pub struct Control {
    identity: Identity,
    shared: &'static Shared,
    io: Box<dyn ControlIo>,
    /// An instant and the Unix time at that instant: all times are derived
    /// from the `now` passed in, so that tests can control them.
    clock: (Instant, u64),
    /// Static underlay addresses of peers, from `[hosts]`.
    hosts: BTreeMap<Ipv6Addr, Vec<SocketAddr>>,
    /// Host names of peers, from `[hosts]`.
    names: Names,
    lighthouse: Lighthouses,
    relay: Relays,
    rules: Rules,
    timers: Timers,
    transport_config: transport::Config,
    max_ciphertext_len: usize,
    sessions: HashMap<HandshakeId, Session>,
    peers: HashMap<Ipv6Addr, Peer>,
    allocator: IdAllocator,
    cookies: CookieJar,
    next_scan: Instant,
    next_expiry: Instant,
    /// Lighthouse: the latest report of every node.
    records: HashMap<Ipv6Addr, Record>,
    /// Node: lookups in progress.
    lookups: HashMap<Ipv6Addr, Lookup>,
    punches: Vec<Punch>,
    next_report: Instant,
    /// Relay: when each node last registered with us.
    registrations: HashMap<Ipv6Addr, Instant>,
    /// Node: when to register with our relays next.
    next_registration: Instant,
    tx_stats: TxStats,
    rx_stats: RxStats,
    /// Peers we said are unreachable (see `unreachable`).
    unreachable: HashSet<Ipv6Addr>,
    /// Relays we warned about not being relays.
    not_relays: HashSet<Ipv6Addr>,
}

impl Control {
    pub fn new(
        identity: Identity,
        shared: &'static Shared,
        io: Box<dyn ControlIo>,
        settings: Settings,
        lookups: Option<Box<dyn Lookups>>,
        now: Instant,
    ) -> Control {
        let Settings {
            hosts,
            lighthouse,
            relay,
            rules,
            timers,
            max_ciphertext_len,
        } = settings;

        let control = Control {
            identity,
            shared,
            io,
            clock: (now, unix_now()),
            hosts: hosts.addrs,
            names: Names::new(lookups, hosts.names, now),
            lighthouse,
            relay,
            rules,
            registrations: HashMap::new(),
            next_registration: now,
            next_scan: now + timers.scan,
            next_expiry: now + timers.conntrack_expiry,
            records: HashMap::new(),
            lookups: HashMap::new(),
            punches: Vec::new(),
            // connect to the lighthouses right away
            next_report: now,
            timers,
            transport_config: transport::Config::default(),
            max_ciphertext_len,
            sessions: HashMap::new(),
            peers: HashMap::new(),
            allocator: IdAllocator::new(),
            cookies: CookieJar::new(now),
            tx_stats: TxStats::default(),
            rx_stats: RxStats::default(),
            unreachable: HashSet::new(),
            not_relays: HashSet::new(),
        };
        control.update_accepted_relays();
        control
    }

    /// Unix seconds at `now`.
    fn unix(&self, now: Instant) -> u64 {
        let (base, unix) = self.clock;
        unix + now.saturating_duration_since(base).as_secs()
    }

    /// The data plane's coarse timestamp at `now`.
    fn tick(&self, now: Instant) -> u64 {
        ticks(now.saturating_duration_since(self.shared.epoch))
    }

    /// Handle events, handshake packets, reloads and timers until a channel
    /// is closed. Events (control messages and tunnel requests) come first:
    /// a flood of handshake packets, which anyone can send, only delays
    /// other handshakes. Each round handles at most a channel's worth of
    /// events and a batch of handshake packets, so neither can starve the
    /// other.
    pub fn run(
        mut self,
        events: Receiver<ControlEvent>,
        handshakes: Receiver<ControlEvent>,
        mut commands: Receiver<Command>,
        mut resolved: Receiver<Resolved>,
    ) {
        loop {
            self.round(&events, &handshakes);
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
                recv(commands) -> command => match command {
                    Ok(Command::Reload(reload)) => self.reload(*reload, Instant::now()),
                    Ok(Command::Shutdown(done)) => {
                        self.shutdown(Instant::now());
                        let _ = done.send(());
                        return;
                    }
                    Err(_) => commands = crossbeam_channel::never(),
                },
                recv(resolved) -> result => match result {
                    Ok(result) => self.handle_resolved(result, Instant::now()),
                    Err(_) => {
                        // the resolver is gone (its thread said why)
                        self.names.lost();
                        resolved = crossbeam_channel::never();
                    }
                },
                default(timeout) => {}
            }
            self.handle_timeouts(Instant::now());
        }
    }

    /// Handle what's waiting, in priority order (see `run`), then timers.
    fn round(&mut self, events: &Receiver<ControlEvent>, handshakes: &Receiver<ControlEvent>) {
        for event in events.try_iter().take(EVENTS_PER_ROUND) {
            self.handle_event(event, Instant::now());
        }
        for event in handshakes.try_iter().take(HANDSHAKES_PER_ROUND) {
            self.handle_event(event, Instant::now());
        }
        self.handle_timeouts(Instant::now());
    }

    /// Apply a new configuration. Settings that need a restart (the
    /// largest ciphertext, from the MTU) are ignored.
    pub fn reload(&mut self, reload: Reload, now: Instant) {
        let Reload { identity, settings } = reload;
        let Settings {
            hosts,
            lighthouse,
            relay,
            rules,
            timers,
            max_ciphertext_len: _,
        } = settings;
        let certificate_changed =
            identity.certificate.as_bytes() != self.identity.certificate.as_bytes();
        let lighthouses_changed = lighthouse.lighthouses != self.lighthouse.lighthouses
            || lighthouse.am_lighthouse != self.lighthouse.am_lighthouse
            || lighthouse.advertise != self.lighthouse.advertise;
        self.identity = identity;
        self.hosts = hosts.addrs;
        self.names.set(hosts.names, now);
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

        // check every peer again: its certificate may not be valid with
        // the new CAs anymore, and its rules may have changed
        let unix = self.unix(now);
        let peers: Vec<Ipv6Addr> = self.peers.keys().copied().collect();
        for peer in peers {
            let count = self.peers[&peer].tunnels.len();
            for index in (0..count).rev() {
                let info = &mut self.peers.get_mut(&peer).unwrap().tunnels[index];
                let certificate = &info.peer_certificate;
                if let Err(e) = certificate.verify(&self.identity.anchors, unix) {
                    let why = format!("peer certificate no longer valid ({e:?})");
                    let id = info.tunnel.id();
                    self.send_close(id, now);
                    self.remove_tunnel(peer, index, &why);
                    continue;
                }
                info.valid_until = certificate.valid_until(&self.identity.anchors);
                let groups = &certificate.tbs().groups;
                info.tunnel.set_rules(self.rules.for_peer(peer, groups));
            }
        }

        // peers only learn our new certificate from a handshake
        if certificate_changed {
            let peers: Vec<Ipv6Addr> = self.peers.keys().copied().collect();
            for peer in peers {
                let p = self.peers.get_mut(&peer).unwrap();
                if !p.initiating.is_empty() || p.tunnels.is_empty() {
                    continue;
                }
                for info in &mut p.tunnels {
                    info.rekeyed = true;
                }
                if let Some(endpoint) = self.shared.table.with_overlay(&peer, |t| t.endpoint()) {
                    self.rekey(peer, endpoint, now);
                }
            }
        }
        if certificate_changed {
            log::info!("configuration reloaded, rekeying all tunnels for the new certificate");
        } else {
            log::info!("configuration reloaded");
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
            .chain(self.reports_lighthouses().then_some(self.next_report))
            .chain(self.punches.iter().map(|p| p.next))
            .chain((!self.relay.relays.is_empty()).then_some(self.next_registration))
            .chain(self.names.next_deadline())
            .fold(self.next_scan.min(self.next_expiry), Instant::min)
    }

    /// Whether we report to lighthouses (and query them).
    fn reports_lighthouses(&self) -> bool {
        !self.lighthouse.am_lighthouse && !self.lighthouse.lighthouses.is_empty()
    }

    pub fn handle_event(&mut self, event: ControlEvent, now: Instant) {
        match event {
            ControlEvent::Handshake { src, packet } => {
                self.handle_handshake_packet(src, &packet, now)
            }
            ControlEvent::NeedTunnel { overlay } => self.need_tunnel(overlay, now),
            ControlEvent::Message { tunnel, message } => {
                self.handle_message_event(TunnelId::from_raw(tunnel), &message, now)
            }
        }
    }

    // --- handshakes ---------------------------------------------------

    /// Send a handshake packet, directly or through a relay.
    fn send_packet(&self, packet: &[u8], endpoint: Endpoint) {
        match endpoint {
            Endpoint::Udp(dst) => self.io.send_udp(packet, dst),
            Endpoint::Relay { relay, peer } => {
                let tick = self.tick(Instant::now());
                let sent = self.shared.table.with_overlay(&relay, |tunnel| {
                    let Endpoint::Udp(dst) = tunnel.endpoint() else {
                        return None;
                    };
                    let mut output = Output::new(self.shared.output_pool)?;
                    push_wrapped(&mut output, tunnel, dst, FORWARD, peer, packet, false, tick)
                        .then_some(output)
                });
                if let Some(Some(output)) = sent {
                    self.io.send_data(output);
                }
            }
        }
    }

    fn flush(&mut self, id: &HandshakeId) {
        let Some(session) = self.sessions.get_mut(id) else {
            return;
        };
        let mut packets = Vec::new();
        while let Some(packet) = session.transport.poll_transmit() {
            packets.push(packet);
        }
        let endpoints = session.endpoints.clone();
        for packet in packets {
            for &endpoint in &endpoints {
                self.send_packet(&packet, endpoint);
            }
        }
    }

    fn handle_handshake_packet(&mut self, src: Endpoint, bytes: &[u8], now: Instant) {
        let Some(packet) = Packet::parse(bytes) else {
            return;
        };
        let id = packet.header.handshake_id;
        if !self.sessions.contains_key(&id) {
            if !self.accept_new(src, &packet, now) {
                return;
            }
        }
        let session = self.sessions.get_mut(&id).unwrap();
        if !session.endpoints.iter().any(|e| e.same_path(&src)) {
            return;
        }
        if let Body::Reject { reason } = packet.body {
            if matches!(
                session.role,
                Role::Initiating {
                    initiator: Some(_),
                    ..
                }
            ) && packet.header.responder_id == NO_RESPONDER_ID
            {
                crate::limited!(
                    log::Level::Warn,
                    addr:% = src,
                    reason = reject_reason_text(reason);
                    "handshake rejected"
                );
                if !session.locked && session.endpoints.len() > 1 {
                    // just a wrong candidate: go on with the others
                    session.endpoints.retain(|e| !e.same_path(&src));
                    if let Role::Initiating { candidates, .. } = &mut session.role {
                        candidates.retain(|c| !c.same_path(&src));
                    }
                } else {
                    self.fail(&id, Some(src), now);
                }
            }
            return;
        }
        // the first answer decides the endpoint
        session.endpoints = vec![src];
        session.locked = true;
        let received = session.transport.handle_packet(bytes, now);
        // handle a completed message before sending anything: the
        // acknowledgement of message 3 must only go out once the tunnel is
        // installed, since the initiator starts sending when it arrives
        if let Some(received) = received {
            self.handle_message(&id, received.message, &received.data, now);
        }
        self.flush(&id);
    }

    /// Decide whether an unknown handshake ID starts a new responder
    /// handshake. Returns `true` if a session was created.
    fn accept_new(&mut self, src: Endpoint, packet: &Packet, now: Instant) -> bool {
        if !matches!(packet.body, Body::Fragment { .. }) || packet.header.message != 1 {
            return false;
        }
        let Body::Fragment { count, .. } = packet.body else {
            return false;
        };
        let id = packet.header.handshake_id;
        let source = src.remote().map(source_of);
        let (mut responding, mut via_relay, mut from_sender, mut from_source) = (0, 0, 0, 0);
        let mut reserved = 0;
        for session in self.sessions.values() {
            reserved += session.transport.reassembly_bytes();
            if !matches!(session.role, Role::Responding { .. }) || session.finished_at.is_some() {
                continue;
            }
            responding += 1;
            if let (Endpoint::Relay { relay, .. }, Endpoint::Relay { relay: r, .. }) =
                (src, session.endpoints[0])
                && r == relay
            {
                via_relay += 1;
                from_sender += usize::from(session.endpoints[0] == src);
            }
            if source.is_some() && session.endpoints[0].remote().map(source_of) == source {
                from_source += 1;
            }
        }
        // hard limits, whoever sends: beyond these, new handshakes are
        // dropped until others complete or give up
        if responding >= MAX_INCOMPLETE_RESPONDERS
            || reserved + usize::from(count) * FRAGMENT_PAYLOAD > REASSEMBLY_BUDGET
        {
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
        if let Some(remote) = src.remote()
            && responding >= self.timers.max_responders
            && !self.cookies.check(now, remote, &id, &packet.header.cookie)
        {
            let cookie = self.cookies.make(now, remote, &id);
            let reply = Packet {
                header: Header {
                    message: 1,
                    handshake_id: id,
                    responder_id: NO_RESPONDER_ID,
                    cookie,
                },
                body: Body::Cookie,
            };
            self.send_packet(&reply.to_vec(), src);
            return false;
        }
        // under load, the cookie proved the source address, so each source
        // only gets a few handshakes at a time (only under load: many
        // nodes behind one NAT may connect at once)
        if source.is_some()
            && responding >= self.timers.max_responders
            && from_source >= MAX_RESPONDERS_PER_SOURCE
        {
            return false;
        }
        let responder_id: ResponderId = random_id();
        self.sessions.insert(
            id,
            Session {
                transport: HandshakeTransport::responder(
                    id,
                    responder_id,
                    self.transport_config.clone(),
                    now,
                ),
                endpoints: vec![src],
                locked: true,
                role: Role::Responding { responder: None },
                tunnel_id: None,
                finished_at: None,
            },
        );
        true
    }

    fn send_reject(&self, id: HandshakeId, reason: u8, endpoint: Endpoint) {
        let packet = Packet {
            header: Header {
                message: 1,
                handshake_id: id,
                responder_id: NO_RESPONDER_ID,
                cookie: NO_COOKIE,
            },
            body: Body::Reject { reason },
        };
        self.send_packet(&packet.to_vec(), endpoint);
    }

    fn handle_message(&mut self, id: &HandshakeId, message: u8, data: &[u8], now: Instant) {
        let unix = self.unix(now);
        let Some(session) = self.sessions.get_mut(id) else {
            return;
        };
        let endpoint = session.endpoints[0];
        match (&mut session.role, message) {
            (Role::Responding { responder }, 1) => {
                let allocator = &mut self.allocator;
                let mut allocated = None;
                let result = respond(
                    &self.identity,
                    data,
                    unix,
                    // through a relay, the initiator must be the sender the
                    // relay names: answers go back to that name
                    |tbs| match endpoint {
                        Endpoint::Relay { peer, .. } => tbs.address == peer,
                        Endpoint::Udp(_) => true,
                    },
                    || {
                        let id = allocator.allocate()?;
                        allocated = Some(id);
                        Some(id.raw())
                    },
                );
                match result {
                    Ok((state, message_2)) => {
                        *responder = Some(state);
                        session.tunnel_id = allocated;
                        if let Some(tunnel_id) = allocated {
                            self.shared.table.reserve_early(tunnel_id);
                        }
                        session.transport.send(message_2, now);
                        self.flush(id);
                    }
                    Err(e) => {
                        // anyone can send message 1
                        crate::limited!(
                            log::Level::Debug,
                            addr:% = endpoint,
                            error:? = e;
                            "handshake from an unknown peer failed"
                        );
                        if let Some(reason) = e.reject_reason() {
                            self.send_reject(*id, reason, endpoint);
                        }
                        self.sessions.remove(id);
                    }
                }
            }
            (
                Role::Initiating {
                    initiator, peer, ..
                },
                2,
            ) => {
                let Some(state) = initiator.take() else {
                    return;
                };
                let peer = *peer;
                match state.handle_message_2(&self.identity, data, unix) {
                    Ok((message_3, established)) => {
                        session.transport.send(message_3, now);
                        let tunnel_id = session.tunnel_id.take().unwrap();
                        self.flush(id);
                        self.install(established, tunnel_id, endpoint, *id, true, now);
                    }
                    Err(e) => {
                        crate::limited!(
                            log::Level::Warn,
                            peer:% = peer,
                            addr:% = endpoint,
                            error:? = e;
                            "handshake failed"
                        );
                        self.fail(id, Some(endpoint), now);
                    }
                }
            }
            (Role::Responding { responder }, 3) => {
                let Some(state) = responder.take() else {
                    return;
                };
                // the configuration may have changed since message 1 (see
                // `reload`), e.g. the peer's certificate may be blocked now
                let result = state.handle_message_3(data).and_then(|established| {
                    established
                        .peer
                        .verify(&self.identity.anchors, unix)
                        .map_err(HandshakeError::Certificate)?;
                    Ok(established)
                });
                match result {
                    Ok(established) => {
                        let tunnel_id = session.tunnel_id.take().unwrap();
                        session.finished_at = Some(now);
                        self.flush(id);
                        self.install(established, tunnel_id, endpoint, *id, false, now);
                        self.deliver_early(tunnel_id, now);
                    }
                    Err(e) => {
                        crate::limited!(
                            log::Level::Debug,
                            addr:% = endpoint,
                            error:? = e;
                            "handshake from an unknown peer failed"
                        );
                        if let Some(tunnel_id) = session.tunnel_id.take() {
                            drop(self.shared.table.take_early(tunnel_id));
                            self.allocator.release(tunnel_id);
                        }
                        self.sessions.remove(id);
                    }
                }
            }
            _ => {}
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
            self.confirm(peer, *id);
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
            // a responder that never got message 3: nothing will arrive
            // for this ID anymore
            drop(self.shared.table.take_early(tunnel_id));
            self.allocator.release(tunnel_id);
        }
        if let Role::Initiating {
            peer, candidates, ..
        } = session.role
        {
            if let Some(p) = self.peers.get_mut(&peer) {
                p.initiating.retain(|h| h != id);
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

    fn need_tunnel(&mut self, peer: Ipv6Addr, now: Instant) {
        if self
            .peers
            .get(&peer)
            .is_some_and(|p| !p.initiating.is_empty())
        {
            return;
        }
        let mut addrs = self.host_addrs(peer);
        let mut relays = Vec::new();
        if self.lighthouse.am_lighthouse {
            for addr in self.locate(peer) {
                if !addrs.contains(&addr) {
                    addrs.push(addr);
                }
            }
            relays = self.relays_of(peer);
        }
        if !addrs.is_empty() || !relays.is_empty() {
            self.connect(peer, addrs, relays, now);
        } else if self.reports_lighthouses() && !self.lighthouse.lighthouses.contains(&peer) {
            if !self.lookups.contains_key(&peer) {
                self.lookups.insert(
                    peer,
                    Lookup {
                        deadline: now + self.timers.lookup_timeout,
                        next_query: now,
                        unknown_to: BTreeSet::new(),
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
        if self.unreachable.len() >= MAX_UNREACHABLE {
            // only bounds memory: local programs can send to any address
            self.unreachable.clear();
        }
        if self.unreachable.insert(peer) {
            log::info!(peer:% = peer, reason; "peer unreachable");
        } else {
            log::debug!(peer:% = peer, reason; "peer still unreachable");
        }
    }

    /// `peer`'s addresses from `[hosts]`: IP addresses, then what its host
    /// names resolved to.
    fn host_addrs(&self, peer: Ipv6Addr) -> Vec<SocketAddr> {
        let mut addrs = self.hosts.get(&peer).cloned().unwrap_or_default();
        for addr in self.names.addrs(peer) {
            if !addrs.contains(&addr) {
                addrs.push(addr);
            }
        }
        addrs
    }

    /// A host name lookup finished. Lighthouses and relays whose addresses
    /// changed are connected to right away if there's no tunnel to them
    /// (we'd only try again at the next report or registration); other
    /// peers once there's traffic for them.
    pub fn handle_resolved(&mut self, resolved: Resolved, now: Instant) {
        for peer in self.names.resolved(resolved, now) {
            let wanted =
                self.lighthouse.lighthouses.contains(&peer) || self.relay.relays.contains(&peer);
            if wanted && self.shared.table.with_overlay(&peer, |_| ()).is_none() {
                self.need_tunnel(peer, now);
            }
        }
    }

    /// Start handshakes with `peer`: one to all of its direct addresses, and
    /// one through its relays, in parallel. Once both tunnels are up, the
    /// direct one is preferred; the relayed one stays as a fallback until
    /// it expires unused.
    fn connect(
        &mut self,
        peer: Ipv6Addr,
        addrs: Vec<SocketAddr>,
        relays: Vec<Ipv6Addr>,
        now: Instant,
    ) {
        let us = self.shared.our_overlay;
        let relays: Vec<Ipv6Addr> = relays
            .into_iter()
            .filter(|&r| r != us && r != peer)
            .collect();
        let p = self.peers.entry(peer).or_default();
        p.addrs = addrs.clone();
        p.relays = relays.clone();
        if !addrs.is_empty() {
            let endpoints = addrs.into_iter().map(Endpoint::from).collect();
            self.start_handshake(peer, endpoints, now);
        }
        if !relays.is_empty() {
            for &relay in &relays {
                // until the tunnel to the relay is up, the handshake's
                // retransmissions go nowhere
                if self.shared.table.with_overlay(&relay, |_| ()).is_none() {
                    self.need_tunnel(relay, now);
                }
            }
            let endpoints = relays
                .into_iter()
                .map(|relay| Endpoint::Relay { relay, peer })
                .collect();
            self.start_handshake(peer, endpoints, now);
        }
    }

    /// Rekey the tunnel at `current`: directly (to its endpoint, or the
    /// known addresses), and through the relay too if it's relayed, so that
    /// a relayed tunnel moves to the direct path once that works.
    fn rekey(&mut self, peer: Ipv6Addr, current: Endpoint, now: Instant) {
        let known = self
            .peers
            .get(&peer)
            .map(|p| p.addrs.clone())
            .unwrap_or_default();
        let mut direct: Vec<Endpoint> = Vec::new();
        if !current.is_relayed() {
            direct.push(current);
        }
        for &addr in self.host_addrs(peer).iter().chain(&known) {
            let addr = Endpoint::from(addr);
            if !direct.iter().any(|d| d.same_path(&addr)) {
                direct.push(addr);
            }
        }
        if !direct.is_empty() {
            self.start_handshake(peer, direct, now);
        }
        if current.is_relayed() {
            self.start_handshake(peer, vec![current], now);
        }
    }

    fn start_handshake(&mut self, peer: Ipv6Addr, endpoints: Vec<Endpoint>, now: Instant) {
        let Some(tunnel_id) = self.allocator.allocate() else {
            crate::limited!(log::Level::Error, peer:% = peer; "no tunnel: out of tunnel IDs");
            return;
        };
        let (initiator, message_1) = Initiator::start(
            &self.identity,
            self.identity.suite,
            peer,
            tunnel_id.raw(),
            self.unix(now),
        );
        let id = random_id();
        self.sessions.insert(
            id,
            Session {
                transport: HandshakeTransport::initiator(
                    id,
                    message_1,
                    self.transport_config.clone(),
                    now,
                ),
                locked: false,
                role: Role::Initiating {
                    initiator: Some(initiator),
                    peer,
                    // the address each answer arrives at isn't known yet
                    candidates: endpoints
                        .iter()
                        .map(|e| match *e {
                            Endpoint::Udp(udp) => Endpoint::from(udp.remote),
                            relay => relay,
                        })
                        .collect(),
                },
                endpoints,
                tunnel_id: Some(tunnel_id),
                finished_at: None,
            },
        );
        self.peers.entry(peer).or_default().initiating.push(id);
        self.update_accepted_relays();
        self.flush(&id);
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
        let peer = established.peer.tbs().address;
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
            endpoint,
            algorithm: established.aead,
            send_key: established.send_key,
            recv_key: established.recv_key,
            max_ciphertext_len: self.max_ciphertext_len,
            rules: self.rules.for_peer(peer, &established.peer.tbs().groups),
        }));
        // the handshake counts as activity in both directions
        let tick = self.tick(now);
        tunnel.touch_rx(tick, false);
        tunnel.touch_tx(tick, false);
        self.shared.table.insert(tunnel.clone());
        self.peers
            .entry(peer)
            .or_default()
            .tunnels
            .push(TunnelInfo {
                tunnel,
                timestamp: established.timestamp,
                transcript_hash: established.transcript_hash,
                handshake_id,
                initiator,
                established: now,
                rekeyed: false,
                valid_until: established.peer.valid_until(&self.identity.anchors),
                lifetime: self.timers.lifetime,
                rekey_margin: self.timers.rekey_margin,
                peer_certificate: established.peer.clone(),
                unanswered_since: None,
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
            peer:% = peer,
            name = established.peer.tbs().name.as_str(),
            addr:% = endpoint,
            role = if initiator { "initiator" } else { "responder" };
            "tunnel established"
        );
        self.unreachable.remove(&peer);
        self.update_route(peer);
        self.update_accepted_relays();
        self.flush_pending(peer, now);
        if !rekey && self.relay.relays.contains(&peer) {
            self.send_message(peer, &Message::RelayRegister, now);
        }
        if !rekey && self.reports_lighthouses() && self.lighthouse.lighthouses.contains(&peer) {
            self.report_to(peer, now);
            let waiting: Vec<Ipv6Addr> = self.lookups.keys().copied().collect();
            for overlay in waiting {
                self.send_message(peer, &Message::Query { overlay }, now);
            }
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
        let best = p
            .tunnels
            .iter()
            .filter(|t| t.confirmed)
            .max_by(|a, b| a.rank().cmp(&b.rank()))
            .or_else(|| p.tunnels.iter().max_by(|a, b| a.rank().cmp(&b.rank())));
        if let Some(best) = best {
            self.shared.table.route(best.tunnel.clone());
        }
    }

    fn remove_tunnel(&mut self, peer: Ipv6Addr, index: usize, why: &str) {
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        let info = p.tunnels.swap_remove(index);
        let id = info.tunnel.id();
        self.shared.table.remove(id);
        self.allocator.release(id);
        // a peer's last tunnel at info, the others at debug
        let level = if p.tunnels.is_empty() {
            log::Level::Info
        } else {
            log::Level::Debug
        };
        log::log!(level, peer:% = peer, reason = why; "tunnel removed");
        self.update_route(peer);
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
        let mut gro = Coalescer::new(self.shared.tun_uso);
        let mut ctx = RxContext {
            table: &self.shared.table,
            conntrack: &self.shared.conntrack,
            output_pool: self.shared.output_pool,
            control: &self.shared.control,
            handshakes: &self.shared.handshakes,
            relay: &self.shared.relay,
            our_overlay: self.shared.our_overlay,
            forward: None,
            tick: self.tick(now),
            tun_uso: self.shared.tun_uso,
            stats: &mut self.rx_stats,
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
        let forward = ctx.forward.take();
        self.io.deliver(output);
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
                our_overlay: self.shared.our_overlay,
                mtu: self.shared.mtu,
                side: None,
                tick,
                stats: &mut self.tx_stats,
            };
            process_tun_message(&mut buf, &mut output, &mut ctx);
            let side = ctx.side.take();
            self.io.send_data(output);
            // Packet Too Big
            if let Some(side) = side {
                self.io.deliver(side);
            }
        }
    }

    // --- timers --------------------------------------------------------

    pub fn handle_timeouts(&mut self, now: Instant) {
        self.names.poll(now);
        let ids: Vec<HandshakeId> = self.sessions.keys().copied().collect();
        for id in ids {
            let session = self.sessions.get_mut(&id).unwrap();
            session.transport.handle_timeout(now);
            let failed = session.transport.has_failed();
            let finished = match session.role {
                Role::Initiating { .. } => session.transport.is_done(),
                Role::Responding { .. } => session
                    .finished_at
                    .is_some_and(|t| now >= t + self.timers.linger),
            };
            self.flush(&id);
            if failed {
                self.fail(&id, None, now);
            } else if finished {
                self.finish(&id);
            }
        }
        self.lighthouse_timeouts(now);
        self.relay_timeouts(now);
        if now >= self.next_expiry {
            self.shared.conntrack.expire(self.tick(now));
            self.shared.relay.expire(self.tick(now));
            self.next_expiry = now + self.timers.conntrack_expiry;
        }
        if now >= self.next_scan {
            self.scan(now);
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
            Message::Report { addrs, relays } if self.lighthouse.am_lighthouse => {
                self.records.insert(
                    from,
                    Record {
                        addrs,
                        relays,
                        updated: now,
                    },
                );
            }
            Message::Query { overlay } if self.lighthouse.am_lighthouse => {
                let addrs = self.locate(overlay);
                let relays = self.relays_of(overlay);
                let direct = !addrs.is_empty();
                let answer = Message::Answer {
                    overlay,
                    addrs,
                    relays,
                };
                self.send_message(from, &answer, now);
                // the requester's handshake is on its way: let the target
                // open its NAT for it
                if direct && overlay != self.shared.our_overlay {
                    let addrs = self.locate(from);
                    self.send_message(
                        overlay,
                        &Message::Punch {
                            overlay: from,
                            addrs,
                        },
                        now,
                    );
                }
            }
            Message::Answer {
                overlay,
                addrs,
                relays,
            } if self.lighthouse.lighthouses.contains(&from) => {
                self.handle_answer(from, overlay, addrs, relays, now);
            }
            Message::RelayRegister if self.relay.am_relay => {
                if self.registrations.insert(from, now).is_none() {
                    self.shared.relay.targets.pin().insert(from);
                }
            }
            Message::RelayRegister => {
                self.send_message(from, &Message::NotARelay, now);
            }
            Message::NotARelay if self.relay.relays.contains(&from) => {
                // once, not on every registration
                if self.not_relays.insert(from) {
                    log::warn!(
                        relay:% = from;
                        "configured as our relay, but isn't one (am_relay is off there)"
                    );
                }
            }
            Message::Close => self.handle_close(from, tunnel),
            Message::Punch { overlay, addrs } if self.lighthouse.lighthouses.contains(&from) => {
                if self.shared.table.with_overlay(&overlay, |_| ()).is_none() {
                    self.punch(addrs, now);
                }
            }
            _ => {}
        }
    }

    /// `from` removed `tunnel`: remove it too. Without any tunnel left to
    /// it, a lighthouse forgets its report and a relay its registration
    /// (a restarted node reports and registers again).
    fn handle_close(&mut self, from: Ipv6Addr, tunnel: TunnelId) {
        let Some(index) = self
            .peers
            .get(&from)
            .and_then(|p| p.tunnels.iter().position(|t| t.tunnel.id() == tunnel))
        else {
            return;
        };
        self.remove_tunnel(from, index, "closed by the peer");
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

    /// Shutting down: tell the peer of every tunnel, so that they don't
    /// keep sending into them until they go dead (with a restart, their
    /// packets would get lost for that long). The tunnels stay until the
    /// process exits.
    pub fn shutdown(&mut self, now: Instant) {
        let tunnels: Vec<TunnelId> = self
            .peers
            .values()
            .flat_map(|p| p.tunnels.iter().map(|t| t.tunnel.id()))
            .collect();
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
        if let Some(endpoint) = self.shared.table.with_overlay(&overlay, |t| t.endpoint()) {
            if let Some(remote) = endpoint.remote() {
                add(remote);
            }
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
        for lighthouse in self.lighthouse.lighthouses.clone() {
            if !self.send_message(lighthouse, &Message::Query { overlay }, now) {
                self.need_tunnel(lighthouse, now);
            }
        }
    }

    fn handle_answer(
        &mut self,
        lighthouse: Ipv6Addr,
        overlay: Ipv6Addr,
        addrs: Vec<SocketAddr>,
        relays: Vec<Ipv6Addr>,
        now: Instant,
    ) {
        let Some(lookup) = self.lookups.get_mut(&overlay) else {
            return;
        };
        if addrs.is_empty() && relays.is_empty() {
            lookup.unknown_to.insert(lighthouse);
            if lookup.unknown_to.len() == self.lighthouse.lighthouses.len() {
                self.lookups.remove(&overlay);
                self.unreachable(overlay, "unknown to the lighthouses");
            }
            return;
        }
        self.lookups.remove(&overlay);
        if self
            .peers
            .get(&overlay)
            .is_some_and(|p| !p.initiating.is_empty())
        {
            return;
        }
        if self.shared.table.with_overlay(&overlay, |_| ()).is_some() {
            // the peer contacted us in the meantime
            self.flush_pending(overlay, now);
            return;
        }
        self.connect(overlay, addrs, relays, now);
    }

    /// Lighthouse: the relays a node reported.
    fn relays_of(&self, overlay: Ipv6Addr) -> Vec<Ipv6Addr> {
        self.records
            .get(&overlay)
            .map(|r| r.relays.clone())
            .unwrap_or_default()
    }

    /// Tell the data plane which relayed datagrams we accept: anything
    /// through our own relays, and from the peers our handshakes and
    /// tunnels reach through a relay, through that relay.
    fn update_accepted_relays(&self) {
        let state = &self.shared.relay;
        if **state.ours.load() != self.relay.relays {
            state.ours.store(self.relay.relays.clone().into());
        }
        let mut paths = Vec::new();
        let session_paths = self
            .sessions
            .values()
            .flat_map(|s| s.endpoints.iter().copied());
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
                    self.timers.report
                } else {
                    self.timers.lookup_timeout
                };
        }
        let expiry = self.timers.report_expiry;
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
        let report = Message::Report {
            addrs: self.lighthouse.advertise.clone(),
            relays: self.relay.relays.clone(),
        };
        self.send_message(lighthouse, &report, now);
    }

    fn lighthouse_timeouts(&mut self, now: Instant) {
        if self.reports_lighthouses() && now >= self.next_report {
            self.next_report = now + self.timers.report;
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
        let expired: Vec<Ipv6Addr> = self
            .lookups
            .iter()
            .filter(|(_, l)| now >= l.deadline)
            .map(|(&o, _)| o)
            .collect();
        for overlay in expired {
            self.lookups.remove(&overlay);
            self.unreachable(overlay, "no answer from the lighthouses");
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
        let expiry = self.timers.report_expiry;
        self.records.retain(|_, r| now < r.updated + expiry);
    }

    /// Check the lifecycle of all tunnels.
    fn scan(&mut self, now: Instant) {
        self.update_accepted_relays();
        let unix = self.unix(now);
        let tick = self.tick(now);
        let keepalive = ticks(self.timers.keepalive);
        let dead = ticks(self.timers.dead);
        let peers: Vec<Ipv6Addr> = self.peers.keys().copied().collect();
        for peer in peers {
            let mut index = self.peers.get(&peer).map_or(0, |p| p.tunnels.len());
            while index > 0 {
                index -= 1;
                let Some(p) = self.peers.get_mut(&peer) else {
                    break;
                };
                let initiating = !p.initiating.is_empty();
                let info = &mut p.tunnels[index];
                let t = info.tunnel.clone();

                if now >= info.established + info.lifetime {
                    self.remove_tunnel(peer, index, "expired");
                    continue;
                }
                if unix > info.valid_until {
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
                                self.remove_tunnel(peer, index, "peer not responding");
                                continue;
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
                if t.last_rx_data() > t.last_tx() && tick >= t.last_tx() + keepalive {
                    if let Some(mut output) = Output::new(self.shared.output_pool)
                        && seal_payload(&self.shared.table, &t, &[], &mut output, tick)
                    {
                        self.io.send_data(output);
                    }
                }

                // rekey: the initiator, shortly before the end, if used;
                // either side when a key limit is close (see needs_rekey)
                let ending = now + info.rekey_margin >= info.established + info.lifetime;
                let used =
                    t.last_rx_data().max(t.last_tx_data()) + ticks(info.rekey_margin) >= tick;
                if !info.rekeyed
                    && !initiating
                    && ((info.initiator && ending && used) || t.needs_rekey(info.initiator))
                {
                    info.rekeyed = true;
                    // the current endpoint keeps its local address
                    self.rekey(peer, t.endpoint(), now);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
