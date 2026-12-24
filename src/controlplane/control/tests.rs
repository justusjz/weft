//! Tests that run two complete nodes (control thread, tunnel table, send
//! and receive path) against each other on a simulated link, with a clock
//! the test controls. Only TUN and sockets are replaced.
//!
//! With `cfg(fuzzing)`, the simulation also drives the stateful network
//! fuzz target (`sim_fuzz`).

#![cfg_attr(not(test), allow(dead_code))]

#[cfg(test)]
mod lan;
#[cfg(fuzzing)]
pub(crate) mod sim_fuzz;

use std::{collections::HashSet, net::Ipv4Addr, sync::Mutex};

use crossbeam_channel::bounded;

use super::*;
#[cfg(test)]
use crate::controlplane::hosts::Resolved;
use crate::controlplane::psk::{PSK_LEN, Psk, PskConfig};
#[cfg(test)]
use crate::controlplane::status::RuleCounts;
use crate::dataplane::addressing::Addressing;
use crate::dataplane::gro::TunOffload;
use crate::util::prefix::{Prefix, PrefixSet};
use crate::{
    controlplane::{
        cert::{Blocklist, Certificate, Tbs, TrustAnchor, TrustAnchors},
        kem::Suite,
        packet::Packet,
        sign::SigningKey,
    },
    dataplane::{
        aead::{AeadAlgorithm, TAG_LEN},
        buffer::{OUTPUT_BUF_SIZE, RECV_BUF_SIZE},
        firewall::{Conntrack, Peers, Protocol, Rule},
        pending::PendingTable,
        rx::VIRTIO_NET_HDR_LEN,
        table::TunnelTable,
        tx::{SendGroup, process_tun_message},
    },
};
use zeroize::Zeroizing;

const MTU: usize = 1420;

#[derive(Default)]
struct Collected {
    handshake: Vec<(Vec<u8>, UdpEndpoint)>,
    data: Vec<Vec<u8>>,
    tun: Vec<Vec<u8>>,
    /// For the WebSocket thread.
    commands: Vec<StreamCommand>,
    /// The WebSocket thread's command queue is full: commands are refused.
    commands_full: bool,
}

#[derive(Clone, Default)]
struct TestIo(Arc<Mutex<Collected>>);

impl ControlIo<'_> for TestIo {
    fn send_udp(&self, packet: &[u8], to: UdpEndpoint) {
        self.0.lock().unwrap().handshake.push((packet.to_vec(), to));
    }

    fn send_data(&self, output: Output) {
        self.0
            .lock()
            .unwrap()
            .data
            .extend(output.records().map(<[u8]>::to_vec));
    }

    fn deliver(&self, output: Output) {
        self.0
            .lock()
            .unwrap()
            .tun
            .extend(output.records().map(<[u8]>::to_vec));
    }

    fn stream_command(&self, command: StreamCommand) -> bool {
        let mut collected = self.0.lock().unwrap();
        if collected.commands_full {
            return false;
        }
        collected.commands.push(command);
        true
    }
}

/// A WebSocket connection between two nodes: each end has its own ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SimStream {
    client: (usize, StreamId),
    server: (usize, StreamId),
}

struct Node {
    /// What the node was made from (for reloads).
    spec: NodeSpec,
    /// The node's main address: where packets come from unless the sender
    /// chooses a local address.
    addr: SocketAddr,
    /// Further addresses of the node (same port).
    aliases: Vec<SocketAddr>,
    /// The address behind a NAT shows up as this public one.
    public: Option<SocketAddr>,
    /// A port-restricted NAT only lets packets in from addresses the node
    /// sent to before.
    restricted: bool,
    opened: HashSet<SocketAddr>,
    overlay: Ipv6Addr,
    control: Control<'static, 'static>,
    shared: &'static Shared<'static>,
    events: crossbeam_channel::Receiver<ControlEvent>,
    handshakes: crossbeam_channel::Receiver<ControlEvent>,
    io: TestIo,
    /// IP packets delivered to this node's TUN device.
    delivered: Vec<Vec<u8>>,
    /// ICMPv6 errors written back to this node's TUN device.
    back: Vec<Vec<u8>>,
    rx: RxStats,
    tx: TxStats,
    /// Its UDP input's reassembly (see `RxDrainer`).
    reassembly: Box<Reassembly>,
    /// Host name lookups the node sent.
    lookups: SentLookups,
}

#[derive(Debug)]
enum Wire {
    Handshake(Vec<u8>),
    Data(Vec<u8>),
}

/// Decides whether a packet is lost: (from node, packet, time since start).
type DropFn = Box<dyn FnMut(usize, &Wire, Duration) -> bool>;

/// Changes events before a node's control thread sees them: (node, event).
type EventFn = Box<dyn FnMut(usize, &mut ControlEvent)>;

struct Sim {
    /// Two CAs; by default, nodes are issued by the first and trust both.
    cas: [SigningKey; 2],
    start: Instant,
    now: Instant,
    nodes: Vec<Node>,
    in_flight: Vec<(Instant, usize, Endpoint, Wire)>,
    latency: Duration,
    /// Extra delay for handshake packets, so that data can overtake them.
    handshake_delay: Duration,
    drop: Option<DropFn>,
    tamper: Option<EventFn>,
    /// Pairs of nodes whose direct path is broken: UDP between them is
    /// lost both ways (relayed datagrams pass, through the relay's path).
    cut: Vec<(usize, usize)>,
    /// Nodes that are switched off: they neither run nor receive.
    off: Vec<usize>,
    /// Nodes behind a firewall that blocks UDP both ways.
    udp_off: Vec<usize>,
    /// Open WebSocket connections.
    streams: Vec<SimStream>,
    /// Accepted connections a node was told to keep (see
    /// `StreamCommand::Keep`).
    kept: Vec<(usize, StreamId)>,
    /// How many connections each node opened (or tried to).
    connects: HashMap<usize, usize>,
    /// Nodes in the same local network: they reach each other at their own
    /// addresses, and at their public ones only with `hairpin`. Nobody else
    /// reaches the address of a node behind a NAT.
    lan: Vec<usize>,
    hairpin: bool,
    /// Another host in that network.
    stranger: Option<Stranger>,
}

/// A host that isn't the peer: what it gets, and how it answers a handshake
/// packet.
struct Stranger {
    addr: SocketAddr,
    got: Vec<Wire>,
    answer: fn(&Packet) -> Vec<Vec<u8>>,
}

#[derive(Clone)]
struct NodeSpec {
    overlay: &'static str,
    addr: &'static str,
    /// Static host map entries: (overlay, endpoints), each an IP address or a
    /// host name with port.
    hosts: Vec<(&'static str, Vec<&'static str>)>,
    lighthouse: Lighthouses,
    relay: Relays,
    public: Option<&'static str>,
    restricted: bool,
    aliases: Vec<&'static str>,
    groups: Vec<&'static str>,
    /// The CA (index into `Sim::cas`) that issues the node's certificate.
    issuer: usize,
    /// The CAs the node trusts, with their expiry.
    trusted: Vec<(usize, Option<u64>)>,
    /// Whether the node's certificate is unsigned (`issuer` is ignored).
    unsigned: bool,
    /// IDs of the certificates the node pins.
    pinned: Vec<[u8; 32]>,
    blocked: Blocklist,
    rules: Rules,
    timers: Timers,
    suite: Suite,
    accepted_suites: Vec<Suite>,
    aeads: Vec<AeadAlgorithm>,
    /// The PSK the node sends (all bytes this value), further accepted
    /// ones, and whether it requires one.
    psk: Option<u8>,
    accepted_psks: Vec<u8>,
    require_psk: bool,
    /// The TUN MTU, which determines the AEAD's packet limit.
    mtu: usize,
    /// The certificate's addresses; empty: just `overlay`/64. Otherwise,
    /// `overlay` must be the address that identifies the node.
    addresses: Vec<&'static str>,
    /// Routes: (prefix, gateways, separated by spaces).
    routes: Vec<(&'static str, &'static str)>,
    /// Segments in the certificate, and what the configuration forwards in
    /// them (which may be nothing).
    segments: Vec<(&'static str, Vec<&'static str>)>,
    /// The certificate's hostnames.
    hostnames: Vec<&'static str>,
    websocket: WebSocketSettings,
    /// Whether the node accepts WebSocket connections, at its address (any
    /// port).
    websocket_listen: bool,
}

impl NodeSpec {
    fn addresses(&self) -> Vec<Prefix> {
        if self.addresses.is_empty() {
            let overlay: Ipv6Addr = self.overlay.parse().unwrap();
            vec![Prefix::new(overlay.into(), 64).unwrap()]
        } else {
            self.addresses.iter().map(|n| n.parse().unwrap()).collect()
        }
    }

    /// The node's first IPv4 address.
    fn ipv4(&self) -> Ipv4Addr {
        self.addresses()
            .iter()
            .find_map(|n| match n.addr() {
                IpAddr::V4(a) => Some(a),
                IpAddr::V6(_) => None,
            })
            .expect("an IPv4 address")
    }
}

fn allow_all() -> Rules {
    Rules {
        inbound: vec![Rule {
            protocol: Protocol::Any,
            port: None,
            peers: Peers::All,
            local: None,
        }],
        outbound: vec![],
        ..Rules::default()
    }
}

fn spec(
    overlay: &'static str,
    addr: &'static str,
    peer: &'static str,
    peer_addr: &'static str,
) -> NodeSpec {
    NodeSpec {
        overlay,
        addr,
        hosts: vec![(peer, vec![peer_addr])],
        lighthouse: Lighthouses::default(),
        relay: Relays::default(),
        public: None,
        restricted: false,
        aliases: vec![],
        groups: vec!["test"],
        issuer: 0,
        trusted: vec![(0, None), (1, None)],
        unsigned: false,
        pinned: vec![],
        blocked: Blocklist::default(),
        rules: allow_all(),
        timers: Timers::default(),
        suite: Suite::MlKem768X25519,
        accepted_suites: vec![Suite::MlKem768X25519],
        aeads: AeadAlgorithm::ALL.to_vec(),
        psk: None,
        accepted_psks: vec![],
        require_psk: false,
        mtu: MTU,
        addresses: vec![],
        routes: vec![],
        segments: vec![],
        hostnames: vec![],
        websocket: WebSocketSettings::default(),
        websocket_listen: false,
    }
}

fn psk_config(spec: &NodeSpec) -> PskConfig {
    let psk = |byte: u8| Psk::new(Zeroizing::new([byte; PSK_LEN]));
    PskConfig {
        send: spec.psk.map(psk),
        accepted: spec
            .psk
            .iter()
            .chain(&spec.accepted_psks)
            .map(|&b| psk(b))
            .collect(),
        require: spec.require_psk,
    }
}

static ISSUED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A new key and certificate for a node.
fn make_identity(cas: &[SigningKey], spec: &NodeSpec) -> Identity {
    let key = SigningKey::generate();
    let real_now = unix_now();
    let tbs = Tbs {
        name: spec.overlay.into(),
        addresses: spec.addresses(),
        groups: spec.groups.iter().map(|g| g.to_string()).collect(),
        segments: spec.segments.iter().map(|(s, _)| s.to_string()).collect(),
        hostnames: spec.hostnames.iter().map(|h| h.to_string()).collect(),
        // later for every certificate, as for a CA issuing them one
        // after another (newer certificates win, see `Claims`)
        issued_at: real_now - 1000 + ISSUED.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        not_after: real_now + 10 * 86_400,
        public_key: key.public_key().clone(),
    };
    let certificate = if spec.unsigned {
        Certificate::unsigned(tbs)
    } else {
        Certificate::issue(tbs, &cas[spec.issuer])
    };
    Identity {
        certificate,
        key: key.into(),
        anchors: TrustAnchors::new(spec.trusted.iter().map(|&(ca, not_after)| TrustAnchor {
            public_key: cas[ca].public_key().clone(),
            name: None,
            not_after,
        }))
        .with_pinned(spec.pinned.iter().copied())
        .with_blocklist(spec.blocked.clone()),
        suite: spec.suite,
        accepted_suites: spec.accepted_suites.clone(),
        aeads: spec.aeads.clone(),
        psk: psk_config(spec),
    }
}

type SentLookups = Arc<Mutex<Vec<(u32, String, u16)>>>;

/// Records the lookups a node sends; the test answers them.
struct RecordLookups(SentLookups);

impl Lookups for RecordLookups {
    fn send(&mut self, id: u32, name: &str, port: u16) -> std::io::Result<()> {
        self.0.lock().unwrap().push((id, name.into(), port));
        Ok(())
    }
}

fn make_settings(spec: &NodeSpec) -> Settings {
    let mut hosts = Hosts::default();
    for (overlay, entries) in &spec.hosts {
        let overlay: Ipv6Addr = overlay.parse().unwrap();
        for entry in entries {
            if entry.starts_with("ws") {
                let url = WsUrl::parse(entry).unwrap();
                hosts.websockets.insert(overlay, url);
                continue;
            }
            match entry.parse() {
                Ok(addr) => hosts.addrs.entry(overlay).or_default().push(addr),
                Err(_) => {
                    let (name, port) = entry.rsplit_once(':').unwrap();
                    let name = (name.to_string(), port.parse().unwrap());
                    hosts.names.entry(overlay).or_default().push(name);
                }
            }
        }
    }
    Settings {
        hosts,
        websocket: spec.websocket.clone(),
        lighthouse: spec.lighthouse.clone(),
        relay: spec.relay.clone(),
        rules: spec.rules.clone(),
        timers: spec.timers.clone(),
        max_ciphertext_len: spec.mtu + TAG_LEN,
        routes: spec_routes(spec),
        segments: spec
            .segments
            .iter()
            .map(|(name, forward)| crate::dataplane::multicast::Configured {
                name: name.to_string(),
                forward: forward.iter().map(|f| f.parse().unwrap()).collect(),
                open: false,
            })
            .collect(),
        dns_zone: spec.lighthouse.am_lighthouse.then(|| "internal".into()),
        enrollment: None,
    }
}

fn spec_routes(spec: &NodeSpec) -> crate::dataplane::addressing::Routes {
    crate::dataplane::addressing::Routes::new(spec.routes.iter().map(|(p, via)| {
        let via = via.split(' ').map(|v| to_mapped(v.parse().unwrap()));
        (p.parse().unwrap(), via.collect())
    }))
}

fn make_node(cas: &[SigningKey], spec: NodeSpec, start: Instant) -> Node {
    make_node_at(cas, spec, start, start)
}

/// The buffer pools of a new node: receive buffers (for the pending
/// table) and output buffers.
#[cfg(not(fuzzing))]
fn pools() -> (
    &'static crate::dataplane::buffer::BufferPool,
    &'static crate::dataplane::buffer::BufferPool,
) {
    use crate::dataplane::buffer::BufferPool;
    (
        BufferPool::leaked(64, RECV_BUF_SIZE),
        BufferPool::leaked(64, OUTPUT_BUF_SIZE),
    )
}

#[cfg(fuzzing)]
use sim_fuzz::pools;

/// A node of a simulation that started at `start`, (re)started at `now`.
fn make_node_at(cas: &[SigningKey], spec: NodeSpec, start: Instant, now: Instant) -> Node {
    let (recv_pool, output_pool) = pools();
    let overlay: Ipv6Addr = spec.overlay.parse().unwrap();
    let identity = make_identity(cas, &spec);
    assert_eq!(identity.certificate.tbs().address(), overlay);
    let (control_tx, control_rx) = bounded(1024);
    let (handshakes_tx, handshakes_rx) = bounded(1024);
    let shared: &'static Shared = Box::leak(Box::new(Shared {
        table: TunnelTable::new(),
        conntrack: Conntrack::new(1024, 1024),
        relay: Default::default(),
        pending: PendingTable::new(recv_pool, 16),
        output_pool,
        control: control_tx,
        handshakes: handshakes_tx,
        our_overlay: overlay,
        addressing: Addressing::new(
            PrefixSet::new(spec.addresses().iter().map(|n| Prefix::host(n.addr()))),
            spec.rules.served(),
            spec_routes(&spec),
        )
        .with_networks(&spec.addresses()),
        tun_offload: TunOffload::TcpUdp,
        epoch: start,
        counters: crate::dataplane::worker::counters(1),
        stream_ids: Default::default(),
        resolver: None,
        zone_tap: None,
        serve_tap: None,
        gateway_tap: None,
    }));
    let io = TestIo::default();
    let lookups = SentLookups::default();
    Node {
        addr: spec.addr.parse().unwrap(),
        aliases: spec.aliases.iter().map(|a| a.parse().unwrap()).collect(),
        public: spec.public.map(|p| p.parse().unwrap()),
        restricted: spec.restricted,
        opened: HashSet::new(),
        overlay,
        control: {
            let mut control = Control::new(
                identity,
                shared,
                Box::new(io.clone()),
                make_settings(&spec),
                Some(Box::new(RecordLookups(lookups.clone()))),
                now,
            );
            // simulated time, Unix time included
            control.clock = Clock::Derived(now, unix_now());
            control
        },
        lookups,
        spec,
        shared,
        events: control_rx,
        handshakes: handshakes_rx,
        io,
        delivered: Vec::new(),
        back: Vec::new(),
        rx: RxStats::default(),
        reassembly: Reassembly::new(),
        tx: TxStats::default(),
    }
}

/// An IPv4 packet (protocol 253, for experiments).
fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 253;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    crate::dataplane::segment::set_ipv4_header_checksum(&mut p);
    p.extend_from_slice(payload);
    p
}

fn ipv6(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
    ipv6_with(59, src, dst, payload) // no next header
}

fn ipv6_with(next: u8, src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    p[6] = next;
    p[7] = 64;
    p[8..24].copy_from_slice(&src.octets());
    p[24..40].copy_from_slice(&dst.octets());
    p.extend_from_slice(payload);
    p
}

impl Sim {
    fn new(specs: Vec<NodeSpec>) -> Sim {
        let cas = [SigningKey::generate(), SigningKey::generate()];
        let start = Instant::now();
        Sim {
            start,
            now: start,
            nodes: specs
                .into_iter()
                .map(|s| make_node(&cas, s, start))
                .collect(),
            cas,
            in_flight: Vec::new(),
            latency: Duration::from_millis(10),
            handshake_delay: Duration::ZERO,
            drop: None,
            tamper: None,
            cut: Vec::new(),
            off: Vec::new(),
            udp_off: Vec::new(),
            streams: Vec::new(),
            kept: Vec::new(),
            connects: HashMap::new(),
            lan: Vec::new(),
            hairpin: true,
            stranger: None,
        }
    }

    /// Two nodes A (fd00::1) and B (fd00::2) that know each other.
    fn pair() -> Sim {
        Sim::pair_with(|_| {})
    }

    fn pair_with(f: impl Fn(&mut NodeSpec)) -> Sim {
        let mut a = spec("fd00::1", "10.0.0.1:4242", "fd00::2", "10.0.0.2:4242");
        let mut b = spec("fd00::2", "10.0.0.2:4242", "fd00::1", "10.0.0.1:4242");
        f(&mut a);
        f(&mut b);
        Sim::new(vec![a, b])
    }

    /// Reload node `i` with a changed configuration. With `new_certificate`,
    /// it also gets a new key and certificate (as from `spec`).
    fn reload(&mut self, i: usize, new_certificate: bool, f: impl FnOnce(&mut NodeSpec)) {
        let mut spec = self.nodes[i].spec.clone();
        f(&mut spec);
        let node = &self.nodes[i];
        let identity = if new_certificate {
            make_identity(&self.cas, &spec)
        } else {
            // same certificate and key, possibly different CAs
            let current = &node.control.identity;
            Identity {
                certificate: current.certificate.clone(),
                key: current.key.clone(),
                anchors: make_identity(&self.cas, &spec).anchors,
                suite: spec.suite,
                accepted_suites: spec.accepted_suites.clone(),
                aeads: spec.aeads.clone(),
                psk: psk_config(&spec),
            }
        };
        let settings = make_settings(&spec);
        let now = self.now;
        let node = &mut self.nodes[i];
        node.spec = spec;
        node.control.reload(Reload { identity, settings }, now);
        self.pump(i);
    }

    fn elapsed(&self) -> Duration {
        self.now - self.start
    }

    fn tick(&self) -> u64 {
        ticks(self.elapsed())
    }

    fn schedule(&mut self, from: usize, to: UdpEndpoint, wire: Wire) {
        let to_addr = to.remote;
        let elapsed = self.elapsed();
        let sender = &mut self.nodes[from];
        sender.opened.insert(to_addr);
        // the source: the chosen local address (which must be one of ours),
        // else the main one; a NAT replaces it with the public one
        let src = match to.local {
            Some(ip) => {
                let own = std::iter::once(sender.addr).chain(sender.aliases.iter().copied());
                let addr = own.into_iter().find(|a| a.ip() == ip);
                addr.expect("sending from an address the node doesn't have")
            }
            None => sender.addr,
        };
        let src = sender.public.unwrap_or(src);
        if self.udp_off.contains(&from)
            || self.drop.as_mut().is_some_and(|f| f(from, &wire, elapsed))
        {
            return;
        }
        if let Some(stranger) = &mut self.stranger
            && stranger.addr == to_addr
            && self.lan.contains(&from)
        {
            if let Wire::Handshake(packet) = &wire {
                let at = self.now + Duration::from_micros(500);
                for answer in (stranger.answer)(&Packet::parse(packet).unwrap()) {
                    let src = Endpoint::new(to_addr, Some(self.nodes[from].addr.ip()));
                    self.in_flight
                        .push((at, from, src, Wire::Handshake(answer)));
                }
            }
            stranger.got.push(wire);
            return;
        }
        // packets to unknown addresses are lost; a NAT forwards everything
        // (full cone)
        if let Some(to) = self.nodes.iter().position(|n| {
            n.addr == to_addr || n.public == Some(to_addr) || n.aliases.contains(&to_addr)
        }) {
            if self.cut.contains(&(from, to))
                || self.cut.contains(&(to, from))
                || self.udp_off.contains(&to)
            {
                return;
            }
            // the local address the packet arrives at (behind a NAT: the
            // node's own)
            let node = &self.nodes[to];
            let neighbors = self.lan.contains(&from) && self.lan.contains(&to);
            let public = node.public == Some(to_addr);
            if (public && neighbors && !self.hairpin)
                || (!public && node.public.is_some() && !neighbors)
            {
                return;
            }
            let inside = neighbors && !public;
            let src = match inside {
                true => self.nodes[from].addr,
                false => src,
            };
            let local = if node.public == Some(to_addr) {
                node.addr.ip()
            } else {
                to_addr.ip()
            };
            let src = Endpoint::new(src, Some(local));
            let delay = match wire {
                Wire::Handshake(_) => self.latency + self.handshake_delay,
                Wire::Data(_) => self.latency,
            };
            let delay = match inside {
                true => Duration::from_millis(1),
                false => delay,
            };
            self.in_flight.push((self.now + delay, to, src, wire));
        }
    }

    /// Send `wire` from node `from` through its WebSocket connection `id`
    /// (lost if there's none, as the WebSocket thread drops it).
    fn schedule_stream(&mut self, from: usize, id: StreamId, wire: Wire) {
        let other = self.streams.iter().find_map(|s| {
            if s.client == (from, id) {
                Some(s.server)
            } else if s.server == (from, id) {
                Some(s.client)
            } else {
                None
            }
        });
        if let Some((to, other_id)) = other {
            let at = self.now + self.latency;
            self.in_flight
                .push((at, to, Endpoint::Stream(other_id), wire));
        }
    }

    /// What the WebSocket thread does with node `i`'s command: connect to
    /// the node that accepts connections at the target's address (right
    /// away, and only if `i` may reach it), or close.
    fn stream_command(&mut self, i: usize, command: StreamCommand) {
        match command {
            StreamCommand::Connect { id, target } => {
                *self.connects.entry(i).or_default() += 1;
                let server = self
                    .nodes
                    .iter()
                    .position(|n| n.spec.websocket_listen && n.addr.ip() == target.addr.ip());
                match server.filter(|&j| !self.off.contains(&j) && !self.cut.contains(&(i, j))) {
                    Some(j) => {
                        let server_id = self.nodes[j].shared.stream_ids.next();
                        self.streams.push(SimStream {
                            client: (i, id),
                            server: (j, server_id),
                        });
                    }
                    None => self.stream_gone(i, id),
                }
            }
            StreamCommand::Close { id } => self.close_stream(i, id),
            StreamCommand::Keep { id } => self.kept.push((i, id)),
        }
    }

    /// Node `i`'s connection `id` closes, at both ends.
    fn close_stream(&mut self, i: usize, id: StreamId) {
        let Some(index) = self
            .streams
            .iter()
            .position(|s| s.client == (i, id) || s.server == (i, id))
        else {
            return;
        };
        let stream = self.streams.remove(index);
        for (node, id) in [stream.client, stream.server] {
            self.stream_gone(node, id);
        }
    }

    /// Tell node `i` its connection `id` closed.
    fn stream_gone(&mut self, i: usize, id: StreamId) {
        let _ = self.nodes[i]
            .shared
            .control
            .try_send(ControlEvent::StreamClosed { id });
    }

    /// The WebSocket connections node `i` has open (as either end).
    fn streams_of(&self, i: usize) -> usize {
        self.streams
            .iter()
            .filter(|s| s.client.0 == i || s.server.0 == i)
            .count()
    }

    /// Send encrypted send groups from node `from` over the link.
    fn send_groups(&mut self, from: usize, records: Vec<Vec<u8>>) {
        for record in records {
            let group = SendGroup::parse(&record);
            let datagrams = group.datagrams.chunks(usize::from(group.segment_size));
            match group.dst {
                Direct::Udp(dst) => {
                    for datagram in datagrams {
                        self.schedule(from, dst, Wire::Data(datagram.to_vec()));
                    }
                }
                Direct::Stream(id) => {
                    for datagram in datagrams {
                        self.schedule_stream(from, id, Wire::Data(datagram.to_vec()));
                    }
                }
            }
        }
    }

    /// Collect everything node `i`'s control thread produced.
    fn collect(&mut self, i: usize) {
        let collected = {
            let mut io = self.nodes[i].io.0.lock().unwrap();
            let full = io.commands_full;
            let collected = std::mem::take(&mut *io);
            io.commands_full = full;
            collected
        };
        for (packet, to) in collected.handshake {
            let wire = if packet.first() == Some(&OUTER_PACKET_TYPE_PUNCH) {
                Wire::Data(packet)
            } else {
                Wire::Handshake(packet)
            };
            self.schedule(i, to, wire);
        }
        for command in collected.commands {
            self.stream_command(i, command);
        }
        self.send_groups(i, collected.data);
        for record in collected.tun {
            self.nodes[i]
                .delivered
                .push(record[VIRTIO_NET_HDR_LEN..].to_vec());
        }
    }

    /// Let node `i`'s control thread handle its events and timers.
    fn pump(&mut self, i: usize) {
        #[cfg(fuzzing)]
        sim_fuzz::context(i, self.elapsed());
        if self.off.contains(&i) {
            return;
        }
        let now = self.now;
        let node = &mut self.nodes[i];
        // like the control thread, until no events are left: handling one
        // (or a timeout) may queue more, e.g. flushed packets that are
        // queued again and ask for a tunnel
        for round in 0.. {
            let events = std::iter::from_fn(|| node.events.try_recv().ok());
            let handshakes = std::iter::from_fn(|| node.handshakes.try_recv().ok());
            let batch = events.chain(handshakes).collect::<Vec<_>>();
            if batch.is_empty() && round > 0 {
                break;
            }
            assert!(round < 1000, "node {i}: handling events keeps causing more");
            for mut event in batch {
                if let Some(tamper) = &mut self.tamper {
                    tamper(i, &mut event);
                }
                node.control.handle_event(event, now);
            }
            if round == 0 {
                node.control.handle_timeouts(now);
            }
        }
        // every queued packet must still have a tunnel on its way (or be
        // dropped): otherwise its peer is unreachable for good
        let orphaned = node.control.orphaned_pending();
        assert!(
            orphaned.is_empty(),
            "node {i}: packets queued for {orphaned:?} with nothing to send or drop them"
        );
        self.collect(i);
    }

    /// Node `i` is killed and started again: a new node from the same
    /// configuration, without any state, that told nobody it went away.
    fn restart(&mut self, i: usize) {
        let spec = self.nodes[i].spec.clone();
        let mut node = make_node_at(&self.cas, spec, self.start, self.now);
        // the same Unix clock as the others (and as before)
        node.control.clock = self.nodes[i].control.clock;
        self.nodes[i] = node;
        self.off.retain(|&j| j != i);
    }

    /// An application on node `from` sends a packet to node `to`, through
    /// TUN and the send path.
    fn send(&mut self, from: usize, to: usize, payload: &[u8]) {
        let overlay = self.nodes[to].overlay;
        self.send_to(from, overlay, payload);
    }

    fn send_to(&mut self, from: usize, to: Ipv6Addr, payload: &[u8]) {
        let packet = ipv6(self.nodes[from].overlay, to, payload);
        self.send_packet(from, packet);
    }

    /// Send an IPv4 packet from node `from`'s IPv4 address to `to`.
    fn send_v4(&mut self, from: usize, to: Ipv4Addr, payload: &[u8]) {
        let packet = ipv4(self.nodes[from].spec.ipv4(), to, payload);
        self.send_packet(from, packet);
    }

    /// Send a TCP segment (header only, no checksum) with `payload`.
    fn send_tcp(&mut self, from: usize, to: usize, ports: (u16, u16), payload: &[u8]) {
        let mut segment = vec![0u8; 20];
        segment[0..2].copy_from_slice(&ports.0.to_be_bytes());
        segment[2..4].copy_from_slice(&ports.1.to_be_bytes());
        segment[12] = 5 << 4;
        segment.extend_from_slice(payload);
        let (src, dst) = (self.nodes[from].overlay, self.nodes[to].overlay);
        self.send_packet(from, ipv6_with(6, src, dst, &segment));
    }

    fn send_packet(&mut self, from: usize, packet: Vec<u8>) {
        let tick = self.tick();
        let mut message = vec![0u8; VIRTIO_NET_HDR_LEN];
        message.extend_from_slice(&packet);
        let node = &mut self.nodes[from];
        let mut output = Output::new(node.shared.output_pool).unwrap();
        let mut ctx = TxContext {
            table: &node.shared.table,
            conntrack: &node.shared.conntrack,
            pending: &node.shared.pending,
            output_pool: node.shared.output_pool,
            control: &node.shared.control,
            addressing: &node.shared.addressing,
            scratch: &mut vec![0; crate::dataplane::tx::FRAGMENT_SCRATCH],
            side: None,
            tick,
            stats: &mut node.tx,
            rule_hits: Default::default(),
            resolver: None,
        };
        process_tun_message(&mut message, &mut output, &mut ctx);
        if let Some(side) = ctx.side.take() {
            node.back
                .extend(side.records().map(|r| r[VIRTIO_NET_HDR_LEN..].to_vec()));
        }
        let records = output.records().map(<[u8]>::to_vec).collect();
        self.send_groups(from, records);
        self.pump(from);
    }

    fn deliver(&mut self, to: usize, src: Endpoint, wire: Wire) {
        #[cfg(fuzzing)]
        sim_fuzz::context(to, self.elapsed());
        if self.off.contains(&to) {
            return;
        }
        let node = &self.nodes[to];
        if let Some(remote) = src.remote()
            && node.restricted
            && !node.opened.contains(&remote)
        {
            return;
        }
        match wire {
            Wire::Handshake(packet) => {
                let now = self.now;
                self.nodes[to]
                    .control
                    .handle_event(ControlEvent::Handshake { src, packet }, now);
            }
            Wire::Data(mut datagram) => {
                let tick = self.tick();
                let node = &mut self.nodes[to];
                let mut output = Output::new(node.shared.output_pool).unwrap();
                let mut gro = Coalescer::new(TunOffload::TcpUdp);
                let mut ctx = RxContext {
                    table: &node.shared.table,
                    conntrack: &node.shared.conntrack,
                    output_pool: node.shared.output_pool,
                    control: &node.shared.control,
                    handshakes: &node.shared.handshakes,
                    relay: &node.shared.relay,
                    addressing: &node.shared.addressing,
                    forward: None,
                    tick,
                    tun_offload: TunOffload::TcpUdp,
                    stats: &mut node.rx,
                    received: Default::default(),
                    rule_hits: Default::default(),
                    peer: Default::default(),
                    inbound_run: Default::default(),
                    zone_tap: None,
                    serve_tap: None,
                    gateway_tap: None,
                };
                handle_datagram(src, false, &mut datagram, &mut output, &mut gro, &mut ctx);
                ctx.received.flush(ctx.table);
                // as the pipeline's drainer would
                let mut drainer = RxDrainer::new(&mut ctx);
                let output = drainer.reassemble(&mut node.reassembly, output);
                let forward = drainer.side();
                for record in output.iter().flat_map(Output::records) {
                    node.delivered.push(record[VIRTIO_NET_HDR_LEN..].to_vec());
                }
                // a relay's forwarded datagrams
                if let Some(forward) = forward {
                    let records = forward.records().map(<[u8]>::to_vec).collect();
                    self.send_groups(to, records);
                }
            }
        }
        self.pump(to);
    }

    /// Advance the simulation by `duration`, delivering packets and firing
    /// timers in order.
    fn advance(&mut self, duration: Duration) {
        let until = self.now + duration;
        loop {
            for i in 0..self.nodes.len() {
                self.pump(i);
            }
            let next_packet = self.in_flight.iter().map(|(t, ..)| *t).min();
            let next_timer = (self.nodes.iter().enumerate())
                .filter(|(i, _)| !self.off.contains(i))
                .map(|(_, n)| n.control.next_deadline())
                .min();
            let Some(next) = [next_packet, next_timer].into_iter().flatten().min() else {
                break;
            };
            if next > until {
                break;
            }
            self.now = self.now.max(next);
            self.in_flight.sort_by_key(|(t, ..)| *t);
            let due = self
                .in_flight
                .iter()
                .take_while(|(t, ..)| *t <= self.now)
                .count();
            for (_, to, src, wire) in self.in_flight.drain(..due).collect::<Vec<_>>() {
                self.deliver(to, src, wire);
            }
        }
        self.now = until;
        for i in 0..self.nodes.len() {
            self.pump(i);
        }
    }

    /// The tunnel node `i` currently sends through to node `j`, as
    /// (our ID, peer's ID).
    fn route(&self, i: usize, j: usize) -> Option<(TunnelId, TunnelId)> {
        self.nodes[i]
            .shared
            .table
            .with_overlay(&self.nodes[j].overlay, |t| (t.id(), t.remote_id()))
    }

    fn tunnels(&self, i: usize, j: usize) -> usize {
        self.nodes[i]
            .control
            .peers
            .get(&self.nodes[j].overlay)
            .map_or(0, |p| p.tunnels.len())
    }

    fn payloads(&self, i: usize) -> Vec<Vec<u8>> {
        self.nodes[i]
            .delivered
            .iter()
            .map(|p| p[if p[0] >> 4 == 4 { 20 } else { 40 }..].to_vec())
            .collect()
    }
}

fn is_handshake(wire: &Wire) -> bool {
    matches!(wire, Wire::Handshake(_))
}

#[test]
fn first_contact_delivers_queued_packets() {
    let mut sim = Sim::pair();
    // three packets before there is any tunnel
    for i in 0..3u8 {
        sim.send(0, 1, &[i]);
    }
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [vec![0], vec![1], vec![2]]);
    // both sides send through the same tunnel
    let (a, a_remote) = sim.route(0, 1).unwrap();
    let (b, b_remote) = sim.route(1, 0).unwrap();
    assert_eq!((a, a_remote), (b_remote, b));
    // and the reply comes back
    sim.send(1, 0, b"reply");
    sim.advance(Duration::from_millis(100));
    assert_eq!(sim.payloads(0), [b"reply".to_vec()]);
}

#[test]
fn first_packet_overtaking_message_3_is_queued() {
    let mut sim = Sim::pair();
    // handshake packets are slower, so the first data packet overtakes
    // message 3
    sim.handshake_delay = Duration::from_millis(1);
    sim.send(0, 1, b"first");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"first".to_vec()]);
    assert_eq!(sim.nodes[1].rx.early, 1, "went through the early queue");
    assert_eq!(sim.nodes[1].rx.unknown_tunnel, 0);
}

#[test]
fn simultaneous_handshakes_agree_on_one_tunnel() {
    let mut sim = Sim::pair();
    sim.send(0, 1, b"from a");
    sim.send(1, 0, b"from b");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(0), [b"from b".to_vec()]);
    assert_eq!(sim.payloads(1), [b"from a".to_vec()]);
    assert_eq!((sim.tunnels(0, 1), sim.tunnels(1, 0)), (2, 2));
    let (a, a_remote) = sim.route(0, 1).unwrap();
    let (b, b_remote) = sim.route(1, 0).unwrap();
    assert_eq!(
        (a, a_remote),
        (b_remote, b),
        "both sides must send through the same tunnel"
    );
    // without traffic, both expire; new traffic starts over
    sim.advance(Duration::from_secs(20 * 60));
    sim.send(0, 1, b"later");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1).last().unwrap(), b"later");
}

/// Send a packet from A to B every `interval` for `duration`, and check
/// that all of them arrive exactly once and in order.
/// Returns how many different tunnels A sent through.
fn steady_traffic(sim: &mut Sim, duration: Duration, interval: Duration, replies: bool) -> usize {
    let before = sim.payloads(1).len();
    let count = (duration.as_millis() / interval.as_millis()) as u32;
    let mut routes = std::collections::HashSet::new();
    for i in 0..count {
        sim.send(0, 1, &i.to_be_bytes());
        if replies {
            sim.send(1, 0, &i.to_be_bytes());
        }
        sim.advance(interval);
        routes.extend(sim.route(0, 1));
    }
    sim.advance(Duration::from_secs(1));
    let got: Vec<Vec<u8>> = sim.payloads(1)[before..].to_vec();
    let expected: Vec<Vec<u8>> = (0..count).map(|i| i.to_be_bytes().to_vec()).collect();
    assert_eq!(got.len(), expected.len(), "lost or duplicated packets");
    assert_eq!(got, expected);
    routes.len()
}

fn short_lifetime(s: &mut NodeSpec) {
    s.timers = Timers::with_lifetime(Duration::from_secs(60));
}

#[test]
fn rekeys_without_loss() {
    let mut sim = Sim::pair_with(short_lifetime);
    let tunnels = steady_traffic(
        &mut sim,
        Duration::from_secs(200),
        Duration::from_millis(250),
        true,
    );
    // a 60 s lifetime with rekeys 15 s before the end: a new tunnel about
    // every 45 s
    assert!(tunnels >= 4, "only {tunnels} tunnels used");
    // at most the current tunnel and the one being replaced
    assert!(sim.tunnels(0, 1) <= 2 && sim.tunnels(1, 0) <= 2);
    // no data for removed tunnels (nothing was lost, see steady_traffic);
    // only the Close of each expired tunnel, which crosses B's own expiry
    // of it (same lifetime)
    assert!(sim.nodes[1].rx.unknown_tunnel as usize <= tunnels);
}

#[test]
fn one_directional_traffic_is_rekeyed_too() {
    // B never sends data, only keepalives
    let mut sim = Sim::pair_with(short_lifetime);
    let tunnels = steady_traffic(
        &mut sim,
        Duration::from_secs(200),
        Duration::from_millis(250),
        false,
    );
    assert!(tunnels >= 4, "only {tunnels} tunnels used");
}

/// Burn send counters of node `i`'s tunnel to node `j`, up to `fraction`
/// of its AES-GCM packet limit (with the default MTU, unless given).
fn use_up_counters(sim: &Sim, i: usize, j: usize, fraction: f64, mtu: usize) {
    let limit = AeadAlgorithm::Aes256Gcm.max_packets(mtu + TAG_LEN);
    sim.nodes[i]
        .shared
        .table
        .with_overlay(&sim.nodes[j].overlay, |t| {
            t.reserve_counters((limit as f64 * fraction) as u64)
                .unwrap();
        })
        .unwrap();
}

#[test]
fn initiator_rekeys_for_the_responders_key_limit() {
    let mut sim = Sim::pair();
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_secs(1));
    let first = sim.route(0, 1).unwrap();
    // B (the responder) has used up 80% of its key: A sees that from B's
    // counters, and rekeys although B wouldn't yet
    use_up_counters(&sim, 1, 0, 0.8, MTU);
    let tunnels = steady_traffic(
        &mut sim,
        Duration::from_secs(10),
        Duration::from_millis(250),
        true,
    );
    assert_eq!(tunnels, 2, "rekeyed once");
    let second = sim.route(0, 1).unwrap();
    assert_ne!(first, second);
    let initiator = |i: usize, j: usize, id: TunnelId| {
        let peer = &sim.nodes[i].control.peers[&sim.nodes[j].overlay];
        peer.tunnels
            .iter()
            .find(|t| t.tunnel.id() == id)
            .map(|t| t.initiator)
    };
    assert_eq!(initiator(0, 1, second.0), Some(true), "A started it");
}

#[test]
fn responder_rekeys_for_its_own_key_limit() {
    // B has a much larger MTU, so its packet limit is lower than A
    // estimates: at 90% of B's limit, A doesn't see a reason to rekey
    let mut a = spec("fd00::1", "10.0.0.1:4242", "fd00::2", "10.0.0.2:4242");
    let mut b = spec("fd00::2", "10.0.0.2:4242", "fd00::1", "10.0.0.1:4242");
    a.mtu = MTU;
    b.mtu = 9000;
    let mut sim = Sim::new(vec![a, b]);
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_secs(1));
    let first = sim.route(0, 1).unwrap();
    use_up_counters(&sim, 1, 0, 0.9, 9000);
    let tunnels = steady_traffic(
        &mut sim,
        Duration::from_secs(10),
        Duration::from_millis(250),
        false,
    );
    assert_eq!(tunnels, 2, "rekeyed once");
    let (_, b_side) = sim.route(0, 1).unwrap();
    assert_ne!(first.1, b_side);
    let peer = &sim.nodes[1].control.peers[&sim.nodes[0].overlay];
    let info = peer
        .tunnels
        .iter()
        .find(|t| t.tunnel.id() == b_side)
        .unwrap();
    assert!(info.initiator, "B started it");
}

#[test]
fn reaching_the_key_limit_closes_the_tunnel() {
    let mut sim = Sim::pair();
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_secs(1));
    let first = sim.route(0, 1).unwrap();
    // leave a few counters (the handshake's data used some already)
    let limit = AeadAlgorithm::Aes256Gcm.max_packets(MTU + TAG_LEN);
    use_up_counters(&sim, 0, 1, (limit - 10) as f64 / limit as f64, MTU);
    // A rekeys right away, but traffic keeps using the old tunnel until
    // it's full: then it closes, and the new tunnel carries the rest
    for i in 0..20u8 {
        sim.send(0, 1, &[i]);
    }
    sim.advance(Duration::from_secs(1));
    sim.send(0, 1, b"after");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1).last().unwrap(), b"after");
    assert_ne!(sim.route(0, 1).unwrap(), first);
    assert_eq!(sim.tunnels(0, 1), 1, "the closed tunnel is gone");
}

#[test]
fn lost_acknowledgement_of_a_rekey() {
    // every acknowledgement of message 3 from B gets lost, and B sends no
    // data that could confirm the new tunnel instead
    let mut sim = Sim::pair_with(short_lifetime);
    sim.drop = Some(Box::new(|from, wire, _| {
        let Wire::Handshake(p) = wire else {
            return false;
        };
        let p = Packet::parse(p).unwrap();
        from == 1 && p.header.message == 3 && matches!(p.body, Body::Ack { .. })
    }));
    let tunnels = steady_traffic(
        &mut sim,
        Duration::from_secs(200),
        Duration::from_millis(250),
        false,
    );
    assert!(tunnels >= 4, "only {tunnels} tunnels used");
}

#[test]
fn dead_peer_is_detected() {
    let mut sim = Sim::pair();
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.tunnels(0, 1), 1);
    // from now on, nothing from B arrives
    sim.drop = Some(Box::new(|from, _, _| from == 1));
    for i in 0..10u8 {
        sim.send(0, 1, &[i]);
        sim.advance(Duration::from_secs(2));
    }
    // the tunnel was removed after about 15 s; newer packets started a new
    // handshake, which can't complete
    assert_eq!(sim.tunnels(0, 1), 0);
}

/// Drops `node`'s acknowledgements of message 3.
fn drop_acks_of_message_3(node: usize) -> DropFn {
    Box::new(move |from, wire, _| {
        let Wire::Handshake(p) = wire else {
            return false;
        };
        let p = Packet::parse(p).unwrap();
        from == node && p.header.message == 3 && matches!(p.body, Body::Ack { .. })
    })
}

/// Whether node `i` runs a handshake with node `j` that it started.
fn initiating(sim: &Sim, i: usize, j: usize) -> bool {
    let peer = sim.nodes[j].overlay;
    sim.nodes[i]
        .control
        .peers
        .get(&peer)
        .is_some_and(|p| !p.initiating.is_empty())
}

/// Node `from` sends to node `to` every second for `seconds`; returns how
/// many of those packets arrived.
fn send_every_second(sim: &mut Sim, from: usize, to: usize, seconds: u8) -> usize {
    let before = sim.payloads(to).len();
    for i in 0..seconds {
        sim.send(from, to, &[i]);
        sim.advance(Duration::from_secs(1));
    }
    sim.payloads(to).len() - before
}

/// A user's incident (Weft 0.1.5): the responder was killed after it took
/// message 3, before its acknowledgement arrived, and without a Close. The
/// initiator's handshake stayed registered until it gave up (30 s after
/// it started), although its tunnel was up. The tunnel went dead after
/// 15 s; the next packet was queued and asked for a tunnel, but
/// `need_tunnel` left that to the handshake that was still registered,
/// which ended without looking at the queue. Every later packet only joined
/// the queue (only a peer's first queued packet asks, see
/// `dataplane::pending`): the peer stayed unreachable for good, even once
/// it was back, and nothing was logged.
#[test]
fn peer_killed_before_acknowledging_message_3() {
    let mut sim = Sim::pair();
    sim.drop = Some(drop_acks_of_message_3(1));
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_millis(100));
    assert_eq!(sim.payloads(1), [b"hello".to_vec()]);
    assert_eq!(sim.tunnels(0, 1), 1);
    assert!(
        initiating(&sim, 0, 1),
        "still waiting for the acknowledgement"
    );
    // B is killed
    sim.off.push(1);
    // A keeps sending: the tunnel goes dead after 15 s, and later packets
    // land in the window before the old handshake gives up
    sim.drop = None;
    send_every_second(&mut sim, 0, 1, 25);
    assert_eq!(sim.tunnels(0, 1), 0);
    // B is back, and A's packets reach it again
    sim.restart(1);
    let arrived = send_every_second(&mut sim, 0, 1, 60);
    assert!(arrived > 0, "A never reached B again");
    assert_eq!(sim.tunnels(0, 1), 1);
}

/// The same, with the peer found through a lighthouse (`handle_answer`
/// waits for running handshakes as well), behind NATs that need hole
/// punching.
#[test]
fn peer_killed_before_acknowledging_message_3_through_a_lighthouse() {
    let mut sim = lighthouse_net(|_, _| {});
    sim.advance(Duration::from_secs(1));
    sim.drop = Some(drop_acks_of_message_3(2));
    sim.send(1, 2, b"hello");
    sim.advance(Duration::from_millis(500));
    assert_eq!(sim.payloads(2), [b"hello".to_vec()]);
    assert!(
        initiating(&sim, 1, 2),
        "still waiting for the acknowledgement"
    );
    sim.off.push(2);
    sim.drop = None;
    send_every_second(&mut sim, 1, 2, 25);
    assert_eq!(sim.tunnels(1, 2), 0);
    sim.restart(2);
    let arrived = send_every_second(&mut sim, 1, 2, 60);
    assert!(arrived > 0, "A never reached B again");
}

/// A handshake that installed its tunnel and only waits for the
/// acknowledgement of message 3 doesn't hold up a rekey: here, the one for
/// a new certificate. It used to wait until that handshake gave up, and
/// then never happened (the tunnel kept the old certificate until it
/// expired).
#[test]
fn waiting_for_an_acknowledgement_doesnt_hold_up_a_rekey() {
    let mut sim = Sim::pair();
    // A never hears that B got message 3, and B sends no data that would
    // tell it either
    sim.drop = Some(drop_acks_of_message_3(1));
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_secs(1));
    assert!(initiating(&sim, 0, 1));
    let before = sim.route(0, 1).unwrap();
    sim.reload(0, true, |_| {});
    sim.advance(Duration::from_secs(1));
    let new = certificate_id(&sim, 0);
    let a = sim.nodes[0].overlay;
    assert!(
        sim.nodes[1].control.peers[&a]
            .tunnels
            .iter()
            .any(|t| *t.peer_certificate.id() == new),
        "B has no tunnel with A's new certificate"
    );
    sim.send(0, 1, b"after");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1).last().unwrap(), b"after");
    assert_ne!(sim.route(0, 1).unwrap(), before);
}

/// A handshake that lost its tunnel while it waited for the acknowledgement
/// of message 3 ends with it: it can't do anything for the peer anymore.
#[test]
fn removing_a_tunnel_ends_its_handshake() {
    let mut sim = Sim::pair();
    sim.drop = Some(drop_acks_of_message_3(1));
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_millis(100));
    assert!(initiating(&sim, 0, 1));
    let sessions = sim.nodes[0].control.sessions.len();
    // B closes the tunnel (it would be the same with dead peer detection)
    let b = sim.nodes[1].overlay;
    let now = sim.now;
    let index = 0;
    sim.nodes[0].control.remove_tunnel(b, index, "test");
    sim.nodes[0].control.handle_timeouts(now);
    assert!(!initiating(&sim, 0, 1));
    assert_eq!(sim.nodes[0].control.sessions.len(), sessions - 1);
    assert!(!sim.nodes[0].control.peers.contains_key(&b), "nothing left");
    // and the next packet starts a new one right away
    sim.drop = None;
    sim.send(0, 1, b"again");
    sim.advance(Duration::from_millis(100));
    assert_eq!(sim.payloads(1).last().unwrap(), b"again");
}

#[test]
fn keepalives_keep_a_quiet_peer_alive() {
    let mut sim = Sim::pair();
    // A sends every second for a minute, B never sends data
    for i in 0..60u8 {
        sim.send(0, 1, &[i]);
        sim.advance(Duration::from_secs(1));
    }
    assert_eq!(sim.payloads(1).len(), 60);
    assert_eq!(
        sim.tunnels(0, 1),
        1,
        "the tunnel must not be considered dead"
    );
}

/// A moves to another network (e.g. Wi-Fi to mobile data), and says so:
/// B follows to its new address without A sending data, and its answers
/// arrive.
#[test]
fn peers_follow_a_network_change() {
    let mut sim = Sim::pair();
    sim.send(0, 1, b"ping");
    sim.advance(Duration::from_secs(1));
    sim.send(1, 0, b"pong");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(0), [b"pong".to_vec()]);

    let moved: SocketAddr = "10.0.1.1:4242".parse().unwrap();
    sim.nodes[0].addr = moved;
    let now = sim.now;
    // sending from the old address would fail (the sim panics)
    sim.nodes[0].control.network_changed(now);
    sim.pump(0);
    sim.advance(Duration::from_millis(100));
    let a = sim.nodes[0].overlay;
    let endpoint = sim.nodes[1].shared.table.with_overlay(&a, |t| t.endpoint());
    assert_eq!(endpoint.and_then(|e| e.remote()), Some(moved));
    sim.send(1, 0, b"again");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(0), [b"pong".to_vec(), b"again".to_vec()]);
    assert_eq!(sim.tunnels(0, 1), 1);
}

#[test]
fn rejected_handshake_is_abandoned() {
    let mut sim = Sim::pair();
    sim.nodes[1].control.identity.accepted_suites.clear();
    sim.send(0, 1, b"x");
    sim.advance(Duration::from_secs(1));
    // the rejection ended the handshake right away, without retries
    assert_eq!(sim.tunnels(0, 1), 0);
    assert!(sim.nodes[0].control.sessions.is_empty());
    assert!(sim.payloads(1).is_empty());
}

/// The initiator processes at most one message 2 per handshake, and so
/// decapsulates at most once per ephemeral key (docs/wire-format.md,
/// "Processing"): after a corrupted message 2, the genuine one can't
/// complete that handshake; a new one, with a new key, does.
#[test]
fn one_message_2_per_handshake() {
    use std::sync::{Arc, Mutex};
    let mut sim = Sim::pair();
    // hold back fragment 0 of B's message 2, keeping the first copy
    let held: Arc<Mutex<Option<Vec<u8>>>> = Default::default();
    let kept = held.clone();
    sim.drop = Some(Box::new(move |from, wire, _| {
        let Wire::Handshake(p) = wire else {
            return false;
        };
        let is_fragment_0 = Packet::parse(p).is_some_and(|p| {
            p.header.message == 2 && matches!(p.body, Body::Fragment { index: 0, .. })
        });
        if from == 1 && is_fragment_0 {
            kept.lock().unwrap().get_or_insert_with(|| p.clone());
            return true;
        }
        false
    }));
    sim.send(0, 1, b"x");
    sim.advance(Duration::from_millis(100));
    let genuine = held.lock().unwrap().clone().expect("B sent message 2");
    assert!(initiating(&sim, 0, 1), "waiting for fragment 0");
    let src = Endpoint::new(sim.nodes[1].addr, Some(sim.nodes[0].addr.ip()));
    // a corrupted fragment 0 completes message 2, which fails and ends the
    // handshake
    let mut corrupted = genuine.clone();
    *corrupted.last_mut().unwrap() ^= 1;
    sim.deliver(0, src, Wire::Handshake(corrupted));
    assert!(!initiating(&sim, 0, 1), "the failed message 2 ended it");
    let failed = &sim.nodes[0].control.handshake_counters.failed;
    assert_eq!(failed.values().sum::<u64>(), 1, "{failed:?}");
    // the genuine one comes too late: the handshake and its key are gone
    sim.deliver(0, src, Wire::Handshake(genuine));
    assert_eq!(sim.tunnels(0, 1), 0);
    assert_eq!(sim.nodes[0].control.handshake_counters.established, 0);
    // after the retry delay, the next packet starts a new handshake, with a
    // new key
    sim.drop = None;
    sim.advance(Duration::from_secs(30));
    sim.send(0, 1, b"y");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.tunnels(0, 1), 1);
    assert_eq!(sim.payloads(1).last().unwrap(), b"y");
}

#[test]
fn handshake_with_the_conservative_suite() {
    // B only accepts suite 2, so a tunnel proves that A initiated with it
    let mut sim = Sim::new(vec![
        NodeSpec {
            suite: Suite::EFrodo976P384,
            ..spec("fd00::1", "10.0.0.1:4242", "fd00::2", "10.0.0.2:4242")
        },
        NodeSpec {
            suite: Suite::EFrodo976P384,
            accepted_suites: vec![Suite::EFrodo976P384],
            ..spec("fd00::2", "10.0.0.2:4242", "fd00::1", "10.0.0.1:4242")
        },
    ]);
    sim.send(0, 1, b"ping");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"ping".to_vec()]);
    sim.send(1, 0, b"pong");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(0), [b"pong".to_vec()]);
}

/// A and B with the given PSK settings: (sent, further accepted, required).
fn psk_pair(a: (Option<u8>, &[u8], bool), b: (Option<u8>, &[u8], bool)) -> Sim {
    let with = |(psk, accepted, require): (Option<u8>, &[u8], bool), spec: NodeSpec| NodeSpec {
        psk,
        accepted_psks: accepted.to_vec(),
        require_psk: require,
        ..spec
    };
    Sim::new(vec![
        with(
            a,
            spec("fd00::1", "10.0.0.1:4242", "fd00::2", "10.0.0.2:4242"),
        ),
        with(
            b,
            spec("fd00::2", "10.0.0.2:4242", "fd00::1", "10.0.0.1:4242"),
        ),
    ])
}

/// Whether data gets through in both directions (each starting a
/// handshake, if there's no tunnel yet).
fn connects(sim: &mut Sim) -> bool {
    sim.send(0, 1, b"ping");
    sim.advance(Duration::from_secs(1));
    let ping = sim.payloads(1) == [b"ping".to_vec()];
    sim.send(1, 0, b"pong");
    sim.advance(Duration::from_secs(1));
    ping && sim.payloads(0) == [b"pong".to_vec()]
}

#[test]
fn handshakes_with_psks() {
    // the same PSK, required
    assert!(connects(&mut psk_pair(
        (Some(1), &[], true),
        (Some(1), &[], true)
    )));
    // different PSKs, not required: tunnels without one
    assert!(connects(&mut psk_pair(
        (Some(1), &[], false),
        (Some(2), &[], false)
    )));
    // a PSK on one side only, not required there
    assert!(connects(&mut psk_pair(
        (Some(1), &[], false),
        (None, &[], false)
    )));
    // rotation: both accept the other's PSK
    assert!(connects(&mut psk_pair(
        (Some(2), &[1], true),
        (Some(1), &[2], true)
    )));
}

#[test]
fn required_psk_blocks_tunnels() {
    // different PSKs: each responder rejects message 1, and each initiator
    // abandons its handshake right away
    let mut sim = psk_pair((Some(1), &[], true), (Some(2), &[], true));
    assert!(!connects(&mut sim));
    assert_eq!(sim.tunnels(0, 1), 0);
    assert!(sim.nodes[0].control.sessions.is_empty());
    assert!(sim.nodes[1].control.sessions.is_empty());
    // B requires one and A has none: B rejects A's message 1, and when B
    // starts, A answers without the PSK, which B doesn't accept
    let mut sim = psk_pair((None, &[], false), (Some(1), &[], true));
    assert!(!connects(&mut sim));
    assert_eq!(sim.tunnels(0, 1), 0);
}

/// What a reload doesn't allow anymore also ends where it's in use: a
/// tunnel without the PSK when it's required now, and one whose KEM suite
/// or cipher was dropped.
#[test]
fn reload_closes_tunnels_the_new_policy_wouldnt_set_up() {
    let uses_psk = |sim: &Sim| {
        let peer = sim.nodes[1].overlay;
        sim.nodes[0].control.peers[&peer].tunnels[0].psk
    };
    // B has the PSK already, A gets it later (a rollout)
    let mut sim = psk_pair((None, &[], false), (Some(1), &[], false));
    assert!(connects(&mut sim));
    assert!(!uses_psk(&sim));
    // a new PSK alone is for new handshakes
    let before = sim.route(0, 1).unwrap();
    sim.reload(0, false, |s| s.psk = Some(1));
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.route(0, 1).unwrap(), before);
    // requiring it ends the tunnel without it, on both sides, and the
    // next one has it
    sim.reload(0, false, |s| s.require_psk = true);
    sim.advance(Duration::from_secs(1));
    assert_eq!((sim.tunnels(0, 1), sim.tunnels(1, 0)), (0, 0));
    for node in &mut sim.nodes {
        node.delivered.clear();
    }
    assert!(connects(&mut sim));
    assert!(uses_psk(&sim));
    // a reload that asks for nothing more leaves it
    let before = sim.route(0, 1).unwrap();
    sim.reload(0, false, |_| {});
    sim.reload(1, false, |s| s.require_psk = true);
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.route(0, 1).unwrap(), before);

    // B stops accepting the suite A started the tunnel with
    let mut sim = Sim::pair();
    assert!(connects(&mut sim));
    sim.reload(1, false, |s| {
        s.suite = Suite::EFrodo976P384;
        s.accepted_suites = vec![Suite::EFrodo976P384];
    });
    sim.advance(Duration::from_secs(1));
    assert_eq!((sim.tunnels(0, 1), sim.tunnels(1, 0)), (0, 0));

    // A initiated with a suite it doesn't accept from others, and changes
    // nothing about it: its tunnel stays
    let mut sim = Sim::pair_with(|s| s.accepted_suites = Suite::ALL.to_vec());
    assert!(connects(&mut sim));
    let before = sim.route(0, 1).unwrap();
    sim.reload(0, false, |s| s.accepted_suites = vec![Suite::EFrodo976P384]);
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.route(0, 1).unwrap(), before);

    // A drops the tunnel's cipher
    let mut sim = Sim::pair();
    assert!(connects(&mut sim));
    let peer = sim.nodes[1].overlay;
    let used = sim.nodes[0].control.peers[&peer].tunnels[0].aead;
    sim.reload(0, false, |s| s.aeads.retain(|&a| a != used));
    sim.advance(Duration::from_secs(1));
    assert_eq!((sim.tunnels(0, 1), sim.tunnels(1, 0)), (0, 0));
}

/// A handshake under way holds to the policy it started with: if a reload
/// asks for more in the meantime, its tunnel doesn't stay.
#[test]
fn handshake_across_a_reload_meets_the_new_policy() {
    let mut sim = psk_pair((None, &[], false), (None, &[], false));
    // message 1 is on its way, without a PSK
    sim.send(0, 1, b"ping");
    sim.reload(0, false, |s| {
        s.psk = Some(1);
        s.require_psk = true;
    });
    sim.advance(Duration::from_secs(1));
    assert_eq!((sim.tunnels(0, 1), sim.tunnels(1, 0)), (0, 0));
}

#[test]
fn tries_all_endpoints_at_once() {
    let mut sim = Sim::new(vec![
        NodeSpec {
            hosts: vec![("fd00::2", vec!["10.0.0.99:4242", "10.0.0.2:4242"])],
            ..spec("fd00::1", "10.0.0.1:4242", "fd00::2", "10.0.0.2:4242")
        },
        spec("fd00::2", "10.0.0.2:4242", "fd00::1", "10.0.0.1:4242"),
    ]);
    sim.send(0, 1, b"quick");
    sim.advance(Duration::from_secs(1));
    // the dead first endpoint didn't delay anything
    assert_eq!(sim.payloads(1), [b"quick".to_vec()]);
    assert!(sim.route(0, 1).is_some());
}

/// Handshake packets A sends to connect to B with the conservative suite,
/// with `hosts` as B's addresses.
fn large_handshake_packets(hosts: Vec<&'static str>) -> usize {
    let mut sim = Sim::new(vec![
        NodeSpec {
            suite: Suite::EFrodo976P384,
            hosts: vec![("fd00::2", hosts)],
            ..spec("fd00::1", "10.0.0.1:4242", "fd00::2", "10.0.0.2:4242")
        },
        NodeSpec {
            accepted_suites: vec![Suite::EFrodo976P384],
            ..spec("fd00::2", "10.0.0.2:4242", "fd00::1", "10.0.0.1:4242")
        },
    ]);
    let sent = Arc::new(Mutex::new(0));
    let count = sent.clone();
    sim.drop = Some(Box::new(move |from, wire, _| {
        if from == 0 && is_handshake(wire) {
            *count.lock().unwrap() += 1;
        }
        false
    }));
    sim.send(0, 1, b"large");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"large".to_vec()]);
    *sent.lock().unwrap()
}

#[test]
fn large_message_1_goes_in_full_to_one_address() {
    let alone = large_handshake_packets(vec!["10.0.0.2:4242"]);
    // the dead second address only gets fragment 0
    let second = large_handshake_packets(vec!["10.0.0.2:4242", "10.0.0.99:4242"]);
    assert_eq!(second, alone + 1);
    // a dead first address gets all of message 1; B gets fragment 0, and
    // the rest once it acknowledged that
    let first = large_handshake_packets(vec!["10.0.0.99:4242", "10.0.0.2:4242"]);
    assert!(first > second && first < 2 * alone, "{first} {alone}");
}

#[test]
fn large_message_1_goes_in_full_where_the_last_tunnel_went() {
    let mut sim = Sim::new(vec![
        NodeSpec {
            suite: Suite::EFrodo976P384,
            hosts: vec![("fd00::2", vec!["10.0.0.99:4242", "10.0.0.2:4242"])],
            ..spec("fd00::1", "10.0.0.1:4242", "fd00::2", "10.0.0.2:4242")
        },
        NodeSpec {
            accepted_suites: vec![Suite::EFrodo976P384],
            ..spec("fd00::2", "10.0.0.2:4242", "fd00::1", "10.0.0.1:4242")
        },
    ]);
    sim.send(0, 1, b"first");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.tunnels(0, 1), 1);
    let b = sim.nodes[1].overlay;
    sim.nodes[0].control.remove_tunnel(b, 0, "test");
    assert_eq!(sim.tunnels(0, 1), 0);
    // the next handshake sends only fragment 0 to the dead first address
    let fragments = Arc::new(Mutex::new(Vec::new()));
    let seen = fragments.clone();
    sim.drop = Some(Box::new(move |from, wire, _| {
        if let Wire::Handshake(d) = wire
            && from == 0
            && let Some(p) = Packet::parse(d)
            && let Body::Fragment { index, .. } = p.body
            && p.header.message == 1
        {
            seen.lock().unwrap().push(index);
        }
        false
    }));
    sim.send(0, 1, b"again");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.tunnels(0, 1), 1);
    // fragment 0 to both addresses, every other one once, to B
    let mut fragments = fragments.lock().unwrap().clone();
    fragments.sort_unstable();
    let count = fragments.len() - 1;
    assert!(count > transport::FULL_FRAGMENTS);
    let expected: Vec<u16> = std::iter::once(0).chain(0..count as u16).collect();
    assert_eq!(fragments, expected);
}

#[test]
fn wrong_node_behind_an_endpoint_is_skipped() {
    // a stale address of B now belongs to C, which rejects message 1
    let mut sim = Sim::new(vec![
        NodeSpec {
            hosts: vec![("fd00::2", vec!["10.0.0.3:4242", "10.0.0.2:4242"])],
            ..spec("fd00::1", "10.0.0.1:4242", "fd00::2", "10.0.0.2:4242")
        },
        spec("fd00::2", "10.0.0.2:4242", "fd00::1", "10.0.0.1:4242"),
        spec("fd00::3", "10.0.0.3:4242", "fd00::1", "10.0.0.1:4242"),
    ]);
    sim.send(0, 1, b"for B");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"for B".to_vec()]);
    assert!(sim.payloads(2).is_empty());
    assert_eq!(sim.tunnels(0, 2), 0);
    // C kept no state, and A needed only one handshake
    assert!(sim.nodes[2].control.sessions.is_empty());
    assert_eq!(sim.tunnels(0, 1), 1);
}

#[test]
fn cookies_under_load() {
    let mut sim = Sim::pair_with(|s| s.timers.max_responders = 0);
    sim.send(0, 1, b"x");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"x".to_vec()]);
}

#[test]
fn handshake_survives_heavy_loss() {
    // 30% of handshake packets lost, pseudo-randomly; several seeds
    for seed in 1..=10u64 {
        let mut sim = Sim::pair();
        let mut rng = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        sim.drop = Some(Box::new(move |_, wire, _| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            is_handshake(wire) && rng % 10 < 3
        }));
        sim.send(0, 1, b"x");
        sim.advance(Duration::from_secs(20));
        assert_eq!(sim.payloads(1), [b"x".to_vec()], "seed {seed}");
    }
}

// --- lighthouses ---------------------------------------------------------

/// A lighthouse L (fd00::1) and nodes A (fd00::2) and B (fd00::3) behind
/// port-restricted NATs, which only know the lighthouse.
fn lighthouse_net(f: impl Fn(usize, &mut NodeSpec)) -> Sim {
    let lighthouses = || Lighthouses {
        lighthouses: vec!["fd00::1".parse().unwrap()],
        ..Lighthouses::default()
    };
    let mut specs = vec![
        NodeSpec {
            hosts: vec![],
            lighthouse: Lighthouses {
                am_lighthouse: true,
                ..Lighthouses::default()
            },
            ..spec("fd00::1", "10.0.0.1:4242", "fd00::1", "10.0.0.1:4242")
        },
        NodeSpec {
            lighthouse: lighthouses(),
            public: Some("198.51.100.2:30002"),
            restricted: true,
            ..spec("fd00::2", "192.168.2.10:4242", "fd00::1", "10.0.0.1:4242")
        },
        NodeSpec {
            lighthouse: lighthouses(),
            public: Some("198.51.100.3:30003"),
            restricted: true,
            ..spec("fd00::3", "192.168.3.10:4242", "fd00::1", "10.0.0.1:4242")
        },
    ];
    for (i, spec) in specs.iter_mut().enumerate() {
        f(i, spec);
    }
    Sim::new(specs)
}

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

#[test]
fn lighthouse_introduces_peers() {
    let mut sim = lighthouse_net(|_, _| {});
    // nodes connect and report on startup
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.tunnels(1, 0), 1);
    assert_eq!(sim.tunnels(2, 0), 1);
    sim.send(1, 2, b"hello B");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(2), [b"hello B".to_vec()]);
    // A reached B at the address the lighthouse saw
    let endpoint = sim.nodes[1]
        .shared
        .table
        .with_overlay(&sim.nodes[2].overlay, |t| t.endpoint());
    assert_eq!(
        endpoint.and_then(|e| e.remote()),
        Some(addr("198.51.100.3:30003"))
    );
    assert!(sim.nodes[1].control.lookups.is_empty());
}

/// UDP from `src` to `dst`:`port` (no checksum).
fn udp_v4(src: Ipv4Addr, dst: Ipv4Addr, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0u8; 28];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(28 + payload.len() as u16).to_be_bytes());
    packet[8] = 1;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    packet[20..22].copy_from_slice(&port.to_be_bytes());
    packet[22..24].copy_from_slice(&port.to_be_bytes());
    packet[24..26].copy_from_slice(&(8 + payload.len() as u16).to_be_bytes());
    packet.extend_from_slice(payload);
    crate::dataplane::segment::set_ipv4_header_checksum(&mut packet);
    packet
}

const LOCALSEND: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 167);

/// A and B (nodes 1 and 2) in the segments `a` and `b`, forwarding LocalSend.
fn segment_net(a: &'static str, b: &'static str) -> Sim {
    lighthouse_net(|i, spec| {
        dual_stack(i, spec);
        let name = ["", a, b][i];
        if !name.is_empty() {
            spec.segments = vec![(name, vec!["224.0.0.167:53317"])];
        }
    })
}

/// Node `i`'s segments' members, as its data plane has them.
fn members(sim: &Sim, i: usize) -> Vec<Ipv6Addr> {
    let segments = sim.nodes[i].shared.addressing.segments();
    segments.0.iter().flat_map(|s| s.members.clone()).collect()
}

#[test]
fn multicast_reaches_the_segments_members() {
    let mut sim = segment_net("friends", "friends");
    // the nodes report, and ask for the segment's members with each Report:
    // whoever reports first learns about the other with its next one
    sim.advance(Duration::from_secs(11));
    assert_eq!(members(&sim, 1), [sim.nodes[2].overlay]);
    assert_eq!(members(&sim, 2), [sim.nodes[1].overlay]);
    // A announces itself: B gets it once the tunnel is up
    let announce = udp_v4(Ipv4Addr::new(10, 42, 0, 2), LOCALSEND, 53317, b"hello");
    sim.send_packet(1, announce.clone());
    sim.advance(Duration::from_secs(1));
    // as sent (the UDP checksum is left partial, see `gro`)
    let udp_payloads = |sim: &Sim, i| -> Vec<Vec<u8>> {
        sim.payloads(i).iter().map(|p| p[8..].to_vec()).collect()
    };
    assert_eq!(udp_payloads(&sim, 2), [b"hello".to_vec()]);
    assert_eq!(sim.nodes[2].delivered[0][..26], announce[..26]);
    // and through the tunnel right away from then on, both ways
    let answer = udp_v4(Ipv4Addr::new(10, 42, 0, 3), LOCALSEND, 53317, b"me too");
    sim.send_packet(2, answer);
    sim.advance(Duration::from_millis(10));
    assert_eq!(udp_payloads(&sim, 1), [b"me too".to_vec()]);
    assert_eq!(sim.tunnels(1, 2), 1);
    // the lighthouse isn't in the segment: it got nothing
    assert!(sim.nodes[0].delivered.is_empty());
}

#[test]
fn multicast_stays_in_its_segment() {
    let mut sim = segment_net("friends", "printer");
    sim.advance(Duration::from_secs(11));
    assert!(members(&sim, 1).is_empty());
    assert!(members(&sim, 2).is_empty());
    let announce = udp_v4(Ipv4Addr::new(10, 42, 0, 2), LOCALSEND, 53317, b"hello");
    sim.send_packet(1, announce);
    sim.advance(Duration::from_secs(1));
    assert!(sim.nodes[2].delivered.is_empty());
    assert_eq!(sim.tunnels(1, 2), 0);
}

#[test]
fn members_that_stop_reporting_are_forgotten() {
    let mut sim = segment_net("friends", "friends");
    sim.advance(Duration::from_secs(11));
    assert_eq!(members(&sim, 1), [sim.nodes[2].overlay]);
    // B stops reporting (e.g. it's gone): the lighthouse leaves it out
    // after a few missed Reports, and A after a few answers without it
    sim.nodes[2].control.lighthouse.report_interval = None;
    sim.advance(Duration::from_secs(120));
    assert!(members(&sim, 1).is_empty());
}

/// A lighthouse that lists made-up members can't keep the others' out of a
/// segment: it keeps about its share of the room, and never the place of a
/// member whose certificate we know.
#[test]
fn one_lighthouse_cant_fill_a_segment() {
    let mut sim = segment_net("friends", "friends");
    sim.advance(Duration::from_secs(11));
    // a tunnel to B: its certificate lists the segment
    let announce = udp_v4(Ipv4Addr::new(10, 42, 0, 2), LOCALSEND, 53317, b"hello");
    sim.send_packet(1, announce);
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.tunnels(1, 2), 1);
    let b = sim.nodes[2].overlay;
    let now = sim.now;
    let [liar, honest]: [Ipv6Addr; 2] = ["fd00::98", "fd00::99"].map(|a| a.parse().unwrap());
    let made_up = |n: u16| -> Vec<Ipv6Addr> {
        let member = |i| Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, n, i);
        (0..32).map(member).collect()
    };
    let real: Vec<Ipv6Addr> = made_up(1)[..20].to_vec();
    let listed = |sim: &Sim| {
        let members = members(sim, 1);
        assert!(members.contains(&b));
        real.iter().filter(|r| members.contains(r)).count()
    };
    let control = &mut sim.nodes[1].control;
    // the liar is first, and takes all the room there is
    control.segment_answer(liar, "friends".into(), made_up(2), now);
    assert_eq!(members(&sim, 1).len(), 31);
    assert_eq!(listed(&sim), 0);
    // the other lighthouse's members get half of it
    let control = &mut sim.nodes[1].control;
    control.segment_answer(honest, "friends".into(), real.clone(), now);
    assert_eq!(members(&sim, 1).len(), 31);
    assert_eq!(listed(&sim), 15);
    // and keep it, whatever the liar lists next
    let control = &mut sim.nodes[1].control;
    control.segment_answer(liar, "friends".into(), made_up(3), now);
    control.segment_answer(liar, "friends".into(), real.clone(), now);
    assert_eq!(listed(&sim), 15);
}

#[test]
fn lighthouse_publishes_the_hostnames_of_who_reports() {
    let mut sim = lighthouse_net(|i, spec| {
        dual_stack(i, spec);
        spec.hostnames = [vec!["dns"], vec!["a", "web"], vec!["b", "web"]][i].clone();
    });
    let published = hostnames::Published::default();
    sim.nodes[0].control.publish_hostnames(published.clone());
    let find = |name: &str| -> Vec<String> {
        let names = published.load();
        assert_eq!(names.zone, "internal");
        let nodes = names.nodes.get(name).into_iter().flatten();
        nodes.map(|a| a.to_string()).collect()
    };
    // our own from the start
    assert_eq!(find("dns"), ["10.42.0.1", "fd00::1"]);
    assert!(find("web").is_empty());
    sim.advance(Duration::from_secs(11));
    assert_eq!(find("a"), ["10.42.0.2", "fd00::2"]);
    assert_eq!(
        find("web"),
        ["10.42.0.2", "10.42.0.3", "fd00::2", "fd00::3"]
    );
    // B stops reporting: the shared name is A's alone, B's own is gone
    sim.nodes[2].control.lighthouse.report_interval = None;
    sim.advance(Duration::from_secs(60));
    assert_eq!(find("web"), ["10.42.0.2", "fd00::2"]);
    assert!(find("b").is_empty());
}

/// Nodes with IPv6 and IPv4 addresses: fd00::x and 10.42.0.x.
fn dual_stack(i: usize, spec: &mut NodeSpec) {
    spec.addresses = [
        vec!["fd00::1/64", "10.42.0.1/24"],
        vec!["fd00::2/64", "10.42.0.2/24"],
        vec!["fd00::3/64", "10.42.0.3/24"],
        vec!["fd00::5/64", "10.42.0.5/24"],
    ][i]
        .clone();
}

#[test]
fn reaches_a_peer_by_its_ipv4_address() {
    let mut sim = lighthouse_net(dual_stack);
    sim.advance(Duration::from_secs(1));
    // the lighthouse finds B by its IPv4 address, too
    sim.send_v4(1, Ipv4Addr::new(10, 42, 0, 3), b"hello B");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(2), [b"hello B".to_vec()]);
    // the tunnel is kept under B's overlay address, reachable by both
    assert_eq!(sim.tunnels(1, 2), 1);
    let mapped: Ipv6Addr = "::ffff:10.42.0.3".parse().unwrap();
    let a = &sim.nodes[1].control;
    assert_eq!(a.resolve(mapped), sim.nodes[2].overlay);
    assert!(a.lookups.is_empty());
    assert!(!a.peers.contains_key(&mapped));
    sim.send(1, 2, b"over IPv6");
    sim.send_v4(2, Ipv4Addr::new(10, 42, 0, 2), b"back over IPv4");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"back over IPv4".to_vec()]);
    assert_eq!(sim.tunnels(1, 2), 1);
}

#[test]
fn ipv4_only_nodes() {
    let mut sim = lighthouse_net(|i, spec| {
        if i > 0 {
            spec.overlay = ["", "::ffff:10.42.0.2", "::ffff:10.42.0.3"][i];
            spec.addresses = vec![["", "10.42.0.2/24", "10.42.0.3/24"][i]];
        }
    });
    sim.advance(Duration::from_secs(1));
    sim.send_v4(1, Ipv4Addr::new(10, 42, 0, 3), b"hello B");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(2), [b"hello B".to_vec()]);
    assert_eq!(sim.tunnels(1, 2), 1);
    assert_eq!(sim.tunnels(2, 1), 1);
}

#[test]
fn configuration_may_name_peers_by_any_address() {
    // the lighthouse by its IPv4 address, in `lighthouses` and `[hosts]`
    let mut sim = lighthouse_net(|i, spec| {
        dual_stack(i, spec);
        if i > 0 {
            spec.lighthouse.lighthouses = vec!["::ffff:10.42.0.1".parse().unwrap()];
            spec.hosts = vec![("::ffff:10.42.0.1", vec!["10.0.0.1:4242"])];
        }
    });
    sim.advance(Duration::from_secs(1));
    // the tunnel to it is kept under its overlay address
    assert_eq!(sim.tunnels(1, 0), 1);
    assert!(
        !sim.nodes[1]
            .control
            .peers
            .contains_key(&"::ffff:10.42.0.1".parse().unwrap())
    );
    // and reports and queries reach it
    sim.send(1, 2, b"hello B");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(2), [b"hello B".to_vec()]);
    assert_eq!(sim.tunnels(1, 2), 1);
}

#[test]
fn lighthouse_by_host_name() {
    let mut sim = lighthouse_net(|i, spec| {
        if i == 1 {
            spec.hosts = vec![("fd00::1", vec!["lh.example:4242"])];
        }
    });
    sim.advance(Duration::from_secs(1));
    // B connects by IP address, A waits for the name to resolve
    assert_eq!(sim.tunnels(2, 0), 1);
    assert_eq!(sim.tunnels(1, 0), 0);
    let sent = std::mem::take(&mut *sim.nodes[1].lookups.lock().unwrap());
    assert_eq!(sent.len(), 1);
    let (id, name, port) = sent[0].clone();
    assert_eq!((name.as_str(), port), ("lh.example", 4242));
    for node in [0, 2] {
        assert!(sim.nodes[node].lookups.lock().unwrap().is_empty());
    }

    // once it resolves, A connects to the lighthouse right away, not only
    // at its next report
    let now = sim.now;
    sim.nodes[1].control.handle_resolved(
        Resolved {
            id,
            result: Ok(vec![addr("10.0.0.1:4242")]),
        },
        now,
    );
    sim.collect(1);
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.tunnels(1, 0), 1);
    sim.send(1, 2, b"hello B");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(2), [b"hello B".to_vec()]);
}

#[test]
fn lookup_before_the_lighthouse_tunnel_is_up() {
    let mut sim = lighthouse_net(|_, _| {});
    // right away: the query waits for the tunnel to the lighthouse, but B
    // must have reported by the time it arrives
    sim.nodes[2].control.handle_timeouts(sim.now);
    sim.collect(2);
    sim.send(1, 2, b"early");
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.payloads(2), [b"early".to_vec()]);
}

#[test]
fn advertised_addresses_are_reported() {
    let mut sim = lighthouse_net(|i, s| {
        if i == 2 {
            s.lighthouse.advertise = vec![addr("192.0.2.7:4242")];
        }
    });
    sim.advance(Duration::from_secs(1));
    let b = sim.nodes[2].overlay;
    assert_eq!(
        sim.nodes[0].control.locate(b),
        [addr("198.51.100.3:30003"), addr("192.0.2.7:4242")]
    );
}

#[test]
fn unknown_peer_is_given_up_right_away() {
    let mut sim = lighthouse_net(|_, _| {});
    sim.advance(Duration::from_secs(1));
    sim.send_to(1, "fd00::9".parse().unwrap(), b"nobody");
    assert_eq!(sim.nodes[1].control.lookups.len(), 1);
    // one round trip to the lighthouse, not the full timeout
    sim.advance(Duration::from_millis(100));
    assert!(sim.nodes[1].control.lookups.is_empty());
    assert!(
        sim.nodes[1]
            .shared
            .pending
            .take(&"fd00::9".parse().unwrap())
            .is_empty()
    );
}

/// An Answer whose only way to the peer is unusable (here: through the
/// peer itself) starts no handshake. The packets waiting for the peer must
/// go then, or the next packet would never ask again (see
/// `peer_killed_before_acknowledging_message_3`).
#[test]
fn answer_without_a_usable_path_drops_the_queue() {
    let mut sim = lighthouse_net(|_, _| {});
    sim.advance(Duration::from_secs(1));
    let (lighthouse, nine): (Ipv6Addr, Ipv6Addr) =
        (sim.nodes[0].overlay, "fd00::9".parse().unwrap());
    sim.send_to(1, nine, b"first");
    assert_eq!(sim.nodes[1].control.lookups.len(), 1);
    // before the lighthouse's own answer arrives
    let now = sim.now;
    sim.nodes[1]
        .control
        .handle_answer(lighthouse, nine, nine, vec![], vec![nine], now);
    // checks that nothing waits in vain
    sim.pump(1);
    assert!(!sim.nodes[1].shared.pending.contains(&nine));
    // the next packet asks again
    sim.send_to(1, nine, b"second");
    assert_eq!(sim.nodes[1].control.lookups.len(), 1);
}

/// A tunnel to a relay is only of use directly: the relays a lighthouse
/// names for it aren't followed, or a chain of nodes naming each other as
/// relays (or a lighthouse making them up) would lead from lookup to
/// lookup.
#[test]
fn relays_of_relays_are_not_followed() {
    let mut sim = lighthouse_net(|_, _| {});
    sim.advance(Duration::from_secs(1));
    let ip = |s: &str| -> Ipv6Addr { s.parse().unwrap() };
    let (lighthouse, peer, relay, beyond) = (
        sim.nodes[0].overlay,
        ip("fd00::9"),
        ip("fd00::a"),
        ip("fd00::b"),
    );
    sim.send_to(1, peer, b"hello");
    let now = sim.now;
    let control = &mut sim.nodes[1].control;
    // the peer only through a relay: a handshake through it, and a lookup
    // for the relay itself
    control.handle_answer(lighthouse, peer, peer, vec![], vec![relay], now);
    assert!(control.connecting(peer));
    assert!(control.lookups.contains_key(&relay));
    // the relay, with a relay of its own: only directly
    control.handle_answer(
        lighthouse,
        relay,
        relay,
        vec![addr("192.0.2.10:4242")],
        vec![beyond],
        now,
    );
    assert!(control.connecting(relay));
    assert!(control.peers[&relay].relays.is_empty());
    assert!(!control.lookups.contains_key(&beyond));
    assert!(!control.connecting(beyond));
}

/// An answer naming only relays for a relay is as good as none.
#[test]
fn relay_reachable_only_through_relays_is_unknown() {
    let mut sim = lighthouse_net(|_, _| {});
    sim.advance(Duration::from_secs(1));
    let ip = |s: &str| -> Ipv6Addr { s.parse().unwrap() };
    let (lighthouse, peer, relay, beyond) = (
        sim.nodes[0].overlay,
        ip("fd00::9"),
        ip("fd00::a"),
        ip("fd00::b"),
    );
    sim.send_to(1, peer, b"hello");
    let now = sim.now;
    let control = &mut sim.nodes[1].control;
    control.handle_answer(lighthouse, peer, peer, vec![], vec![relay], now);
    control.handle_answer(lighthouse, relay, relay, vec![], vec![beyond], now);
    assert!(control.lookups.is_empty());
    assert!(!control.connecting(relay));
    assert!(!control.connecting(beyond));
}

/// Lookups in progress are capped; beyond, peers are unreachable for now.
#[test]
fn lookups_are_capped() {
    let mut sim = lighthouse_net(|_, _| {});
    sim.advance(Duration::from_secs(1));
    // the lighthouse doesn't answer
    sim.drop = Some(Box::new(|from, _, _| from == 0));
    for i in 0..MAX_LOOKUPS as u16 + 10 {
        let peer = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 1, i);
        sim.send_to(1, peer, b"anyone?");
    }
    assert_eq!(sim.nodes[1].control.lookups.len(), MAX_LOOKUPS);
    let last = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 1, MAX_LOOKUPS as u16 + 9);
    assert!(!sim.nodes[1].shared.pending.contains(&last));
}

/// A peer whose handshake failed is forgotten once it may be tried again:
/// its addresses only served connecting.
#[test]
fn failed_peers_are_forgotten() {
    let mut sim = lighthouse_net(|_, _| {});
    sim.advance(Duration::from_secs(1));
    let (lighthouse, peer): (Ipv6Addr, Ipv6Addr) =
        (sim.nodes[0].overlay, "fd00::9".parse().unwrap());
    sim.send_to(1, peer, b"hello");
    let now = sim.now;
    sim.nodes[1].control.handle_answer(
        lighthouse,
        peer,
        peer,
        vec![addr("192.0.2.10:4242")],
        vec![],
        now,
    );
    assert!(sim.nodes[1].control.connecting(peer));
    // nobody answers there: the handshake gives up (after trying smaller
    // fragments), and then it may be tried again right away
    for _ in 0..120 {
        if !sim.nodes[1].control.connecting(peer) {
            break;
        }
        sim.advance(Duration::from_secs(1));
    }
    assert!(!sim.nodes[1].control.connecting(peer));
    sim.advance(Duration::from_secs(1));
    assert!(!sim.nodes[1].control.peers.contains_key(&peer));
    // after a rejection, it's kept until then
    let retry_at = sim.now + Duration::from_secs(10);
    sim.nodes[1].control.peers.entry(peer).or_default().retry_at = Some(retry_at);
    sim.advance(Duration::from_secs(5));
    assert!(sim.nodes[1].control.peers.contains_key(&peer));
    sim.advance(Duration::from_secs(6));
    assert!(!sim.nodes[1].control.peers.contains_key(&peer));
}

#[test]
fn lookup_times_out_without_a_lighthouse() {
    let mut sim = lighthouse_net(|_, _| {});
    // the lighthouse is unreachable
    sim.drop = Some(Box::new(|from, _, _| from == 0));
    sim.send(1, 2, b"lost");
    sim.advance(Duration::from_secs(4));
    assert_eq!(sim.nodes[1].control.lookups.len(), 1);
    sim.advance(Duration::from_secs(2));
    assert!(sim.nodes[1].control.lookups.is_empty());
    assert!(sim.payloads(2).is_empty());
}

#[test]
fn lighthouse_tunnels_stay_up_and_reports_expire() {
    let mut sim = lighthouse_net(|_, s| short_lifetime(s));
    let b = sim.nodes[2].overlay;
    // several lifetimes without any traffic: the reports keep the tunnels
    // to the lighthouse in use, so they are rekeyed
    for _ in 0..30 {
        sim.advance(Duration::from_secs(10));
        assert!(sim.route(1, 0).is_some() && sim.route(2, 0).is_some());
    }
    assert!(!sim.nodes[0].control.locate(b).is_empty());
    // B disappears: the lighthouse forgets it
    sim.drop = Some(Box::new(|from, _, _| from == 2));
    sim.advance(Duration::from_secs(100));
    assert!(sim.nodes[0].control.locate(b).is_empty());
}

/// A lighthouse forgets a node after three of the node's report intervals.
#[test]
fn reports_expire_after_the_senders_intervals() {
    let mut sim = lighthouse_net(|i, s| {
        if i == 2 {
            s.lighthouse.report_interval = Some(Duration::from_secs(60));
        }
    });
    let (a, b) = (sim.nodes[1].overlay, sim.nodes[2].overlay);
    sim.advance(Duration::from_secs(1));
    let records = |sim: &Sim| {
        let r = &sim.nodes[0].control.records;
        (r.contains_key(&a), r.contains_key(&b))
    };
    assert_eq!(records(&sim), (true, true));
    // both disappear: A (every 10 s) is forgotten after 30 s, B (every
    // 60 s) after 180 s
    sim.drop = Some(Box::new(|from, _, _| from != 0));
    sim.advance(Duration::from_secs(31));
    assert_eq!(records(&sim), (false, true));
    sim.advance(Duration::from_secs(150));
    assert_eq!(records(&sim), (false, false));
}

/// Without Reports, a node still finds its peers through the lighthouse,
/// but keeps no tunnel to it, and can't be found itself.
#[test]
fn nodes_can_ask_without_reporting() {
    let mut sim = lighthouse_net(|i, s| {
        if i == 1 {
            s.lighthouse.report_interval = None;
        }
    });
    let a = sim.nodes[1].overlay;
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.tunnels(1, 0), 0);
    assert!(!sim.nodes[0].control.records.contains_key(&a));
    sim.send(1, 2, b"outbound");
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.payloads(2), [b"outbound".to_vec()]);
    sim.send(2, 1, b"answer");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"answer".to_vec()]);
    assert!(!sim.nodes[0].control.records.contains_key(&a));
}

#[test]
fn hole_punching_opens_the_nat() {
    let mut sim = lighthouse_net(|_, _| {});
    sim.advance(Duration::from_secs(1));
    sim.send(1, 2, b"through the NAT");
    sim.advance(Duration::from_secs(3));
    assert_eq!(sim.payloads(2), [b"through the NAT".to_vec()]);
    assert!(sim.nodes[1].rx.punches > 0);
    // all punches were sent
    sim.advance(Duration::from_secs(3));
    assert!(sim.nodes[2].control.punches.is_empty());
}

#[test]
fn without_punches_the_nat_stays_closed() {
    // checks the NAT model: if B doesn't punch, A can't get in (a lost
    // punch would still have opened B's NAT on its way out)
    let mut sim = lighthouse_net(|i, s| {
        if i == 2 {
            s.timers.punches = 0;
        }
    });
    sim.advance(Duration::from_secs(1));
    sim.send(1, 2, b"blocked");
    sim.advance(Duration::from_secs(10));
    assert!(sim.payloads(2).is_empty());
    assert_eq!(sim.tunnels(1, 2), 0);
}

#[test]
fn replies_leave_from_the_address_they_arrived_at() {
    // B has a second address, and A only knows that one: B's replies must
    // come from it, or A wouldn't recognize them
    let mut sim = Sim::new(vec![
        spec("fd00::1", "10.0.0.1:4242", "fd00::2", "10.0.0.22:4242"),
        NodeSpec {
            aliases: vec!["10.0.0.22:4242"],
            ..spec("fd00::2", "10.0.0.2:4242", "fd00::1", "10.0.0.1:4242")
        },
    ]);
    sim.send(0, 1, b"to the alias");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"to the alias".to_vec()]);
    sim.send(1, 0, b"back from the alias");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(0), [b"back from the alias".to_vec()]);
    let endpoint = sim.nodes[1]
        .shared
        .table
        .with_overlay(&sim.nodes[0].overlay, |t| t.endpoint());
    let Some(Endpoint::Udp(endpoint)) = endpoint else {
        panic!("not a UDP endpoint");
    };
    assert_eq!(endpoint.local, Some("10.0.0.22".parse().unwrap()));
    // A sees B at the alias only
    let endpoint = sim.nodes[0]
        .shared
        .table
        .with_overlay(&sim.nodes[1].overlay, |t| t.endpoint());
    assert_eq!(
        endpoint.and_then(|e| e.remote()),
        Some(addr("10.0.0.22:4242"))
    );
}

// --- external routes -----------------------------------------------------

/// Gateways A (fd00::1, serving 10.1.0.0/16) and B (fd00::2, serving
/// 10.2.0.0/16), each routing the other's network through the other, and
/// allowing everything to and from their own network (which makes them
/// serve it).
fn site_to_site() -> Sim {
    Sim::pair_with(|s| {
        let a = s.overlay == "fd00::1";
        let (ours, theirs, via) = if a {
            ("10.1.0.0/16", "10.2.0.0/16", "fd00::2")
        } else {
            ("10.2.0.0/16", "10.1.0.0/16", "fd00::1")
        };
        s.routes = vec![(theirs, via)];
        let all = Rule {
            protocol: Protocol::Any,
            port: None,
            peers: Peers::All,
            local: Some(vec![ours.parse().unwrap()]),
        };
        s.rules = Rules {
            inbound: vec![all.clone()],
            outbound: vec![all],
            ..Rules::default()
        };
    })
}

fn v4(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

#[test]
fn site_to_site_routes() {
    let mut sim = site_to_site();
    // a host in A's network to one in B's: through A's tunnel to B
    sim.send_packet(0, ipv4(v4("10.1.0.5"), v4("10.2.0.7"), b"hello"));
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"hello".to_vec()]);
    sim.send_packet(1, ipv4(v4("10.2.0.7"), v4("10.1.0.5"), b"back"));
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(0), [b"back".to_vec()]);
    assert_eq!(sim.tunnels(0, 1), 1);
}

#[test]
fn routed_packets_are_checked() {
    let mut sim = site_to_site();
    sim.send_packet(0, ipv4(v4("10.1.0.5"), v4("10.2.0.7"), b"first"));
    sim.advance(Duration::from_secs(1));
    // B only sends from its own addresses and network: A's network isn't
    sim.send_packet(1, ipv4(v4("10.1.0.9"), v4("10.1.0.5"), b"spoofed"));
    assert_eq!(sim.nodes[1].tx.bad_source, 1);
    // A doesn't accept packets from networks it doesn't route through B,
    // nor to addresses it doesn't serve
    let tunnel = sim.route(1, 0).unwrap().0;
    let inject = |sim: &mut Sim, packet: Vec<u8>| {
        // sealed by B as if it had sent them, bypassing B's own checks
        let node = &sim.nodes[1];
        let mut output = Output::new(node.shared.output_pool).unwrap();
        node.shared.table.with_id(tunnel, |t| {
            seal_payload(&node.shared.table, t, &packet, &mut output, 0)
        });
        let records = output.records().map(<[u8]>::to_vec).collect();
        sim.send_groups(1, records);
        sim.advance(Duration::from_millis(100));
    };
    inject(&mut sim, ipv4(v4("10.3.0.1"), v4("10.1.0.5"), b"spoofed"));
    inject(&mut sim, ipv4(v4("10.2.0.7"), v4("10.4.0.1"), b"not ours"));
    // nor, without a rule for it, to A itself
    let no_rule = ipv6(sim.nodes[1].overlay, sim.nodes[0].overlay, b"no rule");
    inject(&mut sim, no_rule);
    assert_eq!(sim.nodes[0].rx.spoofed, 1);
    assert_eq!(sim.nodes[0].rx.wrong_destination, 1);
    assert_eq!(sim.nodes[0].rx.firewall, 1);
    assert!(sim.payloads(0).is_empty());
}

/// A gateway for a network doesn't speak for what's inside it but routed
/// through another gateway, or behind us.
#[test]
fn routed_sources_follow_the_longest_prefix() {
    let mut sim = site_to_site();
    // A routes all of 10.0.0.0/8 through B, but 10.3.0.0/16 through
    // someone else, and serves 10.1.0.0/16 itself
    let routes = vec![("10.0.0.0/8", "fd00::2"), ("10.3.0.0/16", "fd00::9")];
    sim.reload(0, false, |s| s.routes = routes);
    sim.send_packet(0, ipv4(v4("10.1.0.5"), v4("10.2.0.7"), b"first"));
    sim.advance(Duration::from_secs(1));
    let tunnel = sim.route(1, 0).unwrap().0;
    let inject = |sim: &mut Sim, src: &str, payload: &[u8]| {
        // sealed by B as if it had sent them, bypassing B's own checks
        let packet = ipv4(v4(src), v4("10.1.0.5"), payload);
        let node = &sim.nodes[1];
        let mut output = Output::new(node.shared.output_pool).unwrap();
        node.shared.table.with_id(tunnel, |t| {
            seal_payload(&node.shared.table, t, &packet, &mut output, 0)
        });
        let records = output.records().map(<[u8]>::to_vec).collect();
        sim.send_groups(1, records);
        sim.advance(Duration::from_millis(100));
    };
    inject(&mut sim, "10.2.0.7", b"behind B");
    inject(&mut sim, "10.3.0.1", b"behind another gateway");
    inject(&mut sim, "10.1.0.9", b"behind A");
    assert_eq!(sim.payloads(0), [b"behind B".to_vec()]);
    assert_eq!(sim.nodes[0].rx.spoofed, 2);
    // without the other route, 10.3.0.0/16 is behind B like the rest
    sim.reload(0, false, |s| s.routes = vec![("10.0.0.0/8", "fd00::2")]);
    inject(&mut sim, "10.3.0.1", b"behind B now");
    inject(&mut sim, "10.1.0.9", b"still behind A");
    assert_eq!(sim.payloads(0).len(), 2);
    assert_eq!(sim.nodes[0].rx.spoofed, 3);
}

#[test]
fn served_networks_follow_the_rules_on_reload() {
    let mut sim = site_to_site();
    sim.send_packet(0, ipv4(v4("10.1.0.5"), v4("10.2.0.7"), b"before"));
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"before".to_vec()]);
    // B drops the rules for its network: it doesn't serve it anymore
    sim.reload(1, false, |s| s.rules = Rules::default());
    sim.send_packet(0, ipv4(v4("10.1.0.5"), v4("10.2.0.7"), b"after"));
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"before".to_vec()]);
    assert_eq!(sim.nodes[1].rx.wrong_destination, 1);
}

#[test]
fn routes_follow_a_reload() {
    let mut sim = site_to_site();
    sim.send_packet(0, ipv4(v4("10.1.0.5"), v4("10.2.0.7"), b"before"));
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"before".to_vec()]);
    let tunnel = sim.route(0, 1).unwrap();
    // A stops routing B's network through B: nothing goes there anymore,
    // and B may not send from it, on the same tunnel
    sim.reload(0, false, |s| s.routes = vec![]);
    sim.send_packet(0, ipv4(v4("10.1.0.5"), v4("10.2.0.7"), b"no route"));
    sim.send_packet(1, ipv4(v4("10.2.0.7"), v4("10.1.0.5"), b"not routed"));
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"before".to_vec()]);
    assert!(sim.payloads(0).is_empty());
    assert_eq!(sim.nodes[0].rx.spoofed, 1);
    // and routes it again
    sim.reload(0, false, |s| s.routes = vec![("10.2.0.0/16", "fd00::2")]);
    sim.send_packet(0, ipv4(v4("10.1.0.5"), v4("10.2.0.7"), b"again"));
    sim.send_packet(1, ipv4(v4("10.2.0.7"), v4("10.1.0.5"), b"back"));
    sim.advance(Duration::from_secs(1));
    assert_eq!(
        sim.payloads(1).last().map(Vec::as_slice),
        Some(&b"again"[..])
    );
    assert_eq!(sim.payloads(0), [b"back".to_vec()]);
    assert_eq!(sim.route(0, 1).unwrap(), tunnel);
}

#[test]
fn a_node_reaches_a_network_behind_a_gateway() {
    // A (fd00::1, 10.42.0.1) routes 192.168.1.0/24 through B, which serves
    // it; B's rules allow everything to it
    let mut sim = Sim::pair_with(|s| {
        if s.overlay == "fd00::1" {
            s.addresses = vec!["fd00::1/64", "10.42.0.1/24"];
            s.routes = vec![("192.168.1.0/24", "fd00::2")];
        } else {
            s.rules = Rules {
                inbound: vec![Rule {
                    protocol: Protocol::Any,
                    port: None,
                    peers: Peers::All,
                    local: Some(vec!["192.168.1.0/24".parse().unwrap()]),
                }],
                ..Rules::default()
            };
        }
    });
    // the first packet waits for the tunnel to the gateway
    sim.send_v4(0, v4("192.168.1.20"), b"to the LAN");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"to the LAN".to_vec()]);
    assert_eq!(sim.tunnels(0, 1), 1);
    // the answer from the host comes back the same way
    sim.send_packet(1, ipv4(v4("192.168.1.20"), v4("10.42.0.1"), b"answer"));
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(0), [b"answer".to_vec()]);
}

/// A (fd00::1, 10.42.0.1) routes 192.168.1.0/24 through B, or else C, which
/// both serve it.
fn two_gateways() -> Sim {
    let hosts = |i: usize| {
        let all = [
            ("fd00::1", vec!["192.0.2.1:1"]),
            ("fd00::2", vec!["192.0.2.2:1"]),
            ("fd00::3", vec!["192.0.2.3:1"]),
        ];
        (all.into_iter().enumerate())
            .filter(|(j, _)| *j != i)
            .map(|(_, h)| h)
            .collect::<Vec<_>>()
    };
    let node = |i: usize, overlay, addr| NodeSpec {
        hosts: hosts(i),
        ..spec(overlay, addr, "fd00::9", "192.0.2.9:1")
    };
    let mut a = node(0, "fd00::1", "192.0.2.1:1");
    a.addresses = vec!["fd00::1/64", "10.42.0.1/24"];
    a.routes = vec![("192.168.1.0/24", "fd00::2 fd00::3")];
    let mut specs = vec![a];
    for (i, overlay, addr) in [(1, "fd00::2", "192.0.2.2:1"), (2, "fd00::3", "192.0.2.3:1")] {
        let mut gateway = node(i, overlay, addr);
        gateway.rules = Rules {
            inbound: vec![Rule {
                protocol: Protocol::Any,
                port: None,
                peers: Peers::All,
                local: Some(vec!["192.168.1.0/24".parse().unwrap()]),
            }],
            ..Rules::default()
        };
        specs.push(gateway);
    }
    Sim::new(specs)
}

/// A sends to the network for `seconds`, ten packets each, which the
/// gateways that get them answer if `replies`. Returns how many of them B
/// and C got.
fn use_route(sim: &mut Sim, seconds: u64, replies: bool) -> [usize; 2] {
    let before = [1, 2].map(|i| sim.payloads(i).len());
    for _ in 0..seconds * 10 {
        let got = [1, 2].map(|i| sim.payloads(i).len());
        sim.send_v4(0, v4("192.168.1.20"), b"x");
        sim.advance(Duration::from_millis(100));
        for i in [1, 2] {
            if replies && sim.payloads(i).len() > got[i - 1] {
                sim.send_packet(i, ipv4(v4("192.168.1.20"), v4("10.42.0.1"), b"y"));
            }
        }
    }
    [1, 2].map(|i| sim.payloads(i).len() - before[i - 1])
}

fn gateway_states(sim: &Sim) -> [(bool, crate::controlplane::status::GatewayState); 2] {
    let status = sim.nodes[0].control.status(sim.now);
    let gateways = &status.routes[0].gateways;
    [0, 1].map(|i| (gateways[i].active, gateways[i].state))
}

#[test]
fn a_route_leaves_a_gateway_that_crashed_and_returns() {
    use crate::controlplane::status::GatewayState::*;
    for replies in [true, false] {
        let mut sim = two_gateways();
        assert_eq!(use_route(&mut sim, 30, replies), [300, 0]);
        assert_eq!(gateway_states(&sim), [(true, Up), (false, Idle)]);
        // B crashes: nobody tells A
        sim.off.push(1);
        let [_, c] = use_route(&mut sim, 10, replies);
        assert!(c > 20, "{c}");
        assert_eq!(gateway_states(&sim), [(false, Failed), (true, Up)]);
        // A stays with C as long as B is gone
        assert_eq!(use_route(&mut sim, 200, replies), [0, 2000]);
        // B is back: A finds out, waits whether it stays, and returns,
        // without losing anything
        sim.off.clear();
        sim.restart(1);
        assert_eq!(use_route(&mut sim, 50, replies), [0, 500]);
        assert_eq!(gateway_states(&sim), [(false, Recovering), (true, Up)]);
        let [b, c] = use_route(&mut sim, 60, replies);
        assert!(b > 100 && b + c == 600, "{b} {c}");
        assert_eq!(use_route(&mut sim, 100, replies), [1000, 0]);
        assert_eq!(gateway_states(&sim)[0], (true, Up));
    }
}

#[test]
fn a_route_leaves_a_gateway_that_shuts_down_at_once() {
    let mut sim = two_gateways();
    assert_eq!(use_route(&mut sim, 5, true), [50, 0]);
    let now = sim.now;
    sim.nodes[1].control.shutdown(now);
    sim.advance(Duration::ZERO);
    sim.off.push(1);
    let [_, c] = use_route(&mut sim, 2, true);
    assert!(c >= 18, "{c}");
}

#[test]
fn a_route_starts_with_the_gateway_that_works() {
    let mut sim = two_gateways();
    sim.off.push(1);
    let [_, c] = use_route(&mut sim, 8, true);
    assert!(c > 20, "{c}");
}

/// Both gateways seem gone while A's own network is: it stays with the
/// one it had, whose connections go on.
#[test]
fn routes_stay_while_our_own_network_is_down() {
    for outage in [8, 14, 20, 40, 90] {
        let mut sim = two_gateways();
        assert_eq!(use_route(&mut sim, 5, true), [50, 0]);
        sim.drop = Some(Box::new(|_, _, _| true));
        assert_eq!(use_route(&mut sim, outage, true), [0, 0]);
        assert!(gateway_states(&sim)[0].0);
        sim.drop = None;
        let [b, c] = use_route(&mut sim, 70, true);
        assert!(b > 600 && c == 0, "{outage}: {b} {c}");
    }
}

/// Nobody uses the route: the gateways aren't connected to, nor asked.
#[test]
fn unused_routes_are_left_alone() {
    let mut sim = two_gateways();
    sim.advance(Duration::from_secs(100));
    assert_eq!((sim.tunnels(0, 1), sim.tunnels(0, 2)), (0, 0));
    // a tunnel that expires unused is no failure
    use_route(&mut sim, 1, true);
    sim.advance(Duration::from_secs(2000));
    assert_eq!((sim.tunnels(0, 1), sim.tunnels(0, 2)), (0, 0));
    assert_eq!(use_route(&mut sim, 5, true), [50, 0]);
}

#[test]
fn gateways_follow_a_reload() {
    let mut sim = two_gateways();
    assert_eq!(use_route(&mut sim, 2, true), [20, 0]);
    // another order: the preferred one is another now
    sim.reload(0, false, |s| {
        s.routes = vec![("192.168.1.0/24", "fd00::3 fd00::2")]
    });
    assert_eq!(use_route(&mut sim, 2, true), [0, 20]);
    // answers may still come through the other one
    sim.send_packet(1, ipv4(v4("192.168.1.20"), v4("10.42.0.1"), b"late"));
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(0).last().unwrap(), b"late");
    // a gateway that failed isn't gone back to by a reload
    sim.off.push(2);
    use_route(&mut sim, 10, true);
    sim.reload(0, false, |_| {});
    assert_eq!(use_route(&mut sim, 5, true), [50, 0]);
    // no longer listed: nothing goes to it, or comes from it
    sim.reload(0, false, |s| s.routes = vec![("192.168.1.0/24", "fd00::3")]);
    assert_eq!(use_route(&mut sim, 2, true), [0, 0]);
    assert!(sim.nodes[0].control.status(sim.now).routes.is_empty());
}

// --- firewall ------------------------------------------------------------

fn tcp_rule(port: u16, peers: Peers) -> Rule {
    Rule {
        protocol: Protocol::Tcp,
        port: Some(port.into()),
        peers,
        local: None,
    }
}

/// TCP payloads delivered to node `i` (after the 20-byte header).
fn tcp_payloads(sim: &Sim, i: usize) -> Vec<Vec<u8>> {
    sim.payloads(i).iter().map(|p| p[20..].to_vec()).collect()
}

#[test]
fn firewall_applies_rules_by_group_and_cidr() {
    // B allows SSH from admins and HTTP from fd00::/127; A is an admin at
    // fd00::1, C at fd00::3 is neither
    let rules = Rules {
        inbound: vec![
            tcp_rule(22, Peers::Groups(vec!["admins".into()])),
            tcp_rule(80, Peers::Cidrs(vec!["fd00::/127".parse().unwrap()])),
        ],
        outbound: vec![],
        ..Rules::default()
    };
    let mut sim = Sim::new(vec![
        NodeSpec {
            groups: vec!["admins"],
            ..spec("fd00::1", "10.0.0.1:4242", "fd00::2", "10.0.0.2:4242")
        },
        NodeSpec {
            rules: rules.clone(),
            ..spec("fd00::2", "10.0.0.2:4242", "fd00::1", "10.0.0.1:4242")
        },
        spec("fd00::3", "10.0.0.3:4242", "fd00::2", "10.0.0.2:4242"),
    ]);
    sim.send_tcp(0, 1, (40000, 22), b"ssh from A");
    sim.send_tcp(0, 1, (40000, 80), b"http from A");
    sim.send_tcp(0, 1, (40000, 23), b"telnet from A");
    sim.send_tcp(2, 1, (40000, 22), b"ssh from C");
    sim.send_tcp(2, 1, (40000, 80), b"http from C");
    sim.advance(Duration::from_secs(1));
    assert_eq!(
        tcp_payloads(&sim, 1),
        [b"ssh from A".to_vec(), b"http from A".to_vec()]
    );
    assert_eq!(sim.nodes[1].rx.firewall, 3);
}

#[test]
fn replies_to_our_connections_pass() {
    // A allows nothing inbound, but connects to B
    let mut sim = Sim::new(vec![
        NodeSpec {
            rules: Rules::default(),
            ..spec("fd00::1", "10.0.0.1:4242", "fd00::2", "10.0.0.2:4242")
        },
        spec("fd00::2", "10.0.0.2:4242", "fd00::1", "10.0.0.1:4242"),
    ]);
    sim.send_tcp(0, 1, (40000, 80), b"request");
    sim.advance(Duration::from_secs(1));
    assert_eq!(tcp_payloads(&sim, 1), [b"request".to_vec()]);
    sim.send_tcp(1, 0, (80, 40000), b"response");
    // B can't open a connection of its own, or answer on another port
    sim.send_tcp(1, 0, (80, 40001), b"other port");
    sim.send_tcp(1, 0, (12345, 22), b"unsolicited");
    sim.advance(Duration::from_secs(1));
    assert_eq!(tcp_payloads(&sim, 0), [b"response".to_vec()]);
    assert_eq!(sim.nodes[0].rx.firewall, 2);
    // outgoing packets keep the connection open, across tunnels
    sim.advance(Duration::from_secs(5 * 60));
    sim.send_tcp(0, 1, (40000, 80), b"later");
    sim.advance(Duration::from_secs(5 * 60));
    sim.send_tcp(1, 0, (80, 40000), b"still open");
    sim.advance(Duration::from_secs(1));
    assert_eq!(tcp_payloads(&sim, 0).last().unwrap(), b"still open");
    // ten minutes without outgoing packets: the connection is forgotten
    sim.advance(Duration::from_secs(10 * 60));
    sim.send_tcp(1, 0, (80, 40000), b"too late");
    sim.advance(Duration::from_secs(1));
    assert_eq!(tcp_payloads(&sim, 0).last().unwrap(), b"still open");
    assert_eq!(sim.nodes[0].shared.conntrack.len(), 0);
}

#[test]
fn outbound_rules() {
    // A may only connect to databases on 5432, and accepts SSH; B is a
    // database, C isn't
    let rules = Rules {
        inbound: vec![tcp_rule(22, Peers::All)],
        outbound: vec![tcp_rule(5432, Peers::Groups(vec!["databases".into()]))],
        ..Rules::default()
    };
    let mut sim = Sim::new(vec![
        NodeSpec {
            rules,
            hosts: vec![
                ("fd00::2", vec!["10.0.0.2:4242"]),
                ("fd00::3", vec!["10.0.0.3:4242"]),
            ],
            ..spec("fd00::1", "10.0.0.1:4242", "fd00::2", "10.0.0.2:4242")
        },
        NodeSpec {
            groups: vec!["databases"],
            ..spec("fd00::2", "10.0.0.2:4242", "fd00::1", "10.0.0.1:4242")
        },
        spec("fd00::3", "10.0.0.3:4242", "fd00::1", "10.0.0.1:4242"),
    ]);
    sim.send_tcp(0, 1, (40000, 5432), b"query");
    sim.send_tcp(0, 1, (40000, 80), b"to the web");
    // the handshake to C happens; only then are A's packets dropped
    sim.send_tcp(0, 2, (40000, 5432), b"not a database");
    sim.advance(Duration::from_secs(1));
    assert_eq!(tcp_payloads(&sim, 1), [b"query".to_vec()]);
    assert_eq!(sim.tunnels(0, 2), 1);
    assert!(sim.payloads(2).is_empty());
    assert_eq!(
        sim.nodes[0].tx.firewall + sim.nodes[0].control.tx_stats.firewall,
        2
    );
    // C connects to A's SSH: A's replies go out, but A can't answer on
    // another port
    sim.send_tcp(2, 0, (50000, 22), b"ssh");
    sim.advance(Duration::from_secs(1));
    sim.send_tcp(0, 2, (22, 50000), b"ssh reply");
    sim.send_tcp(0, 2, (22, 50001), b"elsewhere");
    sim.advance(Duration::from_secs(1));
    assert_eq!(tcp_payloads(&sim, 2), [b"ssh reply".to_vec()]);
}

// --- reload --------------------------------------------------------------

#[test]
fn reload_applies_new_rules_to_existing_tunnels() {
    let mut sim = Sim::pair();
    sim.send_tcp(0, 1, (40000, 22), b"before");
    sim.advance(Duration::from_secs(1));
    assert_eq!(tcp_payloads(&sim, 1), [b"before".to_vec()]);
    // B now only allows HTTP
    sim.reload(1, false, |s| {
        s.rules = Rules {
            inbound: vec![tcp_rule(80, Peers::All)],
            outbound: vec![],
            ..Rules::default()
        }
    });
    sim.send_tcp(0, 1, (40001, 22), b"ssh");
    sim.send_tcp(0, 1, (40001, 80), b"http");
    sim.advance(Duration::from_secs(1));
    assert_eq!(
        tcp_payloads(&sim, 1),
        [b"before".to_vec(), b"http".to_vec()]
    );
    // the same tunnel
    assert_eq!(sim.tunnels(1, 0), 1);
}

#[test]
fn reload_closes_tunnels_to_peers_that_are_no_longer_trusted() {
    // C is issued by the second CA, which B stops trusting
    let mut sim = Sim::new(vec![
        NodeSpec {
            issuer: 0,
            ..spec("fd00::1", "10.0.0.1:4242", "fd00::2", "10.0.0.2:4242")
        },
        NodeSpec {
            hosts: vec![],
            ..spec("fd00::2", "10.0.0.2:4242", "fd00::1", "10.0.0.1:4242")
        },
        NodeSpec {
            issuer: 1,
            ..spec("fd00::3", "10.0.0.3:4242", "fd00::2", "10.0.0.2:4242")
        },
    ]);
    sim.send(0, 1, b"from A");
    sim.send(2, 1, b"from C");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1).len(), 2);
    sim.reload(1, false, |s| s.trusted = vec![(0, None)]);
    // immediately, without waiting for a scan
    assert_eq!(sim.tunnels(1, 2), 0);
    assert!(sim.route(1, 2).is_none());
    assert_eq!(sim.tunnels(1, 0), 1);
    // and tells C, which closes its side right away, not after 15 s
    sim.collect(1);
    sim.advance(Duration::from_millis(100));
    assert_eq!(sim.tunnels(2, 1), 0);
    assert_eq!(sim.tunnels(0, 1), 1);
    // C can't get back in
    sim.send(2, 1, b"again from C");
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.payloads(1).len(), 2);
}

/// Two nodes with two tunnels between them, as during a rekey.
fn rekeyed_pair() -> Sim {
    let mut sim = Sim::new(vec![
        spec("fd00::1", "10.0.0.1:4242", "fd00::2", "10.0.0.2:4242"),
        spec("fd00::2", "10.0.0.2:4242", "fd00::1", "10.0.0.1:4242"),
    ]);
    sim.send(0, 1, b"x");
    sim.advance(Duration::from_secs(1));
    let (now, b) = (sim.now, sim.nodes[1].overlay);
    let endpoint = sim.nodes[0]
        .shared
        .table
        .with_overlay(&b, |t| t.endpoint())
        .unwrap();
    sim.nodes[0].control.rekey(b, endpoint, now);
    sim.collect(0);
    sim.advance(Duration::from_millis(200));
    assert_eq!(sim.tunnels(0, 1), 2);
    assert_eq!(sim.tunnels(1, 0), 2);
    sim
}

#[test]
fn shutdown_closes_the_peers_tunnels() {
    let mut sim = rekeyed_pair();
    let now = sim.now;
    sim.nodes[0].control.shutdown(now);
    sim.collect(0);
    sim.advance(Duration::from_millis(100));
    assert_eq!(sim.tunnels(1, 0), 0);
    assert!(sim.route(1, 0).is_none());
}

#[test]
fn a_close_only_removes_its_own_tunnel() {
    let mut sim = rekeyed_pair();
    let a = sim.nodes[0].overlay;
    let old = sim.nodes[1].control.peers[&a].tunnels[0].tunnel.id();
    sim.nodes[1].control.handle_close(a, old, sim.now);
    assert_eq!(sim.tunnels(1, 0), 1);
    // again (e.g. delayed): nothing else is removed
    sim.nodes[1].control.handle_close(a, old, sim.now);
    assert_eq!(sim.tunnels(1, 0), 1);
    sim.send(1, 0, b"still there");
    sim.advance(Duration::from_millis(100));
    assert_eq!(sim.payloads(0).last().unwrap(), b"still there");
}

#[test]
fn lighthouse_forgets_a_node_that_shut_down() {
    let mut sim = lighthouse_net(|_, _| {});
    sim.advance(Duration::from_secs(1));
    let a = sim.nodes[1].overlay;
    assert!(sim.nodes[0].control.records.contains_key(&a));
    let now = sim.now;
    sim.nodes[1].control.shutdown(now);
    sim.collect(1);
    sim.advance(Duration::from_millis(100));
    assert!(!sim.nodes[0].control.records.contains_key(&a));
    assert_eq!(sim.tunnels(0, 1), 0);
}

#[test]
fn lighthouse_survives_nodes_that_relay_for_each_other() {
    // A and B report each other as their relay, and the lighthouse has no
    // tunnel to either: connecting to A needed B, which needed A again
    let mut sim = lighthouse_net(|_, _| {});
    let (a, b) = (sim.nodes[1].overlay, sim.nodes[2].overlay);
    let expires = sim.now + Duration::from_secs(60);
    for (node, relay, at) in [(a, b, "198.51.100.2:30002"), (b, a, "198.51.100.3:30003")] {
        sim.nodes[0].control.records.insert(
            node,
            Record {
                addrs: vec![addr(at)],
                relays: vec![relay],
                expires,
            },
        );
    }
    sim.send(0, 1, b"hello A");
    let lighthouse = &sim.nodes[0].control;
    assert!(lighthouse.connecting(a));
    assert_eq!(lighthouse.peers[&a].relays, [b]);
    // B, as A's relay, only directly: nothing relayed travels through a
    // relayed tunnel
    assert!(lighthouse.connecting(b));
    assert!(lighthouse.peers[&b].relays.is_empty());
}

#[test]
fn reload_closes_tunnels_to_blocked_peers() {
    let mut sim = Sim::new(vec![
        spec("fd00::1", "10.0.0.1:4242", "fd00::2", "10.0.0.2:4242"),
        NodeSpec {
            hosts: vec![],
            ..spec("fd00::2", "10.0.0.2:4242", "fd00::1", "10.0.0.1:4242")
        },
        spec("fd00::3", "10.0.0.3:4242", "fd00::2", "10.0.0.2:4242"),
    ]);
    sim.send(0, 1, b"from A");
    sim.send(2, 1, b"from C");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1).len(), 2);
    // B blocks C's certificate
    let c = *sim.nodes[2].control.identity.certificate.id();
    sim.reload(1, false, |s| {
        s.blocked.certificates.insert(c);
    });
    assert_eq!(sim.tunnels(1, 2), 0);
    assert!(sim.route(1, 2).is_none());
    assert_eq!(sim.tunnels(1, 0), 1);
    sim.send(2, 1, b"again from C");
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.payloads(1).len(), 2);
    // and then A's key
    let a = sim.nodes[0].control.identity.key.public_key().fingerprint();
    sim.reload(1, false, |s| {
        s.blocked.keys.insert(a);
    });
    assert_eq!(sim.tunnels(1, 0), 0);
    sim.send(0, 1, b"again from A");
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.payloads(1).len(), 2);
}

#[test]
fn peer_blocked_during_its_handshake_gets_no_tunnel() {
    let mut sim = Sim::pair();
    sim.handshake_delay = Duration::from_millis(100);
    sim.send(0, 1, b"hello");
    // B answered message 1, message 3 isn't there yet
    sim.advance(Duration::from_millis(150));
    assert_eq!(sim.tunnels(1, 0), 0);
    let a = *sim.nodes[0].control.identity.certificate.id();
    sim.reload(1, false, |s| {
        s.blocked.certificates.insert(a);
    });
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.tunnels(1, 0), 0);
    assert!(sim.payloads(1).is_empty());
}

#[test]
fn tunnels_close_when_the_ca_expires() {
    // B trusts C's CA only for another 100 seconds
    let ca_expiry = unix_now() + 100;
    let mut sim = Sim::new(vec![
        NodeSpec {
            trusted: vec![(0, None), (1, Some(ca_expiry))],
            ..spec("fd00::2", "10.0.0.2:4242", "fd00::3", "10.0.0.3:4242")
        },
        NodeSpec {
            issuer: 1,
            ..spec("fd00::3", "10.0.0.3:4242", "fd00::2", "10.0.0.2:4242")
        },
    ]);
    sim.send(1, 0, b"hello");
    sim.advance(Duration::from_secs(50));
    assert_eq!(sim.tunnels(0, 1), 1);
    sim.advance(Duration::from_secs(60));
    assert_eq!(sim.tunnels(0, 1), 0);
    // and C, which still trusts B's certificate, is told
    assert_eq!(sim.tunnels(1, 0), 0);
}

#[test]
fn a_renewed_certificate_supersedes_the_old_one() {
    let mut sim = Sim::pair();
    sim.send(0, 1, b"first");
    sim.advance(Duration::from_secs(1));
    let old = sim.nodes[1].control.identity.certificate.clone();
    // B gets a new certificate with a new key, as on every renewal
    sim.reload(1, true, |_| {});
    sim.advance(Duration::from_secs(1));
    sim.send(0, 1, b"second");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"first".to_vec(), b"second".to_vec()]);
    // A closed the old tunnel right away, and won't trust the old
    // certificate again
    assert_eq!(sim.tunnels(0, 1), 1);
    let a = &sim.nodes[0].control;
    assert!(!a.claims.allows(&old, &a.identity.anchors));
    assert!(
        a.peers[&sim.nodes[1].overlay]
            .tunnels
            .iter()
            .all(|t| t.peer_certificate.id() != old.id())
    );
}

#[test]
fn a_newer_certificate_takes_over_a_colliding_address() {
    // C's certificate (issued after B's) also has B's address fd00::2
    let mut c = spec("fd00::3", "10.0.0.3:4242", "fd00::1", "10.0.0.1:4242");
    c.addresses = vec!["fd00::3/64", "fd00::2/64"];
    let mut sim = Sim::new(vec![
        spec("fd00::1", "10.0.0.1:4242", "fd00::2", "10.0.0.2:4242"),
        spec("fd00::2", "10.0.0.2:4242", "fd00::1", "10.0.0.1:4242"),
        c,
    ]);
    sim.send(0, 1, b"to B");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"to B".to_vec()]);
    // C contacts A: from then on, fd00::2 is C's, and B is cut off
    sim.send(2, 0, b"from C");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(0), [b"from C".to_vec()]);
    assert_eq!(sim.tunnels(0, 1), 0);
    let to: Ipv6Addr = "fd00::2".parse().unwrap();
    let c_id = sim.route(0, 2).unwrap().0;
    assert_eq!(
        sim.nodes[0].shared.table.with_overlay(&to, |t| t.id()),
        Some(c_id)
    );
    // B can't get back in
    sim.send(1, 0, b"from B");
    sim.advance(Duration::from_secs(5));
    assert_eq!(sim.payloads(0), [b"from C".to_vec()]);
    assert_eq!(sim.tunnels(0, 1), 0);
}

/// The ID of node `i`'s certificate.
fn certificate_id(sim: &Sim, i: usize) -> [u8; 32] {
    *sim.nodes[i].control.identity.certificate.id()
}

#[test]
fn unsigned_certificates_work_where_pinned() {
    // no CAs at all, as in a WireGuard-like setup
    let mut sim = Sim::pair_with(|s| {
        s.unsigned = true;
        s.trusted = vec![];
    });
    sim.send(0, 1, b"not pinned yet");
    sim.advance(Duration::from_secs(5));
    assert!(sim.payloads(1).is_empty());
    assert_eq!(sim.tunnels(0, 1), 0);
    let (a, b) = (certificate_id(&sim, 0), certificate_id(&sim, 1));
    sim.reload(0, false, |s| s.pinned = vec![b]);
    sim.reload(1, false, |s| s.pinned = vec![a]);
    sim.send(0, 1, b"pinned");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"pinned".to_vec()]);
    assert_eq!(sim.tunnels(0, 1), 1);
    // removing the pin closes the tunnel, and B can't get back in
    sim.reload(0, false, |s| s.pinned = vec![]);
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.tunnels(0, 1), 0);
    sim.send(1, 0, b"from B");
    sim.advance(Duration::from_secs(5));
    assert!(sim.payloads(0).is_empty());
    assert_eq!(sim.tunnels(0, 1), 0);
}

#[test]
fn pinned_and_ca_signed_certificates_mix() {
    // A trusts the CAs and pins C's unsigned certificate; C only pins A's
    // CA-signed one
    let mut sim = Sim::new(vec![
        spec("fd00::1", "10.0.0.1:4242", "fd00::3", "10.0.0.3:4242"),
        NodeSpec {
            unsigned: true,
            trusted: vec![],
            ..spec("fd00::3", "10.0.0.3:4242", "fd00::1", "10.0.0.1:4242")
        },
    ]);
    let (a, c) = (certificate_id(&sim, 0), certificate_id(&sim, 1));
    sim.reload(0, false, |s| s.pinned = vec![c]);
    sim.reload(1, false, |s| s.pinned = vec![a]);
    sim.send(1, 0, b"from C");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(0), [b"from C".to_vec()]);
}

#[test]
fn a_pinned_certificate_keeps_its_address() {
    // like `a_newer_certificate_takes_over_a_colliding_address`, but A pins
    // B's certificate: C's newer one doesn't take fd00::2 from it
    let mut c = spec("fd00::3", "10.0.0.3:4242", "fd00::1", "10.0.0.1:4242");
    c.addresses = vec!["fd00::3/64", "fd00::2/64"];
    let mut sim = Sim::new(vec![
        spec("fd00::1", "10.0.0.1:4242", "fd00::2", "10.0.0.2:4242"),
        spec("fd00::2", "10.0.0.2:4242", "fd00::1", "10.0.0.1:4242"),
        c,
    ]);
    let b = certificate_id(&sim, 1);
    sim.reload(0, false, |s| s.pinned = vec![b]);
    sim.send(0, 1, b"to B");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"to B".to_vec()]);
    sim.send(2, 0, b"from C");
    sim.advance(Duration::from_secs(5));
    assert!(sim.payloads(0).is_empty());
    assert_eq!(sim.tunnels(0, 2), 0);
    assert_eq!(sim.tunnels(0, 1), 1);
}

#[test]
fn reload_with_a_new_certificate_rekeys() {
    // A only accepts SSH from the group "ops", which B joins with a new
    // certificate
    let mut sim = Sim::new(vec![
        NodeSpec {
            rules: Rules {
                inbound: vec![tcp_rule(22, Peers::Groups(vec!["ops".into()]))],
                outbound: vec![],
                ..Rules::default()
            },
            ..spec("fd00::1", "10.0.0.1:4242", "fd00::2", "10.0.0.2:4242")
        },
        spec("fd00::2", "10.0.0.2:4242", "fd00::1", "10.0.0.1:4242"),
    ]);
    sim.send_tcp(1, 0, (40000, 22), b"not yet");
    sim.advance(Duration::from_secs(1));
    assert!(sim.payloads(0).is_empty());
    let before = sim.route(1, 0).unwrap();
    sim.reload(1, true, |s| s.groups = vec!["test", "ops"]);
    sim.advance(Duration::from_secs(1));
    assert_ne!(sim.route(1, 0).unwrap(), before);
    sim.send_tcp(1, 0, (40000, 22), b"now");
    sim.advance(Duration::from_secs(1));
    assert_eq!(tcp_payloads(&sim, 0), [b"now".to_vec()]);
}

/// The Unix time comes from the system's clock, not from instants: after a
/// suspend, the monotonic clock is behind (on Linux, it stops), and a node
/// deriving Unix time from it fails handshakes with peers whose clocks are
/// right.
#[test]
fn unix_time_follows_the_system_clock() {
    let mut sim = Sim::pair();
    let control = &mut sim.nodes[0].control;
    control.clock = Clock::System;
    // as if the monotonic clock were ten hours behind, or ahead
    let behind = Instant::now();
    let ahead = behind + Duration::from_secs(10 * 3600);
    for now in [behind, ahead] {
        assert!(control.unix(now).abs_diff(unix_now()) <= 1);
    }
    // the tests' clock follows the instants instead
    control.clock = Clock::Derived(behind, 1000);
    assert_eq!(control.unix(ahead), 1000 + 10 * 3600);
}

#[test]
fn reload_with_a_new_mtu_rekeys() {
    let mut sim = Sim::pair();
    sim.send(0, 1, b"first");
    sim.advance(Duration::from_secs(1));
    let cap = |sim: &Sim| {
        sim.nodes[0]
            .shared
            .table
            .with_overlay(&sim.nodes[1].overlay, |t| t.payload_cap())
            .unwrap()
    };
    assert_eq!(cap(&sim), MTU);
    // the same MTU: nothing to do
    let before = sim.route(0, 1).unwrap();
    sim.reload(0, false, |_| {});
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.route(0, 1).unwrap(), before);
    // a smaller one: a new tunnel, sending smaller packets
    sim.reload(0, false, |s| s.mtu = 1300);
    sim.advance(Duration::from_secs(1));
    assert_ne!(sim.route(0, 1).unwrap(), before);
    assert_eq!(cap(&sim), 1300);
    sim.send(0, 1, b"second");
    sim.advance(Duration::from_millis(100));
    assert_eq!(
        sim.payloads(1).last().map(Vec::as_slice),
        Some(&b"second"[..])
    );
}

/// Found by the `net` fuzz target: message 1 carries the certificate of
/// when the handshake started, but message 3 was signed with the key of
/// the identity at the time message 2 arrived. A reload with a new
/// certificate in between made message 3 fail at the responder (bad
/// signature), after the initiator had installed the tunnel, and the
/// responder's acknowledgement of message 3 made it the sending tunnel:
/// traffic went nowhere until the dead peer detection.
/// The certificate node `i` knows node `j` by, in the tunnel it sends
/// through to `j`.
fn routed_certificate(sim: &Sim, i: usize, j: usize) -> [u8; 32] {
    let (id, _) = sim.route(i, j).unwrap();
    let peer = sim.nodes[j].overlay;
    let info = sim.nodes[i].control.peers[&peer]
        .tunnels
        .iter()
        .find(|t| t.tunnel.id() == id)
        .unwrap();
    *info.peer_certificate.id()
}

/// A handshake keeps the certificate it started with: one we started
/// before a reload with a new certificate brings up a tunnel with the old
/// one. The reload skips the peer while that handshake runs, so it's
/// rekeyed once the tunnel is up; otherwise the peer would only learn
/// our new certificate when the tunnel expires.
#[test]
fn reload_during_our_handshake_rekeys_for_the_new_certificate() {
    let mut sim = Sim::pair();
    sim.handshake_delay = Duration::from_millis(50);
    sim.send(0, 1, b"first");
    // A reloads with a new certificate while message 1 is on its way
    sim.advance(Duration::from_millis(5));
    sim.reload(0, true, |_| {});
    sim.advance(Duration::from_secs(2));
    assert_eq!(routed_certificate(&sim, 1, 0), certificate_id(&sim, 0));
    assert_eq!(routed_certificate(&sim, 0, 1), certificate_id(&sim, 1));
    sim.send(0, 1, b"second");
    sim.send(1, 0, b"reply");
    sim.advance(Duration::from_millis(100));
    assert_eq!(sim.payloads(1).last().unwrap(), b"second");
    assert_eq!(sim.payloads(0).last().unwrap(), b"reply");
}

/// The same for a handshake the peer started: we answered message 1 with
/// our old certificate, before the reload.
#[test]
fn reload_during_the_peers_handshake_rekeys_for_the_new_certificate() {
    let mut sim = Sim::pair();
    // each handshake message takes 60 ms
    sim.handshake_delay = Duration::from_millis(50);
    sim.send(0, 1, b"first");
    // B sent message 2 (at 60 ms), message 3 arrives at 180 ms
    sim.advance(Duration::from_millis(100));
    sim.reload(1, true, |_| {});
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.payloads(1), [b"first".to_vec()]);
    assert_eq!(routed_certificate(&sim, 0, 1), certificate_id(&sim, 1));
    assert_eq!(routed_certificate(&sim, 1, 0), certificate_id(&sim, 0));
    // once: no more rekeys after that
    let routes = (sim.route(0, 1), sim.route(1, 0));
    sim.advance(Duration::from_secs(60));
    assert_eq!((sim.route(0, 1), sim.route(1, 0)), routes);
    sim.send(0, 1, b"second");
    sim.advance(Duration::from_millis(100));
    assert_eq!(sim.payloads(1).last().unwrap(), b"second");
}

#[test]
fn reload_during_a_handshake_keeps_the_tunnel_working() {
    let mut sim = Sim::pair();
    sim.handshake_delay = Duration::from_millis(50);
    sim.send(0, 1, b"first");
    // A reloads with a new certificate while message 1 is on its way
    sim.advance(Duration::from_millis(5));
    sim.reload(0, true, |_| {});
    sim.advance(Duration::from_secs(1));
    sim.send(0, 1, b"second");
    sim.advance(Duration::from_millis(100));
    assert_eq!(
        sim.payloads(1).last().map(Vec::as_slice),
        Some(&b"second"[..])
    );
}

#[test]
fn data_acknowledges_message_3() {
    // the acknowledgement of message 3 gets lost, but B answers with data:
    // A stops retransmitting message 3 right away
    let mut sim = Sim::pair();
    sim.drop = Some(Box::new(|from, wire, _| {
        let Wire::Handshake(p) = wire else {
            return false;
        };
        let p = Packet::parse(p).unwrap();
        from == 1 && p.header.message == 3 && matches!(p.body, Body::Ack { .. })
    }));
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_millis(500));
    assert_eq!(sim.nodes[0].control.sessions.len(), 1);
    sim.send(1, 0, b"hello back");
    sim.advance(Duration::from_secs(2));
    assert!(sim.nodes[0].control.sessions.is_empty());
    assert_eq!(sim.payloads(0), [b"hello back".to_vec()]);
}

// --- relays ----------------------------------------------------------------

/// A relay R (fd00::5), and nodes A (fd00::1) and B (fd00::2) that can't
/// reach each other directly. B uses R as its relay; both know R.
fn relay_net(f: impl Fn(usize, &mut NodeSpec)) -> Sim {
    let mut specs = vec![
        NodeSpec {
            hosts: vec![],
            relay: Relays {
                relays: vec![],
                am_relay: true,
            },
            ..spec("fd00::5", "10.0.0.5:4242", "fd00::5", "10.0.0.5:4242")
        },
        spec("fd00::1", "10.0.0.1:4242", "fd00::5", "10.0.0.5:4242"),
        NodeSpec {
            relay: Relays {
                relays: vec!["fd00::5".parse().unwrap()],
                am_relay: false,
            },
            ..spec("fd00::2", "10.0.0.2:4242", "fd00::5", "10.0.0.5:4242")
        },
    ];
    for (i, spec) in specs.iter_mut().enumerate() {
        f(i, spec);
    }
    Sim::new(specs)
}

impl Sim {
    /// Node `from` starts a handshake with `to` through `relay` (until
    /// lighthouses tell nodes about relays).
    fn handshake_via(&mut self, from: usize, to: usize, relay: usize) {
        let (to, relay) = (self.nodes[to].overlay, self.nodes[relay].overlay);
        let now = self.now;
        let control = &mut self.nodes[from].control;
        control.need_tunnel(relay, now);
        self.advance(Duration::from_millis(200));
        let control = &mut self.nodes[from].control;
        control.start_handshake(to, vec![Endpoint::Relay { relay, peer: to }], now);
        self.pump(from);
    }
}

#[test]
fn relayed_tunnel() {
    let mut sim = relay_net(|_, _| {});
    sim.advance(Duration::from_secs(1));
    // B registered with R
    assert!(
        sim.nodes[0]
            .control
            .registrations
            .contains_key(&sim.nodes[2].overlay)
    );
    sim.handshake_via(1, 2, 0);
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.tunnels(1, 2), 1);
    let path = sim.nodes[1]
        .shared
        .table
        .with_overlay(&sim.nodes[2].overlay, |t| t.endpoint());
    assert_eq!(
        path,
        Some(Endpoint::Relay {
            relay: sim.nodes[0].overlay,
            peer: sim.nodes[2].overlay
        })
    );
    sim.send(1, 2, b"through R");
    sim.send(2, 1, b"back through R");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(2), [b"through R".to_vec()]);
    assert_eq!(sim.payloads(1), [b"back through R".to_vec()]);
    // R forwarded the handshake and the data, but delivered nothing itself
    assert!(sim.nodes[0].rx.relayed >= 5);
    assert!(sim.payloads(0).is_empty());
    // a relayed tunnel in use is rekeyed through the relay like any other
    let mut ids = HashSet::new();
    for i in 0..40u8 {
        sim.send(1, 2, &[i]);
        sim.advance(Duration::from_secs(30));
        ids.extend(sim.route(1, 2));
    }
    assert_eq!(sim.payloads(2).len(), 1 + 40);
    assert!(ids.len() >= 2, "never rekeyed");
}

/// The relay forwards nothing for a node whose Close it got, so the peers
/// behind it have to hear first. The order of the peers is random: several
/// networks.
#[test]
fn shutdown_reaches_peers_behind_a_relay() {
    for round in 0..20 {
        let mut sim = relay_net(|_, _| {});
        sim.advance(Duration::from_secs(1));
        sim.handshake_via(1, 2, 0);
        sim.advance(Duration::from_secs(1));
        // A, or B, whose relay it is
        let (stops, stays) = if round % 2 == 0 { (1, 2) } else { (2, 1) };
        assert_eq!(sim.tunnels(stays, stops), 1);
        let now = sim.now;
        sim.nodes[stops].control.shutdown(now);
        sim.collect(stops);
        sim.advance(Duration::from_millis(100));
        assert_eq!(sim.tunnels(stays, stops), 0, "round {round}");
        assert_eq!(sim.tunnels(0, stops), 0);
    }
}

/// A relay names the sender of each datagram it delivers, and answers go
/// back to that name. B must only answer a relayed message 1 if the
/// initiator's certificate is for the named sender.
#[test]
fn relayed_handshakes_must_come_from_the_named_sender() {
    for (name, answered) in [("fd00::9", false), ("fd00::1", true)] {
        let mut sim = Sim::pair();
        // A's handshake packets don't reach B directly; we deliver them to
        // B as if relay R had, from `name`
        let captured = Arc::new(Mutex::new(Vec::new()));
        let capture = captured.clone();
        sim.drop = Some(Box::new(move |from, wire, _| match (from, wire) {
            (0, Wire::Handshake(packet)) => {
                capture.lock().unwrap().push(packet.clone());
                true
            }
            _ => false,
        }));
        sim.send(0, 1, b"x");
        sim.advance(Duration::from_millis(100));
        let src = Endpoint::Relay {
            relay: "fd00::5".parse().unwrap(),
            peer: name.parse().unwrap(),
        };
        let packets = std::mem::take(&mut *captured.lock().unwrap());
        assert!(!packets.is_empty());
        let now = sim.now;
        for packet in packets {
            sim.nodes[1]
                .control
                .handle_event(ControlEvent::Handshake { src, packet }, now);
        }
        let responded = sim.nodes[1]
            .control
            .sessions
            .values()
            .any(|s| matches!(s.role, Role::Responding) && s.tunnel_id.is_some());
        assert_eq!(responded, answered, "relay named {name}");
    }
}

/// The first fragment of A's message 1 to B, which opens a responder session
/// at B without any expensive work. A's handshake packets don't reach B.
fn first_fragment(sim: &mut Sim) -> Vec<u8> {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let capture = captured.clone();
    sim.drop = Some(Box::new(move |from, wire, _| match (from, wire) {
        (0, Wire::Handshake(packet)) => {
            capture.lock().unwrap().push(packet.clone());
            true
        }
        _ => false,
    }));
    sim.send(0, 1, b"x");
    sim.advance(Duration::from_millis(100));
    captured.lock().unwrap()[0].clone()
}

/// Hand B a copy of `fragment` with handshake ID `id` (and fragment count
/// `count`, if given) from `src`, with a valid token.
fn open_at_b(sim: &mut Sim, fragment: &[u8], id: u64, count: Option<u16>, src: Endpoint) {
    let mut packet = Packet::parse(fragment).unwrap();
    packet.header.handshake_id = id.to_le_bytes();
    if let (Some(new), Body::Fragment { count, .. }) = (count, &mut packet.body) {
        *count = new;
    }
    let now = sim.now;
    let control = &mut sim.nodes[1].control;
    packet.header.token = control.tokens.make(now, &src, &packet.header.handshake_id);
    control.handle_event(
        ControlEvent::Handshake {
            src,
            packet: packet.to_vec(),
        },
        now,
    );
}

/// Through a relay, cookies prove nothing, so each relayed sender only gets
/// a few incomplete handshakes at B at a time, and each relay a few more.
#[test]
fn relayed_handshakes_are_capped() {
    let mut sim = Sim::pair();
    let first = first_fragment(&mut sim);
    let relay: Ipv6Addr = "fd00::5".parse().unwrap();
    let mut n = 0u64;
    let mut open = |sim: &mut Sim, relay: Ipv6Addr, sender: Ipv6Addr| {
        n += 1;
        let src = Endpoint::Relay {
            relay,
            peer: sender,
        };
        open_at_b(sim, &first, n, None, src);
    };
    let responders = |sim: &Sim| sim.nodes[1].control.sessions.len();

    // one sender: only 4 at a time
    for _ in 0..10 {
        open(&mut sim, relay, "fd00::1".parse().unwrap());
    }
    assert_eq!(responders(&sim), MAX_RESPONDERS_PER_RELAYED_SENDER);
    // many senders through the same relay: 64 in total
    for i in 0..100u16 {
        open(&mut sim, relay, Ipv6Addr::new(0xfd00, 1, 0, 0, 0, 0, 0, i));
    }
    assert_eq!(responders(&sim), MAX_RESPONDERS_PER_RELAY);
    // other relays aren't affected
    open(
        &mut sim,
        "fd00::6".parse().unwrap(),
        "fd00::1".parse().unwrap(),
    );
    assert_eq!(responders(&sim), MAX_RESPONDERS_PER_RELAY + 1);
    // once the sessions give up, the sender gets in again
    sim.advance(Duration::from_secs(31));
    open(&mut sim, relay, "fd00::1".parse().unwrap());
    assert_eq!(responders(&sim), 1);
}

/// A WebSocket connection proves nothing about its sender, so each one
/// only gets a few incomplete handshakes at B, all of them together a part
/// of the total; and closing a connection doesn't free its places before
/// the handshakes give up.
#[test]
fn handshakes_through_streams_are_capped() {
    // never under load, so neither cookies nor per-source limits apply
    let mut sim = Sim::pair_with(|s| s.timers.max_responders = usize::MAX);
    let first = first_fragment(&mut sim);
    let responders = |sim: &Sim| sim.nodes[1].control.sessions.len();
    let mut n = 0u64;
    let mut open = |sim: &mut Sim, src: Endpoint| {
        n += 1;
        open_at_b(sim, &first, n, None, src);
    };
    for _ in 0..10 {
        open(&mut sim, Endpoint::Stream(StreamId(1)));
    }
    assert_eq!(responders(&sim), MAX_RESPONDERS_PER_STREAM);
    // closing it and opening another one
    let now = sim.now;
    let closed = ControlEvent::StreamClosed { id: StreamId(1) };
    sim.nodes[1].control.handle_event(closed, now);
    assert_eq!(responders(&sim), MAX_RESPONDERS_PER_STREAM);
    // many connections: a part of the total
    for i in 2..2000 {
        open(&mut sim, Endpoint::Stream(StreamId(i)));
    }
    assert_eq!(responders(&sim), MAX_RESPONDERS_THROUGH_STREAMS);
    // UDP isn't affected
    open(&mut sim, udp("198.51.100.1:4242"));
    assert_eq!(responders(&sim), MAX_RESPONDERS_THROUGH_STREAMS + 1);
    // once they give up, connections get in again
    sim.advance(Duration::from_secs(31));
    assert_eq!(responders(&sim), 0);
    open(&mut sim, Endpoint::Stream(StreamId(1)));
    assert_eq!(responders(&sim), 1);
}

/// A's whole message 1 to B, a packet per fragment (see `first_fragment`).
fn message_1_fragments(sim: &mut Sim) -> Vec<Vec<u8>> {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let capture = captured.clone();
    sim.drop = Some(Box::new(move |from, wire, _| match (from, wire) {
        (0, Wire::Handshake(packet)) => {
            capture.lock().unwrap().push(packet.clone());
            true
        }
        _ => false,
    }));
    sim.send(0, 1, b"x");
    sim.advance(Duration::from_millis(100));
    let mut fragments = std::collections::BTreeMap::new();
    for packet in captured.lock().unwrap().drain(..) {
        if let Some(Packet {
            header: Header { message: 1, .. },
            body: Body::Fragment { index, .. },
        }) = Packet::parse(&packet)
        {
            fragments.insert(index, packet);
        }
    }
    fragments.into_values().collect()
}

/// A handshake that fails at B (here through a relay, where each sender
/// gets 4 at a time) keeps its place until it would have given up: neither
/// a message 3 that doesn't verify nor a message 1 with a certificate that
/// doesn't gets its sender the next signature, or the next certificate
/// verified, any sooner than staying quiet would.
#[test]
fn failed_handshakes_keep_their_places() {
    let src = Endpoint::Relay {
        relay: "fd00::5".parse().unwrap(),
        peer: "fd00::1".parse().unwrap(),
    };
    let refused = |sim: &Sim| -> u64 {
        let counters = &sim.nodes[1].control.handshake_counters;
        counters.refused.values().sum()
    };
    let places = |sim: &Sim| {
        let sessions = &sim.nodes[1].control.sessions;
        assert!(sessions.values().all(|s| s.spent && s.tunnel_id.is_none()));
        sessions.len()
    };

    // message 3 doesn't verify
    let mut sim = Sim::pair();
    let message_1 = message_1_fragments(&mut sim);
    let mut answered = 0;
    for n in 1..=10u64 {
        for fragment in &message_1 {
            open_at_b(&mut sim, fragment, n, None, src);
        }
        let now = sim.now;
        let control = &mut sim.nodes[1].control;
        // message 2 is made (and signed)
        answered += control.responders.len();
        let id = n.to_le_bytes();
        let message_3 = Packet {
            header: Header {
                message: 3,
                handshake_id: id,
                token: control.tokens.make(now, &src, &id),
            },
            body: Body::Fragment {
                index: 0,
                count: 1,
                payload: &[0; 64],
            },
        };
        let packet = message_3.to_vec();
        control.handle_event(ControlEvent::Handshake { src, packet }, now);
        // its state is gone, and the tunnel ID free again
        assert!(control.responders.is_empty());
    }
    assert_eq!(answered, MAX_RESPONDERS_PER_RELAYED_SENDER);
    assert_eq!(places(&sim), MAX_RESPONDERS_PER_RELAYED_SENDER);
    assert_eq!(refused(&sim), 4);
    // the same message 1 again gets nothing either
    for fragment in &message_1 {
        open_at_b(&mut sim, fragment, 1, None, src);
    }
    assert!(sim.nodes[1].control.responders.is_empty());
    assert_eq!(sim.nodes[1].control.budget.used(), 0);
    // when they would have given up, they go, counted once
    sim.advance(Duration::from_secs(31));
    assert_eq!((places(&sim), refused(&sim)), (0, 4));
    for fragment in &message_1 {
        open_at_b(&mut sim, fragment, 11, None, src);
    }
    assert_eq!(sim.nodes[1].control.responders.len(), 1);

    // message 1's certificate doesn't verify: its last byte, the end of
    // the CA's signature, is another. B is under load
    let mut sim = Sim::pair_with(|s| s.timers.max_responders = 0);
    let mut message_1 = message_1_fragments(&mut sim);
    let certificate = sim.nodes[0]
        .control
        .identity
        .certificate
        .as_bytes()
        .to_vec();
    let start = crate::controlplane::packet::HEADER_LEN + 4;
    let size = message_1[0].len() - start;
    let whole: Vec<u8> = message_1
        .iter()
        .flat_map(|f| &f[start..])
        .copied()
        .collect();
    let at = whole
        .windows(certificate.len())
        .position(|w| w == certificate)
        .unwrap()
        + certificate.len()
        - 1;
    message_1[at / size][start + at % size] ^= 1;
    for n in 1..=10u64 {
        for fragment in &message_1 {
            open_at_b(&mut sim, fragment, n, None, src);
        }
    }
    assert!(sim.nodes[1].control.responders.is_empty());
    assert_eq!(places(&sim), MAX_RESPONDERS_PER_RELAYED_SENDER);
    let counters = &sim.nodes[1].control.handshake_counters;
    assert_eq!(
        counters.refused,
        [("Certificate(BadSignature)".to_string(), 4)].into()
    );
    // directly, with tokens that prove its address, a source gets 16
    // under load, however its handshakes end
    for n in 100..120u64 {
        for fragment in &message_1 {
            open_at_b(&mut sim, fragment, n, None, udp("10.0.0.9:4242"));
        }
    }
    let direct = places(&sim) - MAX_RESPONDERS_PER_RELAYED_SENDER;
    assert_eq!(direct, MAX_RESPONDERS_PER_SOURCE);
}

fn udp(addr: &str) -> Endpoint {
    Endpoint::new(addr.parse().unwrap(), None)
}

/// The same message 1 on several paths (e.g. directly and through a
/// relay) is one handshake with several endpoints, not one per path.
#[test]
fn message_1_on_several_paths_is_one_handshake() {
    let mut sim = Sim::pair();
    let first = first_fragment(&mut sim);
    let relayed = Endpoint::Relay {
        relay: "fd00::5".parse().unwrap(),
        peer: "fd00::1".parse().unwrap(),
    };
    open_at_b(&mut sim, &first, 1, None, udp("10.0.0.1:4242"));
    open_at_b(&mut sim, &first, 1, None, relayed);
    let sessions = &sim.nodes[1].control.sessions;
    assert_eq!(sessions.len(), 1);
    let session = sessions.values().next().unwrap();
    assert_eq!(session.transport.endpoints().count(), 2);
}

/// A fragment of message 1 with a token that isn't valid (e.g. expired)
/// starts nothing; the initiator gets a new token instead.
#[test]
fn wrong_tokens_start_nothing() {
    let mut sim = Sim::pair();
    let first = first_fragment(&mut sim);
    let mut packet = Packet::parse(&first).unwrap();
    packet.header.token = [1; 16];
    let now = sim.now;
    sim.nodes[1].control.handle_event(
        ControlEvent::Handshake {
            src: udp("10.0.0.1:4242"),
            packet: packet.to_vec(),
        },
        now,
    );
    assert!(sim.nodes[1].control.sessions.is_empty());
}

/// However many sources there are, B keeps at most 4096 incomplete
/// handshakes.
#[test]
fn incomplete_handshakes_are_capped() {
    // never under load, so neither cookies nor per-source limits apply
    let mut sim = Sim::pair_with(|s| s.timers.max_responders = usize::MAX);
    let first = first_fragment(&mut sim);
    for i in 0..MAX_INCOMPLETE_RESPONDERS as u64 + 10 {
        let ip = Ipv6Addr::from_bits(0x2001_0db8_u128 << 96 | u128::from(i) << 64);
        let src = Endpoint::new(SocketAddr::new(ip.into(), 4242), None);
        open_at_b(&mut sim, &first, i, None, src);
    }
    assert_eq!(
        sim.nodes[1].control.sessions.len(),
        MAX_INCOMPLETE_RESPONDERS
    );
}

/// Incomplete messages take what arrived of them from the reassembly
/// budget, not what they announce. Once it's used up, new handshakes are
/// dropped, and the memory comes back when they give up.
#[test]
fn reassembly_memory_is_capped() {
    let mut sim = Sim::pair_with(|s| s.timers.max_responders = usize::MAX);
    let first = first_fragment(&mut sim);
    let Body::Fragment { payload, .. } = Packet::parse(&first).unwrap().body else {
        unreachable!()
    };
    let len = payload.len();
    sim.nodes[1].control.budget = ReassemblyBudget::new(150 * len);
    // the largest message the transport accepts, announced but not sent
    let count = (transport::Config::default().max_message / len) as u16;
    for i in 0..200 {
        let src = udp(&format!("198.51.100.{i}:4242"));
        open_at_b(&mut sim, &first, i, Some(count), src);
    }
    assert_eq!(sim.nodes[1].control.sessions.len(), 150);
    assert_eq!(sim.nodes[1].control.budget.used(), 150 * len);
    // they give up, and an honest handshake gets in
    sim.advance(transport::Config::default().give_up + Duration::from_secs(1));
    assert_eq!(sim.nodes[1].control.budget.used(), 0);
    sim.drop = None;
    sim.send(0, 1, b"hello");
    // A's handshake went unanswered over IPv4, and started over with
    // smaller fragments; the last one gets through with its next
    // retransmission (at most 4 s apart)
    sim.advance(Duration::from_secs(5));
    assert_eq!(sim.tunnels(0, 1), 1);
    assert_eq!(sim.nodes[1].control.budget.used(), 0);
}

/// What a responder keeps until message 3 (its copies of messages 1 and 2)
/// comes from the budget too: while it's held, and given back once the
/// handshake ends. Without room for it, message 1 gets no answer, and the
/// tunnel ID goes back.
#[test]
fn responder_copies_come_from_the_budget() {
    let mut sim = Sim::pair();
    let first = first_fragment(&mut sim);
    let Packet {
        body: Body::Fragment { count, .. },
        ..
    } = Packet::parse(&first).unwrap()
    else {
        unreachable!()
    };
    sim.drop = None;
    // room for message 1's fragments, not for the copies as well
    let reassembly = usize::from(count) * crate::controlplane::packet::FRAGMENT_PAYLOAD;
    sim.nodes[1].control.budget = ReassemblyBudget::new(reassembly + 1000);
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.tunnels(0, 1), 0);
    let control = &sim.nodes[1].control;
    assert_eq!(control.budget.used(), 0);
    assert!(
        control
            .handshake_counters
            .refused
            .contains_key("responder memory full")
    );
    assert!(control.sessions.values().all(|s| s.tunnel_id.is_none()));
    // with room, the copies are charged while message 3 is awaited
    sim.nodes[1].control.budget = ReassemblyBudget::new(64 << 20);
    let budget = sim.nodes[1].control.budget.clone();
    let charged = Arc::new(Mutex::new(0));
    let peak = charged.clone();
    sim.drop = Some(Box::new(move |from, wire, _| {
        if let (1, Wire::Handshake(_)) = (from, wire) {
            let mut peak = peak.lock().unwrap();
            *peak = (*peak).max(budget.used());
        }
        false
    }));
    sim.advance(Duration::from_secs(5));
    assert_eq!(sim.tunnels(0, 1), 1);
    assert!(*charged.lock().unwrap() > reassembly);
    sim.advance(Duration::from_secs(10));
    assert_eq!(sim.nodes[1].control.budget.used(), 0);
}

/// Under load, each source (an IPv4 address, or an IPv6 /64) only gets 16
/// incomplete handshakes, even with valid cookies.
#[test]
fn handshakes_per_source_are_capped_under_load() {
    let mut sim = Sim::pair_with(|s| s.timers.max_responders = 0);
    let first = first_fragment(&mut sim);
    let mut id = 0;
    let mut open = |sim: &mut Sim, addr: String| {
        id += 1;
        open_at_b(sim, &first, id, None, udp(&addr));
    };
    // one IPv4 address, from several ports
    for port in 0..20 {
        open(&mut sim, format!("198.51.100.1:{}", 1000 + port));
    }
    assert_eq!(
        sim.nodes[1].control.sessions.len(),
        MAX_RESPONDERS_PER_SOURCE
    );
    // many addresses in one IPv6 /64 count as one source
    for i in 0..20 {
        open(&mut sim, format!("[2001:db8:1:2::{i:x}]:4242"));
    }
    assert_eq!(
        sim.nodes[1].control.sessions.len(),
        2 * MAX_RESPONDERS_PER_SOURCE
    );
    // other sources aren't affected
    open(&mut sim, "198.51.100.2:4242".into());
    open(&mut sim, "[2001:db8:1:3::1]:4242".into());
    assert_eq!(
        sim.nodes[1].control.sessions.len(),
        2 * MAX_RESPONDERS_PER_SOURCE + 2
    );
}

/// A flood of handshake packets or ICMP errors doesn't crowd out control
/// messages and tunnel requests: they have channels of their own, and
/// each round of the control thread only takes a batch of each.
#[test]
fn events_come_before_handshake_packets_and_errors() {
    let mut sim = Sim::pair();
    let node = &mut sim.nodes[0];
    let filler = || ControlEvent::Handshake {
        src: udp("198.51.100.1:4242"),
        packet: vec![1, 0, 0],
    };
    while node.shared.handshakes.try_send(filler()).is_ok() {}
    let (errors_tx, errors) = crossbeam_channel::bounded(ERRORS_CAPACITY);
    let forged = || ControlEvent::TooBig {
        dst: "198.51.100.1:4242".parse().unwrap(),
        mtu: 600,
        quote: vec![],
        local: false,
    };
    while errors_tx.try_send(forged()).is_ok() {}
    let peer = sim.nodes[1].overlay;
    let node = &mut sim.nodes[0];
    node.shared
        .control
        .try_send(ControlEvent::NeedTunnel { overlay: peer })
        .unwrap();
    node.control.round(&node.events, &node.handshakes, &errors);
    // the tunnel request got through, and was handled in the first round
    let peer = &node.control.peers[&peer];
    assert!(!peer.initiating.is_empty());
    // and the others only in a batch
    assert_eq!(node.handshakes.len(), 1024 - HANDSHAKES_PER_ROUND);
    assert_eq!(errors.len(), ERRORS_CAPACITY - ERRORS_PER_ROUND);
}

/// The initiator side: A connects to B through R, and only accepts answers
/// that R delivers under the name B.
#[test]
fn relayed_answers_must_come_from_the_named_sender() {
    for (name, tunnels) in [("fd00::9", 0), ("fd00::2", 1)] {
        let mut sim = relay_net(|_, _| {});
        sim.advance(Duration::from_secs(1));
        // R names a different sender on everything it delivers to A
        let renamed = Arc::new(Mutex::new(0));
        let count = renamed.clone();
        let name: Ipv6Addr = name.parse().unwrap();
        sim.tamper = Some(Box::new(move |node, event| {
            if let (1, ControlEvent::Handshake { src, .. }) = (node, event)
                && let Endpoint::Relay { peer, .. } = src
            {
                *peer = name;
                *count.lock().unwrap() += 1;
            }
        }));
        sim.handshake_via(1, 2, 0);
        sim.advance(Duration::from_secs(2));
        assert!(*renamed.lock().unwrap() > 0, "B's answers never arrived");
        assert_eq!(sim.tunnels(1, 2), tunnels, "relay named {name}");
    }
}

#[test]
fn relays_only_forward_to_registered_nodes() {
    // B didn't choose R as its relay
    let mut sim = relay_net(|i, s| {
        if i == 2 {
            s.relay.relays.clear();
        }
    });
    sim.send(2, 0, b"tunnel to R");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.tunnels(2, 0), 1);
    sim.handshake_via(1, 2, 0);
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.tunnels(1, 2), 0);
    assert!(sim.nodes[0].rx.relay_dropped > 0);
    assert_eq!(sim.nodes[0].rx.relayed, 0);
}

#[test]
fn nodes_that_arent_relays_refuse() {
    // R isn't a relay, but B chose it
    let mut sim = relay_net(|i, s| {
        if i == 0 {
            s.relay.am_relay = false;
        }
    });
    sim.advance(Duration::from_secs(1));
    assert!(sim.nodes[0].control.registrations.is_empty());
    sim.handshake_via(1, 2, 0);
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.tunnels(1, 2), 0);
}

#[test]
fn registrations_expire() {
    let mut sim = relay_net(|_, _| {});
    sim.advance(Duration::from_secs(1));
    let b = sim.nodes[2].overlay;
    assert!(sim.nodes[0].shared.relay.targets.pin().contains(&b));
    // B keeps registering
    sim.advance(Duration::from_secs(200));
    assert!(sim.nodes[0].shared.relay.targets.pin().contains(&b));
    // B disappears
    sim.drop = Some(Box::new(|from, _, _| from == 2));
    sim.advance(Duration::from_secs(100));
    assert!(!sim.nodes[0].shared.relay.targets.pin().contains(&b));
    assert!(sim.nodes[0].control.registrations.is_empty());
}

#[test]
fn registered_nodes_cant_send_through_the_relay_to_others() {
    // B (registered at R) tries to reach C through R; C never chose R
    let mut sim = relay_net(|_, _| {});
    let c = make_node(
        &sim.cas,
        spec("fd00::3", "10.0.0.3:4242", "fd00::5", "10.0.0.5:4242"),
        sim.start,
    );
    sim.nodes.push(c);
    sim.send(3, 0, b"C has a tunnel to R");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.tunnels(3, 0), 1);
    sim.handshake_via(2, 3, 0);
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.tunnels(2, 3), 0);
    assert_eq!(sim.tunnels(3, 2), 0);
    assert!(sim.nodes[0].rx.relay_dropped > 0);
    assert_eq!(sim.nodes[0].rx.relayed, 0);
}

// --- relays found through lighthouses --------------------------------------

/// Like `lighthouse_net`, plus a relay R (fd00::5, not behind a NAT) that B
/// uses. A and B find each other (and R) through the lighthouse.
fn relayed_lighthouse_net(f: impl Fn(usize, &mut NodeSpec)) -> Sim {
    let r: Ipv6Addr = "fd00::5".parse().unwrap();
    let mut specs = vec![];
    let net = lighthouse_net(|i, s| {
        if i == 2 {
            s.relay.relays = vec![r];
        }
        f(i, s)
    });
    let mut relay = NodeSpec {
        relay: Relays {
            relays: vec![],
            am_relay: true,
        },
        lighthouse: Lighthouses {
            lighthouses: vec!["fd00::1".parse().unwrap()],
            ..Lighthouses::default()
        },
        ..spec("fd00::5", "203.0.113.5:4242", "fd00::1", "10.0.0.1:4242")
    };
    f(3, &mut relay);
    specs.push(relay);
    let mut net = net;
    for spec in specs {
        let node = make_node(&net.cas, spec, net.start);
        net.nodes.push(node);
    }
    net
}

fn path(sim: &Sim, i: usize, j: usize) -> Option<Endpoint> {
    sim.nodes[i]
        .shared
        .table
        .with_overlay(&sim.nodes[j].overlay, |t| t.endpoint())
}

#[test]
fn relay_found_through_the_lighthouse() {
    // B neither punches nor probes, so nothing of A's gets through B's NAT
    // directly
    let mut sim = relayed_lighthouse_net(|i, s| {
        if i == 2 {
            s.timers.punches = 0;
            s.timers.probes = 0;
        }
    });
    // R starts at the same time as B, so B may only find it on its second
    // try, 5 s later
    sim.advance(Duration::from_secs(7));
    assert!(
        sim.nodes[3]
            .control
            .registrations
            .contains_key(&sim.nodes[2].overlay)
    );
    sim.send(1, 2, b"hello B");
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.payloads(2), [b"hello B".to_vec()]);
    assert!(matches!(path(&sim, 1, 2), Some(Endpoint::Relay { .. })));
    sim.send(2, 1, b"hello A");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"hello A".to_vec()]);
}

#[test]
fn relayed_by_ipv4_addresses() {
    // B names its relay by the relay's IPv4 address, and A sends to B's
    let mut sim = relayed_lighthouse_net(|i, s| {
        dual_stack(i, s);
        if i == 2 {
            s.relay.relays = vec!["::ffff:10.42.0.5".parse().unwrap()];
            s.timers.punches = 0;
            s.timers.probes = 0;
        }
    });
    sim.advance(Duration::from_secs(7));
    assert!(
        sim.nodes[3]
            .control
            .registrations
            .contains_key(&sim.nodes[2].overlay)
    );
    sim.send_v4(1, Ipv4Addr::new(10, 42, 0, 3), b"hello B");
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.payloads(2), [b"hello B".to_vec()]);
    // through the relay, by its overlay address
    let relay = sim.nodes[3].overlay;
    assert!(matches!(path(&sim, 1, 2), Some(Endpoint::Relay { relay: r, .. }) if r == relay));
    sim.send_v4(2, Ipv4Addr::new(10, 42, 0, 2), b"hello A");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"hello A".to_vec()]);
}

#[test]
fn direct_tunnels_are_preferred() {
    // hole punching works: both tunnels come up, traffic goes direct
    let mut sim = relayed_lighthouse_net(|_, _| {});
    sim.advance(Duration::from_secs(7));
    sim.send(1, 2, b"first");
    sim.advance(Duration::from_secs(3));
    assert_eq!(sim.payloads(2), [b"first".to_vec()]);
    assert!(matches!(path(&sim, 1, 2), Some(Endpoint::Udp(_))));
    assert!(matches!(path(&sim, 2, 1), Some(Endpoint::Udp(_))));
    let relayed_before = sim.nodes[3].rx.relayed;
    for i in 0..10u8 {
        sim.send(1, 2, &[i]);
        sim.send(2, 1, &[i]);
    }
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(2).len(), 11);
    assert_eq!(sim.payloads(1).len(), 10);
    // nothing of that went through R
    assert_eq!(sim.nodes[3].rx.relayed, relayed_before);
}

#[test]
fn one_tunnel_over_all_paths() {
    // a single handshake, directly and through the relay: one tunnel
    let mut sim = relayed_lighthouse_net(|_, _| {});
    sim.advance(Duration::from_secs(7));
    sim.send(1, 2, b"first");
    sim.advance(Duration::from_secs(3));
    assert_eq!(sim.payloads(2), [b"first".to_vec()]);
    assert_eq!(sim.tunnels(1, 2), 1);
    assert_eq!(sim.tunnels(2, 1), 1);
}

#[test]
fn relayed_tunnels_move_to_the_direct_path() {
    // at first, only the relay works: B doesn't open its NAT
    let mut sim = relayed_lighthouse_net(|i, s| {
        if i == 2 {
            s.timers.punches = 0;
            s.timers.probes = 0;
        }
    });
    sim.advance(Duration::from_secs(7));
    sim.send(1, 2, b"relayed");
    sim.advance(Duration::from_secs(2));
    assert!(matches!(path(&sim, 1, 2), Some(Endpoint::Relay { .. })));
    let b = sim.nodes[2].overlay;
    let tunnel = sim.nodes[1].shared.table.with_overlay(&b, |t| t.id());
    // then B's NAT opens up: A's next round of Probes finds the direct
    // path, and B follows with A's first direct packet
    sim.nodes[2].restricted = false;
    for i in 0..4u8 {
        sim.send(1, 2, &[i]);
        sim.advance(Duration::from_secs(10));
    }
    assert!(matches!(path(&sim, 1, 2), Some(Endpoint::Udp(_))));
    assert!(matches!(path(&sim, 2, 1), Some(Endpoint::Udp(_))));
    assert_eq!(sim.payloads(2).len(), 5);
    // the same tunnel moved: no new handshake
    assert_eq!(
        sim.nodes[1].shared.table.with_overlay(&b, |t| t.id()),
        tunnel
    );
    assert_eq!(sim.tunnels(1, 2), 1);
    assert!(sim.nodes[1].control.peers[&b].probing.is_none());
}

/// One pass over the peers being probed starts over for a tunnel that was
/// probed for a local path and isn't direct anymore, and ends the probing of
/// another that is direct now: in whichever order it comes to them (it used
/// to start over by calling itself, and then found the other peer's probing
/// gone, which stopped the node).
#[test]
fn probing_starts_over_for_one_peer_and_ends_for_another() {
    let mut sim = lighthouse_net(|_, _| {});
    sim.advance(Duration::from_secs(1));
    let now = sim.now;
    let overlays = [sim.nodes[1].overlay, sim.nodes[2].overlay];
    let direct = overlays.map(|o| sim.nodes[0].shared.table.with_overlay(&o, |t| t.endpoint()));
    let probing = |local_rounds| Probing {
        addrs: Vec::new(),
        left: 0,
        next_probe: now,
        next_round: now + Duration::from_secs(10),
        interval: Duration::from_secs(30),
        local_rounds,
    };
    // the same peers, so the same order: each in either role
    for (moved, other) in [(0, 1), (1, 0)] {
        let (a, b) = (overlays[moved], overlays[other]);
        let node = &mut sim.nodes[0];
        // A's tunnel moved to a relay while its local addresses were probed
        let relayed = Endpoint::Relay { relay: b, peer: a };
        node.shared
            .table
            .with_overlay(&a, |t| t.set_endpoint(relayed));
        node.control.peers.get_mut(&a).unwrap().probing = Some(probing(Some(0)));
        // B's was relayed, and is direct now, with nothing local to probe
        let there = direct[other].unwrap();
        node.shared
            .table
            .with_overlay(&b, |t| t.set_endpoint(there));
        node.control.peers.get_mut(&b).unwrap().probing = Some(probing(None));
        node.control.probe_timeouts(now);
        let peers = &node.control.peers;
        let looking = peers[&a].probing.as_ref().map(|p| p.local_rounds);
        assert_eq!(looking, Some(None));
        assert!(peers[&b].probing.is_none());
    }
}

#[test]
fn hole_punching_moves_a_relayed_tunnel_right_away() {
    // the handshake's answer comes through the relay first (the direct one
    // is slower), but Probes find the direct path within seconds
    let mut sim = relayed_lighthouse_net(|_, _| {});
    sim.advance(Duration::from_secs(7));
    // A's tunnel to the relay first
    sim.send(1, 3, b"to R");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.tunnels(1, 3), 1);
    // from now on, direct handshake packets are lost (relayed ones travel
    // inside data packets), so only the relay carries the handshake
    sim.drop = Some(Box::new(|_, wire, _| matches!(wire, Wire::Handshake(_))));
    let relayed_before = sim.nodes[3].rx.relayed;
    sim.send(1, 2, b"first");
    sim.advance(Duration::from_millis(300));
    assert_eq!(sim.payloads(2), [b"first".to_vec()]);
    // the handshake went through the relay (B's punching opened its NAT,
    // so the tunnel may have moved already)
    assert!(sim.nodes[3].rx.relayed > relayed_before);
    let b = sim.nodes[2].overlay;
    let tunnel = sim.nodes[1].shared.table.with_overlay(&b, |t| t.id());
    sim.drop = None;
    // within a few seconds, without waiting for a rekey
    sim.advance(Duration::from_secs(3));
    assert!(matches!(path(&sim, 1, 2), Some(Endpoint::Udp(_))));
    assert!(matches!(path(&sim, 2, 1), Some(Endpoint::Udp(_))));
    assert_eq!(
        sim.nodes[1].shared.table.with_overlay(&b, |t| t.id()),
        tunnel
    );
    // traffic goes direct now
    assert_eq!(sim.tunnels(1, 2), 1);
    let relayed_before = sim.nodes[3].rx.relayed;
    sim.send(1, 2, b"direct");
    sim.send(2, 1, b"back");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"back".to_vec()]);
    assert_eq!(sim.nodes[3].rx.relayed, relayed_before);
}

#[test]
fn broken_direct_paths_fall_back_to_a_relay() {
    let mut sim = relayed_lighthouse_net(|_, _| {});
    sim.advance(Duration::from_secs(7));
    sim.send(1, 2, b"direct");
    sim.advance(Duration::from_secs(3));
    assert!(matches!(path(&sim, 1, 2), Some(Endpoint::Udp(_))));
    // the direct path breaks; A keeps sending, and after the dead timeout,
    // moves the tunnel to B's relay instead of giving up on it
    sim.cut.push((1, 2));
    for i in 0..20u8 {
        sim.send(1, 2, &[i]);
        sim.advance(Duration::from_secs(1));
    }
    assert!(matches!(path(&sim, 1, 2), Some(Endpoint::Relay { .. })));
    assert!(matches!(path(&sim, 2, 1), Some(Endpoint::Relay { .. })));
    assert_eq!(sim.tunnels(1, 2), 1);
    // packets get through again, both ways
    sim.send(1, 2, b"relayed");
    sim.send(2, 1, b"back");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(2).last().unwrap(), b"relayed");
    assert_eq!(sim.payloads(1), [b"back".to_vec()]);
    // and once the direct path works again, the tunnel moves back
    sim.cut.clear();
    sim.advance(Duration::from_secs(40));
    assert!(matches!(path(&sim, 1, 2), Some(Endpoint::Udp(_))));
}

#[test]
fn packets_too_big_for_a_relay_are_answered() {
    let mut sim = relay_net(|_, _| {});
    sim.advance(Duration::from_secs(1));
    sim.handshake_via(1, 2, 0);
    sim.advance(Duration::from_secs(1));
    // with headers, 1440 bytes: fits the TUN MTU, but not once relayed
    sim.send(1, 2, &[7u8; 1400]);
    sim.send(1, 2, &[8u8; 1300]);
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(2), [vec![8u8; 1300]]);
    let ptb = &sim.nodes[1].back;
    assert_eq!(ptb.len(), 1);
    assert_eq!(ptb[0][40], 2);
    let mtu = u32::from_be_bytes(ptb[0][44..48].try_into().unwrap());
    assert_eq!(mtu as usize, MTU - crate::dataplane::relay::OVERHEAD);
}

#[test]
fn rejections_are_answered() {
    // A rejects instead of dropping, in both directions: it accepts only
    // SSH, and may only connect to port 5432
    let mut sim = Sim::pair_with(|s| {
        if s.overlay == "fd00::1" {
            s.rules = Rules {
                inbound: vec![tcp_rule(22, Peers::All)],
                outbound: vec![tcp_rule(5432, Peers::All)],
                reject_inbound: true,
                reject_outbound: true,
            };
        }
    });
    sim.send_tcp(1, 0, (40000, 22), b"ssh");
    sim.advance(Duration::from_secs(1));
    sim.send_tcp(1, 0, (40000, 23), b"telnet");
    sim.send_tcp(0, 1, (40001, 80), b"http");
    sim.advance(Duration::from_secs(1));
    assert_eq!(tcp_payloads(&sim, 0), [b"ssh".to_vec()]);
    // A's HTTP never got to B: all B received is A's answer (below)
    let unreachable = |p: &Vec<u8>, from: &Ipv6Addr| {
        p[6] == 58 && p[40] == 1 && p[41] == 1 && p[8..24] == from.octets()
    };
    // B's telnet attempt was answered through the tunnel
    let (a, b) = (sim.nodes[0].overlay, sim.nodes[1].overlay);
    assert_eq!(sim.nodes[1].delivered.len(), 1);
    assert!(unreachable(&sim.nodes[1].delivered[0], &a));
    // A's own HTTP attempt was answered locally, as if from B
    assert_eq!(sim.nodes[0].back.len(), 1);
    assert!(unreachable(&sim.nodes[0].back[0], &b));
}

/// Found by the `net` fuzz target: a node whose handshakes the lighthouse
/// rejects (here: a suite it doesn't accept) started a new one every
/// second, for as long as it has a relay to register with: the
/// registration starts a lookup of the relay every few seconds, which
/// queries the lighthouses every second, and every query without a tunnel
/// to the lighthouse starts a handshake. Failures by timeout don't do
/// that (the handshake runs for 30 s); rejections end it right away.
#[test]
fn rejected_handshakes_with_the_lighthouse_back_off() {
    let mut sim = relayed_lighthouse_net(|i, s| {
        if i == 2 {
            s.suite = Suite::EFrodo976P384;
            s.accepted_suites = Suite::ALL.to_vec();
        }
    });
    let ids = Arc::new(Mutex::new(HashSet::new()));
    let seen = ids.clone();
    sim.drop = Some(Box::new(move |from, wire, _| {
        if let Wire::Handshake(p) = wire
            && from == 2
            && let Some(packet) = Packet::parse(p)
            && packet.header.message == 1
        {
            seen.lock().unwrap().insert(packet.header.handshake_id);
        }
        false
    }));
    sim.advance(Duration::from_secs(120));
    let started = ids.lock().unwrap().len();
    assert!(started <= 20, "{started} handshakes in 2 minutes");
}

/// Found by the `net` fuzz target: each node expires a tunnel by its own
/// lifetime, and nothing tells the peer (Close is only sent on shutdown
/// and for untrusted peers). A peer with a shorter lifetime rekeys every
/// few seconds, and we keep every one of its tunnels for our full lifetime:
/// here, 15 minutes against 40 s gives ~30 tunnels to one peer. Nothing
/// caps tunnels per peer (an authenticated peer can also just complete
/// handshakes), and when such a peer restarts, dead peer detection has to
/// time out each of them in turn (FINDINGS.md, 4).
#[test]
fn tunnels_dont_pile_up_when_lifetimes_differ() {
    let mut sim = Sim::pair_with(|s| {
        if s.overlay == "fd00::1" {
            s.timers = Timers::with_lifetime(Duration::from_secs(40));
        }
    });
    for _ in 0..600 {
        sim.send(0, 1, b"x");
        sim.send(1, 0, b"y");
        sim.advance(Duration::from_secs(1));
    }
    let (a, b) = (sim.tunnels(0, 1), sim.tunnels(1, 0));
    assert!(b <= 3, "A has {a} tunnels to B, B has {b} to A");
}

/// However many handshakes a peer completes, we keep at most
/// `MAX_TUNNELS_PER_PEER` tunnels to it, dropping the lowest-ranked ones
/// (and telling the peer), and traffic keeps flowing.
#[test]
fn tunnels_per_peer_are_capped() {
    let mut sim = Sim::pair();
    sim.send(0, 1, b"x");
    sim.advance(Duration::from_secs(1));
    let b = sim.nodes[1].overlay;
    for _ in 0..12 {
        let now = sim.now;
        let endpoint = sim.nodes[0].shared.table.with_overlay(&b, |t| t.endpoint());
        sim.nodes[0].control.rekey(b, endpoint.unwrap(), now);
        sim.collect(0);
        sim.advance(Duration::from_secs(1));
    }
    assert_eq!(sim.tunnels(0, 1), MAX_TUNNELS_PER_PEER);
    assert_eq!(sim.tunnels(1, 0), MAX_TUNNELS_PER_PEER);
    sim.send(0, 1, b"still");
    sim.send(1, 0, b"there");
    sim.advance(Duration::from_millis(100));
    assert_eq!(sim.payloads(1).last().unwrap(), b"still");
    assert_eq!(sim.payloads(0).last().unwrap(), b"there");
}

/// When the tunnel we send through goes dead, the peer's other tunnels
/// that haven't received anything for as long go with it: otherwise each
/// would have to go dead in turn, as the one we send through, before a new
/// handshake starts (found by the `net` fuzz target, with many tunnels to
/// a peer that restarted).
#[test]
fn silent_tunnels_go_with_a_dead_one() {
    let mut sim = rekeyed_pair();
    // B is gone, without a word
    sim.off.push(1);
    sim.advance(Duration::from_secs(20));
    for _ in 0..20 {
        sim.send(0, 1, b"anyone?");
        sim.advance(Duration::from_secs(1));
    }
    // both tunnels went at once, and a new handshake runs
    assert_eq!(sim.tunnels(0, 1), 0);
    let b = sim.nodes[1].overlay;
    assert!(
        sim.nodes[0]
            .control
            .peers
            .get(&b)
            .is_some_and(|p| !p.initiating.is_empty())
    );
}

/// ... but a tunnel that still receives something stays.
#[test]
fn tunnels_that_receive_stay_when_another_goes_dead() {
    let mut sim = rekeyed_pair();
    let (a, b) = (sim.nodes[0].overlay, sim.nodes[1].overlay);
    // B's tunnel it doesn't send through (the old one)
    let routed = sim.route(1, 0).unwrap().0;
    let old = sim.nodes[1].control.peers[&a]
        .tunnels
        .iter()
        .map(|t| t.tunnel.clone())
        .find(|t| t.id() != routed)
        .unwrap();
    // everything B sends is lost, except keepalives through the old tunnel
    let allow = Arc::new(Mutex::new(false));
    let allowed = allow.clone();
    sim.drop = Some(Box::new(move |from, wire, _| {
        from == 1 && matches!(wire, Wire::Data(_)) && !*allowed.lock().unwrap()
    }));
    for _ in 0..40 {
        sim.send(0, 1, b"anyone?");
        let tick = sim.tick();
        let node = &sim.nodes[1];
        let mut output = Output::new(node.shared.output_pool).unwrap();
        assert!(seal_payload(
            &node.shared.table,
            &old,
            &[],
            &mut output,
            tick
        ));
        let records = output.records().map(<[u8]>::to_vec).collect();
        *allow.lock().unwrap() = true;
        sim.send_groups(1, records);
        *allow.lock().unwrap() = false;
        sim.advance(Duration::from_millis(500));
    }
    // the tunnel A sent through went dead, the one B's keepalives came
    // through stayed
    let tunnels: Vec<TunnelId> = sim.nodes[0].control.peers[&b]
        .tunnels
        .iter()
        .map(|t| t.tunnel.remote_id())
        .collect();
    assert!(tunnels.contains(&old.id()), "{tunnels:?}");
    assert!(!tunnels.contains(&routed), "{tunnels:?}");
}

// --- path MTU ------------------------------------------------------------

/// The payload limit node `i` uses towards node `j`, if any.
fn path_limit(sim: &Sim, i: usize, j: usize) -> Option<usize> {
    sim.nodes[i]
        .shared
        .table
        .with_overlay(&sim.nodes[j].overlay, |t| t.path_limit())
        .flatten()
}

#[test]
fn path_mtu_discovery_finds_a_black_hole() {
    let mut sim = Sim::pair();
    // the path silently drops datagrams over 1400 bytes, in both
    // directions, and sends no Packet Too Big
    sim.drop = Some(Box::new(
        |_, wire, _| matches!(wire, Wire::Data(d) if d.len() > 1400),
    ));
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_secs(10));
    for (i, j) in [(0, 1), (1, 0)] {
        let limit = path_limit(&sim, i, j).expect("a limit");
        assert!((1400 - 32 - 16..=1400 - 32).contains(&limit), "{limit}");
    }
    // large packets get Packet Too Big now, small ones go through
    let limit = path_limit(&sim, 0, 1).unwrap();
    sim.send(0, 1, &[7; 1400]);
    sim.send(0, 1, &[8; 1000]);
    sim.advance(Duration::from_millis(100));
    assert_eq!(sim.nodes[0].back.len(), 1);
    let ptb = &sim.nodes[0].back[0];
    assert_eq!(ptb[40], 2);
    assert_eq!(
        u32::from_be_bytes(ptb[44..48].try_into().unwrap()) as usize,
        limit
    );
    assert_eq!(sim.payloads(1).last().unwrap(), &vec![8; 1000]);
}

#[test]
fn a_path_without_limits_stays_at_the_mtu() {
    let mut sim = Sim::pair();
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_secs(10));
    assert_eq!(path_limit(&sim, 0, 1), None);
    // a packet of the full MTU goes through
    sim.send(0, 1, &vec![9; MTU - 40]);
    sim.advance(Duration::from_millis(100));
    assert!(sim.nodes[0].back.is_empty());
    assert_eq!(sim.payloads(1).last().unwrap(), &vec![9; MTU - 40]);
}

#[test]
fn ipv6_below_its_minimum_goes_in_fragments() {
    let mut sim = Sim::pair();
    sim.drop = Some(Box::new(
        |_, wire, _| matches!(wire, Wire::Data(d) if d.len() > 1200),
    ));
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_secs(10));
    let limit = path_limit(&sim, 0, 1).expect("a limit");
    assert!(limit < 1280);
    // no Packet Too Big can ask for less than 1280: the tunnel fragments,
    // and the peer reassembles
    let data: Vec<u8> = (0..1240).map(|i| i as u8).collect();
    sim.send(0, 1, &data);
    sim.advance(Duration::from_millis(100));
    assert!(sim.nodes[0].back.is_empty());
    assert_eq!(sim.nodes[0].tx.fragmented, 1);
    assert_eq!(sim.nodes[1].rx.reassembled, 1);
    assert_eq!(sim.payloads(1).last().unwrap(), &data);
    // larger packets get Packet Too Big for 1280
    sim.send(0, 1, &[7; 1300]);
    sim.advance(Duration::from_millis(100));
    let ptb = &sim.nodes[0].back[0];
    assert_eq!(u32::from_be_bytes(ptb[44..48].try_into().unwrap()), 1280);
}

#[test]
fn relayed_ipv6_below_its_minimum_goes_in_fragments() {
    let mut sim = relay_net(|_, _| {});
    sim.advance(Duration::from_secs(1));
    // R's path takes 1200-byte IPv4 packets (the drop can't tell to whom)
    sim.drop = Some(Box::new(
        |from, wire, _| matches!(wire, Wire::Data(d) if from == 0 && d.len() > 1172),
    ));
    too_big_at(&mut sim, 0, 2, 1200);
    sim.handshake_via(1, 2, 0);
    // the handshake's full fragments don't fit either: it starts over
    // with smaller ones after 3.5 s
    sim.advance(Duration::from_secs(6));
    assert_eq!(sim.tunnels(1, 2), 1);
    let limit = path_limit(&sim, 1, 2).expect("a limit");
    assert!(limit < 1280);
    let data: Vec<u8> = (0..1240).map(|i| (i * 3) as u8).collect();
    sim.send(1, 2, &data);
    sim.advance(Duration::from_millis(100));
    assert!(sim.nodes[1].back.is_empty());
    assert_eq!(sim.payloads(2).last().unwrap(), &data);
}

/// A Packet Too Big for node 0's datagrams to node 1, as the socket's
/// error queue reports it, quoting a data packet of tunnel `remote_id`.
fn too_big_event(sim: &Sim, remote_id: TunnelId, counter: u64, mtu: usize) -> ControlEvent {
    let quote = crate::dataplane::tunnel::encode_header(remote_id, counter, false).to_vec();
    ControlEvent::TooBig {
        dst: sim.nodes[1].addr,
        mtu,
        quote,
        local: false,
    }
}

/// The send counter of node `i`'s tunnel to node `j`.
fn next_counter(sim: &Sim, i: usize, j: usize) -> u64 {
    sim.nodes[i]
        .shared
        .table
        .with_overlay(&sim.nodes[j].overlay, |t| t.next_counter())
        .unwrap()
}

#[test]
fn packet_too_big_starts_probing_if_it_quotes_our_packet() {
    let mut sim = Sim::pair();
    for _ in 0..20 {
        sim.send(0, 1, b"hello");
        sim.advance(Duration::from_secs(1));
    }
    assert_eq!(path_limit(&sim, 0, 1), None);
    // the path shrinks to 1308 bytes (IPv4: 1280 of UDP payload)
    sim.drop = Some(Box::new(
        |from, wire, _| matches!(wire, Wire::Data(d) if from == 0 && d.len() > 1280),
    ));
    let (_, remote) = sim.route(0, 1).unwrap();
    let sent = next_counter(&sim, 0, 1);
    let now = sim.now;
    // forged ones: the wrong tunnel ID, a counter we didn't send yet, or
    // one from long ago
    for event in [
        too_big_event(&sim, TunnelId::from_raw(remote.raw() ^ 1), sent - 1, 1308),
        too_big_event(&sim, remote, 1 << 40, 1308),
        too_big_event(&sim, remote, 0, 1308),
    ] {
        sim.nodes[0].control.handle_event(event, now);
    }
    sim.advance(Duration::from_secs(1));
    assert_eq!(path_limit(&sim, 0, 1), None);
    // ours changes nothing itself, but the round it starts finds the
    // limit: 1308 - 28 - 32
    let event = too_big_event(&sim, remote, sent - 1, 1308);
    let now = sim.now;
    sim.nodes[0].control.handle_event(event, now);
    assert_eq!(path_limit(&sim, 0, 1), None);
    sim.advance(Duration::from_secs(1));
    assert_eq!(path_limit(&sim, 0, 1), Some(1308 - 28 - 32));
}

#[test]
fn a_false_packet_too_big_changes_nothing() {
    let mut sim = Sim::pair();
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_secs(10));
    // someone who saw our packets says the path takes 600 bytes: it
    // doesn't, as the round it starts shows, again and again
    for _ in 0..20 {
        sim.send(0, 1, b"hello");
        too_big_at(&mut sim, 0, 1, 600);
        sim.advance(Duration::from_millis(500));
        assert_eq!(path_limit(&sim, 0, 1), None);
    }
}

#[test]
fn local_too_big_needs_no_quote() {
    let mut sim = Sim::pair();
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_secs(10));
    let now = sim.now;
    // our own interface takes less (an IPv4 error has no port)
    let dst = SocketAddr::new(sim.nodes[1].addr.ip(), 0);
    sim.nodes[0].control.handle_event(
        ControlEvent::TooBig {
            dst,
            mtu: 1400,
            quote: vec![],
            local: true,
        },
        now,
    );
    assert_eq!(path_limit(&sim, 0, 1), Some(1400 - 28 - 32));
}

/// Node `i` learns from the network that the path of its tunnel to node
/// `j` takes IP packets of at most `mtu` bytes.
fn too_big_at(sim: &mut Sim, i: usize, j: usize, mtu: usize) {
    let (_, remote) = sim.route(i, j).unwrap();
    let counter = next_counter(sim, i, j).saturating_sub(1);
    let quote = crate::dataplane::tunnel::encode_header(remote, counter, false).to_vec();
    let event = ControlEvent::TooBig {
        dst: sim.nodes[j].addr,
        mtu,
        quote,
        local: false,
    };
    let now = sim.now;
    sim.nodes[i].control.handle_event(event, now);
}

/// R's tunnel to B takes IP packets of 1400 bytes: over IPv4, payloads of
/// 1400 - 28 - 32, i.e. inner datagrams of that minus 19 through R, which
/// leaves A that minus 32 for its relayed tunnel to B.
const RELAYED_LIMIT: usize = 1400 - 28 - 32 - 19 - 32;

#[test]
fn relays_answer_datagrams_too_big_for_the_second_leg() {
    let mut sim = relay_net(|_, _| {});
    sim.advance(Duration::from_secs(1));
    // R's path to B (and to A, the drop can't tell) takes 1400-byte IPv4
    // packets, 1372 bytes of UDP payload (data packets are padded to 16
    // bytes, so it lets 1376 through)
    sim.drop = Some(Box::new(
        |from, wire, _| matches!(wire, Wire::Data(d) if from == 0 && d.len() > 1376),
    ));
    // R learns that before A uses it: there's nobody to tell yet
    too_big_at(&mut sim, 0, 2, 1400);
    sim.advance(Duration::from_secs(1));
    assert_eq!(path_limit(&sim, 0, 2), Some(1400 - 28 - 32));
    sim.handshake_via(1, 2, 0);
    sim.advance(Duration::from_secs(1));
    // A's first Probes were too big for R's tunnel to B: R forwarded them,
    // and told A
    assert!(sim.nodes[0].rx.relay_too_big >= 1);
    assert_eq!(path_limit(&sim, 1, 2), Some(RELAYED_LIMIT));
    // large packets get Packet Too Big, others go through
    sim.send(1, 2, &[7; 1300]);
    sim.send(1, 2, &[8; 1000]);
    sim.advance(Duration::from_millis(100));
    assert_eq!(sim.nodes[1].back.len(), 1);
    let ptb = &sim.nodes[1].back[0];
    assert_eq!(
        u32::from_be_bytes(ptb[44..48].try_into().unwrap()) as usize,
        RELAYED_LIMIT
    );
    assert_eq!(sim.payloads(2), [vec![8; 1000]]);
}

#[test]
fn relays_tell_their_senders_right_away_when_the_second_leg_shrinks() {
    let mut sim = relay_net(|_, _| {});
    sim.advance(Duration::from_secs(1));
    sim.handshake_via(1, 2, 0);
    sim.send(1, 2, b"hello");
    sim.advance(Duration::from_secs(1));
    assert_eq!(path_limit(&sim, 1, 2), None);
    // R's path to B shrinks (and to A, the drop can't tell)
    sim.drop = Some(Box::new(
        |from, wire, _| matches!(wire, Wire::Data(d) if from == 0 && d.len() > 1376),
    ));
    too_big_at(&mut sim, 0, 2, 1400);
    sim.advance(Duration::from_millis(500));
    // without a datagram that was too big
    assert_eq!(sim.nodes[0].rx.relay_too_big, 0);
    assert_eq!(path_limit(&sim, 1, 2), Some(RELAYED_LIMIT));
}

#[test]
fn relay_too_big_only_counts_from_the_tunnels_relay() {
    let mut sim = relay_net(|_, _| {});
    sim.advance(Duration::from_secs(1));
    sim.handshake_via(1, 2, 0);
    sim.send(1, 2, b"hello");
    sim.advance(Duration::from_secs(1));
    let (r, b) = (sim.nodes[0].overlay, sim.nodes[2].overlay);
    let message = |overlay| Message::RelayTooBig { overlay, size: 600 }.encode()[1..].to_vec();
    let now = sim.now;
    // B isn't the relay of A's tunnel to B, and R doesn't relay A's
    // tunnel to R
    let (to_b, _) = sim.route(1, 2).unwrap();
    let (to_r, _) = sim.route(1, 0).unwrap();
    for (tunnel, overlay) in [(to_b, b), (to_r, r)] {
        let event = ControlEvent::Message {
            tunnel: tunnel.raw(),
            message: message(overlay),
        };
        sim.nodes[1].control.handle_event(event, now);
    }
    assert_eq!(path_limit(&sim, 1, 2), None);
    assert_eq!(path_limit(&sim, 1, 0), None);
    // from R about B, it does
    let event = ControlEvent::Message {
        tunnel: to_r.raw(),
        message: message(b),
    };
    sim.nodes[1].control.handle_event(event, now);
    assert_eq!(path_limit(&sim, 1, 2), Some(600 - 32));
}

#[test]
fn handshakes_shrink_their_fragments_on_small_ipv4_paths() {
    let mut sim = Sim::pair();
    // an IPv4 path that takes no more than 1100 bytes of UDP payload
    sim.drop = Some(Box::new(|_, wire, _| match wire {
        Wire::Handshake(d) | Wire::Data(d) => d.len() > 1100,
    }));
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_secs(10));
    assert_eq!(sim.payloads(1), [b"hello".to_vec()]);
    // with 1000 bytes per fragment, the first step
    assert_eq!(sim.tunnels(0, 1), 1);
    assert_eq!(
        sim.nodes[0].control.peers[&sim.nodes[1].overlay].handshake_fragment, None,
        "reset once the tunnel is up"
    );
    // path MTU discovery found the path, which the rekey uses
    let limit = path_limit(&sim, 0, 1).expect("a limit");
    assert!(limit <= 1100 - 32, "{limit}");
}

#[test]
fn handshakes_over_ipv6_keep_their_fragments() {
    // IPv6 guarantees 1280 bytes: no smaller fragments, however long the
    // handshake goes unanswered
    let mut sim = Sim::pair_with(|s| {
        s.addr = if s.addr.ends_with("1:4242") {
            "[2001:db8::1]:4242"
        } else {
            "[2001:db8::2]:4242"
        };
        let peer = if s.addr == "[2001:db8::1]:4242" {
            "[2001:db8::2]:4242"
        } else {
            "[2001:db8::1]:4242"
        };
        s.hosts[0].1 = vec![peer];
    });
    let sizes = Arc::new(Mutex::new(HashSet::new()));
    let seen = sizes.clone();
    sim.drop = Some(Box::new(move |_, wire, _| {
        if let Wire::Handshake(d) = wire {
            seen.lock().unwrap().insert(d.len());
        }
        true
    }));
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_secs(20));
    assert_eq!(sim.tunnels(0, 1), 0);
    assert!(sizes.lock().unwrap().contains(&1232));
    assert!(!sizes.lock().unwrap().iter().any(|&l| l == 1000 + 32));
}

#[test]
fn path_mtu_discovery_stops_with_the_last_tunnel() {
    let mut sim = Sim::pair();
    sim.send(0, 1, b"hello");
    // before the first round of Probes
    sim.advance(Duration::from_millis(100));
    assert_eq!(sim.tunnels(0, 1), 1);
    // B goes silent: A's rounds go unanswered (each with a deadline), its
    // tunnel dies, and A keeps trying new handshakes,
    // so A keeps the peer (and must not keep a round of Probes due, which
    // without a tunnel would never end: time would stand still)
    sim.drop = Some(Box::new(|from, _, _| from == 1));
    // a handshake already under way when the tunnel dies keeps the peer
    let (b, b_addr, now) = (sim.nodes[1].overlay, sim.nodes[1].addr, sim.now);
    sim.nodes[0]
        .control
        .start_handshake(b, vec![Endpoint::from(b_addr)], now);
    for i in 0..20u8 {
        sim.send(0, 1, &[i]);
        sim.advance(Duration::from_secs(1));
    }
    assert_eq!(sim.tunnels(0, 1), 0);
    assert!(sim.nodes[0].control.next_deadline() > sim.now);
    // and it starts over once B is back
    sim.drop = None;
    sim.advance(Duration::from_secs(40));
    sim.send(0, 1, b"back");
    sim.advance(Duration::from_secs(5));
    assert_eq!(sim.tunnels(0, 1), 1);
}

#[test]
fn status_shows_the_node_and_its_peers() {
    let relay: Ipv6Addr = "fd00::9".parse().unwrap();
    let mut sim = Sim::pair_with(|s| s.relay.relays = vec![relay]);
    let status = sim.nodes[0].control.status(sim.now);
    assert_eq!(status.node.addresses, ["fd00::1/64"]);
    assert_eq!(status.node.groups, ["test"]);
    assert_eq!(status.node.certificate_id.len(), 64);
    // our relay, though there's no tunnel to it
    let peers: Vec<&str> = status.peers.iter().map(|p| p.address.as_str()).collect();
    assert_eq!(peers, ["fd00::9"]);
    assert!(status.peers[0].relay);
    assert_ne!(status.peers[0].state, PeerState::Up);

    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_secs(1));
    sim.send(1, 0, b"reply");
    sim.advance(Duration::from_secs(3));
    let status = sim.nodes[0].control.status(sim.now);
    assert_eq!(status.uptime, 4);
    let b = status
        .peers
        .iter()
        .find(|p| p.address == "fd00::2")
        .unwrap();
    assert_eq!(b.state, PeerState::Up);
    assert_eq!(b.addresses, ["fd00::2/64"]);
    assert_eq!(b.path.as_deref(), Some("10.0.0.2:4242"));
    assert_eq!(b.known_addresses, ["10.0.0.2:4242"]);
    assert_eq!(b.suite.as_deref(), Some("mlkem768-x25519"));
    assert_eq!(b.psk, Some(false));
    assert_eq!(b.initiator, Some(true));
    assert_eq!(b.tunnels, 1);
    assert!(!b.relay && !b.lighthouse);
    // the handshake ended after a round trip, the reply came at 1.01 s
    // (in 100 ms ticks): whole seconds, rounded down
    assert_eq!(b.up_for, Some(3));
    assert_eq!(b.handshake_ago, Some(3));
    assert_eq!(b.received_ago, Some(3));
    assert!(b.name.is_some() && b.certificate_id.is_some());
    // B's view: it answered the handshake
    let status = sim.nodes[1].control.status(sim.now);
    let a = status
        .peers
        .iter()
        .find(|p| p.address == "fd00::1")
        .unwrap();
    assert_eq!(a.initiator, Some(false));
}

/// Node `i`'s counts for its tunnels to node `j`, from its status.
fn traffic(sim: &Sim, i: usize, j: usize) -> crate::controlplane::status::Traffic {
    let peer = sim.nodes[j].overlay.to_canonical().to_string();
    let status = sim.nodes[i].control.status(sim.now);
    status
        .peers
        .iter()
        .find(|p| p.address == peer)
        .and_then(|p| p.traffic)
        .expect("a tunnel")
}

#[test]
fn both_sides_count_the_same_traffic() {
    let mut sim = Sim::pair();
    sim.send(0, 1, &[1; 1000]);
    sim.advance(Duration::from_secs(1));
    for _ in 0..10 {
        sim.send(1, 0, &[2; 100]);
    }
    sim.advance(Duration::from_secs(1));
    let (a, b) = (traffic(&sim, 0, 1), traffic(&sim, 1, 0));
    assert_eq!(
        (a.sent_packets, a.sent_bytes),
        (b.received_packets, b.received_bytes)
    );
    assert_eq!(
        (b.sent_packets, b.sent_bytes),
        (a.received_packets, a.received_bytes)
    );
    assert!(a.sent_packets >= 1 && a.sent_bytes > 1000, "{a:?}");
    assert!(b.sent_packets >= 10 && b.sent_bytes > 10 * 100, "{b:?}");
    // the node's total is the one peer's
    let total = sim.nodes[0].control.status(sim.now).traffic;
    assert_eq!(total, a);
}

#[test]
fn traffic_counts_survive_rekeys() {
    let mut sim = Sim::pair_with(short_lifetime);
    steady_traffic(
        &mut sim,
        Duration::from_secs(30),
        Duration::from_millis(250),
        true,
    );
    let before = traffic(&sim, 0, 1);
    let tunnels = steady_traffic(
        &mut sim,
        Duration::from_secs(120),
        Duration::from_millis(250),
        true,
    );
    assert!(tunnels >= 2, "no rekey");
    let (a, b) = (traffic(&sim, 0, 1), traffic(&sim, 1, 0));
    // 480 more packets each way, at least
    assert!(
        a.sent_packets >= before.sent_packets + 480,
        "{before:?} {a:?}"
    );
    assert!(
        a.received_packets >= before.received_packets + 480,
        "{before:?} {a:?}"
    );
    // what A sent arrived, through all the tunnels, except the Closes of
    // expired tunnels, which cross B's own expiry of them
    let late = sim.nodes[1].rx.unknown_tunnel + sim.nodes[1].rx.closed;
    assert!(
        b.received_packets <= a.sent_packets && a.sent_packets - b.received_packets <= late,
        "{a:?} {b:?} {late}"
    );
    // the node's total still has what the removed tunnels carried
    let total = sim.nodes[0].control.status(sim.now).traffic;
    assert_eq!(total, a);
}

#[test]
fn handshakes_are_counted() {
    let mut sim = Sim::pair();
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_secs(1));
    let a = sim.nodes[0].control.status(sim.now).counters.handshakes;
    let b = sim.nodes[1].control.status(sim.now).counters.handshakes;
    assert_eq!((a.started, a.established), (1, 1));
    assert_eq!((b.started, b.established), (0, 1));
    assert!(a.failed.is_empty() && b.refused.is_empty());

    // B is gone: the tunnel goes dead, and the next handshake goes
    // unanswered
    sim.off.push(1);
    for _ in 0..60 {
        sim.send(0, 1, b"anyone?");
        sim.advance(Duration::from_secs(1));
    }
    let a = sim.nodes[0].control.status(sim.now).counters.handshakes;
    assert!(a.started >= 2, "{a:?}");
    assert!(a.failed.get("no answer").is_some_and(|&n| n >= 1), "{a:?}");

    // B doesn't trust A's CA anymore: A's handshakes are rejected
    let mut sim = Sim::pair_with(|s| s.issuer = 1);
    sim.reload(1, false, |s| s.trusted = vec![(0, None)]);
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_secs(1));
    let a = sim.nodes[0].control.status(sim.now).counters.handshakes;
    let b = sim.nodes[1].control.status(sim.now).counters.handshakes;
    assert_eq!(
        a.failed.get("rejected: certificate rejected"),
        Some(&1),
        "{a:?}"
    );
    assert_eq!(b.refused.keys().count(), 1, "{b:?}");
    assert!(
        b.refused.keys().all(|k| k.starts_with("Certificate(")),
        "{b:?}"
    );
}

#[test]
fn firewall_rules_count_what_they_let_through() {
    let rule = |port: u16| Rule {
        protocol: Protocol::Tcp,
        port: Some(port.into()),
        peers: Peers::All,
        local: None,
    };
    let mut sim = Sim::pair();
    // B: SSH in, and outbound only to 9999, so that SSH's replies need
    // conntrack
    sim.reload(1, false, |s| {
        s.rules = Rules {
            inbound: vec![rule(22)],
            outbound: vec![rule(9999)],
            ..Rules::default()
        }
    });
    let ssh = |sim: &mut Sim| {
        sim.send_tcp(0, 1, (40000, 22), b"hello");
        sim.advance(Duration::from_secs(1));
        sim.send_tcp(1, 0, (22, 40000), b"reply");
        sim.advance(Duration::from_secs(1));
    };
    ssh(&mut sim);
    sim.send_tcp(0, 1, (40000, 23), b"nope");
    sim.advance(Duration::from_secs(1));
    // and out to a port the outbound rules don't allow
    sim.send_tcp(1, 0, (40001, 80), b"nope");
    sim.advance(Duration::from_secs(1));
    let status = sim.nodes[1].control.status(sim.now);
    let f = &status.firewall;
    assert_eq!(f.inbound[0].rule, "tcp port 22");
    // IPv6 and TCP headers, and the payload
    let len = 40 + 20 + 5;
    assert_eq!(
        f.inbound[0].counts,
        RuleCounts {
            packets: 1,
            bytes: len,
            reply_packets: 1,
            reply_bytes: len,
        }
    );
    assert_eq!(f.outbound[0].counts, RuleCounts::default());
    assert!(!f.open_outbound);
    // (the simulation keeps the receive counters itself)
    assert_eq!(sim.nodes[1].rx.firewall, 1);
    // and per peer
    let a = status.peers.iter().find_map(|p| p.traffic).unwrap();
    assert_eq!(
        (a.firewall_dropped_received, a.firewall_dropped_sent),
        (1, 1)
    );
    // the SSH connection in B's conntrack, with its rule
    let a_addr: Ipv6Addr = status.peers[0].address.parse().unwrap();
    let tracked = sim.nodes[1].control.conntrack_status(a_addr, sim.now);
    assert_eq!(tracked.peer, a_addr.to_string());
    let [ssh_conn] = &tracked.connections[..] else {
        panic!("{tracked:?}");
    };
    assert_eq!(
        (
            ssh_conn.protocol.as_str(),
            ssh_conn.opened_by.as_str(),
            ssh_conn.state.as_str(),
            ssh_conn.rule.as_str()
        ),
        ("tcp", "peer", "established", "tcp port 22")
    );
    assert!(ssh_conn.local.ends_with("]:22"), "{ssh_conn:?}");
    assert!(ssh_conn.remote.ends_with("]:40000"), "{ssh_conn:?}");
    assert!(ssh_conn.expires_in > 500, "{ssh_conn:?}");
    // A: out without rules, in through its rule for everything
    let f = sim.nodes[0].control.status(sim.now).firewall;
    assert!(f.open_outbound);
    assert_eq!(f.implicit_outbound.packets, 2);
    assert_eq!(f.inbound[0].counts.packets, 1);

    // a reload starts over; a reply before the connection's next packet
    // counts as one to a connection from before it
    sim.reload(1, false, |_| {});
    sim.send_tcp(1, 0, (22, 40000), b"reply");
    sim.advance(Duration::from_secs(1));
    let f = sim.nodes[1].control.status(sim.now).firewall;
    assert_eq!(f.since, 1);
    assert_eq!(f.inbound[0].counts, RuleCounts::default());
    assert_eq!(f.earlier_inbound.reply_packets, 1);
    ssh(&mut sim);
    let f = sim.nodes[1].control.status(sim.now).firewall;
    assert_eq!(
        (
            f.inbound[0].counts.packets,
            f.inbound[0].counts.reply_packets
        ),
        (1, 1)
    );
}

#[test]
fn hostmap_and_relay_status() {
    let mut sim = lighthouse_net(|_, _| {});
    sim.advance(Duration::from_secs(1));
    let map = sim.nodes[0].control.hostmap(sim.now);
    assert!(map.lighthouse);
    let nodes: Vec<&str> = map.nodes.iter().map(|n| n.address.as_str()).collect();
    assert_eq!(nodes, ["fd00::2", "fd00::3"]);
    // what A reported, and where it came from (A's NAT)
    assert!(
        map.nodes[0]
            .addresses
            .contains(&"198.51.100.2:30002".to_string()),
        "{map:?}"
    );
    assert!(map.nodes[0].name.is_some());
    assert!(map.nodes[0].expires_in > 0);
    // A's view: the lighthouse acknowledged its Report, and saw it come
    // from A's NAT
    let a = sim.nodes[1].control.status(sim.now);
    let lighthouse = a.peers.iter().find(|p| p.lighthouse).unwrap();
    assert!(lighthouse.report_acknowledged.is_some(), "{lighthouse:?}");
    assert_eq!(lighthouse.seen_as.as_deref(), Some("198.51.100.2:30002"));
    assert!(a.node.report_interval.is_some());
    // a node without the role
    assert!(!sim.nodes[1].control.hostmap(sim.now).lighthouse);
    assert!(!sim.nodes[1].control.relay_status(sim.now).relay);

    let mut sim = relay_net(|_, _| {});
    sim.advance(Duration::from_secs(1));
    sim.handshake_via(1, 2, 0);
    sim.advance(Duration::from_secs(1));
    sim.send(1, 2, b"through R");
    sim.advance(Duration::from_secs(1));
    let relay = sim.nodes[0].control.relay_status(sim.now);
    assert!(relay.relay);
    let registered: Vec<&str> = relay
        .registered
        .iter()
        .map(|r| r.address.as_str())
        .collect();
    assert_eq!(registered, ["fd00::2"]);
    assert_eq!(relay.connections.len(), 1);
    assert_eq!(
        (
            relay.connections[0].from.as_str(),
            relay.connections[0].to.as_str()
        ),
        ("fd00::1", "fd00::2")
    );
    assert!(relay.connections[0].idle <= 1);
}

// --- WebSocket paths ---------------------------------------------------------

/// `lighthouse_net`, with the lighthouse L accepting WebSocket connections
/// (and relaying), and A (node 1) behind a firewall that blocks UDP, which
/// knows L's URL and uses L as its relay.
fn websocket_net(f: impl Fn(usize, &mut NodeSpec)) -> Sim {
    let mut sim = lighthouse_net(|i, spec| {
        match i {
            0 => {
                spec.websocket_listen = true;
                spec.relay.am_relay = true;
            }
            1 => {
                spec.hosts = vec![("fd00::1", vec!["10.0.0.1:4242", "wss://10.0.0.1/weft"])];
                spec.relay.relays = vec!["fd00::1".parse().unwrap()];
            }
            _ => {}
        }
        f(i, spec);
    });
    sim.udp_off.push(1);
    sim
}

#[test]
fn websocket_once_udp_gets_no_answer() {
    let mut sim = websocket_net(|_, _| {});
    sim.advance(Duration::from_secs(4));
    assert_eq!(sim.tunnels(1, 0), 0);
    assert_eq!(sim.streams_of(1), 0, "UDP first");
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.tunnels(1, 0), 1);
    assert_eq!(sim.streams_of(1), 1);
    let Some(Endpoint::Stream(id)) = path(&sim, 1, 0) else {
        panic!("not through WebSocket: {:?}", path(&sim, 1, 0));
    };
    assert_eq!(sim.streams[0].client, (1, id));
    // the lighthouse keeps the connection, sees no address, and relays
    let Some(Endpoint::Stream(server_id)) = path(&sim, 0, 1) else {
        panic!("the lighthouse's side isn't the connection");
    };
    assert!(sim.kept.contains(&(0, server_id)));
    let ack = &sim.nodes[1].control.report_acks[&sim.nodes[0].overlay];
    assert_eq!(ack.addr, None);
    assert!(
        sim.nodes[0]
            .control
            .registrations
            .contains_key(&sim.nodes[1].overlay)
    );
    // B reaches A through the lighthouse, which relays over the connection
    sim.send(2, 1, b"through WebSocket");
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.payloads(1), [b"through WebSocket".to_vec()]);
    assert!(path(&sim, 2, 1).is_some_and(|e| e.is_relayed()));
    sim.send(1, 2, b"and back");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(2), [b"and back".to_vec()]);
    // the connection keeps its path MTU: nothing to probe
    sim.advance(Duration::from_secs(60));
    assert!(matches!(path(&sim, 1, 0), Some(Endpoint::Stream(_))));
    assert!(
        sim.nodes[1].control.peers[&sim.nodes[0].overlay]
            .pmtu
            .paths
            .iter()
            .all(|p| p.mtu.deadline().is_none())
    );
}

#[test]
fn websocket_always() {
    let mut sim = websocket_net(|i, spec| {
        if i == 1 {
            spec.websocket.always = true;
        }
    });
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.tunnels(1, 0), 1);
    assert!(matches!(path(&sim, 1, 0), Some(Endpoint::Stream(_))));
}

#[test]
fn websocket_tunnels_move_to_udp() {
    let mut sim = websocket_net(|_, _| {});
    sim.advance(Duration::from_secs(6));
    assert!(matches!(path(&sim, 1, 0), Some(Endpoint::Stream(_))));
    // the firewall opens: the next probing round finds UDP
    sim.udp_off.clear();
    sim.advance(Duration::from_secs(40));
    assert!(
        matches!(path(&sim, 1, 0), Some(Endpoint::Udp(_))),
        "{:?}",
        path(&sim, 1, 0)
    );
    assert!(matches!(path(&sim, 0, 1), Some(Endpoint::Udp(_))));
    assert_eq!(sim.tunnels(1, 0), 1);
    // the lighthouse kept the accepted connection while the tunnel used
    // it, and closes it once nothing does
    assert!(sim.kept.iter().any(|&(i, _)| i == 0));
    sim.advance(Duration::from_secs(10));
    assert!(sim.streams.is_empty());
    assert!(sim.nodes[0].control.kept_streams.is_empty());
    assert_eq!(sim.tunnels(1, 0), 1);
}

#[test]
fn unused_websockets_close_once_the_queue_takes_it() {
    let mut sim = websocket_net(|_, _| {});
    sim.advance(Duration::from_secs(6));
    assert!(matches!(path(&sim, 1, 0), Some(Endpoint::Stream(_))));
    // every node's command queue is full (the client's too, or it would
    // close the connection from its end)
    for node in &sim.nodes {
        node.io.0.lock().unwrap().commands_full = true;
    }
    sim.udp_off.clear();
    sim.advance(Duration::from_secs(40));
    assert!(matches!(path(&sim, 1, 0), Some(Endpoint::Udp(_))));
    // the lighthouse couldn't close its kept connection: it still
    // remembers it, instead of leaving it open for good
    assert!(!sim.streams.is_empty());
    assert!(!sim.nodes[0].control.kept_streams.is_empty());
    for node in &sim.nodes {
        node.io.0.lock().unwrap().commands_full = false;
    }
    sim.advance(Duration::from_secs(2));
    assert!(sim.streams.is_empty());
    assert!(sim.nodes[0].control.kept_streams.is_empty());
}

#[test]
fn closed_websockets_reconnect() {
    let mut sim = websocket_net(|_, _| {});
    sim.advance(Duration::from_secs(6));
    let Some(Endpoint::Stream(id)) = path(&sim, 1, 0) else {
        panic!("not through WebSocket");
    };
    // e.g. the proxy closed it
    sim.close_stream(1, id);
    sim.advance(Duration::from_millis(100));
    assert_eq!(sim.tunnels(1, 0), 0);
    assert_eq!(sim.tunnels(0, 1), 0);
    // a new handshake, over UDP first, then a new connection
    sim.advance(Duration::from_secs(6));
    assert_eq!(sim.tunnels(1, 0), 1);
    let Some(Endpoint::Stream(new)) = path(&sim, 1, 0) else {
        panic!("not through WebSocket");
    };
    assert_ne!(new, id);
    assert_eq!(sim.streams_of(1), 1);
}

#[test]
fn websocket_never_without_url() {
    // A has no URL: only UDP, which stays blocked
    let mut sim = websocket_net(|i, spec| {
        if i == 1 {
            spec.hosts = vec![("fd00::1", vec!["10.0.0.1:4242"])];
        }
    });
    sim.advance(Duration::from_secs(10));
    assert_eq!(sim.tunnels(1, 0), 0);
    assert!(sim.streams.is_empty());
}

#[test]
fn unreachable_websocket_falls_back_to_nothing() {
    // the lighthouse accepts no connections: the handshake fails as before
    let mut sim = websocket_net(|i, spec| {
        if i == 0 {
            spec.websocket_listen = false;
        }
    });
    sim.advance(Duration::from_secs(40));
    assert_eq!(sim.tunnels(1, 0), 0);
    assert!(sim.nodes[1].control.streams.is_empty());
}

#[test]
fn failed_websockets_are_tried_once_per_handshake() {
    let mut sim = websocket_net(|i, spec| {
        if i == 0 {
            spec.websocket_listen = false;
        }
    });
    sim.advance(Duration::from_secs(20));
    assert_eq!(sim.connects[&1], 1);
}

#[test]
fn websocket_host_names_are_resolved_first() {
    let mut sim = websocket_net(|i, spec| {
        if i == 1 {
            spec.hosts = vec![(
                "fd00::1",
                vec!["10.0.0.1:4242", "wss://lh.example.org/weft"],
            )];
        }
    });
    sim.advance(Duration::from_secs(8));
    // looked up, but no answer yet: no connection, and time goes on
    assert!(sim.streams.is_empty());
    let lookups = sim.nodes[1].lookups.lock().unwrap().clone();
    let (id, name, port) = lookups.last().unwrap().clone();
    assert_eq!((name.as_str(), port), ("lh.example.org", 443));
    let now = sim.now;
    sim.nodes[1].control.handle_resolved(
        Resolved {
            id,
            result: Ok(vec![addr("10.0.0.1:443")]),
        },
        now,
    );
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.tunnels(1, 0), 1);
    assert!(matches!(path(&sim, 1, 0), Some(Endpoint::Stream(_))));
}

// --- reverse connects --------------------------------------------------------

#[test]
fn reverse_connect_through_the_relay() {
    let mut sim = websocket_net(|_, _| {});
    sim.advance(Duration::from_secs(6));
    assert!(matches!(path(&sim, 1, 0), Some(Endpoint::Stream(_))));
    assert!(sim.nodes[1].control.reverse_connects());
    assert!(!sim.nodes[2].control.reverse_connects());
    // A can't send UDP: it asks B, through the lighthouse, to connect
    sim.send(1, 2, b"from behind the firewall");
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.payloads(2), [b"from behind the firewall".to_vec()]);
    assert!(path(&sim, 1, 2).is_some_and(|e| e.is_relayed()));
    // B started the handshake, A answered through its relay
    let initiator = |i: usize, j: usize| {
        sim.nodes[i].control.peers[&sim.nodes[j].overlay]
            .tunnels
            .iter()
            .any(|t| t.initiator)
    };
    assert!(initiator(2, 1) && !initiator(1, 2));
    assert!(sim.nodes[1].control.lookups.is_empty());
    sim.send(2, 1, b"reply");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(1), [b"reply".to_vec()]);
}

#[test]
fn reverse_connects_give_up() {
    let mut sim = websocket_net(|_, _| {});
    sim.advance(Duration::from_secs(6));
    // B is gone, but the lighthouse still knows it
    sim.off.push(2);
    sim.send(1, 2, b"anyone there?");
    sim.advance(Duration::from_secs(5));
    assert!(sim.nodes[1].control.lookups[&sim.nodes[2].overlay].waiting);
    sim.advance(Duration::from_secs(6));
    assert!(sim.nodes[1].control.lookups.is_empty());
    assert!(
        sim.nodes[1]
            .control
            .unreachable
            .contains(&sim.nodes[2].overlay)
    );
}

#[test]
fn reverse_connects_are_limited() {
    let mut sim = websocket_net(|_, _| {});
    sim.advance(Duration::from_secs(6));
    let (a, b) = (sim.nodes[1].overlay, &mut sim.nodes[2]);
    let now = sim.now;
    let punch = |overlay| Message::Punch {
        overlay,
        addrs: vec![],
        relays: vec!["fd00::1".parse().unwrap()],
        connect: true,
    };
    // once per requester in a while
    b.control
        .reverse_connect(a, vec!["fd00::1".parse().unwrap()], now);
    let started = b.control.handshake_counters.started;
    b.control
        .reverse_connect(a, vec!["fd00::1".parse().unwrap()], now);
    assert_eq!(b.control.handshake_counters.started, started);
    // and for a few requesters at once
    for n in 0..2 * MAX_REVERSE_CONNECTS as u16 {
        let requester = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 1, n);
        if let Message::Punch { relays, .. } = punch(requester) {
            b.control.reverse_connect(requester, relays, now);
        }
    }
    assert_eq!(b.control.reverse_connects.len(), MAX_REVERSE_CONNECTS);
}

#[test]
fn no_reverse_connects_over_udp() {
    // with UDP, a node connects itself, and the Query has no `connect`
    let mut sim = websocket_net(|_, _| {});
    sim.udp_off.clear();
    sim.advance(Duration::from_secs(2));
    assert!(matches!(path(&sim, 1, 0), Some(Endpoint::Udp(_))));
    assert!(!sim.nodes[1].control.reverse_connects());
    sim.send(1, 2, b"direct");
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.payloads(2), [b"direct".to_vec()]);
    assert!(sim.nodes[2].control.reverse_connects.is_empty());
}

/// Anyone can open a WebSocket connection and deliver a (recorded, fresh)
/// packet over it, moving the tunnel there. Closing that connection must
/// not remove the tunnel; the peer's next packet moves it back.
#[test]
fn closing_a_strangers_connection_keeps_the_tunnel() {
    let mut sim = Sim::pair();
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.tunnels(1, 0), 1);
    let overlay = sim.nodes[0].overlay;
    let stranger = Endpoint::Stream(StreamId(77));
    sim.nodes[1]
        .shared
        .table
        .with_overlay(&overlay, |t| t.set_endpoint(stranger));
    let now = sim.now;
    let closed = ControlEvent::StreamClosed { id: StreamId(77) };
    sim.nodes[1].control.handle_event(closed, now);
    assert_eq!(sim.tunnels(1, 0), 1);
    // the peer's next packet moves it back
    sim.send(0, 1, b"again");
    sim.advance(Duration::from_secs(1));
    assert_ne!(
        sim.nodes[1]
            .shared
            .table
            .with_overlay(&overlay, |t| t.endpoint()),
        Some(stranger)
    );
    sim.send(1, 0, b"reply");
    sim.advance(Duration::from_secs(1));
    assert!(sim.payloads(0).contains(&b"reply".to_vec()));
}

/// A lighthouse lets each requester cause only so many Punches, and each
/// target get only so many: else one node could make the whole network
/// send wherever it liked.
#[test]
fn punches_have_a_budget() {
    let mut sim = Sim::pair();
    let control = &mut sim.nodes[0].control;
    let now = sim.now;
    let (a, b, c) = (
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 9, 1),
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 9, 2),
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 9, 3),
    );
    for _ in 0..PUNCH_BURST {
        assert!(control.punch_budget(a, b, now));
    }
    // a is out of Punches, for any target; b gets more from others
    assert!(!control.punch_budget(a, c, now));
    assert!(!control.punch_budget(c, b, now));
    assert!(control.punch_budget(c, a, now));
    // refilled by the second, not all at once
    let later = now + Duration::from_millis(1500);
    for _ in 0..PUNCH_PER_SECOND {
        assert!(control.punch_budget(a, c, later));
    }
    assert!(!control.punch_budget(a, c, later));
    assert!(control.punch_budget(a, c, now + Duration::from_secs(2)));
    // full buckets are forgotten
    control.scan(now + Duration::from_secs(60));
    assert!(control.punches_from.is_empty() && control.punches_to.is_empty());
}

/// A lighthouse's Answer that names a node for an address only counts
/// while that node's certificate is unknown, and the handshake drops it if
/// the certificate lacks the address: else a lighthouse could make any
/// node stand in for a relay we name by such an address.
#[test]
fn answers_cant_alias_an_address_a_certificate_lacks() {
    let mut sim = Sim::pair();
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_secs(1));
    let node = sim.nodes[1].overlay;
    let lighthouse: Ipv6Addr = "fd00::99".parse().unwrap();
    let relay: Ipv6Addr = "fd00::77".parse().unwrap();
    let control = &mut sim.nodes[0].control;
    let now = sim.now;
    control.lookups.insert(
        relay,
        Lookup {
            deadline: now + Duration::from_secs(10),
            next_query: now + Duration::from_secs(10),
            relayed: false,
            unknown_to: BTreeSet::new(),
            waiting: false,
        },
    );
    control.handle_answer(lighthouse, relay, node, vec![], vec![], now);
    assert_eq!(control.resolve(relay), relay);
    assert!(control.lookups.contains_key(&relay));
}

/// A lighthouse's word for which node has an address is for connecting
/// only: it makes no node our relay, and it goes when the node can't be
/// reached. Else a lighthouse that names a node nobody reaches for our
/// relay's address would keep us from that relay for good.
#[test]
fn an_answers_alias_is_no_role_and_goes_when_connecting_fails() {
    let mut sim = Sim::pair();
    let lighthouse: Ipv6Addr = "fd00::99".parse().unwrap();
    let relay: Ipv6Addr = "fd00::77".parse().unwrap();
    let nobody: Ipv6Addr = "fd00::66".parse().unwrap();
    let control = &mut sim.nodes[0].control;
    let now = sim.now;
    control.relay.relays = vec![relay];
    control.lookups.insert(
        relay,
        Lookup {
            deadline: now + Duration::from_secs(5),
            next_query: now + Duration::from_secs(5),
            relayed: false,
            unknown_to: BTreeSet::new(),
            waiting: false,
        },
    );
    control.handle_answer(lighthouse, relay, nobody, vec![], vec![], now);
    // where to connect
    assert_eq!(control.resolve(relay), nobody);
    assert!(control.lookups.contains_key(&nobody));
    // but not who our relay is
    assert!(control.is_relay(relay) && !control.is_relay(nobody));
    assert_eq!(control.our_relays(), [relay]);
    // nobody there: the next packet asks for the relay's address again
    control.lighthouse_timeouts(now + Duration::from_secs(5));
    assert!(control.lookups.is_empty());
    assert_eq!(control.resolve(relay), relay);
    assert!(control.aliases.is_empty() && control.unconfirmed.is_empty());
}

/// A reload checks existing tunnels as a handshake would: with a new
/// certificate that has one of the peer's addresses, the peer's tunnel
/// goes (each address belongs to one node).
#[test]
fn reload_closes_tunnels_to_peers_with_our_new_addresses() {
    let mut sim = Sim::pair();
    sim.send(0, 1, b"hello");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.tunnels(0, 1), 1);
    sim.reload(0, true, |s| s.addresses = vec!["fd00::1/64", "fd00::2/128"]);
    assert_eq!(sim.tunnels(0, 1), 0);
}
