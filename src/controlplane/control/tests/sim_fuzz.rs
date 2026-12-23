//! Stateful fuzzing of complete nodes: the simulation of the tests above
//! (control threads, tunnel tables, send and receive paths, on a simulated
//! link), driven by a sequence of operations from the fuzzer. Besides
//! application traffic and time passing, the fuzzer controls the network
//! (loss, duplication, delay, corruption, replay, injection, broken
//! links) and the nodes (rekeys, reloads, restarts, shutdowns).
//!
//! Checked:
//! - nothing panics (including debug assertions);
//! - every IP packet a node's TUN device gets was sent by an application on
//!   another node, from an address of that node's certificate (for packets
//!   the receive path can't have coalesced);
//! - liveness: once the network is healed, every pair of nodes that should
//!   be able to talk can, within a bounded time;
//! - whenever a control thread is idle, every peer with queued packets has
//!   a tunnel on its way (see `Control::orphaned_pending`): only a peer's
//!   first queued packet asks for one;
//! - no buffers are leaked.

use std::{cell::RefCell, collections::HashMap, rc::Rc};

use super::*;
use crate::dataplane::buffer::BufferPool;

/// The simulated time after which the fuzzer's input can't advance the
/// clock anymore (it's slow: tunnels are rekeyed all the time).
const MAX_TIME: Duration = Duration::from_secs(1800);

/// Reads the fuzzer's input as a sequence of numbers and byte strings;
/// zeros once it's used up.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn u8(&mut self) -> u8 {
        match self.0.split_first() {
            Some((&b, rest)) => {
                self.0 = rest;
                b
            }
            None => 0,
        }
    }

    fn u16(&mut self) -> u16 {
        u16::from_be_bytes([self.u8(), self.u8()])
    }

    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let len = (usize::from(self.u16())).min(max).min(self.0.len());
        let (b, rest) = self.0.split_at(len);
        self.0 = rest;
        b.to_vec()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Buffer pools are leaked by design (they live as long as the process);
/// the fuzzer reuses them across runs instead of leaking more every run.
static POOLS: Mutex<Vec<(&'static BufferPool, &'static BufferPool)>> = Mutex::new(Vec::new());

const POOL_BUFFERS: usize = 64;

pub(super) fn pools() -> (&'static BufferPool, &'static BufferPool) {
    POOLS.lock().unwrap().pop().unwrap_or_else(|| {
        (
            BufferPool::leaked(POOL_BUFFERS, RECV_BUF_SIZE),
            BufferPool::leaked(POOL_BUFFERS, OUTPUT_BUF_SIZE),
        )
    })
}

/// Tears a node down: drops everything that refers to its `Shared`, frees
/// it, and checks that all buffers came back to the pools.
#[allow(unsafe_code)]
fn destroy(node: Node) {
    let shared = node.shared;
    let pools = (shared.pending.pool(), shared.output_pool);
    drop(node);
    // SAFETY: `shared` was leaked from a `Box` in `make_node`, and the node
    // (control thread, receivers) was the only thing referring to it.
    drop(unsafe { Box::from_raw(shared as *const Shared as *mut Shared) });
    assert_eq!(pools.0.available(), POOL_BUFFERS, "receive buffers leaked");
    assert_eq!(pools.1.available(), POOL_BUFFERS, "output buffers leaked");
    POOLS.lock().unwrap().push(pools);
}

/// What the fuzzer sends between nodes, and what happens on the wire.
struct Net {
    /// Loss percentage and the generator deciding it.
    loss: u8,
    rng: u64,
    /// Copies of packets that were in flight, for replays.
    history: Vec<(usize, Endpoint, Vec<u8>, bool)>,
}

impl Net {
    fn lose(&mut self) -> bool {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        (self.rng % 100) < u64::from(self.loss)
    }
}

/// The simulation, torn down properly when dropped.
struct Harness {
    sim: Sim,
    net: Rc<RefCell<Net>>,
    /// Pairs of nodes that must be able to reach each other once the
    /// network is healed.
    pairs: Vec<(usize, usize)>,
    /// IP packets applications sent through TUN: packet -> senders.
    sent: HashMap<Vec<u8>, Vec<usize>>,
    /// How many of each node's delivered packets were checked.
    checked: Vec<usize>,
    /// Counter for unique payloads.
    marker: u32,
    /// Nodes that are shut down (and are restarted before the liveness
    /// check).
    down: Vec<bool>,
    /// The configuration each node started with, restored before the
    /// liveness check.
    original: Vec<NodeSpec>,
    modified: Vec<bool>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        for node in std::mem::take(&mut self.sim.nodes) {
            destroy(node);
        }
    }
}

fn is_coalescible(packet: &[u8]) -> bool {
    match packet.first().map(|b| b >> 4) {
        Some(4) => packet.get(9).is_some_and(|&p| p == 6 || p == 17),
        Some(6) => packet
            .get(6)
            .is_some_and(|&p| p == 6 || p == 17 || p == 0 || p == 43 || p == 44 || p == 60),
        _ => true,
    }
}

/// An ICMP error about a packet from `spec`'s node itself: the node's
/// own send path answers packets it can't send (too big, rejected) as if
/// from the destination.
fn is_local_answer(packet: &[u8], spec: &NodeSpec) -> bool {
    let (error, quoted) = match packet.first().map(|b| b >> 4) {
        Some(4) => {
            let hl = usize::from(packet[0] & 0x0f) * 4;
            let error = packet.get(9) == Some(&1)
                && packet.get(hl).is_some_and(|t| matches!(t, 3 | 11 | 12));
            (error, packet.get(hl + 8..))
        }
        Some(6) => {
            let error = packet.get(6) == Some(&58) && packet.get(40).is_some_and(|&t| t < 128);
            (error, packet.get(48..))
        }
        _ => (false, None),
    };
    error
        && quoted
            .and_then(source)
            .is_some_and(|src| spec.addresses().iter().any(|p| p.contains(src)))
}

fn source(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 => {
            let b: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
            Some(IpAddr::from(b))
        }
        6 => {
            let b: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
            Some(IpAddr::from(b))
        }
        _ => None,
    }
}

impl Harness {
    fn new(topology: u8, net: Rc<RefCell<Net>>) -> Harness {
        let (sim, pairs) = match topology % 4 {
            0 => (Sim::pair(), vec![(0, 1)]),
            1 => (
                Sim::pair_with(|s| {
                    s.timers = Timers::with_lifetime(Duration::from_secs(20));
                    s.timers.max_responders = 1;
                }),
                vec![(0, 1)],
            ),
            2 => (lighthouse_net(|_, _| {}), vec![(0, 1), (0, 2), (1, 2)]),
            _ => (
                relayed_lighthouse_net(|_, _| {}),
                vec![(0, 1), (0, 2), (1, 2), (0, 3), (1, 3), (2, 3)],
            ),
        };
        let n = sim.nodes.len();
        let sim_specs = sim.nodes.iter().map(|n| n.spec.clone()).collect();
        let mut harness = Harness {
            sim,
            net,
            pairs,
            sent: HashMap::new(),
            checked: vec![0; n],
            marker: 0,
            down: vec![false; n],
            original: sim_specs,
            modified: vec![false; n],
        };
        let net = harness.net.clone();
        harness.sim.drop = Some(Box::new(move |from, wire, elapsed| {
            let lost = net.borrow_mut().lose();
            if trace() {
                let (kind, b) = match wire {
                    Wire::Handshake(b) => ("handshake", b),
                    Wire::Data(b) => ("data", b),
                };
                eprintln!(
                    "{:>8.3}s   {from} sends {kind} {:02x?}.. ({} bytes){}",
                    elapsed.as_secs_f64(),
                    &b[..b.len().min(4)],
                    b.len(),
                    if lost { " LOST" } else { "" }
                );
            }
            lost
        }));
        harness
    }

    fn node(&self, b: u8) -> usize {
        usize::from(b) % self.sim.nodes.len()
    }

    /// Record what goes into the network, so that it can be replayed.
    fn snapshot(&mut self) {
        let mut net = self.net.borrow_mut();
        for (_, to, src, wire) in self.sim.in_flight.iter() {
            let (bytes, handshake) = match wire {
                Wire::Handshake(b) => (b, true),
                Wire::Data(b) => (b, false),
            };
            if net.history.len() >= 64 {
                net.history.remove(0);
            }
            net.history.push((*to, *src, bytes.clone(), handshake));
        }
    }

    fn send_app(&mut self, from: usize, to: usize, len: usize) {
        if self.down[from] || from == to {
            return;
        }
        self.marker += 1;
        let mut payload = self.marker.to_be_bytes().to_vec();
        payload.resize(4 + len, 0xab);
        let packet = ipv6(
            self.sim.nodes[from].overlay,
            self.sim.nodes[to].overlay,
            &payload,
        );
        self.send_raw(from, [0; VIRTIO_NET_HDR_LEN], packet);
    }

    /// A TUN read on node `from`: virtio-net header and packet.
    fn send_raw(&mut self, from: usize, vnet: [u8; VIRTIO_NET_HDR_LEN], packet: Vec<u8>) {
        if self.down[from] {
            return;
        }
        self.sent.entry(packet.clone()).or_default().push(from);
        let tick = self.sim.tick();
        let mut message = vnet.to_vec();
        message.extend_from_slice(&packet);
        let node = &mut self.sim.nodes[from];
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
            for r in side.records() {
                assert!(r.len() >= VIRTIO_NET_HDR_LEN);
            }
        }
        let records = output.records().map(<[u8]>::to_vec).collect();
        self.sim.send_groups(from, records);
        self.sim.pump(from);
    }

    /// Every packet delivered since the last check was sent by an
    /// application on another node, from that node's addresses.
    fn check_delivered(&mut self) {
        for (j, node) in self.sim.nodes.iter().enumerate() {
            for packet in &node.delivered[self.checked[j].min(node.delivered.len())..] {
                if is_coalescible(packet) || is_local_answer(packet, &node.spec) {
                    continue;
                }
                let senders = self
                    .sent
                    .get(packet)
                    .unwrap_or_else(|| panic!("node {j} got a packet nobody sent: {packet:02x?}"));
                let src = source(packet).expect("delivered a non-IP packet");
                let ok = senders.iter().any(|&i| {
                    i != j
                        && self
                            .sim
                            .nodes
                            .get(i)
                            .is_some_and(|n| n.spec.addresses().iter().any(|p| p.contains(src)))
                });
                assert!(ok, "node {j} got a packet from {src} sent by {senders:?}");
            }
            self.checked[j] = node.delivered.len();
        }
    }

    fn restart(&mut self, i: usize) {
        let spec = self.sim.nodes[i].spec.clone();
        let mut node = make_node_at(&self.sim.cas, spec, self.sim.start, self.sim.now);
        // the same Unix clock as the others (and as before)
        node.control.clock = self.sim.nodes[i].control.clock;
        let old = std::mem::replace(&mut self.sim.nodes[i], node);
        destroy(old);
        // packets in flight to the old node now reach the new one
        self.checked[i] = 0;
        self.down[i] = false;
        self.sim.off.retain(|&j| j != i);
    }

    fn op(&mut self, r: &mut Reader) {
        let now = self.sim.now;
        let before = r.0;
        let code = r.u8() % 23;
        if trace() {
            eprintln!(
                "{:>8.3}s op {code} {:02x?} in flight {}",
                self.sim.elapsed().as_secs_f64(),
                &before[1..before.len().min(12)],
                self.sim.in_flight.len()
            );
        }
        match code {
            0..=3 => {
                let (from, to) = (self.node(r.u8()), self.node(r.u8()));
                let len = usize::from(r.u16() % 2000);
                self.send_app(from, to, len);
            }
            4..=5 => {
                let ms = u64::from(r.u16() % 5000);
                if self.sim.elapsed() < MAX_TIME {
                    self.sim.advance(Duration::from_millis(ms));
                }
            }
            6 => {
                // a long time: lifetimes, rekeys, expiry
                let s = u64::from(r.u8()) * 4;
                for _ in 0..10 {
                    if self.sim.elapsed() < MAX_TIME {
                        self.sim.advance(Duration::from_secs(s / 10 + 1));
                    }
                }
            }
            7 => {
                let mut net = self.net.borrow_mut();
                net.loss = r.u8() % 101;
                net.rng = u64::from(r.u16()) | 1 << 40;
            }
            8 => {
                // drop, duplicate, delay or corrupt a packet in flight
                if self.sim.in_flight.is_empty() {
                    return;
                }
                let k = usize::from(r.u8()) % self.sim.in_flight.len();
                match r.u8() % 5 {
                    0 => {
                        self.sim.in_flight.remove(k);
                    }
                    1 => {
                        let (t, to, src, wire) = &self.sim.in_flight[k];
                        let wire = match wire {
                            Wire::Handshake(b) => Wire::Handshake(b.clone()),
                            Wire::Data(b) => Wire::Data(b.clone()),
                        };
                        let t = *t + Duration::from_millis(u64::from(r.u8()));
                        self.sim.in_flight.push((t, *to, *src, wire));
                    }
                    2 => {
                        self.sim.in_flight[k].0 += Duration::from_millis(u64::from(r.u16()));
                    }
                    3 => {
                        let (pos, xor) = (usize::from(r.u16()), r.u8() | 1);
                        let (Wire::Handshake(b) | Wire::Data(b)) = &mut self.sim.in_flight[k].3;
                        if !b.is_empty() {
                            let pos = pos % b.len();
                            b[pos] ^= xor;
                        }
                    }
                    _ => {
                        let len = usize::from(r.u16());
                        let (Wire::Handshake(b) | Wire::Data(b)) = &mut self.sim.in_flight[k].3;
                        b.truncate(len % (b.len() + 1));
                    }
                }
            }
            9 => {
                // replay a packet seen before, possibly to another node or
                // from another address
                let net = self.net.borrow();
                if net.history.is_empty() {
                    return;
                }
                let k = usize::from(r.u8()) % net.history.len();
                let (mut to, mut src, bytes, handshake) = net.history[k].clone();
                drop(net);
                match r.u8() % 4 {
                    0 => {
                        to = self.node(r.u8());
                        // arriving at the new receiver's address
                        if let Some(remote) = src.remote() {
                            src = Endpoint::new(remote, Some(self.sim.nodes[to].addr.ip()));
                        }
                    }
                    1 => src = self.endpoint(r.u8(), to),
                    _ => {}
                }
                let wire = if handshake {
                    Wire::Handshake(bytes)
                } else {
                    Wire::Data(bytes)
                };
                let t = now + Duration::from_millis(u64::from(r.u8()));
                self.sim.in_flight.push((t, to, src, wire));
            }
            10 => {
                // arbitrary bytes from anywhere
                let to = self.node(r.u8());
                let src = self.endpoint(r.u8(), to);
                let handshake = r.u8() & 1 == 0;
                let bytes = r.bytes(1500);
                let wire = if handshake {
                    Wire::Handshake(bytes)
                } else {
                    Wire::Data(bytes)
                };
                self.sim.in_flight.push((now, to, src, wire));
            }
            11 => {
                // an arbitrary TUN read
                let from = self.node(r.u8());
                let mut vnet = [0u8; VIRTIO_NET_HDR_LEN];
                if r.u8() & 1 == 1 {
                    for b in &mut vnet {
                        *b = r.u8();
                    }
                }
                let to = self.node(r.u8());
                let kind = r.u8();
                let mut packet = r.bytes(4000);
                // mostly with real addresses, so that it gets somewhere
                if kind & 1 == 1 && packet.len() >= 40 {
                    packet[0] = 0x60 | (packet[0] & 0x0f);
                    let len = (packet.len() - 40) as u16;
                    if kind & 2 == 2 {
                        packet[4..6].copy_from_slice(&len.to_be_bytes());
                    }
                    packet[8..24].copy_from_slice(&self.sim.nodes[from].overlay.octets());
                    packet[24..40].copy_from_slice(&self.sim.nodes[to].overlay.octets());
                }
                self.send_raw(from, vnet, packet);
            }
            12 => {
                let (i, j) = (self.node(r.u8()), self.node(r.u8()));
                if i != j && !self.sim.cut.contains(&(i, j)) {
                    self.sim.cut.push((i, j));
                }
            }
            13 => self.sim.cut.clear(),
            14 => {
                // rekey a tunnel now
                let (i, j) = (self.node(r.u8()), self.node(r.u8()));
                if self.down[i] || i == j {
                    return;
                }
                let peer = self.sim.nodes[j].overlay;
                // as the control thread does: not while a handshake runs
                let control = &self.sim.nodes[i].control;
                if control
                    .peers
                    .get(&peer)
                    .is_some_and(|p| !p.initiating.is_empty())
                {
                    return;
                }
                if let Some(endpoint) = self.sim.nodes[i]
                    .shared
                    .table
                    .with_overlay(&peer, |t| t.endpoint())
                {
                    self.sim.nodes[i].control.rekey(peer, endpoint, now);
                    self.sim.collect(i);
                }
            }
            15 => {
                let i = self.node(r.u8());
                if !self.down[i] {
                    let new_certificate = r.u8() & 1 == 1;
                    self.sim.reload(i, new_certificate, |_| {});
                }
            }
            16 => {
                let i = self.node(r.u8());
                if self.down[i] {
                    self.restart(i);
                } else if r.u8() & 1 == 0 {
                    // graceful
                    self.sim.nodes[i].control.shutdown(now);
                    self.sim.collect(i);
                    self.down[i] = true;
                    self.sim.off.push(i);
                } else {
                    // crash and come back
                    self.restart(i);
                }
            }
            17 => {
                // a node asks for a tunnel without traffic
                let (i, j) = (self.node(r.u8()), self.node(r.u8()));
                if !self.down[i] && i != j {
                    let peer = self.sim.nodes[j].overlay;
                    self.sim.nodes[i].control.need_tunnel(peer, now);
                    self.sim.collect(i);
                }
            }
            18 => {
                // a Close for some tunnel
                let (i, j) = (self.node(r.u8()), self.node(r.u8()));
                if self.down[i] || i == j {
                    return;
                }
                let peer = self.sim.nodes[j].overlay;
                let id = self.sim.nodes[i]
                    .shared
                    .table
                    .with_overlay(&peer, |t| t.id());
                if let Some(id) = id {
                    self.sim.nodes[i].control.handle_close(peer, id, now);
                    self.sim.collect(i);
                }
            }
            21 => {
                // a control message of the fuzzer's choice, through the
                // tunnel from i to j: what a peer with a valid certificate
                // can send
                let (i, j) = (self.node(r.u8()), self.node(r.u8()));
                if self.down[i] || i == j {
                    return;
                }
                let message = self.message(r);
                let peer = self.sim.nodes[j].overlay;
                self.sim.nodes[i].control.send_message(peer, &message, now);
                self.sim.collect(i);
            }
            22 => {
                // a Packet Too Big from the socket's error queue: for a
                // datagram node i sent to j, quoting one of i's packets to j
                // or anything, from the network or the interface
                let (i, j) = (self.node(r.u8()), self.node(r.u8()));
                if self.down[i] {
                    return;
                }
                let node = &self.sim.nodes[j];
                let dst = if r.u8() & 1 == 0 {
                    node.addr
                } else {
                    node.public.unwrap_or(node.addr)
                };
                let mtu = usize::from(r.u16() % 2000);
                let quote = match r.u8() % 3 {
                    0 => {
                        let overlay = self.sim.nodes[j].overlay;
                        let counter = u64::from(r.u16());
                        self.sim.nodes[i]
                            .shared
                            .table
                            .with_overlay(&overlay, |t| {
                                crate::dataplane::tunnel::encode_header(
                                    t.remote_id(),
                                    counter,
                                    false,
                                )
                                .to_vec()
                            })
                            .unwrap_or_default()
                    }
                    1 => r.bytes(32),
                    _ => Vec::new(),
                };
                let local = r.u8() & 1 == 1;
                let event = ControlEvent::TooBig {
                    dst,
                    mtu,
                    quote,
                    local,
                };
                self.sim.nodes[i].control.handle_event(event, now);
                self.sim.collect(i);
            }
            20 => {
                // a reload with a different configuration (restored before
                // the liveness check)
                let i = self.node(r.u8());
                if self.down[i] {
                    return;
                }
                let kind = r.u8();
                let arg = r.u8();
                let blocked = *self.sim.nodes[self.node(arg)]
                    .control
                    .identity
                    .certificate
                    .id();
                let unix = self.sim.nodes[i].control.unix(now);
                self.modified[i] = true;
                self.sim.reload(i, false, |s| match kind % 8 {
                    0 => s.rules = Rules::default(),
                    1 => s.rules = allow_all(),
                    2 if frodo() => {
                        s.suite = Suite::ALL[usize::from(arg) % Suite::ALL.len()];
                        s.accepted_suites = if arg & 2 == 0 {
                            Suite::ALL.to_vec()
                        } else {
                            vec![s.suite]
                        };
                    }
                    3 => {
                        s.psk = (!arg.is_multiple_of(3)).then_some(arg % 3);
                        s.accepted_psks = if arg & 4 != 0 { vec![1, 2] } else { vec![] };
                        s.require_psk = arg & 8 != 0;
                    }
                    2 => s.accepted_suites = Suite::ALL.to_vec(),
                    4 => s.trusted = vec![(1, None)],
                    5 => {
                        s.blocked.certificates.insert(blocked);
                    }
                    6 => s.timers = Timers::with_lifetime(Duration::from_secs(20 + u64::from(arg))),
                    _ => {
                        s.trusted = vec![(0, Some(unix.saturating_sub(u64::from(arg)))), (1, None)]
                    }
                });
            }
            _ => {
                let ms = u64::from(r.u8());
                self.sim.latency = Duration::from_millis(ms + 1);
                self.sim.handshake_delay = Duration::from_millis(u64::from(r.u8()));
            }
        }
        self.snapshot();
        self.check_delivered();
    }

    /// An overlay address: a node's, or another one.
    fn overlay(&self, b: u8) -> Ipv6Addr {
        if b & 0x80 == 0 {
            self.sim.nodes[self.node(b)].overlay
        } else {
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, u16::from(b & 7))
        }
    }

    /// An underlay address: a node's (main or public), or a stranger's.
    fn underlay(&self, b: u8) -> SocketAddr {
        let node = &self.sim.nodes[self.node(b >> 2)];
        match b & 3 {
            0 => node.addr,
            1 => node.public.unwrap_or(node.addr),
            2 => "203.0.113.9:4242".parse().unwrap(),
            _ => SocketAddr::new(node.addr.ip(), 4000 + u16::from(b)),
        }
    }

    fn message(&self, r: &mut Reader) -> Message {
        let addrs = |r: &mut Reader, h: &Self| {
            (0..r.u8() % 12)
                .map(|_| h.underlay(r.u8()))
                .collect::<Vec<_>>()
        };
        let overlays = |r: &mut Reader, h: &Self| {
            (0..r.u8() % 12)
                .map(|_| h.overlay(r.u8()))
                .collect::<Vec<_>>()
        };
        match r.u8() % 10 {
            0 => Message::Report {
                addrs: addrs(r, self),
                relays: overlays(r, self),
                // the extremes, or something in between
                interval: match r.u8() % 3 {
                    0 => 0,
                    1 => u32::MAX,
                    _ => r.u8().into(),
                },
            },
            1 => Message::Query {
                overlay: self.overlay(r.u8()),
                connect: r.u8().is_multiple_of(2),
            },
            2 => Message::Answer {
                overlay: self.overlay(r.u8()),
                node: self.overlay(r.u8()),
                addrs: addrs(r, self),
                relays: overlays(r, self),
            },
            3 => Message::Punch {
                overlay: self.overlay(r.u8()),
                addrs: addrs(r, self),
                relays: overlays(r, self),
                connect: r.u8().is_multiple_of(2),
            },
            4 => Message::RelayRegister,
            5 => Message::NotARelay,
            6 => Message::Close,
            7 => Message::ProbeAck { seq: r.u8().into() },
            8 => Message::RelayTooBig {
                overlay: self.overlay(r.u8()),
                size: u16::from(r.u8()) * 8,
            },
            _ => Message::Probe {
                seq: (r.u8() & 1 == 1).then(|| r.u8().into()),
            },
        }
    }

    /// The endpoint of one of the nodes (their main and public addresses),
    /// or a stranger. (Relay endpoints come from unwrapping relayed
    /// datagrams, not from the network.)
    fn endpoint(&self, b: u8, to: usize) -> Endpoint {
        let i = self.node(b >> 2);
        let node = &self.sim.nodes[i];
        let addr = match b & 3 {
            0 => node.addr,
            1 => node.public.unwrap_or(node.addr),
            2 => "203.0.113.9:4242".parse().unwrap(),
            _ => SocketAddr::new(node.addr.ip(), 4243),
        };
        Endpoint::new(addr, Some(self.sim.nodes[to].addr.ip()))
    }

    /// Print the nodes' view of their peers.
    fn dump(&self) {
        for (i, node) in self.sim.nodes.iter().enumerate() {
            let c = &node.control;
            eprintln!(
                "node {i} {} at {} (public {:?}) opened {:?}",
                node.overlay, node.addr, node.public, node.opened
            );
            for (addr, peer) in &c.peers {
                eprintln!(
                    "  peer {addr}: addrs {:?} relays {:?} initiating {} probing {}",
                    peer.addrs,
                    peer.relays,
                    peer.initiating.len(),
                    peer.probing.is_some()
                );
                for t in &peer.tunnels {
                    eprintln!(
                        "    tunnel {:?} -> {:?} via {:?} initiator {} confirmed {} unanswered {:?} established {:?} ago",
                        t.tunnel.id(),
                        t.tunnel.remote_id(),
                        t.tunnel.endpoint(),
                        t.initiator,
                        t.confirmed,
                        t.unanswered_since,
                        self.sim.now - t.established
                    );
                }
            }
            for (addr, r) in &c.records {
                let _ = r;
                eprintln!("  record {addr}");
            }
            eprintln!(
                "  sessions {} lookups {}",
                c.sessions.len(),
                c.lookups.len()
            );
        }
    }

    /// Heal the network, and check that all pairs reach each other.
    fn check_liveness(&mut self) {
        for i in 0..self.down.len() {
            if self.down[i] {
                self.restart(i);
            }
        }
        for i in 0..self.original.len() {
            if self.modified[i] {
                let original = self.original[i].clone();
                self.sim.reload(i, false, |s| *s = original);
                self.modified[i] = false;
            }
        }
        self.sim.cut.clear();
        self.sim.latency = Duration::from_millis(10);
        self.sim.handshake_delay = Duration::ZERO;
        self.net.borrow_mut().loss = 0;
        if trace() {
            eprintln!("healed:");
            self.dump();
        }
        // whatever is still going on finishes or gives up
        for _ in 0..4 {
            self.sim.advance(Duration::from_secs(10));
            if trace() {
                eprintln!("10 s later:");
                self.dump();
            }
        }
        self.check_delivered();
        let pairs = self.pairs.clone();
        let mut missing = vec![];
        for (attempt, wait) in [(0, 10), (1, 40), (2, 120), (3, 240), (4, 900)] {
            let todo: Vec<(usize, usize)> = if attempt == 0 {
                pairs.iter().flat_map(|&(a, b)| [(a, b), (b, a)]).collect()
            } else {
                std::mem::take(&mut missing)
            };
            if todo.is_empty() {
                break;
            }
            let mut markers = vec![];
            for &(from, to) in &todo {
                let before = self.sim.nodes[to].delivered.len();
                self.send_app(from, to, 8);
                markers.push((from, to, self.marker, before));
            }
            self.sim.advance(Duration::from_secs(wait));
            if trace() {
                eprintln!("liveness attempt {attempt}: {todo:?}");
            }
            for (from, to, marker, before) in markers {
                let got = self.sim.nodes[to].delivered
                    [before.min(self.sim.nodes[to].delivered.len())..]
                    .iter()
                    .any(|p| p.get(40..44) == Some(&marker.to_be_bytes()[..]));
                if !got {
                    missing.push((from, to));
                }
            }
            self.check_delivered();
        }
        if !missing.is_empty() && trace() {
            self.dump();
        }
        assert!(
            missing.is_empty(),
            "no connectivity after healing the network: {missing:?}"
        );
    }
}

/// The node whose code runs now, for the log (with WEFT_FUZZ_TRACE).
pub(super) fn context(node: usize, elapsed: Duration) {
    if trace() {
        log::debug!(node, t = elapsed.as_secs_f64(); "--");
    }
}

/// Whether reloads may switch to the FrodoKEM suite (environment variable
/// WEFT_FUZZ_FRODO): it's slow, so by default they don't.
fn frodo() -> bool {
    static FRODO: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FRODO.get_or_init(|| std::env::var_os("WEFT_FUZZ_FRODO").is_some())
}

/// Whether to print what happens (environment variable WEFT_FUZZ_TRACE).
fn trace() -> bool {
    static TRACE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *TRACE.get_or_init(|| {
        let on = std::env::var_os("WEFT_FUZZ_TRACE").is_some();
        if on {
            crate::node::logging::init();
            crate::node::logging::set_level(log::LevelFilter::Debug);
        }
        on
    })
}

/// The fuzz target: a topology, then operations.
pub fn run(data: &[u8]) {
    let mut r = Reader(data);
    let net = Rc::new(RefCell::new(Net {
        loss: 0,
        rng: 1,
        history: Vec::new(),
    }));
    let mut harness = Harness::new(r.u8(), net);
    let mut ops = 0;
    while !r.is_empty() && ops < 100 {
        harness.op(&mut r);
        ops += 1;
    }
    harness.check_liveness();
}
