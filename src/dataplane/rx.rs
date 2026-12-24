//! Receive path: encrypted UDP datagrams → IP packets for TUN.
//!
//! For every datagram in a work item, the worker looks up the tunnel by the
//! ID in the header, authenticates and decrypts it in place, checks the
//! inner packet, and copies it into the output buffer, prefixed with a
//! virtio-net header (TUN is always opened with `IFF_VNET_HDR`). Handshake
//! packets and control messages are passed on to the control thread.
//!
//! Consecutive TCP segments or UDP datagrams of a flow are coalesced into
//! TUN superpackets (see `gro`). TCP and UDP checksums, which the sender may
//! have left partial, are written as partial too: since the packets were
//! authenticated, the kernel doesn't need to verify them, and completes them
//! only if the packet leaves the host.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::controlplane::message::{is_probe_ack, probe_seq, relay_too_big};
use crate::controlplane::packet::MAX_PACKET_LEN;

use crate::dataplane::addressing::{Addressing, Sources};
use crate::dataplane::firewall::PeerRules;
use crate::dataplane::segment::set_ipv4_header_checksum;
use crate::dataplane::{
    endpoint::Endpoint,
    firewall::{
        Conntrack, Hit, IMPLICIT, InboundRun, RuleHits, Sides, Verdict, inbound_hit_in_run,
        multicast_hit,
    },
    fragment::{self, Outcome, Reassembly},
    icmp,
    multicast::{Access, udp_port},
    relay::{
        DELIVER, DELIVER_CE, FORWARD, RELAY_HEADER_LEN, RelayState, parse_payload, push_wrapped,
    },
    tx::seal_payload,
    udp::{ECN_CE, ECN_NOT_ECT},
};

use arrayvec::ArrayVec;
use crossbeam_channel::Sender;

use crate::dataplane::{
    buffer::{self, BufferPool},
    gateway::GatewayTap,
    gro::{Coalescer, TunOffload},
    pipeline::{ControlEvent, Drainer, MessageMeta, Output, Work},
    resolver::{ServeTap, ZoneTap},
    table::TunnelTable,
    tunnel::{
        DataTunnel, OUTER_PACKET_TYPE_DATA, OUTER_PACKET_TYPE_PUNCH, RecvError, TunnelId,
        decode_header, is_zero,
    },
};

pub use crate::dataplane::vnet::VIRTIO_NET_HDR_LEN;

const OUTER_PACKET_TYPE_HANDSHAKE: u8 = 1;

const IPV6_HEADER_LEN: usize = 40;
const IPV4_MIN_HEADER_LEN: usize = 20;

crate::util::counters::counters! {
    /// Per-worker counters for the receive path: plain, so counting costs
    /// nothing; published after every work item (see `worker::Counters`).
    pub struct RxStats, shared as SharedRxStats {
        pub delivered: u64,
        /// Replies from zones' servers in the overlay, handed to Weft's own
        /// DNS resolver instead of TUN.
        pub zone_replies: u64,
        /// Such replies dropped: the resolver's queue was full.
        pub zone_replies_dropped: u64,
        /// Peers' DNS queries, handed to Weft's own server (`[dns.serve]`)
        /// instead of TUN.
        pub dns_served: u64,
        /// Such packets dropped: the server's queue was full.
        pub dns_served_dropped: u64,
        /// Packets to networks we serve, handed to Weft's own proxy
        /// (`gateway_proxy`) instead of TUN.
        pub gateway: u64,
        /// Such packets dropped: the proxy's queue was full.
        pub gateway_dropped: u64,
        pub malformed: u64,
        pub unknown_tunnel: u64,
        pub closed: u64,
        pub replayed: u64,
        pub auth_failed: u64,
        /// IP packet with a source address not allowed for its tunnel.
        pub spoofed: u64,
        /// IP packet for a destination other than our overlay address.
        pub wrong_destination: u64,
        /// Unknown inner packet type, or IPv4 (not routable yet).
        pub unsupported: u64,
        /// Control messages and Probes dropped: the control channel was full,
        /// or the tunnel over its budget (see `DataTunnel::control_budget`).
        pub control_dropped: u64,
        /// Output buffer pool exhausted or output full.
        pub no_space: u64,
        /// Delivered segments merged into a previous one (GRO).
        pub coalesced: u64,
        /// Queued for a tunnel that is still being established.
        pub early: u64,
        /// Hole punching packets (dropped).
        pub punches: u64,
        /// Data packets whose relayed flag doesn't match how they arrived.
        pub wrong_path: u64,
        /// Dropped by the firewall.
        pub firewall: u64,
        /// Datagrams forwarded as a relay.
        pub relayed: u64,
        /// Rejections answered (also counted as `firewall`).
        pub rejected: u64,
        /// CE marks passed on to ECN-capable packets.
        pub ce_marked: u64,
        /// Packets dropped because they arrived marked CE, but aren't
        /// ECN-capable.
        pub ce_dropped: u64,
        /// Relayed datagrams dropped: we're not a relay for the target, there's
        /// no tunnel to it, they came from a peer that isn't our relay, or the
        /// relay named a sender that isn't the peer of the datagram's tunnel.
        pub relay_dropped: u64,
        /// As a relay: senders told that a datagram was too big for our tunnel
        /// to its target (forwarded anyway).
        pub relay_too_big: u64,
        /// IPv6 packets reassembled from fragments.
        pub reassembled: u64,
    }
}

pub struct RxContext<'a, 'p> {
    pub table: &'a TunnelTable,
    pub conntrack: &'a Conntrack,
    pub output_pool: &'p BufferPool,
    /// Never block the data plane: if the control thread falls behind, its
    /// events are dropped (and counted). Control messages go to `control`,
    /// handshake packets to `handshakes` (see `worker::Shared`).
    pub control: &'a Sender<ControlEvent>,
    pub handshakes: &'a Sender<ControlEvent>,
    pub relay: &'a RelayState,
    /// Peers may only send to our own addresses and the networks we serve:
    /// anything else would reach the host's other addresses, or be
    /// forwarded beyond it.
    pub addressing: &'a Addressing,
    /// Datagrams sent back out (forwarded as a relay, firewall rejections),
    /// taken from the pool when the first one comes up.
    pub forward: Option<Output<'p>>,
    /// The current coarse timestamp, read once per work item.
    pub tick: u64,
    /// Which superpackets the TUN device takes, and so what is coalesced.
    pub tun_offload: TunOffload,
    pub stats: &'a mut RxStats,
    /// What the tunnels received, until `Received::flush`.
    pub received: Received,
    /// What the firewall rules let in.
    pub rule_hits: RuleHits,
    /// The sources and rules of the tunnel the last packet came through.
    pub peer: PeerCache,
    /// The firewall's last decision, for the next packets of its flow.
    pub inbound_run: InboundRun,
    /// With zones' servers in the overlay: where their replies go.
    pub zone_tap: Option<&'a ZoneTap>,
    /// With `[dns.serve]`: where peers' DNS queries go.
    pub serve_tap: Option<&'a ServeTap>,
    /// With `gateway_proxy`: where packets to networks we serve go.
    pub gateway_tap: Option<&'a GatewayTap>,
}

/// A tunnel's sources and firewall rules, loaded once per work item and
/// tunnel rather than once per packet: each load of an `ArcSwap` writes to
/// a debt slot and clears it again. A reload that changes them takes effect
/// from the next work item on, microseconds later.
///
/// The tunnel's endpoint isn't kept here: every packet is checked against
/// the current one (roaming), which another worker may change any time.
#[derive(Default)]
pub struct PeerCache(Option<Peer>);

struct Peer {
    /// The tunnel's ID and address: a tunnel replaced in the meantime
    /// (same ID, new tunnel) is never taken for the old one.
    key: (TunnelId, usize),
    sources: arc_swap::Guard<std::sync::Arc<Sources>>,
    rules: arc_swap::Guard<std::sync::Arc<PeerRules>>,
}

impl PeerCache {
    /// The tunnel's sources and rules: kept ones if they're the tunnel's,
    /// else loaded. Give them back with `put`.
    fn take(&mut self, tunnel: &DataTunnel) -> Peer {
        let key = (tunnel.id(), std::ptr::from_ref(tunnel).addr());
        match self.0.take() {
            Some(peer) if peer.key == key => peer,
            _ => Peer {
                key,
                sources: tunnel.sources(),
                rules: tunnel.rules(),
            },
        }
    }

    fn put(&mut self, peer: Peer) {
        self.0 = Some(peer);
    }
}

/// Datagrams received per tunnel, added to the tunnels' counters once per
/// work item rather than once per datagram (see
/// `DataTunnel::count_received`). A few tunnels at a time: a relayed
/// datagram counts for the tunnel to the relay and for the one inside.
#[derive(Default)]
pub struct Received(ArrayVec<(TunnelId, Counts), 4>);

/// A tunnel's counts in `Received`.
#[derive(Clone, Copy, Default)]
struct Counts {
    packets: u64,
    bytes: u64,
    firewall_dropped: u64,
}

impl Received {
    fn entry(&mut self, table: &TunnelTable, id: TunnelId) -> &mut Counts {
        if let Some(i) = self.0.iter().position(|e| e.0 == id) {
            return &mut self.0[i].1;
        }
        if self.0.is_full() {
            let (id, counts) = self.0.remove(0);
            Self::count(table, id, counts);
        }
        self.0.push((id, Counts::default()));
        &mut self.0.last_mut().expect("just pushed").1
    }

    fn add(&mut self, table: &TunnelTable, id: TunnelId, bytes: usize) {
        let counts = self.entry(table, id);
        counts.packets += 1;
        counts.bytes += bytes as u64;
    }

    /// A packet the inbound firewall dropped.
    fn dropped_by_firewall(&mut self, table: &TunnelTable, id: TunnelId) {
        self.entry(table, id).firewall_dropped += 1;
    }

    fn count(table: &TunnelTable, id: TunnelId, c: Counts) {
        table.with_id(id, |t| {
            t.count_received(c.packets, c.bytes, c.firewall_dropped)
        });
    }

    /// Add everything to the tunnels' counters (a tunnel removed since
    /// isn't counted anymore).
    pub fn flush(&mut self, table: &TunnelTable) {
        for (id, counts) in self.0.drain(..) {
            Self::count(table, id, counts);
        }
    }
}

/// Process a work item of UDP messages and complete it in its pipeline.
pub fn handle_udp_work<'p>(work: Work<'_, 'p>, ctx: &mut RxContext<'_, 'p>) {
    let Work {
        pipeline,
        ticket,
        mut messages,
    } = work;
    let Some(mut output) = Output::new(ctx.output_pool) else {
        // Waiting here could deadlock: outputs are only returned once the
        // ring drains, which might need this very ticket. So drop the work.
        ctx.stats.no_space += messages.len() as u64;
        pipeline.complete(ticket, None);
        return;
    };
    let mut gro = Coalescer::new(ctx.tun_offload);
    for message in messages.iter_mut() {
        let MessageMeta::Datagrams {
            src,
            segment_size,
            ecn,
        } = message.meta
        else {
            unreachable!("datagram work with other messages");
        };
        let segment_size = (segment_size as usize).max(1);
        let ce = ecn == ECN_CE;
        for datagram in message.buf.chunks_mut(segment_size) {
            handle_datagram(src.into(), ce, datagram, &mut output, &mut gro, ctx);
        }
    }
    ctx.stats.coalesced += gro.coalesced;
    ctx.received.flush(ctx.table);
    // return the receive buffers to their pool before waiting in the ring
    buffer::recycle(messages.into_iter().map(|m| m.buf));
    let forward = ctx.forward.take();
    pipeline.complete_drained(ticket, Some(output), forward, &mut RxDrainer::new(ctx));
}

/// Handle one received datagram; `ce` if it arrived marked as congestion
/// experienced. Also used by the control thread for data that arrived
/// before its tunnel was installed.
pub(crate) fn handle_datagram(
    src: Endpoint,
    ce: bool,
    datagram: &mut [u8],
    output: &mut Output,
    gro: &mut Coalescer,
    ctx: &mut RxContext,
) {
    match datagram.first() {
        Some(&OUTER_PACKET_TYPE_DATA) => {}
        Some(&OUTER_PACKET_TYPE_HANDSHAKE) => {
            // nothing vouches for these yet, and each one is copied and
            // queued: not more than a handshake packet can be (a full
            // fragment; an ACK would only get longer for a message of
            // thousands of fragments, far above what anyone accepts)
            if datagram.len() > MAX_PACKET_LEN {
                ctx.stats.malformed += 1;
                return;
            }
            let event = ControlEvent::Handshake {
                src,
                packet: datagram.to_vec(),
            };
            if ctx.handshakes.try_send(event).is_err() {
                ctx.stats.control_dropped += 1;
            }
            return;
        }
        Some(&OUTER_PACKET_TYPE_PUNCH) => {
            ctx.stats.punches += 1;
            return;
        }
        _ => {
            ctx.stats.malformed += 1;
            return;
        }
    }
    let Some(header) = decode_header(datagram) else {
        ctx.stats.malformed += 1;
        return;
    };
    // the sender says (authenticated) whether it sent through a relay; a
    // packet that arrived differently was rerouted by someone else, e.g. a
    // relay sending copies directly to make the tunnel look direct (see
    // "Data Packets" in docs/wire-format.md). Dropped before decrypting.
    if header.relayed != src.is_relayed() {
        ctx.stats.wrong_path += 1;
        return;
    }
    let id = header.id;
    let (table, tick) = (ctx.table, ctx.tick);
    let result = table.with_id(id, |tunnel| {
        // a relay names the sender it delivers for; that must be the peer
        // of the tunnel the datagram belongs to (see "Roaming" in
        // docs/wire-format.md)
        if let Endpoint::Relay { peer, .. } = src
            && peer != tunnel.peer_overlay()
        {
            ctx.stats.relay_dropped += 1;
            return Ok(());
        }
        let len = datagram.len();
        let (payload, newest) = tunnel.open_newest(datagram)?;
        ctx.received.add(table, id, len);
        // a Probe asks for an answer along the path it came, but must not
        // move the tunnel there: the path may only work in one direction
        // (see "Path Migration" in docs/wire-format.md). It isn't data
        // either, so probing doesn't keep an idle tunnel alive.
        if let Some(seq) = probe_seq(payload) {
            tunnel.touch_rx(tick, false);
            let event = ControlEvent::Probe {
                tunnel: tunnel.id().raw(),
                src,
                seq,
            };
            if !tunnel.control_budget(tick) || ctx.control.try_send(event).is_err() {
                ctx.stats.control_dropped += 1;
            }
            return Ok(());
        }
        // an empty or all-zero payload is a keepalive (see "Padding"); the
        // answer to a Probe isn't data either
        tunnel.touch_rx(tick, !is_zero(payload) && !is_probe_ack(payload));
        // the peer roamed: answer to wherever its authenticated packets
        // come from now, like WireGuard does. Only the newest packet so far
        // moves it (replays fail in `open`, late ones aren't the newest), so
        // redirecting a tunnel takes an attacker who can deliver a peer's
        // packets before the peer's own copies arrive: one that could drop
        // them anyway.
        if newest && tunnel.endpoint() != src {
            tunnel.set_endpoint(src);
        }
        deliver(tunnel, src.is_relayed(), payload, ce, output, gro, ctx);
        Ok(())
    });
    match result {
        // the tunnel may still be in the making: the initiator sends right
        // after message 3, which the control thread may not have processed
        None if table.push_early(id, src, datagram) => ctx.stats.early += 1,
        None => ctx.stats.unknown_tunnel += 1,
        Some(Ok(())) => {}
        Some(Err(RecvError::Malformed)) => ctx.stats.malformed += 1,
        Some(Err(RecvError::Closed)) => ctx.stats.closed += 1,
        Some(Err(RecvError::Replayed)) => ctx.stats.replayed += 1,
        Some(Err(RecvError::AuthFailed)) => ctx.stats.auth_failed += 1,
    }
}

/// Handle an authenticated, decrypted payload. `relayed`: its datagram
/// arrived through a relay.
fn deliver(
    tunnel: &DataTunnel,
    relayed: bool,
    payload: &mut [u8],
    ce: bool,
    output: &mut Output,
    gro: &mut Coalescer,
    ctx: &mut RxContext,
) {
    if is_zero(payload) {
        // a keepalive, padded or not
        return;
    }
    let first = payload[0];
    match first >> 4 {
        4 | 6 => deliver_ip(tunnel, payload, ce, output, gro, ctx),
        2 => relay(tunnel, relayed, payload, ce, output, gro, ctx),
        3 => pass_on_fragment(tunnel, payload, ce, output, gro, ctx),
        1 if first == 0x10 => {
            if !tunnel.control_budget(ctx.tick) {
                ctx.stats.control_dropped += 1;
                return;
            }
            let event = ControlEvent::Message {
                tunnel: tunnel.id().raw(),
                message: payload[1..].to_vec(),
            };
            if ctx.control.try_send(event).is_err() {
                ctx.stats.control_dropped += 1;
            }
        }
        // compressed IPv6 is reserved
        _ => ctx.stats.unsupported += 1,
    }
}

/// The tunnel ID and congestion mark in front of a fragment record.
const FRAGMENT_RECORD_HEADER: usize = 4 + 1;

/// A fragment of an IPv6 packet: passed on as a fragment record of the
/// output, for the pipeline's drainer, which reassembles fragments in order
/// (see `RxDrainer`).
fn pass_on_fragment(
    tunnel: &DataTunnel,
    payload: &[u8],
    ce: bool,
    output: &mut Output,
    gro: &mut Coalescer,
    ctx: &mut RxContext,
) {
    let Some(fragment) = fragment::parse(payload) else {
        ctx.stats.malformed += 1;
        return;
    };
    let len = fragment::HEADER_LEN + fragment.data.len();
    // a superpacket before it can't grow anymore
    gro.end_superpacket();
    let Some(record) = output.push_fragment(FRAGMENT_RECORD_HEADER + len) else {
        ctx.stats.no_space += 1;
        return;
    };
    record[..4].copy_from_slice(&tunnel.id().raw().to_le_bytes());
    record[4] = u8::from(ce);
    record[FRAGMENT_RECORD_HEADER..].copy_from_slice(&payload[..len]);
}

/// Reassembles the fragments in the outputs a receive pipeline's drainer
/// drains (see `pipeline::Drainer`), and checks the packets that come of
/// them like any other: the tunnel must still be there, and the packet
/// must come from the peer, be for us, and pass the firewall.
pub struct RxDrainer<'c, 'a, 'p> {
    ctx: &'c mut RxContext<'a, 'p>,
    gro: Coalescer,
}

impl<'c, 'a, 'p> RxDrainer<'c, 'a, 'p> {
    pub fn new(ctx: &'c mut RxContext<'a, 'p>) -> RxDrainer<'c, 'a, 'p> {
        let gro = Coalescer::new(ctx.tun_offload);
        RxDrainer { ctx, gro }
    }

    /// Deliver a reassembled packet of the tunnel with local ID `id` into
    /// `output`.
    fn deliver(&mut self, id: u32, packet: &mut [u8], ce: bool, output: &mut Output) {
        // only IPv6 packets are sent in fragments, and nothing else
        let len = packet.len();
        let complete = packet[0] >> 4 == 6
            && len >= IPV6_HEADER_LEN
            && IPV6_HEADER_LEN + usize::from(u16::from_be_bytes([packet[4], packet[5]])) == len;
        if !complete {
            self.ctx.stats.malformed += 1;
            return;
        }
        let (table, gro, ctx) = (self.ctx.table, &mut self.gro, &mut *self.ctx);
        let delivered = table.with_id(TunnelId::from_raw(id), |tunnel| {
            ctx.stats.reassembled += 1;
            deliver_ip(tunnel, packet, ce, output, gro, ctx);
        });
        if delivered.is_none() {
            // gone since (closed, or replaced)
            self.ctx.stats.unknown_tunnel += 1;
        }
    }
}

impl<'p> Drainer<'p> for RxDrainer<'_, '_, 'p> {
    fn reassemble(
        &mut self,
        reassembly: &mut Reassembly,
        output: Output<'p>,
    ) -> Option<Output<'p>> {
        let Some(mut rebuilt) = Output::new(self.ctx.output_pool) else {
            // the fragments are lost, the rest goes on
            self.ctx.stats.no_space += 1;
            return Some(output);
        };
        // it fits: a packet takes less room than its fragment records did
        for (fragment, record) in output.all_records() {
            if !fragment {
                // as it is; nothing may be merged into it
                self.gro.end_superpacket();
                if let Some(copy) = rebuilt.push(record.len()) {
                    copy.copy_from_slice(record);
                }
                continue;
            }
            let (header, payload) = record.split_at(FRAGMENT_RECORD_HEADER);
            let id = u32::from_le_bytes(header[..4].try_into().unwrap());
            let ce = header[4] != 0;
            // the worker checked it
            let Some(fragment) = fragment::parse(payload) else {
                continue;
            };
            let mut packet = [0; fragment::MAX_PACKET];
            match reassembly.add(id, &fragment, ce, self.ctx.tick, &mut packet) {
                Outcome::Stored => {}
                Outcome::Dropped => self.ctx.stats.malformed += 1,
                Outcome::Complete { len, ce } => {
                    self.deliver(id, &mut packet[..len], ce, &mut rebuilt);
                }
            }
        }
        // the output goes: nothing may be merged into its last record now
        self.gro.end_superpacket();
        (!rebuilt.is_empty()).then_some(rebuilt)
    }

    fn side(&mut self) -> Option<Output<'p>> {
        self.ctx.forward.take()
    }
}

/// Deliver an IPv4 or IPv6 packet (possibly followed by padding) to TUN, if
/// the tunnel and the firewall allow it.
fn deliver_ip(
    tunnel: &DataTunnel,
    payload: &mut [u8],
    ce: bool,
    output: &mut Output,
    gro: &mut Coalescer,
    ctx: &mut RxContext,
) {
    let peer = ctx.peer.take(tunnel);
    deliver_checked(tunnel, &peer, payload, ce, output, gro, ctx);
    ctx.peer.put(peer);
}

fn deliver_checked(
    tunnel: &DataTunnel,
    peer: &Peer,
    payload: &mut [u8],
    ce: bool,
    output: &mut Output,
    gro: &mut Coalescer,
    ctx: &mut RxContext,
) {
    let checked = check_ip(payload, tunnel, &peer.sources, ctx.addressing);
    let (packet, multicast) = match checked {
        Ok(checked) => checked,
        Err(IpError::Malformed) => {
            ctx.stats.malformed += 1;
            return;
        }
        Err(IpError::Spoofed) => {
            ctx.stats.spoofed += 1;
            return;
        }
        Err(IpError::WrongDestination) => {
            ctx.stats.wrong_destination += 1;
            return;
        }
    };
    // the outer datagram saw congestion: pass the mark on to the
    // packet inside if it's ECN-capable, else drop it like the
    // congested router would have (RFC 6040)
    if ce {
        if ecn(packet) == ECN_NOT_ECT {
            ctx.stats.ce_dropped += 1;
            return;
        }
        set_ecn(packet, ECN_CE);
        ctx.stats.ce_marked += 1;
    }
    let sides = Sides {
        ours: ctx.addressing,
        theirs: &peer.sources,
        peer: tunnel.addresses(),
    };
    let rules = &peer.rules;
    let verdict = match multicast {
        // to all of a segment's members: as if to our own address, and
        // never answered with a rejection. Counted for its rule if there
        // is one, also where it needs none
        Some((local, access)) => multicast_hit(packet, false, local, rules)
            .or((access == Access::Open).then_some(Hit::rule(IMPLICIT)))
            .ok_or(Verdict::Drop),
        None => inbound_hit_in_run(
            packet,
            (peer.key.0.raw(), peer.key.1),
            tunnel.peer_overlay(),
            &sides,
            rules,
            ctx.conntrack,
            ctx.tick,
            &mut ctx.inbound_run,
        ),
    };
    match verdict {
        Ok(hit) => {
            ctx.rule_hits
                .add(&rules.counters, true, hit, 1, packet.len());
        }
        Err(verdict) => {
            ctx.stats.firewall += 1;
            ctx.received.dropped_by_firewall(ctx.table, tunnel.id());
            if verdict == Verdict::Reject && tunnel.may_answer(ctx.tick) {
                reject(tunnel, packet, ctx);
            }
            return;
        }
    }
    // replies to Weft's own resolver (never multicast)
    if let Some(tap) = ctx.zone_tap
        && let Some(taken) = tap.take(packet)
    {
        match taken {
            true => ctx.stats.zone_replies += 1,
            false => ctx.stats.zone_replies_dropped += 1,
        }
        return;
    }
    // to our own DNS server
    if let Some(tap) = ctx.serve_tap
        && multicast.is_none()
        && let Some(taken) = tap.take(packet, ctx.addressing)
    {
        match taken {
            true => ctx.stats.dns_served += 1,
            false => ctx.stats.dns_served_dropped += 1,
        }
        return;
    }
    // to networks we serve, through Weft's own proxy
    if let Some(tap) = ctx.gateway_tap
        && multicast.is_none()
        && let Some(taken) = tap.take(packet, tunnel.peer_overlay(), ctx.addressing)
    {
        match taken {
            true => ctx.stats.gateway += 1,
            false => ctx.stats.gateway_dropped += 1,
        }
        return;
    }
    if multicast.is_some() {
        // delivered as it is, never merged with others
        gro.end_superpacket();
    }
    match gro.append(output, packet) {
        Ok(()) => ctx.stats.delivered += 1,
        Err(_) => ctx.stats.no_space += 1,
    }
    if multicast.is_some() {
        gro.end_superpacket();
    }
}

/// A multicast or broadcast packet: our address it counts as for the
/// firewall rules, and whether it needs one.
type Multicast = (IpAddr, Access);

enum IpError {
    /// Truncated header, or the payload length doesn't fit.
    Malformed,
    /// The source address is not allowed for this tunnel.
    Spoofed,
    /// The destination address isn't ours.
    WrongDestination,
}

/// The ECN field of an IP packet: the low bits of IPv6's traffic class, or
/// of IPv4's TOS byte.
fn ecn(packet: &[u8]) -> u8 {
    if packet[0] >> 4 == 4 {
        packet[1] & 3
    } else {
        (packet[1] >> 4) & 3
    }
}

fn set_ecn(packet: &mut [u8], ecn: u8) {
    if packet[0] >> 4 == 4 {
        packet[1] = (packet[1] & !3) | ecn;
        set_ipv4_header_checksum(packet);
    } else {
        packet[1] = (packet[1] & !0x30) | (ecn << 4);
    }
}

/// Validate an IPv4 or IPv6 packet: complete header, consistent length, a
/// source address allowed for the tunnel, and one of our addresses as the
/// destination, or a multicast or broadcast destination that one of our
/// segments forwards and the peer is in (see `dataplane::multicast`).
/// Returns the packet without any trailing padding, and for multicast and
/// broadcast, our address it counts as for the firewall rules, and whether it
/// needs one.
fn check_ip<'a>(
    payload: &'a mut [u8],
    tunnel: &DataTunnel,
    sources: &Sources,
    addressing: &Addressing,
) -> Result<(&'a mut [u8], Option<Multicast>), IpError> {
    let (len, src, dst): (usize, IpAddr, IpAddr) = if payload[0] >> 4 == 4 {
        if payload.len() < IPV4_MIN_HEADER_LEN {
            return Err(IpError::Malformed);
        }
        let header_len = usize::from(payload[0] & 0x0f) * 4;
        let total_len = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
        if header_len < IPV4_MIN_HEADER_LEN || total_len < header_len {
            return Err(IpError::Malformed);
        }
        let src: [u8; 4] = payload[12..16].try_into().unwrap();
        let dst: [u8; 4] = payload[16..20].try_into().unwrap();
        (
            total_len,
            Ipv4Addr::from(src).into(),
            Ipv4Addr::from(dst).into(),
        )
    } else {
        if payload.len() < IPV6_HEADER_LEN {
            return Err(IpError::Malformed);
        }
        let payload_len = usize::from(u16::from_be_bytes([payload[4], payload[5]]));
        let src = Ipv6Addr::from_octets(payload[8..24].try_into().unwrap());
        let dst = Ipv6Addr::from_octets(payload[24..40].try_into().unwrap());
        (IPV6_HEADER_LEN + payload_len, src.into(), dst.into())
    };
    let (packet, padding) = payload
        .split_at_mut_checked(len)
        .ok_or(IpError::Malformed)?;
    if !is_zero(padding) {
        return Err(IpError::Malformed);
    }
    if !sources.contains(src) {
        return Err(IpError::Spoofed);
    }
    // a gateway's routed networks may cover overlay addresses: those are
    // only the peers' own (see `Addressing::gateway`)
    if addressing.in_overlay(src) && !tunnel.addresses().contains(&src) {
        return Err(IpError::Spoofed);
    }
    if addressing.is_local(dst) {
        return Ok((packet, None));
    }
    if !addressing.is_unicast(dst)
        && let Some(port) = udp_port(packet)
        && let Some(access) = addressing.segments().accepts(tunnel.segments(), dst, port)
        && let Some(local) = addressing.first_like(dst)
    {
        return Ok((packet, Some((local, access))));
    }
    Err(IpError::WrongDestination)
}

/// Answer a packet the inbound firewall rejected: an ICMP Destination
/// Unreachable (administratively prohibited) back through its tunnel.
fn reject(tunnel: &DataTunnel, packet: &[u8], ctx: &mut RxContext) {
    let answer = icmp::prohibited(packet);
    if ctx.forward.is_none() {
        ctx.forward = Output::new(ctx.output_pool);
    }
    if let Some(output) = ctx.forward.as_mut()
        && seal_payload(ctx.table, tunnel, &answer, output, ctx.tick)
    {
        ctx.stats.rejected += 1;
    }
}

/// As a relay: tell the sender at the other end of `tunnel` that our tunnel
/// to `target` takes inner datagrams of at most `size` bytes.
fn report_too_big(tunnel: &DataTunnel, target: Ipv6Addr, size: usize, ctx: &mut RxContext) {
    let message = relay_too_big(target, u16::try_from(size).unwrap_or(u16::MAX));
    if ctx.forward.is_none() {
        ctx.forward = Output::new(ctx.output_pool);
    }
    if let Some(output) = ctx.forward.as_mut()
        && seal_payload(ctx.table, tunnel, &message, output, ctx.tick)
    {
        ctx.stats.relay_too_big += 1;
    }
}

/// A relay payload: on a relay, forward the datagram to its target; on a
/// node, unwrap a datagram our relay delivered.
fn relay(
    tunnel: &DataTunnel,
    relayed: bool,
    payload: &mut [u8],
    ce: bool,
    output: &mut Output,
    gro: &mut Coalescer,
    ctx: &mut RxContext,
) {
    let kind = payload[0];
    let Some((peer, inner)) = parse_payload(payload) else {
        ctx.stats.malformed += 1;
        return;
    };
    // no chains: nothing relayed travels through a relayed tunnel. What
    // counts is how this datagram arrived: the endpoint only follows the
    // newest packet, so a relay could otherwise nest late datagrams of its
    // own tunnel in each other, and have us recurse for each
    if relayed || tunnel.endpoint().is_relayed() {
        ctx.stats.relay_dropped += 1;
        return;
    }
    match kind {
        FORWARD => {
            // `peer` is the target; tell it where the datagram came from.
            // We relay for the nodes that registered with us: to them, and
            // from them (their answers), but not between two others.
            let from = tunnel.peer_overlay();
            if !ctx.relay.may_forward(from, peer, ctx.tick) {
                ctx.stats.relay_dropped += 1;
                return;
            }
            let (table, tick, pool) = (ctx.table, ctx.tick, ctx.output_pool);
            let forward = &mut ctx.forward;
            let mut too_big = None;
            let sent = table.with_overlay(&peer, |target| {
                let Some(dst) = target.endpoint().direct() else {
                    return false;
                };
                // too big for our tunnel to the target's path: forwarded
                // anyway (the limit may be a little low), but the sender is
                // told (see "Through Relays" in docs/wire-format.md). Beyond
                // what the tunnel ever carries, it's dropped: the target's
                // key limits assume no larger packets
                let cap = target.payload_cap();
                if RELAY_HEADER_LEN + inner.len() > cap {
                    too_big = Some(cap - RELAY_HEADER_LEN.min(cap));
                }
                if RELAY_HEADER_LEN + inner.len() > target.max_payload() {
                    return false;
                }
                if forward.is_none() {
                    *forward = Output::new(pool);
                }
                // a congestion mark on the way here travels on, inside
                // the tunnel (the outer header stays ECT(0))
                let kind = if ce { DELIVER_CE } else { DELIVER };
                forward
                    .as_mut()
                    .is_some_and(|out| push_wrapped(out, target, dst, kind, from, inner, tick))
            });
            if sent == Some(true) {
                ctx.stats.relayed += 1;
            } else {
                ctx.stats.relay_dropped += 1;
            }
            if let Some(size) = too_big
                && ctx.relay.may_report_too_big(from, peer, tick)
            {
                report_too_big(tunnel, peer, size, ctx);
            }
        }
        DELIVER | DELIVER_CE if ctx.relay.accepts(tunnel.peer_overlay(), peer) => {
            // `peer` sent it; answers go back through the same relay
            let src = Endpoint::Relay {
                relay: tunnel.peer_overlay(),
                peer,
            };
            // congestion on either hop
            let ce = ce || kind == DELIVER_CE;
            handle_datagram(src, ce, inner, output, gro, ctx);
        }
        _ => ctx.stats.relay_dropped += 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::{
        addressing::Routed,
        firewall::PeerRules,
        multicast::{Segment, Segments},
    };
    use crate::dataplane::{
        aead::{AeadAlgorithm, KEY_LEN, TAG_LEN},
        buffer::RECV_BUF_SIZE,
        pipeline::{MAX_MESSAGES, Message, Pipeline, PipelineProducer, Sink},
        tunnel::{DataTunnelParams, HEADER_LEN, OVERHEAD},
    };
    use crate::util::prefix::{Prefix, PrefixSet};
    use crate::util::reorder::Ticket;
    use crate::{dataplane::tx::SendGroup, sys::udp::ECN_ECT0};
    use arrayvec::ArrayVec;
    use crossbeam_channel::{Receiver, bounded};
    use std::sync::{Arc, Mutex};
    use zeroize::Zeroizing;

    const PEER: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
    const US: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
    const PEER_V4: Ipv4Addr = Ipv4Addr::new(10, 42, 0, 2);
    const US_V4: Ipv4Addr = Ipv4Addr::new(10, 42, 0, 1);
    const OUR_ID: TunnelId = TunnelId::from_raw(0x0000_0007);

    /// A node's IPv4 address in these tests: 10.42.0.x for fd00::x.
    fn v4(overlay: Ipv6Addr) -> Ipv4Addr {
        Ipv4Addr::new(10, 42, 0, overlay.octets()[15])
    }
    const PEER_ID: TunnelId = TunnelId::from_raw(0x0000_0009);

    /// Collects everything the drainer writes, one Vec per record.
    #[derive(Clone, Default)]
    struct CaptureSink(Arc<Mutex<Vec<Vec<u8>>>>);

    impl<'a> Sink<'a> for CaptureSink {
        fn write(
            &self,
            outputs: &mut dyn Iterator<Item = Output<'a>>,
            _streams: Option<&mut crate::dataplane::stream::StreamSender<'a>>,
        ) {
            let mut written = self.0.lock().unwrap();
            for output in outputs {
                written.extend(output.records().map(|r| r.to_vec()));
            }
        }
    }

    struct Setup {
        table: TunnelTable,
        /// The peer's side of the tunnel, for encrypting test packets.
        peer: DataTunnel,
        recv_pool: &'static BufferPool,
        output_pool: &'static BufferPool,
        pipeline: &'static Pipeline<'static>,
        producer: PipelineProducer<'static>,
        captured: CaptureSink,
        /// Datagrams forwarded as a relay.
        forwarded: CaptureSink,
        relay: &'static RelayState,
        control_tx: Sender<ControlEvent>,
        control_rx: Receiver<ControlEvent>,
        handshakes_tx: Sender<ControlEvent>,
        handshakes_rx: Receiver<ControlEvent>,
        stats: RxStats,
        addressing: &'static Addressing,
        zone_tap: Option<&'static ZoneTap>,
        serve_tap: Option<&'static ServeTap>,
        gateway_tap: Option<&'static GatewayTap>,
    }

    fn endpoint() -> Endpoint {
        Endpoint::new(
            "[2001:db8::2]:4242".parse().unwrap(),
            Some("2001:db8::1".parse().unwrap()),
        )
    }

    fn setup() -> Setup {
        setup_with(&[], crate::dataplane::firewall::PeerRules::allow_all())
    }

    /// With the peer's certificate listing `segments`, and `rules` for it.
    fn setup_with(segments: &[&str], rules: crate::dataplane::firewall::PeerRules) -> Setup {
        let k1 = Zeroizing::new([1u8; KEY_LEN]);
        let k2 = Zeroizing::new([2u8; KEY_LEN]);
        let params = |id,
                      remote_id,
                      overlay,
                      send: &Zeroizing<[u8; KEY_LEN]>,
                      recv: &Zeroizing<[u8; KEY_LEN]>| {
            DataTunnelParams {
                id,
                remote_id,
                peer_overlay: overlay,
                addresses: vec![overlay.into(), v4(overlay).into()],
                routed: vec![],
                endpoint: endpoint(),
                algorithm: AeadAlgorithm::ChaCha20Poly1305,
                send_key: send.clone(),
                recv_key: recv.clone(),
                max_ciphertext_len: 1400,
                segments: vec![],
                rules: crate::dataplane::firewall::PeerRules::allow_all(),
            }
        };
        let table = TunnelTable::new();
        table.insert(Arc::new(DataTunnel::new(DataTunnelParams {
            segments: segments.iter().map(|s| s.to_string()).collect(),
            rules,
            ..params(OUR_ID, PEER_ID, PEER, &k1, &k2)
        })));
        let peer = DataTunnel::new(params(PEER_ID, OUR_ID, US, &k2, &k1));
        let captured = CaptureSink::default();
        let forwarded = CaptureSink::default();
        let (pipeline, producer) = Pipeline::leaked(
            16,
            Box::new(captured.clone()),
            Some(Box::new(forwarded.clone())),
        );
        let (control_tx, control_rx) = bounded(16);
        let (handshakes_tx, handshakes_rx) = bounded(16);
        Setup {
            table,
            peer,
            recv_pool: BufferPool::leaked(8, RECV_BUF_SIZE),
            output_pool: BufferPool::leaked(4, crate::dataplane::buffer::OUTPUT_BUF_SIZE),
            pipeline,
            producer,
            captured,
            forwarded,
            relay: Box::leak(Box::default()),
            control_tx,
            control_rx,
            handshakes_tx,
            handshakes_rx,
            stats: RxStats::default(),
            addressing: Box::leak(Box::new(
                Addressing::own(PrefixSet::new([Prefix::host(US), Prefix::host(US_V4)]))
                    .with_networks(&[
                        Prefix::new(US.into(), 64).unwrap(),
                        Prefix::new(US_V4.into(), 24).unwrap(),
                    ]),
            )),
            zone_tap: None,
            serve_tap: None,
            gateway_tap: None,
        }
    }

    fn ipv6_packet(src: Ipv6Addr, body: &[u8]) -> Vec<u8> {
        ipv6_packet_to(src, US, body)
    }

    fn ipv6_packet_to(src: Ipv6Addr, dst: Ipv6Addr, body: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; IPV6_HEADER_LEN];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(body.len() as u16).to_be_bytes());
        p[6] = 59; // no next header
        p[7] = 64;
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        p.extend_from_slice(body);
        p
    }

    /// A relay payload: type, overlay address, length, inner datagram, and
    /// some padding.
    fn relay_payload(kind: u8, peer: Ipv6Addr, inner: &[u8]) -> Vec<u8> {
        let mut payload = vec![kind];
        payload.extend_from_slice(&peer.octets());
        payload.extend_from_slice(&(inner.len() as u16).to_le_bytes());
        payload.extend_from_slice(inner);
        payload.extend_from_slice(&[0; 5]);
        payload
    }

    /// Encrypt `payload` from the peer's side into a datagram.
    fn seal(s: &Setup, payload: &[u8]) -> Vec<u8> {
        let mut d = vec![0u8; HEADER_LEN];
        d.extend_from_slice(payload);
        d.extend_from_slice(&[0u8; TAG_LEN]);
        s.peer
            .seal(s.peer.reserve_counters(1).unwrap(), &mut d, false);
        d
    }

    /// One message per entry; entries are concatenated like GRO would if
    /// `segment_size` is given.
    fn run(s: &mut Setup, src: Endpoint, datagrams: &[Vec<u8>], segment_size: Option<usize>) {
        run_ecn(s, src, datagrams, segment_size, ECN_ECT0);
    }

    /// Like `run`, with the outer ECN field.
    fn run_ecn(
        s: &mut Setup,
        src: Endpoint,
        datagrams: &[Vec<u8>],
        segment_size: Option<usize>,
        ecn: u8,
    ) {
        let mut messages = ArrayVec::<Message, MAX_MESSAGES>::new();
        let mut push = |bytes: &[u8], seg: usize| {
            let mut buf = s.recv_pool.get().unwrap();
            buf.spare_mut()[..bytes.len()].copy_from_slice(bytes);
            buf.set_len(bytes.len());
            messages.push(Message {
                buf,
                meta: MessageMeta::Datagrams {
                    src: src.direct().expect("received from a relay"),
                    segment_size: seg as u16,
                    ecn,
                },
            });
        };
        match segment_size {
            Some(seg) => push(&datagrams.concat(), seg),
            None => datagrams.iter().for_each(|d| push(d, d.len())),
        }
        let ticket = s.producer.reserve().unwrap();
        handle(s, ticket, messages);
    }

    /// Handle the work item `ticket` of `messages`, as a worker would.
    fn handle(s: &mut Setup, ticket: Ticket, messages: ArrayVec<Message<'static>, MAX_MESSAGES>) {
        let work = Work {
            pipeline: s.pipeline,
            ticket,
            messages,
        };
        let mut ctx = RxContext {
            table: &s.table,
            relay: s.relay,
            addressing: s.addressing,
            forward: None,
            conntrack: Box::leak(Box::new(Conntrack::new(1024, 1024))),
            output_pool: s.output_pool,
            control: &s.control_tx,
            handshakes: &s.handshakes_tx,
            tick: 1,
            tun_offload: TunOffload::TcpUdp,
            stats: &mut s.stats,
            received: Default::default(),
            rule_hits: Default::default(),
            peer: Default::default(),
            inbound_run: Default::default(),
            zone_tap: s.zone_tap,
            serve_tap: s.serve_tap,
            gateway_tap: s.gateway_tap,
        };
        handle_udp_work(work, &mut ctx);
    }

    fn captured(s: &Setup) -> Vec<Vec<u8>> {
        s.captured.0.lock().unwrap().clone()
    }

    fn with_vnet_header(packet: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; VIRTIO_NET_HDR_LEN];
        r.extend_from_slice(packet);
        r
    }

    #[test]
    fn zone_replies_go_to_the_resolver() {
        use crate::dataplane::resolver::Ports;
        let mut s = setup();
        let (tx, rx) = bounded(4);
        let mut ports = Ports::new();
        ports.insert(true, false, 40000);
        s.zone_tap = Some(Box::leak(Box::new(ZoneTap::new(&[US.into()], ports, tx))));
        let udp = |src_port: u16| {
            let mut body = src_port.to_be_bytes().to_vec();
            body.extend(40000u16.to_be_bytes());
            body.extend([0, 13, 0, 0]);
            body.extend(b"reply");
            let mut p = ipv6_packet(PEER, &body);
            p[6] = 17;
            p
        };
        let (reply, other) = (udp(53), udp(54));
        let d = [seal(&s, &reply), seal(&s, &other)];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(rx.try_recv().unwrap(), reply);
        assert!(rx.try_recv().is_err());
        // the other to TUN (with its checksum partial)
        let delivered = captured(&s);
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0][VIRTIO_NET_HDR_LEN..][..42], other[..42]);
        assert_eq!((s.stats.zone_replies, s.stats.delivered), (1, 1));
    }

    #[test]
    fn dns_queries_go_to_our_own_server() {
        let mut s = setup();
        let (tx, rx) = bounded(1);
        s.serve_tap = Some(Box::leak(Box::new(ServeTap::new(tx))));
        let packet = |protocol: u8, port: u16| {
            let mut body = 40000u16.to_be_bytes().to_vec();
            body.extend(port.to_be_bytes());
            body.extend([0, 13, 0, 0]);
            body.extend(b"query");
            let mut p = ipv6_packet(PEER, &body);
            p[6] = protocol;
            p
        };
        let (query, other) = (packet(17, 53), packet(17, 54));
        let d = [seal(&s, &query), seal(&s, &other), seal(&s, &query)];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(rx.try_recv().unwrap(), query);
        // the other port to TUN; the second query found the queue full
        assert_eq!(captured(&s).len(), 1);
        let stats = (s.stats.dns_served, s.stats.dns_served_dropped);
        assert_eq!((stats, s.stats.delivered), ((1, 1), 1));
    }

    #[test]
    fn delivers_ipv6_packets() {
        let mut s = setup();
        let p1 = ipv6_packet(PEER, b"first");
        let p2 = ipv6_packet(PEER, b"second");
        let d = [seal(&s, &p1), seal(&s, &p2)];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(captured(&s), [with_vnet_header(&p1), with_vnet_header(&p2)]);
        assert_eq!(s.stats.delivered, 2);
        // buffers went back to their pools
        assert_eq!(s.recv_pool.available(), 8);
        assert_eq!(s.output_pool.available(), 4);
    }

    /// Received datagrams, one message each, for `handle`.
    fn messages(s: &Setup, datagrams: &[Vec<u8>]) -> ArrayVec<Message<'static>, MAX_MESSAGES> {
        datagrams
            .iter()
            .map(|d| {
                let mut buf = s.recv_pool.get().unwrap();
                buf.spare_mut()[..d.len()].copy_from_slice(d);
                buf.set_len(d.len());
                let Endpoint::Udp(src) = endpoint() else {
                    unreachable!()
                };
                Message {
                    buf,
                    meta: MessageMeta::Datagrams {
                        src: src.into(),
                        segment_size: d.len() as u16,
                        ecn: ECN_ECT0,
                    },
                }
            })
            .collect()
    }

    /// A packet's fragments in two work items, which finish in the wrong
    /// order: the drainer reassembles the packet once both are drained, and
    /// it goes to the sink where its last fragment was, between the packets
    /// around it. The sink only gets packets.
    #[test]
    fn fragments_are_reassembled_when_drained() {
        let mut s = setup();
        let packet = ipv6_packet(PEER, &[5; 1000]);
        let mut fragments = Vec::new();
        let mut buf = [0; 600];
        fragment::split(&packet, 3, 600, &mut buf, |f| fragments.push(f.to_vec()));
        assert_eq!(fragments.len(), 2);
        let before = ipv6_packet(PEER, b"before");
        let after = ipv6_packet(PEER, b"after");
        let first = [seal(&s, &before), seal(&s, &fragments[0])];
        let second = [seal(&s, &fragments[1]), seal(&s, &after)];
        let (t0, t1) = (s.producer.reserve().unwrap(), s.producer.reserve().unwrap());
        let m1 = messages(&s, &second);
        handle(&mut s, t1, m1);
        assert!(captured(&s).is_empty());
        let m0 = messages(&s, &first);
        handle(&mut s, t0, m0);
        assert_eq!(
            captured(&s),
            [
                with_vnet_header(&before),
                with_vnet_header(&packet),
                with_vnet_header(&after)
            ]
        );
        assert_eq!((s.stats.reassembled, s.stats.delivered), (1, 3));
        // buffers went back to their pools
        assert_eq!(s.output_pool.available(), 4);
    }

    /// A reassembled packet gets the same checks as any other.
    #[test]
    fn reassembled_packets_are_checked() {
        let mut s = setup();
        // from an address the peer may not use
        let spoofed = ipv6_packet(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9), &[5; 1000]);
        let mut fragments = Vec::new();
        let mut buf = [0; 600];
        fragment::split(&spoofed, 4, 600, &mut buf, |f| fragments.push(seal(&s, f)));
        run(&mut s, endpoint(), &fragments, None);
        assert!(captured(&s).is_empty());
        assert_eq!(s.stats.spoofed, 1);
    }

    #[test]
    fn splits_gro_messages_into_segments() {
        let mut s = setup();
        let packets: Vec<_> = (0..5u8).map(|i| ipv6_packet(PEER, &[i; 100])).collect();
        let datagrams: Vec<_> = packets.iter().map(|p| seal(&s, p)).collect();
        let segment_size = datagrams[0].len();
        // last segment shorter, as GRO allows
        let mut datagrams = datagrams;
        let short = ipv6_packet(PEER, &[9; 10]);
        datagrams.push(seal(&s, &short));
        run(&mut s, endpoint(), &datagrams, Some(segment_size));
        let mut expected: Vec<_> = packets.iter().map(|p| with_vnet_header(p)).collect();
        expected.push(with_vnet_header(&short));
        assert_eq!(captured(&s), expected);
    }

    #[test]
    fn drops_spoofed_source() {
        let mut s = setup();
        let other: Ipv6Addr = "fd00::99".parse().unwrap();
        let d = [seal(&s, &ipv6_packet(other, b"evil"))];
        run(&mut s, endpoint(), &d, None);
        assert!(captured(&s).is_empty());
        assert_eq!(s.stats.spoofed, 1);
    }

    #[test]
    fn drops_packets_not_for_us() {
        let mut s = setup();
        // e.g. the host's other addresses, or beyond it if it forwards
        let mut d = Vec::new();
        for dst in ["::1", "fd00::99", "2001:db8::1", "ff02::1"] {
            let mut p = ipv6_packet(PEER, b"evil");
            p[24..40].copy_from_slice(&dst.parse::<Ipv6Addr>().unwrap().octets());
            d.push(seal(&s, &p));
        }
        run(&mut s, endpoint(), &d, None);
        assert!(captured(&s).is_empty());
        assert_eq!(s.stats.wrong_destination, 4);
        assert_eq!(s.stats.delivered, 0);
    }

    /// UDP from the peer to `dst`:`port`, as an IPv4 packet.
    fn udp_v4_to(dst: Ipv4Addr, port: u16) -> Vec<u8> {
        let mut p = vec![0u8; IPV4_MIN_HEADER_LEN + 8 + 5];
        p[0] = 0x45;
        let len = p.len() as u16;
        p[2..4].copy_from_slice(&len.to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&v4(PEER).octets());
        p[16..20].copy_from_slice(&dst.octets());
        set_ipv4_header_checksum(&mut p);
        p[20..22].copy_from_slice(&port.to_be_bytes());
        p[22..24].copy_from_slice(&port.to_be_bytes());
        p[24..26].copy_from_slice(&13u16.to_be_bytes());
        p[28..].copy_from_slice(b"hello");
        p
    }

    const LOCALSEND: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 167);

    /// Our segment "friends" forwards LocalSend and the broadcast address.
    fn friends(s: &Setup) {
        s.addressing.set_segments(Segments(vec![Segment {
            name: "friends".into(),
            forward: vec![
                "224.0.0.167:53317".parse().unwrap(),
                "10.42.0.255".parse().unwrap(),
            ],
            open: false,
            members: vec![],
        }]));
    }

    #[test]
    fn accepts_multicast_in_shared_segments() {
        let mut s = setup_with(&["friends"], PeerRules::allow_all());
        friends(&s);
        let broadcast = Ipv4Addr::new(10, 42, 0, 255);
        let d = [
            seal(&s, &udp_v4_to(LOCALSEND, 53317)),
            seal(&s, &udp_v4_to(broadcast, 9)),
            // not forwarded: another port, or address
            seal(&s, &udp_v4_to(LOCALSEND, 53318)),
            seal(&s, &udp_v4_to(Ipv4Addr::new(224, 0, 0, 251), 5353)),
        ];
        run(&mut s, endpoint(), &d, None);
        let got = captured(&s);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0][VIRTIO_NET_HDR_LEN + 16..][..4], LOCALSEND.octets());
        assert_eq!(got[1][VIRTIO_NET_HDR_LEN + 16..][..4], broadcast.octets());
        assert_eq!(s.stats.delivered, 2);
        assert_eq!(s.stats.wrong_destination, 2);
    }

    #[test]
    fn drops_multicast_from_peers_outside_the_segment() {
        let mut s = setup_with(&["printer"], PeerRules::allow_all());
        friends(&s);
        let d = [seal(&s, &udp_v4_to(LOCALSEND, 53317))];
        run(&mut s, endpoint(), &d, None);
        assert!(captured(&s).is_empty());
        assert_eq!(s.stats.wrong_destination, 1);
    }

    #[test]
    fn multicast_counts_as_our_address_for_the_rules() {
        use crate::dataplane::firewall::{Peers, Rule, Rules};
        let rules = |port: u16| {
            Rules {
                inbound: vec![Rule {
                    protocol: crate::dataplane::firewall::Protocol::Udp,
                    port: Some(port.into()),
                    peers: Peers::All,
                    local: None,
                }],
                reject_inbound: true,
                ..Rules::default()
            }
            .for_addresses(
                &[PEER.into()],
                &[],
                &PrefixSet::new([Prefix::host(US), Prefix::host(US_V4)]),
            )
        };
        let mut s = setup_with(&["friends"], rules(53317));
        friends(&s);
        let d = [seal(&s, &udp_v4_to(LOCALSEND, 53317))];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(captured(&s).len(), 1);
        // denied: dropped, never answered with a rejection
        let mut s = setup_with(&["friends"], rules(80));
        friends(&s);
        let d = [seal(&s, &udp_v4_to(LOCALSEND, 53317))];
        run(&mut s, endpoint(), &d, None);
        assert!(captured(&s).is_empty());
        assert_eq!(s.stats.firewall, 1);
        assert_eq!(s.stats.rejected, 0);
        assert!(s.forwarded.0.lock().unwrap().is_empty());
    }

    /// An open segment lets in its members' packets to its destinations
    /// without a rule, and nothing else.
    #[test]
    fn open_segments_need_no_rule() {
        let no_rules = crate::dataplane::firewall::Rules::default().for_addresses(
            &[PEER.into()],
            &[],
            &PrefixSet::new([Prefix::host(US), Prefix::host(US_V4)]),
        );
        let run_with = |peer_segments: &[&str], packets: &[Vec<u8>]| {
            let mut s = setup_with(peer_segments, no_rules.clone());
            friends(&s);
            let mut segments = Segments::clone(&s.addressing.segments());
            segments.0[0].open = true;
            s.addressing.set_segments(segments);
            let d: Vec<_> = packets.iter().map(|p| seal(&s, p)).collect();
            run(&mut s, endpoint(), &d, None);
            (
                captured(&s).len(),
                s.stats.firewall,
                s.stats.wrong_destination,
            )
        };
        let packets = [
            udp_v4_to(LOCALSEND, 53317),
            udp_v4_to(LOCALSEND, 53318),
            // our own address, same port
            udp_v4_to(US_V4, 53317),
        ];
        assert_eq!(run_with(&["friends"], &packets), (1, 1, 1));
        assert_eq!(run_with(&["printer"], &packets), (0, 1, 2));
    }

    #[test]
    fn drops_inconsistent_ipv6_length() {
        let mut s = setup();
        let mut p = ipv6_packet(PEER, b"body");
        p[4..6].copy_from_slice(&100u16.to_be_bytes());
        let d = [seal(&s, &p)];
        run(&mut s, endpoint(), &d, None);
        assert!(captured(&s).is_empty());
        assert_eq!(s.stats.malformed, 1);
    }

    #[test]
    fn trims_padding_after_ipv6_packet() {
        let mut s = setup();
        let p = ipv6_packet(PEER, b"body");
        let mut padded = p.clone();
        padded.extend_from_slice(&[0; 7]);
        let d = [seal(&s, &padded)];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(captured(&s), [with_vnet_header(&p)]);
        // padding must be zeros
        let mut bad = padded;
        *bad.last_mut().unwrap() = 1;
        let d = [seal(&s, &bad)];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(captured(&s).len(), 1);
        assert_eq!(s.stats.malformed, 1);
    }

    #[test]
    fn padded_keepalives_and_control_messages() {
        let mut s = setup();
        // zeros only: a keepalive, not data
        let d = [seal(&s, &[0; 16])];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(s.stats, RxStats::default());
        assert_eq!(s.table.with_id(OUR_ID, |t| t.last_rx_data()), Some(0));
        // a padded control message
        let d = [seal(&s, &[0x10, 0xa0, 0, 0, 0, 0, 0, 0])];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(
            s.control_rx.try_recv().unwrap(),
            ControlEvent::Message {
                tunnel: OUR_ID.raw(),
                message: vec![0xa0, 0, 0, 0, 0, 0, 0]
            }
        );
    }

    #[test]
    fn a_peer_cant_flood_the_control_channel() {
        let mut s = setup();
        // all in one tick: a burst gets through, the rest is dropped here
        let mut events = 0;
        for _ in 0..20 {
            let d: Vec<Vec<u8>> = (0..5).map(|_| seal(&s, &[0x10, 0xa0])).collect();
            run(&mut s, endpoint(), &d, None);
            events += s.control_rx.try_iter().count();
        }
        assert_eq!(events, 64);
        assert_eq!(s.stats.control_dropped, 100 - 64);
    }

    /// An IPv4 packet (protocol 253, for experiments) with a valid header
    /// checksum.
    fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, body: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; IPV4_MIN_HEADER_LEN];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&((IPV4_MIN_HEADER_LEN + body.len()) as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 253;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        set_ipv4_header_checksum(&mut p);
        p.extend_from_slice(body);
        p
    }

    fn ipv4_checksum_valid(p: &[u8]) -> bool {
        let header_len = usize::from(p[0] & 0x0f) * 4;
        let mut sum: u32 = p[..header_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&w| u32::from(u16::from_be_bytes(w)))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum == 0xffff
    }

    #[test]
    fn delivers_ipv4_packets() {
        let mut s = setup();
        let p = ipv4_packet(PEER_V4, US_V4, b"over IPv4");
        // padding after the packet is removed
        let mut padded = p.clone();
        padded.resize(48, 0);
        let d = [seal(&s, &p), seal(&s, &padded)];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(captured(&s), [with_vnet_header(&p), with_vnet_header(&p)]);
        assert_eq!(s.stats.delivered, 2);
    }

    #[test]
    fn checks_ipv4_addresses_and_header() {
        let mut s = setup();
        let other = Ipv4Addr::new(10, 42, 0, 99);
        let mut bad_header_len = ipv4_packet(PEER_V4, US_V4, b"x");
        bad_header_len[0] = 0x44;
        let mut too_long = ipv4_packet(PEER_V4, US_V4, b"x");
        too_long[2..4].copy_from_slice(&100u16.to_be_bytes());
        let mut too_short = ipv4_packet(PEER_V4, US_V4, b"x");
        too_short[2..4].copy_from_slice(&19u16.to_be_bytes());
        let d = [
            seal(&s, &ipv4_packet(other, US_V4, b"spoofed")),
            seal(&s, &ipv4_packet(PEER_V4, other, b"not for us")),
            seal(
                &s,
                &ipv4_packet(PEER_V4, Ipv4Addr::LOCALHOST, b"not for us"),
            ),
            seal(&s, &bad_header_len),
            seal(&s, &too_long),
            seal(&s, &too_short),
            seal(&s, &[0x45; 19]),
        ];
        run(&mut s, endpoint(), &d, None);
        assert!(captured(&s).is_empty());
        assert_eq!(s.stats.spoofed, 1);
        assert_eq!(s.stats.wrong_destination, 2);
        assert_eq!(s.stats.malformed, 4);
    }

    fn routed(prefix: &str, through: bool) -> Routed {
        Routed {
            prefix: prefix.parse().unwrap(),
            through,
        }
    }

    /// A gateway's routed network may cover one that's routed through
    /// another gateway, or behind us (10.1.0.0/16 in 10.0.0.0/8): it can't
    /// send from there.
    #[test]
    fn routes_never_cover_other_networks_inside() {
        let mut s = setup();
        s.table
            .with_id(OUR_ID, |t| {
                t.set_routed(&[
                    routed("10.1.2.0/24", true),
                    routed("10.1.0.0/16", false),
                    routed("10.0.0.0/8", true),
                ])
            })
            .unwrap();
        let from = |src: [u8; 4]| ipv4_packet(Ipv4Addr::from(src), US_V4, b"routed");
        let ok = [from([10, 9, 9, 9]), from([10, 1, 2, 9])];
        let d = [
            seal(&s, &ok[0]),
            seal(&s, &from([10, 1, 9, 9])),
            seal(&s, &ok[1]),
        ];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(
            captured(&s),
            [with_vnet_header(&ok[0]), with_vnet_header(&ok[1])]
        );
        assert_eq!(s.stats.spoofed, 1);
    }

    /// A gateway's routed network may cover the overlay (10.0.0.0/8 around
    /// 10.42.0.0/24): it still can't send from other nodes' addresses.
    #[test]
    fn routes_never_cover_overlay_sources() {
        let mut s = setup();
        s.table
            .with_id(OUR_ID, |t| t.set_routed(&[routed("10.0.0.0/8", true)]))
            .unwrap();
        let behind = Ipv4Addr::new(10, 9, 9, 9);
        let other_node = Ipv4Addr::new(10, 42, 0, 99);
        let ok = [
            ipv4_packet(behind, US_V4, b"routed"),
            ipv4_packet(PEER_V4, US_V4, b"own"),
        ];
        let d = [
            seal(&s, &ok[0]),
            seal(&s, &ipv4_packet(other_node, US_V4, b"spoofed")),
            seal(&s, &ok[1]),
        ];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(
            captured(&s),
            [with_vnet_header(&ok[0]), with_vnet_header(&ok[1])]
        );
        assert_eq!(s.stats.spoofed, 1);
    }

    #[test]
    fn congestion_marks_reach_ecn_capable_ipv4_packets() {
        let mut s = setup();
        let with_ecn = |ecn: u8, body: &[u8]| {
            let mut p = ipv4_packet(PEER_V4, US_V4, body);
            set_ecn(&mut p, ecn);
            p
        };
        let d = [
            seal(&s, &with_ecn(2, b"ect0")),
            seal(&s, &with_ecn(0, b"not-ect")),
        ];
        run_ecn(&mut s, endpoint(), &d, None, ECN_CE);
        let got = captured(&s);
        assert_eq!(got, [with_vnet_header(&with_ecn(3, b"ect0"))]);
        let delivered = &got[0][VIRTIO_NET_HDR_LEN..];
        assert_eq!(delivered[1] & 3, 3);
        assert!(ipv4_checksum_valid(delivered));
        assert_eq!((s.stats.ce_marked, s.stats.ce_dropped), (1, 1));
    }

    #[test]
    fn drops_unsupported_and_reserved_types() {
        let mut s = setup();
        let d = [
            seal(&s, &[0x01; 48]),
            seal(&s, &[0xf0; 48]),
            // a relay payload, but we relay for nobody
            seal(&s, &relay_payload(0x20, PEER, &[0x20; 10])),
            // fragments of an unknown type, or with a length beyond the
            // payload
            seal(&s, &[0x32, 0, 0, 0, 0, 0, 1, 0, 0]),
            seal(&s, &[0x30; 48]),
        ];
        run(&mut s, endpoint(), &d, None);
        assert!(captured(&s).is_empty());
        assert_eq!(s.stats.unsupported, 2);
        assert_eq!(s.stats.relay_dropped, 1);
        assert_eq!(s.stats.malformed, 2);
    }

    #[test]
    fn keepalive_is_accepted_but_not_delivered() {
        let mut s = setup();
        let d = [seal(&s, &[])];
        run(&mut s, endpoint(), &d, None);
        assert!(captured(&s).is_empty());
        assert_eq!(s.stats, RxStats::default());
        let activity = s
            .table
            .with_id(OUR_ID, |t| (t.last_rx(), t.last_rx_data()))
            .unwrap();
        // counts as a sign of life, but not as data
        assert_eq!(activity, (1, 0));
    }

    #[test]
    fn forwards_control_messages_and_handshakes() {
        let mut s = setup();
        let d = [
            seal(&s, &[0x10, 0xa0]),
            vec![1, 2, 3],
            seal(&s, &[0x11, 0xa0]),
        ];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(
            s.control_rx.try_recv().unwrap(),
            ControlEvent::Message {
                tunnel: OUR_ID.raw(),
                message: vec![0xa0]
            }
        );
        // handshake packets go to their own channel
        assert_eq!(
            s.handshakes_rx.try_recv().unwrap(),
            ControlEvent::Handshake {
                src: endpoint(),
                packet: vec![1, 2, 3]
            }
        );
        // low nibble of a control message must be zero
        assert!(s.control_rx.try_recv().is_err());
        assert!(s.handshakes_rx.try_recv().is_err());
        assert_eq!(s.stats.unsupported, 1);
    }

    /// Handshake packets are unauthenticated and copied for the control
    /// thread: nothing longer than the largest one gets that far.
    #[test]
    fn drops_oversized_handshake_packets() {
        let mut s = setup();
        let largest = vec![1; MAX_PACKET_LEN];
        let d = [vec![1; MAX_PACKET_LEN + 1], largest.clone(), vec![1; 9000]];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(
            s.handshakes_rx.try_recv().unwrap(),
            ControlEvent::Handshake {
                src: endpoint(),
                packet: largest
            }
        );
        assert!(s.handshakes_rx.try_recv().is_err());
        assert_eq!(s.stats.malformed, 2);
        assert_eq!(s.stats.control_dropped, 0);
    }

    #[test]
    fn counts_bad_datagrams() {
        let mut s = setup();
        let good = seal(&s, &ipv6_packet(PEER, b"x"));
        let mut tampered = seal(&s, &ipv6_packet(PEER, b"z"));
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        let mut unknown = seal(&s, &ipv6_packet(PEER, b"y"));
        unknown[4] = 0x55;
        let d = [
            good.clone(),
            good,
            tampered,
            unknown,
            vec![OUTER_PACKET_TYPE_DATA; OVERHEAD - 1],
            vec![0x77; 40],
        ];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(s.stats.delivered, 1);
        assert_eq!(s.stats.replayed, 1);
        assert_eq!(s.stats.auth_failed, 1);
        assert_eq!(s.stats.unknown_tunnel, 1);
        assert_eq!(s.stats.malformed, 2);
    }

    #[test]
    fn queues_data_for_reserved_tunnels() {
        let mut s = setup();
        let p = ipv6_packet(PEER, b"early");
        let mut d = seal(&s, &p);
        // address the packet to a tunnel ID the responder reserved
        let reserved = TunnelId::new(5, 0);
        d[4..8].copy_from_slice(&reserved.raw().to_le_bytes());
        s.table.reserve_early(reserved, None);
        run(&mut s, endpoint(), &[d.clone()], None);
        assert_eq!((s.stats.early, s.stats.unknown_tunnel), (1, 0));
        assert!(captured(&s).is_empty());
        let queued = s.table.take_early(reserved);
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].datagram, d);
        assert_eq!(queued[0].src, endpoint());
        // without a reservation, it's dropped
        run(&mut s, endpoint(), &[d], None);
        assert_eq!(s.stats.unknown_tunnel, 1);
    }

    #[test]
    fn updates_endpoint_on_roaming() {
        let mut s = setup();
        let local = Some("2001:db8::1".parse().unwrap());
        let roamed = Endpoint::new("[2001:db8::3]:5000".parse().unwrap(), local);
        let d = [seal(&s, &ipv6_packet(PEER, b"x"))];
        run(&mut s, roamed, &d, None);
        assert_eq!(s.table.with_id(OUR_ID, |t| t.endpoint()), Some(roamed));
        // arriving at a different local address moves it, too
        let rehomed = Endpoint::new(
            roamed.remote().unwrap(),
            Some("2001:db8::99".parse().unwrap()),
        );
        let d = [seal(&s, &ipv6_packet(PEER, b"z"))];
        run(&mut s, rehomed, &d, None);
        assert_eq!(s.table.with_id(OUR_ID, |t| t.endpoint()), Some(rehomed));
        let roamed = rehomed;
        // a forged packet from elsewhere does not move the endpoint
        let mut forged = seal(&s, &ipv6_packet(PEER, b"y"));
        forged[HEADER_LEN] ^= 1;
        run(&mut s, endpoint(), &[forged], None);
        assert_eq!(s.table.with_id(OUR_ID, |t| t.endpoint()), Some(roamed));
    }

    /// A packet whose original got lost stays fresh within the replay
    /// window; a recorded copy of it must not redirect the tunnel once
    /// newer packets arrived.
    #[test]
    fn only_the_newest_packet_moves_the_endpoint() {
        let mut s = setup();
        let attacker = Endpoint::new("[2001:db8::66]:5000".parse().unwrap(), None);
        let lost = seal(&s, &ipv6_packet(PEER, b"lost"));
        let newer = seal(&s, &ipv6_packet(PEER, b"newer"));
        run(&mut s, endpoint(), &[newer], None);
        run(&mut s, attacker, &[lost], None);
        // delivered, it's an authentic packet, but the tunnel stays
        assert_eq!(s.stats.replayed, 0);
        assert_eq!(s.table.with_id(OUR_ID, |t| t.endpoint()), Some(endpoint()));
        // a newer one still moves it
        let d = [seal(&s, &ipv6_packet(PEER, b"x"))];
        run(&mut s, attacker, &d, None);
        assert_eq!(s.table.with_id(OUR_ID, |t| t.endpoint()), Some(attacker));
    }

    #[test]
    fn probes_are_answered_but_dont_move_the_endpoint() {
        let mut s = setup();
        let before = s.table.with_id(OUR_ID, |t| t.endpoint());
        let elsewhere = Endpoint::new("[2001:db8::3]:5000".parse().unwrap(), None);
        let d = [seal(&s, &[0x10, 0xa1, 0x00, 0x08])];
        run(&mut s, elsewhere, &d, None);
        assert_eq!(s.table.with_id(OUR_ID, |t| t.endpoint()), before);
        assert_eq!(
            s.control_rx.try_recv().unwrap(),
            ControlEvent::Probe {
                tunnel: OUR_ID.raw(),
                src: elsewhere,
                seq: None,
            }
        );
        // a Probe isn't data
        assert_eq!(s.table.with_id(OUR_ID, |t| t.last_rx_data()), Some(0));
        assert!(captured(&s).is_empty());
    }

    #[test]
    fn padded_probes_carry_their_sequence_number() {
        use crate::controlplane::message::Message;
        let mut s = setup();
        let mut probe = Message::Probe { seq: Some(42) }.encode();
        probe.resize(1200, 0);
        let d = [seal(&s, &probe)];
        let src = s.table.with_id(OUR_ID, |t| t.endpoint()).unwrap();
        run(&mut s, src, &d, None);
        assert_eq!(
            s.control_rx.try_recv().unwrap(),
            ControlEvent::Probe {
                tunnel: OUR_ID.raw(),
                src,
                seq: Some(42),
            }
        );
    }

    #[test]
    fn probe_acks_go_to_the_control_thread_but_arent_data() {
        use crate::controlplane::message::Message;
        let mut s = setup();
        let d = [seal(&s, &Message::ProbeAck { seq: 7 }.encode())];
        let src = s.table.with_id(OUR_ID, |t| t.endpoint()).unwrap();
        run(&mut s, src, &d, None);
        assert!(matches!(
            s.control_rx.try_recv().unwrap(),
            ControlEvent::Message { .. }
        ));
        assert_eq!(s.table.with_id(OUR_ID, |t| t.last_rx_data()), Some(0));
        assert!(s.table.with_id(OUR_ID, |t| t.last_rx()).unwrap() > 0);
    }

    #[test]
    fn drops_work_when_output_pool_is_empty() {
        let mut s = setup();
        let held: Vec<_> = (0..4).map(|_| s.output_pool.get().unwrap()).collect();
        let d = [seal(&s, &ipv6_packet(PEER, b"x"))];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(s.stats.no_space, 1);
        drop(held);
        // the ring moved past the dropped ticket
        let d = [seal(&s, &ipv6_packet(PEER, b"y"))];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(captured(&s).len(), 1);
    }

    /// An IPv6 packet from the peer with this ECN field.
    fn with_ecn(ecn: u8, body: &[u8]) -> Vec<u8> {
        let mut p = ipv6_packet(PEER, body);
        set_ecn(&mut p, ecn);
        p
    }

    #[test]
    fn congestion_marks_reach_ecn_capable_packets() {
        let mut s = setup();
        // ECT(0), ECT(1), Not-ECT inside; all arrive marked CE outside
        let d = [
            seal(&s, &with_ecn(2, b"ect0")),
            seal(&s, &with_ecn(1, b"ect1")),
            seal(&s, &with_ecn(0, b"not-ect")),
        ];
        run_ecn(&mut s, endpoint(), &d, None, ECN_CE);
        let got = captured(&s);
        assert_eq!(
            got,
            [
                with_vnet_header(&with_ecn(3, b"ect0")),
                with_vnet_header(&with_ecn(3, b"ect1")),
            ]
        );
        assert_eq!((s.stats.ce_marked, s.stats.ce_dropped), (2, 1));
        // without a mark outside, nothing changes inside
        let d = [
            seal(&s, &with_ecn(0, b"plain")),
            seal(&s, &with_ecn(2, b"ect")),
        ];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(
            captured(&s)[2..],
            [
                with_vnet_header(&with_ecn(0, b"plain")),
                with_vnet_header(&with_ecn(2, b"ect")),
            ]
        );
    }

    #[test]
    fn relays_pass_congestion_marks_on() {
        let mut s = setup();
        // we relay for the target T, which registered with us
        const TARGET: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 3);
        let mut params = DataTunnelParams {
            id: TunnelId::from_raw(21),
            remote_id: TunnelId::from_raw(23),
            peer_overlay: TARGET,
            addresses: vec![TARGET.into()],
            routed: vec![],
            endpoint: endpoint(),
            algorithm: AeadAlgorithm::ChaCha20Poly1305,
            send_key: Zeroizing::new([5; KEY_LEN]),
            recv_key: Zeroizing::new([6; KEY_LEN]),
            max_ciphertext_len: 1400,
            segments: vec![],
            rules: crate::dataplane::firewall::PeerRules::allow_all(),
        };
        params.endpoint = "[2001:db8::3]:4242"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into();
        let target = Arc::new(DataTunnel::new(params));
        s.table.insert(target.clone());
        s.table.route(target);
        s.relay.targets.pin().insert(TARGET);
        let forward = |inner: &[u8]| relay_payload(crate::dataplane::relay::FORWARD, TARGET, inner);
        let d = [seal(&s, &forward(b"marked"))];
        run_ecn(&mut s, endpoint(), &d, None, ECN_CE);
        let d = [seal(&s, &forward(b"unmarked"))];
        run_ecn(&mut s, endpoint(), &d, None, ECN_ECT0);
        assert_eq!(s.stats.relayed, 2);
        // the mark travels inside the tunnel to the target, as the type
        // of the relay payload
        let target_side = DataTunnel::new(DataTunnelParams {
            id: TunnelId::from_raw(23),
            remote_id: TunnelId::from_raw(21),
            peer_overlay: US,
            addresses: vec![US.into()],
            routed: vec![],
            endpoint: endpoint(),
            algorithm: AeadAlgorithm::ChaCha20Poly1305,
            send_key: Zeroizing::new([6; KEY_LEN]),
            recv_key: Zeroizing::new([5; KEY_LEN]),
            max_ciphertext_len: 1400,
            segments: vec![],
            rules: crate::dataplane::firewall::PeerRules::allow_all(),
        });
        let forwarded = s.forwarded.0.lock().unwrap();
        let kinds: Vec<u8> = forwarded
            .iter()
            .map(|r| {
                let mut datagram = SendGroup::parse(r).datagrams.to_vec();
                target_side.open(&mut datagram).unwrap()[0]
            })
            .collect();
        assert_eq!(kinds, [DELIVER_CE, DELIVER]);
    }

    /// A relayed datagram larger than the target's tunnel ever carries is
    /// dropped: the target tunnel's key limits assume no larger packets.
    #[test]
    fn relays_drop_what_the_target_tunnel_never_carries() {
        let mut s = setup();
        const TARGET: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 3);
        let target = Arc::new(DataTunnel::new(DataTunnelParams {
            id: TunnelId::from_raw(21),
            remote_id: TunnelId::from_raw(23),
            peer_overlay: TARGET,
            addresses: vec![TARGET.into()],
            routed: vec![],
            endpoint: "[2001:db8::3]:4242"
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .into(),
            algorithm: AeadAlgorithm::ChaCha20Poly1305,
            send_key: Zeroizing::new([5; KEY_LEN]),
            recv_key: Zeroizing::new([6; KEY_LEN]),
            max_ciphertext_len: 600,
            segments: vec![],
            rules: crate::dataplane::firewall::PeerRules::allow_all(),
        }));
        s.table.insert(target.clone());
        s.table.route(target);
        s.relay.targets.pin().insert(TARGET);
        let forward = |inner: &[u8]| relay_payload(crate::dataplane::relay::FORWARD, TARGET, inner);
        let d = [seal(&s, &forward(&[1; 900]))];
        run(&mut s, endpoint(), &d, None);
        assert_eq!((s.stats.relayed, s.stats.relay_dropped), (0, 1));
        let d = [seal(&s, &forward(&[1; 400]))];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(s.stats.relayed, 1);
    }

    /// A relay can't nest late datagrams of its own tunnel in each other,
    /// which would have us recurse for each.
    #[test]
    fn relayed_datagrams_dont_nest() {
        let mut s = setup();
        s.relay.ours.store(vec![PEER].into());
        // the innermost has the lowest counter, so none of them is the
        // newest, which would move the endpoint to the relay
        let mut datagram = Vec::new();
        for counter in 0..3 {
            let payload = match counter {
                0 => ipv6_packet(PEER, b"hi"),
                _ => relay_payload(DELIVER, PEER, &datagram),
            };
            datagram = vec![0u8; HEADER_LEN];
            datagram.extend_from_slice(&payload);
            datagram.extend_from_slice(&[0u8; TAG_LEN]);
            assert_eq!(s.peer.reserve_counters(1), Some(counter));
            s.peer.seal(counter, &mut datagram, counter < 2);
        }
        run(&mut s, endpoint(), &[datagram], None);
        assert!(captured(&s).is_empty());
        assert_eq!(s.stats.relay_dropped, 1);
    }

    #[test]
    fn relays_must_name_the_tunnels_peer() {
        let mut s = setup();
        // PEER is our relay, and Q a peer with a direct tunnel
        const Q: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 3);
        const OTHER: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 4);
        s.relay.ours.store(vec![PEER].into());
        let params = |id, remote_id, peer_overlay, send: u8, recv: u8| DataTunnelParams {
            id: TunnelId::from_raw(id),
            remote_id: TunnelId::from_raw(remote_id),
            peer_overlay,
            addresses: vec![peer_overlay.into()],
            routed: vec![],
            endpoint: "[2001:db8::3]:4242"
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .into(),
            algorithm: AeadAlgorithm::ChaCha20Poly1305,
            send_key: Zeroizing::new([send; KEY_LEN]),
            recv_key: Zeroizing::new([recv; KEY_LEN]),
            max_ciphertext_len: 1400,
            segments: vec![],
            rules: crate::dataplane::firewall::PeerRules::allow_all(),
        };
        let ours = Arc::new(DataTunnel::new(params(21, 23, Q, 5, 6)));
        let direct = ours.endpoint();
        s.table.insert(ours);
        let q_side = DataTunnel::new(params(23, 21, US, 6, 5));
        // Q's data packet, with the relayed flag as given
        let q_packet = |relayed: bool| {
            let mut inner = vec![0u8; HEADER_LEN];
            inner.extend_from_slice(&ipv6_packet_to(Q, US, b"hi"));
            inner.extend_from_slice(&[0u8; TAG_LEN]);
            q_side.seal(q_side.reserve_counters(1).unwrap(), &mut inner, relayed);
            inner
        };
        // ... delivered by the relay under the name `sender`
        let deliver_flagged =
            |sender: Ipv6Addr, relayed: bool| relay_payload(DELIVER, sender, &q_packet(relayed));
        let deliver = |sender: Ipv6Addr| deliver_flagged(sender, true);
        let tunnel_endpoint = |s: &Setup| s.table.with_id(TunnelId::from_raw(21), |t| t.endpoint());

        // a wrong name: dropped, before decryption, and the path stays
        let d = [seal(&s, &deliver(OTHER))];
        run(&mut s, endpoint(), &d, None);
        assert!(captured(&s).is_empty());
        assert_eq!(s.stats.relay_dropped, 1);
        assert_eq!(s.stats.auth_failed + s.stats.replayed, 0);
        assert_eq!(tunnel_endpoint(&s), Some(direct));

        // the relayed flag must match how the packet arrived: a relay can't
        // pass off a direct packet as relayed, nor send a relayed one
        // directly. Both are dropped before decryption, and don't roam.
        let d = [seal(&s, &deliver_flagged(Q, false))];
        run(&mut s, endpoint(), &d, None);
        let d = [q_packet(true)];
        run(&mut s, endpoint(), &d, None);
        assert!(captured(&s).is_empty());
        assert_eq!(s.stats.wrong_path, 2);
        assert_eq!(s.stats.auth_failed + s.stats.replayed, 0);
        assert_eq!(tunnel_endpoint(&s), Some(direct));

        // the right name: delivered, and the tunnel roams to the relay
        let d = [seal(&s, &deliver(Q))];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(captured(&s).len(), 1);
        assert_eq!(
            tunnel_endpoint(&s),
            Some(Endpoint::Relay {
                relay: PEER,
                peer: Q
            })
        );

        // a mark on the way to the relay, as DELIVER_CE, or on the way
        // from it, outside: both reach ECN-capable packets
        let marked = |ecn: u8| {
            let mut packet = ipv6_packet_to(Q, US, b"ecn");
            set_ecn(&mut packet, ecn);
            let mut inner = vec![0u8; HEADER_LEN];
            inner.extend_from_slice(&packet);
            inner.extend_from_slice(&[0u8; TAG_LEN]);
            q_side.seal(q_side.reserve_counters(1).unwrap(), &mut inner, true);
            inner
        };
        let d = [
            seal(&s, &relay_payload(DELIVER_CE, Q, &marked(ECN_ECT0))),
            seal(&s, &relay_payload(DELIVER_CE, Q, &marked(ECN_NOT_ECT))),
            seal(&s, &relay_payload(DELIVER, Q, &marked(ECN_ECT0))),
        ];
        run(&mut s, endpoint(), &d, None);
        let d = [seal(&s, &relay_payload(DELIVER, Q, &marked(ECN_ECT0)))];
        run_ecn(&mut s, endpoint(), &d, None, ECN_CE);
        let got: Vec<u8> = captured(&s)[1..]
            .iter()
            .map(|p| ecn(&p[VIRTIO_NET_HDR_LEN..]))
            .collect();
        assert_eq!(got, [ECN_CE, ECN_ECT0, ECN_CE]);
        assert_eq!((s.stats.ce_marked, s.stats.ce_dropped), (2, 1));
        // forward with a mark makes no sense: invalid, like 0x24 and above
        let d = [
            seal(&s, &relay_payload(0x22, Q, &marked(ECN_ECT0))),
            seal(&s, &relay_payload(0x24, Q, &marked(ECN_ECT0))),
        ];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(captured(&s).len(), 4);
    }

    #[test]
    fn rejections_are_answered_through_the_tunnel() {
        let mut s = setup();
        let rejecting = crate::dataplane::firewall::Rules {
            reject_inbound: true,
            ..Default::default()
        };
        s.table
            .with_id(OUR_ID, |t| t.set_rules(rejecting.for_peer(PEER, &[])))
            .unwrap();
        let p = ipv6_packet(PEER, b"not allowed");
        let d = [seal(&s, &p)];
        run(&mut s, endpoint(), &d, None);
        assert!(captured(&s).is_empty());
        assert_eq!((s.stats.firewall, s.stats.rejected), (1, 1));
        // the answer went back to the peer, through our tunnel
        let forwarded = s.forwarded.0.lock().unwrap();
        assert_eq!(forwarded.len(), 1);
        let group = SendGroup::parse(&forwarded[0]);
        let mut datagram = group.datagrams.to_vec();
        let answer = s.peer.open(&mut datagram).expect("the peer can decrypt");
        assert_eq!(&answer[8..24], &US.octets());
        assert_eq!(&answer[24..40], &PEER.octets());
        // Destination Unreachable, administratively prohibited
        assert_eq!((answer[6], answer[40], answer[41]), (58, 1, 1));
        assert_eq!(&answer[48..48 + p.len()], &p[..]);
        // padded to a multiple of 16
        assert_eq!(answer.len() % 16, 0);
        assert!(answer[48 + p.len()..].iter().all(|&b| b == 0));
    }

    #[test]
    fn ipv4_rejections_are_answered_with_icmpv4() {
        let mut s = setup();
        let rejecting = crate::dataplane::firewall::Rules {
            reject_inbound: true,
            ..Default::default()
        };
        s.table
            .with_id(OUR_ID, |t| t.set_rules(rejecting.for_peer(PEER, &[])))
            .unwrap();
        let p = ipv4_packet(PEER_V4, US_V4, b"not allowed");
        let d = [seal(&s, &p)];
        run(&mut s, endpoint(), &d, None);
        assert_eq!((s.stats.firewall, s.stats.rejected), (1, 1));
        let forwarded = s.forwarded.0.lock().unwrap();
        let group = SendGroup::parse(&forwarded[0]);
        let mut datagram = group.datagrams.to_vec();
        let answer = s.peer.open(&mut datagram).expect("the peer can decrypt");
        assert_eq!(&answer[12..16], &US_V4.octets());
        assert_eq!(&answer[16..20], &PEER_V4.octets());
        // Destination Unreachable, communication administratively prohibited
        assert_eq!((answer[9], answer[20], answer[21]), (1, 3, 13));
        assert_eq!(&answer[28..28 + p.len()], &p[..]);
    }
}
