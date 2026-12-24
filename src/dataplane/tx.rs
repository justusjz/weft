//! Send path: packets read from TUN → encrypted UDP datagrams.
//!
//! Every TUN read starts with a virtio-net header. If it's a TSO/USO
//! superpacket, it is cut into segments (fixing up headers) directly into
//! the output buffer, leaving room for our header in front of each segment.
//! TCP and UDP checksums the kernel left to us stay partial (see `segment`),
//! unless extension headers come first; then `segment::split_complete` and
//! `finish_checksum` complete them. Each segment is then encrypted in place,
//! with counters reserved once per superpacket.
//!
//! The output consists of send groups, one record each: a send header
//! (destination and segment size) followed by datagrams of exactly that
//! size, except possibly the last. The UDP sink sends each group with a
//! single `sendmsg` using UDP GSO (`UDP_SEGMENT`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::dataplane::addressing::Addressing;
use crate::dataplane::{
    endpoint::{Direct, Endpoint, StreamId, UdpEndpoint},
    firewall::{Conntrack, RuleHits, Sides, Verdict, multicast_hit, outbound_hit},
    fragment,
    icmp::{self, IPV6_MIN_MTU},
    multicast::{MAX_MEMBERS, udp_port},
    relay::{FORWARD, Hop, seal_for_relay, with_hop},
    resolver::ResolverTap,
};
use crate::{controlplane::cert::MAX_SEGMENTS as MAX_OWN_SEGMENTS, util::prefix::to_mapped};

use arrayvec::ArrayVec;
use crossbeam_channel::Sender;

use crate::dataplane::{
    buffer::{self, BufferPool},
    pending::PendingTable,
    pipeline::{ControlEvent, MessageMeta, Output, Work},
    rx::VIRTIO_NET_HDR_LEN,
    segment::{self, IPPROTO_TCP, IPPROTO_UDP, Transport},
    table::TunnelTable,
    tunnel::{DataTunnel, HEADER_LEN, OVERHEAD, padded_len},
    vnet::{
        VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_ECN, VIRTIO_NET_HDR_GSO_NONE,
        VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_HDR_GSO_UDP_L4,
        VirtioNetHdr,
    },
};

const IPV6_HEADER_LEN: usize = 40;
const IPV4_MIN_HEADER_LEN: usize = 20;

/// Length of the send header in front of every send group:
///
/// | Offset | Size | Field                                         |
/// |--------|------|-----------------------------------------------|
/// | 0      | 1    | destination family: 4 or 6                    |
/// | 1      | 2    | destination port (LE)                         |
/// | 3      | 16   | destination address (IPv4 in the first four)  |
/// | 19     | 2    | segment size (LE)                             |
/// | 21     | 1    | local address family: 0 (none), 4 or 6        |
/// | 22     | 1    | flags: 1 = no GSO (send datagrams one by one) |
/// | 23     | 1    | reserved (0)                                  |
/// | 24     | 16   | local address (IPv4 in the first four)        |
pub const SEND_HEADER_LEN: usize = 40;
/// The kernel's limit on segments per UDP GSO send.
const MAX_GSO_SEGMENTS: usize = 64;
/// The largest UDP payload of a single GSO send (IPv4: 65535 minus IP
/// and UDP headers; IPv6 allows slightly more, we use the smaller limit).
pub(crate) const MAX_GSO_BYTES: usize = 65_507;
/// Upper bound on segments per superpacket. A 64 KiB superpacket only
/// exceeds this with absurdly small segment sizes; those are dropped.
const MAX_SEGMENTS: usize = 1024;
/// Upper bound on send groups per superpacket.
const MAX_GROUPS: usize = 32;

/// A send group, as parsed by the UDP sink from an output record.
#[derive(Debug, PartialEq, Eq)]
pub struct SendGroup<'a> {
    pub dst: Direct,
    /// The size of every datagram except possibly the last.
    pub segment_size: u16,
    /// The datagrams, back to back.
    pub datagrams: &'a [u8],
    /// Whether they may be sent with GSO. Relayed datagrams may exceed the
    /// path MTU, which the kernel rejects for GSO (but fragments otherwise).
    pub gso: bool,
}

impl<'a> SendGroup<'a> {
    pub fn parse(record: &'a [u8]) -> SendGroup<'a> {
        let (header, datagrams) = record.split_at(SEND_HEADER_LEN);
        let port = u16::from_le_bytes([header[1], header[2]]);
        let ip = |family: u8, addr: &[u8]| {
            let addr: [u8; 16] = addr.try_into().unwrap();
            match family {
                4 => Some(IpAddr::from([addr[0], addr[1], addr[2], addr[3]])),
                6 => Some(IpAddr::from(addr)),
                _ => None,
            }
        };
        let dst = if header[0] == FAMILY_STREAM {
            Direct::Stream(StreamId(u64::from_le_bytes(
                header[3..11].try_into().unwrap(),
            )))
        } else {
            let remote = SocketAddr::new(ip(header[0], &header[3..19]).unwrap(), port);
            Direct::Udp(UdpEndpoint::new(remote, ip(header[21], &header[24..40])))
        };
        SendGroup {
            dst,
            gso: header[22] & SEND_FLAG_NO_GSO == 0,
            segment_size: u16::from_le_bytes([header[19], header[20]]),
            datagrams,
        }
    }
}

const SEND_FLAG_NO_GSO: u8 = 1;
/// The "address family" of a send group to a WebSocket connection, whose
/// number follows in place of the address.
const FAMILY_STREAM: u8 = b'S';

/// Mark a send group as not to be sent with GSO.
pub(crate) fn disable_gso(header: &mut [u8]) {
    header[22] |= SEND_FLAG_NO_GSO;
}

pub(crate) fn write_send_header(header: &mut [u8], dst: Direct, segment_size: usize) {
    fn write_ip(family: &mut u8, addr: &mut [u8], ip: IpAddr) {
        match ip {
            IpAddr::V4(ip) => {
                *family = 4;
                addr[..4].copy_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                *family = 6;
                addr.copy_from_slice(&ip.octets());
            }
        }
    }
    header.fill(0);
    header[19..21].copy_from_slice(&(segment_size as u16).to_le_bytes());
    let dst = match dst {
        Direct::Udp(udp) => udp,
        Direct::Stream(StreamId(id)) => {
            header[0] = FAMILY_STREAM;
            header[3..11].copy_from_slice(&id.to_le_bytes());
            return;
        }
    };
    let (family, rest) = header.split_first_mut().unwrap();
    write_ip(family, &mut rest[2..18], dst.remote.ip());
    header[1..3].copy_from_slice(&dst.remote.port().to_le_bytes());
    if let Some(local) = dst.local {
        let (family, rest) = header[21..].split_first_mut().unwrap();
        write_ip(family, &mut rest[2..18], local);
    }
}

crate::util::counters::counters! {
    /// Per-worker counters for the send path, like `RxStats`.
    pub struct TxStats, shared as SharedTxStats {
        /// Datagrams encrypted (one per segment).
        pub sent: u64,
        /// Packets queued because there's no tunnel yet.
        pub pending: u64,
        /// Packets dropped because the pending queue was full or out of buffers.
        pub pending_dropped: u64,
        /// Invalid virtio-net header or IP packet.
        pub malformed: u64,
        /// Source address isn't one of ours.
        pub bad_source: u64,
        /// Neither IPv4 nor IPv6.
        pub unsupported: u64,
        /// To a multicast or broadcast address.
        pub not_unicast: u64,
        /// The tunnel is closed or reached its packet limit.
        pub closed: u64,
        /// Output buffer pool exhausted or output full.
        pub no_space: u64,
        pub control_dropped: u64,
        /// Dropped by the outbound firewall.
        pub firewall: u64,
        /// Relayed tunnel, but no tunnel to its relay.
        pub no_relay: u64,
        /// Too large for the tunnel's path (see `Hop::payload_cap`): answered
        /// with Packet Too Big (ICMPv4: Fragmentation Needed), or dropped if
        /// it's an IPv4 superpacket that may be fragmented.
        pub too_big: u64,
        /// Packets fragmented for the tunnel's path: IPv4 packets into IPv4
        /// fragments, IPv6 packets (or segments) into fragments of the tunnel.
        pub fragmented: u64,
        /// Rejections answered (also counted as `firewall`).
        pub rejected: u64,
        /// Packets to Weft's own DNS resolver, handed to it.
        pub resolver: u64,
        /// Packets to the resolver dropped: its queue was full, they
        /// were superpackets or had a broken partial checksum, or they
        /// didn't come from one of our own addresses.
        pub resolver_dropped: u64,
    }
}

pub struct TxContext<'a, 'p> {
    pub table: &'a TunnelTable,
    pub conntrack: &'a Conntrack,
    pub pending: &'a PendingTable<'p>,
    pub output_pool: &'p BufferPool,
    pub control: &'a Sender<ControlEvent>,
    /// Our own addresses and served networks (packets from TUN must come
    /// from one of them), and routes.
    pub addressing: &'a Addressing,
    /// Packets back to TUN (Packet Too Big), taken from the pool when the
    /// first one comes up.
    pub side: Option<Output<'p>>,
    /// Where superpackets are cut into segments before they are sent in
    /// fragments (see `send_ipv6_fragments`): `FRAGMENT_SCRATCH` bytes,
    /// allocated once per worker.
    pub scratch: &'a mut [u8],
    pub tick: u64,
    pub stats: &'a mut TxStats,
    /// What the firewall rules let out.
    pub rule_hits: RuleHits,
    /// With `[dns] resolver`: the resolver's packets go there.
    pub resolver: Option<&'a ResolverTap>,
}

/// Size of `TxContext::scratch`: a superpacket of 64 KiB, plus the headers
/// repeated for each segment (larger ones are dropped).
pub const FRAGMENT_SCRATCH: usize = 128 * 1024;

/// Process a work item of TUN messages and complete it in its pipeline.
pub fn handle_tun_work<'p>(work: Work<'_, 'p>, ctx: &mut TxContext<'_, 'p>) {
    let Work {
        pipeline,
        ticket,
        mut messages,
    } = work;
    let Some(mut output) = Output::new(ctx.output_pool) else {
        // see handle_udp_work: waiting could deadlock
        ctx.stats.no_space += messages.len() as u64;
        pipeline.complete(ticket, None);
        return;
    };
    for message in messages.iter_mut() {
        debug_assert!(matches!(message.meta, MessageMeta::Tun));
        process_tun_message(&mut message.buf, &mut output, ctx);
    }
    buffer::recycle(messages.into_iter().map(|m| m.buf));
    pipeline.complete_with_side(ticket, Some(output), ctx.side.take());
}

enum IpError {
    Malformed,
    Unsupported,
}

/// The source and destination address of an IPv4 or IPv6 packet from TUN,
/// if its header is complete.
fn ip_addresses(packet: &[u8]) -> Result<(IpAddr, IpAddr), IpError> {
    match packet.first().map(|b| b >> 4) {
        Some(6) if packet.len() >= IPV6_HEADER_LEN => {
            // a packet shorter than its header says would arrive extended
            // by the padding's zeros (0: a jumbogram's length is elsewhere)
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if IPV6_HEADER_LEN + payload_len > packet.len() {
                return Err(IpError::Malformed);
            }
            let src = Ipv6Addr::from_octets(packet[8..24].try_into().unwrap());
            let dst = Ipv6Addr::from_octets(packet[24..40].try_into().unwrap());
            Ok((src.into(), dst.into()))
        }
        Some(4) if packet.len() >= IPV4_MIN_HEADER_LEN => {
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if header_len < IPV4_MIN_HEADER_LEN
                || header_len > packet.len()
                || total_len > packet.len()
            {
                return Err(IpError::Malformed);
            }
            let src: [u8; 4] = packet[12..16].try_into().unwrap();
            let dst: [u8; 4] = packet[16..20].try_into().unwrap();
            Ok((Ipv4Addr::from(src).into(), Ipv4Addr::from(dst).into()))
        }
        Some(4 | 6) | None => Err(IpError::Malformed),
        Some(_) => Err(IpError::Unsupported),
    }
}

/// Whether a packet is IPv4 without Don't Fragment: routers must fragment
/// it rather than answer that it's too big.
fn may_fragment(packet: &[u8]) -> bool {
    packet[0] >> 4 == 4 && packet[6] & 0x40 == 0
}

/// Fragment an IPv4 packet that's too big for `hop` into fragments of at
/// most `limit` bytes, and send them. Fragments carry complete checksums,
/// since the transport checksum covers the reassembled packet. Superpackets
/// are dropped: the kernel only builds them for TCP, which always sets
/// Don't Fragment, and UDP with segmentation offload, which normally does.
fn send_fragments(
    tunnel: &DataTunnel,
    hop: &Hop,
    limit: usize,
    hdr: &VirtioNetHdr,
    packet: &mut [u8],
    output: &mut Output,
    stats: &mut TxStats,
) -> Option<usize> {
    if hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN != VIRTIO_NET_HDR_GSO_NONE {
        stats.too_big += 1;
        return None;
    }
    if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0
        && !finish_checksum(packet, hdr.csum_start.into(), hdr.csum_offset.into())
    {
        stats.malformed += 1;
        return None;
    }
    let mut sent = 0;
    let valid = segment::fragment_ipv4(packet, limit, |fragment| {
        sent += send_via(tunnel, hop, limit, &PLAIN, fragment, output, stats).unwrap_or(0);
    });
    if !valid {
        stats.malformed += 1;
        return None;
    }
    stats.fragmented += 1;
    (sent > 0).then_some(sent)
}

/// A virtio-net header for a single packet with complete checksums.
const PLAIN: VirtioNetHdr = VirtioNetHdr {
    flags: 0,
    gso_type: VIRTIO_NET_HDR_GSO_NONE,
    hdr_len: 0,
    gso_size: 0,
    csum_start: 0,
    csum_offset: 0,
};

/// Fragments carry at least this much data: a smaller limit is a broken
/// path rather than a small one (path MTU discovery never goes below 461
/// bytes through a relay).
const MIN_FRAGMENT_DATA: usize = 256;

/// Send an IPv6 packet of at most 1280 bytes that's too big for `hop` in
/// fragments of at most `limit` bytes; a superpacket is cut into segments
/// first, which are sent in fragments each. Checksums the kernel left
/// partial stay partial: the receiver reassembles the packet before it
/// looks at it (see "Payload" in docs/wire-format.md).
fn send_ipv6_fragments(
    tunnel: &DataTunnel,
    hop: &Hop,
    limit: usize,
    segments: Segments,
    packet: &mut [u8],
    output: &mut Output,
    stats: &mut TxStats,
) -> Option<usize> {
    let Segments { hdr, scratch } = segments;
    let mut sent = 0;
    let mut fragment_packet = |packet: &[u8], output: &mut Output, stats: &mut TxStats| {
        let mut buf = [0; fragment::HEADER_LEN + fragment::MAX_PACKET];
        let limit = limit.min(buf.len());
        let id = tunnel.next_fragment_id();
        fragment::split(packet, id, limit, &mut buf, |f| {
            sent += send_via(tunnel, hop, limit, &PLAIN, f, output, stats).unwrap_or(0);
        });
        stats.fragmented += 1;
    };
    let partial = partial_checksum(hdr, packet);
    if hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN == VIRTIO_NET_HDR_GSO_NONE {
        if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0
            && partial.is_none()
            && !finish_checksum(packet, hdr.csum_start.into(), hdr.csum_offset.into())
        {
            stats.malformed += 1;
            return None;
        }
        fragment_packet(packet, output, stats);
    } else {
        // a superpacket: cut into segments of at most 1280 bytes first
        let Some(split) = Split::of(hdr, packet, partial) else {
            stats.malformed += 1;
            return None;
        };
        let hdr_len = split.transport().headers_len();
        let gso_size = usize::from(hdr.gso_size);
        if gso_size == 0 || hdr_len >= packet.len() {
            stats.malformed += 1;
            return None;
        }
        let segments = (packet.len() - hdr_len).div_ceil(gso_size);
        if segments > MAX_SEGMENTS {
            stats.malformed += 1;
            return None;
        }
        let slot = hdr_len + gso_size;
        let Some(scratch) = scratch.get_mut(..segments * slot) else {
            stats.malformed += 1;
            return None;
        };
        let mut slots: ArrayVec<&mut [u8], MAX_SEGMENTS> = scratch.chunks_mut(slot).collect();
        let mut sizes = [0usize; MAX_SEGMENTS];
        if split.run(packet, gso_size, &mut slots, &mut sizes, 0) != Some(segments) {
            stats.malformed += 1;
            return None;
        }
        for (segment, &size) in slots.iter().zip(&sizes) {
            fragment_packet(&segment[..size], output, stats);
        }
    }
    (sent > 0).then_some(sent)
}

/// A packet's virtio-net header, and where to cut it into segments if it's
/// a superpacket (see `TxContext::scratch`).
struct Segments<'a> {
    hdr: &'a VirtioNetHdr,
    scratch: &'a mut [u8],
}

/// How to cut a superpacket: at a transport header right after the IP
/// header, leaving checksums partial, or after IPv6 extension headers,
/// completing them (see `segment`).
#[derive(Clone, Copy)]
enum Split {
    Partial(Transport),
    Complete(Transport),
}

impl Split {
    /// `None` if the superpacket is malformed, or its virtio-net header
    /// doesn't match it. `partial` is `partial_checksum(hdr, packet)`.
    fn of(hdr: &VirtioNetHdr, packet: &[u8], partial: Option<Transport>) -> Option<Split> {
        if let Some(transport) = partial {
            return Some(Split::Partial(transport));
        }
        let transport = Transport::parse_extended(packet)?;
        matches_header(hdr, transport).then_some(Split::Complete(transport))
    }

    fn transport(self) -> Transport {
        match self {
            Split::Partial(t) | Split::Complete(t) => t,
        }
    }

    /// Cut the superpacket into segments of `gso_size` bytes of payload
    /// each, with headers, at `offset` into each of `slots`, recording their
    /// sizes in `sizes`. Returns the number of segments, or `None` if the
    /// superpacket is malformed.
    fn run(
        self,
        packet: &[u8],
        gso_size: usize,
        slots: &mut [&mut [u8]],
        sizes: &mut [usize],
        offset: usize,
    ) -> Option<usize> {
        match self {
            Split::Partial(t) => segment::split(packet, t, gso_size, slots, sizes, offset),
            Split::Complete(t) => {
                segment::split_complete(packet, t, gso_size, slots, sizes, offset)
            }
        }
    }
}

/// Encrypt one TUN read (virtio-net header plus packet) into send groups
/// appended to `output`. Also used by the control thread to send queued
/// packets once their tunnel is up.
pub fn process_tun_message(message: &mut [u8], output: &mut Output, ctx: &mut TxContext) {
    process_tun_message_to(message, output, ctx, None);
}

/// The same, but multicast and broadcast only go to the segment member
/// `only` if given: the control thread sends the packets queued for a
/// member whose tunnel just came up, which the other members already got.
pub fn process_tun_message_to(
    message: &mut [u8],
    output: &mut Output,
    ctx: &mut TxContext,
    only: Option<Ipv6Addr>,
) {
    let Ok(hdr) = VirtioNetHdr::decode(message) else {
        ctx.stats.malformed += 1;
        return;
    };
    let packet = &message[VIRTIO_NET_HDR_LEN..];
    let (src, dst) = match ip_addresses(packet) {
        Ok(addresses) => addresses,
        Err(IpError::Malformed) => {
            ctx.stats.malformed += 1;
            return;
        }
        Err(IpError::Unsupported) => {
            ctx.stats.unsupported += 1;
            return;
        }
    };
    if !ctx.addressing.is_local(src) {
        ctx.stats.bad_source += 1;
        return;
    }
    // Weft's own resolver, before any routing (and the firewall, which is
    // for the overlay). Only for this node's own applications: a peer's
    // packet to it, which the system forwarded because a network we serve
    // covers the resolver's address, would have us ask the zones' servers
    // (and our network's) in the peer's place
    if let Some(resolver) = ctx.resolver
        && resolver.is_for(dst)
    {
        if ctx.addressing.own.contains(src) && resolver.take(&hdr, packet) {
            ctx.stats.resolver += 1;
        } else {
            ctx.stats.resolver_dropped += 1;
        }
        return;
    }
    // the overlay has no multicast or broadcast, except UDP to what our
    // segments forward: it goes to each of their members (Windows sends to
    // ff02::1 on every new adapter, and services to the broadcast address
    // of an IPv4 network as it comes up: none of that leaves the node)
    let segments = ctx.addressing.segments();
    let multicast = !ctx.addressing.is_unicast(dst);
    let mut names = ArrayVec::<&str, MAX_OWN_SEGMENTS>::new();
    let mut members = ArrayVec::<Ipv6Addr, { MAX_OWN_SEGMENTS * MAX_MEMBERS }>::new();
    if multicast {
        // one packet for every member, never a superpacket
        let port = (hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE)
            .then(|| udp_port(&message[VIRTIO_NET_HDR_LEN..]))
            .flatten();
        for segment in port.into_iter().flat_map(|p| segments.forwarding(dst, p)) {
            // the control thread keeps within the limits
            let _ = names.try_push(&segment.name);
            for &member in &segment.members {
                if !members.contains(&member) && only.is_none_or(|o| o == member) {
                    let _ = members.try_push(member);
                }
            }
        }
        if names.is_empty() {
            ctx.stats.not_unicast += 1;
            return;
        }
    }
    let (table, conntrack, tick) = (ctx.table, ctx.conntrack, ctx.tick);
    let pool = ctx.output_pool;
    let side = &mut ctx.side;
    let stats = &mut *ctx.stats;
    let scratch = &mut *ctx.scratch;
    let rule_hits = &mut ctx.rule_hits;
    let packet = &mut message[VIRTIO_NET_HDR_LEN..];
    let addressing = ctx.addressing;
    let routes = addressing.routes();
    let mut send = |tunnel: &DataTunnel| {
        // a superpacket is a single flow, so its first header is enough
        let rules = tunnel.rules();
        let sides = Sides {
            ours: addressing,
            theirs: &tunnel.sources(),
            peer: tunnel.addresses(),
        };
        let verdict = if multicast {
            // never answered with a rejection: it went to every member
            multicast_hit(packet, true, src, &rules).ok_or(Verdict::Drop)
        } else {
            outbound_hit(
                packet,
                tunnel.peer_overlay(),
                &sides,
                &rules,
                conntrack,
                tick,
            )
        };
        let hit = match verdict {
            Ok(hit) => hit,
            Err(verdict) => {
                stats.firewall += 1;
                tunnel.count_dropped_by_firewall();
                // tell the application right away, as if from the
                // destination
                if verdict == Verdict::Reject && tunnel.may_answer(tick) {
                    let answer = icmp::prohibited(packet);
                    if push_to_tun(side, pool, &answer) {
                        stats.rejected += 1;
                    }
                }
                return;
            }
        };
        // a superpacket's segments each repeat its headers
        let headers = largest_packet(&hdr, packet).saturating_sub(usize::from(hdr.gso_size));
        let len = packet.len();
        let sent = with_hop(table, tunnel.endpoint(), |hop| {
            // the largest packet the path takes: smaller than the TUN MTU
            // through a relay, or when path MTU discovery found it smaller
            let cap = hop.payload_cap(tunnel);
            let too_big = largest_packet(&hdr, packet) > cap;
            let segments = match too_big {
                // IPv4 that may be fragmented must be
                true if may_fragment(packet) => {
                    send_fragments(tunnel, &hop, cap, &hdr, packet, output, stats)?
                }
                // IPv6 can't be asked to go below its minimum: up to that,
                // the tunnel sends it in fragments (see "Fragmented
                // Packets" in docs/wire-format.md)
                true if packet[0] >> 4 == 6 && cap < IPV6_MIN_MTU => {
                    if largest_packet(&hdr, packet) > IPV6_MIN_MTU
                        || cap <= fragment::HEADER_LEN + MIN_FRAGMENT_DATA
                    {
                        stats.too_big += 1;
                        let answer = icmp::too_big(packet, IPV6_MIN_MTU);
                        push_to_tun(side, pool, &answer);
                        return None;
                    }
                    let segments = Segments { hdr: &hdr, scratch };
                    send_ipv6_fragments(tunnel, &hop, cap, segments, packet, output, stats)?
                }
                true => {
                    // tell the kernel the smaller MTU towards this peer,
                    // which makes TCP send smaller segments
                    stats.too_big += 1;
                    let answer = icmp::too_big(packet, cap);
                    push_to_tun(side, pool, &answer);
                    return None;
                }
                false => send_via(tunnel, &hop, cap, &hdr, packet, output, stats)?,
            };
            if let Hop::Relay { relay, .. } = hop {
                relay.touch_tx(tick, true);
            }
            Some(segments)
        });
        match sent {
            Some(Some(segments)) => {
                stats.sent += segments as u64;
                tunnel.touch_tx(tick, true);
                let bytes = len + segments.saturating_sub(1) * headers;
                rule_hits.add(&rules.counters, false, hit, segments as u64, bytes);
            }
            Some(None) => {}
            None => stats.no_relay += 1,
        }
    };
    if multicast {
        // to every member we have a tunnel to, if its certificate (which
        // the tunnel carries) lists one of the segments: a lighthouse only
        // suggests members
        let mut waiting = ArrayVec::<Ipv6Addr, { MAX_OWN_SEGMENTS * MAX_MEMBERS }>::new();
        for &member in &members {
            let found = table.with_overlay(&member, |tunnel| {
                if tunnel
                    .segments()
                    .iter()
                    .any(|s| names.contains(&s.as_str()))
                {
                    send(tunnel);
                }
            });
            if found.is_none() && only.is_none() {
                let _ = waiting.try_push(member);
            }
        }
        for member in waiting {
            wait_for_tunnel(member, message, ctx);
        }
        return;
    }
    // to one of a peer's own addresses, or else to a network behind a
    // gateway, through the gateway (never an overlay address: those are
    // the certificates')
    let gateway = addressing.gateway(&routes, dst);
    let routed = table
        .with_address(dst, &mut send)
        .or_else(|| gateway.and_then(|via| table.with_overlay(&via, &mut send)));
    if routed.is_none() {
        // the control thread finds the peer by any of its addresses; a
        // routed packet waits for its gateway
        let dst = gateway.unwrap_or_else(|| to_mapped(dst));
        wait_for_tunnel(dst, message, ctx);
    }
}

/// Queue a TUN message (virtio-net header and packet) for `peer`, which we
/// have no tunnel to, and ask the control thread for one if it's the first.
fn wait_for_tunnel(peer: Ipv6Addr, message: &[u8], ctx: &mut TxContext) {
    let result = ctx.pending.enqueue(peer, message);
    if result.queued {
        ctx.stats.pending += 1;
    } else {
        ctx.stats.pending_dropped += 1;
    }
    if result.evicted {
        ctx.stats.pending_dropped += 1;
    }
    // the entry stands for a request the control thread received: if it
    // can't be sent, remove the entry again, so that the next packet asks
    // again instead of waiting forever (see pending.rs)
    if result.new_peer
        && ctx
            .control
            .try_send(ControlEvent::NeedTunnel { overlay: peer })
            .is_err()
    {
        ctx.stats.control_dropped += 1;
        ctx.pending.abandon(&peer);
    }
}

/// Segment and encrypt `packet` for `tunnel`, padding each payload to at
/// most `cap` (see `Hop::payload_cap`). Returns the number of datagrams
/// produced, or `None` if the packet was dropped (and counted).
fn send_via(
    tunnel: &DataTunnel,
    hop: &Hop,
    cap: usize,
    hdr: &VirtioNetHdr,
    packet: &mut [u8],
    output: &mut Output,
    stats: &mut TxStats,
) -> Option<usize> {
    let gso_type = hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN;
    let dst = hop.dst();
    // relayed: each datagram sits at `prefix` inside a larger one
    let prefix = hop.prefix();
    let relay = match *hop {
        Hop::Direct(_) => None,
        Hop::Relay { relay, peer, .. } => Some((relay, peer)),
    };

    let partial = partial_checksum(hdr, packet);
    if gso_type == VIRTIO_NET_HDR_GSO_NONE {
        if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0
            && partial.is_none()
            && !finish_checksum(packet, hdr.csum_start.into(), hdr.csum_offset.into())
        {
            stats.malformed += 1;
            return None;
        }
        let padded = padded_len(packet.len(), cap);
        let inner_len = OVERHEAD + padded;
        let datagram_len = hop.datagram_len(inner_len);
        if datagram_len > MAX_GSO_BYTES {
            stats.malformed += 1;
            return None;
        }
        let Some(counter) = tunnel.reserve_counters(1) else {
            stats.closed += 1;
            return None;
        };
        let relay_counter = match relay {
            Some((r, _)) => match r.reserve_counters(1) {
                Some(c) => Some(c),
                None => {
                    stats.closed += 1;
                    return None;
                }
            },
            None => None,
        };
        let Some(record) = output.push(SEND_HEADER_LEN + datagram_len) else {
            stats.no_space += 1;
            return None;
        };
        let (header, datagram) = record.split_at_mut(SEND_HEADER_LEN);
        write_send_header(header, dst, datagram_len);
        let inner = &mut datagram[prefix..prefix + inner_len];
        inner[HEADER_LEN..HEADER_LEN + packet.len()].copy_from_slice(packet);
        inner[HEADER_LEN + packet.len()..HEADER_LEN + padded].fill(0);
        tunnel.seal(counter, inner, relay.is_some());
        tunnel.count_sent(inner_len);
        if let (Some((r, peer)), Some(rc)) = (relay, relay_counter) {
            seal_for_relay(r, FORWARD, peer, datagram, inner_len, rc);
            r.count_sent(datagram_len);
        }
        return Some(1);
    }

    // a superpacket: hdr_len bytes of headers, then the payload, which is
    // cut into gso_size chunks. The kernel's hdr_len may cover more than the
    // headers, so take it from the packet.
    let Some(split) = Split::of(hdr, packet, partial) else {
        stats.malformed += 1;
        return None;
    };
    let hdr_len = split.transport().headers_len();
    let gso_size = usize::from(hdr.gso_size);
    if gso_size == 0 || hdr_len >= packet.len() {
        stats.malformed += 1;
        return None;
    }
    let payload_len = packet.len() - hdr_len;
    let segments = payload_len.div_ceil(gso_size);
    let full_datagram = OVERHEAD + hdr_len + gso_size;
    let last_datagram = OVERHEAD + hdr_len + (payload_len - (segments - 1) * gso_size);
    // what is sent: each segment padded, and wrapped for a relay; the full
    // segments all have the same size, as GSO requires
    let padded_datagram = |datagram: usize| {
        let padded = padded_len(datagram - OVERHEAD, cap);
        hop.datagram_len(OVERHEAD + padded)
    };
    let full_slot = padded_datagram(full_datagram);
    let last_slot = padded_datagram(last_datagram);
    let per_group = MAX_GSO_SEGMENTS.min(MAX_GSO_BYTES / full_slot);
    if segments > MAX_SEGMENTS || per_group == 0 || segments.div_ceil(per_group) > MAX_GROUPS {
        stats.malformed += 1;
        return None;
    }
    // every slot is allocated at full size, even for the last segment (it
    // keeps this simple); the last record is shrunk afterwards
    let mut lens = ArrayVec::<usize, MAX_GROUPS>::new();
    let mut remaining = segments;
    while remaining > 0 {
        let count = remaining.min(per_group);
        lens.push(SEND_HEADER_LEN + count * full_slot);
        remaining -= count;
    }
    let Some(counter) = tunnel.reserve_counters(segments as u64) else {
        stats.closed += 1;
        return None;
    };
    let relay_counter = match relay {
        Some((r, _)) => match r.reserve_counters(segments as u64) {
            Some(c) => Some(c),
            None => {
                stats.closed += 1;
                return None;
            }
        },
        None => None,
    };
    let mark = output.mark();
    let Some(mut records) = output.push_many::<MAX_GROUPS>(&lens) else {
        stats.no_space += 1;
        return None;
    };
    let mut slots = ArrayVec::<&mut [u8], MAX_SEGMENTS>::new();
    for record in records.iter_mut() {
        let (header, datagrams) = record.split_at_mut(SEND_HEADER_LEN);
        write_send_header(header, dst, full_slot);
        slots.extend(datagrams.chunks_mut(full_slot));
    }
    let mut sizes = [0usize; MAX_SEGMENTS];
    let split = split.run(
        packet,
        gso_size,
        &mut slots[..],
        &mut sizes[..],
        prefix + HEADER_LEN,
    );
    let valid = match split {
        Some(n) => {
            n == segments
                && sizes[..n].iter().enumerate().all(|(i, &size)| {
                    let expected = if i + 1 == n {
                        last_datagram
                    } else {
                        full_datagram
                    };
                    OVERHEAD + size == expected
                })
        }
        None => false,
    };
    if !valid {
        drop(slots);
        drop(records);
        output.truncate(mark);
        stats.malformed += 1;
        return None;
    }
    let (mut sent, mut relayed) = (0, 0);
    for (i, slot) in slots.iter_mut().enumerate() {
        let size = sizes[i];
        let padded = padded_len(size, cap);
        let start = prefix + HEADER_LEN;
        slot[start + size..start + padded].fill(0);
        let len = OVERHEAD + padded;
        tunnel.seal(
            counter + i as u64,
            &mut slot[prefix..prefix + len],
            relay.is_some(),
        );
        sent += len;
        if let (Some((r, peer)), Some(rc)) = (relay, relay_counter) {
            // (the last one may be smaller than its slot)
            let datagram_len = hop.datagram_len(len);
            seal_for_relay(
                r,
                FORWARD,
                peer,
                &mut slot[..datagram_len],
                len,
                rc + i as u64,
            );
            relayed += datagram_len;
        }
    }
    tunnel.count_sent(sent);
    if let Some((r, _)) = relay {
        r.count_sent(relayed);
    }
    drop(slots);
    drop(records);
    output.shrink_last(full_slot - last_slot);
    Some(segments)
}

/// Encrypt a single payload for `tunnel` into a send group in `output`:
/// a keepalive if `payload` is empty, otherwise e.g. a control message. Used
/// by the control thread. Returns `false` if the tunnel (or its relay) can't
/// send anymore or the output is full.
pub fn seal_payload(
    table: &TunnelTable,
    tunnel: &DataTunnel,
    payload: &[u8],
    output: &mut Output,
    tick: u64,
) -> bool {
    let data = !payload.is_empty();
    seal_payload_to(
        table,
        tunnel,
        tunnel.endpoint(),
        payload,
        data,
        output,
        tick,
    )
}

/// Like `seal_payload`, but sent to `endpoint` rather than the tunnel's
/// own, e.g. Probes and their answers (see "Path Migration" in
/// docs/wire-format.md). `data` says whether it counts as data for the
/// tunnel's lifecycle (keepalives and probes don't).
pub fn seal_payload_to(
    table: &TunnelTable,
    tunnel: &DataTunnel,
    endpoint: Endpoint,
    payload: &[u8],
    data: bool,
    output: &mut Output,
    tick: u64,
) -> bool {
    with_hop(table, endpoint, |hop| {
        let padded = padded_len(payload.len(), hop.payload_cap(tunnel));
        let inner_len = OVERHEAD + padded;
        let datagram_len = hop.datagram_len(inner_len);
        if datagram_len > MAX_GSO_BYTES {
            return false;
        }
        let Some(counter) = tunnel.reserve_counters(1) else {
            return false;
        };
        let relay_counter = match hop {
            Hop::Relay { relay, .. } => match relay.reserve_counters(1) {
                Some(c) => Some(c),
                None => return false,
            },
            Hop::Direct(_) => None,
        };
        let Some(record) = output.push(SEND_HEADER_LEN + datagram_len) else {
            return false;
        };
        let (header, datagram) = record.split_at_mut(SEND_HEADER_LEN);
        write_send_header(header, hop.dst(), datagram_len);
        let prefix = hop.prefix();
        let inner = &mut datagram[prefix..prefix + inner_len];
        inner[HEADER_LEN..HEADER_LEN + payload.len()].copy_from_slice(payload);
        inner[HEADER_LEN + payload.len()..HEADER_LEN + padded].fill(0);
        tunnel.seal(counter, inner, matches!(hop, Hop::Relay { .. }));
        tunnel.count_sent(inner_len);
        if let (Hop::Relay { relay, peer, .. }, Some(rc)) = (&hop, relay_counter) {
            disable_gso(header);
            seal_for_relay(relay, FORWARD, *peer, datagram, inner_len, rc);
            relay.count_sent(datagram_len);
            relay.touch_tx(tick, true);
        }
        tunnel.touch_tx(tick, data);
        true
    })
    .unwrap_or(false)
}

/// The largest IP packet that leaves for a TUN read: the packet itself, or
/// one segment of a superpacket.
fn largest_packet(hdr: &VirtioNetHdr, packet: &[u8]) -> usize {
    if hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN == VIRTIO_NET_HDR_GSO_NONE {
        packet.len()
    } else {
        let headers = Split::of(hdr, packet, partial_checksum(hdr, packet))
            .map_or(usize::from(hdr.hdr_len), |s| s.transport().headers_len());
        headers + usize::from(hdr.gso_size)
    }
}

/// The transport header of a packet (or superpacket) whose checksum may be
/// sent partial: TCP or UDP right after the IP header (see `Transport`), with the checksum
/// left to us (or none at all for a superpacket) where the kernel says it
/// is, and a GSO type that matches. `None` if the checksum must be
/// completed, or the packet is malformed.
fn partial_checksum(hdr: &VirtioNetHdr, packet: &[u8]) -> Option<Transport> {
    let transport = Transport::parse(packet)?;
    matches_header(hdr, transport).then_some(transport)
}

/// Whether the kernel left the checksum of `transport` to us, and the GSO
/// type (if any) matches it.
fn matches_header(hdr: &VirtioNetHdr, transport: Transport) -> bool {
    let expected_gso = match transport.proto {
        IPPROTO_TCP if transport.is_ipv4() => VIRTIO_NET_HDR_GSO_TCPV4,
        IPPROTO_TCP => VIRTIO_NET_HDR_GSO_TCPV6,
        IPPROTO_UDP => VIRTIO_NET_HDR_GSO_UDP_L4,
        _ => return false,
    };
    let gso_type = hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN;
    let at_checksum = hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0
        && usize::from(hdr.csum_start) == transport.ip_len
        && usize::from(hdr.csum_offset) == transport.csum_offset();
    let gso_ok = gso_type == VIRTIO_NET_HDR_GSO_NONE || gso_type == expected_gso;
    at_checksum && gso_ok
}

/// Write a packet back into TUN (an ICMP error for a local application)
/// through the side output, taking it from the pool if needed.
fn push_to_tun<'p>(side: &mut Option<Output<'p>>, pool: &'p BufferPool, packet: &[u8]) -> bool {
    if side.is_none() {
        *side = Output::new(pool);
    }
    let Some(record) = side
        .as_mut()
        .and_then(|out| out.push(VIRTIO_NET_HDR_LEN + packet.len()))
    else {
        return false;
    };
    record[..VIRTIO_NET_HDR_LEN].fill(0);
    record[VIRTIO_NET_HDR_LEN..].copy_from_slice(packet);
    true
}

/// Compute a checksum the kernel left to us (`VIRTIO_NET_HDR_F_NEEDS_CSUM`):
/// the field at `start + offset` holds the pseudo-header sum, and the
/// checksum covers everything from `start` to the end of the packet.
fn finish_checksum(packet: &mut [u8], start: usize, offset: usize) -> bool {
    let at = start + offset;
    if start >= packet.len() || at + 2 > packet.len() {
        return false;
    }
    let initial = u16::from_be_bytes([packet[at], packet[at + 1]]);
    packet[at..at + 2].fill(0);
    let mut sum = u64::from(initial);
    let (pairs, rest) = packet[start..].as_chunks::<2>();
    for &pair in pairs {
        sum += u64::from(u16::from_be_bytes(pair));
    }
    if let [last] = rest {
        sum += u64::from(*last) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    // a computed checksum of 0 is sent as 0xffff (equivalent in ones'
    // complement, and required for UDP, where 0 means "no checksum")
    let checksum = match !(sum as u16) {
        0 => 0xffff,
        c => c,
    };
    packet[at..at + 2].copy_from_slice(&checksum.to_be_bytes());
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::multicast::{Segment, Segments};
    use crate::dataplane::{
        aead::TAG_LEN,
        tunnel::{PADDING, is_zero},
    };
    use crate::dataplane::{
        aead::{AeadAlgorithm, KEY_LEN},
        buffer::{OUTPUT_BUF_SIZE, RECV_BUF_SIZE},
        pipeline::{MAX_MESSAGES, Message, Pipeline, PipelineProducer, Sink},
        tunnel::{DataTunnelParams, TunnelId, decode_header},
    };
    use crate::util::prefix::{Prefix, PrefixSet};
    use crossbeam_channel::{Receiver, bounded};
    use std::sync::{Arc, Mutex};
    use zeroize::Zeroizing;

    const US: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
    const PEER: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
    const US_V4: Ipv4Addr = Ipv4Addr::new(10, 42, 0, 1);
    const PEER_V4: Ipv4Addr = Ipv4Addr::new(10, 42, 0, 2);
    const OUR_ID: TunnelId = TunnelId::from_raw(7);

    /// A node's IPv4 address in these tests: 10.42.0.x for fd00::x.
    fn v4(overlay: Ipv6Addr) -> Ipv4Addr {
        Ipv4Addr::new(10, 42, 0, overlay.octets()[15])
    }
    const PEER_ID: TunnelId = TunnelId::from_raw(9);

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
        pending: PendingTable<'static>,
        /// The peer's side, for decrypting what we send.
        peer: DataTunnel,
        recv_pool: &'static BufferPool,
        output_pool: &'static BufferPool,
        pipeline: &'static Pipeline<'static>,
        producer: PipelineProducer<'static>,
        captured: CaptureSink,
        /// Packets written back to TUN (Packet Too Big).
        back: CaptureSink,
        control_tx: Sender<ControlEvent>,
        control_rx: Receiver<ControlEvent>,
        stats: TxStats,
        addressing: &'static Addressing,
        resolver: Option<&'static ResolverTap>,
    }

    fn udp_endpoint() -> UdpEndpoint {
        UdpEndpoint::new(
            "[2001:db8::2]:4242".parse().unwrap(),
            Some("2001:db8::1".parse().unwrap()),
        )
    }

    fn endpoint() -> crate::dataplane::endpoint::Endpoint {
        udp_endpoint().into()
    }

    fn tunnel_params(
        id: TunnelId,
        remote_id: TunnelId,
        overlay: Ipv6Addr,
        send: u8,
        recv: u8,
    ) -> DataTunnelParams {
        DataTunnelParams {
            id,
            remote_id,
            peer_overlay: overlay,
            addresses: vec![overlay.into(), v4(overlay).into()],
            routed: vec![],
            endpoint: endpoint(),
            algorithm: AeadAlgorithm::ChaCha20Poly1305,
            send_key: Zeroizing::new([send; KEY_LEN]),
            recv_key: Zeroizing::new([recv; KEY_LEN]),
            max_ciphertext_len: 1500,
            segments: vec![],
            rules: crate::dataplane::firewall::PeerRules::allow_all(),
        }
    }

    fn setup() -> Setup {
        setup_in(&[])
    }

    /// With the peer's certificate listing `segments`.
    fn setup_in(segments: &[&str]) -> Setup {
        let table = TunnelTable::new();
        let ours = Arc::new(DataTunnel::new(DataTunnelParams {
            segments: segments.iter().map(|s| s.to_string()).collect(),
            ..tunnel_params(OUR_ID, PEER_ID, PEER, 1, 2)
        }));
        table.insert(ours.clone());
        table.route(ours);
        let captured = CaptureSink::default();
        let back = CaptureSink::default();
        let (pipeline, producer) =
            Pipeline::leaked(16, Box::new(captured.clone()), Some(Box::new(back.clone())));
        let (control_tx, control_rx) = bounded(16);
        Setup {
            table,
            pending: PendingTable::new(BufferPool::leaked(8, RECV_BUF_SIZE), 4),
            peer: DataTunnel::new(tunnel_params(PEER_ID, OUR_ID, US, 2, 1)),
            recv_pool: BufferPool::leaked(8, RECV_BUF_SIZE),
            output_pool: BufferPool::leaked(4, OUTPUT_BUF_SIZE),
            pipeline,
            producer,
            captured,
            back,
            control_tx,
            control_rx,
            stats: TxStats::default(),
            addressing: Box::leak(Box::new(
                Addressing::own(PrefixSet::new([Prefix::host(US), Prefix::host(US_V4)]))
                    .with_networks(&[Prefix::new(US_V4.into(), 24).unwrap()]),
            )),
            resolver: None,
        }
    }

    fn vnet_header(hdr: VirtioNetHdr) -> [u8; VIRTIO_NET_HDR_LEN] {
        let mut b = [0u8; VIRTIO_NET_HDR_LEN];
        b[0] = hdr.flags;
        b[1] = hdr.gso_type;
        b[2..4].copy_from_slice(&hdr.hdr_len.to_ne_bytes());
        b[4..6].copy_from_slice(&hdr.gso_size.to_ne_bytes());
        b[6..8].copy_from_slice(&hdr.csum_start.to_ne_bytes());
        b[8..10].copy_from_slice(&hdr.csum_offset.to_ne_bytes());
        b
    }

    fn no_offload() -> VirtioNetHdr {
        VirtioNetHdr {
            flags: 0,
            gso_type: 0,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 0,
            csum_offset: 0,
        }
    }

    /// Ones' complement sum, for building and verifying checksums.
    fn sum16(data: &[u8], mut sum: u64) -> u64 {
        let (pairs, rest) = data.as_chunks::<2>();
        for &pair in pairs {
            sum += u64::from(u16::from_be_bytes(pair));
        }
        if let [last] = rest {
            sum += u64::from(*last) << 8;
        }
        sum
    }

    fn fold(mut sum: u64) -> u16 {
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u16
    }

    fn pseudo_header_sum(packet: &[u8], proto: u8, transport_len: usize) -> u64 {
        let mut sum = sum16(&packet[8..40], 0);
        sum += transport_len as u64;
        sum += u64::from(proto);
        sum
    }

    /// A transport checksum is valid if the sum over pseudo-header and
    /// transport data (including the checksum) is all ones.
    fn transport_checksum_valid(packet: &[u8]) -> bool {
        let transport = &packet[IPV6_HEADER_LEN..];
        fold(sum16(
            transport,
            pseudo_header_sum(packet, packet[6], transport.len()),
        )) == 0xffff
    }

    fn ipv6(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, transport: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; IPV6_HEADER_LEN];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(transport.len() as u16).to_be_bytes());
        p[6] = proto;
        p[7] = 64;
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        p.extend_from_slice(transport);
        p
    }

    /// Whether the TCP or UDP checksum of `packet` was left partial (the
    /// pseudo-header sum), as the receiver's kernel expects with NEEDS_CSUM.
    fn checksum_partial(packet: &[u8]) -> bool {
        let at = IPV6_HEADER_LEN + if packet[6] == 6 { 16 } else { 6 };
        let field = u16::from_be_bytes([packet[at], packet[at + 1]]);
        let len = packet.len() - IPV6_HEADER_LEN;
        let partial = fold(pseudo_header_sum(packet, packet[6], len));
        // and the kernel's result would be a valid checksum
        let mut completed = packet.to_vec();
        assert!(finish_checksum(
            &mut completed,
            IPV6_HEADER_LEN,
            at - IPV6_HEADER_LEN
        ));
        field == partial && transport_checksum_valid(&completed)
    }

    /// Insert an 8-byte Hop-by-Hop Options header (only padding) in front of
    /// the transport header.
    fn with_hop_by_hop(packet: &[u8]) -> Vec<u8> {
        let mut p = packet[..IPV6_HEADER_LEN].to_vec();
        let len = u16::from_be_bytes([p[4], p[5]]) + 8;
        p[4..6].copy_from_slice(&len.to_be_bytes());
        p[6] = 0;
        p.extend_from_slice(&[packet[6], 0, 1, 4, 0, 0, 0, 0]);
        p.extend_from_slice(&packet[IPV6_HEADER_LEN..]);
        p
    }

    /// Whether the transport checksum of a packet with one 8-byte extension
    /// header is valid.
    fn checksum_valid_after_extension(packet: &[u8]) -> bool {
        let transport = &packet[IPV6_HEADER_LEN + 8..];
        fold(sum16(
            transport,
            pseudo_header_sum(packet, packet[40], transport.len()),
        )) == 0xffff
    }

    /// A UDP packet whose checksum field holds only the pseudo-header sum,
    /// as the kernel hands it to us with NEEDS_CSUM.
    fn udp_partial_checksum(body: &[u8]) -> Vec<u8> {
        let len = 8 + body.len();
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&1000u16.to_be_bytes());
        udp[2..4].copy_from_slice(&2000u16.to_be_bytes());
        udp[4..6].copy_from_slice(&(len as u16).to_be_bytes());
        udp.extend_from_slice(body);
        let mut p = ipv6(US, PEER, 17, &udp);
        let partial = fold(pseudo_header_sum(&p, 17, len));
        p[46..48].copy_from_slice(&partial.to_be_bytes());
        p
    }

    /// A TCP superpacket (20-byte TCP header) with `payload` to be cut into
    /// `mss` sized segments.
    fn tcp_superpacket(payload: &[u8], mss: u16) -> (VirtioNetHdr, Vec<u8>) {
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&1000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&2000u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&5000u32.to_be_bytes()); // sequence number
        tcp[12] = 5 << 4; // data offset
        tcp[13] = 0x18; // PSH | ACK
        tcp.extend_from_slice(payload);
        let packet = ipv6(US, PEER, 6, &tcp);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
            hdr_len: 60,
            gso_size: mss,
            csum_start: 40,
            csum_offset: 16,
        };
        (hdr, packet)
    }

    fn run(s: &mut Setup, messages: &[(VirtioNetHdr, Vec<u8>)]) {
        let mut batch = ArrayVec::<Message, MAX_MESSAGES>::new();
        for (hdr, packet) in messages {
            let mut buf = s.recv_pool.get().unwrap();
            let bytes = [&vnet_header(*hdr)[..], packet].concat();
            buf.spare_mut()[..bytes.len()].copy_from_slice(&bytes);
            buf.set_len(bytes.len());
            batch.push(Message {
                buf,
                meta: MessageMeta::Tun,
            });
        }
        let work = Work {
            pipeline: s.pipeline,
            ticket: s.producer.reserve().unwrap(),
            messages: batch,
        };
        let mut ctx = TxContext {
            table: &s.table,
            conntrack: Box::leak(Box::new(Conntrack::new(1024, 1024))),
            pending: &s.pending,
            output_pool: s.output_pool,
            control: &s.control_tx,
            addressing: s.addressing,
            scratch: &mut vec![0; crate::dataplane::tx::FRAGMENT_SCRATCH],
            side: None,
            tick: 3,
            stats: &mut s.stats,
            rule_hits: Default::default(),
            resolver: s.resolver,
        };
        handle_tun_work(work, &mut ctx);
    }

    /// The largest payload of the test tunnels (max_ciphertext_len 1500).
    const MAX_PAYLOAD: usize = 1500 - TAG_LEN;

    /// Check a decrypted payload's padding (zeros, to a multiple of 16 or up
    /// to `max`), and return the payload without it.
    fn unpad(payload: &[u8], max: usize) -> Vec<u8> {
        let len = match payload.first() {
            None => 0,
            Some(b) if b >> 4 == 6 => {
                40 + usize::from(u16::from_be_bytes([payload[4], payload[5]]))
            }
            Some(b) if b >> 4 == 4 => usize::from(u16::from_be_bytes([payload[2], payload[3]])),
            Some(b) if b >> 4 == 3 => {
                fragment::HEADER_LEN + usize::from(u16::from_le_bytes([payload[6], payload[7]]))
            }
            // a control message, which we encode deterministically: as long
            // as its encoding
            Some(0x10) => {
                1 + crate::util::cbor::Value::decode_padded(&payload[1..])
                    .unwrap()
                    .encoded_len()
            }
            Some(b) => panic!("unexpected payload type {b:#x}"),
        };
        let padded = payload.len();
        assert!(
            padded.is_multiple_of(PADDING) || padded == max || (padded == len && len >= max),
            "{len} bytes padded to {padded} (max {max})"
        );
        assert!(is_zero(&payload[len..]), "padding isn't zeros");
        payload[..len].to_vec()
    }

    /// Decrypt everything sent, as the peer would. Returns (counter, inner
    /// packet) per datagram, and checks the send group layout and padding.
    fn received(s: &Setup) -> Vec<(u64, Vec<u8>)> {
        let mut out = Vec::new();
        for record in s.captured.0.lock().unwrap().iter() {
            let group = SendGroup::parse(record);
            assert_eq!(group.dst, Direct::Udp(udp_endpoint()));
            let size = group.segment_size as usize;
            let chunks: Vec<&[u8]> = group.datagrams.chunks(size).collect();
            assert!(chunks.len() <= MAX_GSO_SEGMENTS);
            assert!(group.datagrams.len() <= MAX_GSO_BYTES);
            for chunk in chunks {
                let mut d = chunk.to_vec();
                let counter = decode_header(&d).unwrap().counter;
                let inner = s.peer.open(&mut d).expect("peer can decrypt");
                out.push((counter, unpad(inner, MAX_PAYLOAD)));
            }
        }
        out
    }

    /// Found by the `datapath` fuzz target: a packet shorter than its IP
    /// length arrived at the peer extended by the padding's zeros.
    #[test]
    fn packets_shorter_than_their_length_are_dropped() {
        let mut s = setup();
        let mut v6 = ipv6(US, PEER, 59, &[1; 10]);
        v6[4..6].copy_from_slice(&20u16.to_be_bytes());
        let mut v4 = ipv4(v4(US), v4(PEER), 253, &[1; 10], true);
        v4[2..4].copy_from_slice(&40u16.to_be_bytes());
        run(&mut s, &[(no_offload(), v6), (no_offload(), v4)]);
        assert!(received(&s).is_empty());
        assert_eq!(s.stats.malformed, 2);
    }

    #[test]
    fn single_packet() {
        let mut s = setup();
        let p = ipv6(US, PEER, 59, b"no next header");
        run(&mut s, &[(no_offload(), p.clone())]);
        assert_eq!(received(&s), [(0, p)]);
        assert_eq!(s.stats.sent, 1);
        assert_eq!(s.table.with_overlay(&PEER, |t| t.last_tx()), Some(3));
    }

    #[test]
    fn leaves_partial_checksum() {
        let mut s = setup();
        let p = udp_partial_checksum(b"hello, odd length");
        assert!(!transport_checksum_valid(&p));
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            csum_start: 40,
            csum_offset: 6,
            ..no_offload()
        };
        run(&mut s, &[(hdr, p.clone())]);
        let got = received(&s);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1, p);
        assert!(checksum_partial(&got[0].1));
    }

    #[test]
    fn finishes_checksum_after_extension_headers() {
        let mut s = setup();
        let p = with_hop_by_hop(&udp_partial_checksum(b"hello, odd length"));
        // the partial sum is the same, the checksum just starts later
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            csum_start: 48,
            csum_offset: 6,
            ..no_offload()
        };
        run(&mut s, &[(hdr, p)]);
        let got = received(&s);
        assert_eq!(got.len(), 1);
        assert!(checksum_valid_after_extension(&got[0].1));
    }

    #[test]
    fn splits_with_extension_headers() {
        let mut s = setup();
        let (mut hdr, packet) = tcp_superpacket(&[7u8; 3000], 1000);
        let mut packet = with_hop_by_hop(&packet);
        // the kernel's partial sum, over the whole superpacket's length
        let l4_len = packet.len() - IPV6_HEADER_LEN - 8;
        let partial = fold(pseudo_header_sum(&packet, 6, l4_len));
        packet[64..66].copy_from_slice(&partial.to_be_bytes());
        hdr.csum_start += 8;
        hdr.hdr_len += 8;
        run(&mut s, &[(hdr, packet)]);
        let got = received(&s);
        assert_eq!(got.len(), 3);
        for (_, segment) in &got {
            assert_eq!(segment.len(), 68 + 1000);
            assert!(checksum_valid_after_extension(segment));
        }
    }

    #[test]
    fn splits_by_actual_header_length() {
        // the kernel's hdr_len is skb_headlen(), which may include payload
        let mut s = setup();
        let payload: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
        let (mut hdr, packet) = tcp_superpacket(&payload, 1000);
        hdr.hdr_len = 200;
        run(&mut s, &[(hdr, packet)]);
        let got = received(&s);
        assert_eq!(got.len(), 3);
        let reassembled: Vec<u8> = got.iter().flat_map(|(_, seg)| seg[60..].to_vec()).collect();
        assert_eq!(reassembled, payload);
        assert!(got.iter().all(|(_, seg)| checksum_partial(seg)));
    }

    #[test]
    fn splits_udp_superpacket() {
        let mut s = setup();
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&1000u16.to_be_bytes());
        udp[2..4].copy_from_slice(&2000u16.to_be_bytes());
        udp.extend((0..2500u32).map(|i| i as u8));
        let udp_len = udp.len() as u16;
        udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
        let packet = ipv6(US, PEER, 17, &udp);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_UDP_L4,
            hdr_len: 48,
            gso_size: 1200,
            csum_start: 40,
            csum_offset: 6,
        };
        run(&mut s, &[(hdr, packet)]);
        let got = received(&s);
        assert_eq!(got.len(), 3);
        for (i, (_, d)) in got.iter().enumerate() {
            let len = if i == 2 { 100 } else { 1200 };
            assert_eq!(d.len(), 48 + len);
            assert_eq!(usize::from(u16::from_be_bytes([d[44], d[45]])), 8 + len);
            assert_eq!(&d[48..], &udp[8 + i * 1200..8 + i * 1200 + len]);
            assert!(checksum_partial(d), "datagram {i}");
        }
    }

    #[test]
    fn splits_tcp_superpacket() {
        let mut s = setup();
        let payload: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
        let (hdr, packet) = tcp_superpacket(&payload, 1360);
        run(&mut s, &[(hdr, packet)]);
        let got = received(&s);
        // 10000 / 1360 = 7 full segments plus one of 480 bytes
        assert_eq!(got.len(), 8);
        let mut reassembled = Vec::new();
        for (i, (counter, segment)) in got.iter().enumerate() {
            assert_eq!(*counter, i as u64, "counters are consecutive");
            assert!(checksum_partial(segment), "segment {i} checksum");
            let seq = u32::from_be_bytes(segment[44..48].try_into().unwrap());
            assert_eq!(seq, 5000 + 1360 * i as u32);
            let flags = segment[53];
            let last = i == got.len() - 1;
            assert_eq!(flags & 0x08 != 0, last, "PSH only on the last segment");
            let ip_payload_len = u16::from_be_bytes([segment[4], segment[5]]) as usize;
            assert_eq!(ip_payload_len, segment.len() - IPV6_HEADER_LEN);
            reassembled.extend_from_slice(&segment[60..]);
        }
        assert_eq!(reassembled, payload);
        // all in one group, with the short datagram last; every segment
        // padded to a multiple of 16 (1420 -> 1424, 540 -> 544)
        let captured = s.captured.0.lock().unwrap();
        assert_eq!(captured.len(), 1);
        let group = SendGroup::parse(&captured[0]);
        assert_eq!(group.segment_size as usize, OVERHEAD + 1424);
        assert_eq!(
            group.datagrams.len(),
            7 * (OVERHEAD + 1424) + OVERHEAD + 544
        );
    }

    #[test]
    fn large_superpacket_is_split_into_groups() {
        let mut s = setup();
        // close to the 64 KiB limit with a typical MSS
        let payload = vec![0xabu8; 65_000];
        let (hdr, packet) = tcp_superpacket(&payload, 1360);
        run(&mut s, &[(hdr, packet)]);
        let got = received(&s);
        assert_eq!(got.len(), 65_000usize.div_ceil(1360));
        assert!(s.captured.0.lock().unwrap().len() >= 2);
        let counters: Vec<u64> = got.iter().map(|(c, _)| *c).collect();
        assert_eq!(counters, (0..got.len() as u64).collect::<Vec<_>>());
        assert!(got.iter().all(|(_, seg)| checksum_partial(seg)));
    }

    const RELAY: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 5);

    /// Make the peer reachable only through a relay R. Returns R's end of
    /// our tunnel to it, and its UDP endpoint.
    fn relay_peer(s: &Setup) -> (DataTunnel, UdpEndpoint) {
        // our tunnel to the relay R, and R's end of it
        let (to_relay, from_us) = (TunnelId::from_raw(11), TunnelId::from_raw(13));
        let relay_dst: UdpEndpoint = "[2001:db8::5]:4242"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into();
        let mut params = tunnel_params(to_relay, from_us, RELAY, 3, 4);
        params.endpoint = relay_dst.into();
        let relay = Arc::new(DataTunnel::new(params));
        // as if path MTU discovery found 1420 to the relay
        relay.set_path_limit(&relay_dst.into(), Some(1420));
        s.table.insert(relay.clone());
        s.table.route(relay);
        let relay_end = DataTunnel::new(tunnel_params(from_us, to_relay, US, 4, 3));
        // the peer is reached through R
        s.table.with_overlay(&PEER, |t| {
            t.set_endpoint(crate::dataplane::endpoint::Endpoint::Relay {
                relay: RELAY,
                peer: PEER,
            })
        });
        (relay_end, relay_dst)
    }

    /// The relay tunnel's path limit can change while a packet is being
    /// wrapped (it roams, say): its lengths stay the same.
    #[test]
    fn a_relays_path_limit_changes_meanwhile() {
        let s = setup();
        let (relay_end, relay_dst) = relay_peer(&s);
        for (before, after) in [(1412, None), (1420, Some(1300)), (1300, Some(1412))] {
            let relay = |limit| {
                s.table
                    .with_overlay(&RELAY, |t| t.set_path_limit(&relay_dst.into(), limit))
                    .unwrap();
            };
            relay(Some(before));
            let endpoint = Endpoint::Relay {
                relay: RELAY,
                peer: PEER,
            };
            // around where the padding stops at the limit
            for inner_len in 1200..=before - crate::dataplane::relay::RELAY_HEADER_LEN {
                relay(Some(before));
                let mut datagram = with_hop(&s.table, endpoint, |hop| {
                    let Hop::Relay {
                        relay: tunnel,
                        peer,
                        ..
                    } = hop
                    else {
                        panic!()
                    };
                    let mut slot = vec![0xee; hop.datagram_len(inner_len)];
                    relay(after);
                    assert_eq!(hop.datagram_len(inner_len), slot.len());
                    let counter = tunnel.reserve_counters(1).unwrap();
                    seal_for_relay(tunnel, FORWARD, peer, &mut slot, inner_len, counter);
                    slot
                })
                .unwrap();
                let payload = relay_end.open(&mut datagram).unwrap();
                // (also checks that the padding is zeros)
                let (_, inner) = crate::dataplane::relay::parse_payload(payload).unwrap();
                assert_eq!(inner.len(), inner_len);
            }
        }
    }

    #[test]
    fn relayed_superpacket() {
        let mut s = setup();
        let (relay_end, relay_dst) = relay_peer(&s);
        // segments that fit the relayed path (1420 - 51)
        let payload = vec![0x5au8; 20_000];
        let (hdr, packet) = tcp_superpacket(&payload, 1300);
        run(&mut s, &[(hdr, packet)]);
        let mut segments = Vec::new();
        for record in s.captured.0.lock().unwrap().iter() {
            let group = SendGroup::parse(record);
            // to R, with GSO
            assert_eq!(group.dst, Direct::Udp(relay_dst));
            assert!(group.gso);
            for chunk in group.datagrams.chunks(group.segment_size as usize) {
                let mut outer = chunk.to_vec();
                let payload = relay_end.open(&mut outer).expect("R can decrypt");
                assert_eq!(payload[0], crate::dataplane::relay::FORWARD);
                // the outer payload is padded, too, up to the path limit
                assert!(payload.len() % PADDING == 0 || payload.len() == 1420);
                let (peer, inner) = crate::dataplane::relay::parse_payload(payload).unwrap();
                assert_eq!(peer, PEER);
                let mut inner = inner.to_vec();
                let counter = decode_header(&inner).unwrap().counter;
                let segment = s.peer.open(&mut inner).expect("the peer can decrypt");
                // within the tunnel to the relay (path limit 1420)
                let max = 1420 - crate::dataplane::relay::OVERHEAD;
                segments.push((counter, unpad(segment, max)));
            }
        }
        assert_eq!(segments.len(), 20_000usize.div_ceil(1300));
        assert!(s.back.0.lock().unwrap().is_empty());
        let counters: Vec<u64> = segments.iter().map(|(c, _)| *c).collect();
        assert_eq!(counters, (0..segments.len() as u64).collect::<Vec<_>>());
        assert!(segments.iter().all(|(_, seg)| checksum_partial(seg)));
    }

    #[test]
    fn too_big_for_a_direct_path() {
        let mut s = setup();
        let endpoint = s.table.with_overlay(&PEER, |t| t.endpoint()).unwrap();
        s.table
            .with_overlay(&PEER, |t| t.set_path_limit(&endpoint, Some(1300)));
        let big = ipv6(US, PEER, 59, &[1u8; 1300]);
        let fits = ipv6(US, PEER, 59, &[3u8; 1300 - 40]);
        let df = ipv4(US_V4, PEER_V4, 59, &[4u8; 1300], true);
        run(
            &mut s,
            &[
                (no_offload(), big.clone()),
                (no_offload(), fits),
                (no_offload(), df),
            ],
        );
        assert_eq!(s.stats.too_big, 2);
        let back = s.back.0.lock().unwrap();
        assert_eq!(back.len(), 2);
        let ptb = &back[0][VIRTIO_NET_HDR_LEN..];
        assert_eq!(u32::from_be_bytes(ptb[44..48].try_into().unwrap()), 1300);
        // ICMPv4 Fragmentation Needed, with the next-hop MTU
        let needed = &back[1][VIRTIO_NET_HDR_LEN..];
        assert_eq!((needed[20], needed[21]), (3, 4));
        assert_eq!(u16::from_be_bytes([needed[26], needed[27]]), 1300);
        // the packet that fits went out, and its padding stays within the
        // limit: 1300 bytes, not the next multiple of 16 (1312)
        let captured = s.captured.0.lock().unwrap();
        assert_eq!(captured.len(), 1);
        let group = SendGroup::parse(&captured[0]);
        assert_eq!(group.datagrams.len(), OVERHEAD + 1300);
    }

    /// Reassemble what the peer received, in fragments of the tunnel.
    fn reassembled(sent: &[(u64, Vec<u8>)]) -> Vec<Vec<u8>> {
        let mut reassembly = crate::dataplane::fragment::Reassembly::new();
        let mut out = Vec::new();
        for (_, payload) in sent {
            assert_eq!(payload[0] >> 4, 3, "not a fragment");
            let f = fragment::parse(payload).unwrap();
            let mut packet = [0; fragment::MAX_PACKET];
            match reassembly.add(0, &f, false, 0, &mut packet) {
                fragment::Outcome::Complete { len, .. } => out.push(packet[..len].to_vec()),
                fragment::Outcome::Stored => {}
                other => panic!("{other:?}"),
            }
        }
        out
    }

    #[test]
    fn ipv6_goes_in_fragments_below_its_minimum_mtu() {
        let mut s = setup();
        let endpoint = s.table.with_overlay(&PEER, |t| t.endpoint()).unwrap();
        s.table
            .with_overlay(&PEER, |t| t.set_path_limit(&endpoint, Some(700)));
        // no Packet Too Big can ask for less than 1280: up to that, the
        // tunnel fragments
        let packet = ipv6(US, PEER, 59, &[1u8; 1240]);
        let small = ipv6(US, PEER, 59, &[2u8; 600]);
        // above, Packet Too Big for 1280
        let big = ipv6(US, PEER, 59, &[3u8; 1300]);
        run(
            &mut s,
            &[
                (no_offload(), packet.clone()),
                (no_offload(), small.clone()),
                (no_offload(), big),
            ],
        );
        assert_eq!((s.stats.too_big, s.stats.fragmented), (1, 1));
        let back = s.back.0.lock().unwrap();
        assert_eq!(back.len(), 1);
        let ptb = &back[0][VIRTIO_NET_HDR_LEN..];
        assert_eq!(u32::from_be_bytes(ptb[44..48].try_into().unwrap()), 1280);
        drop(back);
        let sent = received(&s);
        // two fragments of 640 bytes, and the small packet as it is
        assert_eq!(sent.len(), 3);
        assert!(sent.iter().all(|(_, p)| p.len() <= 700));
        assert_eq!(sent[2].1, small);
        assert_eq!(reassembled(&sent[..2]), [packet]);
    }

    #[test]
    fn ipv6_superpackets_go_in_fragments_segment_by_segment() {
        let mut s = setup();
        let endpoint = s.table.with_overlay(&PEER, |t| t.endpoint()).unwrap();
        s.table
            .with_overlay(&PEER, |t| t.set_path_limit(&endpoint, Some(1000)));
        // three segments of 1220 bytes of TCP payload: 1280-byte packets
        let payload: Vec<u8> = (0..3000).map(|i| i as u8).collect();
        let (hdr, superpacket) = tcp_superpacket(&payload, 1220);
        run(&mut s, &[(hdr, superpacket)]);
        assert_eq!(s.stats.fragmented, 3);
        let packets = reassembled(&received(&s));
        assert_eq!(packets.len(), 3);
        let mut data = Vec::new();
        for (i, p) in packets.iter().enumerate() {
            assert!(p.len() <= 1280);
            // the checksum stays partial, as for a packet in one piece
            assert!(checksum_partial(p), "segment {i}");
            data.extend_from_slice(&p[60..]);
        }
        assert_eq!(data, payload);
        // a superpacket of larger segments gets Packet Too Big for 1280
        let (hdr, superpacket) = tcp_superpacket(&payload, 1300);
        run(&mut s, &[(hdr, superpacket)]);
        assert_eq!(s.stats.too_big, 1);
    }

    #[test]
    fn too_big_for_a_relay() {
        let mut s = setup();
        relay_peer(&s);
        // a single packet and a superpacket, each too big once relayed
        let big = ipv6(US, PEER, 59, &[1u8; 1400]);
        let (hdr, superpacket) = tcp_superpacket(&[2u8; 5000], 1360);
        let small = ipv6(US, PEER, 59, &[3u8; 1300]);
        run(
            &mut s,
            &[
                (no_offload(), big.clone()),
                (hdr, superpacket.clone()),
                (no_offload(), small),
            ],
        );
        assert_eq!(s.stats.too_big, 2);
        // only the small one was sent
        assert_eq!(s.captured.0.lock().unwrap().len(), 1);
        let back = s.back.0.lock().unwrap();
        assert_eq!(back.len(), 2);
        for (record, original) in back.iter().zip([&big, &superpacket]) {
            let ptb = &record[VIRTIO_NET_HDR_LEN..];
            assert!(ptb.len() <= IPV6_MIN_MTU);
            // from the peer to us, ICMPv6 Packet Too Big for 1420 - 51
            assert_eq!(&ptb[8..24], &PEER.octets());
            assert_eq!(&ptb[24..40], &US.octets());
            assert_eq!(ptb[6], 58);
            assert_eq!(
                usize::from(u16::from_be_bytes([ptb[4], ptb[5]])),
                ptb.len() - 40
            );
            assert_eq!(ptb[40], 2);
            assert_eq!(u32::from_be_bytes(ptb[44..48].try_into().unwrap()), 1369);
            assert!(transport_checksum_valid(ptb));
            // quoting the start of the original
            assert_eq!(&ptb[48..], &original[..ptb.len() - 48]);
        }
    }

    /// An IPv4 packet with a valid header checksum, and Don't Fragment if
    /// `df`.
    fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, transport: &[u8], df: bool) -> Vec<u8> {
        let mut p = vec![0u8; IPV4_MIN_HEADER_LEN];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&((IPV4_MIN_HEADER_LEN + transport.len()) as u16).to_be_bytes());
        p[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        if df {
            p[6] = 0x40;
        }
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        let sum = !fold(sum16(&p, 0));
        p[10..12].copy_from_slice(&sum.to_be_bytes());
        p.extend_from_slice(transport);
        p
    }

    fn ipv4_pseudo_header_sum(packet: &[u8], transport_len: usize) -> u64 {
        sum16(&packet[12..20], 0) + transport_len as u64 + u64::from(packet[9])
    }

    fn ipv4_checksums_valid(packet: &[u8]) -> bool {
        let header_ok = fold(sum16(&packet[..IPV4_MIN_HEADER_LEN], 0)) == 0xffff;
        let transport = &packet[IPV4_MIN_HEADER_LEN..];
        let sum = ipv4_pseudo_header_sum(packet, transport.len());
        header_ok && fold(sum16(transport, sum)) == 0xffff
    }

    /// Whether an IPv4 packet's header checksum is valid, and its TCP or
    /// UDP checksum left partial, completing to a valid one.
    fn ipv4_checksum_partial(packet: &[u8]) -> bool {
        let header_ok = fold(sum16(&packet[..IPV4_MIN_HEADER_LEN], 0)) == 0xffff;
        let offset = if packet[9] == 6 { 16 } else { 6 };
        let at = IPV4_MIN_HEADER_LEN + offset;
        let field = u16::from_be_bytes([packet[at], packet[at + 1]]);
        let partial = fold(ipv4_pseudo_header_sum(
            packet,
            packet.len() - IPV4_MIN_HEADER_LEN,
        ));
        let mut completed = packet.to_vec();
        assert!(finish_checksum(&mut completed, IPV4_MIN_HEADER_LEN, offset));
        header_ok && field == partial && ipv4_checksums_valid(&completed)
    }

    /// UDP over IPv4 with the checksum left to us, as the kernel hands it
    /// over with NEEDS_CSUM.
    fn udp_v4_needs_csum(body: &[u8]) -> (VirtioNetHdr, Vec<u8>) {
        let len = 8 + body.len();
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&1000u16.to_be_bytes());
        udp[2..4].copy_from_slice(&2000u16.to_be_bytes());
        udp[4..6].copy_from_slice(&(len as u16).to_be_bytes());
        udp.extend_from_slice(body);
        let mut p = ipv4(US_V4, PEER_V4, 17, &udp, true);
        let partial = fold(ipv4_pseudo_header_sum(&p, len));
        p[26..28].copy_from_slice(&partial.to_be_bytes());
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            csum_start: 20,
            csum_offset: 6,
            ..no_offload()
        };
        (hdr, p)
    }

    #[test]
    fn sends_ipv4_packets() {
        let mut s = setup();
        let plain = ipv4(US_V4, PEER_V4, 59, b"over IPv4", true);
        let (hdr, udp) = udp_v4_needs_csum(b"checksum me, odd");
        assert!(!ipv4_checksums_valid(&udp));
        run(&mut s, &[(no_offload(), plain.clone()), (hdr, udp.clone())]);
        let got = received(&s);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].1, plain);
        // the UDP checksum stays partial, as with IPv6
        assert_eq!(got[1].1, udp);
        assert!(ipv4_checksum_partial(&got[1].1));
    }

    #[test]
    fn splits_ipv4_tcp_superpackets() {
        let mut s = setup();
        let payload: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&1000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&2000u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&5000u32.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = 0x18;
        tcp.extend_from_slice(&payload);
        let mut packet = ipv4(US_V4, PEER_V4, 6, &tcp, true);
        let partial = fold(ipv4_pseudo_header_sum(&packet, tcp.len()));
        packet[36..38].copy_from_slice(&partial.to_be_bytes());
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1360,
            csum_start: 20,
            csum_offset: 16,
        };
        run(&mut s, &[(hdr, packet)]);
        let got = received(&s);
        assert_eq!(got.len(), 4);
        let mut reassembled = Vec::new();
        for (i, (_, segment)) in got.iter().enumerate() {
            assert_eq!(segment[0] >> 4, 4);
            let total = usize::from(u16::from_be_bytes([segment[2], segment[3]]));
            assert_eq!(total, segment.len());
            assert!(ipv4_checksum_partial(segment), "segment {i}");
            // IDs count up from the superpacket's
            let id = u16::from_be_bytes([segment[4], segment[5]]);
            assert_eq!(id, 0x1234 + i as u16);
            let seq = u32::from_be_bytes(segment[24..28].try_into().unwrap());
            assert_eq!(seq, 5000 + 1360 * i as u32);
            reassembled.extend_from_slice(&segment[40..]);
        }
        assert_eq!(reassembled, payload);
    }

    #[test]
    fn ipv4_without_a_tunnel_waits_like_ipv6() {
        let mut s = setup();
        let p = ipv4(US_V4, Ipv4Addr::new(10, 42, 0, 9), 59, b"x", true);
        run(&mut s, &[(no_offload(), p)]);
        assert!(received(&s).is_empty());
        assert_eq!(s.stats.pending, 1);
        // under the IPv4-mapped address
        let mapped: Ipv6Addr = "::ffff:10.42.0.9".parse().unwrap();
        assert_eq!(
            s.control_rx.try_recv(),
            Ok(ControlEvent::NeedTunnel { overlay: mapped })
        );
        assert!(s.pending.contains(&mapped));
    }

    /// Decrypt what was sent through the relay R, as R and the peer would.
    fn received_via_relay(s: &Setup, relay_end: &DataTunnel) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        for record in s.captured.0.lock().unwrap().iter() {
            let group = SendGroup::parse(record);
            for chunk in group.datagrams.chunks(group.segment_size as usize) {
                let mut outer = chunk.to_vec();
                let payload = relay_end.open(&mut outer).expect("R can decrypt");
                let (_, inner) = crate::dataplane::relay::parse_payload(payload).unwrap();
                let mut inner = inner.to_vec();
                let packet = s.peer.open(&mut inner).expect("the peer can decrypt");
                // within the tunnel to the relay (path limit 1420)
                let max = 1420 - crate::dataplane::relay::OVERHEAD;
                packets.push(unpad(packet, max));
            }
        }
        packets
    }

    #[test]
    fn ipv4_too_big_for_a_relay() {
        let mut s = setup();
        let (relay_end, _) = relay_peer(&s);
        let df = ipv4(US_V4, PEER_V4, 59, &[1u8; 1400], true);
        let body: Vec<u8> = (0..1400u32).map(|i| i as u8).collect();
        let no_df = ipv4(US_V4, PEER_V4, 59, &body, false);
        run(
            &mut s,
            &[(no_offload(), df.clone()), (no_offload(), no_df.clone())],
        );
        assert_eq!((s.stats.too_big, s.stats.fragmented), (1, 1));
        // the one without Don't Fragment went out in two fragments of at
        // most 1420 - 51 bytes: 1344 bytes of data, then 56
        let fragments = received_via_relay(&s, &relay_end);
        assert_eq!(fragments.len(), 2);
        assert_eq!(s.stats.sent, 2);
        assert_eq!(fragments[0].len(), 20 + 1344);
        assert_eq!(fragments[1].len(), 20 + 56);
        assert_eq!(
            u16::from_be_bytes([fragments[0][6], fragments[0][7]]),
            0x2000
        );
        assert_eq!(
            u16::from_be_bytes([fragments[1][6], fragments[1][7]]),
            1344 / 8
        );
        let data: Vec<u8> = fragments.iter().flat_map(|f| f[20..].to_vec()).collect();
        assert_eq!(data, body);
        for f in &fragments {
            assert_eq!(fold(sum16(&f[..20], 0)), 0xffff);
            assert_eq!(&f[4..6], &no_df[4..6], "fragments share the ID");
        }
        // the one with Don't Fragment is answered
        let back = s.back.0.lock().unwrap();
        assert_eq!(back.len(), 1);
        let answer = &back[0][VIRTIO_NET_HDR_LEN..];
        assert_eq!(&answer[12..16], &PEER_V4.octets());
        assert_eq!(&answer[16..20], &US_V4.octets());
        // Destination Unreachable, Fragmentation Needed, for 1420 - 51
        assert_eq!((answer[9], answer[20], answer[21]), (1, 3, 4));
        assert_eq!(u16::from_be_bytes([answer[26], answer[27]]), 1369);
        assert_eq!(&answer[28..], &df[..answer.len() - 28]);
    }

    #[test]
    fn several_messages_in_one_work_item() {
        let mut s = setup();
        let a = ipv6(US, PEER, 59, b"a");
        let (hdr, big) = tcp_superpacket(&[7u8; 3000], 1000);
        let b = ipv6(US, PEER, 59, b"b");
        run(
            &mut s,
            &[
                (no_offload(), a.clone()),
                (hdr, big),
                (no_offload(), b.clone()),
            ],
        );
        let got = received(&s);
        assert_eq!(got.len(), 5);
        assert_eq!(got[0].1, a);
        assert_eq!(got[4].1, b);
        let counters: Vec<u64> = got.iter().map(|(c, _)| *c).collect();
        assert_eq!(counters, [0, 1, 2, 3, 4]);
    }

    #[test]
    fn queues_packets_without_tunnel() {
        let mut s = setup();
        let other: Ipv6Addr = "fd00::3".parse().unwrap();
        let p1 = ipv6(US, other, 59, b"1");
        let p2 = ipv6(US, other, 59, b"2");
        run(
            &mut s,
            &[(no_offload(), p1.clone()), (no_offload(), p2.clone())],
        );
        assert!(received(&s).is_empty());
        assert_eq!(s.stats.pending, 2);
        // exactly one notification for the new peer
        assert_eq!(
            s.control_rx.try_recv(),
            Ok(ControlEvent::NeedTunnel { overlay: other })
        );
        assert!(s.control_rx.try_recv().is_err());
        // queued as read from TUN, virtio-net header included
        let queued: Vec<Vec<u8>> = s.pending.take(&other).iter().map(|b| b.to_vec()).collect();
        assert_eq!(queued[0][VIRTIO_NET_HDR_LEN..], p1[..]);
        assert_eq!(queued[1][VIRTIO_NET_HDR_LEN..], p2[..]);
    }

    #[test]
    fn asks_again_when_the_request_was_lost() {
        let mut s = setup();
        let other: Ipv6Addr = "fd00::3".parse().unwrap();
        // the control channel is full: the request is lost, and so is the
        // entry with the packet
        let filler = || ControlEvent::NeedTunnel { overlay: US };
        while s.control_tx.try_send(filler()).is_ok() {}
        run(&mut s, &[(no_offload(), ipv6(US, other, 59, b"1"))]);
        assert_eq!(s.stats.control_dropped, 1);
        assert!(!s.pending.contains(&other));
        // once there's room, the next packet asks again
        while s.control_rx.try_recv().is_ok() {}
        run(&mut s, &[(no_offload(), ipv6(US, other, 59, b"2"))]);
        assert_eq!(
            s.control_rx.try_recv(),
            Ok(ControlEvent::NeedTunnel { overlay: other })
        );
        assert!(s.pending.contains(&other));
    }

    /// No peer is looked up for multicast and broadcast destinations.
    #[test]
    fn drops_multicast_and_broadcast() {
        let mut s = setup();
        let broadcast = Ipv4Addr::from(u32::from(US_V4) | 0xff);
        run(
            &mut s,
            &[
                (no_offload(), ipv6(US, "ff02::1".parse().unwrap(), 58, b"x")),
                (
                    no_offload(),
                    ipv4(US_V4, Ipv4Addr::new(224, 0, 0, 251), 17, b"x", true),
                ),
                (
                    no_offload(),
                    ipv4(US_V4, Ipv4Addr::BROADCAST, 17, b"x", true),
                ),
                (no_offload(), ipv4(US_V4, broadcast, 17, b"x", true)),
            ],
        );
        assert!(received(&s).is_empty());
        assert_eq!(s.stats.not_unicast, 4);
        assert_eq!(s.stats.pending, 0);
        assert!(s.control_rx.try_recv().is_err());
    }

    /// UDP from `src` to `dst`:`port`, as an IPv4 packet.
    fn udp_v4(src: Ipv4Addr, dst: Ipv4Addr, port: u16, payload: &[u8]) -> Vec<u8> {
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&port.to_be_bytes());
        udp[2..4].copy_from_slice(&port.to_be_bytes());
        udp[4..6].copy_from_slice(&(8 + payload.len() as u16).to_be_bytes());
        udp.extend_from_slice(payload);
        ipv4(src, dst, 17, &udp, false)
    }

    const LOCALSEND: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 167);

    /// Segment "friends" forwards LocalSend, to `members`.
    fn friends(s: &Setup, members: &[Ipv6Addr]) {
        s.addressing.set_segments(Segments(vec![Segment {
            name: "friends".into(),
            forward: vec!["224.0.0.167:53317".parse().unwrap()],
            open: false,
            members: members.to_vec(),
        }]));
    }

    #[test]
    fn multicast_goes_to_every_member_in_the_segment() {
        let mut s = setup_in(&["friends"]);
        let other: Ipv6Addr = "fd00::3".parse().unwrap();
        friends(&s, &[PEER, other]);
        let announce = udp_v4(US_V4, LOCALSEND, 53317, b"hello");
        let broadcast = udp_v4(US_V4, Ipv4Addr::BROADCAST, 53317, b"x");
        let other_port = udp_v4(US_V4, LOCALSEND, 53318, b"x");
        run(
            &mut s,
            &[
                (no_offload(), announce.clone()),
                (no_offload(), broadcast),
                (no_offload(), other_port),
            ],
        );
        // to the peer, unchanged
        let got: Vec<Vec<u8>> = received(&s).into_iter().map(|(_, p)| p).collect();
        assert_eq!(got, std::slice::from_ref(&announce));
        assert_eq!(s.stats.not_unicast, 2);
        // and queued for the member without a tunnel, which is asked for
        assert_eq!(s.stats.pending, 1);
        assert_eq!(
            s.control_rx.try_recv(),
            Ok(ControlEvent::NeedTunnel { overlay: other })
        );
        let queued: Vec<Vec<u8>> = s.pending.take(&other).iter().map(|b| b.to_vec()).collect();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0][VIRTIO_NET_HDR_LEN..], announce[..]);
    }

    #[test]
    fn multicast_needs_the_segment_in_the_members_certificate() {
        // a lighthouse named the peer, but its certificate doesn't list the
        // segment
        let mut s = setup_in(&["printer"]);
        friends(&s, &[PEER]);
        run(
            &mut s,
            &[(no_offload(), udp_v4(US_V4, LOCALSEND, 53317, b"x"))],
        );
        assert!(received(&s).is_empty());
        assert_eq!(s.stats.pending, 0);
    }

    #[test]
    fn queued_multicast_goes_only_to_its_member() {
        let mut s = setup_in(&["friends"]);
        let other: Ipv6Addr = "fd00::3".parse().unwrap();
        friends(&s, &[PEER, other]);
        let announce = udp_v4(US_V4, LOCALSEND, 53317, b"hello");
        let mut message = [&vnet_header(no_offload())[..], &announce].concat();
        let send = |s: &mut Setup, message: &mut [u8], only| {
            let mut output = Output::new(s.output_pool).unwrap();
            let mut ctx = TxContext {
                table: &s.table,
                conntrack: Box::leak(Box::new(Conntrack::new(1024, 1024))),
                pending: &s.pending,
                output_pool: s.output_pool,
                control: &s.control_tx,
                addressing: s.addressing,
                scratch: &mut vec![0; crate::dataplane::tx::FRAGMENT_SCRATCH],
                side: None,
                tick: 3,
                stats: &mut s.stats,
                rule_hits: Default::default(),
                resolver: None,
            };
            process_tun_message_to(message, &mut output, &mut ctx, Some(only));
            output.records().count()
        };
        // queued for `other`: neither sent to the peer again, nor queued
        // again
        assert_eq!(send(&mut s, &mut message, other), 0);
        assert_eq!(s.stats.pending, 0);
        assert!(s.control_rx.try_recv().is_err());
        assert_eq!(send(&mut s, &mut message, PEER), 1);
    }

    #[test]
    fn drops_bad_source_ipv4_and_garbage() {
        let mut s = setup();
        let spoofed = ipv6("fd00::66".parse().unwrap(), PEER, 59, b"x");
        let mut v5 = vec![0u8; 60];
        v5[0] = 0x55;
        let bad_gso = VirtioNetHdr {
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
            gso_size: 0,
            ..no_offload()
        };
        let p = ipv6(US, PEER, 59, b"y");
        run(
            &mut s,
            &[
                (no_offload(), spoofed),
                (
                    no_offload(),
                    ipv4(Ipv4Addr::new(10, 0, 0, 66), PEER_V4, 59, b"x", true),
                ),
                (no_offload(), v5),
                (no_offload(), vec![0x46; 20]),
                (bad_gso, p),
            ],
        );
        assert!(received(&s).is_empty());
        assert_eq!(s.stats.bad_source, 2);
        assert_eq!(s.stats.unsupported, 1);
        // the IPv4 header length is beyond the packet, and the bad GSO
        assert_eq!(s.stats.malformed, 2);
        // nothing was reserved for dropped packets
        assert_eq!(
            s.table.with_overlay(&PEER, |t| t.reserve_counters(1)),
            Some(Some(0))
        );
    }

    #[test]
    fn the_resolvers_packets_go_to_it() {
        let mut s = setup();
        let resolver: Ipv6Addr = "fd98:fb49:5e44::53".parse().unwrap();
        let (tx, rx) = bounded(1);
        s.resolver = Some(Box::leak(Box::new(ResolverTap::new(
            &[resolver.into()],
            tx,
        ))));
        let query = ipv6(US, resolver, 17, b"query");
        let spoofed = ipv6("fd00::66".parse().unwrap(), resolver, 17, b"x");
        // from a network we serve (here, one that covers the resolver's
        // address): a peer's query the system forwarded, not ours
        s.addressing
            .set_served(PrefixSet::new(["fd98::/16".parse().unwrap()]));
        let forwarded = ipv6("fd98::66".parse().unwrap(), resolver, 17, b"x");
        let p = ipv6(US, PEER, 59, b"y");
        run(
            &mut s,
            &[
                (no_offload(), forwarded),
                (no_offload(), query.clone()),
                (no_offload(), spoofed),
                // the queue is full
                (no_offload(), query.clone()),
                (no_offload(), p.clone()),
            ],
        );
        assert_eq!(rx.try_recv().unwrap(), query);
        assert!(rx.try_recv().is_err());
        assert_eq!(s.stats.resolver, 1);
        assert_eq!(s.stats.resolver_dropped, 2);
        assert_eq!(s.stats.bad_source, 1);
        // everything else goes on as before
        let sent = received(&s);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1, p);
    }

    #[test]
    fn sealed_payloads_and_keepalives() {
        let s = setup();
        let mut out = Output::new(s.output_pool).unwrap();
        s.table.with_overlay(&PEER, |t| {
            assert!(seal_payload(&s.table, t, &[0x10, 0xa0], &mut out, 4));
            assert_eq!((t.last_tx(), t.last_tx_data()), (4, 4));
            assert!(seal_payload(&s.table, t, &[], &mut out, 5));
            // a keepalive is activity, but not data
            assert_eq!((t.last_tx(), t.last_tx_data()), (5, 4));
        });
        let payloads: Vec<Vec<u8>> = out
            .records()
            .map(|r| {
                let group = SendGroup::parse(r);
                assert_eq!(group.dst, Direct::Udp(udp_endpoint()));
                let mut d = group.datagrams.to_vec();
                unpad(s.peer.open(&mut d).unwrap(), MAX_PAYLOAD)
            })
            .collect();
        assert_eq!(payloads, [vec![0x10, 0xa0], vec![]]);
    }

    #[test]
    fn checksum_helper_matches_reference() {
        // RFC 1071 example: words 0x0001 0xf203 0xf4f5 0xf6f7 sum to 0xddf2
        let mut data = vec![0, 0, 0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert!(finish_checksum(&mut data, 0, 0));
        assert_eq!(u16::from_be_bytes([data[0], data[1]]), !0xddf2);
        assert!(!finish_checksum(&mut data, 0, 9));
    }

    #[test]
    fn outbound_rejections_go_back_to_tun() {
        let mut s = setup();
        let rejecting = crate::dataplane::firewall::Rules {
            outbound: vec![crate::dataplane::firewall::Rule {
                protocol: crate::dataplane::firewall::Protocol::Tcp,
                port: Some(443.into()),
                peers: crate::dataplane::firewall::Peers::All,
                local: None,
            }],
            reject_outbound: true,
            ..crate::dataplane::firewall::Rules::default()
        };
        s.table
            .with_overlay(&PEER, |t| t.set_rules(rejecting.for_peer(PEER, &[])))
            .unwrap();
        let p = ipv6(US, PEER, 59, b"not allowed");
        run(&mut s, &[(no_offload(), p.clone())]);
        assert!(s.captured.0.lock().unwrap().is_empty());
        assert_eq!((s.stats.firewall, s.stats.rejected), (1, 1));
        let back = s.back.0.lock().unwrap();
        assert_eq!(back.len(), 1);
        let answer = &back[0][VIRTIO_NET_HDR_LEN..];
        // as if from the destination, to us
        assert_eq!(&answer[8..24], &PEER.octets());
        assert_eq!(&answer[24..40], &US.octets());
        assert_eq!((answer[6], answer[40], answer[41]), (58, 1, 1));
        assert!(transport_checksum_valid(answer));
    }
}
