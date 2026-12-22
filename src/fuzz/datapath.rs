//! The data path between two nodes A and B with a tunnel between them
//! (static keys, no control thread): TUN reads with arbitrary virtio-net
//! headers (offloads: GSO, checksums) through the send path of one node and
//! the receive path of the other, and arbitrary or corrupted datagrams.
//!
//! Checked, besides not panicking:
//! - every packet delivered to TUN comes from the sender's addresses;
//! - a packet without offloads, that the receive path can't coalesce,
//!   arrives unchanged (if at all), or as correct IPv4 fragments of itself
//!   if it's too big and may be fragmented;
//! - every record written to TUN has a virtio-net header and an IP packet;
//! - nothing sent or written to TUN holds a buffer's stale contents (the
//!   pool's canary, see `buffer::has_canary`), unless the input has parts
//!   of the canary itself;
//! - no buffers are leaked.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, OnceLock},
};

use crossbeam_channel::bounded;
use zeroize::Zeroizing;

use crate::dataplane::{
    addressing::{Addressing, Routes},
    aead::{AeadAlgorithm, KEY_LEN},
    buffer::{BufferPool, OUTPUT_BUF_SIZE, RECV_BUF_SIZE, has_canary, mentions_canary},
    endpoint::{Endpoint, UdpEndpoint},
    firewall::{Conntrack, PeerRules},
    gro::{Coalescer, TunOffload},
    pending::PendingTable,
    pipeline::Output,
    relay::RelayState,
    rx::{RxContext, RxStats, VIRTIO_NET_HDR_LEN, handle_datagram},
    table::TunnelTable,
    tunnel::{DataTunnel, DataTunnelParams, TunnelId},
    tx::{SendGroup, TxContext, TxStats, process_tun_message},
};
use crate::util::prefix::{Prefix, PrefixSet};

const POOL: usize = 16;

fn pools() -> (&'static BufferPool, &'static BufferPool) {
    static POOLS: OnceLock<(&'static BufferPool, &'static BufferPool)> = OnceLock::new();
    *POOLS.get_or_init(|| {
        (
            BufferPool::leaked(POOL, RECV_BUF_SIZE),
            BufferPool::leaked(POOL, OUTPUT_BUF_SIZE),
        )
    })
}

struct Side {
    overlay: Ipv6Addr,
    v4: Ipv4Addr,
    udp: UdpEndpoint,
    table: TunnelTable,
    conntrack: Conntrack,
    pending: PendingTable<'static>,
    relay: RelayState,
    addressing: Addressing,
    tx: TxStats,
    rx: RxStats,
}

impl Side {
    fn new(n: u8, peer: u8, mtu: usize, algorithm: AeadAlgorithm) -> Side {
        let overlay = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, n.into());
        let v4 = Ipv4Addr::new(10, 42, 0, n);
        let peer_overlay = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, peer.into());
        let peer_v4 = Ipv4Addr::new(10, 42, 0, peer);
        let udp = |n: u8| {
            UdpEndpoint::new(
                format!("[2001:db8::{n}]:4242").parse().unwrap(),
                Some(format!("2001:db8::{n}").parse().unwrap()),
            )
        };
        let table = TunnelTable::new();
        let tunnel = Arc::new(DataTunnel::new(DataTunnelParams {
            id: TunnelId::from_raw(n.into()),
            remote_id: TunnelId::from_raw(peer.into()),
            peer_overlay,
            addresses: vec![peer_overlay.into(), peer_v4.into()],
            routed: vec![],
            // from our address to the peer's: where the receive path
            // sees its packets come from (see `receive`)
            endpoint: UdpEndpoint::new(udp(peer).remote, udp(n).local).into(),
            algorithm,
            send_key: Zeroizing::new([n; KEY_LEN]),
            recv_key: Zeroizing::new([peer; KEY_LEN]),
            max_ciphertext_len: mtu + crate::dataplane::aead::TAG_LEN,
            segments: vec![],
            rules: PeerRules::allow_all(),
        }));
        table.insert(tunnel.clone());
        table.route(tunnel);
        Side {
            overlay,
            v4,
            udp: udp(n),
            table,
            conntrack: Conntrack::new(64, 64),
            pending: PendingTable::new(pools().0, 4),
            relay: RelayState::default(),
            addressing: Addressing::new(
                PrefixSet::new([
                    Prefix::host(IpAddr::V6(overlay)),
                    Prefix::host(IpAddr::V4(v4)),
                ]),
                PrefixSet::default(),
                Routes::default(),
            ),
            tx: TxStats::default(),
            rx: RxStats::default(),
        }
    }

    fn owns(&self, ip: IpAddr) -> bool {
        ip == IpAddr::V6(self.overlay) || ip == IpAddr::V4(self.v4)
    }
}

fn source(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(packet.get(12..16)?).ok()?)),
        6 => Some(IpAddr::from(<[u8; 16]>::try_from(packet.get(8..24)?).ok()?)),
        _ => None,
    }
}

/// The protocol of a packet, if the receive path might coalesce it (TCP,
/// UDP, or behind IPv6 extension headers).
fn coalescible(packet: &[u8]) -> bool {
    match packet.first().map(|b| b >> 4) {
        Some(4) => packet.get(9).is_some_and(|&p| p == 6 || p == 17),
        Some(6) => packet
            .get(6)
            .is_some_and(|&p| matches!(p, 0 | 6 | 17 | 43 | 44 | 60)),
        _ => true,
    }
}

/// The length of an IP packet according to its header.
fn ip_len(packet: &[u8]) -> usize {
    match packet[0] >> 4 {
        4 => usize::from(u16::from_be_bytes([packet[2], packet[3]])),
        _ => 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]])),
    }
}

/// Check `delivered`, what arrived of IPv4 packet `packet` (whose header
/// may clear Don't Fragment), as fragments of it: each is a well-formed
/// IPv4 fragment with a correct header checksum and the packet's addresses,
/// ID, protocol and TOS, whose data is the packet's data at its offset;
/// the first keeps the options, the last keeps the packet's More Fragments
/// flag, and no two overlap. Some may be missing (output buffers run out).
fn check_ipv4_fragments(packet: &[u8], delivered: &[Vec<u8>], mtu: usize) {
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    let field = u16::from_be_bytes([packet[6], packet[7]]);
    assert_eq!(field & 0x4000, 0, "fragmented a Don't Fragment packet");
    let (more, offset) = (field & 0x2000 != 0, usize::from(field & 0x1fff) * 8);
    let data = &packet[header_len..];
    let mut covered = vec![false; data.len()];
    for f in delivered {
        assert!(f.len() >= 20 && f[0] >> 4 == 4, "fragment isn't IPv4");
        assert!(f.len() <= mtu, "fragment of {} bytes, MTU {mtu}", f.len());
        let h = usize::from(f[0] & 0x0f) * 4;
        assert!(h >= 20 && h <= f.len(), "fragment header length {h}");
        assert_eq!(usize::from(u16::from_be_bytes([f[2], f[3]])), f.len());
        let sum = f[..h]
            .chunks(2)
            .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
            .sum::<u32>();
        let sum = (sum & 0xffff) + (sum >> 16);
        assert_eq!(
            (sum & 0xffff) + (sum >> 16),
            0xffff,
            "bad fragment header checksum"
        );
        assert_eq!(f[1], packet[1], "TOS changed");
        assert_eq!(f[4..6], packet[4..6], "ID changed");
        assert_eq!(f[9], packet[9], "protocol changed");
        assert_eq!(f[12..20], packet[12..20], "addresses changed");
        let ff = u16::from_be_bytes([f[6], f[7]]);
        assert_eq!(ff & 0x4000, 0, "fragment has Don't Fragment");
        let at = (usize::from(ff & 0x1fff) * 8)
            .checked_sub(offset)
            .expect("fragment before the packet's offset");
        let part = &f[h..];
        let end = at + part.len();
        assert!(end <= data.len(), "fragment past the packet's end");
        assert_eq!(part, &data[at..end], "fragment data changed");
        if at == 0 {
            assert_eq!(
                f[20..h],
                packet[20..header_len],
                "first fragment lost options"
            );
        }
        let mf = ff & 0x2000 != 0;
        assert_eq!(mf, end < data.len() || more, "wrong More Fragments flag");
        assert!(end < data.len() || !part.is_empty() || data.is_empty());
        for c in &mut covered[at..end] {
            assert!(!*c, "fragments overlap");
            *c = true;
        }
    }
}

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
        let len = usize::from(self.u16()).min(max).min(self.0.len());
        let (b, rest) = self.0.split_at(len);
        self.0 = rest;
        b.to_vec()
    }
}

struct Datapath {
    sides: [Side; 2],
    tun_offload: TunOffload,
    tick: u64,
    /// Datagrams sent, for replays and corruption: (to side, bytes).
    sent: Vec<(usize, Vec<u8>)>,
    /// Whether outputs must not hold the canary: the input has none of it.
    canary: bool,
}

impl Datapath {
    fn check_canary(&self, record: &[u8]) {
        assert!(
            !(self.canary && has_canary(record)),
            "stale buffer contents in an output"
        );
    }
}

impl Datapath {
    /// A datagram arriving at side `to` from the other side's address.
    /// Returns the packets delivered to TUN.
    fn receive(&mut self, to: usize, mut datagram: Vec<u8>) -> Vec<Vec<u8>> {
        let (_, pool_out) = pools();
        let src: Endpoint = UdpEndpoint::new(
            self.sides[1 - to].udp.remote,
            Some(self.sides[to].udp.remote.ip()),
        )
        .into();
        let peer = &self.sides[1 - to];
        let (peer_overlay, peer_v4) = (peer.overlay, peer.v4);
        let s = &mut self.sides[to];
        let (control, _control_rx) = bounded(16);
        let (handshakes, _handshakes_rx) = bounded(16);
        let mut output = Output::new(pool_out).unwrap();
        let mut gro = Coalescer::new(self.tun_offload);
        let mut ctx = RxContext {
            table: &s.table,
            conntrack: &s.conntrack,
            output_pool: pool_out,
            control: &control,
            handshakes: &handshakes,
            relay: &s.relay,
            addressing: &s.addressing,
            forward: None,
            tick: self.tick,
            tun_offload: self.tun_offload,
            stats: &mut s.rx,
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
        drop(ctx.forward.take());
        let canary = self.canary;
        let delivered: Vec<Vec<u8>> = output
            .records()
            .map(|r| {
                assert!(r.len() > VIRTIO_NET_HDR_LEN, "empty record to TUN");
                assert!(
                    !(canary && has_canary(r)),
                    "stale buffer contents in an output"
                );
                r[VIRTIO_NET_HDR_LEN..].to_vec()
            })
            .collect();
        for p in &delivered {
            let src = source(p).expect("delivered a non-IP packet");
            assert!(
                src == IpAddr::V6(peer_overlay) || src == IpAddr::V4(peer_v4),
                "delivered a packet from {src}"
            );
        }
        delivered
    }
}

pub fn run(data: &[u8]) {
    let mut r = Reader(data);
    let flags = r.u8();
    let mtu = [1280, 1420, 1500, 9000][usize::from(flags & 3)];
    let algorithm = if flags & 4 == 0 {
        AeadAlgorithm::ChaCha20Poly1305
    } else {
        AeadAlgorithm::ALL[AeadAlgorithm::ALL.len() - 1]
    };
    let mut dp = Datapath {
        sides: [
            Side::new(1, 2, mtu, algorithm),
            Side::new(2, 1, mtu, algorithm),
        ],
        tun_offload: if flags & 16 != 0 {
            TunOffload::None
        } else if flags & 8 != 0 {
            TunOffload::TcpUdp
        } else {
            TunOffload::Tcp
        },
        tick: 1,
        sent: vec![],
        canary: !mentions_canary(data),
    };
    let mut ops = 0;
    while !r.0.is_empty() && ops < 64 {
        ops += 1;
        let op = r.u8();
        let from = usize::from(op >> 7);
        match op & 7 {
            0..=3 => {
                // a TUN read, with addresses that get it through
                let mut vnet = [0u8; VIRTIO_NET_HDR_LEN];
                if op & 1 == 1 {
                    for b in &mut vnet {
                        *b = r.u8();
                    }
                }
                let fix = r.u8();
                let mut packet = r.bytes(70_000);
                let (s, d) = (&dp.sides[from], &dp.sides[1 - from]);
                if fix & 1 == 1 {
                    if packet.len() >= 40 && fix & 2 == 0 {
                        packet[0] = 0x60 | (packet[0] & 0x0f);
                        packet[8..24].copy_from_slice(&s.overlay.octets());
                        packet[24..40].copy_from_slice(&d.overlay.octets());
                        if fix & 4 == 0 {
                            let len = (packet.len() - 40).min(0xffff) as u16;
                            packet[4..6].copy_from_slice(&len.to_be_bytes());
                        }
                    } else if packet.len() >= 20 {
                        packet[0] = 0x40 | (packet[0] & 0x0f);
                        packet[12..16].copy_from_slice(&s.v4.octets());
                        packet[16..20].copy_from_slice(&d.v4.octets());
                        if fix & 4 == 0 {
                            let len = packet.len().min(0xffff) as u16;
                            packet[2..4].copy_from_slice(&len.to_be_bytes());
                        }
                    }
                }
                let plain = vnet == [0; VIRTIO_NET_HDR_LEN]
                    && !coalescible(&packet)
                    && source(&packet).is_some_and(|ip| s.owns(ip));
                let mut message = vnet.to_vec();
                message.extend_from_slice(&packet);
                let delivered = dp.tun_collect(from, &mut message);
                if plain {
                    // bytes beyond the IP length are dropped; packets
                    // shorter than it aren't sent
                    let len = ip_len(&packet);
                    assert!(delivered.is_empty() || len <= packet.len());
                    // IPv4 without Don't Fragment that's too big for the
                    // tunnel arrives in fragments (too big counts the whole
                    // read, so bytes beyond the IP length can make it one)
                    let fragmented = packet[0] >> 4 == 4
                        && packet[6] & 0x40 == 0
                        && packet.len() > mtu
                        && delivered.iter().any(|p| p[..] != packet[..len]);
                    if fragmented {
                        check_ipv4_fragments(&packet[..len], &delivered, mtu);
                    } else {
                        for p in &delivered {
                            assert_eq!(p[..], packet[..len], "a plain packet changed");
                        }
                    }
                }
            }
            4 => {
                // arbitrary bytes, often with a valid header
                let mut d = r.bytes(70_000);
                if op & 8 != 0 && d.len() >= 16 {
                    d[0] = 3;
                    d[1..4].fill(0);
                    let id = if from == 0 { 2u32 } else { 1 };
                    d[4..8].copy_from_slice(&id.to_be_bytes());
                }
                dp.receive(1 - from, d);
            }
            5 => {
                // a datagram sent before, corrupted or truncated
                if dp.sent.is_empty() {
                    continue;
                }
                let k = usize::from(r.u8()) % dp.sent.len();
                let (to, mut d) = dp.sent[k].clone();
                match r.u8() % 3 {
                    0 => {
                        let pos = usize::from(r.u16()) % d.len().max(1);
                        if let Some(b) = d.get_mut(pos) {
                            *b ^= r.u8() | 1;
                        }
                    }
                    1 => d.truncate(usize::from(r.u16()) % (d.len() + 1)),
                    _ => {}
                }
                dp.receive(to, d);
            }
            _ => dp.tick += u64::from(r.u16()),
        }
    }
    drop(dp);
    let (recv, out) = pools();
    assert_eq!(recv.available(), POOL, "receive buffers leaked");
    assert_eq!(out.available(), POOL, "output buffers leaked");
}

impl Datapath {
    /// A TUN read on side `from`: what it sends goes to the other side,
    /// whose deliveries are returned.
    fn tun_collect(&mut self, from: usize, message: &mut [u8]) -> Vec<Vec<u8>> {
        let (_, pool_out) = pools();
        let s = &mut self.sides[from];
        let (control, _control_rx) = bounded(16);
        let mut output = Output::new(pool_out).unwrap();
        let mut ctx = TxContext {
            table: &s.table,
            conntrack: &s.conntrack,
            pending: &s.pending,
            output_pool: pool_out,
            control: &control,
            addressing: &s.addressing,
            scratch: &mut vec![0; crate::dataplane::tx::FRAGMENT_SCRATCH],
            side: None,
            tick: self.tick,
            stats: &mut s.tx,
            rule_hits: Default::default(),
            resolver: None,
        };
        process_tun_message(message, &mut output, &mut ctx);
        if let Some(side) = ctx.side.take() {
            for record in side.records() {
                assert!(record.len() > VIRTIO_NET_HDR_LEN, "empty record to TUN");
                self.check_canary(record);
            }
        }
        let to = 1 - from;
        let peer_udp = UdpEndpoint::new(
            self.sides[to].udp.remote,
            Some(self.sides[from].udp.remote.ip()),
        );
        let mut datagrams = vec![];
        for record in output.records() {
            self.check_canary(record);
            let group = SendGroup::parse(record);
            assert_eq!(
                group.dst,
                crate::dataplane::endpoint::Direct::Udp(peer_udp),
                "sent somewhere else"
            );
            assert!(group.segment_size > 0);
            for d in group.datagrams.chunks(usize::from(group.segment_size)) {
                datagrams.push(d.to_vec());
            }
        }
        drop(output);
        let mut delivered = vec![];
        for d in datagrams {
            if self.sent.len() < 64 {
                self.sent.push((to, d.clone()));
            }
            delivered.extend(self.receive(to, d));
        }
        delivered
    }
}
