//! Packets between the data plane and Weft's own DNS resolver (see
//! `node::resolver`):
//!
//! - Packets from TUN to the resolver: the send path takes them out before
//!   routing, and hands them to the resolver thread, which answers into the
//!   TUN device itself (`ResolverTap`).
//! - The resolver's queries to zones' servers in the overlay: from our own
//!   overlay address, into the send path like packets from TUN (`Injector`);
//!   their replies, to ports the resolver reserved, the receive path takes
//!   out after the firewall (`ZoneTap`).
//!
//! And, the same way, between the data plane and a lighthouse's DNS server
//! (see `node::serve`): peers' queries (`ServeTap`), and its replies (an
//! `Injector`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use arrayvec::ArrayVec;
use crossbeam_channel::{Sender, TrySendError};

use crate::{
    dataplane::{
        addressing::Addressing,
        buffer::BufferPool,
        pipeline::{Message, MessageMeta, Pipeline, PipelineProducer, Work},
        tun::partial_checksum,
        vnet::{
            VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_LEN, VirtioNetHdr,
        },
    },
    util::work_queue,
};

/// Packets on their way to the resolver thread at most; more are dropped
/// (the applications ask again).
pub const QUEUE: usize = 256;

/// Where the send path finds the resolver's packets, and where they go.
pub struct ResolverTap {
    /// The resolver's addresses, at most one per family.
    addresses: ArrayVec<IpAddr, 2>,
    /// Plain IP packets, checksums complete.
    packets: Sender<Vec<u8>>,
}

impl ResolverTap {
    /// A tap for `addresses` (only the first two count, see
    /// `node::resolver::addresses`).
    pub fn new(addresses: &[IpAddr], packets: Sender<Vec<u8>>) -> ResolverTap {
        ResolverTap {
            addresses: addresses.iter().copied().take(2).collect(),
            packets,
        }
    }

    /// Whether a packet to `dst` is the resolver's.
    #[inline]
    pub fn is_for(&self, dst: IpAddr) -> bool {
        self.addresses.contains(&dst)
    }

    /// Hand a packet (from TUN, with its virtio-net header `hdr`) to the
    /// resolver thread, with its checksum completed; `false` if it's
    /// dropped: a superpacket (nothing the resolver answers sends one), a
    /// broken partial checksum, or the queue is full.
    pub fn take(&self, hdr: &VirtioNetHdr, packet: &[u8]) -> bool {
        if hdr.gso_type != VIRTIO_NET_HDR_GSO_NONE {
            return false;
        }
        let mut copy = packet.to_vec();
        if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
            let Some((at, sum)) = partial_checksum(hdr, packet) else {
                return false;
            };
            copy[at..at + 2].copy_from_slice(&sum);
        }
        match self.packets.try_send(copy) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => false,
        }
    }
}

/// The ports the resolver reserved on our addresses for its queries to
/// zones' servers in the overlay, by family and protocol: one bit per
/// port.
pub struct Ports {
    /// IPv6 UDP, IPv6 TCP, IPv4 UDP, IPv4 TCP.
    bits: Box<[[u64; 1024]; 4]>,
}

impl Ports {
    pub fn new() -> Ports {
        Ports {
            bits: Box::new([[0; 1024]; 4]),
        }
    }

    fn index(ipv6: bool, protocol: u8) -> Option<usize> {
        let protocol = match protocol {
            PROTO_UDP => 0,
            PROTO_TCP => 1,
            _ => return None,
        };
        Some(if ipv6 { 0 } else { 2 } + protocol)
    }

    /// Add `port` for `protocol` (UDP or TCP) on our address of the family.
    pub fn insert(&mut self, ipv6: bool, tcp: bool, port: u16) {
        let protocol = if tcp { PROTO_TCP } else { PROTO_UDP };
        if let Some(i) = Ports::index(ipv6, protocol) {
            self.bits[i][usize::from(port / 64)] |= 1 << (port % 64);
        }
    }

    fn contains(&self, ipv6: bool, protocol: u8, port: u16) -> bool {
        Ports::index(ipv6, protocol)
            .is_some_and(|i| self.bits[i][usize::from(port / 64)] & (1 << (port % 64)) != 0)
    }
}

impl Default for Ports {
    fn default() -> Ports {
        Ports::new()
    }
}

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
/// Where zones' servers answer from.
const DNS_PORT: u16 = 53;

/// Where the receive path finds the replies of zones' servers in the
/// overlay, and where they go: TCP and UDP from port 53 to one of our
/// addresses and a reserved port. Nobody else gets those ports (the
/// resolver binds real sockets to them), so these packets are nobody
/// else's.
pub struct ZoneTap {
    /// Ours, at most one per family: where the resolver's queries come
    /// from.
    addresses: ArrayVec<IpAddr, 2>,
    ports: Ports,
    /// Plain IP packets, as they came (checksums possibly partial: they
    /// were authenticated).
    packets: Sender<Vec<u8>>,
}

impl ZoneTap {
    pub fn new(addresses: &[IpAddr], ports: Ports, packets: Sender<Vec<u8>>) -> ZoneTap {
        ZoneTap {
            addresses: addresses.iter().copied().take(2).collect(),
            ports,
            packets,
        }
    }

    /// If `packet` (a plain IP packet, checked) is a reply for the
    /// resolver: hand it over, and whether it went (`false`: the queue is
    /// full, it's dropped). `None` if it's not one. IPv4 fragments and IPv6
    /// packets with extension headers aren't: they go on to TUN, where the
    /// reserved sockets take and ignore them.
    pub fn take(&self, packet: &[u8]) -> Option<bool> {
        let (dst, protocol, transport) = transport(packet)?;
        let src_port = u16::from_be_bytes([*transport.first()?, *transport.get(1)?]);
        let dst_port = u16::from_be_bytes([*transport.get(2)?, *transport.get(3)?]);
        if src_port != DNS_PORT
            || !self.ports.contains(dst.is_ipv6(), protocol, dst_port)
            || !self.addresses.contains(&dst)
        {
            return None;
        }
        Some(self.packets.try_send(packet.to_vec()).is_ok())
    }
}

/// Where the receive path finds peers' queries to a lighthouse's DNS server
/// (`[dns.serve]`, see `node::serve`), and where they go: TCP and UDP to
/// port 53 on any of our own addresses.
pub struct ServeTap {
    /// Plain IP packets, as they came (checksums possibly partial: they
    /// were authenticated).
    packets: Sender<Vec<u8>>,
}

impl ServeTap {
    pub fn new(packets: Sender<Vec<u8>>) -> ServeTap {
        ServeTap { packets }
    }

    /// If `packet` (a plain IP packet the firewall let in) is for the DNS
    /// server: hand it over, and whether it went (`false`: the queue is
    /// full, it's dropped). `None` if it's not. Fragments aren't, as for
    /// `ZoneTap`: queries are far smaller.
    pub fn take(&self, packet: &[u8], addressing: &Addressing) -> Option<bool> {
        let (dst, protocol, transport) = transport(packet)?;
        let port = u16::from_be_bytes([*transport.get(2)?, *transport.get(3)?]);
        if port != DNS_PORT
            || !matches!(protocol, PROTO_UDP | PROTO_TCP)
            || !addressing.own.contains(dst)
        {
            return None;
        }
        Some(self.packets.try_send(packet.to_vec()).is_ok())
    }
}

/// A plain IP packet's destination, protocol and what follows the IP
/// header. `None` for IPv4 fragments; IPv6 extension headers count as the
/// protocol.
fn transport(packet: &[u8]) -> Option<(IpAddr, u8, &[u8])> {
    match packet.first()? >> 4 {
        4 => {
            let header = usize::from(packet.first()? & 0xf) * 4;
            let fragment = u16::from_be_bytes([*packet.get(6)?, *packet.get(7)?]);
            // more fragments, or an offset
            if fragment & 0x3fff != 0 {
                return None;
            }
            let dst: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
            Some((
                IpAddr::V4(Ipv4Addr::from(dst)),
                *packet.get(9)?,
                packet.get(header..)?,
            ))
        }
        6 => {
            let dst: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
            Some((
                IpAddr::V6(Ipv6Addr::from(dst)),
                *packet.get(6)?,
                packet.get(40..)?,
            ))
        }
        _ => None,
    }
}

/// The resolver's way into the send path: one more input, like a TUN
/// queue, with a pipeline of its own (to the UDP socket, and Packet Too
/// Big back to TUN).
pub struct Injector<'n, 'a> {
    pool: &'a BufferPool,
    pipeline: &'n Pipeline<'a>,
    producer: PipelineProducer<'a>,
    work: work_queue::Sender<Work<'n, 'a>>,
}

impl<'n, 'a> Injector<'n, 'a> {
    pub fn new(
        pool: &'a BufferPool,
        pipeline: &'n Pipeline<'a>,
        producer: PipelineProducer<'a>,
        work: work_queue::Sender<Work<'n, 'a>>,
    ) -> Injector<'n, 'a> {
        Injector {
            pool,
            pipeline,
            producer,
            work,
        }
    }

    /// Send `packets` (plain IP, checksums complete) as if they came from
    /// TUN, as many as fit into one work item; the rest are dropped, as
    /// are all of them when there's no room (no buffer, or the ring is
    /// full): the resolver's stack sends again, or tries the next server.
    /// How many went.
    pub fn send(&mut self, packets: &[Vec<u8>]) -> usize {
        let mut messages = ArrayVec::new();
        for packet in packets {
            if messages.is_full() {
                break;
            }
            let Some(mut buf) = self.pool.get() else {
                break;
            };
            let len = VIRTIO_NET_HDR_LEN + packet.len();
            let Some(spare) = buf.spare_mut().get_mut(..len) else {
                continue;
            };
            // no offloads: a zeroed header
            spare[..VIRTIO_NET_HDR_LEN].fill(0);
            spare[VIRTIO_NET_HDR_LEN..].copy_from_slice(packet);
            buf.set_len(len);
            messages.push(Message {
                buf,
                meta: MessageMeta::Tun,
            });
        }
        if messages.is_empty() {
            return 0;
        }
        let Some(ticket) = self.producer.reserve() else {
            return 0;
        };
        let sent = messages.len();
        let work = Work {
            pipeline: self.pipeline,
            ticket,
            messages,
        };
        match self.work.send(work) {
            Ok(()) => sent,
            Err(err) => {
                let work = err.into_inner();
                work.pipeline.complete(work.ticket, None);
                0
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::vnet::VIRTIO_NET_HDR_GSO_TCPV6;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// A packet from `src`, port 53, to `dst` and `port`, with `protocol`.
    fn reply(src: IpAddr, dst: IpAddr, protocol: u8, port: u16) -> Vec<u8> {
        let mut transport = 53u16.to_be_bytes().to_vec();
        transport.extend(port.to_be_bytes());
        transport.extend([0; 16]);
        let mut p = match (src, dst) {
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let mut p = vec![0x60, 0, 0, 0, 0, 0, protocol, 64];
                p.extend(src.octets());
                p.extend(dst.octets());
                p
            }
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, protocol, 0, 0];
                p.extend(src.octets());
                p.extend(dst.octets());
                p
            }
            _ => unreachable!(),
        };
        p.extend(transport);
        p
    }

    #[test]
    fn takes_zone_replies() {
        let (tx, rx) = crossbeam_channel::bounded(8);
        let us6: IpAddr = "fd00::1".parse().unwrap();
        let us4: IpAddr = "10.0.0.1".parse().unwrap();
        let server6: IpAddr = "fd00::53".parse().unwrap();
        let server4: IpAddr = "10.0.0.53".parse().unwrap();
        let mut ports = Ports::new();
        ports.insert(true, false, 40000);
        ports.insert(true, true, 65535);
        ports.insert(false, true, 40001);
        let tap = ZoneTap::new(&[us6, us4], ports, tx);
        for p in [
            reply(server6, us6, PROTO_UDP, 40000),
            reply(server6, us6, PROTO_TCP, 65535),
            reply(server4, us4, PROTO_TCP, 40001),
        ] {
            assert_eq!(tap.take(&p), Some(true));
            assert_eq!(rx.try_recv().unwrap(), p);
        }
        let other: IpAddr = "fd00::2".parse().unwrap();
        let mut from_elsewhere = reply(server6, us6, PROTO_UDP, 40000);
        from_elsewhere[40..42].copy_from_slice(&54u16.to_be_bytes());
        let mut fragment = reply(server4, us4, PROTO_TCP, 40001);
        fragment[6] = 0x20;
        for p in [
            // another port, protocol or address
            reply(server6, us6, PROTO_UDP, 40001),
            reply(server6, us6, PROTO_TCP, 40000),
            reply(server6, us6, PROTO_TCP, 40001),
            reply(server4, us4, PROTO_UDP, 40000),
            reply(server6, other, PROTO_UDP, 40000),
            from_elsewhere,
            fragment,
            vec![0x60, 0, 0],
            vec![],
        ] {
            assert_eq!(tap.take(&p), None);
        }
        assert!(rx.try_recv().is_err());
        // the queue full: dropped
        let p = reply(server6, us6, PROTO_UDP, 40000);
        for _ in 0..8 {
            assert_eq!(tap.take(&p), Some(true));
        }
        assert_eq!(tap.take(&p), Some(false));
    }

    #[test]
    fn injects_packets_like_tun() {
        use crate::dataplane::{buffer::RECV_BUF_SIZE, pipeline::Sink};
        struct Nowhere;
        impl<'a> Sink<'a> for Nowhere {
            fn write(
                &self,
                _: &mut dyn Iterator<Item = crate::dataplane::pipeline::Output<'a>>,
                _: Option<&mut crate::dataplane::stream::StreamSender<'a>>,
            ) {
            }
        }
        let pool = BufferPool::leaked(4, RECV_BUF_SIZE);
        let (pipeline, producer) = Pipeline::leaked(2, Box::new(Nowhere), None);
        let (mut txs, work) = work_queue::bounded(2, 1, 1);
        let mut injector = Injector::new(pool, pipeline, producer, txs.pop().unwrap());
        let work = work.register();
        assert_eq!(injector.send(&[vec![0x60; 40], vec![0x45; 20]]), 2);
        let item = work.iter().next().unwrap();
        assert_eq!(item.messages.len(), 2);
        let first = &item.messages[0];
        assert!(matches!(first.meta, MessageMeta::Tun));
        assert_eq!(&first.buf[..VIRTIO_NET_HDR_LEN], &[0; VIRTIO_NET_HDR_LEN]);
        assert_eq!(&first.buf[VIRTIO_NET_HDR_LEN..], &[0x60; 40]);
        // out of buffers: nothing goes (two are on their way)
        assert_eq!(injector.send(&vec![vec![1]; 3]), 2);
        assert_eq!(injector.send(&[vec![1]]), 0);
    }

    #[test]
    fn takes_whats_for_the_resolver() {
        let (tx, rx) = crossbeam_channel::bounded(1);
        let v6 = IpAddr::V6(Ipv6Addr::new(0xfd98, 0, 0, 0, 0, 0, 0, 0x53));
        let tap = ResolverTap::new(&[v6], tx);
        assert!(tap.is_for(v6));
        assert!(!tap.is_for(IpAddr::V4(Ipv4Addr::new(100, 100, 100, 53))));
        let plain = VirtioNetHdr::default();
        assert!(tap.take(&plain, &[1, 2, 3]));
        // the queue is full
        assert!(!tap.take(&plain, &[4]));
        assert_eq!(rx.try_recv().unwrap(), vec![1, 2, 3]);
        // superpackets aren't
        let tso = VirtioNetHdr {
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
            ..Default::default()
        };
        assert!(!tap.take(&tso, &[1]));
        // a partial checksum is completed: the sum of the bytes from
        // csum_start, with the pseudo-header sum already in its field
        let partial = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            csum_start: 2,
            csum_offset: 2,
            ..Default::default()
        };
        assert!(tap.take(&partial, &[0xff, 0xff, 0x12, 0x34, 0, 0, 0x01, 0x02]));
        let packet = rx.try_recv().unwrap();
        let expected = !(0x1234u16 + 0x0102);
        assert_eq!(&packet[4..6], &expected.to_be_bytes());
        // out of the packet: dropped
        let outside = VirtioNetHdr {
            csum_offset: 6,
            ..partial
        };
        assert!(!tap.take(&outside, &[0; 8]));
    }
}
