//! Packets from TUN to Weft's own DNS resolver (see `node::resolver`): the
//! send path takes them out before routing, and hands them to the resolver
//! thread, which answers into the TUN device itself.

use std::net::IpAddr;

use arrayvec::ArrayVec;
use crossbeam_channel::{Sender, TrySendError};

use crate::dataplane::{
    tun::partial_checksum,
    vnet::{VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_NONE, VirtioNetHdr},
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::vnet::VIRTIO_NET_HDR_GSO_TCPV6;
    use std::net::{Ipv4Addr, Ipv6Addr};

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
