//! Packets to the networks a gateway serves, on their way to Weft's own
//! proxy instead of the TUN device (`gateway_proxy`, see `node::gateway`):
//! the receive path takes them out after the firewall, and the proxy's
//! answers go into the send path like packets from TUN (through an
//! `Injector`, see `resolver`).

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use crossbeam_channel::Sender;

use crate::dataplane::{addressing::Addressing, stream::Doorbell};

/// Packets on their way to the proxy at most; more are dropped (TCP sends
/// again, as after any loss).
pub const QUEUE: usize = 1024;

/// Where the receive path finds the proxy's packets, and where they go.
pub struct GatewayTap {
    /// Plain IP packets, as they came (checksums possibly partial: they
    /// were authenticated), each with the peer whose tunnel it came
    /// through: the proxy's limits are per peer, whatever addresses it
    /// sends from.
    packets: Sender<(Ipv6Addr, Vec<u8>)>,
    /// Wakes the proxy's thread.
    doorbell: Arc<Doorbell>,
}

impl GatewayTap {
    pub fn new(packets: Sender<(Ipv6Addr, Vec<u8>)>, doorbell: Arc<Doorbell>) -> GatewayTap {
        GatewayTap { packets, doorbell }
    }

    /// If `packet` (a plain IP packet the firewall let in, from `peer`) is
    /// for a network we serve rather than for us: hand it to the proxy, and
    /// whether it went (`false`: dropped, since the queue is full or it's
    /// for another overlay address). `None` if it's ours.
    pub fn take(&self, packet: &[u8], peer: Ipv6Addr, addressing: &Addressing) -> Option<bool> {
        let dst = destination(packet)?;
        if addressing.own.contains(dst) {
            return None;
        }
        // a served network that covers the overlay (e.g. a default route):
        // its addresses are certificates', never reached through us
        if addressing.in_overlay(dst) {
            return Some(false);
        }
        let sent = self.packets.try_send((peer, packet.to_vec())).is_ok();
        if sent {
            self.doorbell.ring();
        }
        Some(sent)
    }
}

/// An IP packet's destination (the receive path checked the header).
fn destination(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 => {
            let dst: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(dst)))
        }
        6 => {
            let dst: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(dst)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::prefix::{Prefix, PrefixSet};

    #[test]
    fn takes_whats_for_served_networks() {
        let (tx, rx) = crossbeam_channel::bounded(1);
        let tap = GatewayTap::new(tx, Arc::new(Doorbell::new().unwrap()));
        let us: IpAddr = "fd00::1".parse().unwrap();
        let peer: Ipv6Addr = "fd00::2".parse().unwrap();
        let addressing = Addressing::new(
            PrefixSet::new([Prefix::host(us)]),
            PrefixSet::new(["0.0.0.0/0".parse().unwrap()]),
            Default::default(),
        )
        .with_networks(&[
            "fd00::1/64".parse().unwrap(),
            "10.42.0.1/24".parse().unwrap(),
        ]);
        let mut v6 = vec![0x60; 40];
        v6[24..40].copy_from_slice(&"fd00::1".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(tap.take(&v6, peer, &addressing), None);
        let mut v4 = vec![0x45; 20];
        v4[16..20].copy_from_slice(&[192, 168, 1, 7]);
        assert_eq!(tap.take(&v4, peer, &addressing), Some(true));
        assert_eq!(rx.try_recv().unwrap(), (peer, v4.clone()));
        assert_eq!(tap.take(&v4, peer, &addressing), Some(true));
        // the queue is full
        assert_eq!(tap.take(&v4, peer, &addressing), Some(false));
        assert_eq!(tap.take(&[0x45, 0], peer, &addressing), None);
        // never to the overlay, though served
        while rx.try_recv().is_ok() {}
        let mut overlay = v4.clone();
        overlay[16..20].copy_from_slice(&[10, 42, 0, 7]);
        assert_eq!(tap.take(&overlay, peer, &addressing), Some(false));
        v6[24..40].copy_from_slice(&"fd00::7".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(tap.take(&v6, peer, &addressing), Some(false));
        assert!(rx.try_recv().is_err());
    }
}
