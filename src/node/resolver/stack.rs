//! The resolver's own small IP stack (smoltcp): the applications' packets
//! to the resolver addresses go in, and what it answers comes out, both as
//! plain IP packets.
//!
//! It answers UDP on port 53; TCP and other UDP ports get a reset and Port
//! Unreachable, so that a probe for DNS over TLS (port 853), as Android
//! sends, fails right away.

use std::{collections::VecDeque, net::IpAddr};

use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::udp,
    time::{Duration, Instant},
    wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint},
};

/// The DNS port.
const PORT: u16 = 53;
/// Datagrams each UDP buffer holds at most, and their bytes.
const UDP_PACKETS: usize = 64;
const UDP_BYTES: usize = 64 * 1024;
/// Packets waiting for the stack at most (the send path's queue holds
/// more anyway).
const MAX_INPUT: usize = 256;

/// A query that came in, and where to send the reply.
pub struct Datagram {
    pub msg: Vec<u8>,
    pub meta: udp::UdpMetadata,
}

/// The stack, with its UDP socket.
pub struct Stack {
    iface: Interface,
    sockets: SocketSet<'static>,
    udp: SocketHandle,
    device: Packets,
}

impl Stack {
    /// A stack on the resolver's `addresses`, for a device with `mtu`.
    pub fn new(addresses: &[IpAddr], mtu: u16, seed: u64) -> Stack {
        let mut device = Packets {
            input: VecDeque::new(),
            output: Vec::new(),
            mtu: usize::from(mtu),
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = seed;
        let mut iface = Interface::new(config, &mut device, Instant::now());
        iface.update_ip_addrs(|addrs| {
            for &address in addresses {
                let len = if address.is_ipv6() { 128 } else { 32 };
                // at most one per family: there's room
                let _ = addrs.push(IpCidr::new(address.into(), len));
            }
        });
        // replies go back to wherever the queries came from: on a device
        // without link layer, the gateway is only a formality
        for &address in addresses {
            let _ = match IpAddress::from(address) {
                IpAddress::Ipv4(v4) => iface.routes_mut().add_default_ipv4_route(v4),
                IpAddress::Ipv6(v6) => iface.routes_mut().add_default_ipv6_route(v6),
            };
        }
        let buffer = || {
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_PACKETS],
                vec![0; UDP_BYTES],
            )
        };
        let mut socket = udp::Socket::new(buffer(), buffer());
        socket
            .bind(IpListenEndpoint {
                addr: None,
                port: PORT,
            })
            .expect("a fresh socket binds");
        let mut sockets = SocketSet::new(Vec::new());
        let udp = sockets.add(socket);
        Stack {
            iface,
            sockets,
            udp,
            device,
        }
    }

    /// Take a packet from an application; `false` if too many wait already.
    pub fn input(&mut self, packet: Vec<u8>) -> bool {
        if self.device.input.len() >= MAX_INPUT {
            return false;
        }
        self.device.input.push_back(packet);
        true
    }

    /// Process the packets that came in, and send what's ready to go out
    /// (see `output`); returns the queries that came in over UDP.
    pub fn poll(&mut self, now: Instant) -> Vec<Datagram> {
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        let socket = self.sockets.get_mut::<udp::Socket>(self.udp);
        let mut queries = Vec::new();
        while let Ok((msg, meta)) = socket.recv() {
            queries.push(Datagram {
                msg: msg.to_vec(),
                meta,
            });
        }
        queries
    }

    /// Send a reply over UDP (with `meta` from its query); it goes out with
    /// the next `poll`. Dropped if the send buffer is full.
    pub fn reply(&mut self, msg: &[u8], meta: udp::UdpMetadata) -> bool {
        let socket = self.sockets.get_mut::<udp::Socket>(self.udp);
        socket.send_slice(msg, meta).is_ok()
    }

    /// The packets that are ready to go out (to the applications).
    pub fn output(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.device.output)
    }

    /// How soon `poll` needs to run again (`None`: only once a packet
    /// comes in).
    pub fn poll_delay(&mut self, now: Instant) -> Option<Duration> {
        self.iface.poll_delay(now, &self.sockets)
    }
}

/// The stack's device: packets in a queue each way.
struct Packets {
    input: VecDeque<Vec<u8>>,
    output: Vec<Vec<u8>>,
    mtu: usize,
}

struct Rx(Vec<u8>);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct Tx<'a>(&'a mut Vec<Vec<u8>>);

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push(packet);
        result
    }
}

impl Device for Packets {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _now: Instant) -> Option<(Rx, Tx<'_>)> {
        let packet = self.input.pop_front()?;
        Some((Rx(packet), Tx(&mut self.output)))
    }

    fn transmit(&mut self, _now: Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.output))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::dataplane::segment::{checksum, pseudo_header_sum};
    use std::net::Ipv6Addr;

    const RESOLVER: Ipv6Addr = super::super::IPV6;
    const APP: Ipv6Addr = Ipv6Addr::new(0xfd42, 0, 0, 0, 0, 0, 0, 2);

    /// An IPv6 packet from the application to the resolver.
    pub fn packet(proto: u8, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut transport = src_port.to_be_bytes().to_vec();
        transport.extend_from_slice(&dst_port.to_be_bytes());
        if proto == 17 {
            transport.extend_from_slice(&(8 + payload.len() as u16).to_be_bytes());
            transport.extend_from_slice(&[0, 0]);
        } else {
            // a SYN
            transport
                .extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0]);
        }
        transport.extend_from_slice(payload);
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&(transport.len() as u16).to_be_bytes());
        p.extend_from_slice(&[proto, 64]);
        p.extend_from_slice(&APP.octets());
        p.extend_from_slice(&RESOLVER.octets());
        p.extend_from_slice(&transport);
        let at = if proto == 17 { 46 } else { 56 };
        let sum = checksum(
            &p[40..],
            u64::from(pseudo_header_sum(&p, proto, transport.len())),
        );
        p[at..at + 2].copy_from_slice(&sum.to_be_bytes());
        p
    }

    fn stack() -> Stack {
        Stack::new(&[RESOLVER.into()], 1280, 1)
    }

    #[test]
    fn answers_udp_queries() {
        let mut s = stack();
        assert!(s.input(packet(17, 4000, 53, b"query")));
        let now = Instant::now();
        let queries = s.poll(now);
        assert_eq!(queries.len(), 1);
        assert_eq!(queries[0].msg, b"query");
        assert!(s.output().is_empty());
        assert!(s.reply(b"reply", queries[0].meta));
        assert!(s.poll(now).is_empty());
        let out = s.output();
        assert_eq!(out.len(), 1);
        let reply = &out[0];
        // from the resolver's port 53 to the application's port
        assert_eq!(&reply[8..24], &RESOLVER.octets());
        assert_eq!(&reply[24..40], &APP.octets());
        assert_eq!(reply[6], 17);
        assert_eq!(&reply[40..44], &[0, 53, 0x0f, 0xa0]);
        assert_eq!(&reply[48..], b"reply");
    }

    #[test]
    fn refuses_everything_else() {
        let mut s = stack();
        // DNS over TLS: reset
        s.input(packet(6, 4000, 853, b""));
        // another UDP port: Port Unreachable
        s.input(packet(17, 4000, 54, b"x"));
        // a broken checksum: nothing
        let mut broken = packet(17, 4000, 53, b"query");
        broken[46] ^= 1;
        s.input(broken);
        assert!(s.poll(Instant::now()).is_empty());
        let out = s.output();
        assert_eq!(out.len(), 2);
        let tcp = &out[0];
        assert_eq!(tcp[6], 6);
        assert_ne!(tcp[40 + 13] & 0x04, 0, "RST");
        let icmp = &out[1];
        assert_eq!((icmp[6], icmp[40], icmp[41]), (58, 1, 4));
    }

    #[test]
    fn keeps_a_limit() {
        let mut s = stack();
        for _ in 0..MAX_INPUT {
            assert!(s.input(packet(17, 4000, 53, b"q")));
        }
        assert!(!s.input(packet(17, 4000, 53, b"q")));
    }
}
