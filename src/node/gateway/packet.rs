//! The packets the proxy takes apart and puts together itself: UDP and
//! ICMP echo (TCP goes to smoltcp as it is).
//!
//! What comes in passed the receive path's checks (a well-formed header,
//! the source the peer may use, see `dataplane::rx`); checksums aren't
//! checked: the packets were authenticated, and may carry partial ones.

use std::net::{IpAddr, SocketAddr};

use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{
        Icmpv4Packet, Icmpv4Repr, Icmpv6Packet, Icmpv6Repr, IpAddress, IpProtocol, Ipv4Packet,
        Ipv4Repr, Ipv6Packet, Ipv6Repr, TcpPacket, TcpSeqNumber, UdpPacket, UdpRepr,
    },
};

/// A hop limit for what we send, as a host would.
const HOP_LIMIT: u8 = 64;

/// What a packet is to the proxy.
#[derive(Debug, PartialEq, Eq)]
pub enum Parsed<'a> {
    /// TCP: for smoltcp, with the connection it opens (if it's a SYN).
    Tcp(Option<Syn>),
    Udp(Datagram<'a>),
    Echo(Echo<'a>),
}

/// A SYN (without ACK): a new connection, from `from` to `to`, starting
/// with sequence number `seq`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Syn {
    pub from: SocketAddr,
    pub to: SocketAddr,
    pub seq: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Datagram<'a> {
    pub from: SocketAddr,
    pub to: SocketAddr,
    pub payload: &'a [u8],
}

/// An echo request (ping).
#[derive(Debug, PartialEq, Eq)]
pub struct Echo<'a> {
    pub from: IpAddr,
    pub to: IpAddr,
    pub ident: u16,
    pub seq: u16,
    pub data: &'a [u8],
}

/// Take `packet` apart; `None` if the proxy has nothing for it (other
/// protocols, ICMP but echo requests, IPv4 fragments, IPv6 extension
/// headers).
pub fn parse(packet: &[u8]) -> Option<Parsed<'_>> {
    let (from, to, protocol, payload) = match packet.first()? >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            if ip.more_frags() || ip.frag_offset() != 0 {
                return None;
            }
            let (from, to) = (IpAddr::V4(ip.src_addr()), IpAddr::V4(ip.dst_addr()));
            let header = usize::from(ip.header_len());
            let total = usize::from(ip.total_len());
            (from, to, ip.next_header(), packet.get(header..total)?)
        }
        6 => {
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            let (from, to) = (IpAddr::V6(ip.src_addr()), IpAddr::V6(ip.dst_addr()));
            let len = usize::from(ip.payload_len());
            (from, to, ip.next_header(), packet.get(40..40 + len)?)
        }
        _ => return None,
    };
    match protocol {
        IpProtocol::Tcp => {
            let tcp = TcpPacket::new_checked(payload).ok()?;
            let syn = (tcp.syn() && !tcp.ack()).then(|| Syn {
                from: SocketAddr::new(from, tcp.src_port()),
                to: SocketAddr::new(to, tcp.dst_port()),
                seq: tcp.seq_number().0 as u32,
            });
            Some(Parsed::Tcp(syn))
        }
        IpProtocol::Udp => {
            let udp = UdpPacket::new_checked(payload).ok()?;
            let (src, dst) = (IpAddress::from(from), IpAddress::from(to));
            let repr = UdpRepr::parse(&udp, &src, &dst, &ChecksumCapabilities::ignored()).ok()?;
            if repr.dst_port == 0 {
                return None;
            }
            Some(Parsed::Udp(Datagram {
                from: SocketAddr::new(from, repr.src_port),
                to: SocketAddr::new(to, repr.dst_port),
                payload: udp.payload(),
            }))
        }
        IpProtocol::Icmp => {
            let icmp = Icmpv4Packet::new_checked(payload).ok()?;
            match Icmpv4Repr::parse(&icmp, &ChecksumCapabilities::ignored()).ok()? {
                Icmpv4Repr::EchoRequest {
                    ident,
                    seq_no,
                    data,
                } => Some(Parsed::Echo(Echo {
                    from,
                    to,
                    ident,
                    seq: seq_no,
                    data,
                })),
                _ => None,
            }
        }
        IpProtocol::Icmpv6 => {
            let (IpAddr::V6(src), IpAddr::V6(dst)) = (from, to) else {
                return None;
            };
            let icmp = Icmpv6Packet::new_checked(payload).ok()?;
            match Icmpv6Repr::parse(&src, &dst, &icmp, &ChecksumCapabilities::ignored()).ok()? {
                Icmpv6Repr::EchoRequest {
                    ident,
                    seq_no,
                    data,
                } => Some(Parsed::Echo(Echo {
                    from,
                    to,
                    ident,
                    seq: seq_no,
                    data,
                })),
                _ => None,
            }
        }
        _ => None,
    }
}

/// An IP packet from `from` to `to` with `protocol` and a payload of
/// `len` bytes, which `payload` writes; `None` if the addresses' families
/// differ.
fn ip_packet(
    from: IpAddr,
    to: IpAddr,
    protocol: IpProtocol,
    len: usize,
    payload: impl FnOnce(&mut [u8]),
) -> Option<Vec<u8>> {
    let caps = ChecksumCapabilities::default();
    match (from, to) {
        (IpAddr::V4(src_addr), IpAddr::V4(dst_addr)) => {
            let repr = Ipv4Repr {
                src_addr,
                dst_addr,
                next_header: protocol,
                payload_len: len,
                hop_limit: HOP_LIMIT,
            };
            let mut buf = vec![0; repr.buffer_len() + len];
            let mut ip = Ipv4Packet::new_unchecked(&mut buf);
            repr.emit(&mut ip, &caps);
            payload(ip.payload_mut());
            Some(buf)
        }
        (IpAddr::V6(src_addr), IpAddr::V6(dst_addr)) => {
            let repr = Ipv6Repr {
                src_addr,
                dst_addr,
                next_header: protocol,
                payload_len: len,
                hop_limit: HOP_LIMIT,
            };
            let mut buf = vec![0; repr.buffer_len() + len];
            let mut ip = Ipv6Packet::new_unchecked(&mut buf);
            repr.emit(&mut ip);
            payload(ip.payload_mut());
            Some(buf)
        }
        _ => None,
    }
}

/// Lower the MSS a SYN announces, so that what we send back fits in packets
/// of at most `max` bytes (MSS clamping, as routers do): our TCP stack
/// doesn't learn the path's MTU. Its checksum stays as it is: nothing checks
/// it here (see the module), and it may be a partial one.
pub fn clamp_mss(packet: &mut [u8], max: u16) {
    let (ip_header, end) = match packet.first().map(|b| b >> 4) {
        Some(4) => match Ipv4Packet::new_checked(&*packet) {
            Ok(ip) => (usize::from(ip.header_len()), usize::from(ip.total_len())),
            Err(_) => return,
        },
        Some(6) => match Ipv6Packet::new_checked(&*packet) {
            Ok(ip) => (40, 40 + usize::from(ip.payload_len())),
            Err(_) => return,
        },
        _ => return,
    };
    // the IP and the TCP header (without options) come off
    let limit = usize::from(max).saturating_sub(ip_header + 20);
    let limit = u16::try_from(limit).unwrap_or(u16::MAX);
    let Some(tcp) = packet.get_mut(ip_header..end) else {
        return;
    };
    let Some(&offset) = tcp.get(12) else {
        return;
    };
    let header = usize::from(offset >> 4) * 4;
    let Some(options) = tcp.get_mut(20..header) else {
        return;
    };
    let mut i = 0;
    while let Some(&kind) = options.get(i) {
        match kind {
            // the end of the options
            0 => return,
            // no-operation
            1 => i += 1,
            _ => {
                let len = match options.get(i + 1) {
                    Some(&len) if len >= 2 => usize::from(len),
                    _ => return,
                };
                if kind == 2 && len == 4 {
                    if let Some(mss) = options.get_mut(i + 2..i + 4)
                        && u16::from_be_bytes([mss[0], mss[1]]) > limit
                    {
                        mss.copy_from_slice(&limit.to_be_bytes());
                    }
                    return;
                }
                i += len;
            }
        }
    }
}

/// Let an IPv4 packet be fragmented (clear Don't Fragment, which smoltcp
/// sets on all of them): the tunnel then fragments what's too big for the
/// path, rather than answer the proxy that it is, which it can't take in.
/// We sent it, so it's ours to decide; IPv6 packets stay as they are.
pub fn allow_fragments(packet: &mut [u8]) {
    let Ok(mut ip) = Ipv4Packet::new_checked(packet) else {
        return;
    };
    if ip.version() == 4 && ip.dont_frag() {
        ip.set_dont_frag(false);
        ip.fill_checksum();
    }
}

/// The reset that refuses the connection `syn` opens (RFC 9293 3.10.7.1).
pub fn tcp_reset(syn: &Syn) -> Option<Vec<u8>> {
    let (src, dst) = (IpAddress::from(syn.to.ip()), IpAddress::from(syn.from.ip()));
    ip_packet(syn.to.ip(), syn.from.ip(), IpProtocol::Tcp, 20, |buf| {
        let mut tcp = TcpPacket::new_unchecked(buf);
        tcp.set_src_port(syn.to.port());
        tcp.set_dst_port(syn.from.port());
        tcp.set_seq_number(TcpSeqNumber(0));
        tcp.set_ack_number(TcpSeqNumber(syn.seq.wrapping_add(1) as i32));
        tcp.set_header_len(20);
        tcp.clear_flags();
        tcp.set_rst(true);
        tcp.set_ack(true);
        tcp.set_window_len(0);
        tcp.set_urgent_at(0);
        tcp.fill_checksum(&src, &dst);
    })
}

/// A UDP datagram from `from` to `to`.
pub fn udp(from: SocketAddr, to: SocketAddr, data: &[u8]) -> Option<Vec<u8>> {
    let repr = UdpRepr {
        src_port: from.port(),
        dst_port: to.port(),
    };
    let (src, dst) = (IpAddress::from(from.ip()), IpAddress::from(to.ip()));
    let len = repr.header_len() + data.len();
    // more than an IPv4 or a UDP header's length field holds
    if len > usize::from(u16::MAX) - 60 {
        return None;
    }
    ip_packet(from.ip(), to.ip(), IpProtocol::Udp, len, |buf| {
        let mut udp = UdpPacket::new_unchecked(buf);
        repr.emit(
            &mut udp,
            &src,
            &dst,
            data.len(),
            |payload| payload.copy_from_slice(data),
            &ChecksumCapabilities::default(),
        );
    })
}

/// An echo reply from `from` to `to`.
pub fn echo_reply(from: IpAddr, to: IpAddr, ident: u16, seq: u16, data: &[u8]) -> Option<Vec<u8>> {
    let caps = ChecksumCapabilities::default();
    match (from, to) {
        (IpAddr::V4(_), IpAddr::V4(_)) => {
            let repr = Icmpv4Repr::EchoReply {
                ident,
                seq_no: seq,
                data,
            };
            ip_packet(from, to, IpProtocol::Icmp, repr.buffer_len(), |buf| {
                repr.emit(&mut Icmpv4Packet::new_unchecked(buf), &caps);
            })
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let repr = Icmpv6Repr::EchoReply {
                ident,
                seq_no: seq,
                data,
            };
            ip_packet(from, to, IpProtocol::Icmpv6, repr.buffer_len(), |buf| {
                repr.emit(&src, &dst, &mut Icmpv6Packet::new_unchecked(buf), &caps);
            })
        }
        _ => None,
    }
}

/// An echo request as a ping socket takes it (without IP header; the
/// system sets the identifier, and the checksum).
pub fn echo_request(ipv4: bool, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut buf = vec![0; 8 + data.len()];
    buf[0] = if ipv4 { 8 } else { 128 };
    buf[6..8].copy_from_slice(&seq.to_be_bytes());
    buf[8..].copy_from_slice(data);
    buf
}

/// An echo reply as a ping socket gives it: its sequence number and data;
/// `None` if it's something else.
pub fn parse_echo_reply(ipv4: bool, msg: &[u8]) -> Option<(u16, &[u8])> {
    let kind = if ipv4 { 0 } else { 129 };
    if msg.len() < 8 || msg[0] != kind || msg[1] != 0 {
        return None;
    }
    Some((u16::from_be_bytes([msg[6], msg[7]]), &msg[8..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syns_announce_at_most_what_fits() {
        // a SYN with no-operations, a window scale and an MSS of 1380
        let syn = |v6: bool, mss: u16| {
            let (from, to): (IpAddr, IpAddr) = match v6 {
                true => ("fd00::2".parse().unwrap(), "fd00:1::7".parse().unwrap()),
                false => ("10.42.0.2".parse().unwrap(), "192.168.1.7".parse().unwrap()),
            };
            let mss = mss.to_be_bytes();
            let options = [1, 3, 3, 7, 2, 4, mss[0], mss[1]];
            ip_packet(from, to, IpProtocol::Tcp, 28, |buf| {
                buf[12] = 7 << 4;
                buf[13] = 0x02;
                buf[20..].copy_from_slice(&options);
            })
            .unwrap()
        };
        let mss = |packet: &[u8]| {
            let at = packet.len() - 2;
            u16::from_be_bytes([packet[at], packet[at + 1]])
        };
        for (v6, clamped) in [(false, 1240), (true, 1220)] {
            let mut packet = syn(v6, 1380);
            assert!(matches!(parse(&packet), Some(Parsed::Tcp(Some(_)))));
            clamp_mss(&mut packet, 1280);
            assert_eq!(mss(&packet), clamped);
            // smaller ones stay
            let mut packet = syn(v6, 536);
            clamp_mss(&mut packet, 1280);
            assert_eq!(mss(&packet), 536);
        }
        // broken options: nothing happens, nothing panics
        let mut packet = syn(false, 1380);
        let len = packet.len();
        packet[len - 4] = 2;
        packet[len - 3] = 0;
        let before = packet.clone();
        clamp_mss(&mut packet, 1280);
        assert_eq!(packet, before);
        for cut in 0..packet.len() {
            clamp_mss(&mut packet[..cut].to_vec(), 1280);
        }
    }

    #[test]
    fn ipv4_packets_may_be_fragmented() {
        let from: SocketAddr = "192.168.1.7:53".parse().unwrap();
        let to: SocketAddr = "10.42.0.2:5000".parse().unwrap();
        let mut packet = udp(from, to, &[7; 1300]).unwrap();
        assert!(Ipv4Packet::new_checked(&packet[..]).unwrap().dont_frag());
        allow_fragments(&mut packet);
        let ip = Ipv4Packet::new_checked(&packet[..]).unwrap();
        assert!(!ip.dont_frag() && ip.verify_checksum());
        assert_eq!(
            parse(&packet).is_some(),
            parse(&udp(from, to, &[7; 1300]).unwrap()).is_some()
        );
        // IPv6 stays as it is
        let v6 = udp(
            "[fd00::7]:53".parse().unwrap(),
            "[fd00::2]:5000".parse().unwrap(),
            b"x",
        );
        let mut changed = v6.clone().unwrap();
        allow_fragments(&mut changed);
        assert_eq!(Some(changed), v6);
    }

    #[test]
    fn datagrams_both_ways() {
        let from: SocketAddr = "10.42.0.2:5000".parse().unwrap();
        let to: SocketAddr = "192.168.1.7:53".parse().unwrap();
        let packet = udp(from, to, b"query").unwrap();
        assert_eq!(
            parse(&packet),
            Some(Parsed::Udp(Datagram {
                from,
                to,
                payload: b"query"
            }))
        );
        let from: SocketAddr = "[fd00::2]:5000".parse().unwrap();
        let to: SocketAddr = "[2001:db8::7]:53".parse().unwrap();
        let packet = udp(from, to, b"query").unwrap();
        assert!(matches!(parse(&packet), Some(Parsed::Udp(d)) if d.payload == b"query"));
        // a family each
        assert_eq!(udp(from, "10.0.0.1:1".parse().unwrap(), b""), None);
        // a fragment isn't
        let mut fragment = udp(
            "10.0.0.2:1".parse().unwrap(),
            "10.0.0.1:2".parse().unwrap(),
            b"x",
        )
        .unwrap();
        fragment[6] = 0x20;
        assert_eq!(parse(&fragment), None);
    }

    #[test]
    fn refusing_a_connection() {
        let syn = Syn {
            from: "10.42.0.2:40000".parse().unwrap(),
            to: "192.168.1.7:22".parse().unwrap(),
            seq: u32::MAX,
        };
        let reset = tcp_reset(&syn).unwrap();
        let ip = Ipv4Packet::new_checked(&reset[..]).unwrap();
        assert!(ip.verify_checksum());
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        let (src, dst) = (
            IpAddress::from(ip.src_addr()),
            IpAddress::from(ip.dst_addr()),
        );
        assert!(tcp.verify_checksum(&src, &dst));
        assert_eq!(
            (ip.src_addr().to_string(), tcp.src_port()),
            ("192.168.1.7".into(), 22)
        );
        assert_eq!(tcp.dst_port(), 40000);
        assert!(tcp.rst() && tcp.ack() && !tcp.syn());
        assert_eq!(tcp.ack_number(), TcpSeqNumber(0));
        assert_eq!(parse(&reset), Some(Parsed::Tcp(None)));
    }

    #[test]
    fn pings_both_ways() {
        for (from, to) in [("10.42.0.2", "192.168.1.7"), ("fd00::2", "2001:db8::7")] {
            let (from, to): (IpAddr, IpAddr) = (from.parse().unwrap(), to.parse().unwrap());
            // a reply parses as nothing (we only take requests)
            let reply = echo_reply(from, to, 7, 9, b"ping").unwrap();
            assert_eq!(parse(&reply), None);
            // a request, made by hand from the reply
            let mut request = reply.clone();
            let at = if from.is_ipv4() { 20 } else { 40 };
            request[at] = if from.is_ipv4() { 8 } else { 128 };
            assert_eq!(
                parse(&request),
                Some(Parsed::Echo(Echo {
                    from,
                    to,
                    ident: 7,
                    seq: 9,
                    data: b"ping"
                }))
            );
            let sent = echo_request(from.is_ipv4(), 9, b"ping");
            let mut back = sent.clone();
            back[0] = if from.is_ipv4() { 0 } else { 129 };
            assert_eq!(
                parse_echo_reply(from.is_ipv4(), &back),
                Some((9, &b"ping"[..]))
            );
            assert_eq!(parse_echo_reply(from.is_ipv4(), &sent), None);
        }
    }
}
