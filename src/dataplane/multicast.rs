//! Multicast and broadcast within segments (see "Segments" in
//! docs/wire-format.md).
//!
//! The overlay has no multicast or broadcast of its own. A segment is a
//! broadcast domain: the nodes whose certificates list it. The
//! configuration names, per segment, the UDP destinations (multicast or
//! broadcast addresses, with or without a port) that belong to it. A
//! packet from TUN to one of them is sent to each member of the segment
//! through its own tunnel, and a packet from a peer to one of them is
//! accepted only if the peer's certificate lists a segment of ours that
//! forwards it.

use std::{
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
};

use crate::dataplane::segment::IPPROTO_UDP;

/// A segment has at most this many nodes (see "Segments" in
/// docs/wire-format.md).
pub const MAX_NODES: usize = 32;

/// So a node sends to at most this many other members per segment.
pub const MAX_MEMBERS: usize = MAX_NODES - 1;

/// A UDP destination that belongs to a segment: an address, and a port or
/// any port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forward {
    pub addr: IpAddr,
    pub port: Option<u16>,
}

impl Forward {
    pub fn matches(&self, dst: IpAddr, port: u16) -> bool {
        self.addr == dst && self.port.is_none_or(|p| p == port)
    }
}

impl std::str::FromStr for Forward {
    type Err = String;

    /// `224.0.0.167:53317`, `[ff02::fb]:5353`, or an address alone for
    /// any port.
    fn from_str(text: &str) -> Result<Forward, String> {
        if let Ok(addr) = text.parse::<std::net::SocketAddr>() {
            return Ok(Forward {
                addr: addr.ip(),
                port: Some(addr.port()),
            });
        }
        let addr: IpAddr = text
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .map_err(|_| format!("{text:?} is neither an address nor an address with a port"))?;
        Ok(Forward { addr, port: None })
    }
}

impl std::fmt::Display for Forward {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.port {
            Some(port) => std::net::SocketAddr::new(self.addr, port).fmt(f),
            None => self.addr.fmt(f),
        }
    }
}

/// One of our segments: what it forwards, and its other members as far as
/// the lighthouses told us.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    pub name: Arc<str>,
    pub forward: Vec<Forward>,
    /// Overlay addresses, at most `MAX_MEMBERS`, never ours.
    pub members: Vec<Ipv6Addr>,
}

/// Our segments: those both our certificate lists and the configuration
/// forwards something in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Segments(pub Vec<Segment>);

impl Segments {
    /// The segments that forward UDP to `dst`:`port`.
    pub fn forwarding(&self, dst: IpAddr, port: u16) -> impl Iterator<Item = &Segment> {
        self.0
            .iter()
            .filter(move |s| s.forward.iter().any(|f| f.matches(dst, port)))
    }

    /// Whether a peer in `peer_segments` (from its certificate) may send us
    /// UDP to `dst`:`port`: a segment it's in forwards it here.
    pub fn accepts(&self, peer_segments: &[String], dst: IpAddr, port: u16) -> bool {
        self.forwarding(dst, port)
            .any(|s| peer_segments.iter().any(|p| **p == *s.name))
    }
}

/// The destination port of an unfragmented UDP packet directly after the
/// IP header: the only packets segments carry. Anything else (other
/// protocols, extension headers, fragments) isn't forwarded.
pub fn udp_port(packet: &[u8]) -> Option<u16> {
    let start = match packet.first()? >> 4 {
        4 => {
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            // neither More Fragments nor an offset
            let fragment = u16::from_be_bytes([*packet.get(6)?, *packet.get(7)?]) & 0x3fff;
            if *packet.get(9)? != IPPROTO_UDP || fragment != 0 {
                return None;
            }
            header_len
        }
        6 => {
            if *packet.get(6)? != IPPROTO_UDP {
                return None;
            }
            40
        }
        _ => return None,
    };
    let port = packet.get(start + 2..start + 4)?;
    Some(u16::from_be_bytes([port[0], port[1]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forward(s: &str) -> Forward {
        s.parse().unwrap()
    }

    #[test]
    fn parses_forward_entries() {
        assert_eq!(
            forward("224.0.0.167:53317"),
            Forward {
                addr: "224.0.0.167".parse().unwrap(),
                port: Some(53317)
            }
        );
        assert_eq!(forward("224.0.0.251").port, None);
        assert_eq!(forward("[ff02::fb]:5353").port, Some(5353));
        assert_eq!(forward("ff02::fb").port, None);
        assert_eq!(forward("[ff02::fb]").port, None);
        assert!("224.0.0.1:x".parse::<Forward>().is_err());
        assert!("localsend".parse::<Forward>().is_err());
        assert_eq!(
            forward("224.0.0.167:53317").to_string(),
            "224.0.0.167:53317"
        );
        assert_eq!(forward("[ff02::fb]:5353").to_string(), "[ff02::fb]:5353");
    }

    #[test]
    fn segments_forward_and_accept() {
        let segments = Segments(vec![
            Segment {
                name: "friends".into(),
                forward: vec![forward("224.0.0.167:53317")],
                members: vec![],
            },
            Segment {
                name: "printer".into(),
                forward: vec![forward("224.0.0.251")],
                members: vec![],
            },
        ]);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let names = |dst: &str, port| -> Vec<String> {
            segments
                .forwarding(ip(dst), port)
                .map(|s| s.name.to_string())
                .collect()
        };
        assert_eq!(names("224.0.0.167", 53317), ["friends"]);
        assert!(names("224.0.0.167", 53318).is_empty());
        assert_eq!(names("224.0.0.251", 5353), ["printer"]);
        assert_eq!(names("224.0.0.251", 1), ["printer"]);
        let friend = ["friends".to_string()];
        assert!(segments.accepts(&friend, ip("224.0.0.167"), 53317));
        // LocalSend only from friends, mDNS only from the printer segment
        assert!(!segments.accepts(&friend, ip("224.0.0.251"), 5353));
        assert!(!segments.accepts(&["printer".into()], ip("224.0.0.167"), 53317));
        assert!(!segments.accepts(&[], ip("224.0.0.167"), 53317));
    }

    #[test]
    fn only_plain_udp_has_a_port() {
        let mut v4 = vec![0u8; 28];
        v4[0] = 0x45;
        v4[9] = IPPROTO_UDP;
        v4[22..24].copy_from_slice(&53317u16.to_be_bytes());
        assert_eq!(udp_port(&v4), Some(53317));
        let mut fragment = v4.clone();
        fragment[6] = 0x20; // More Fragments
        assert_eq!(udp_port(&fragment), None);
        let mut later = v4.clone();
        later[7] = 1; // an offset
        assert_eq!(udp_port(&later), None);
        let mut dont_fragment = v4.clone();
        dont_fragment[6] = 0x40;
        assert_eq!(udp_port(&dont_fragment), Some(53317));
        let mut tcp = v4.clone();
        tcp[9] = 6;
        assert_eq!(udp_port(&tcp), None);
        assert_eq!(udp_port(&v4[..23]), None);

        let mut v6 = vec![0u8; 48];
        v6[0] = 0x60;
        v6[6] = IPPROTO_UDP;
        v6[42..44].copy_from_slice(&5353u16.to_be_bytes());
        assert_eq!(udp_port(&v6), Some(5353));
        v6[6] = 0; // a hop-by-hop header first
        assert_eq!(udp_port(&v6), None);
    }
}
