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
//! forwards it. It then needs an inbound firewall rule, unless the segment is
//! `open`.

use std::{
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
};

use crate::dataplane::segment::IPPROTO_UDP;

/// What a segment carries, and how many nodes it has at most (see
/// "Segments" in docs/wire-format.md).
pub use crate::weft_enroll::segments::{Forward, MAX_NODES};

/// So a node sends to at most this many other members per segment.
pub const MAX_MEMBERS: usize = MAX_NODES - 1;

/// A segment as configured.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Configured {
    pub name: String,
    pub forward: Vec<Forward>,
    /// See `Segment::open`.
    pub open: bool,
}

/// One of our segments: what it forwards, and its other members as far as
/// the lighthouses told us.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    pub name: Arc<str>,
    pub forward: Vec<Forward>,
    /// What it forwards needs no inbound rule: accepting it from the
    /// enrollment server's segments allowed it.
    pub open: bool,
    /// Overlay addresses, at most `MAX_MEMBERS`, never ours.
    pub members: Vec<Ipv6Addr>,
}

/// What a packet from a peer to one of our segments' destinations needs to
/// get in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Nothing more: the segment is open.
    Open,
    /// An inbound firewall rule.
    Rules,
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
    /// UDP to `dst`:`port`: a segment it's in forwards it here. One open
    /// segment it's in is enough for it to need no rule.
    pub fn accepts(&self, peer_segments: &[String], dst: IpAddr, port: u16) -> Option<Access> {
        let mut access = None;
        for segment in self.forwarding(dst, port) {
            if peer_segments.iter().any(|p| **p == *segment.name) {
                if segment.open {
                    return Some(Access::Open);
                }
                access = Some(Access::Rules);
            }
        }
        access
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
    fn segments_forward_and_accept() {
        let segments = Segments(vec![
            Segment {
                name: "friends".into(),
                forward: vec![forward("224.0.0.167:53317")],
                open: false,
                members: vec![],
            },
            Segment {
                name: "printer".into(),
                forward: vec![forward("224.0.0.251")],
                open: false,
                members: vec![],
            },
            Segment {
                name: "family".into(),
                forward: vec![forward("224.0.0.167:53317")],
                open: true,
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
        assert_eq!(names("224.0.0.167", 53317), ["friends", "family"]);
        assert!(names("224.0.0.167", 53318).is_empty());
        assert_eq!(names("224.0.0.251", 5353), ["printer"]);
        assert_eq!(names("224.0.0.251", 1), ["printer"]);
        let friend = ["friends".to_string()];
        let localsend = |peer: &[String]| segments.accepts(peer, ip("224.0.0.167"), 53317);
        assert_eq!(localsend(&friend), Some(Access::Rules));
        // the open segment doesn't open it for others, but does for those
        // in both
        assert_eq!(localsend(&["family".into()]), Some(Access::Open));
        let both = ["friends".to_string(), "family".to_string()];
        assert_eq!(localsend(&both), Some(Access::Open));
        // LocalSend only from friends, mDNS only from the printer segment
        assert_eq!(segments.accepts(&friend, ip("224.0.0.251"), 5353), None);
        assert_eq!(localsend(&["printer".into()]), None);
        assert_eq!(localsend(&[]), None);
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
