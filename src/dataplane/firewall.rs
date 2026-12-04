//! The inbound firewall and connection tracking.
//!
//! All rules allow. Inbound, everything else is denied. Outbound, everything
//! is allowed while there are no outbound rules; with at least one, the
//! rest is denied.
//!
//! A packet a rule doesn't allow still passes if it belongs to a connection
//! the other side's rules allowed (conntrack): replies to our connections
//! inbound, replies to the peer's connections outbound. Packets only create
//! conntrack entries if their replies wouldn't pass the rules anyway.
//!
//! The rules that apply to a peer are decided once per tunnel, from its
//! certificate (groups or overlay address): `Rules::for_peer` turns them
//! into a small `PeerRules` that only matches protocol and port.

use std::{
    collections::HashMap,
    fmt,
    net::Ipv6Addr,
    str::FromStr,
    sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering},
};

const NEXT_HOP_BY_HOP: u8 = 0;
const NEXT_TCP: u8 = 6;
const NEXT_UDP: u8 = 17;
const NEXT_ROUTING: u8 = 43;
const NEXT_FRAGMENT: u8 = 44;
const NEXT_AH: u8 = 51;
const NEXT_ICMPV6: u8 = 58;
const NEXT_DEST_OPTS: u8 = 60;

const ICMP_ECHO_REQUEST: u8 = 128;
const ICMP_ECHO_REPLY: u8 = 129;

const IPV6_HEADER_LEN: usize = 40;
/// More extension headers than this make a packet malformed.
const MAX_EXTENSION_HEADERS: usize = 8;

/// Protocol of a rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Any,
    Icmp,
    Tcp,
    Udp,
}

/// An IPv6 prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    addr: Ipv6Addr,
    prefix: u8,
}

impl Cidr {
    pub fn contains(&self, addr: Ipv6Addr) -> bool {
        let mask = u128::MAX
            .checked_shl(128 - u32::from(self.prefix))
            .unwrap_or(0);
        u128::from(addr) & mask == u128::from(self.addr) & mask
    }
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Cidr, String> {
        let invalid = || format!("invalid IPv6 prefix: {s}");
        let (addr, prefix) = s.split_once('/').ok_or_else(invalid)?;
        let addr: Ipv6Addr = addr.parse().map_err(|_| invalid())?;
        let prefix: u8 = prefix.parse().map_err(|_| invalid())?;
        if prefix > 128 {
            return Err(invalid());
        }
        Ok(Cidr { addr, prefix })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// Which peers a rule applies to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Peers {
    /// Every authenticated peer.
    All,
    /// Peers with any of these certificate groups.
    Groups(Vec<String>),
    /// Peers with an overlay address in any of these prefixes.
    Cidrs(Vec<Cidr>),
}

/// A rule, for either direction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub protocol: Protocol,
    /// Destination port (TCP and UDP only): ours for inbound rules, the
    /// peer's for outbound rules. `None` for any.
    pub port: Option<u16>,
    pub peers: Peers,
}

/// The configured rules.
#[derive(Clone, Debug, Default)]
pub struct Rules {
    pub inbound: Vec<Rule>,
    /// Empty: everything is allowed outbound.
    pub outbound: Vec<Rule>,
    /// Answer what the rules don't allow with an ICMPv6 error instead of
    /// dropping it silently.
    pub reject_inbound: bool,
    pub reject_outbound: bool,
}

impl Rules {
    /// The rules for a peer with this overlay address and these groups.
    pub fn for_peer(&self, overlay: Ipv6Addr, groups: &[String]) -> PeerRules {
        let allow = |rules: &[Rule]| {
            let mut allow = Vec::new();
            for rule in rules {
                let applies = match &rule.peers {
                    Peers::All => true,
                    Peers::Groups(g) => g.iter().any(|g| groups.contains(g)),
                    Peers::Cidrs(c) => c.iter().any(|c| c.contains(overlay)),
                };
                if applies && !allow.contains(&(rule.protocol, rule.port)) {
                    allow.push((rule.protocol, rule.port));
                }
            }
            AllowList(allow)
        };
        PeerRules {
            inbound: allow(&self.inbound),
            outbound: (!self.outbound.is_empty()).then(|| allow(&self.outbound)),
            reject_inbound: self.reject_inbound,
            reject_outbound: self.reject_outbound,
        }
    }
}

/// Protocol and port pairs a peer's packets may have in one direction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct AllowList(Vec<(Protocol, Option<u16>)>);

/// The rules for one peer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerRules {
    inbound: AllowList,
    /// `None` if there are no outbound rules (everything is allowed).
    outbound: Option<AllowList>,
    pub reject_inbound: bool,
    pub reject_outbound: bool,
}

impl PeerRules {
    /// Everything (for tests and test mode).
    #[cfg(any(test, feature = "insecure-test-mode"))]
    pub fn allow_all() -> PeerRules {
        PeerRules {
            inbound: AllowList(vec![(Protocol::Any, None)]),
            outbound: None,
            reject_inbound: false,
            reject_outbound: false,
        }
    }

    /// Whether an inbound packet with this flow passes the rules.
    pub fn allows_inbound(&self, flow: &Flow) -> bool {
        self.inbound.allows(flow)
    }

    pub fn has_outbound_rules(&self) -> bool {
        self.outbound.is_some()
    }

    /// Whether an outgoing packet with this flow passes the rules.
    pub fn allows_outbound(&self, flow: &Flow) -> bool {
        self.outbound.as_ref().is_none_or(|o| o.allows(flow))
    }
}

impl AllowList {
    /// Rules match the protocol and the flow's destination port.
    fn allows(&self, flow: &Flow) -> bool {
        let allow = &self.0;
        let matches = |protocol: Protocol, port: Option<u16>| {
            allow.iter().any(|&(p, rule_port)| {
                (p == Protocol::Any || p == protocol) && (rule_port.is_none() || rule_port == port)
            })
        };
        match *flow {
            Flow::Ports { proto, dst, .. } => {
                let protocol = if proto == NEXT_TCP {
                    Protocol::Tcp
                } else {
                    Protocol::Udp
                };
                matches(protocol, Some(dst))
            }
            Flow::IcmpEcho { .. } | Flow::IcmpOther => matches(Protocol::Icmp, None),
            Flow::Other { .. } => allow.contains(&(Protocol::Any, None)),
            // errors are needed (e.g. Packet Too Big), but only about
            // packets between the same two nodes (see `Flow::IcmpError`);
            // fragments after the first can't be reassembled without it,
            // which was checked
            Flow::IcmpError { reverse } => reverse,
            Flow::Fragment => true,
        }
    }
}

/// What the firewall needs to know about an IPv6 packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    /// TCP or UDP.
    Ports {
        proto: u8,
        src: u16,
        dst: u16,
    },
    IcmpEcho {
        request: bool,
        id: u16,
    },
    /// ICMPv6 error messages (types below 128). `reverse`: the packet it
    /// quotes was sent the other way between the same two addresses (from
    /// this error's destination to its source). The overlay is a single
    /// hop, so a peer's errors can only be about packets we sent it; any
    /// other error would let it affect our traffic with other peers (the
    /// kernel acts on the quoted addresses). Also false if the quoted
    /// header is incomplete.
    IcmpError {
        reverse: bool,
    },
    /// Other ICMPv6 informational messages.
    IcmpOther,
    /// Any other protocol.
    Other {
        proto: u8,
    },
    /// A fragment other than the first.
    Fragment,
}

/// Whether the ICMPv6 error `icmp` (in `packet`) quotes a packet sent from
/// `packet`'s destination to its source.
fn quotes_reverse(packet: &[u8], icmp: &[u8]) -> bool {
    // the quoted packet starts after the 8-byte ICMPv6 header
    let Some(quoted) = icmp.get(8..8 + IPV6_HEADER_LEN) else {
        return false;
    };
    quoted[8..24] == packet[24..40] && quoted[24..40] == packet[8..24]
}

impl Flow {
    /// Parse an IPv6 packet, following extension headers. Returns `None`
    /// for malformed packets.
    pub fn parse(packet: &[u8]) -> Option<Flow> {
        if packet.len() < IPV6_HEADER_LEN {
            return None;
        }
        let mut next = packet[6];
        let mut at = IPV6_HEADER_LEN;
        for _ in 0..MAX_EXTENSION_HEADERS {
            let rest = &packet[at..];
            match next {
                NEXT_TCP | NEXT_UDP => {
                    let ports = rest.get(..4)?;
                    return Some(Flow::Ports {
                        proto: next,
                        src: u16::from_be_bytes([ports[0], ports[1]]),
                        dst: u16::from_be_bytes([ports[2], ports[3]]),
                    });
                }
                NEXT_ICMPV6 => {
                    let kind = *rest.first()?;
                    return Some(match kind {
                        ICMP_ECHO_REQUEST | ICMP_ECHO_REPLY => {
                            let id = rest.get(4..6)?;
                            Flow::IcmpEcho {
                                request: kind == ICMP_ECHO_REQUEST,
                                id: u16::from_be_bytes([id[0], id[1]]),
                            }
                        }
                        0..128 => Flow::IcmpError {
                            reverse: quotes_reverse(packet, rest),
                        },
                        _ => Flow::IcmpOther,
                    });
                }
                NEXT_HOP_BY_HOP | NEXT_ROUTING | NEXT_DEST_OPTS => {
                    let header = rest.get(..2)?;
                    next = header[0];
                    at += (usize::from(header[1]) + 1) * 8;
                }
                NEXT_AH => {
                    let header = rest.get(..2)?;
                    next = header[0];
                    at += (usize::from(header[1]) + 2) * 4;
                }
                NEXT_FRAGMENT => {
                    let header = rest.get(..8)?;
                    let offset = u16::from_be_bytes([header[2], header[3]]) >> 3;
                    if offset != 0 {
                        return Some(Flow::Fragment);
                    }
                    next = header[0];
                    at += 8;
                }
                proto => return Some(Flow::Other { proto }),
            }
            if at > packet.len() {
                return None;
            }
        }
        None
    }

    /// The flow of the replies to a packet with this flow.
    fn reply(&self) -> Option<Flow> {
        match *self {
            Flow::Ports { proto, src, dst } => Some(Flow::Ports {
                proto,
                src: dst,
                dst: src,
            }),
            Flow::IcmpEcho { request: true, id } => Some(Flow::IcmpEcho { request: false, id }),
            Flow::Other { proto } => Some(Flow::Other { proto }),
            _ => None,
        }
    }

    /// The conntrack key of a packet in either direction, from our point of
    /// view: (protocol, our port, the peer's port). ICMP echo uses the
    /// identifier as our port, and who sent the request as the peer's (0:
    /// we did, 1: the peer did), so that a request and its replies share a
    /// key.
    fn key(&self, outgoing: bool) -> Option<(u8, u16, u16)> {
        match *self {
            Flow::Ports { proto, src, dst } if outgoing => Some((proto, src, dst)),
            Flow::Ports { proto, src, dst } => Some((proto, dst, src)),
            Flow::IcmpEcho { request, id } => {
                Some((NEXT_ICMPV6, id, u16::from(request != outgoing)))
            }
            Flow::Other { proto } => Some((proto, 0, 0)),
            _ => None,
        }
    }
}

/// Converts data-plane ticks to the seconds conntrack counts in.
pub const TICKS_PER_SECOND: u64 = 10;

/// How long a connection stays tracked without outgoing packets, in
/// seconds.
fn timeout(proto: u8) -> u32 {
    match proto {
        NEXT_TCP => 600,
        NEXT_ICMPV6 => 30,
        _ => 180,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ConnKey {
    peer: Ipv6Addr,
    proto: u8,
    local: u16,
    remote: u16,
}

/// Connections the rules allowed, so that their replies pass. Shared by all
/// workers; lookups are lock-free.
pub struct Conntrack {
    /// Last packet in the opening direction, in seconds since the data
    /// plane's epoch.
    map: papaya::HashMap<ConnKey, AtomicU32>,
    len: AtomicUsize,
    max: usize,
    /// Entries per peer, so that one peer can't fill the table and keep
    /// our connections with everyone else from being tracked. Increased on
    /// insert, recounted from the table by `expire`.
    per_peer: papaya::HashMap<Ipv6Addr, AtomicUsize>,
    max_per_peer: usize,
    /// Connections not tracked because the table was full.
    pub full: AtomicU64,
}

impl Conntrack {
    /// At most `max` connections, and `max_per_peer` per peer.
    pub fn new(max: usize, max_per_peer: usize) -> Conntrack {
        Conntrack {
            map: papaya::HashMap::new(),
            len: AtomicUsize::new(0),
            max,
            per_peer: papaya::HashMap::new(),
            max_per_peer,
            full: AtomicU64::new(0),
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }

    /// An outgoing packet to `peer`: whether it passes. Tracks its
    /// connection if the replies wouldn't pass the inbound rules.
    pub fn outgoing(&self, peer: Ipv6Addr, flow: &Flow, rules: &PeerRules, tick: u64) -> bool {
        if rules.allows_outbound(flow) {
            if flow.reply().is_some_and(|r| !rules.allows_inbound(&r)) {
                self.track(peer, flow, true, tick);
            }
            true
        } else {
            // a reply to a connection the peer opened
            self.contains(peer, flow, true)
        }
    }

    /// An inbound packet from `peer`: whether it passes. Tracks its
    /// connection if the replies wouldn't pass the outbound rules.
    pub fn inbound(&self, peer: Ipv6Addr, flow: &Flow, rules: &PeerRules, tick: u64) -> bool {
        if rules.allows_inbound(flow) {
            if flow.reply().is_some_and(|r| !rules.allows_outbound(&r)) {
                self.track(peer, flow, false, tick);
            }
            true
        } else {
            // a reply to a connection we opened
            self.contains(peer, flow, false)
        }
    }

    fn conn_key(peer: Ipv6Addr, flow: &Flow, outgoing: bool) -> Option<ConnKey> {
        let (proto, local, remote) = flow.key(outgoing)?;
        Some(ConnKey {
            peer,
            proto,
            local,
            remote,
        })
    }

    fn contains(&self, peer: Ipv6Addr, flow: &Flow, outgoing: bool) -> bool {
        Self::conn_key(peer, flow, outgoing).is_some_and(|key| self.map.pin().contains_key(&key))
    }

    /// Create or refresh the entry for a packet in its opening direction.
    fn track(&self, peer: Ipv6Addr, flow: &Flow, outgoing: bool, tick: u64) {
        let Some(key) = Self::conn_key(peer, flow, outgoing) else {
            return;
        };
        let now = (tick / TICKS_PER_SECOND) as u32;
        let map = self.map.pin();
        if let Some(seen) = map.get(&key) {
            // only write when the second changes, so that busy flows
            // don't bounce the cache line between threads
            if seen.load(Ordering::Relaxed) != now {
                seen.store(now, Ordering::Relaxed);
            }
            return;
        }
        let per_peer = self.per_peer.pin();
        let count = per_peer.get_or_insert_with(peer, || AtomicUsize::new(0));
        if self.len.load(Ordering::Relaxed) >= self.max
            || count.load(Ordering::Relaxed) >= self.max_per_peer
        {
            self.full.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if map.try_insert(key, AtomicU32::new(now)).is_ok() {
            self.len.fetch_add(1, Ordering::Relaxed);
            count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Remove connections that timed out.
    pub fn expire(&self, tick: u64) {
        let now = (tick / TICKS_PER_SECOND) as u32;
        let mut removed = 0;
        self.map.pin().retain(|key, seen| {
            let keep = now.saturating_sub(seen.load(Ordering::Relaxed)) < timeout(key.proto);
            if !keep {
                removed += 1;
            }
            keep
        });
        self.len.fetch_sub(removed, Ordering::Relaxed);
        // recount per peer: exact again after every pass, even if a worker
        // raced with the removal of a peer's counter
        let mut counts: HashMap<Ipv6Addr, usize> = HashMap::new();
        for key in self.map.pin().keys() {
            *counts.entry(key.peer).or_default() += 1;
        }
        self.per_peer
            .pin()
            .retain(|peer, count| match counts.get(peer) {
                Some(&n) => {
                    count.store(n, Ordering::Relaxed);
                    true
                }
                None => false,
            });
    }
}

/// What to do with a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Drop,
    /// Drop, and answer with an ICMPv6 Destination Unreachable.
    Reject,
}

impl Verdict {
    /// The verdict for a packet the rules don't allow: rejected if the
    /// rules say so and an answer is possible at all. Errors and fragments
    /// after the first are never answered, nor are unparseable packets.
    fn denied(reject: bool, flow: Option<&Flow>) -> Verdict {
        match flow {
            Some(flow) if reject && !matches!(flow, Flow::IcmpError { .. } | Flow::Fragment) => {
                Verdict::Reject
            }
            _ => Verdict::Drop,
        }
    }
}

/// Check an inbound IPv6 packet from `peer`.
pub fn check_inbound(
    packet: &[u8],
    peer: Ipv6Addr,
    rules: &PeerRules,
    conntrack: &Conntrack,
    tick: u64,
) -> Verdict {
    let flow = Flow::parse(packet);
    match &flow {
        Some(f) if conntrack.inbound(peer, f, rules, tick) => Verdict::Allow,
        _ => Verdict::denied(rules.reject_inbound, flow.as_ref()),
    }
}

/// Check an outgoing IPv6 packet to `peer`.
pub fn check_outbound(
    packet: &[u8],
    peer: Ipv6Addr,
    rules: &PeerRules,
    conntrack: &Conntrack,
    tick: u64,
) -> Verdict {
    let flow = Flow::parse(packet);
    match &flow {
        Some(f) if conntrack.outgoing(peer, f, rules, tick) => Verdict::Allow,
        // only without outbound rules: the kernel's packet, our problem
        None if !rules.has_outbound_rules() => Verdict::Allow,
        _ => Verdict::denied(rules.reject_outbound, flow.as_ref()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);

    fn packet(next: u8, rest: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; IPV6_HEADER_LEN];
        p[0] = 0x60;
        p[6] = next;
        p.extend_from_slice(rest);
        p
    }

    /// An ICMPv6 Packet Too Big from `src` to `dst`, quoting the first
    /// `quoted_len` bytes of a UDP packet from `quoted_src` to `quoted_dst`.
    fn packet_too_big(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        quoted_src: Ipv6Addr,
        quoted_dst: Ipv6Addr,
        quoted_len: usize,
    ) -> Vec<u8> {
        let header = |next: u8, src: Ipv6Addr, dst: Ipv6Addr| {
            let mut h = vec![0u8; IPV6_HEADER_LEN];
            h[0] = 0x60;
            h[6] = next;
            h[8..24].copy_from_slice(&src.octets());
            h[24..40].copy_from_slice(&dst.octets());
            h
        };
        let mut quoted = header(NEXT_UDP, quoted_src, quoted_dst);
        quoted.extend_from_slice(&ports(4000, 53));
        let mut p = header(NEXT_ICMPV6, src, dst);
        p.extend_from_slice(&[2, 0, 0, 0, 0, 0, 5, 0]);
        p.extend_from_slice(&quoted[..quoted_len]);
        p
    }

    #[test]
    fn icmp_errors_must_quote_packets_between_the_two_nodes() {
        const US: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        const OTHER: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 3);
        let reverse = |p: Vec<u8>| match Flow::parse(&p) {
            Some(Flow::IcmpError { reverse }) => reverse,
            flow => panic!("{flow:?}"),
        };
        // the peer's error about a packet we sent it
        assert!(reverse(packet_too_big(PEER, US, US, PEER, 60)));
        // and ours about a packet it sent us
        assert!(reverse(packet_too_big(US, PEER, PEER, US, 60)));
        // the IPv6 header is all that's needed
        assert!(reverse(packet_too_big(PEER, US, US, PEER, IPV6_HEADER_LEN)));
        // about our packets to another peer, or not from us at all
        assert!(!reverse(packet_too_big(PEER, US, US, OTHER, 60)));
        assert!(!reverse(packet_too_big(PEER, US, OTHER, PEER, 60)));
        assert!(!reverse(packet_too_big(PEER, US, PEER, US, 60)));
        // a truncated quote
        assert!(!reverse(packet_too_big(
            PEER,
            US,
            US,
            PEER,
            IPV6_HEADER_LEN - 1
        )));
    }

    fn ports(src: u16, dst: u16) -> Vec<u8> {
        let mut v = src.to_be_bytes().to_vec();
        v.extend_from_slice(&dst.to_be_bytes());
        v.extend_from_slice(&[0; 16]);
        v
    }

    fn tcp(src: u16, dst: u16) -> Flow {
        Flow::Ports {
            proto: NEXT_TCP,
            src,
            dst,
        }
    }

    #[test]
    fn parses_protocols() {
        assert_eq!(
            Flow::parse(&packet(6, &ports(1000, 22))),
            Some(tcp(1000, 22))
        );
        assert_eq!(
            Flow::parse(&packet(17, &ports(53, 4000))),
            Some(Flow::Ports {
                proto: 17,
                src: 53,
                dst: 4000
            })
        );
        assert_eq!(
            Flow::parse(&packet(58, &[128, 0, 0, 0, 0x12, 0x34, 0, 1])),
            Some(Flow::IcmpEcho {
                request: true,
                id: 0x1234
            })
        );
        assert_eq!(
            Flow::parse(&packet(58, &[2, 0, 0, 0, 0, 0, 5, 0])),
            // without a quoted packet
            Some(Flow::IcmpError { reverse: false })
        );
        assert_eq!(
            Flow::parse(&packet(58, &[135, 0, 0, 0])),
            Some(Flow::IcmpOther)
        );
        assert_eq!(
            Flow::parse(&packet(59, &[])),
            Some(Flow::Other { proto: 59 })
        );
        // truncated
        assert_eq!(Flow::parse(&packet(6, &[0, 1])), None);
        assert_eq!(Flow::parse(&[0x60; 20]), None);
    }

    #[test]
    fn follows_extension_headers() {
        // hop-by-hop (8 bytes), destination options (16 bytes), then TCP
        let mut rest = vec![60, 0, 0, 0, 0, 0, 0, 0];
        rest.extend_from_slice(&[6, 1]);
        rest.extend_from_slice(&[0; 14]);
        rest.extend_from_slice(&ports(1000, 22));
        assert_eq!(Flow::parse(&packet(0, &rest)), Some(tcp(1000, 22)));
        // first fragment: the ports follow
        let mut first = vec![6, 0, 0, 1, 0, 0, 0, 7];
        first.extend_from_slice(&ports(1000, 22));
        assert_eq!(Flow::parse(&packet(44, &first)), Some(tcp(1000, 22)));
        // a later fragment (offset 8 bytes, units of 8)
        let later = vec![6, 0, 0, 8, 0, 0, 0, 7, 1, 2, 3];
        assert_eq!(Flow::parse(&packet(44, &later)), Some(Flow::Fragment));
        // an extension header pointing past the end
        assert_eq!(Flow::parse(&packet(0, &[6, 9, 0, 0, 0, 0, 0, 0])), None);
        // too many extension headers
        let endless: Vec<u8> = [60, 0, 0, 0, 0, 0, 0, 0].repeat(10);
        assert_eq!(Flow::parse(&packet(60, &endless)), None);
    }

    #[test]
    fn cidrs() {
        let c: Cidr = "fd00::/120".parse().unwrap();
        assert!(c.contains("fd00::ff".parse().unwrap()));
        assert!(!c.contains("fd00::100".parse().unwrap()));
        let all: Cidr = "::/0".parse().unwrap();
        assert!(all.contains(PEER));
        let one: Cidr = "fd00::2/128".parse().unwrap();
        assert!(one.contains(PEER) && !one.contains("fd00::3".parse().unwrap()));
        assert!("fd00::/129".parse::<Cidr>().is_err());
        assert!("fd00::".parse::<Cidr>().is_err());
        assert_eq!(c.to_string(), "fd00::/120");
    }

    impl Conntrack {
        /// Whether an inbound packet answers a tracked connection.
        fn allows(&self, peer: Ipv6Addr, flow: &Flow) -> bool {
            self.contains(peer, flow, false)
        }
    }

    fn rules() -> Rules {
        Rules {
            outbound: vec![],
            inbound: vec![
                Rule {
                    protocol: Protocol::Tcp,
                    port: Some(22),
                    peers: Peers::Groups(vec!["admins".into()]),
                },
                Rule {
                    protocol: Protocol::Icmp,
                    port: None,
                    peers: Peers::All,
                },
                Rule {
                    protocol: Protocol::Udp,
                    port: Some(53),
                    peers: Peers::Cidrs(vec!["fd00::/127".parse().unwrap()]),
                },
            ],
            ..Rules::default()
        }
    }

    #[test]
    fn rules_for_peers() {
        let admin = rules().for_peer(PEER, &["admins".into()]);
        let other = rules().for_peer(PEER, &["servers".into()]);
        let in_cidr = rules().for_peer("fd00::1".parse().unwrap(), &[]);
        assert!(admin.allows_inbound(&tcp(1000, 22)));
        assert!(!other.allows_inbound(&tcp(1000, 22)));
        assert!(!admin.allows_inbound(&tcp(1000, 23)));
        let ping = Flow::IcmpEcho {
            request: true,
            id: 1,
        };
        assert!(other.allows_inbound(&ping) && admin.allows_inbound(&ping));
        let dns = Flow::Ports {
            proto: NEXT_UDP,
            src: 4000,
            dst: 53,
        };
        assert!(in_cidr.allows_inbound(&dns) && !admin.allows_inbound(&dns));
        // TCP rules don't allow UDP
        assert!(!admin.allows_inbound(&Flow::Ports {
            proto: NEXT_UDP,
            src: 1000,
            dst: 22
        }));
        // other protocols need an "any" rule without port
        assert!(!admin.allows_inbound(&Flow::Other { proto: 59 }));
        assert!(PeerRules::allow_all().allows_inbound(&Flow::Other { proto: 59 }));
        // always
        let nothing = PeerRules::default();
        assert!(nothing.allows_inbound(&Flow::IcmpError { reverse: true }));
        assert!(nothing.allows_inbound(&Flow::Fragment));
        // but not errors about other packets
        assert!(!PeerRules::allow_all().allows_inbound(&Flow::IcmpError { reverse: false }));
        assert!(!nothing.allows_inbound(&ping));
    }

    #[test]
    fn replies_to_tracked_connections_pass() {
        let ct = Conntrack::new(100, 100);
        let rules = PeerRules::default();
        // we connect to the peer's port 80 from 40000
        ct.outgoing(PEER, &tcp(40000, 80), &rules, 0);
        assert!(ct.allows(PEER, &tcp(80, 40000)));
        // not from another peer, port or protocol
        assert!(!ct.allows("fd00::3".parse().unwrap(), &tcp(80, 40000)));
        assert!(!ct.allows(PEER, &tcp(81, 40000)));
        assert!(!ct.allows(
            PEER,
            &Flow::Ports {
                proto: NEXT_UDP,
                src: 80,
                dst: 40000
            }
        ));
        // ping: the reply with the same identifier passes, a request doesn't
        ct.outgoing(
            PEER,
            &Flow::IcmpEcho {
                request: true,
                id: 7,
            },
            &rules,
            0,
        );
        assert!(ct.allows(
            PEER,
            &Flow::IcmpEcho {
                request: false,
                id: 7
            }
        ));
        assert!(!ct.allows(
            PEER,
            &Flow::IcmpEcho {
                request: true,
                id: 7
            }
        ));
        assert_eq!(ct.len(), 2);
    }

    #[test]
    fn no_tracking_if_rules_allow_the_replies() {
        let ct = Conntrack::new(100, 100);
        let rules = rules().for_peer(PEER, &["admins".into()]);
        // our SSH server answering: replies (to port 22) pass the rules
        ct.outgoing(PEER, &tcp(22, 50000), &rules, 0);
        assert_eq!(ct.len(), 0);
        ct.outgoing(PEER, &tcp(50000, 443), &rules, 0);
        assert_eq!(ct.len(), 1);
    }

    #[test]
    fn connections_expire() {
        let ct = Conntrack::new(100, 100);
        let rules = PeerRules::default();
        let udp = Flow::Ports {
            proto: NEXT_UDP,
            src: 5000,
            dst: 53,
        };
        ct.outgoing(PEER, &tcp(40000, 80), &rules, 0);
        ct.outgoing(PEER, &udp, &rules, 0);
        // UDP times out after 3 minutes, TCP after 10
        ct.expire(179 * TICKS_PER_SECOND);
        assert_eq!(ct.len(), 2);
        ct.expire(180 * TICKS_PER_SECOND);
        assert_eq!(ct.len(), 1);
        // traffic keeps a connection alive
        ct.outgoing(PEER, &tcp(40000, 80), &rules, 500 * TICKS_PER_SECOND);
        ct.expire(1000 * TICKS_PER_SECOND);
        assert_eq!(ct.len(), 1);
        ct.expire(1100 * TICKS_PER_SECOND);
        assert_eq!(ct.len(), 0);
        assert!(!ct.allows(PEER, &tcp(80, 40000)));
    }

    #[test]
    fn full_table_drops_new_connections() {
        let ct = Conntrack::new(2, 2);
        let rules = PeerRules::default();
        for port in 1..=3 {
            ct.outgoing(PEER, &tcp(port, 80), &rules, 0);
        }
        assert_eq!(ct.len(), 2);
        assert_eq!(ct.full.load(Ordering::Relaxed), 1);
        assert!(!ct.allows(PEER, &tcp(80, 3)));
        // existing connections are still refreshed
        ct.outgoing(PEER, &tcp(1, 80), &rules, 0);
        assert_eq!(ct.full.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn one_peer_cant_fill_the_table() {
        let ct = Conntrack::new(100, 3);
        let rules = PeerRules::default();
        let other: Ipv6Addr = "fd00::3".parse().unwrap();
        for port in 1..=5 {
            ct.outgoing(PEER, &tcp(port, 80), &rules, 0);
        }
        assert_eq!(ct.len(), 3);
        assert!(!ct.allows(PEER, &tcp(80, 4)));
        // other peers aren't affected
        ct.outgoing(other, &tcp(1, 80), &rules, 0);
        assert!(ct.allows(other, &tcp(80, 1)));
        // once some of the peer's connections expire, it gets new ones (one
        // is still in use here, so two)
        ct.outgoing(PEER, &tcp(1, 80), &rules, 100 * TICKS_PER_SECOND);
        ct.expire(700 * TICKS_PER_SECOND - 1);
        assert_eq!(ct.len(), 1);
        for port in 10..=12 {
            ct.outgoing(PEER, &tcp(port, 80), &rules, 700 * TICKS_PER_SECOND);
        }
        assert_eq!(ct.len(), 3);
        assert!(ct.allows(PEER, &tcp(80, 11)));
        assert!(!ct.allows(PEER, &tcp(80, 12)));
    }

    fn outbound_rules() -> Rules {
        Rules {
            inbound: vec![
                Rule {
                    protocol: Protocol::Tcp,
                    port: Some(22),
                    peers: Peers::All,
                },
                Rule {
                    protocol: Protocol::Icmp,
                    port: None,
                    peers: Peers::All,
                },
            ],
            outbound: vec![Rule {
                protocol: Protocol::Tcp,
                port: Some(5432),
                peers: Peers::Groups(vec!["databases".into()]),
            }],
            ..Rules::default()
        }
    }

    #[test]
    fn without_outbound_rules_everything_goes_out() {
        let ct = Conntrack::new(100, 100);
        let rules = rules().for_peer(PEER, &[]);
        assert!(!rules.has_outbound_rules());
        assert!(ct.outgoing(PEER, &tcp(40000, 9999), &rules, 0));
        assert!(ct.outgoing(PEER, &Flow::Other { proto: 59 }, &rules, 0));
    }

    #[test]
    fn outbound_rules_deny_everything_else() {
        let ct = Conntrack::new(100, 100);
        let db = outbound_rules().for_peer(PEER, &["databases".into()]);
        let web = outbound_rules().for_peer(PEER, &["web".into()]);
        let other: Ipv6Addr = "fd00::3".parse().unwrap();
        assert!(ct.outgoing(PEER, &tcp(40000, 5432), &db, 0));
        assert!(!ct.outgoing(PEER, &tcp(40000, 80), &db, 0));
        assert!(!ct.outgoing(other, &tcp(40000, 5432), &web, 0));
        assert!(!ct.outgoing(PEER, &Flow::Other { proto: 59 }, &db, 0));
        // errors and later fragments still go out
        assert!(ct.outgoing(other, &Flow::IcmpError { reverse: true }, &web, 0));
        assert!(!ct.outgoing(other, &Flow::IcmpError { reverse: false }, &web, 0));
        assert!(ct.outgoing(other, &Flow::Fragment, &web, 0));
        // the database's replies come back in
        assert!(ct.inbound(PEER, &tcp(5432, 40000), &db, 0));
    }

    #[test]
    fn replies_to_the_peers_connections_go_out() {
        let ct = Conntrack::new(100, 100);
        let web = outbound_rules().for_peer(PEER, &["web".into()]);
        // the peer connects to our SSH server: our replies pass
        assert!(ct.inbound(PEER, &tcp(50000, 22), &web, 0));
        assert!(ct.outgoing(PEER, &tcp(22, 50000), &web, 0));
        // but not to another port of the peer
        assert!(!ct.outgoing(PEER, &tcp(22, 50001), &web, 0));
        // nor does the entry let the peer in elsewhere
        assert!(!ct.inbound(PEER, &tcp(50000, 23), &web, 0));
        // the peer pings us: our reply passes, our own ping doesn't
        let request = Flow::IcmpEcho {
            request: true,
            id: 9,
        };
        let reply = Flow::IcmpEcho {
            request: false,
            id: 9,
        };
        assert!(ct.inbound(PEER, &request, &web, 0));
        assert!(ct.outgoing(PEER, &reply, &web, 0));
        assert!(!ct.outgoing(PEER, &request, &web, 0));
        assert_eq!(ct.len(), 2);
        // entries of inbound connections are refreshed by inbound packets
        ct.inbound(PEER, &tcp(50000, 22), &web, 500 * TICKS_PER_SECOND);
        ct.expire(700 * TICKS_PER_SECOND);
        assert!(ct.outgoing(PEER, &tcp(22, 50000), &web, 0));
        assert!(!ct.outgoing(PEER, &reply, &web, 0));
    }

    #[test]
    fn no_tracking_if_the_rules_allow_the_replies() {
        let ct = Conntrack::new(100, 100);
        // no outbound rules: inbound connections need no entries
        let rules = rules().for_peer(PEER, &["admins".into()]);
        assert!(ct.inbound(PEER, &tcp(50000, 22), &rules, 0));
        assert_eq!(ct.len(), 0);
    }

    #[test]
    fn verdicts() {
        let ct = Conntrack::new(100, 100);
        let rules = |reject| {
            Rules {
                inbound: vec![Rule {
                    protocol: Protocol::Tcp,
                    port: Some(22),
                    peers: Peers::All,
                }],
                outbound: vec![Rule {
                    protocol: Protocol::Tcp,
                    port: Some(443),
                    peers: Peers::All,
                }],
                reject_inbound: reject,
                reject_outbound: reject,
            }
            .for_peer(PEER, &[])
        };
        let tcp_packet = |src: u16, dst: u16| packet(6, &ports(src, dst));
        for (reject, denied) in [(false, Verdict::Drop), (true, Verdict::Reject)] {
            let r = rules(reject);
            assert_eq!(
                check_inbound(&tcp_packet(1000, 22), PEER, &r, &ct, 0),
                Verdict::Allow
            );
            assert_eq!(
                check_inbound(&tcp_packet(1000, 23), PEER, &r, &ct, 0),
                denied
            );
            assert_eq!(
                check_outbound(&tcp_packet(1000, 443), PEER, &r, &ct, 0),
                Verdict::Allow
            );
            assert_eq!(
                check_outbound(&tcp_packet(1000, 80), PEER, &r, &ct, 0),
                denied
            );
        }
        // never answered: errors, later fragments, unparseable packets
        let r = rules(true);
        let error = packet(58, &[1, 0, 0, 0, 0, 0, 0, 0]);
        let fragment = packet(44, &[6, 0, 0, 8, 0, 0, 0, 7, 1, 2]);
        let truncated = packet(6, &[0, 1]);
        // (errors and fragments pass inbound anyway; outbound, the rules
        // don't allow them here)
        assert_eq!(check_outbound(&truncated, PEER, &r, &ct, 0), Verdict::Drop);
        assert_eq!(check_inbound(&truncated, PEER, &r, &ct, 0), Verdict::Drop);
        // an error without a quoted packet is dropped, not answered
        assert_eq!(check_inbound(&error, PEER, &r, &ct, 0), Verdict::Drop);
        let us: Ipv6Addr = "fd00::1".parse().unwrap();
        let valid = packet_too_big(PEER, us, us, PEER, 60);
        assert_eq!(check_inbound(&valid, PEER, &r, &ct, 0), Verdict::Allow);
        assert_eq!(check_inbound(&fragment, PEER, &r, &ct, 0), Verdict::Allow);
        let error = Flow::IcmpError { reverse: false };
        assert_eq!(Verdict::denied(true, Some(&error)), Verdict::Drop);
        assert_eq!(Verdict::denied(true, Some(&Flow::Fragment)), Verdict::Drop);
    }
}
