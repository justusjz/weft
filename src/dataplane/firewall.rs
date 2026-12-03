//! The inbound firewall and connection tracking.
//!
//! Inbound packets pass if the peer's rules allow them, or if they answer a
//! connection we opened (conntrack). Outbound packets always pass; they
//! create conntrack entries, but only if their replies wouldn't pass the
//! rules anyway.
//!
//! The rules that apply to a peer are decided once per tunnel, from its
//! certificate (groups or overlay address): `Rules::for_peer` turns them
//! into a small `PeerRules` that only matches protocol and port.

use std::{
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
        let mask = u128::MAX.checked_shl(128 - u32::from(self.prefix)).unwrap_or(0);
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

/// An inbound rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub protocol: Protocol,
    /// Destination port (TCP and UDP only); `None` for any.
    pub port: Option<u16>,
    pub peers: Peers,
}

/// The configured inbound rules.
#[derive(Clone, Debug, Default)]
pub struct Rules(pub Vec<Rule>);

impl Rules {
    /// The rules for a peer with this overlay address and these groups.
    pub fn for_peer(&self, overlay: Ipv6Addr, groups: &[String]) -> PeerRules {
        let mut allow = Vec::new();
        for rule in &self.0 {
            let applies = match &rule.peers {
                Peers::All => true,
                Peers::Groups(g) => g.iter().any(|g| groups.contains(g)),
                Peers::Cidrs(c) => c.iter().any(|c| c.contains(overlay)),
            };
            if applies && !allow.contains(&(rule.protocol, rule.port)) {
                allow.push((rule.protocol, rule.port));
            }
        }
        PeerRules { allow }
    }
}

/// What one peer may send us: protocol and port pairs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerRules {
    allow: Vec<(Protocol, Option<u16>)>,
}

impl PeerRules {
    /// Everything (for tests and test mode).
    pub fn allow_all() -> PeerRules {
        PeerRules {
            allow: vec![(Protocol::Any, None)],
        }
    }

    /// Whether an inbound packet with this flow passes the rules.
    pub fn allows(&self, flow: &Flow) -> bool {
        let matches = |protocol: Protocol, port: Option<u16>| {
            self.allow.iter().any(|&(p, rule_port)| {
                (p == Protocol::Any || p == protocol)
                    && (rule_port.is_none() || rule_port == port)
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
            Flow::Other { .. } => self.allow.contains(&(Protocol::Any, None)),
            // errors are needed (e.g. Packet Too Big); fragments after the
            // first can't be reassembled without it, which was checked
            Flow::IcmpError | Flow::Fragment => true,
        }
    }
}

/// What the firewall needs to know about an IPv6 packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    /// TCP or UDP.
    Ports { proto: u8, src: u16, dst: u16 },
    IcmpEcho { request: bool, id: u16 },
    /// ICMPv6 error messages (types below 128).
    IcmpError,
    /// Other ICMPv6 informational messages.
    IcmpOther,
    /// Any other protocol.
    Other { proto: u8 },
    /// A fragment other than the first.
    Fragment,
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
                        0..128 => Flow::IcmpError,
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

    /// The flow of the replies to an outgoing packet with this flow.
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

    /// The conntrack key of an outgoing packet, or of an inbound reply
    /// (`outgoing == false`), from our point of view: (protocol, our port,
    /// the peer's port). ICMP echo uses the identifier as our port.
    fn key(&self, outgoing: bool) -> Option<(u8, u16, u16)> {
        match *self {
            Flow::Ports { proto, src, dst } if outgoing => Some((proto, src, dst)),
            Flow::Ports { proto, src, dst } => Some((proto, dst, src)),
            Flow::IcmpEcho { request, id } if request == outgoing => Some((NEXT_ICMPV6, id, 0)),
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

/// Connections we opened, so that their replies pass. Shared by all
/// workers; lookups are lock-free.
pub struct Conntrack {
    /// Last outgoing packet, in seconds since the data plane's epoch.
    map: papaya::HashMap<ConnKey, AtomicU32>,
    len: AtomicUsize,
    max: usize,
    /// Connections not tracked because the table was full.
    pub full: AtomicU64,
}

impl Conntrack {
    pub fn new(max: usize) -> Conntrack {
        Conntrack {
            map: papaya::HashMap::new(),
            len: AtomicUsize::new(0),
            max,
            full: AtomicU64::new(0),
        }
    }

    pub fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }

    /// An outgoing packet to `peer`: track its connection, unless the
    /// replies pass `rules` anyway.
    pub fn outgoing(&self, peer: Ipv6Addr, flow: &Flow, rules: &PeerRules, tick: u64) {
        let Some(reply) = flow.reply() else {
            return;
        };
        if rules.allows(&reply) {
            return;
        }
        let Some((proto, local, remote)) = flow.key(true) else {
            return;
        };
        let key = ConnKey {
            peer,
            proto,
            local,
            remote,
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
        if self.len.load(Ordering::Relaxed) >= self.max {
            self.full.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if map.try_insert(key, AtomicU32::new(now)).is_ok() {
            self.len.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Whether an inbound packet from `peer` answers a tracked connection.
    pub fn allows(&self, peer: Ipv6Addr, flow: &Flow) -> bool {
        let Some((proto, local, remote)) = flow.key(false) else {
            return false;
        };
        let key = ConnKey {
            peer,
            proto,
            local,
            remote,
        };
        self.map.pin().contains_key(&key)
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
    }
}

/// Check an inbound IPv6 packet from `peer`.
pub fn inbound_allowed(
    packet: &[u8],
    peer: Ipv6Addr,
    rules: &PeerRules,
    conntrack: &Conntrack,
) -> bool {
    match Flow::parse(packet) {
        Some(flow) => rules.allows(&flow) || conntrack.allows(peer, &flow),
        None => false,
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
        assert_eq!(Flow::parse(&packet(6, &ports(1000, 22))), Some(tcp(1000, 22)));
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
            Some(Flow::IcmpError)
        );
        assert_eq!(
            Flow::parse(&packet(58, &[135, 0, 0, 0])),
            Some(Flow::IcmpOther)
        );
        assert_eq!(Flow::parse(&packet(59, &[])), Some(Flow::Other { proto: 59 }));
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

    fn rules() -> Rules {
        Rules(vec![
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
        ])
    }

    #[test]
    fn rules_for_peers() {
        let admin = rules().for_peer(PEER, &["admins".into()]);
        let other = rules().for_peer(PEER, &["servers".into()]);
        let in_cidr = rules().for_peer("fd00::1".parse().unwrap(), &[]);
        assert!(admin.allows(&tcp(1000, 22)));
        assert!(!other.allows(&tcp(1000, 22)));
        assert!(!admin.allows(&tcp(1000, 23)));
        let ping = Flow::IcmpEcho {
            request: true,
            id: 1,
        };
        assert!(other.allows(&ping) && admin.allows(&ping));
        let dns = Flow::Ports {
            proto: NEXT_UDP,
            src: 4000,
            dst: 53,
        };
        assert!(in_cidr.allows(&dns) && !admin.allows(&dns));
        // TCP rules don't allow UDP
        assert!(!admin.allows(&Flow::Ports {
            proto: NEXT_UDP,
            src: 1000,
            dst: 22
        }));
        // other protocols need an "any" rule without port
        assert!(!admin.allows(&Flow::Other { proto: 59 }));
        assert!(PeerRules::allow_all().allows(&Flow::Other { proto: 59 }));
        // always
        let nothing = PeerRules::default();
        assert!(nothing.allows(&Flow::IcmpError) && nothing.allows(&Flow::Fragment));
        assert!(!nothing.allows(&ping));
    }

    #[test]
    fn replies_to_tracked_connections_pass() {
        let ct = Conntrack::new(100);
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
        let ct = Conntrack::new(100);
        let rules = rules().for_peer(PEER, &["admins".into()]);
        // our SSH server answering: replies (to port 22) pass the rules
        ct.outgoing(PEER, &tcp(22, 50000), &rules, 0);
        assert_eq!(ct.len(), 0);
        ct.outgoing(PEER, &tcp(50000, 443), &rules, 0);
        assert_eq!(ct.len(), 1);
    }

    #[test]
    fn connections_expire() {
        let ct = Conntrack::new(100);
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
        let ct = Conntrack::new(2);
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
}
