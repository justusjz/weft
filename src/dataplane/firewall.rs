//! The inbound firewall and connection tracking.
//!
//! All rules allow. Inbound, everything else is denied. Outbound, everything
//! from our own addresses is allowed while there are no outbound rules for
//! them (without `local`); with at least one, the rest is denied. Networks
//! behind us (named in `local`) are closed but for what rules allow.
//!
//! A packet a rule doesn't allow still passes if it belongs to a connection
//! the other side's rules allowed (conntrack): replies to our connections
//! inbound, replies to the peer's connections outbound. Packets only create
//! conntrack entries if their replies wouldn't pass the rules anyway, and
//! are dropped if the table is full (their replies would be). Entries
//! follow TCP's state loosely (no sequence numbers: the tunnel already
//! authenticates the peer), so that closed connections free their places.
//!
//! The rules that apply to a peer are decided once per tunnel, from its
//! certificate (groups or addresses): `Rules::for_addresses` turns them
//! into a small `PeerRules` that only matches protocol and port.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
};

use arrayvec::ArrayVec;

use crate::dataplane::addressing::{Addressing, Sources};
use crate::util::prefix::{Prefix, PrefixSet};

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

/// IPv4's protocol numbers are the same as IPv6's next headers, except
/// for ICMP.
const PROTO_ICMP: u8 = 1;
const ICMPV4_ECHO_REPLY: u8 = 0;
const ICMPV4_DESTINATION_UNREACHABLE: u8 = 3;
const ICMPV4_SOURCE_QUENCH: u8 = 4;
const ICMPV4_ECHO_REQUEST: u8 = 8;
const ICMPV4_TIME_EXCEEDED: u8 = 11;
const ICMPV4_PARAMETER_PROBLEM: u8 = 12;

const IPV6_HEADER_LEN: usize = 40;
const IPV4_MIN_HEADER_LEN: usize = 20;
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

/// Which peers a rule applies to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Peers {
    /// Every authenticated peer.
    All,
    /// Peers with any of these certificate groups.
    Groups(Vec<String>),
    /// Peers with an overlay address in any of these prefixes.
    Cidrs(Vec<Prefix>),
}

/// Ports `first` to `last` (inclusive), or a single one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

impl PortRange {
    fn contains(self, port: u16) -> bool {
        (self.first..=self.last).contains(&port)
    }
}

impl From<u16> for PortRange {
    fn from(port: u16) -> PortRange {
        PortRange {
            first: port,
            last: port,
        }
    }
}

/// `22` or `8000-8999`.
impl std::fmt::Display for PortRange {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        if self.first == self.last {
            write!(f, "{}", self.first)
        } else {
            write!(f, "{}-{}", self.first, self.last)
        }
    }
}

/// A rule, for either direction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub protocol: Protocol,
    /// Destination ports (TCP and UDP only): ours for inbound rules, the
    /// peer's for outbound rules. `None` for any.
    pub port: Option<PortRange>,
    pub peers: Peers,
    /// Our side's address must be in one of these (inbound: the
    /// destination, outbound: the source). `None`: one of our own
    /// addresses. Other prefixes are networks behind us, which we serve
    /// because a rule names them (see `Rules::served`), and only as far as
    /// the rules allow.
    pub local: Option<Vec<Prefix>>,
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
    /// The rules for a peer with only this address, and these groups, for
    /// a node with any address.
    #[cfg(test)]
    pub fn for_peer(&self, overlay: Ipv6Addr, groups: &[String]) -> PeerRules {
        let any = PrefixSet::new(["::/0".parse().unwrap(), "0.0.0.0/0".parse().unwrap()]);
        self.for_addresses(&[overlay.into()], groups, &any)
    }

    /// The rules for a peer with these addresses (its own, from its
    /// certificate) and groups. A rule's `cidrs` apply if any of the
    /// addresses is in them. `own` are our own addresses, which rules
    /// without `local` are for.
    pub fn for_addresses(
        &self,
        addresses: &[IpAddr],
        groups: &[String],
        own: &PrefixSet,
    ) -> PeerRules {
        self.counted_for(addresses, groups, own, &Arc::default())
    }

    /// Like `for_addresses`, with the rules' packets counted in `counters`
    /// (made for these rules).
    pub fn counted_for(
        &self,
        addresses: &[IpAddr],
        groups: &[String],
        own: &PrefixSet,
        counters: &Arc<RuleCounters>,
    ) -> PeerRules {
        let allow = |rules: &[Rule]| {
            let mut allow: Vec<(Protocol, Option<PortRange>, PrefixSet, u16)> = Vec::new();
            for (slot, rule) in rules.iter().enumerate() {
                let applies = match &rule.peers {
                    Peers::All => true,
                    Peers::Groups(g) => g.iter().any(|g| groups.contains(g)),
                    Peers::Cidrs(c) => c.iter().any(|c| addresses.iter().any(|&a| c.contains(a))),
                };
                let local = match &rule.local {
                    Some(prefixes) => PrefixSet::new(prefixes.iter().copied()),
                    None => own.clone(),
                };
                // the same as an earlier rule: that one counts
                let same = |(p, port, l, _): &(Protocol, Option<PortRange>, PrefixSet, u16)| {
                    *p == rule.protocol && *port == rule.port && *l == local
                };
                if applies && !allow.iter().any(same) {
                    let slot = u16::try_from(slot).unwrap_or(IMPLICIT).min(EARLIER - 1);
                    allow.push((rule.protocol, rule.port, local, slot));
                }
            }
            AllowList(allow)
        };
        // only rules for our own addresses close them outbound
        let closed = self.outbound.iter().any(|r| r.local.is_none());
        PeerRules {
            inbound: allow(&self.inbound),
            outbound: allow(&self.outbound),
            open_outbound: (!closed).then(|| own.clone()),
            reject_inbound: self.reject_inbound,
            reject_outbound: self.reject_outbound,
            counters: counters.clone(),
        }
    }

    /// The networks the rules name in `local_cidrs`: those behind us,
    /// which peers may send to and we may send from through tunnels (as
    /// far as the rules allow).
    pub fn served(&self) -> PrefixSet {
        let rules = self.inbound.iter().chain(&self.outbound);
        PrefixSet::new(rules.flat_map(|r| r.local.iter().flatten().copied()))
    }
}

/// A rule as text, e.g. `tcp port 22 from groups admins`.
impl std::fmt::Display for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let protocol = match self.protocol {
            Protocol::Any => "any",
            Protocol::Icmp => "icmp",
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        };
        write!(f, "{protocol}")?;
        if let Some(port) = self.port {
            write!(f, " port {port}")?;
        }
        let list = |items: Vec<String>| items.join(", ");
        match &self.peers {
            Peers::All => {}
            Peers::Groups(groups) => write!(f, " groups {}", list(groups.clone()))?,
            Peers::Cidrs(cidrs) => write!(
                f,
                " cidrs {}",
                list(cidrs.iter().map(|c| c.to_string()).collect())
            )?,
        }
        if let Some(local) = &self.local {
            let local = list(local.iter().map(|c| c.to_string()).collect());
            write!(f, " local {local}")?;
        }
        Ok(())
    }
}

/// The counter slot of what passed without a rule: everything outbound
/// while there are no outbound rules for our own addresses, ICMP errors
/// about our own packets, and fragments after the first.
pub const IMPLICIT: u16 = u16::MAX;
/// The counter slot of replies to connections opened before the last
/// reload, whose rule may be gone or numbered differently.
pub const EARLIER: u16 = u16::MAX - 1;

/// What let a packet through: the rule in counter slot `slot` (an index
/// into the rules of the direction the connection was opened in, or
/// `IMPLICIT`, or `EARLIER`), and whether as a reply to a connection that
/// rule allowed (through conntrack).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    pub slot: u16,
    pub reply: bool,
}

impl Hit {
    pub(super) fn rule(slot: u16) -> Hit {
        Hit { slot, reply: false }
    }
}

/// Packets and bytes (of the IP packets) a rule let through, and of the
/// replies to the connections it allowed.
#[derive(Debug, Default)]
pub struct HitCounts {
    pub packets: AtomicU64,
    pub bytes: AtomicU64,
    pub reply_packets: AtomicU64,
    pub reply_bytes: AtomicU64,
}

/// The counters of one configuration's rules (see `Rules::counted_for`),
/// for `weft status`. A reload brings new ones, with the next `generation`,
/// which conntrack entries remember (see `EARLIER`).
#[derive(Debug, Default)]
pub struct RuleCounters {
    pub generation: u8,
    pub inbound: Box<[HitCounts]>,
    pub outbound: Box<[HitCounts]>,
    /// Inbound and outbound: see `IMPLICIT` and `EARLIER`.
    pub implicit: [HitCounts; 2],
    pub earlier: [HitCounts; 2],
}

/// Equal only to themselves: each configuration has its own.
impl PartialEq for RuleCounters {
    fn eq(&self, other: &RuleCounters) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for RuleCounters {}

impl RuleCounters {
    pub fn new(rules: &Rules, generation: u8) -> RuleCounters {
        let slots = |n: usize| (0..n).map(|_| HitCounts::default()).collect();
        RuleCounters {
            generation,
            inbound: slots(rules.inbound.len()),
            outbound: slots(rules.outbound.len()),
            ..RuleCounters::default()
        }
    }

    /// Count `packets` going in (or out) that `hit` let through.
    pub fn count(&self, inbound: bool, hit: Hit, packets: u64, bytes: u64) {
        // a reply counts for the direction its connection was opened in
        let opened_inbound = inbound != hit.reply;
        let direction = usize::from(!opened_inbound);
        let counts = match hit.slot {
            IMPLICIT => Some(&self.implicit[direction]),
            EARLIER => Some(&self.earlier[direction]),
            slot if opened_inbound => self.inbound.get(usize::from(slot)),
            slot => self.outbound.get(usize::from(slot)),
        };
        let Some(counts) = counts else {
            return;
        };
        let (p, b) = if hit.reply {
            (&counts.reply_packets, &counts.reply_bytes)
        } else {
            (&counts.packets, &counts.bytes)
        };
        p.fetch_add(packets, Ordering::Relaxed);
        b.fetch_add(bytes, Ordering::Relaxed);
    }
}

/// Packets counted for rules during a work item, added to their
/// `RuleCounters` when it's done (on drop), or when more rules come up
/// than it holds: one atomic addition per rule and work item, rather than
/// per packet.
#[derive(Default)]
pub struct RuleHits(ArrayVec<(Arc<RuleCounters>, bool, Hit, u64, u64), 8>);

impl RuleHits {
    /// Count a packet going in (or out) that `hit` let through.
    pub fn add(
        &mut self,
        counters: &Arc<RuleCounters>,
        inbound: bool,
        hit: Hit,
        packets: u64,
        bytes: usize,
    ) {
        let bytes = bytes as u64;
        if let Some(entry) = self
            .0
            .iter_mut()
            .find(|e| Arc::ptr_eq(&e.0, counters) && e.1 == inbound && e.2 == hit)
        {
            entry.3 += packets;
            entry.4 += bytes;
            return;
        }
        if self.0.is_full() {
            let (counters, inbound, hit, packets, bytes) = self.0.remove(0);
            counters.count(inbound, hit, packets, bytes);
        }
        self.0
            .push((counters.clone(), inbound, hit, packets, bytes));
    }
}

impl Drop for RuleHits {
    fn drop(&mut self) {
        for (counters, inbound, hit, packets, bytes) in self.0.drain(..) {
            counters.count(inbound, hit, packets, bytes);
        }
    }
}

/// Protocol and port range pairs a peer's packets may have in one direction, each
/// with the addresses our side may have, and the counter slot of the rule.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct AllowList(Vec<(Protocol, Option<PortRange>, PrefixSet, u16)>);

/// The rules for one peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRules {
    inbound: AllowList,
    outbound: AllowList,
    /// Our own addresses, if no outbound rule is for them: then everything
    /// from them may go out. Served networks (named in `local_cidrs`) are
    /// always closed but for what the rules allow.
    open_outbound: Option<PrefixSet>,
    pub reject_inbound: bool,
    pub reject_outbound: bool,
    /// Where the rules' packets are counted.
    pub counters: Arc<RuleCounters>,
}

/// No rules, on a node with any address.
#[cfg(test)]
impl Default for PeerRules {
    fn default() -> PeerRules {
        Rules::default().for_peer(Ipv6Addr::UNSPECIFIED, &[])
    }
}

impl PeerRules {
    /// Everything (for tests and test mode).
    #[cfg(any(test, fuzzing, feature = "insecure-test-mode"))]
    pub fn allow_all() -> PeerRules {
        PeerRules {
            inbound: AllowList(vec![(
                Protocol::Any,
                None,
                PrefixSet::new(["::/0".parse().unwrap(), "0.0.0.0/0".parse().unwrap()]),
                0,
            )]),
            outbound: AllowList::default(),
            open_outbound: Some(PrefixSet::new([
                "::/0".parse().unwrap(),
                "0.0.0.0/0".parse().unwrap(),
            ])),
            reject_inbound: false,
            reject_outbound: false,
            counters: Arc::default(),
        }
    }

    /// Whether an inbound packet with this flow, to our address `local`,
    /// passes the rules.
    pub fn allows_inbound(&self, flow: &Flow, local: IpAddr) -> bool {
        self.inbound_hit(flow, local).is_some()
    }

    /// Which rule lets it through, if any.
    fn inbound_hit(&self, flow: &Flow, local: IpAddr) -> Option<Hit> {
        self.inbound.hit(flow, local)
    }

    /// Whether everything may go out from our own addresses (there are no
    /// outbound rules for them).
    #[cfg(test)]
    pub fn open_outbound(&self) -> bool {
        self.open_outbound.is_some()
    }

    /// Whether everything may go out from `local`: it's one of our own
    /// addresses, and there are no outbound rules for them.
    fn opens_outbound(&self, local: IpAddr) -> bool {
        self.open_outbound
            .as_ref()
            .is_some_and(|own| own.contains(local))
    }

    /// Whether an outgoing packet with this flow, from our address
    /// `local`, passes the rules.
    pub fn allows_outbound(&self, flow: &Flow, local: IpAddr) -> bool {
        self.outbound_hit(flow, local).is_some()
    }

    fn outbound_hit(&self, flow: &Flow, local: IpAddr) -> Option<Hit> {
        if self.opens_outbound(local) {
            return Some(Hit::rule(IMPLICIT));
        }
        self.outbound.hit(flow, local)
    }
}

impl AllowList {
    /// Rules match the protocol, the flow's destination port, and our
    /// side's address.
    /// The first rule that matches.
    fn hit(&self, flow: &Flow, local: IpAddr) -> Option<Hit> {
        let allow = &self.0;
        let matches = |protocol: Protocol, port: Option<u16>| {
            allow
                .iter()
                .find(|(p, rule_port, ours, _)| {
                    (*p == Protocol::Any || *p == protocol)
                        && rule_port.is_none_or(|r| port.is_some_and(|port| r.contains(port)))
                        && ours.contains(local)
                })
                .map(|&(.., slot)| Hit::rule(slot))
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
            Flow::Other { .. } => allow
                .iter()
                .find(|(p, port, ours, _)| {
                    *p == Protocol::Any && port.is_none() && ours.contains(local)
                })
                .map(|&(.., slot)| Hit::rule(slot)),
            // errors are needed (e.g. Packet Too Big), but only about
            // packets between the same two nodes (see `Flow::IcmpError`);
            // fragments after the first can't be reassembled without it,
            // which was checked
            Flow::IcmpError { reverse, .. } => reverse.then_some(Hit::rule(IMPLICIT)),
            Flow::Fragment => Some(Hit::rule(IMPLICIT)),
        }
    }
}

/// What the firewall needs to know about an IP packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    /// TCP or UDP. `flags`: TCP's flags (0 for UDP, and if the TCP header
    /// ends before them), which only conntrack looks at.
    Ports {
        proto: u8,
        src: u16,
        dst: u16,
        flags: u8,
    },
    IcmpEcho {
        request: bool,
        id: u16,
    },
    /// ICMP error messages (ICMPv6 types below 128; ICMPv4 Destination
    /// Unreachable, Source Quench, Time Exceeded and Parameter Problem).
    /// `reverse`: the packet it quotes went between our side and the
    /// peer's side of the tunnel, the other way than the error. Errors may
    /// only be about traffic through the same tunnel: any other error would
    /// let a peer affect our traffic with other peers (the kernel acts on
    /// the quoted addresses). `Flow::parse` only knows the two addresses of
    /// the error itself, `check_inbound` and `check_outbound` also the
    /// networks on either side (see `Sides`). False if the quoted header is
    /// incomplete. `quoted`: the quoted packet's source and destination.
    IcmpError {
        reverse: bool,
        quoted: Option<(IpAddr, IpAddr)>,
    },
    /// Other ICMP messages.
    IcmpOther,
    /// Any other protocol.
    Other {
        proto: u8,
    },
    /// A fragment other than the first.
    Fragment,
}

/// The shortest TCP header, without options.
const TCP_MIN_HEADER_LEN: usize = 20;

/// Whether a fragment at `offset` (in 8-byte units) would fall into a TCP
/// header, where it could change the flags (or more) that the rules and
/// connection tracking saw in the first fragment, on systems that let
/// later fragments overwrite earlier ones. Together with first fragments
/// that hold the whole header, this is RFC 1858's rule against tiny and
/// overlapping fragments; no honest sender fragments that way. Whatever
/// protocol the fragment says it's of: the system may go by the first
/// fragment's (IPv6 does), and that's the one whose header we saw.
fn overlaps_tcp_header(offset: u16) -> bool {
    usize::from(offset) * 8 < TCP_MIN_HEADER_LEN
}

/// The ICMPv6 error `icmp` (in `packet`): the addresses of the packet it
/// quotes, and whether it was sent from `packet`'s destination to its
/// source.
fn quoted_v6(packet: &[u8], icmp: &[u8]) -> Flow {
    // the quoted packet starts after the 8-byte ICMPv6 header
    let Some(quoted) = icmp.get(8..8 + IPV6_HEADER_LEN) else {
        return Flow::IcmpError {
            reverse: false,
            quoted: None,
        };
    };
    let src: [u8; 16] = quoted[8..24].try_into().unwrap();
    let dst: [u8; 16] = quoted[24..40].try_into().unwrap();
    Flow::IcmpError {
        reverse: quoted[8..24] == packet[24..40] && quoted[24..40] == packet[8..24],
        quoted: Some((Ipv6Addr::from(src).into(), Ipv6Addr::from(dst).into())),
    }
}

/// The same for an ICMPv4 error. The quoted header's options don't matter,
/// the addresses come before them.
fn quoted_v4(packet: &[u8], icmp: &[u8]) -> Flow {
    let Some(quoted) = icmp
        .get(8..8 + IPV4_MIN_HEADER_LEN)
        .filter(|q| q[0] >> 4 == 4)
    else {
        return Flow::IcmpError {
            reverse: false,
            quoted: None,
        };
    };
    let src: [u8; 4] = quoted[12..16].try_into().unwrap();
    let dst: [u8; 4] = quoted[16..20].try_into().unwrap();
    Flow::IcmpError {
        reverse: quoted[12..16] == packet[16..20] && quoted[16..20] == packet[12..16],
        quoted: Some((Ipv4Addr::from(src).into(), Ipv4Addr::from(dst).into())),
    }
}

/// The two sides of a tunnel: our addresses and the networks we serve,
/// and what the peer may send from (its addresses and the networks we
/// route through it).
pub struct Sides<'a> {
    pub ours: &'a Addressing,
    pub theirs: &'a Sources,
    /// The peer's own addresses.
    pub peer: &'a [IpAddr],
}

impl Sides<'_> {
    /// Whether `addr` is on the peer's side. Overlay addresses only if
    /// they're its own: networks routed through it may cover other peers'
    /// (e.g. a default route), which it doesn't speak for.
    fn is_theirs(&self, addr: IpAddr) -> bool {
        self.theirs.contains(addr) && (!self.ours.in_overlay(addr) || self.peer.contains(&addr))
    }

    /// Fill in `reverse` of an ICMP error with what we know about the
    /// networks on either side: whether the quoted packet went from our
    /// side to the peer's (`inbound`: the error came from the peer) or the
    /// other way.
    fn judge(&self, flow: Flow, inbound: bool) -> Flow {
        let Flow::IcmpError { quoted, .. } = flow else {
            return flow;
        };
        let reverse = quoted.is_some_and(|(src, dst)| {
            if inbound {
                self.ours.is_local(src) && self.is_theirs(dst)
            } else {
                self.is_theirs(src) && self.ours.is_local(dst)
            }
        });
        Flow::IcmpError { reverse, quoted }
    }
}

/// The source and destination address of a packet `Flow::parse` accepted.
pub fn addresses(packet: &[u8]) -> (IpAddr, IpAddr) {
    if packet[0] >> 4 == 4 {
        let src: [u8; 4] = packet[12..16].try_into().unwrap();
        let dst: [u8; 4] = packet[16..20].try_into().unwrap();
        (Ipv4Addr::from(src).into(), Ipv4Addr::from(dst).into())
    } else {
        let src: [u8; 16] = packet[8..24].try_into().unwrap();
        let dst: [u8; 16] = packet[24..40].try_into().unwrap();
        (Ipv6Addr::from(src).into(), Ipv6Addr::from(dst).into())
    }
}

/// The source address of an IP packet that may be malformed (unlike
/// `addresses`, which is for parsed ones): `None` if it's too short to have
/// one, or of another IP version.
fn source(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 => {
            let src: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
            Some(Ipv4Addr::from(src).into())
        }
        6 => {
            let src: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
            Some(Ipv6Addr::from(src).into())
        }
        _ => None,
    }
}

/// The flags of a TCP header `header` (of protocol `proto`), or 0.
fn tcp_flags(proto: u8, header: &[u8]) -> u8 {
    match proto {
        NEXT_TCP => header.get(13).copied().unwrap_or(0),
        _ => 0,
    }
}

impl Flow {
    /// Parse an IP packet (IPv6: following extension headers). Returns
    /// `None` for malformed packets, and those of other IP versions.
    pub fn parse(packet: &[u8]) -> Option<Flow> {
        match packet.first()? >> 4 {
            6 => Self::parse_v6(packet),
            4 => Self::parse_v4(packet),
            _ => None,
        }
    }

    fn parse_v4(packet: &[u8]) -> Option<Flow> {
        let header_len = usize::from(packet[0] & 0x0f) * 4;
        if header_len < IPV4_MIN_HEADER_LEN || packet.len() < header_len {
            return None;
        }
        // the first fragment has the transport header, like an unfragmented
        // packet; the others have nothing to match
        let offset = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff;
        let more = packet[6] & 0x20 != 0;
        let proto = packet[9];
        if offset != 0 {
            return (!overlaps_tcp_header(offset)).then_some(Flow::Fragment);
        }
        let rest = &packet[header_len..];
        Some(match proto {
            NEXT_TCP | NEXT_UDP => {
                if more && proto == NEXT_TCP && rest.len() < TCP_MIN_HEADER_LEN {
                    return None;
                }
                let ports = rest.get(..4)?;
                Flow::Ports {
                    proto,
                    src: u16::from_be_bytes([ports[0], ports[1]]),
                    dst: u16::from_be_bytes([ports[2], ports[3]]),
                    flags: tcp_flags(proto, rest),
                }
            }
            PROTO_ICMP => match *rest.first()? {
                kind @ (ICMPV4_ECHO_REQUEST | ICMPV4_ECHO_REPLY) => {
                    let id = rest.get(4..6)?;
                    Flow::IcmpEcho {
                        request: kind == ICMPV4_ECHO_REQUEST,
                        id: u16::from_be_bytes([id[0], id[1]]),
                    }
                }
                ICMPV4_DESTINATION_UNREACHABLE
                | ICMPV4_SOURCE_QUENCH
                | ICMPV4_TIME_EXCEEDED
                | ICMPV4_PARAMETER_PROBLEM => quoted_v4(packet, rest),
                // includes redirects, which only the rules can allow, as
                // with ICMPv6
                _ => Flow::IcmpOther,
            },
            proto => Flow::Other { proto },
        })
    }

    fn parse_v6(packet: &[u8]) -> Option<Flow> {
        if packet.len() < IPV6_HEADER_LEN {
            return None;
        }
        let mut next = packet[6];
        let mut at = IPV6_HEADER_LEN;
        let mut more = false;
        for _ in 0..MAX_EXTENSION_HEADERS {
            let rest = &packet[at..];
            match next {
                NEXT_TCP | NEXT_UDP => {
                    if more && next == NEXT_TCP && rest.len() < TCP_MIN_HEADER_LEN {
                        return None;
                    }
                    let ports = rest.get(..4)?;
                    return Some(Flow::Ports {
                        proto: next,
                        src: u16::from_be_bytes([ports[0], ports[1]]),
                        dst: u16::from_be_bytes([ports[2], ports[3]]),
                        flags: tcp_flags(next, rest),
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
                        0..128 => quoted_v6(packet, rest),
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
                        return (!overlaps_tcp_header(offset)).then_some(Flow::Fragment);
                    }
                    more = header[3] & 1 != 0;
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
            Flow::Ports {
                proto, src, dst, ..
            } => Some(Flow::Ports {
                proto,
                src: dst,
                dst: src,
                flags: 0,
            }),
            Flow::IcmpEcho { request: true, id } => Some(Flow::IcmpEcho { request: false, id }),
            Flow::Other { proto } => Some(Flow::Other { proto }),
            _ => None,
        }
    }

    /// TCP's flags, or 0.
    fn tcp_flags(&self) -> u8 {
        match *self {
            Flow::Ports { flags, .. } => flags,
            _ => 0,
        }
    }

    /// The conntrack key of a packet in either direction, from our point of
    /// view: (protocol, our port, the peer's port). ICMP echo uses the
    /// identifier as our port, and who sent the request as the peer's (0:
    /// we did, 1: the peer did), so that a request and its replies share a
    /// key. `icmp` is the protocol number of ICMP in the packet's family.
    fn key(&self, outgoing: bool, icmp: u8) -> Option<(u8, u16, u16)> {
        match *self {
            Flow::Ports {
                proto, src, dst, ..
            } if outgoing => Some((proto, src, dst)),
            Flow::Ports {
                proto, src, dst, ..
            } => Some((proto, dst, src)),
            Flow::IcmpEcho { request, id } => Some((icmp, id, u16::from(request != outgoing))),
            Flow::Other { proto } => Some((proto, 0, 0)),
            _ => None,
        }
    }
}

/// Converts data-plane ticks to the seconds conntrack counts in.
pub const TICKS_PER_SECOND: u64 = 10;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;

/// What a connection's entry has seen (bits of `Entry::state`).
/// A packet in the reply direction.
const REPLIED: u8 = 1;
/// A packet in the opening direction after a reply (UDP: more than a
/// single question and answer).
const STREAM: u8 = 2;
/// TCP: a FIN from the side that opened the connection, or from the other.
const FIN_OPENER: u8 = 4;
const FIN_REPLY: u8 = 8;
/// TCP: a RST from either side.
const RESET: u8 = 16;

/// How long a connection stays tracked without packets in its opening
/// direction, in seconds, given what its entry has seen. Like Linux's
/// conntrack, closed and unanswered connections go soon, so that they
/// don't hold their places in the table.
fn timeout(proto: u8, state: u8) -> u32 {
    match proto {
        NEXT_TCP if state & RESET != 0 => 10,
        NEXT_TCP if state & (FIN_OPENER | FIN_REPLY) == FIN_OPENER | FIN_REPLY => 10,
        // e.g. SYN without an answer
        NEXT_TCP if state & REPLIED == 0 => 60,
        // half closed
        NEXT_TCP if state & (FIN_OPENER | FIN_REPLY) != 0 => 120,
        NEXT_TCP => 600,
        // a question and its answer (DNS) is done
        NEXT_UDP if state & STREAM == 0 => 30,
        NEXT_ICMPV6 | PROTO_ICMP => 30,
        _ => 180,
    }
}

/// Who a packet is exchanged with: the peer whose tunnel carries it, and
/// the packet's addresses from our point of view. A peer can use several
/// addresses (and reach others, as a gateway), so connections are told
/// apart by both.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ends {
    pub peer: Ipv6Addr,
    pub local: IpAddr,
    pub remote: IpAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ConnKey {
    ends: Ends,
    proto: u8,
    local: u16,
    remote: u16,
}

struct Entry {
    /// Last packet in the opening direction, in seconds since the data
    /// plane's epoch.
    seen: AtomicU32,
    /// What the connection has seen (`REPLIED` etc.).
    state: AtomicU8,
    /// Whether the peer opened the connection (counted per peer).
    by_peer: bool,
    /// The counter slot of the rule that allowed it (see `Hit`), and the
    /// generation of the rules (see `RuleCounters`).
    rule: AtomicU16,
    generation: AtomicU8,
}

impl Entry {
    /// Note what a packet of TCP flags `flags` showed. Only writes if that
    /// is new, so that busy flows don't bounce the cache line between
    /// threads.
    fn note(&self, proto: u8, flags: u8, from_opener: bool) {
        let state = self.state.load(Ordering::Relaxed);
        let mut seen = 0;
        if from_opener {
            if state & REPLIED != 0 {
                seen |= STREAM;
            }
        } else {
            seen |= REPLIED;
        }
        if proto == NEXT_TCP {
            if flags & TCP_FIN != 0 {
                seen |= if from_opener { FIN_OPENER } else { FIN_REPLY };
            }
            if flags & TCP_RST != 0 {
                seen |= RESET;
            }
        }
        if state & seen != seen {
            self.state.fetch_or(seen, Ordering::Relaxed);
        }
    }
}

/// Per peer: the entries of connections it opened, and packets dropped
/// because the table was full.
#[derive(Default)]
struct PeerEntries {
    opened: AtomicUsize,
    dropped: AtomicU64,
}

/// Connections the rules allowed, so that their replies pass. Shared by all
/// workers; lookups are lock-free.
pub struct Conntrack {
    map: papaya::HashMap<ConnKey, Entry>,
    len: AtomicUsize,
    max: usize,
    /// So that one peer can't fill the table and keep our connections with
    /// everyone else from being tracked, connections opened by peers count
    /// against a limit per peer; ours only against `max`. Increased on
    /// insert, recounted from the table by `expire`.
    per_peer: papaya::HashMap<Ipv6Addr, PeerEntries>,
    max_per_peer: usize,
    /// Packets dropped because the table was full.
    pub full: AtomicU64,
}

/// Packets dropped because the table was full, since the last `expire`.
#[derive(Debug, PartialEq, Eq)]
pub struct Dropped {
    pub peer: Ipv6Addr,
    pub packets: u64,
    /// Entries of connections the peer opened (at most `max_per_peer`).
    pub opened: usize,
}

impl Conntrack {
    /// At most `max` connections, and `max_per_peer` opened by any peer.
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

    pub fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }

    pub fn max(&self) -> usize {
        self.max
    }

    pub fn max_per_peer(&self) -> usize {
        self.max_per_peer
    }

    /// An outgoing packet to `peer`: whether it passes. Tracks its
    /// connection if the replies wouldn't pass the inbound rules, and drops
    /// it if the table is full (its replies wouldn't pass).
    #[cfg(test)]
    pub fn outgoing(&self, ends: Ends, flow: &Flow, rules: &PeerRules, tick: u64) -> bool {
        self.outgoing_hit(ends, flow, rules, tick).is_some()
    }

    /// The same, with what let it through.
    pub fn outgoing_hit(
        &self,
        ends: Ends,
        flow: &Flow,
        rules: &PeerRules,
        tick: u64,
    ) -> Option<Hit> {
        if let Some(hit) = rules.outbound_hit(flow, ends.local) {
            if flow
                .reply()
                .is_some_and(|r| !rules.allows_inbound(&r, ends.local))
            {
                let tracked = self.track(ends, flow, true, tick, hit, &rules.counters);
                return tracked.then_some(hit);
            }
            Some(hit)
        } else {
            // a reply to a connection the peer opened
            self.answers(ends, flow, true, &rules.counters)
        }
    }

    /// An inbound packet from `peer`: whether it passes. Tracks its
    /// connection if the replies wouldn't pass the outbound rules, and drops
    /// it if the table is full.
    #[cfg(test)]
    pub fn inbound(&self, ends: Ends, flow: &Flow, rules: &PeerRules, tick: u64) -> bool {
        self.inbound_hit(ends, flow, rules, tick).is_some()
    }

    /// The same, with what let it through.
    pub fn inbound_hit(
        &self,
        ends: Ends,
        flow: &Flow,
        rules: &PeerRules,
        tick: u64,
    ) -> Option<Hit> {
        if let Some(hit) = rules.inbound_hit(flow, ends.local) {
            if flow
                .reply()
                .is_some_and(|r| !rules.allows_outbound(&r, ends.local))
            {
                let tracked = self.track(ends, flow, false, tick, hit, &rules.counters);
                return tracked.then_some(hit);
            }
            Some(hit)
        } else {
            // a reply to a connection we opened
            self.answers(ends, flow, false, &rules.counters)
        }
    }

    fn conn_key(ends: Ends, flow: &Flow, outgoing: bool) -> Option<ConnKey> {
        let icmp = if ends.remote.is_ipv4() {
            PROTO_ICMP
        } else {
            NEXT_ICMPV6
        };
        let (proto, local, remote) = flow.key(outgoing, icmp)?;
        Some(ConnKey {
            ends,
            proto,
            local,
            remote,
        })
    }

    /// Whether a packet in the reply direction belongs to a tracked
    /// connection (and to which rule's, see `Hit`); notes what it shows.
    fn answers(
        &self,
        ends: Ends,
        flow: &Flow,
        outgoing: bool,
        counters: &RuleCounters,
    ) -> Option<Hit> {
        let key = Self::conn_key(ends, flow, outgoing)?;
        let map = self.map.pin();
        let entry = map.get(&key)?;
        entry.note(key.proto, flow.tcp_flags(), false);
        let slot = if entry.generation.load(Ordering::Relaxed) == counters.generation {
            entry.rule.load(Ordering::Relaxed)
        } else {
            EARLIER
        };
        Some(Hit { slot, reply: true })
    }

    /// Create or refresh the entry for a packet in its opening direction,
    /// which `hit` let through: whether it's tracked (false: the table is
    /// full).
    fn track(
        &self,
        ends: Ends,
        flow: &Flow,
        outgoing: bool,
        tick: u64,
        hit: Hit,
        counters: &RuleCounters,
    ) -> bool {
        let Some(key) = Self::conn_key(ends, flow, outgoing) else {
            return true;
        };
        let flags = flow.tcp_flags();
        let now = (tick / TICKS_PER_SECOND) as u32;
        let map = self.map.pin();
        if let Some(entry) = map.get(&key) {
            // only write when the second changes, so that busy flows
            // don't bounce the cache line between threads
            if entry.seen.load(Ordering::Relaxed) != now {
                entry.seen.store(now, Ordering::Relaxed);
            }
            // after a reload, the rule that allows it now
            if entry.generation.load(Ordering::Relaxed) != counters.generation
                || entry.rule.load(Ordering::Relaxed) != hit.slot
            {
                entry.rule.store(hit.slot, Ordering::Relaxed);
                entry
                    .generation
                    .store(counters.generation, Ordering::Relaxed);
            }
            // a new connection on the ports of an old one
            if key.proto == NEXT_TCP
                && flags & (TCP_SYN | TCP_ACK) == TCP_SYN
                && entry.state.load(Ordering::Relaxed) != 0
            {
                entry.state.store(0, Ordering::Relaxed);
            }
            entry.note(key.proto, flags, true);
            return true;
        }
        // nothing will answer a reset
        if key.proto == NEXT_TCP && flags & TCP_RST != 0 {
            return true;
        }
        let by_peer = !outgoing;
        let per_peer = self.per_peer.pin();
        let peer_full = || {
            per_peer
                .get_or_insert_with(ends.peer, PeerEntries::default)
                .opened
                .load(Ordering::Relaxed)
                >= self.max_per_peer
        };
        if self.len.load(Ordering::Relaxed) >= self.max || (by_peer && peer_full()) {
            self.full.fetch_add(1, Ordering::Relaxed);
            per_peer
                .get_or_insert_with(ends.peer, PeerEntries::default)
                .dropped
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let entry = Entry {
            seen: AtomicU32::new(now),
            state: AtomicU8::new(0),
            by_peer,
            rule: AtomicU16::new(hit.slot),
            generation: AtomicU8::new(counters.generation),
        };
        entry.note(key.proto, flags, true);
        if map.try_insert(key, entry).is_ok() {
            self.len.fetch_add(1, Ordering::Relaxed);
            if by_peer {
                per_peer
                    .get_or_insert_with(ends.peer, PeerEntries::default)
                    .opened
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        true
    }

    /// Remove connections that timed out. Returns the peers whose packets
    /// were dropped because the table was full since the last call.
    pub fn expire(&self, tick: u64) -> Vec<Dropped> {
        let now = (tick / TICKS_PER_SECOND) as u32;
        let mut removed = 0;
        self.map.pin().retain(|key, entry| {
            let idle = now.saturating_sub(entry.seen.load(Ordering::Relaxed));
            let keep = idle < timeout(key.proto, entry.state.load(Ordering::Relaxed));
            if !keep {
                removed += 1;
            }
            keep
        });
        self.len.fetch_sub(removed, Ordering::Relaxed);
        // recount per peer: exact again after every pass, even if a worker
        // raced with the removal of a peer's counter
        let mut counts: HashMap<Ipv6Addr, usize> = HashMap::new();
        for (key, entry) in self.map.pin().iter() {
            if entry.by_peer {
                *counts.entry(key.ends.peer).or_default() += 1;
            }
        }
        let mut dropped = Vec::new();
        self.per_peer.pin().retain(|peer, entries| {
            let opened = counts.get(peer).copied().unwrap_or(0);
            entries.opened.store(opened, Ordering::Relaxed);
            let packets = entries.dropped.swap(0, Ordering::Relaxed);
            if packets > 0 {
                dropped.push(Dropped {
                    peer: *peer,
                    packets,
                    opened,
                });
            }
            opened > 0
        });
        dropped.sort_by_key(|d| std::cmp::Reverse(d.packets));
        dropped
    }
}

/// A tracked connection, for `weft status conntrack`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tracked {
    pub ends: Ends,
    /// The protocol number (ICMP's in the packets' family).
    pub proto: u8,
    /// TCP and UDP: our port and the peer's. ICMP echo: the identifier,
    /// and who sent the requests (0: we did, 1: the peer).
    pub local_port: u16,
    pub remote_port: u16,
    /// Whether the peer opened it (else we did).
    pub by_peer: bool,
    /// What it has seen, e.g. `established`.
    pub state: &'static str,
    /// Seconds since the last packet in the opening direction, and until
    /// the entry goes without another.
    pub idle: u32,
    pub expires_in: u32,
    /// The counter slot of the rule that allowed it (see `Hit`), `None` if
    /// that was before the last reload.
    pub rule: Option<u16>,
}

/// What a connection has seen, in words.
fn describe(proto: u8, state: u8) -> &'static str {
    match proto {
        NEXT_TCP if state & RESET != 0 => "reset",
        NEXT_TCP if state & (FIN_OPENER | FIN_REPLY) == FIN_OPENER | FIN_REPLY => "closed",
        NEXT_TCP if state & (FIN_OPENER | FIN_REPLY) != 0 => "closing",
        _ if state & REPLIED == 0 => "unanswered",
        NEXT_TCP => "established",
        NEXT_ICMPV6 | PROTO_ICMP => "answered",
        _ if state & STREAM == 0 => "answered",
        _ => "stream",
    }
}

impl Conntrack {
    /// The connections with `peer`, for `weft status conntrack`: goes
    /// through the whole table, like `expire`. `generation`: the rules'
    /// (see `RuleCounters`).
    pub fn connections(&self, peer: Ipv6Addr, tick: u64, generation: u8) -> Vec<Tracked> {
        let now = (tick / TICKS_PER_SECOND) as u32;
        let mut found: Vec<Tracked> = self
            .map
            .pin()
            .iter()
            .filter(|(key, _)| key.ends.peer == peer)
            .map(|(key, entry)| {
                let state = entry.state.load(Ordering::Relaxed);
                let idle = now.saturating_sub(entry.seen.load(Ordering::Relaxed));
                let current = entry.generation.load(Ordering::Relaxed) == generation;
                Tracked {
                    ends: key.ends,
                    proto: key.proto,
                    local_port: key.local,
                    remote_port: key.remote,
                    by_peer: entry.by_peer,
                    state: describe(key.proto, state),
                    idle,
                    expires_in: timeout(key.proto, state).saturating_sub(idle),
                    rule: current.then(|| entry.rule.load(Ordering::Relaxed)),
                }
            })
            .collect();
        found.sort_by_key(|t| {
            (
                t.proto,
                t.ends.local,
                t.local_port,
                t.ends.remote,
                t.remote_port,
            )
        });
        found
    }
}

/// What to do with a packet. The data path only sees the verdicts against
/// one (see `inbound_hit`); tests compare `Allow` too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    #[cfg(test)]
    Allow,
    Drop,
    /// Drop, and answer with an ICMP Destination Unreachable.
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

/// Check an inbound IP packet from `peer`, whose tunnel connects `sides`.
#[cfg(test)]
pub fn check_inbound(
    packet: &[u8],
    peer: Ipv6Addr,
    sides: &Sides,
    rules: &PeerRules,
    conntrack: &Conntrack,
    tick: u64,
) -> Verdict {
    match inbound_hit(packet, peer, sides, rules, conntrack, tick) {
        Ok(_) => Verdict::Allow,
        Err(verdict) => verdict,
    }
}

/// The same, with what let the packet through (see `Hit`), or the verdict
/// against it. (The data path uses `inbound_hit_in_run`.)
#[cfg(test)]
pub fn inbound_hit(
    packet: &[u8],
    peer: Ipv6Addr,
    sides: &Sides,
    rules: &PeerRules,
    conntrack: &Conntrack,
    tick: u64,
) -> Result<Hit, Verdict> {
    let flow = Flow::parse(packet).map(|f| sides.judge(f, true));
    inbound_verdict(packet, flow, peer, rules, conntrack, tick)
}

fn inbound_verdict(
    packet: &[u8],
    flow: Option<Flow>,
    peer: Ipv6Addr,
    rules: &PeerRules,
    conntrack: &Conntrack,
    tick: u64,
) -> Result<Hit, Verdict> {
    let ends = || {
        let (src, dst) = addresses(packet);
        Ends {
            peer,
            local: dst,
            remote: src,
        }
    };
    flow.as_ref()
        .and_then(|f| conntrack.inbound_hit(ends(), f, rules, tick))
        .ok_or_else(|| Verdict::denied(rules.reject_inbound, flow.as_ref()))
}

/// The last inbound packet a work item let through, for the packets of
/// the same flow after it: the segments of a superpacket arrive one after
/// another, and each would make the same decision, with the same effects
/// on conntrack, as the first. That holds for TCP and UDP packets of the
/// same rules, peer, addresses and ports, within one work item (the same
/// tick) and tunnel, as long as no TCP flag changes the connection's state: SYN, FIN
/// and RST are always decided anew, and so is anything else (ICMP,
/// fragments, other protocols).
///
/// Only packets let through are remembered: a dropped one may have counted
/// something (a full conntrack table), which must count for every packet.
/// A connection that expires during the run lets the rest of the run
/// through, like a packet already past the check.
#[derive(Default)]
pub struct InboundRun(Option<(RunKey, Hit)>);

#[derive(Clone, Copy, PartialEq, Eq)]
struct RunKey {
    /// The tunnel's ID and address (as `rx::PeerCache` keys it): a tunnel
    /// replaced in the meantime, or another one whose rules happen to sit
    /// where the freed ones were, never shares a run.
    tunnel: (u32, usize),
    /// The rules' address: the caller keeps them for the work item.
    rules: usize,
    peer: Ipv6Addr,
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    src_port: u16,
    dst_port: u16,
}

/// `inbound_hit`, remembering what it let through in `run` for the next
/// packets of the same flow (see `InboundRun`).
#[allow(clippy::too_many_arguments)]
pub fn inbound_hit_in_run(
    packet: &[u8],
    tunnel: (u32, usize),
    peer: Ipv6Addr,
    sides: &Sides,
    rules: &PeerRules,
    conntrack: &Conntrack,
    tick: u64,
    run: &mut InboundRun,
) -> Result<Hit, Verdict> {
    let flow = Flow::parse(packet).map(|f| sides.judge(f, true));
    let key = match flow {
        Some(Flow::Ports {
            proto,
            src,
            dst,
            flags,
        }) if flags & (TCP_SYN | TCP_FIN | TCP_RST) == 0 => {
            let (src_addr, dst_addr) = addresses(packet);
            Some(RunKey {
                tunnel,
                rules: std::ptr::from_ref(rules).addr(),
                peer,
                src: src_addr,
                dst: dst_addr,
                proto,
                src_port: src,
                dst_port: dst,
            })
        }
        _ => None,
    };
    if let (Some(key), Some((last, hit))) = (key, run.0)
        && key == last
    {
        return Ok(hit);
    }
    let verdict = inbound_verdict(packet, flow, peer, rules, conntrack, tick);
    run.0 = match (key, verdict) {
        (Some(key), Ok(hit)) => Some((key, hit)),
        _ => None,
    };
    verdict
}

/// Check an outgoing IP packet to `peer`, whose tunnel connects `sides`.
#[cfg(test)]
pub fn check_outbound(
    packet: &[u8],
    peer: Ipv6Addr,
    sides: &Sides,
    rules: &PeerRules,
    conntrack: &Conntrack,
    tick: u64,
) -> Verdict {
    match outbound_hit(packet, peer, sides, rules, conntrack, tick) {
        Ok(_) => Verdict::Allow,
        Err(verdict) => verdict,
    }
}

/// The same, with what let the packet through.
pub fn outbound_hit(
    packet: &[u8],
    peer: Ipv6Addr,
    sides: &Sides,
    rules: &PeerRules,
    conntrack: &Conntrack,
    tick: u64,
) -> Result<Hit, Verdict> {
    let flow = Flow::parse(packet).map(|f| sides.judge(f, false));
    let ends = || {
        let (src, dst) = addresses(packet);
        Ends {
            peer,
            local: src,
            remote: dst,
        }
    };
    match &flow {
        Some(f) => conntrack
            .outgoing_hit(ends(), f, rules, tick)
            .ok_or_else(|| Verdict::denied(rules.reject_outbound, flow.as_ref())),
        // only without outbound rules, and from our own addresses: the
        // kernel's packet, our problem. Not from a served network, which
        // is closed but for what the rules allow, and no rule can match
        // what we can't read
        None if source(packet).is_some_and(|src| rules.opens_outbound(src)) => {
            Ok(Hit::rule(IMPLICIT))
        }
        None => Err(Verdict::denied(rules.reject_outbound, None)),
    }
}

/// Check a multicast or broadcast packet in a segment (see
/// `dataplane::multicast`) against the rules only: inbound ones if it
/// arrived from a peer, outbound ones if we send it. `local` is our address
/// the rules see: the packet's source when we send it, and our first
/// address of its family when it arrives, since it's addressed to all of
/// the segment's members. Never tracked: replies come from the members' own
/// addresses, so no connection would ever match them, and a rejected packet
/// isn't answered (it went to everyone). What arrives in an open segment
/// needs no rule, so the caller lets it in without one.
pub fn multicast_hit(
    packet: &[u8],
    outgoing: bool,
    local: IpAddr,
    rules: &PeerRules,
) -> Option<Hit> {
    let flow = Flow::parse(packet)?;
    if outgoing {
        rules.outbound_hit(&flow, local)
    } else {
        rules.inbound_hit(&flow, local)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::addressing::Routed;

    const PEER: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
    const US: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);

    /// A network we route through the peer.
    fn routed(prefix: &str) -> Routed {
        Routed {
            prefix: prefix.parse().unwrap(),
            through: true,
        }
    }

    /// The two sides of the tunnel to PEER: our addresses, the peer's.
    fn sides() -> Sides<'static> {
        let host = |s: &str| Prefix::host(s.parse::<IpAddr>().unwrap());
        Sides {
            ours: Box::leak(Box::new(Addressing::own(PrefixSet::new([
                Prefix::host(US),
                host("10.42.0.1"),
            ])))),
            theirs: Box::leak(Box::new(Sources::new(
                &[PEER.into(), "10.42.0.2".parse().unwrap()],
                &[],
            ))),
            peer: &[],
        }
    }

    /// Packets exchanged directly with `peer`'s overlay address.
    fn at(peer: Ipv6Addr) -> Ends {
        Ends {
            peer,
            local: US.into(),
            remote: peer.into(),
        }
    }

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
        const OTHER: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 3);
        let reverse = |p: Vec<u8>| match Flow::parse(&p) {
            Some(Flow::IcmpError { reverse, .. }) => reverse,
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
            flags: 0,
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
                dst: 4000,
                flags: 0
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
            Some(Flow::IcmpError {
                reverse: false,
                quoted: None
            })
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

    /// An IPv4 packet from `src` to `dst`: a 20-byte header (or longer, with
    /// `options`), then `rest`.
    fn packet_v4(proto: u8, src: [u8; 4], dst: [u8; 4], options: usize, rest: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; IPV4_MIN_HEADER_LEN + options];
        p[0] = 0x40 | ((IPV4_MIN_HEADER_LEN + options) / 4) as u8;
        p[9] = proto;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p.extend_from_slice(rest);
        p
    }

    const V4_US: [u8; 4] = [10, 42, 0, 1];
    const V4_PEER: [u8; 4] = [10, 42, 0, 2];

    #[test]
    fn parses_ipv4() {
        let v4 = |proto, rest: &[u8]| Flow::parse(&packet_v4(proto, V4_PEER, V4_US, 0, rest));
        assert_eq!(v4(6, &ports(1000, 22)), Some(tcp(1000, 22)));
        // options are skipped
        assert_eq!(
            Flow::parse(&packet_v4(6, V4_PEER, V4_US, 8, &ports(1000, 22))),
            Some(tcp(1000, 22))
        );
        assert_eq!(
            v4(17, &ports(53, 4000)),
            Some(Flow::Ports {
                proto: 17,
                src: 53,
                dst: 4000,
                flags: 0
            })
        );
        assert_eq!(
            v4(1, &[8, 0, 0, 0, 0x12, 0x34, 0, 1]),
            Some(Flow::IcmpEcho {
                request: true,
                id: 0x1234
            })
        );
        assert_eq!(
            v4(1, &[0, 0, 0, 0, 0x12, 0x34, 0, 1]),
            Some(Flow::IcmpEcho {
                request: false,
                id: 0x1234
            })
        );
        // a redirect is not an error
        assert_eq!(v4(1, &[5, 1, 0, 0, 0, 0, 0, 0]), Some(Flow::IcmpOther));
        assert_eq!(v4(47, &[]), Some(Flow::Other { proto: 47 }));
        // the first fragment has the ports, later ones don't
        let mut first = packet_v4(6, V4_PEER, V4_US, 0, &ports(1000, 22));
        first[6] = 0x20; // more fragments
        assert_eq!(Flow::parse(&first), Some(tcp(1000, 22)));
        let mut later = packet_v4(6, V4_PEER, V4_US, 0, &[1, 2, 3]);
        later[7] = 3; // offset 24
        assert_eq!(Flow::parse(&later), Some(Flow::Fragment));
        // RFC 1858: no first TCP fragment without the whole header, and no
        // later one inside it, whatever protocol that one says it's of
        let mut tiny = packet_v4(6, V4_PEER, V4_US, 0, &ports(1000, 22)[..8]);
        tiny[6] = 0x20;
        assert_eq!(Flow::parse(&tiny), None);
        later[7] = 1; // offset 8: TCP flags
        assert_eq!(Flow::parse(&later), None);
        later[9] = 17;
        assert_eq!(Flow::parse(&later), None);
        later[7] = 3;
        assert_eq!(Flow::parse(&later), Some(Flow::Fragment));
        // truncated: transport header, IPv4 header, header length below 20
        assert_eq!(v4(6, &[0, 1]), None);
        assert_eq!(Flow::parse(&[0x45; 19]), None);
        let mut short = packet_v4(6, V4_PEER, V4_US, 0, &ports(1000, 22));
        short[0] = 0x44;
        assert_eq!(Flow::parse(&short), None);
        // options longer than the packet
        let mut long = packet_v4(6, V4_PEER, V4_US, 0, &ports(1000, 22));
        long[0] = 0x4f;
        assert_eq!(Flow::parse(&long), None);
        // other versions
        assert_eq!(Flow::parse(&[0x50; 40]), None);
        assert_eq!(Flow::parse(&[]), None);
    }

    #[test]
    fn icmpv4_errors_must_quote_packets_between_the_two_nodes() {
        const OTHER: [u8; 4] = [10, 42, 0, 3];
        let error = |src, dst, quoted_src, quoted_dst, quoted_len: usize| {
            let quoted = packet_v4(17, quoted_src, quoted_dst, 0, &ports(4000, 53));
            let mut icmp = vec![3, 4, 0, 0, 0, 0, 5, 0];
            icmp.extend_from_slice(&quoted[..quoted_len]);
            match Flow::parse(&packet_v4(1, src, dst, 0, &icmp)) {
                Some(Flow::IcmpError { reverse, .. }) => reverse,
                flow => panic!("{flow:?}"),
            }
        };
        assert!(error(V4_PEER, V4_US, V4_US, V4_PEER, 28));
        assert!(error(V4_US, V4_PEER, V4_PEER, V4_US, 20));
        assert!(!error(V4_PEER, V4_US, V4_US, OTHER, 28));
        assert!(!error(V4_PEER, V4_US, OTHER, V4_PEER, 28));
        assert!(!error(V4_PEER, V4_US, V4_PEER, V4_US, 28));
        assert!(!error(V4_PEER, V4_US, V4_US, V4_PEER, 19));
    }

    #[test]
    fn icmp_errors_from_networks_behind_the_peer() {
        // we (10.42.0.1) route 192.168.1.0/24 through the peer, and serve
        // 10.1.0.0/16
        let sides = Sides {
            ours: Box::leak(Box::new(Addressing::new(
                PrefixSet::new([Prefix::host(IpAddr::from(V4_US))]),
                PrefixSet::new(["10.1.0.0/16".parse().unwrap()]),
                Default::default(),
            ))),
            theirs: Box::leak(Box::new(Sources::new(
                &[IpAddr::from(V4_PEER)],
                &[routed("192.168.1.0/24")],
            ))),
            peer: &[],
        };
        let error = |src, dst, quoted_src, quoted_dst| {
            let quoted = packet_v4(17, quoted_src, quoted_dst, 0, &ports(4000, 53));
            let mut icmp = vec![3, 4, 0, 0, 0, 0, 5, 0];
            icmp.extend_from_slice(&quoted);
            packet_v4(1, src, dst, 0, &icmp)
        };
        let ct = Conntrack::new(100, 100);
        let rules = PeerRules::default();
        let inbound = |p: &[u8]| check_inbound(p, PEER, &sides, &rules, &ct, 0);
        let outbound = |p: &[u8]| check_outbound(p, PEER, &sides, &rules, &ct, 0);
        let router = [192, 168, 1, 1];
        let host = [192, 168, 1, 20];
        let ours = [10, 1, 0, 5];
        // a router behind the peer, about our packets to a host there, from
        // our own address or our network
        assert_eq!(inbound(&error(router, V4_US, V4_US, host)), Verdict::Allow);
        assert_eq!(inbound(&error(router, ours, ours, host)), Verdict::Allow);
        // not about packets to elsewhere, or from elsewhere
        assert_eq!(
            inbound(&error(router, V4_US, V4_US, [10, 9, 9, 9])),
            Verdict::Drop
        );
        assert_eq!(
            inbound(&error(router, V4_US, [10, 2, 0, 1], host)),
            Verdict::Drop
        );
        // and ours, about the peer's side's packets, the other way
        let outbound_rules = Rules {
            outbound: vec![Rule {
                protocol: Protocol::Tcp,
                port: Some(1.into()),
                peers: Peers::All,
                local: None,
            }],
            ..Rules::default()
        }
        .for_peer(PEER, &[]);
        let outbound_ruled = |p: &[u8]| check_outbound(p, PEER, &sides, &outbound_rules, &ct, 0);
        assert_eq!(
            outbound_ruled(&error(ours, host, host, ours)),
            Verdict::Allow
        );
        assert_eq!(
            outbound_ruled(&error(ours, host, host, [10, 9, 9, 9])),
            Verdict::Drop
        );
        // without outbound rules, everything goes out anyway
        assert_eq!(
            outbound(&error(ours, host, [10, 9, 9, 9], ours)),
            Verdict::Allow
        );
    }

    /// A gateway whose route covers the overlay (a default route) can't
    /// send errors about our packets to other peers.
    #[test]
    fn icmp_errors_about_other_peers() {
        let own: Prefix = "10.42.0.1/24".parse().unwrap();
        let ours =
            Addressing::own(PrefixSet::new([Prefix::host(own.addr())])).with_networks(&[own]);
        let sides = Sides {
            ours: &ours,
            theirs: &Sources::new(&[], &[routed("0.0.0.0/0")]),
            peer: &[IpAddr::from(V4_PEER)],
        };
        let ct = Conntrack::new(100, 100);
        let rules = PeerRules::default();
        let about = |dst| {
            let quoted = packet_v4(17, V4_US, dst, 0, &ports(4000, 53));
            let mut icmp = vec![3, 4, 0, 0, 0, 0, 5, 0];
            icmp.extend_from_slice(&quoted);
            let error = packet_v4(1, V4_PEER, V4_US, 0, &icmp);
            check_inbound(&error, PEER, &sides, &rules, &ct, 0)
        };
        assert_eq!(about(V4_PEER), Verdict::Allow);
        assert_eq!(about([192, 0, 2, 1]), Verdict::Allow);
        assert_eq!(about([10, 42, 0, 3]), Verdict::Drop);
    }

    #[test]
    fn addresses_of_both_families() {
        let v4 = packet_v4(6, V4_PEER, V4_US, 0, &ports(1, 2));
        assert_eq!(addresses(&v4), (IpAddr::from(V4_PEER), IpAddr::from(V4_US)));
        let mut v6 = packet(6, &ports(1, 2));
        v6[8..24].copy_from_slice(&PEER.octets());
        v6[24..40].copy_from_slice(&US.octets());
        assert_eq!(addresses(&v6), (PEER.into(), US.into()));
    }

    #[test]
    fn connections_are_told_apart_by_address() {
        let ct = Conntrack::new(100, 100);
        let rules = PeerRules::default();
        // through the same peer (a gateway), to one host behind it
        let host = |last: u8| Ends {
            peer: PEER,
            local: US.into(),
            remote: IpAddr::from([192, 168, 1, last]),
        };
        ct.outgoing(host(5), &tcp(40000, 443), &rules, 0);
        assert!(ct.allows(host(5), &tcp(443, 40000)));
        // not from another host, nor to another of our addresses
        assert!(!ct.allows(host(6), &tcp(443, 40000)));
        let other_local = Ends {
            local: IpAddr::from(V4_US),
            ..host(5)
        };
        assert!(!ct.allows(other_local, &tcp(443, 40000)));
        // nor through another peer
        let other_peer = Ends {
            peer: "fd00::3".parse().unwrap(),
            ..host(5)
        };
        assert!(!ct.allows(other_peer, &tcp(443, 40000)));
        // ICMPv4 echo is tracked like ICMPv6, and expires as quickly
        let ping = Ends {
            peer: PEER,
            local: IpAddr::from(V4_US),
            remote: IpAddr::from(V4_PEER),
        };
        ct.outgoing(
            ping,
            &Flow::IcmpEcho {
                request: true,
                id: 7,
            },
            &rules,
            0,
        );
        let reply = Flow::IcmpEcho {
            request: false,
            id: 7,
        };
        assert!(ct.allows(ping, &reply));
        assert!(!ct.allows(at(PEER), &reply));
        ct.expire(30 * TICKS_PER_SECOND);
        assert!(!ct.allows(ping, &reply));
        assert!(ct.allows(host(5), &tcp(443, 40000)));
    }

    #[test]
    fn checks_ipv4_packets() {
        let ct = Conntrack::new(100, 100);
        let rules = Rules {
            inbound: vec![Rule {
                protocol: Protocol::Tcp,
                port: Some(22.into()),
                peers: Peers::All,
                local: None,
            }],
            ..Rules::default()
        }
        .for_peer(PEER, &[]);
        let tcp_v4 = |src, dst, sport, dport| packet_v4(6, src, dst, 0, &ports(sport, dport));
        let inbound = |p: &[u8]| check_inbound(p, PEER, &sides(), &rules, &ct, 0);
        assert_eq!(inbound(&tcp_v4(V4_PEER, V4_US, 1000, 22)), Verdict::Allow);
        assert_eq!(inbound(&tcp_v4(V4_PEER, V4_US, 1000, 23)), Verdict::Drop);
        // our connection out, and its replies
        let out = tcp_v4(V4_US, V4_PEER, 40000, 80);
        assert_eq!(
            check_outbound(&out, PEER, &sides(), &rules, &ct, 0),
            Verdict::Allow
        );
        assert_eq!(inbound(&tcp_v4(V4_PEER, V4_US, 80, 40000)), Verdict::Allow);
        // the same ports over IPv6 aren't part of it
        let mut v6 = packet(6, &ports(80, 40000));
        v6[8..24].copy_from_slice(&PEER.octets());
        v6[24..40].copy_from_slice(&US.octets());
        assert_eq!(inbound(&v6), Verdict::Drop);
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
        first.extend_from_slice(&ports(1000, 22)[..8]);
        // the whole TCP header, or it's dropped (RFC 1858)
        assert_eq!(Flow::parse(&packet(44, &first)), None);
        first.resize(8 + 20, 0);
        assert_eq!(Flow::parse(&packet(44, &first)), Some(tcp(1000, 22)));
        // a later fragment (offset 24 bytes, units of 8)
        let later = vec![6, 0, 0, 24, 0, 0, 0, 7, 1, 2, 3];
        assert_eq!(Flow::parse(&packet(44, &later)), Some(Flow::Fragment));
        // but not inside the TCP header
        let inside = vec![6, 0, 0, 8, 0, 0, 0, 7, 1, 2, 3];
        assert_eq!(Flow::parse(&packet(44, &inside)), None);
        // nor if it says it's of another protocol, or of an extension
        // header: the system goes by the first fragment's
        for next in [17, 60] {
            let inside = vec![next, 0, 0, 8, 0, 0, 0, 7, 1, 2, 3];
            assert_eq!(Flow::parse(&packet(44, &inside)), None);
            let later = vec![next, 0, 0, 24, 0, 0, 0, 7, 1, 2, 3];
            assert_eq!(Flow::parse(&packet(44, &later)), Some(Flow::Fragment));
        }
        // an extension header pointing past the end
        assert_eq!(Flow::parse(&packet(0, &[6, 9, 0, 0, 0, 0, 0, 0])), None);
        // too many extension headers
        let endless: Vec<u8> = [60, 0, 0, 0, 0, 0, 0, 0].repeat(10);
        assert_eq!(Flow::parse(&packet(60, &endless)), None);
    }

    impl Conntrack {
        /// Whether an inbound packet answers a tracked connection.
        fn allows(&self, ends: Ends, flow: &Flow) -> bool {
            self.answers(ends, flow, false, &RuleCounters::default())
                .is_some()
        }
    }

    #[test]
    fn port_ranges() {
        let rule = |first, last| Rule {
            protocol: Protocol::Tcp,
            port: Some(PortRange { first, last }),
            peers: Peers::All,
            local: None,
        };
        let rules = Rules {
            inbound: vec![rule(8000, 8999), rule(65535, 65535)],
            ..Rules::default()
        }
        .for_peer(PEER, &[]);
        for (port, allowed) in [
            (7999, false),
            (8000, true),
            (8500, true),
            (8999, true),
            (9000, false),
            (65534, false),
            (65535, true),
        ] {
            assert_eq!(
                rules.allows_inbound(&tcp(1000, port), US.into()),
                allowed,
                "{port}"
            );
        }
        // each range is its own rule, counted in its own slot
        assert_eq!(
            rules.inbound_hit(&tcp(1, 8999), US.into()),
            Some(Hit::rule(0))
        );
        assert_eq!(
            rules.inbound_hit(&tcp(1, 65535), US.into()),
            Some(Hit::rule(1))
        );
        assert_eq!(rule(8000, 8999).to_string(), "tcp port 8000-8999");
        assert_eq!(rule(22, 22).to_string(), "tcp port 22");
    }

    fn rules() -> Rules {
        Rules {
            outbound: vec![],
            inbound: vec![
                Rule {
                    protocol: Protocol::Tcp,
                    port: Some(22.into()),
                    peers: Peers::Groups(vec!["admins".into()]),
                    local: None,
                },
                Rule {
                    protocol: Protocol::Icmp,
                    port: None,
                    peers: Peers::All,
                    local: None,
                },
                Rule {
                    protocol: Protocol::Udp,
                    port: Some(53.into()),
                    peers: Peers::Cidrs(vec!["fd00::/127".parse().unwrap()]),
                    local: None,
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
        assert!(admin.allows_inbound(&tcp(1000, 22), US.into()));
        assert!(!other.allows_inbound(&tcp(1000, 22), US.into()));
        assert!(!admin.allows_inbound(&tcp(1000, 23), US.into()));
        let ping = Flow::IcmpEcho {
            request: true,
            id: 1,
        };
        assert!(other.allows_inbound(&ping, US.into()) && admin.allows_inbound(&ping, US.into()));
        let dns = Flow::Ports {
            proto: NEXT_UDP,
            src: 4000,
            dst: 53,
            flags: 0,
        };
        assert!(in_cidr.allows_inbound(&dns, US.into()) && !admin.allows_inbound(&dns, US.into()));
        // TCP rules don't allow UDP
        assert!(!admin.allows_inbound(
            &Flow::Ports {
                proto: NEXT_UDP,
                src: 1000,
                dst: 22,
                flags: 0
            },
            US.into()
        ));
        // other protocols need an "any" rule without port
        assert!(!admin.allows_inbound(&Flow::Other { proto: 59 }, US.into()));
        assert!(PeerRules::allow_all().allows_inbound(&Flow::Other { proto: 59 }, US.into()));
        // always
        let nothing = PeerRules::default();
        assert!(nothing.allows_inbound(
            &Flow::IcmpError {
                reverse: true,
                quoted: None
            },
            US.into()
        ));
        assert!(nothing.allows_inbound(&Flow::Fragment, US.into()));
        // but not errors about other packets
        assert!(!PeerRules::allow_all().allows_inbound(
            &Flow::IcmpError {
                reverse: false,
                quoted: None
            },
            US.into()
        ));
        assert!(!nothing.allows_inbound(&ping, US.into()));
    }

    #[test]
    fn rules_are_for_our_own_addresses_unless_they_name_others() {
        let lan: Prefix = "192.168.1.0/24".parse().unwrap();
        let rules = Rules {
            inbound: vec![
                Rule {
                    protocol: Protocol::Tcp,
                    port: Some(22.into()),
                    peers: Peers::All,
                    local: None,
                },
                Rule {
                    protocol: Protocol::Tcp,
                    port: Some(443.into()),
                    peers: Peers::All,
                    local: Some(vec![lan]),
                },
            ],
            ..Rules::default()
        };
        let own = PrefixSet::new([Prefix::host(US), "10.42.0.1/32".parse().unwrap()]);
        let r = rules.for_addresses(&[PEER.into()], &[], &own);
        let host: IpAddr = "192.168.1.5".parse().unwrap();
        // SSH to our own addresses only, not to the network behind us
        assert!(r.allows_inbound(&tcp(1000, 22), US.into()));
        assert!(r.allows_inbound(&tcp(1000, 22), "10.42.0.1".parse().unwrap()));
        assert!(!r.allows_inbound(&tcp(1000, 22), host));
        // HTTPS only to the network behind us
        assert!(r.allows_inbound(&tcp(1000, 443), host));
        assert!(!r.allows_inbound(&tcp(1000, 443), US.into()));
        // and through conntrack: a connection to the host, replies from it
        let ct = Conntrack::new(100, 100);
        let to_host = Ends {
            peer: PEER,
            local: host,
            remote: "10.42.0.2".parse().unwrap(),
        };
        assert!(ct.inbound(to_host, &tcp(1000, 443), &r, 0));
        assert!(!ct.inbound(to_host, &tcp(1000, 22), &r, 0));
    }

    #[test]
    fn outbound_rules_for_served_networks_keep_our_own_open() {
        let lan: Prefix = "192.168.1.0/24".parse().unwrap();
        let rules = Rules {
            outbound: vec![Rule {
                protocol: Protocol::Tcp,
                port: Some(443.into()),
                peers: Peers::All,
                local: Some(vec![lan]),
            }],
            ..Rules::default()
        };
        assert_eq!(rules.served(), PrefixSet::new([lan]));
        let own = PrefixSet::new([Prefix::host(US)]);
        let r = rules.for_addresses(&[PEER.into()], &[], &own);
        let host: IpAddr = "192.168.1.5".parse().unwrap();
        // everything still goes out from our own address
        assert!(r.open_outbound());
        assert!(r.allows_outbound(&tcp(40000, 22), US.into()));
        // from the network behind us, only what the rule allows
        assert!(r.allows_outbound(&tcp(40000, 443), host));
        assert!(!r.allows_outbound(&tcp(40000, 22), host));
        // and without any rule for it, nothing
        let none = Rules::default().for_addresses(&[PEER.into()], &[], &own);
        assert!(!none.allows_outbound(&tcp(40000, 443), host));
        // a rule for our own addresses closes them
        let closing = Rules {
            outbound: vec![Rule {
                local: None,
                ..rules.outbound[0].clone()
            }],
            ..Rules::default()
        };
        let r = closing.for_addresses(&[PEER.into()], &[], &own);
        assert!(!r.open_outbound());
        assert!(!r.allows_outbound(&tcp(40000, 22), US.into()));
        assert!(closing.served().is_empty());
    }

    #[test]
    fn unparseable_packets_only_go_out_from_our_own_addresses() {
        let lan: Prefix = "fd99::/64".parse().unwrap();
        let rules = Rules {
            outbound: vec![Rule {
                protocol: Protocol::Any,
                port: None,
                peers: Peers::All,
                local: Some(vec![lan]),
            }],
            ..Rules::default()
        };
        let own = PrefixSet::new([Prefix::host(US)]);
        let r = rules.for_addresses(&[PEER.into()], &[], &own);
        assert!(r.open_outbound());
        let ct = Conntrack::new(100, 100);
        // a TCP header cut short, from `src`
        let truncated = |src: Ipv6Addr| {
            let mut p = packet(6, &[0, 1]);
            p[8..24].copy_from_slice(&src.octets());
            p
        };
        let check = |p: &[u8]| check_outbound(p, PEER, &sides(), &r, &ct, 0);
        // the kernel's own: out it goes
        assert_eq!(check(&truncated(US)), Verdict::Allow);
        // from the network behind us, no rule can match what can't be read
        assert_eq!(check(&truncated("fd99::5".parse().unwrap())), Verdict::Drop);
        // nor without a source at all
        assert_eq!(check(&[0x60, 0, 0, 0]), Verdict::Drop);
        assert_eq!(check(&[0x45; 14]), Verdict::Drop);
        assert_eq!(check(&[]), Verdict::Drop);
    }

    #[test]
    fn replies_to_tracked_connections_pass() {
        let ct = Conntrack::new(100, 100);
        let rules = PeerRules::default();
        // we connect to the peer's port 80 from 40000
        ct.outgoing(at(PEER), &tcp(40000, 80), &rules, 0);
        assert!(ct.allows(at(PEER), &tcp(80, 40000)));
        // not from another peer, port or protocol
        assert!(!ct.allows(at("fd00::3".parse().unwrap()), &tcp(80, 40000)));
        assert!(!ct.allows(at(PEER), &tcp(81, 40000)));
        assert!(!ct.allows(
            at(PEER),
            &Flow::Ports {
                proto: NEXT_UDP,
                src: 80,
                dst: 40000,
                flags: 0
            }
        ));
        // ping: the reply with the same identifier passes, a request doesn't
        ct.outgoing(
            at(PEER),
            &Flow::IcmpEcho {
                request: true,
                id: 7,
            },
            &rules,
            0,
        );
        assert!(ct.allows(
            at(PEER),
            &Flow::IcmpEcho {
                request: false,
                id: 7
            }
        ));
        assert!(!ct.allows(
            at(PEER),
            &Flow::IcmpEcho {
                request: true,
                id: 7
            }
        ));
        assert_eq!(ct.len(), 2);
    }

    #[test]
    fn hits_name_the_rule_and_replies_count_for_it() {
        let ct = Conntrack::new(100, 100);
        let rules = outbound_rules();
        let counters = Arc::new(RuleCounters::new(&rules, 0));
        let db = rules.counted_for(
            &[PEER.into()],
            &["databases".into()],
            &PrefixSet::new(["::/0".parse().unwrap(), "0.0.0.0/0".parse().unwrap()]),
            &counters,
        );
        let hit = |slot, reply| Some(Hit { slot, reply });
        // inbound rule 1 (ICMP), which is tracked: the replies go out
        // through conntrack, and count for it
        let ping = Flow::IcmpEcho {
            request: true,
            id: 1,
        };
        let pong = Flow::IcmpEcho {
            request: false,
            id: 1,
        };
        assert_eq!(ct.inbound_hit(at(PEER), &ping, &db, 0), hit(1, false));
        assert_eq!(ct.outgoing_hit(at(PEER), &pong, &db, 0), hit(1, true));
        // our connection to the database (outbound rule 0), and its replies
        assert_eq!(
            ct.outgoing_hit(at(PEER), &tcp(40000, 5432), &db, 0),
            hit(0, false)
        );
        assert_eq!(
            ct.inbound_hit(at(PEER), &tcp(5432, 40000), &db, 0),
            hit(0, true)
        );
        // not allowed
        assert_eq!(ct.inbound_hit(at(PEER), &tcp(1, 2), &db, 0), None);
        // errors about our own packets need no rule
        let error = Flow::IcmpError {
            reverse: true,
            quoted: None,
        };
        assert_eq!(
            ct.inbound_hit(at(PEER), &error, &db, 0),
            hit(IMPLICIT, false)
        );

        // counted for the direction the connection was opened in
        counters.count(
            true,
            Hit {
                slot: 1,
                reply: false,
            },
            2,
            200,
        );
        counters.count(
            false,
            Hit {
                slot: 1,
                reply: true,
            },
            1,
            100,
        );
        counters.count(
            true,
            Hit {
                slot: 0,
                reply: true,
            },
            3,
            300,
        );
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let icmp = &counters.inbound[1];
        assert_eq!(
            (
                load(&icmp.packets),
                load(&icmp.bytes),
                load(&icmp.reply_packets),
                load(&icmp.reply_bytes)
            ),
            (2, 200, 1, 100)
        );
        assert_eq!(load(&counters.outbound[0].reply_bytes), 300);

        // after a reload, the database's replies count as from before it,
        // until the connection's next packet names its rule again
        let reloaded = Arc::new(RuleCounters::new(&rules, 1));
        let db = rules.counted_for(
            &[PEER.into()],
            &["databases".into()],
            &PrefixSet::new(["::/0".parse().unwrap(), "0.0.0.0/0".parse().unwrap()]),
            &reloaded,
        );
        assert_eq!(
            ct.inbound_hit(at(PEER), &tcp(5432, 40000), &db, 0),
            hit(EARLIER, true)
        );
        ct.outgoing_hit(at(PEER), &tcp(40000, 5432), &db, 0);
        assert_eq!(
            ct.inbound_hit(at(PEER), &tcp(5432, 40000), &db, 0),
            hit(0, true)
        );
        // replies to everything we opened while outbound was open count
        // there
        let open = Rules::default();
        let counters = Arc::new(RuleCounters::new(&open, 2));
        let open = open.counted_for(
            &[PEER.into()],
            &[],
            &PrefixSet::new(["::/0".parse().unwrap(), "0.0.0.0/0".parse().unwrap()]),
            &counters,
        );
        assert_eq!(
            ct.outgoing_hit(at(PEER), &tcp(40001, 80), &open, 0),
            hit(IMPLICIT, false)
        );
        assert_eq!(
            ct.inbound_hit(at(PEER), &tcp(80, 40001), &open, 0),
            hit(IMPLICIT, true)
        );
    }

    #[test]
    fn rule_hits_are_added_up_and_flushed() {
        let rules = outbound_rules();
        let a = Arc::new(RuleCounters::new(&rules, 0));
        let b = Arc::new(RuleCounters::new(&rules, 1));
        {
            let mut hits = RuleHits::default();
            for _ in 0..10 {
                hits.add(
                    &a,
                    true,
                    Hit {
                        slot: 0,
                        reply: false,
                    },
                    1,
                    100,
                );
            }
            hits.add(
                &b,
                true,
                Hit {
                    slot: 0,
                    reply: false,
                },
                1,
                50,
            );
            // more rules than it holds (8): the oldest goes first
            for slot in 0..7 {
                hits.add(
                    &a,
                    false,
                    Hit {
                        slot: IMPLICIT - 2 - slot,
                        reply: false,
                    },
                    1,
                    1,
                );
            }
            assert_eq!(a.inbound[0].packets.load(Ordering::Relaxed), 10);
            assert_eq!(b.inbound[0].packets.load(Ordering::Relaxed), 0);
        }
        assert_eq!(b.inbound[0].bytes.load(Ordering::Relaxed), 50);
        assert_eq!(a.inbound[0].bytes.load(Ordering::Relaxed), 1000);
    }

    #[test]
    fn rules_as_text() {
        let rules = outbound_rules();
        assert_eq!(rules.inbound[0].to_string(), "tcp port 22");
        assert_eq!(rules.inbound[1].to_string(), "icmp");
        assert_eq!(
            rules.outbound[0].to_string(),
            "tcp port 5432 groups databases"
        );
        let rule = Rule {
            protocol: Protocol::Any,
            port: None,
            peers: Peers::Cidrs(vec!["fd00::/64".parse().unwrap()]),
            local: Some(vec!["10.1.0.0/16".parse().unwrap()]),
        };
        assert_eq!(rule.to_string(), "any cidrs fd00::/64 local 10.1.0.0/16");
    }

    #[test]
    fn no_tracking_if_rules_allow_the_replies() {
        let ct = Conntrack::new(100, 100);
        let rules = rules().for_peer(PEER, &["admins".into()]);
        // our SSH server answering: replies (to port 22) pass the rules
        ct.outgoing(at(PEER), &tcp(22, 50000), &rules, 0);
        assert_eq!(ct.len(), 0);
        ct.outgoing(at(PEER), &tcp(50000, 443), &rules, 0);
        assert_eq!(ct.len(), 1);
    }

    fn tcp_with(src: u16, dst: u16, flags: u8) -> Flow {
        Flow::Ports {
            proto: NEXT_TCP,
            src,
            dst,
            flags,
        }
    }

    #[test]
    fn parses_tcp_flags() {
        let mut header = ports(1000, 22);
        header[13] = TCP_SYN | TCP_ACK;
        assert_eq!(
            Flow::parse(&packet(NEXT_TCP, &header)),
            Some(tcp_with(1000, 22, TCP_SYN | TCP_ACK))
        );
        // not for UDP, nor without them
        let udp = Flow::parse(&packet(NEXT_UDP, &header));
        assert!(matches!(udp, Some(Flow::Ports { flags: 0, .. })));
        assert_eq!(
            Flow::parse(&packet(NEXT_TCP, &header[..13])),
            Some(tcp(1000, 22))
        );
    }

    #[test]
    fn connections_expire() {
        let ct = Conntrack::new(100, 100);
        let rules = PeerRules::default();
        let udp = |src, dst| Flow::Ports {
            proto: NEXT_UDP,
            src,
            dst,
            flags: 0,
        };
        let s = TICKS_PER_SECOND;
        // a connection that's answered, one that isn't
        ct.outgoing(at(PEER), &tcp_with(40000, 80, TCP_SYN), &rules, 0);
        assert!(ct.allows(at(PEER), &tcp_with(80, 40000, TCP_SYN | TCP_ACK)));
        ct.outgoing(at(PEER), &tcp_with(40001, 80, TCP_SYN), &rules, 0);
        // a DNS question and its answer; and a UDP stream
        ct.outgoing(at(PEER), &udp(5000, 53), &rules, 0);
        assert!(ct.allows(at(PEER), &udp(53, 5000)));
        ct.outgoing(at(PEER), &udp(5001, 443), &rules, 0);
        assert!(ct.allows(at(PEER), &udp(443, 5001)));
        ct.outgoing(at(PEER), &udp(5001, 443), &rules, 0);
        assert_eq!(ct.len(), 4);
        // the answered DNS question goes after 30 seconds, the unanswered
        // SYN after 60, the UDP stream after 3 minutes, TCP after 10
        ct.expire(29 * s);
        assert_eq!(ct.len(), 4);
        ct.expire(30 * s);
        assert_eq!(ct.len(), 3);
        assert!(!ct.allows(at(PEER), &udp(53, 5000)));
        ct.expire(60 * s);
        assert_eq!(ct.len(), 2);
        assert!(!ct.allows(at(PEER), &tcp(80, 40001)));
        ct.expire(180 * s);
        assert_eq!(ct.len(), 1);
        // traffic keeps a connection alive
        ct.outgoing(at(PEER), &tcp_with(40000, 80, TCP_ACK), &rules, 500 * s);
        ct.expire(1099 * s);
        assert_eq!(ct.len(), 1);
        ct.expire(1100 * s);
        assert_eq!(ct.len(), 0);
        assert!(!ct.allows(at(PEER), &tcp(80, 40000)));
    }

    #[test]
    fn closed_tcp_connections_go_soon() {
        let ct = Conntrack::new(100, 100);
        let rules = PeerRules::default();
        let s = TICKS_PER_SECOND;
        let open = |port| {
            ct.outgoing(at(PEER), &tcp_with(port, 80, TCP_SYN), &rules, 0);
            assert!(ct.allows(at(PEER), &tcp_with(80, port, TCP_SYN | TCP_ACK)));
            ct.outgoing(at(PEER), &tcp_with(port, 80, TCP_ACK), &rules, 0);
        };
        // closed by both sides
        open(1);
        ct.outgoing(at(PEER), &tcp_with(1, 80, TCP_FIN | TCP_ACK), &rules, 0);
        assert!(ct.allows(at(PEER), &tcp_with(80, 1, TCP_FIN | TCP_ACK)));
        ct.outgoing(at(PEER), &tcp_with(1, 80, TCP_ACK), &rules, 0);
        // reset by the peer
        open(2);
        assert!(ct.allows(at(PEER), &tcp_with(80, 2, TCP_RST)));
        // by us
        open(3);
        ct.outgoing(at(PEER), &tcp_with(3, 80, TCP_RST | TCP_ACK), &rules, 0);
        // half closed
        open(4);
        ct.outgoing(at(PEER), &tcp_with(4, 80, TCP_FIN | TCP_ACK), &rules, 0);
        // open, and closed with the ports used again right away
        open(5);
        open(6);
        ct.outgoing(at(PEER), &tcp_with(6, 80, TCP_RST), &rules, 0);
        ct.outgoing(at(PEER), &tcp_with(6, 80, TCP_SYN), &rules, 0);
        assert_eq!(ct.len(), 6);
        ct.expire(9 * s);
        assert_eq!(ct.len(), 6);
        ct.expire(10 * s);
        assert_eq!(ct.len(), 3);
        assert!(!ct.allows(at(PEER), &tcp(80, 1)));
        // the new connection is unanswered
        ct.expire(60 * s);
        assert_eq!(ct.len(), 2);
        ct.expire(120 * s);
        assert_eq!(ct.len(), 1);
        assert!(ct.allows(at(PEER), &tcp(80, 5)));
        // a reset that belongs to nothing isn't tracked, but goes out
        assert!(ct.outgoing(at(PEER), &tcp_with(7, 80, TCP_RST), &rules, 0));
        assert_eq!(ct.len(), 1);
    }

    #[test]
    fn full_table_drops_new_connections() {
        let ct = Conntrack::new(2, 2);
        let rules = PeerRules::default();
        assert!(ct.outgoing(at(PEER), &tcp(1, 80), &rules, 0));
        assert!(ct.outgoing(at(PEER), &tcp(2, 80), &rules, 0));
        // its replies wouldn't pass: the opening packet doesn't either
        assert!(!ct.outgoing(at(PEER), &tcp(3, 80), &rules, 0));
        assert!(!ct.outgoing(at(PEER), &tcp(3, 80), &rules, 0));
        assert_eq!(ct.len(), 2);
        assert_eq!(ct.full.load(Ordering::Relaxed), 2);
        assert!(!ct.allows(at(PEER), &tcp(80, 3)));
        // existing connections are still refreshed
        assert!(ct.outgoing(at(PEER), &tcp(1, 80), &rules, 0));
        assert_eq!(ct.full.load(Ordering::Relaxed), 2);
        // reported once
        let dropped = Dropped {
            peer: PEER,
            packets: 2,
            opened: 0,
        };
        assert_eq!(ct.expire(0), vec![dropped]);
        assert_eq!(ct.expire(0), vec![]);
        // denied like the rules would: rejected if they say so
        let tcp_packet = packet(NEXT_TCP, &ports(4, 80));
        let reject = Rules {
            reject_outbound: true,
            ..Rules::default()
        }
        .for_peer(PEER, &[]);
        for (rules, verdict) in [(&rules, Verdict::Drop), (&reject, Verdict::Reject)] {
            assert_eq!(
                check_outbound(&tcp_packet, PEER, &sides(), rules, &ct, 0),
                verdict
            );
        }
    }

    #[test]
    fn one_peer_cant_fill_the_table() {
        let ct = Conntrack::new(100, 3);
        // the peer may connect to our SSH server, but our replies need
        // entries; we may connect to its database
        let web = outbound_rules().for_peer(PEER, &["web".into()]);
        let db = outbound_rules().for_peer(PEER, &["databases".into()]);
        let other: Ipv6Addr = "fd00::3".parse().unwrap();
        for port in 1..=3 {
            assert!(ct.inbound(at(PEER), &tcp(port, 22), &web, 0));
        }
        assert!(!ct.inbound(at(PEER), &tcp(4, 22), &web, 0));
        assert!(!ct.outgoing(at(PEER), &tcp(22, 4), &web, 0));
        // other peers aren't affected
        assert!(ct.inbound(at(other), &tcp(1, 22), &web, 0));
        assert!(ct.outgoing(at(other), &tcp(22, 1), &web, 0));
        // nor are our own connections to the peer
        for port in 40000..40010 {
            assert!(ct.outgoing(at(PEER), &tcp(port, 5432), &db, 0));
        }
        assert_eq!(ct.len(), 14);
        let dropped = Dropped {
            peer: PEER,
            packets: 1,
            opened: 3,
        };
        assert_eq!(ct.expire(0), vec![dropped]);
        // once some of the peer's connections expire, it gets new ones (one
        // is still in use here, so two)
        assert!(ct.outgoing(at(PEER), &tcp(22, 1), &web, 0));
        ct.inbound(at(PEER), &tcp(1, 22), &web, 100 * TICKS_PER_SECOND);
        ct.expire(100 * TICKS_PER_SECOND);
        for port in 10..=12 {
            ct.inbound(at(PEER), &tcp(port, 22), &web, 100 * TICKS_PER_SECOND);
        }
        assert!(ct.outgoing(at(PEER), &tcp(22, 11), &web, 0));
        assert!(!ct.outgoing(at(PEER), &tcp(22, 12), &web, 0));
    }

    fn outbound_rules() -> Rules {
        Rules {
            inbound: vec![
                Rule {
                    protocol: Protocol::Tcp,
                    port: Some(22.into()),
                    peers: Peers::All,
                    local: None,
                },
                Rule {
                    protocol: Protocol::Icmp,
                    port: None,
                    peers: Peers::All,
                    local: None,
                },
            ],
            outbound: vec![Rule {
                protocol: Protocol::Tcp,
                port: Some(5432.into()),
                peers: Peers::Groups(vec!["databases".into()]),
                local: None,
            }],
            ..Rules::default()
        }
    }

    #[test]
    fn without_outbound_rules_everything_goes_out() {
        let ct = Conntrack::new(100, 100);
        let rules = rules().for_peer(PEER, &[]);
        assert!(rules.open_outbound());
        assert!(ct.outgoing(at(PEER), &tcp(40000, 9999), &rules, 0));
        assert!(ct.outgoing(at(PEER), &Flow::Other { proto: 59 }, &rules, 0));
    }

    #[test]
    fn outbound_rules_deny_everything_else() {
        let ct = Conntrack::new(100, 100);
        let db = outbound_rules().for_peer(PEER, &["databases".into()]);
        let web = outbound_rules().for_peer(PEER, &["web".into()]);
        let other: Ipv6Addr = "fd00::3".parse().unwrap();
        assert!(ct.outgoing(at(PEER), &tcp(40000, 5432), &db, 0));
        assert!(!ct.outgoing(at(PEER), &tcp(40000, 80), &db, 0));
        assert!(!ct.outgoing(at(other), &tcp(40000, 5432), &web, 0));
        assert!(!ct.outgoing(at(PEER), &Flow::Other { proto: 59 }, &db, 0));
        // errors and later fragments still go out
        assert!(ct.outgoing(
            at(other),
            &Flow::IcmpError {
                reverse: true,
                quoted: None
            },
            &web,
            0
        ));
        assert!(!ct.outgoing(
            at(other),
            &Flow::IcmpError {
                reverse: false,
                quoted: None
            },
            &web,
            0
        ));
        assert!(ct.outgoing(at(other), &Flow::Fragment, &web, 0));
        // the database's replies come back in
        assert!(ct.inbound(at(PEER), &tcp(5432, 40000), &db, 0));
    }

    #[test]
    fn replies_to_the_peers_connections_go_out() {
        let ct = Conntrack::new(100, 100);
        let web = outbound_rules().for_peer(PEER, &["web".into()]);
        // the peer connects to our SSH server: our replies pass
        assert!(ct.inbound(at(PEER), &tcp(50000, 22), &web, 0));
        assert!(ct.outgoing(at(PEER), &tcp(22, 50000), &web, 0));
        // but not to another port of the peer
        assert!(!ct.outgoing(at(PEER), &tcp(22, 50001), &web, 0));
        // nor does the entry let the peer in elsewhere
        assert!(!ct.inbound(at(PEER), &tcp(50000, 23), &web, 0));
        // the peer pings us: our reply passes, our own ping doesn't
        let request = Flow::IcmpEcho {
            request: true,
            id: 9,
        };
        let reply = Flow::IcmpEcho {
            request: false,
            id: 9,
        };
        assert!(ct.inbound(at(PEER), &request, &web, 0));
        assert!(ct.outgoing(at(PEER), &reply, &web, 0));
        assert!(!ct.outgoing(at(PEER), &request, &web, 0));
        assert_eq!(ct.len(), 2);
        // entries of inbound connections are refreshed by inbound packets
        ct.inbound(at(PEER), &tcp(50000, 22), &web, 500 * TICKS_PER_SECOND);
        ct.expire(700 * TICKS_PER_SECOND);
        assert!(ct.outgoing(at(PEER), &tcp(22, 50000), &web, 0));
        assert!(!ct.outgoing(at(PEER), &reply, &web, 0));
    }

    #[test]
    fn no_tracking_if_the_rules_allow_the_replies() {
        let ct = Conntrack::new(100, 100);
        // no outbound rules: inbound connections need no entries
        let rules = rules().for_peer(PEER, &["admins".into()]);
        assert!(ct.inbound(at(PEER), &tcp(50000, 22), &rules, 0));
        assert_eq!(ct.len(), 0);
    }

    /// The segments of a superpacket share the first one's decision
    /// (`InboundRun`). Seen by letting conntrack forget the connection
    /// during the run: the rest of the run still passes, but flags that
    /// change a connection, other flows, rules and tunnels, and a new run are
    /// decided anew.
    #[test]
    fn a_run_of_one_flow_shares_its_decision() {
        let ct = Conntrack::new(100, 100);
        // nothing may come in but replies
        let rules = PeerRules::default();
        let segment = |src: u16, dst: u16, flags: u8| {
            let mut rest = ports(src, dst);
            rest[13] = flags;
            packet(NEXT_TCP, &rest)
        };
        let check = |packet: &[u8], rules: &PeerRules, run: &mut InboundRun| {
            inbound_hit_in_run(packet, (1, 1), PEER, &sides(), rules, &ct, 0, run)
        };
        let connect = || {
            assert_eq!(
                check_outbound(&segment(40000, 80, TCP_SYN), PEER, &sides(), &rules, &ct, 0),
                Verdict::Allow
            );
        };
        let forget = || assert_eq!(ct.expire(100_000), vec![]);
        let reply = Ok(Hit {
            slot: IMPLICIT,
            reply: true,
        });
        let ack = segment(80, 40000, TCP_ACK);

        connect();
        let mut run = InboundRun::default();
        assert_eq!(check(&ack, &rules, &mut run), reply);
        forget();
        assert_eq!(check(&ack, &rules, &mut run), reply);
        // a new run (work item) asks conntrack again
        assert_eq!(
            check(&ack, &rules, &mut InboundRun::default()),
            Err(Verdict::Drop)
        );
        // so do other ports, and other rules
        assert_eq!(
            check(&segment(81, 40000, TCP_ACK), &rules, &mut run),
            Err(Verdict::Drop)
        );
        connect();
        assert_eq!(check(&ack, &rules, &mut run), reply);
        forget();
        let same = PeerRules::default();
        assert_eq!(check(&ack, &same, &mut run), Err(Verdict::Drop));
        // and another tunnel, even with the same rules
        connect();
        assert_eq!(check(&ack, &rules, &mut run), reply);
        forget();
        assert_eq!(
            inbound_hit_in_run(&ack, (2, 1), PEER, &sides(), &rules, &ct, 0, &mut run),
            Err(Verdict::Drop)
        );

        // a FIN (or SYN, RST) is decided anew, and ends the run
        for flags in [TCP_FIN | TCP_ACK, TCP_SYN, TCP_RST] {
            connect();
            let mut run = InboundRun::default();
            assert_eq!(check(&ack, &rules, &mut run), reply);
            forget();
            assert_eq!(
                check(&segment(80, 40000, flags), &rules, &mut run),
                Err(Verdict::Drop)
            );
            assert_eq!(check(&ack, &rules, &mut run), Err(Verdict::Drop));
        }

        // what was dropped isn't remembered: the next packet is decided
        // anew (here: passes, as the connection is back)
        let mut run = InboundRun::default();
        assert_eq!(check(&ack, &rules, &mut run), Err(Verdict::Drop));
        connect();
        assert_eq!(check(&ack, &rules, &mut run), reply);
    }

    #[test]
    fn verdicts() {
        let ct = Conntrack::new(100, 100);
        let rules = |reject| {
            Rules {
                inbound: vec![Rule {
                    protocol: Protocol::Tcp,
                    port: Some(22.into()),
                    peers: Peers::All,
                    local: None,
                }],
                outbound: vec![Rule {
                    protocol: Protocol::Tcp,
                    port: Some(443.into()),
                    peers: Peers::All,
                    local: None,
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
                check_inbound(&tcp_packet(1000, 22), PEER, &sides(), &r, &ct, 0),
                Verdict::Allow
            );
            assert_eq!(
                check_inbound(&tcp_packet(1000, 23), PEER, &sides(), &r, &ct, 0),
                denied
            );
            assert_eq!(
                check_outbound(&tcp_packet(1000, 443), PEER, &sides(), &r, &ct, 0),
                Verdict::Allow
            );
            assert_eq!(
                check_outbound(&tcp_packet(1000, 80), PEER, &sides(), &r, &ct, 0),
                denied
            );
        }
        // never answered: errors, later fragments, unparseable packets
        let r = rules(true);
        let error = packet(58, &[1, 0, 0, 0, 0, 0, 0, 0]);
        let fragment = packet(44, &[6, 0, 0, 24, 0, 0, 0, 7, 1, 2]);
        let truncated = packet(6, &[0, 1]);
        // (errors and fragments pass inbound anyway; outbound, the rules
        // don't allow them here)
        assert_eq!(
            check_outbound(&truncated, PEER, &sides(), &r, &ct, 0),
            Verdict::Drop
        );
        assert_eq!(
            check_inbound(&truncated, PEER, &sides(), &r, &ct, 0),
            Verdict::Drop
        );
        // an error without a quoted packet is dropped, not answered
        assert_eq!(
            check_inbound(&error, PEER, &sides(), &r, &ct, 0),
            Verdict::Drop
        );
        let us: Ipv6Addr = "fd00::1".parse().unwrap();
        let valid = packet_too_big(PEER, us, us, PEER, 60);
        assert_eq!(
            check_inbound(&valid, PEER, &sides(), &r, &ct, 0),
            Verdict::Allow
        );
        assert_eq!(
            check_inbound(&fragment, PEER, &sides(), &r, &ct, 0),
            Verdict::Allow
        );
        let error = Flow::IcmpError {
            reverse: false,
            quoted: None,
        };
        assert_eq!(Verdict::denied(true, Some(&error)), Verdict::Drop);
        assert_eq!(Verdict::denied(true, Some(&Flow::Fragment)), Verdict::Drop);
    }
}
