//! The few netlink requests Weft needs to set up the TUN device (which
//! `tun_ioctl` creates):
//! - setting the MTU and bringing it up, like `ip link set <tun> mtu <mtu>
//!   up`, and changing the MTU on reload;
//! - adding its addresses, like `ip addr add`;
//! - adding a route to a network behind another node (see `routes`), like
//!   `ip route add <prefix> dev <tun>`, and removing it on reload, like
//!   `ip route del <prefix> dev <tun>`;
//! - a default route in a table of its own, and the rules that lead there
//!   (see `default_route`), like `ip rule add` and `ip rule del`.

use std::{io, net::IpAddr, os::fd::AsRawFd};

use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, recv, sendto, socket,
};

use crate::sys::{default_route::Family, tun::Route};

const NLMSG_HEADER_LEN: usize = 16;
const RTATTR_HEADER_LEN: usize = 4;

fn attr(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut a = Vec::with_capacity(RTATTR_HEADER_LEN + data.len());
    a.extend_from_slice(&((RTATTR_HEADER_LEN + data.len()) as u16).to_ne_bytes());
    a.extend_from_slice(&kind.to_ne_bytes());
    a.extend_from_slice(data);
    // attributes are padded to 4 bytes (ours all are already)
    a.resize(a.len().next_multiple_of(4), 0);
    a
}

/// A request that creates something, failing if it exists already: the
/// netlink header for `kind`, then `body`.
fn create_request(kind: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let flags = libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_EXCL | libc::NLM_F_CREATE;
    message(kind, flags, seq, body)
}

/// The netlink header for `kind` with `flags`, then `body`.
fn message(kind: u16, flags: i32, seq: u32, body: &[u8]) -> Vec<u8> {
    let len = NLMSG_HEADER_LEN + body.len();
    let mut m = Vec::with_capacity(len);
    m.extend_from_slice(&(len as u32).to_ne_bytes());
    m.extend_from_slice(&kind.to_ne_bytes());
    m.extend_from_slice(&(flags as u16).to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes()); // to the kernel
    m.extend_from_slice(body);
    m
}

/// The request for `RTM_NEWADDR`: add `addr`/`prefix_len` to the interface
/// `if_index`.
fn new_address_request(if_index: u32, addr: IpAddr, prefix_len: u8, seq: u32) -> Vec<u8> {
    let (family, octets) = match addr {
        IpAddr::V4(a) => (libc::AF_INET, a.octets().to_vec()),
        IpAddr::V6(a) => (libc::AF_INET6, a.octets().to_vec()),
    };
    // ifaddrmsg: family, prefix length, flags, scope (universe), index
    let mut body = vec![family as u8, prefix_len, 0, libc::RT_SCOPE_UNIVERSE];
    body.extend_from_slice(&if_index.to_ne_bytes());
    // on a point-to-point link, IFA_ADDRESS would be the peer's address;
    // TUN isn't one here, so both are ours, as `ip addr add` sends them
    body.extend(attr(libc::IFA_LOCAL, &octets));
    body.extend(attr(libc::IFA_ADDRESS, &octets));
    create_request(libc::RTM_NEWADDR, seq, &body)
}

/// The metric of routes that yield to others (see `Route::yields`): higher
/// than IPv6's default (1024) and those of DHCP clients.
const YIELDING_METRIC: u32 = 4096;

/// The request for `RTM_NEWROUTE`: `route` through the interface
/// `if_index`, in the main table.
fn new_route_request(if_index: u32, route: Route, seq: u32) -> Vec<u8> {
    create_request(libc::RTM_NEWROUTE, seq, &route_body(if_index, route))
}

/// The request for `RTM_DELROUTE`: remove the route `new_route_request`
/// adds.
fn delete_route_request(if_index: u32, route: Route, seq: u32) -> Vec<u8> {
    message(
        libc::RTM_DELROUTE,
        libc::NLM_F_REQUEST | libc::NLM_F_ACK,
        seq,
        &route_body(if_index, route),
    )
}

/// `route` through the interface `if_index`: an `rtmsg` and
/// its attributes.
fn route_body(if_index: u32, route: Route) -> Vec<u8> {
    let prefix = route.prefix;
    let (family, dst) = match prefix.addr() {
        IpAddr::V4(a) => (libc::AF_INET, a.octets().to_vec()),
        IpAddr::V6(a) => (libc::AF_INET6, a.octets().to_vec()),
    };
    // rtmsg: family, destination and source prefix lengths, TOS, table,
    // protocol (as `ip route add`), scope (the link: no gateway), type,
    // flags
    let mut body = vec![
        family as u8,
        prefix.len(),
        0,
        0,
        libc::RT_TABLE_MAIN,
        libc::RTPROT_BOOT,
        libc::RT_SCOPE_LINK,
        libc::RTN_UNICAST,
    ];
    body.extend_from_slice(&0u32.to_ne_bytes());
    body.extend(attr(libc::RTA_DST, &dst));
    body.extend(attr(libc::RTA_OIF, &if_index.to_ne_bytes()));
    if route.yields {
        body.extend(attr(libc::RTA_PRIORITY, &YIELDING_METRIC.to_ne_bytes()));
    }
    body
}

/// `default dev <if_index>` in `table`: an `rtmsg` and its attributes.
fn default_body(if_index: u32, family: Family, table: u32) -> Vec<u8> {
    let mut body = vec![
        address_family(family),
        0,
        0,
        0,
        // which one says RTA_TABLE
        libc::RT_TABLE_UNSPEC,
        libc::RTPROT_BOOT,
        libc::RT_SCOPE_LINK,
        libc::RTN_UNICAST,
    ];
    body.extend_from_slice(&0u32.to_ne_bytes());
    body.extend(attr(libc::RTA_OIF, &if_index.to_ne_bytes()));
    body.extend(attr(libc::RTA_TABLE, &table.to_ne_bytes()));
    body
}

fn address_family(family: Family) -> u8 {
    match family {
        Family::V4 => libc::AF_INET as u8,
        Family::V6 => libc::AF_INET6 as u8,
    }
}

/// A policy rule: `lookup <table>`.
#[derive(Clone, Copy, Debug)]
pub struct Rule {
    pub family: Family,
    pub priority: u32,
    pub table: u32,
    /// Leave the table's default route out (`suppress_prefixlength 0`).
    pub suppress_default: bool,
    /// Only for packets without this mark (`not fwmark`).
    pub unless_mark: Option<u32>,
}

/// `linux/fib_rules.h`, which `libc` has only in part.
mod fib {
    pub const FR_ACT_TO_TBL: u8 = 1;
    pub const RULE_INVERT: u32 = 2;
    pub const FRA_PRIORITY: u16 = 6;
    pub const FRA_FWMARK: u16 = 10;
    pub const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
    pub const FRA_TABLE: u16 = 15;
    pub const FRA_FWMASK: u16 = 16;
}

/// `rule`: a `fib_rule_hdr` and its attributes.
fn rule_body(rule: Rule) -> Vec<u8> {
    // family, destination and source prefix lengths, TOS, table (which one
    // says FRA_TABLE), two reserved bytes, action, flags
    let mut body = vec![
        address_family(rule.family),
        0,
        0,
        0,
        libc::RT_TABLE_UNSPEC,
        0,
        0,
        fib::FR_ACT_TO_TBL,
    ];
    let flags = match rule.unless_mark {
        Some(_) => fib::RULE_INVERT,
        None => 0,
    };
    body.extend_from_slice(&flags.to_ne_bytes());
    body.extend(attr(fib::FRA_PRIORITY, &rule.priority.to_ne_bytes()));
    body.extend(attr(fib::FRA_TABLE, &rule.table.to_ne_bytes()));
    if rule.suppress_default {
        body.extend(attr(fib::FRA_SUPPRESS_PREFIXLEN, &0u32.to_ne_bytes()));
    }
    if let Some(mark) = rule.unless_mark {
        body.extend(attr(fib::FRA_FWMARK, &mark.to_ne_bytes()));
        body.extend(attr(fib::FRA_FWMASK, &u32::MAX.to_ne_bytes()));
    }
    body
}

/// The result in the kernel's answer to request `seq`: its acknowledgement
/// (an error message with code 0) or error.
fn parse_ack(answer: &[u8], seq: u32) -> io::Result<()> {
    let malformed = || io::Error::new(io::ErrorKind::InvalidData, "unexpected netlink answer");
    let header = answer.get(..NLMSG_HEADER_LEN + 4).ok_or_else(malformed)?;
    let kind = u16::from_ne_bytes([header[4], header[5]]);
    let answered = u32::from_ne_bytes(header[8..12].try_into().unwrap());
    if kind != libc::NLMSG_ERROR as u16 || answered != seq {
        return Err(malformed());
    }
    match i32::from_ne_bytes(header[16..20].try_into().unwrap()) {
        0 => Ok(()),
        code => Err(io::Error::from_raw_os_error(-code)),
    }
}

/// The request for `RTM_SETLINK`: set the MTU of the interface `if_index`,
/// and bring it up if `up` (otherwise its flags stay).
fn set_link_request(if_index: u32, mtu: u16, up: bool, seq: u32) -> Vec<u8> {
    // ifinfomsg: family, padding, type, index, flags, change (which flags
    // to set to those in flags)
    let change = if up { libc::IFF_UP as u32 } else { 0 };
    let mut body = vec![libc::AF_UNSPEC as u8, 0, 0, 0];
    body.extend_from_slice(&if_index.to_ne_bytes());
    body.extend_from_slice(&change.to_ne_bytes());
    body.extend_from_slice(&change.to_ne_bytes());
    body.extend(attr(libc::IFLA_MTU, &u32::from(mtu).to_ne_bytes()));
    message(
        libc::RTM_SETLINK,
        libc::NLM_F_REQUEST | libc::NLM_F_ACK,
        seq,
        &body,
    )
}

/// Send one request to the kernel and wait for its answer.
fn request(message: &[u8], seq: u32) -> io::Result<()> {
    let fd = socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkRoute,
    )?;
    sendto(
        fd.as_raw_fd(),
        message,
        &NetlinkAddr::new(0, 0),
        MsgFlags::empty(),
    )?;
    let mut answer = [0u8; 1024];
    let n = recv(fd.as_raw_fd(), &mut answer, MsgFlags::empty())?;
    parse_ack(&answer[..n], seq)
}

/// Add an address to the interface with index `if_index`.
pub fn add_address(if_index: u32, addr: IpAddr, prefix_len: u8) -> io::Result<()> {
    request(&new_address_request(if_index, addr, prefix_len, 1), 1)
}

/// Set `route` to the interface with index `if_index`.
pub fn add_route(if_index: u32, route: Route) -> io::Result<()> {
    request(&new_route_request(if_index, route, 1), 1)
}

/// Remove `route` through the interface with index `if_index`.
pub fn delete_route(if_index: u32, route: Route) -> io::Result<()> {
    request(&delete_route_request(if_index, route, 1), 1)
}

/// Add a default route through the interface with index `if_index` in
/// `table`; `AlreadyExists` if it has one, of any interface.
pub fn add_default(if_index: u32, family: Family, table: u32) -> io::Result<()> {
    let body = default_body(if_index, family, table);
    request(&create_request(libc::RTM_NEWROUTE, 1, &body), 1)
}

pub fn delete_default(if_index: u32, family: Family, table: u32) -> io::Result<()> {
    let body = default_body(if_index, family, table);
    let flags = libc::NLM_F_REQUEST | libc::NLM_F_ACK;
    request(&message(libc::RTM_DELROUTE, flags, 1, &body), 1)
}

/// Add a policy rule; `AlreadyExists` if the same is there.
pub fn add_rule(rule: Rule) -> io::Result<()> {
    request(&create_request(libc::RTM_NEWRULE, 1, &rule_body(rule)), 1)
}

pub fn delete_rule(rule: Rule) -> io::Result<()> {
    let flags = libc::NLM_F_REQUEST | libc::NLM_F_ACK;
    let body = rule_body(rule);
    request(&message(libc::RTM_DELRULE, flags, 1, &body), 1)
}

/// What `reverse_path_filters` calls the setting for all interfaces.
pub const ALL_INTERFACES: i32 = -1;

/// `linux/netconf.h`, which `libc` doesn't have.
mod netconf {
    pub const RTM_NEWNETCONF: u16 = 80;
    pub const RTM_GETNETCONF: u16 = 82;
    pub const NETCONFA_IFINDEX: u16 = 1;
    pub const NETCONFA_RP_FILTER: u16 = 3;
}

/// The IPv4 reverse path filtering (`rp_filter`) of every interface, by its
/// index, and `ALL_INTERFACES`, like `ip netconf`.
pub fn reverse_path_filters() -> io::Result<Vec<(i32, u32)>> {
    let fd = socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkRoute,
    )?;
    let flags = libc::NLM_F_REQUEST | libc::NLM_F_DUMP;
    // netconfmsg: the family, padded
    let body = [libc::AF_INET as u8, 0, 0, 0];
    let request = message(netconf::RTM_GETNETCONF, flags, 1, &body);
    let to = NetlinkAddr::new(0, 0);
    sendto(fd.as_raw_fd(), &request, &to, MsgFlags::empty())?;
    let mut filters = Vec::new();
    // the size the kernel's dumps fit in
    let mut answer = vec![0u8; 32 << 10];
    loop {
        let n = recv(fd.as_raw_fd(), &mut answer, MsgFlags::empty())?;
        if parse_filters(&answer[..n], &mut filters)? {
            return Ok(filters);
        }
    }
}

/// Add what one part of the answer says to `filters`; whether it's the last.
fn parse_filters(mut answer: &[u8], filters: &mut Vec<(i32, u32)>) -> io::Result<bool> {
    let malformed = || io::Error::new(io::ErrorKind::InvalidData, "unexpected netlink answer");
    let int = |bytes: &[u8]| Some(i32::from_ne_bytes(bytes.get(..4)?.try_into().ok()?));
    while !answer.is_empty() {
        let len = int(answer).ok_or_else(malformed)? as usize;
        let one = answer.get(NLMSG_HEADER_LEN..len).ok_or_else(malformed)?;
        let kind = u16::from_ne_bytes([answer[4], answer[5]]);
        answer = &answer[len.next_multiple_of(4).min(answer.len())..];
        if kind == libc::NLMSG_DONE as u16 {
            return Ok(true);
        }
        if kind == libc::NLMSG_ERROR as u16 {
            let code = int(one).ok_or_else(malformed)?;
            return Err(io::Error::from_raw_os_error(-code));
        }
        if kind != netconf::RTM_NEWNETCONF {
            continue;
        }
        let mut attrs = one.get(4..).ok_or_else(malformed)?;
        let (mut index, mut filter) = (None, None);
        while let Some(&[a, b, c, d]) = attrs.get(..4) {
            let len = usize::from(u16::from_ne_bytes([a, b]));
            let value = attrs.get(4..len).ok_or_else(malformed)?;
            match u16::from_ne_bytes([c, d]) {
                netconf::NETCONFA_IFINDEX => index = int(value),
                netconf::NETCONFA_RP_FILTER => filter = int(value),
                _ => {}
            }
            attrs = &attrs[len.next_multiple_of(4).min(attrs.len())..];
        }
        if let Some((index, filter)) = index.zip(filter) {
            filters.push((index, filter as u32));
        }
    }
    Ok(false)
}

/// Set the MTU of the interface with index `if_index`.
pub fn set_mtu(if_index: u32, mtu: u16) -> io::Result<()> {
    request(&set_link_request(if_index, mtu, false, 1), 1)
}

/// Set the MTU of the interface with index `if_index`, and bring it up.
pub fn set_mtu_and_up(if_index: u32, mtu: u16) -> io::Result<()> {
    request(&set_link_request(if_index, mtu, true, 1), 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_filters() {
        let conf = |index: i32, filter: i32| {
            let mut body = vec![libc::AF_INET as u8, 0, 0, 0];
            body.extend(attr(netconf::NETCONFA_IFINDEX, &index.to_ne_bytes()));
            // forwarding
            body.extend(attr(2, &1i32.to_ne_bytes()));
            body.extend(attr(netconf::NETCONFA_RP_FILTER, &filter.to_ne_bytes()));
            message(netconf::RTM_NEWNETCONF, 0, 1, &body)
        };
        let mut filters = Vec::new();
        let first = [conf(1, 0), conf(2, 2)].concat();
        assert!(!parse_filters(&first, &mut filters).unwrap());
        let done = message(libc::NLMSG_DONE as u16, 0, 1, &[0; 4]);
        let last = [conf(ALL_INTERFACES, 1), done].concat();
        assert!(parse_filters(&last, &mut filters).unwrap());
        assert_eq!(filters, [(1, 0), (2, 2), (ALL_INTERFACES, 1)]);
        assert!(parse_filters(&first[..first.len() - 1], &mut filters).is_err());
        let refused = message(libc::NLMSG_ERROR as u16, 0, 1, &(-1i32).to_ne_bytes());
        let e = parse_filters(&refused, &mut filters).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(1));
        // the kernel's own
        let own = reverse_path_filters().unwrap();
        assert!(own.iter().any(|f| f.0 == ALL_INTERFACES), "{own:?}");
    }

    #[test]
    fn link_request_layout() {
        let m = set_link_request(7, 1400, false, 2);
        // header, ifinfomsg, IFLA_MTU (4 + 4)
        assert_eq!(m.len(), 16 + 16 + 8);
        assert_eq!(u16::from_ne_bytes([m[4], m[5]]), libc::RTM_SETLINK);
        // no NLM_F_CREATE or NLM_F_EXCL: the interface exists
        let flags = u16::from_ne_bytes([m[6], m[7]]) as i32;
        assert_eq!(flags, libc::NLM_F_REQUEST | libc::NLM_F_ACK);
        assert_eq!(u32::from_ne_bytes(m[20..24].try_into().unwrap()), 7);
        assert_eq!(u16::from_ne_bytes([m[34], m[35]]), libc::IFLA_MTU);
        assert_eq!(u32::from_ne_bytes(m[36..40].try_into().unwrap()), 1400);
        // flags and change: none, or IFF_UP
        assert_eq!(&m[24..32], &[0; 8]);
        let up = set_link_request(7, 1400, true, 2);
        let iff_up = (libc::IFF_UP as u32).to_ne_bytes();
        assert_eq!(&up[24..32], &[iff_up, iff_up].concat()[..]);
        assert_eq!(up[..24], m[..24]);
        assert_eq!(up[32..], m[32..]);
    }

    #[test]
    fn address_request_layout() {
        let m = new_address_request(7, "10.42.0.2".parse().unwrap(), 24, 5);
        assert_eq!(m.len(), 40);
        assert_eq!(u32::from_ne_bytes(m[0..4].try_into().unwrap()), 40);
        assert_eq!(u16::from_ne_bytes([m[4], m[5]]), libc::RTM_NEWADDR);
        assert_eq!(u32::from_ne_bytes(m[8..12].try_into().unwrap()), 5);
        assert_eq!(&m[16..20], &[libc::AF_INET as u8, 24, 0, 0]);
        assert_eq!(u32::from_ne_bytes(m[20..24].try_into().unwrap()), 7);
        // IFA_LOCAL and IFA_ADDRESS, both our address
        for (at, kind) in [(24, libc::IFA_LOCAL), (32, libc::IFA_ADDRESS)] {
            assert_eq!(u16::from_ne_bytes([m[at], m[at + 1]]), 8);
            assert_eq!(u16::from_ne_bytes([m[at + 2], m[at + 3]]), kind);
            assert_eq!(&m[at + 4..at + 8], &[10, 42, 0, 2]);
        }
        // IPv6: 16-byte addresses
        let m = new_address_request(7, "fd00::2".parse().unwrap(), 64, 5);
        assert_eq!(m.len(), 16 + 8 + 2 * 20);
        assert_eq!(&m[16..18], &[libc::AF_INET6 as u8, 64]);
        for (at, kind) in [(24, libc::IFA_LOCAL), (44, libc::IFA_ADDRESS)] {
            assert_eq!(u16::from_ne_bytes([m[at], m[at + 1]]), 20);
            assert_eq!(u16::from_ne_bytes([m[at + 2], m[at + 3]]), kind);
            assert_eq!(m[at + 4], 0xfd);
            assert_eq!(m[at + 19], 2);
        }
    }

    #[test]
    fn route_request_layout() {
        let mut route = Route {
            prefix: "192.168.100.0/24".parse().unwrap(),
            yields: false,
        };
        let m = new_route_request(7, route, 3);
        // header, rtmsg, RTA_DST (4 + 4), RTA_OIF (4 + 4)
        assert_eq!(m.len(), 16 + 12 + 8 + 8);
        assert_eq!(u16::from_ne_bytes([m[4], m[5]]), libc::RTM_NEWROUTE);
        assert_eq!(
            &m[16..24],
            &[
                libc::AF_INET as u8,
                24,
                0,
                0,
                libc::RT_TABLE_MAIN,
                libc::RTPROT_BOOT,
                libc::RT_SCOPE_LINK,
                libc::RTN_UNICAST
            ]
        );
        assert_eq!(u16::from_ne_bytes([m[30], m[31]]), libc::RTA_DST);
        assert_eq!(&m[32..36], &[192, 168, 100, 0]);
        assert_eq!(u16::from_ne_bytes([m[38], m[39]]), libc::RTA_OIF);
        assert_eq!(u32::from_ne_bytes(m[40..44].try_into().unwrap()), 7);
        // one that yields: also RTA_PRIORITY (4 + 4)
        route.yields = true;
        let y = new_route_request(7, route, 3);
        assert_eq!(y[16..m.len()], m[16..]);
        assert_eq!(y.len(), m.len() + 8);
        assert_eq!(u16::from_ne_bytes([y[46], y[47]]), libc::RTA_PRIORITY);
        assert_eq!(u32::from_ne_bytes(y[48..52].try_into().unwrap()), 4096);
        // IPv6: a 16-byte destination
        let route = Route {
            prefix: "2001:db8::/32".parse().unwrap(),
            yields: false,
        };
        let m = new_route_request(7, route, 3);
        assert_eq!(m.len(), 16 + 12 + 20 + 8);
        assert_eq!((m[16], m[17]), (libc::AF_INET6 as u8, 32));
    }

    #[test]
    fn delete_route_request_layout() {
        let route = Route {
            prefix: "192.168.100.0/24".parse().unwrap(),
            yields: true,
        };
        let add = new_route_request(7, route, 3);
        let delete = delete_route_request(7, route, 3);
        assert_eq!(
            u16::from_ne_bytes([delete[4], delete[5]]),
            libc::RTM_DELROUTE
        );
        let flags = u16::from_ne_bytes([delete[6], delete[7]]) as i32;
        assert_eq!(flags, libc::NLM_F_REQUEST | libc::NLM_F_ACK);
        // the same route
        assert_eq!(delete[16..], add[16..]);
    }

    #[test]
    fn acks_and_errors() {
        let answer = |seq: u32, code: i32| {
            let mut a = vec![0u8; 36];
            a[0..4].copy_from_slice(&36u32.to_ne_bytes());
            a[4..6].copy_from_slice(&(libc::NLMSG_ERROR as u16).to_ne_bytes());
            a[8..12].copy_from_slice(&seq.to_ne_bytes());
            a[16..20].copy_from_slice(&code.to_ne_bytes());
            a
        };
        assert!(parse_ack(&answer(1, 0), 1).is_ok());
        let exists = parse_ack(&answer(1, -libc::EEXIST), 1).unwrap_err();
        assert_eq!(exists.raw_os_error(), Some(libc::EEXIST));
        assert!(parse_ack(&answer(2, 0), 1).is_err());
        assert!(parse_ack(&[0; 10], 1).is_err());
    }
}
