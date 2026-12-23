//! Relaying (see `docs/wire-format.md`, "Relays").
//!
//! A relayed datagram travels inside the data packets of two tunnels: from
//! A to the relay R with the payload `0x20 | B | length | datagram`
//! ("forward to B"), and from R to B with `0x21 | A | length | datagram`
//! ("from A"), padded like any payload. The inner datagram is A's and B's
//! own handshake or data packet; R can't read the data packets. If the
//! datagram from A arrived marked CE, R delivers it as `0x23` instead, so
//! that the mark reaches B without showing in the outer header.

use std::{
    net::Ipv6Addr,
    sync::atomic::{AtomicU32, AtomicUsize, Ordering},
};

use arc_swap::ArcSwap;

use crate::dataplane::{
    aead::TAG_LEN,
    endpoint::{Direct, Endpoint},
    firewall::TICKS_PER_SECOND,
    pipeline::Output,
    table::TunnelTable,
    tunnel::{DataTunnel, HEADER_LEN, is_zero, padded_len},
    tx::{MAX_GSO_BYTES, SEND_HEADER_LEN, disable_gso, write_send_header},
};

/// Payload type: forward the datagram to the overlay address that follows.
pub const FORWARD: u8 = 0x20;
/// Payload type: a datagram from the overlay address that follows.
pub const DELIVER: u8 = 0x21;
/// Payload type: like `DELIVER`, and the datagram arrived at the relay
/// marked CE (congestion experienced).
pub const DELIVER_CE: u8 = 0x23;
/// The type byte, the overlay address and the inner datagram's length.
pub const RELAY_HEADER_LEN: usize = 1 + 16 + 2;
/// Where the length is in the relay header.
const LENGTH_AT: usize = 1 + 16;
/// Where the inner datagram starts in the outer one.
pub const PREFIX: usize = HEADER_LEN + RELAY_HEADER_LEN;
/// How much larger a relayed datagram is, without the outer padding.
pub const OVERHEAD: usize = PREFIX + TAG_LEN;

/// The overlay address and the inner datagram of a relay payload (after
/// the type byte has been checked), or `None` if it's malformed: too short,
/// or with padding that isn't all zeros.
pub fn parse_payload(payload: &mut [u8]) -> Option<(Ipv6Addr, &mut [u8])> {
    let header = payload.get(..RELAY_HEADER_LEN)?;
    let peer = Ipv6Addr::from_octets(header[1..LENGTH_AT].try_into().unwrap());
    let len = usize::from(u16::from_le_bytes([
        header[LENGTH_AT],
        header[LENGTH_AT + 1],
    ]));
    let (inner, padding) = payload[RELAY_HEADER_LEN..].split_at_mut_checked(len)?;
    is_zero(padding).then_some((peer, inner))
}

/// The length of the datagram that carries an inner datagram of
/// `inner_len` bytes through a relay: with the relay header and the outer
/// padding, up to `relay_cap`. That's the relay tunnel's `payload_cap`, read
/// once for everything about a packet: it can change at any time (the tunnel
/// roams, or path MTU discovery finds something), and lengths from before and
/// after don't fit together.
fn wrapped_len(relay_cap: usize, inner_len: usize) -> usize {
    HEADER_LEN + padded_len(RELAY_HEADER_LEN + inner_len, relay_cap) + TAG_LEN
}

/// Relay connections expire after this long without a datagram.
const CONNECTION_TIMEOUT_SECS: u32 = 180;
/// At most this many relay connections at once.
const MAX_CONNECTIONS: usize = 65_536;

/// Relay state shared with the workers.
pub struct RelayState {
    /// On a relay: the nodes that registered with us (written by the
    /// control thread). Anyone may send to them through us.
    pub targets: papaya::HashSet<Ipv6Addr>,
    /// On a relay: connections (opener, registered target). Only they let
    /// datagrams through the other way, from the target to the opener.
    connections: papaya::HashMap<(Ipv6Addr, Ipv6Addr), Connection>,
    connection_count: AtomicUsize,
    /// Relays through which we accept datagrams from anyone: our own (we
    /// registered with them). Written by the control thread.
    pub ours: ArcSwap<Vec<Ipv6Addr>>,
    /// (relay, peer) pairs we use ourselves, in handshakes and tunnels:
    /// datagrams from that peer through that relay are accepted, too.
    /// Anyone else could otherwise hand us datagrams "through itself" we
    /// never asked for (e.g. copies of a direct tunnel's datagrams, which
    /// roaming would follow). Written by the control thread.
    pub paths: ArcSwap<Vec<(Ipv6Addr, Ipv6Addr)>>,
}

/// A relay connection, with times in seconds since the data plane's epoch.
struct Connection {
    /// When it was last used.
    seen: AtomicU32,
    /// When we last told one of the two that a datagram was too big for our
    /// tunnel to the other (`NEVER` if not yet).
    too_big: AtomicU32,
}

const NEVER: u32 = u32::MAX;

impl Connection {
    fn new(now: u32) -> Connection {
        Connection {
            seen: AtomicU32::new(now),
            too_big: AtomicU32::new(NEVER),
        }
    }
}

impl Default for RelayState {
    fn default() -> RelayState {
        RelayState {
            targets: papaya::HashSet::new(),
            connections: papaya::HashMap::new(),
            connection_count: AtomicUsize::new(0),
            ours: ArcSwap::default(),
            paths: ArcSwap::default(),
        }
    }
}

impl RelayState {
    /// As a relay: whether to forward a datagram from `from` to `to`. To a
    /// registered node, always (which opens or refreshes the connection);
    /// from one, only back to whoever opened a connection to it.
    pub fn may_forward(&self, from: Ipv6Addr, to: Ipv6Addr, tick: u64) -> bool {
        let now = (tick / TICKS_PER_SECOND) as u32;
        let connections = self.connections.pin();
        let touch = |connection: &Connection| {
            // only write when the second changes, see conntrack
            if connection.seen.load(Ordering::Relaxed) != now {
                connection.seen.store(now, Ordering::Relaxed);
            }
        };
        if self.targets.pin().contains(&to) {
            match connections.get(&(from, to)) {
                Some(connection) => touch(connection),
                None => {
                    if self.connection_count.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                        return false;
                    }
                    if connections
                        .try_insert((from, to), Connection::new(now))
                        .is_ok()
                    {
                        self.connection_count.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            return true;
        }
        match connections.get(&(to, from)) {
            Some(connection) => {
                touch(connection);
                true
            }
            None => false,
        }
    }

    /// As a relay: whether to tell `from` with a RelayTooBig that its
    /// datagram to `to` was too big for our tunnel to `to`: at most once a
    /// second for each connection, whichever way (see "Path MTU" in
    /// docs/wire-format.md). Only for open connections.
    pub fn may_report_too_big(&self, from: Ipv6Addr, to: Ipv6Addr, tick: u64) -> bool {
        let now = (tick / TICKS_PER_SECOND) as u32;
        let connections = self.connections.pin();
        let Some(connection) = connections
            .get(&(from, to))
            .or_else(|| connections.get(&(to, from)))
        else {
            return false;
        };
        let last = connection.too_big.load(Ordering::Relaxed);
        last != now
            && connection
                .too_big
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
    }

    /// As a relay: every open connection (opener, target), with the second
    /// (of the data plane's clock) it was last used, for `weft status`.
    pub fn connections(&self) -> Vec<(Ipv6Addr, Ipv6Addr, u32)> {
        self.connections
            .pin()
            .iter()
            .map(|(&(opener, target), c)| (opener, target, c.seen.load(Ordering::Relaxed)))
            .collect()
    }

    /// As a relay: the nodes with an open connection to or from `node`,
    /// i.e. those that send to it through us.
    pub fn partners(&self, node: Ipv6Addr) -> Vec<Ipv6Addr> {
        self.connections
            .pin()
            .keys()
            .filter_map(|&(opener, target)| {
                if target == node {
                    Some(opener)
                } else if opener == node {
                    Some(target)
                } else {
                    None
                }
            })
            .collect()
    }

    /// As a relay: forget connections that weren't used for a while.
    pub fn expire(&self, tick: u64) {
        let now = (tick / TICKS_PER_SECOND) as u32;
        let mut removed = 0;
        self.connections.pin().retain(|_, connection| {
            let seen = connection.seen.load(Ordering::Relaxed);
            let keep = now.saturating_sub(seen) < CONNECTION_TIMEOUT_SECS;
            if !keep {
                removed += 1;
            }
            keep
        });
        self.connection_count.fetch_sub(removed, Ordering::Relaxed);
    }

    /// As a node: whether to accept a datagram `relay` delivers from `peer`.
    pub fn accepts(&self, relay: Ipv6Addr, peer: Ipv6Addr) -> bool {
        self.ours.load().contains(&relay) || self.paths.load().contains(&(relay, peer))
    }
}

/// Where a tunnel's datagrams go next.
pub enum Hop<'a> {
    Direct(Direct),
    /// Wrapped into the tunnel to a relay, at `dst`, for `peer`.
    Relay {
        relay: &'a DataTunnel,
        /// The relay tunnel's `payload_cap`, when the hop was resolved (see
        /// `wrapped_len`).
        relay_cap: usize,
        dst: Direct,
        peer: Ipv6Addr,
    },
}

impl Hop<'_> {
    /// Where the datagrams are sent.
    pub fn dst(&self) -> Direct {
        match self {
            Hop::Direct(dst) | Hop::Relay { dst, .. } => *dst,
        }
    }

    /// The largest payload `tunnel`'s packets may carry on this hop,
    /// padding included (see `DataTunnel::payload_cap`). Through a relay,
    /// the datagrams must also fit into the tunnel to the relay, with the
    /// relaying overhead.
    pub fn payload_cap(&self, tunnel: &DataTunnel) -> usize {
        match self {
            Hop::Direct(_) => tunnel.payload_cap(),
            Hop::Relay { relay_cap, .. } => {
                tunnel.payload_cap().min(relay_cap.saturating_sub(OVERHEAD))
            }
        }
    }

    /// The length of the datagram that carries an inner datagram of
    /// `inner_len` bytes.
    pub fn datagram_len(&self, inner_len: usize) -> usize {
        match self {
            Hop::Direct(_) => inner_len,
            Hop::Relay { relay_cap, .. } => wrapped_len(*relay_cap, inner_len),
        }
    }

    /// Where the inner datagram starts within the sent one.
    pub fn prefix(&self) -> usize {
        match self {
            Hop::Direct(_) => 0,
            Hop::Relay { .. } => PREFIX,
        }
    }
}

/// Resolve `endpoint` to a hop and call `f` with it. Returns `None` if a
/// relay is needed but there's no tunnel to it, or the relay is itself only
/// reachable through a relay (no chains).
pub fn with_hop<R>(table: &TunnelTable, endpoint: Endpoint, f: impl FnOnce(Hop) -> R) -> Option<R> {
    match endpoint {
        Endpoint::Udp(_) | Endpoint::Stream(_) => endpoint.direct().map(|dst| f(Hop::Direct(dst))),
        Endpoint::Relay { relay, peer } => table
            .with_overlay(&relay, |tunnel| {
                let dst = tunnel.endpoint().direct()?;
                Some(f(Hop::Relay {
                    relay: tunnel,
                    relay_cap: tunnel.payload_cap(),
                    dst,
                    peer,
                }))
            })
            .flatten(),
    }
}

/// Wrap an inner datagram of `inner_len` bytes, already at `datagram[PREFIX..]`,
/// for the relay: fill in the relay header and the padding, and seal it
/// with `counter` (one of the relay tunnel's, reserved by the caller).
/// `datagram` is all that's sent: `Hop::datagram_len(inner_len)` bytes.
pub fn seal_for_relay(
    relay: &DataTunnel,
    kind: u8,
    peer: Ipv6Addr,
    datagram: &mut [u8],
    inner_len: usize,
    counter: u64,
) {
    let len = u16::try_from(inner_len).expect("datagrams are smaller than 64 KiB");
    datagram[HEADER_LEN] = kind;
    datagram[HEADER_LEN + 1..HEADER_LEN + LENGTH_AT].copy_from_slice(&peer.octets());
    datagram[HEADER_LEN + LENGTH_AT..PREFIX].copy_from_slice(&len.to_le_bytes());
    let tag_at = datagram.len() - TAG_LEN;
    datagram[PREFIX + inner_len..tag_at].fill(0);
    // the tunnel to a relay is always direct (no chains)
    relay.seal(counter, datagram, false);
}

/// Copy `inner` into a new send group in `output`, wrapped into the tunnel
/// `relay` (at `dst`). Returns `false` if the relay tunnel can't send
/// anymore or the output is full.
pub fn push_wrapped(
    output: &mut Output,
    relay: &DataTunnel,
    dst: Direct,
    kind: u8,
    peer: Ipv6Addr,
    inner: &[u8],
    tick: u64,
) -> bool {
    let len = wrapped_len(relay.payload_cap(), inner.len());
    if len > MAX_GSO_BYTES {
        return false;
    }
    let Some(counter) = relay.reserve_counters(1) else {
        return false;
    };
    let Some(record) = output.push(SEND_HEADER_LEN + len) else {
        return false;
    };
    let (header, datagram) = record.split_at_mut(SEND_HEADER_LEN);
    write_send_header(header, dst, len);
    disable_gso(header);
    datagram[PREFIX..PREFIX + inner.len()].copy_from_slice(inner);
    seal_for_relay(relay, kind, peer, datagram, inner.len(), counter);
    relay.count_sent(len);
    relay.touch_tx(tick, true);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u16) -> Ipv6Addr {
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, last)
    }

    #[test]
    fn forwards_only_to_registered_nodes_and_back() {
        let relay = RelayState::default();
        let (a, b, c) = (ip(1), ip(2), ip(3));
        relay.targets.pin().insert(b);
        // nothing opened yet: B can't send to anyone through us
        assert!(!relay.may_forward(b, a, 0));
        // A opens a connection to B, then B can answer A, but not C
        assert!(relay.may_forward(a, b, 0));
        assert!(relay.may_forward(b, a, 0));
        assert!(!relay.may_forward(b, c, 0));
        // nobody else gets through between unregistered nodes
        assert!(!relay.may_forward(a, c, 0));
        assert!(!relay.may_forward(c, a, 0));
    }

    #[test]
    fn connections_expire() {
        let relay = RelayState::default();
        let (a, b) = (ip(1), ip(2));
        relay.targets.pin().insert(b);
        assert!(relay.may_forward(a, b, 0));
        // B's answers keep it open
        assert!(relay.may_forward(b, a, 100 * TICKS_PER_SECOND));
        relay.expire(250 * TICKS_PER_SECOND);
        assert!(relay.may_forward(b, a, 250 * TICKS_PER_SECOND));
        relay.expire(500 * TICKS_PER_SECOND);
        assert!(!relay.may_forward(b, a, 500 * TICKS_PER_SECOND));
        assert_eq!(relay.connection_count.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn too_big_is_reported_once_a_second_per_connection() {
        let relay = RelayState::default();
        let (a, b, c) = (ip(1), ip(2), ip(3));
        relay.targets.pin().insert(b);
        // no connection: nothing to report about
        assert!(!relay.may_report_too_big(a, b, 0));
        assert!(relay.may_forward(a, b, 0));
        assert!(relay.may_report_too_big(a, b, 0));
        assert!(!relay.may_report_too_big(a, b, TICKS_PER_SECOND / 2));
        // either way: it's the same pair
        assert!(!relay.may_report_too_big(b, a, TICKS_PER_SECOND / 2));
        assert!(relay.may_report_too_big(b, a, TICKS_PER_SECOND));
        assert!(!relay.may_report_too_big(c, b, TICKS_PER_SECOND * 2));
    }

    #[test]
    fn partners_are_both_ends_of_connections() {
        let relay = RelayState::default();
        let (a, b, c, d) = (ip(1), ip(2), ip(3), ip(4));
        relay.targets.pin().insert(b);
        relay.targets.pin().insert(c);
        assert!(relay.may_forward(a, b, 0));
        assert!(relay.may_forward(b, c, 0));
        assert!(relay.may_forward(d, c, 0));
        let mut partners = relay.partners(b);
        partners.sort();
        assert_eq!(partners, vec![a, c]);
        let mut partners = relay.partners(c);
        partners.sort();
        assert_eq!(partners, vec![b, d]);
        assert!(relay.partners(ip(9)).is_empty());
    }

    #[test]
    fn nodes_accept_their_relays_and_their_own_paths() {
        let state = RelayState::default();
        let (r, s, a, b) = (ip(5), ip(6), ip(1), ip(2));
        state.ours.store(vec![r].into());
        state.paths.store(vec![(s, b)].into());
        // anyone through our own relay
        assert!(state.accepts(r, a) && state.accepts(r, b));
        // through another relay only the peer we reach through it
        assert!(state.accepts(s, b));
        assert!(!state.accepts(s, a));
        assert!(!state.accepts(ip(7), b));
    }
}
