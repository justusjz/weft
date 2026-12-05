//! Relaying (see `docs/wire-format.md`, "Relays").
//!
//! A relayed datagram travels inside the data packets of two tunnels: from
//! A to the relay R with the payload `0x20 | B | length | datagram`
//! ("forward to B"), and from R to B with `0x21 | A | length | datagram`
//! ("from A"), padded like any payload. The inner datagram is A's and B's
//! own handshake or data packet; R can't read the data packets.

use std::{
    net::Ipv6Addr,
    sync::atomic::{AtomicU32, AtomicUsize, Ordering},
};

use arc_swap::ArcSwap;

use crate::dataplane::{
    aead::TAG_LEN,
    endpoint::{Endpoint, UdpEndpoint},
    firewall::TICKS_PER_SECOND,
    pipeline::Output,
    table::TunnelTable,
    tunnel::{DataTunnel, HEADER_LEN, is_zero},
    tx::{MAX_GSO_BYTES, SEND_HEADER_LEN, disable_gso, set_ecn, write_send_header},
    udp::ECN_CE,
};

/// Payload type: forward the datagram to the overlay address that follows.
pub const FORWARD: u8 = 0x20;
/// Payload type: a datagram from the overlay address that follows.
pub const DELIVER: u8 = 0x21;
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
/// `inner_len` bytes through `relay`: with the relay header and the outer
/// padding.
pub fn wrapped_len(relay: &DataTunnel, inner_len: usize) -> usize {
    HEADER_LEN + relay.padded_len(RELAY_HEADER_LEN + inner_len) + TAG_LEN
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
    /// On a relay: connections (opener, registered target) and when they
    /// were last used, in seconds since the data plane's epoch. Only they
    /// let datagrams through the other way, from the target to the opener.
    connections: papaya::HashMap<(Ipv6Addr, Ipv6Addr), AtomicU32>,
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
        let touch = |seen: &AtomicU32| {
            // only write when the second changes, see conntrack
            if seen.load(Ordering::Relaxed) != now {
                seen.store(now, Ordering::Relaxed);
            }
        };
        if self.targets.pin().contains(&to) {
            match connections.get(&(from, to)) {
                Some(seen) => touch(seen),
                None => {
                    if self.connection_count.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                        return false;
                    }
                    if connections
                        .try_insert((from, to), AtomicU32::new(now))
                        .is_ok()
                    {
                        self.connection_count.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            return true;
        }
        match connections.get(&(to, from)) {
            Some(seen) => {
                touch(seen);
                true
            }
            None => false,
        }
    }

    /// As a relay: forget connections that weren't used for a while.
    pub fn expire(&self, tick: u64) {
        let now = (tick / TICKS_PER_SECOND) as u32;
        let mut removed = 0;
        self.connections.pin().retain(|_, seen| {
            let keep = now.saturating_sub(seen.load(Ordering::Relaxed)) < CONNECTION_TIMEOUT_SECS;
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
    Direct(UdpEndpoint),
    /// Wrapped into the tunnel to a relay, at `dst`, for `peer`.
    Relay {
        relay: &'a DataTunnel,
        dst: UdpEndpoint,
        peer: Ipv6Addr,
    },
}

impl Hop<'_> {
    /// The UDP endpoint the datagrams are sent to.
    pub fn dst(&self) -> UdpEndpoint {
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
            Hop::Relay { relay, .. } => tunnel
                .payload_cap()
                .min(relay.payload_cap().saturating_sub(OVERHEAD)),
        }
    }

    /// The length of the datagram that carries an inner datagram of
    /// `inner_len` bytes.
    pub fn datagram_len(&self, inner_len: usize) -> usize {
        match self {
            Hop::Direct(_) => inner_len,
            Hop::Relay { relay, .. } => wrapped_len(relay, inner_len),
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
        Endpoint::Udp(dst) => Some(f(Hop::Direct(dst))),
        Endpoint::Relay { relay, peer } => table
            .with_overlay(&relay, |tunnel| match tunnel.endpoint() {
                Endpoint::Udp(dst) => Some(f(Hop::Relay {
                    relay: tunnel,
                    dst,
                    peer,
                })),
                Endpoint::Relay { .. } => None,
            })
            .flatten(),
    }
}

/// Wrap an inner datagram of `inner_len` bytes, already at `slot[PREFIX..]`,
/// for the relay: fill in the relay header and the padding, and seal it
/// with `counter` (one of the relay tunnel's, reserved by the caller).
/// `slot` must hold `wrapped_len(relay, inner_len)` bytes.
pub fn seal_for_relay(
    relay: &DataTunnel,
    kind: u8,
    peer: Ipv6Addr,
    slot: &mut [u8],
    inner_len: usize,
    counter: u64,
) {
    let len = u16::try_from(inner_len).expect("datagrams are smaller than 64 KiB");
    slot[HEADER_LEN] = kind;
    slot[HEADER_LEN + 1..HEADER_LEN + LENGTH_AT].copy_from_slice(&peer.octets());
    slot[HEADER_LEN + LENGTH_AT..PREFIX].copy_from_slice(&len.to_le_bytes());
    let datagram_len = wrapped_len(relay, inner_len);
    slot[PREFIX + inner_len..datagram_len - TAG_LEN].fill(0);
    // the tunnel to a relay is always direct (no chains)
    relay.seal(counter, &mut slot[..datagram_len], false);
}

/// Copy `inner` into a new send group in `output`, wrapped into the tunnel
/// `relay` (at `dst`). Returns `false` if the relay tunnel can't send
/// anymore or the output is full.
pub fn push_wrapped(
    output: &mut Output,
    relay: &DataTunnel,
    dst: UdpEndpoint,
    kind: u8,
    peer: Ipv6Addr,
    inner: &[u8],
    ce: bool,
    tick: u64,
) -> bool {
    let len = wrapped_len(relay, inner.len());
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
    if ce {
        set_ecn(header, ECN_CE);
    }
    datagram[PREFIX..PREFIX + inner.len()].copy_from_slice(inner);
    seal_for_relay(relay, kind, peer, datagram, inner.len(), counter);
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
