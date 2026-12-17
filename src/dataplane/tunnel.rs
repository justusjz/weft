//! Per-tunnel data plane state, shared by all worker threads.
//!
//! A `DataTunnel` is created by the control thread once a handshake is
//! complete and never changes its keys afterwards; rekeying creates a new
//! tunnel. Everything that changes while packets flow (counter, replay
//! window, timestamps) is atomic, so workers never take a lock.

use crate::dataplane::{
    endpoint::Endpoint,
    firewall::{PeerRules, TICKS_PER_SECOND},
};

/// See `DataTunnel::may_answer`.
const MAX_ANSWERS_PER_SECOND: u64 = 100;
use std::{
    net::{IpAddr, Ipv6Addr},
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
};

use arc_swap::ArcSwap;
use crossbeam_utils::CachePadded;
use zeroize::Zeroizing;

use crate::{
    dataplane::aead::{AeadAlgorithm, AeadKey, KEY_LEN, TAG_LEN},
    util::{
        prefix::{Prefix, PrefixSet},
        replay::ReplayWindow,
    },
};

pub const OUTER_PACKET_TYPE_DATA: u8 = 3;
/// Hole punching: opens NAT mappings, dropped on receipt.
pub const OUTER_PACKET_TYPE_PUNCH: u8 = 4;
/// type (1) | flags (1) | reserved (2) | tunnel ID (4) | counter (8)
pub const HEADER_LEN: usize = 16;
/// Header flag: the sender sent the packet through a relay.
pub const FLAG_RELAYED: u8 = 0x01;
/// Header plus authentication tag.
pub const OVERHEAD: usize = HEADER_LEN + TAG_LEN;
/// The maximum ciphertext length of a single data packet.
pub const MAX_CIPHERTEXT_LEN: usize = 64 * 1024;
/// Payloads are padded with zeros to a multiple of this (see "Padding" in
/// docs/wire-format.md).
pub const PADDING: usize = 16;

/// The padded length of a payload of `len` bytes: the next multiple of
/// `PADDING`, but at most `max` (and never less than `len`).
pub fn padded_len(len: usize, max: usize) -> usize {
    if len >= max {
        len
    } else {
        len.next_multiple_of(PADDING).min(max)
    }
}

/// Whether `bytes` are all zero: valid padding, or a padded keepalive.
pub fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

/// Control events a tunnel's peer may cause at once, and more per tick
/// (100 ms: 250 per second), see `DataTunnel::control_budget`.
const CONTROL_BURST: u64 = 64;
const CONTROL_PER_TICK: u64 = 25;

/// A local tunnel ID: the lower `INDEX_BITS` select a slot in the tunnel
/// table, the upper `GENERATION_BITS` change whenever a slot is reused, so
/// late packets for a previous tunnel in the same slot are recognized
/// without decrypting them. The split is local; peers treat IDs as opaque.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct TunnelId(u32);

impl TunnelId {
    pub const INDEX_BITS: u32 = 20;
    pub const GENERATION_BITS: u32 = 32 - Self::INDEX_BITS;
    pub const MAX_INDEX: u32 = (1 << Self::INDEX_BITS) - 1;
    pub const MAX_GENERATION: u32 = (1 << Self::GENERATION_BITS) - 1;

    pub fn new(index: u32, generation: u32) -> TunnelId {
        assert!(index <= Self::MAX_INDEX && generation <= Self::MAX_GENERATION);
        TunnelId((generation << Self::INDEX_BITS) | index)
    }

    pub const fn from_raw(raw: u32) -> TunnelId {
        TunnelId(raw)
    }

    pub fn raw(self) -> u32 {
        self.0
    }

    pub fn index(self) -> u32 {
        self.0 & Self::MAX_INDEX
    }

    pub fn generation(self) -> u32 {
        self.0 >> Self::INDEX_BITS
    }
}

/// Encode a data packet header; `relayed` says whether the packet is sent
/// through a relay. The reserved bits and bytes are always zero.
pub fn encode_header(remote_id: TunnelId, counter: u64, relayed: bool) -> [u8; HEADER_LEN] {
    let mut header = [0u8; HEADER_LEN];
    header[0] = OUTER_PACKET_TYPE_DATA;
    if relayed {
        header[1] = FLAG_RELAYED;
    }
    header[4..8].copy_from_slice(&remote_id.raw().to_le_bytes());
    header[8..16].copy_from_slice(&counter.to_le_bytes());
    header
}

/// The fields of a data packet header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataHeader {
    pub id: TunnelId,
    pub counter: u64,
    /// The sender sent the packet through a relay.
    pub relayed: bool,
}

/// Decode a data packet header. Returns `None` if this is not a data
/// packet, it is too short to hold header and tag, or reserved bits or
/// bytes aren't zero (so that a later version can give them a meaning that
/// we don't silently misread).
pub fn decode_header(packet: &[u8]) -> Option<DataHeader> {
    if packet.len() < OVERHEAD
        || packet[0] != OUTER_PACKET_TYPE_DATA
        || packet[1] & !FLAG_RELAYED != 0
        || packet[2..4] != [0, 0]
    {
        return None;
    }
    Some(DataHeader {
        id: TunnelId(u32::from_le_bytes(packet[4..8].try_into().unwrap())),
        counter: u64::from_le_bytes(packet[8..16].try_into().unwrap()),
        relayed: packet[1] & FLAG_RELAYED != 0,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum RecvError {
    /// Not a well-formed data packet.
    Malformed,
    /// The tunnel was closed, or its key reached the failed decryption limit.
    Closed,
    /// The counter was already seen, or is too far behind the replay window.
    Replayed,
    /// Authentication failed.
    AuthFailed,
}

/// Everything needed to construct a tunnel's data plane state. Raw keys are
/// zeroized once they're expanded.
pub struct DataTunnelParams {
    pub id: TunnelId,
    pub remote_id: TunnelId,
    /// The peer's identity: the address it's known by.
    pub peer_overlay: Ipv6Addr,
    /// The peer's own addresses (from its certificate), including
    /// `peer_overlay`. It can be reached at, and send from, all of them.
    pub addresses: Vec<IpAddr>,
    /// The networks we route through the peer, which it may send from,
    /// too.
    pub routed: Vec<Prefix>,
    pub endpoint: Endpoint,
    pub algorithm: AeadAlgorithm,
    pub send_key: Zeroizing<[u8; KEY_LEN]>,
    pub recv_key: Zeroizing<[u8; KEY_LEN]>,
    /// The largest ciphertext this node will send, used to derive the
    /// AEAD's packet limit.
    pub max_ciphertext_len: usize,
    /// What the peer may send us.
    pub rules: PeerRules,
    /// The segments the peer is in (from its certificate).
    pub segments: Vec<String>,
}

struct SendState {
    key: AeadKey,
    /// The next counter to use.
    counter: AtomicU64,
    /// Hard limit: counters at or above this are never used, and reaching
    /// it closes the tunnel.
    max_packets: u64,
    /// Bytes of the datagrams sent (see `Traffic`).
    bytes: AtomicU64,
    /// Packets the outbound firewall dropped instead.
    firewall_dropped: AtomicU64,
}

struct RecvState {
    key: AeadKey,
    replay: ReplayWindow,
    /// The highest counter received so far: only a packet that beats it
    /// moves the endpoint (see `open_newest`).
    highest: AtomicU64,
    failed: AtomicU64,
    max_failed: u64,
    /// Datagrams received (authenticated), and their bytes.
    packets: AtomicU64,
    bytes: AtomicU64,
    /// Packets in them the inbound firewall dropped.
    firewall_dropped: AtomicU64,
}

/// What a tunnel carried, for `weft status`: its datagrams (header,
/// encrypted payload with padding, tag; without the UDP and IP headers),
/// keepalives and control messages included, and for a relay what it
/// carries for others. Only grows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    pub sent_packets: u64,
    pub sent_bytes: u64,
    pub received_packets: u64,
    pub received_bytes: u64,
    /// IP packets the firewall dropped: received ones (inbound rules), and
    /// ones we'd have sent (outbound rules).
    pub firewall_dropped_received: u64,
    pub firewall_dropped_sent: u64,
}

impl std::ops::AddAssign for Traffic {
    fn add_assign(&mut self, other: Traffic) {
        self.sent_packets += other.sent_packets;
        self.sent_bytes += other.sent_bytes;
        self.received_packets += other.received_packets;
        self.received_bytes += other.received_bytes;
        self.firewall_dropped_received += other.firewall_dropped_received;
        self.firewall_dropped_sent += other.firewall_dropped_sent;
    }
}

pub struct DataTunnel {
    id: TunnelId,
    remote_id: TunnelId,
    peer_overlay: Ipv6Addr,
    addresses: Box<[IpAddr]>,
    /// The segments the peer is in.
    segments: Box<[String]>,
    /// The source addresses the peer may send packets from: its own, and
    /// the networks we route through it. Changes when the routes are
    /// reloaded.
    sources: ArcSwap<PrefixSet>,
    /// The peer's underlay address. Changes when the peer roams.
    endpoint: ArcSwap<Endpoint>,
    /// The largest payload a packet may carry on the endpoint's path, as
    /// path MTU discovery found it (0: unknown). Reset when the endpoint
    /// moves to another path.
    path_limit: AtomicU32,
    /// How many more control events the peer may cause (see
    /// `control_budget`): the tick of the last refill, shifted left by 16,
    /// and the tokens left.
    control_tokens: AtomicU64,
    /// The firewall rules for the peer. Changes when the rules are
    /// reloaded.
    rules: ArcSwap<PeerRules>,
    // sending and receiving are done by different workers, so keep their
    // hot state on separate cache lines
    send: CachePadded<SendState>,
    recv: CachePadded<RecvState>,
    /// Coarse timestamps (in caller-defined ticks) of the last packet
    /// received / sent, for keepalives, dead peer detection and rekeying.
    rx_activity: CachePadded<Activity>,
    tx_activity: CachePadded<Activity>,
    closed: AtomicBool,
    /// ICMP errors we answered this tunnel's packets with in the current
    /// second: (second << 32) | count, for rate limiting.
    answered: AtomicU64,
    /// The largest payload a packet may carry, padding included.
    max_payload: usize,
    /// The ID of the next packet we send in fragments (see `fragment`).
    next_fragment_id: AtomicU32,
}

/// The initiator rekeys once 3/4 of a limit is used up.
fn soft_limit(limit: u64) -> u64 {
    limit - limit / 4
}

/// The responder only rekeys if the initiator hasn't by 7/8 of its send
/// limit (e.g. because the responder's limit is lower than the initiator
/// estimated it).
fn responder_limit(limit: u64) -> u64 {
    limit - limit / 8
}

/// What a peer may send packets from: its `addresses`, and the networks
/// `routed` through it.
fn sources(addresses: &[IpAddr], routed: &[Prefix]) -> PrefixSet {
    PrefixSet::new(
        addresses
            .iter()
            .map(|&a| Prefix::host(a))
            .chain(routed.iter().copied()),
    )
}

impl DataTunnel {
    pub fn new(params: DataTunnelParams) -> DataTunnel {
        assert!(params.max_ciphertext_len <= MAX_CIPHERTEXT_LEN);
        let algorithm = params.algorithm;
        let max_packets = algorithm.max_packets(params.max_ciphertext_len);
        let max_failed = algorithm.max_failed_decryptions();
        DataTunnel {
            id: params.id,
            remote_id: params.remote_id,
            peer_overlay: params.peer_overlay,
            sources: ArcSwap::from_pointee(sources(&params.addresses, &params.routed)),
            addresses: params.addresses.into(),
            segments: params.segments.into(),
            endpoint: ArcSwap::from_pointee(params.endpoint),
            path_limit: AtomicU32::new(0),
            control_tokens: AtomicU64::new(CONTROL_BURST),
            rules: ArcSwap::from_pointee(params.rules),
            send: CachePadded::new(SendState {
                key: algorithm.key(&params.send_key),
                counter: AtomicU64::new(0),
                max_packets,
                bytes: AtomicU64::new(0),
                firewall_dropped: AtomicU64::new(0),
            }),
            recv: CachePadded::new(RecvState {
                key: algorithm.key(&params.recv_key),
                replay: ReplayWindow::new(),
                highest: AtomicU64::new(0),
                failed: AtomicU64::new(0),
                max_failed,
                packets: AtomicU64::new(0),
                bytes: AtomicU64::new(0),
                firewall_dropped: AtomicU64::new(0),
            }),
            rx_activity: CachePadded::new(Activity::default()),
            tx_activity: CachePadded::new(Activity::default()),
            closed: AtomicBool::new(false),
            answered: AtomicU64::new(0),
            next_fragment_id: AtomicU32::new(0),
            max_payload: params.max_ciphertext_len.saturating_sub(TAG_LEN),
        }
    }

    /// The largest payload a packet may carry on the current path, padding
    /// included: the largest our peers accept (the TUN MTU), or less if
    /// path MTU discovery found the path to take less. For a path through
    /// a relay, the relay's own path counts as well (see `Hop::payload_cap`).
    pub fn payload_cap(&self) -> usize {
        match self.path_limit.load(Ordering::Relaxed) {
            0 => self.max_payload,
            limit => self.max_payload.min(limit as usize),
        }
    }

    /// The largest payload a packet may ever carry through this tunnel,
    /// whatever the path: what the AEAD's key limits were computed for
    /// (see Key Limits in docs/wire-format.md).
    pub fn max_payload(&self) -> usize {
        self.max_payload
    }

    /// The padded length of a payload of `len` bytes sent directly through
    /// this tunnel (e.g. relayed datagrams wrapped for a relay).
    pub fn padded_len(&self, len: usize) -> usize {
        padded_len(len, self.payload_cap())
    }

    /// Set the largest payload for the path to `endpoint` (`None`: unknown),
    /// if the tunnel's endpoint is still on that path.
    pub fn set_path_limit(&self, endpoint: &Endpoint, limit: Option<usize>) {
        if self.endpoint().same_path(endpoint) {
            let limit = limit.map_or(0, |l| u32::try_from(l.max(1)).unwrap_or(u32::MAX));
            self.path_limit.store(limit, Ordering::Relaxed);
        }
    }

    /// The path limit set for the current path, if any.
    pub fn path_limit(&self) -> Option<usize> {
        match self.path_limit.load(Ordering::Relaxed) {
            0 => None,
            limit => Some(limit as usize),
        }
    }

    pub fn id(&self) -> TunnelId {
        self.id
    }

    /// The peer's ID for the tunnel, which our packets carry.
    pub fn remote_id(&self) -> TunnelId {
        self.remote_id
    }

    /// The next counter to send with: every packet we sent so far has a
    /// lower one.
    pub fn next_counter(&self) -> u64 {
        self.send.counter.load(Ordering::Relaxed)
    }

    pub fn peer_overlay(&self) -> Ipv6Addr {
        self.peer_overlay
    }

    /// The peer's own addresses.
    pub fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }

    /// The segments the peer is in.
    pub fn segments(&self) -> &[String] {
        &self.segments
    }

    /// What the peer may send packets from: its addresses and the networks
    /// we route through it.
    pub fn sources(&self) -> arc_swap::Guard<std::sync::Arc<PrefixSet>> {
        self.sources.load()
    }

    /// Control thread only: the networks we route through the peer from
    /// now on (after a reload).
    pub fn set_routed(&self, routed: &[Prefix]) {
        self.sources.store(sources(&self.addresses, routed).into());
    }

    pub fn endpoint(&self) -> Endpoint {
        **self.endpoint.load()
    }

    pub fn rules(&self) -> arc_swap::Guard<std::sync::Arc<PeerRules>> {
        self.rules.load()
    }

    pub fn set_rules(&self, rules: PeerRules) {
        self.rules.store(rules.into());
    }

    /// Move the tunnel to `endpoint`. On another path, what path MTU
    /// discovery found about the old one doesn't count anymore.
    pub fn set_endpoint(&self, endpoint: Endpoint) {
        let old = self.endpoint.swap(endpoint.into());
        if !old.same_path(&endpoint) {
            self.path_limit.store(0, Ordering::Relaxed);
        }
    }

    /// Reserve `n` consecutive counters for sending, e.g. one per segment
    /// of a superpacket. Returns the first counter, or `None` if the tunnel
    /// is closed or the reservation would exceed the AEAD's packet limit,
    /// which closes the tunnel.
    pub fn reserve_counters(&self, n: u64) -> Option<u64> {
        if self.is_closed() {
            return None;
        }
        // counters past the limit are simply burnt; with the limit at most
        // 2^63 the counter can't wrap in practice
        let start = self.send.counter.fetch_add(n, Ordering::Relaxed);
        if start
            .checked_add(n)
            .is_none_or(|end| end > self.send.max_packets)
        {
            self.close();
            return None;
        }
        Some(start)
    }

    /// Count `bytes` of datagrams sent, once per batch: their number is
    /// what `reserve_counters` handed out.
    pub fn count_sent(&self, bytes: usize) {
        self.send.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// Count datagrams received, and packets in them the firewall dropped,
    /// once per batch (see `rx::Received`).
    pub fn count_received(&self, packets: u64, bytes: u64, firewall_dropped: u64) {
        self.recv.packets.fetch_add(packets, Ordering::Relaxed);
        self.recv.bytes.fetch_add(bytes, Ordering::Relaxed);
        if firewall_dropped > 0 {
            self.recv
                .firewall_dropped
                .fetch_add(firewall_dropped, Ordering::Relaxed);
        }
    }

    /// Count a packet (or superpacket) the outbound firewall dropped.
    pub fn count_dropped_by_firewall(&self) {
        self.send.firewall_dropped.fetch_add(1, Ordering::Relaxed);
    }

    pub fn traffic(&self) -> Traffic {
        Traffic {
            // burnt counters (the tunnel closed, the output was full) are
            // few, and count as sent
            sent_packets: self
                .send
                .counter
                .load(Ordering::Relaxed)
                .min(self.send.max_packets),
            sent_bytes: self.send.bytes.load(Ordering::Relaxed),
            received_packets: self.recv.packets.load(Ordering::Relaxed),
            received_bytes: self.recv.bytes.load(Ordering::Relaxed),
            firewall_dropped_received: self.recv.firewall_dropped.load(Ordering::Relaxed),
            firewall_dropped_sent: self.send.firewall_dropped.load(Ordering::Relaxed),
        }
    }

    /// Encrypt a data packet in place. `packet` must be laid out as
    /// `[header space | plaintext | tag space]`, i.e. `HEADER_LEN` bytes,
    /// the plaintext, and `TAG_LEN` bytes. Header and tag are written here.
    /// `counter` must come from `reserve_counters` and be used only once.
    /// `relayed` must say whether the packet goes through a relay.
    pub fn seal(&self, counter: u64, packet: &mut [u8], relayed: bool) {
        assert!(packet.len() >= OVERHEAD);
        assert!(packet.len() - HEADER_LEN <= MAX_CIPHERTEXT_LEN);
        let (header, rest) = packet.split_at_mut(HEADER_LEN);
        header.copy_from_slice(&encode_header(self.remote_id, counter, relayed));
        let (payload, tag) = rest.split_at_mut(rest.len() - TAG_LEN);
        tag.copy_from_slice(&self.send.key.seal(counter, header, payload));
    }

    /// Authenticate and decrypt a data packet in place. The caller has
    /// already looked up this tunnel by the ID in the header. On success,
    /// returns the decrypted payload (between header and tag).
    #[cfg(test)]
    pub fn open<'a>(&self, packet: &'a mut [u8]) -> Result<&'a mut [u8], RecvError> {
        self.open_newest(packet).map(|(payload, _)| payload)
    }

    /// `open`, and whether the packet's counter is the highest received so
    /// far: only such a packet may move the tunnel (see Roaming in
    /// docs/wire-format.md). A fresh packet that isn't the newest is one
    /// that came late, e.g. a recorded copy of one whose original got lost.
    pub fn open_newest<'a>(&self, packet: &'a mut [u8]) -> Result<(&'a mut [u8], bool), RecvError> {
        let DataHeader { id, counter, .. } = decode_header(packet).ok_or(RecvError::Malformed)?;
        if id != self.id || packet.len() - HEADER_LEN > MAX_CIPHERTEXT_LEN {
            return Err(RecvError::Malformed);
        }
        if self.is_closed() {
            return Err(RecvError::Closed);
        }
        // cheap pre-check, so obvious duplicates don't cost a decryption
        if !self.recv.replay.is_fresh(counter) {
            return Err(RecvError::Replayed);
        }
        let (header, rest) = packet.split_at_mut(HEADER_LEN);
        let (payload, tag) = rest.split_at_mut(rest.len() - TAG_LEN);
        let tag: &[u8; TAG_LEN] = (&*tag).try_into().unwrap();
        if self.recv.key.open(counter, header, payload, tag).is_err() {
            let failed = self.recv.failed.fetch_add(1, Ordering::Relaxed) + 1;
            if failed >= self.recv.max_failed {
                self.close();
            }
            return Err(RecvError::AuthFailed);
        }
        // only authenticated counters may move the replay window
        if !self.recv.replay.mark(counter) {
            return Err(RecvError::Replayed);
        }
        // read first: on the usual path, counters only grow, and the line
        // stays with the one worker that receives the tunnel
        let highest = &self.recv.highest;
        let newest = (counter == 0 && highest.load(Ordering::Relaxed) == 0)
            || (counter > highest.load(Ordering::Relaxed)
                && highest.fetch_max(counter, Ordering::Relaxed) < counter);
        Ok((payload, newest))
    }

    /// Whether this side should replace the tunnel by a new handshake
    /// soon, because one of the AEAD limits is getting close. The initiator
    /// watches both directions: the peer's counter is what we received, and
    /// its limit is estimated with ours (the peer's MTU may differ). So that
    /// a busy tunnel normally causes only one handshake, the responder only
    /// steps in later, for its own send limit. Failed decryptions only show
    /// on the receiving side, so each side watches its own.
    pub fn needs_rekey(&self, initiator: bool) -> bool {
        let max = self.send.max_packets;
        let sent = self.send.counter.load(Ordering::Relaxed);
        let failed = self.recv.failed.load(Ordering::Relaxed) >= soft_limit(self.recv.max_failed);
        if initiator {
            let received = self.recv.replay.highest_block_start();
            failed || sent >= soft_limit(max) || received >= soft_limit(max)
        } else {
            failed || sent >= responder_limit(max)
        }
    }

    /// Record that a packet was received at `tick`; `data` is false for
    /// keepalives. Only writes if the tick changed, so workers don't keep
    /// invalidating each other's cache line.
    /// Whether the peer may cause another control event (a control message
    /// or a Probe for the control thread) at `tick`. Peers are
    /// authenticated, but one could still send them at line rate and crowd
    /// out everyone else's in the control channel; so each tunnel gets a
    /// token bucket: `CONTROL_BURST` at once, `CONTROL_PER_TICK` more per
    /// tick. Honest peers stay far below it.
    pub fn control_budget(&self, tick: u64) -> bool {
        let mut state = self.control_tokens.load(Ordering::Relaxed);
        loop {
            let (last, tokens) = (state >> 16, state & 0xffff);
            let refill = tick.saturating_sub(last).saturating_mul(CONTROL_PER_TICK);
            let tokens = tokens.saturating_add(refill).min(CONTROL_BURST);
            if tokens == 0 {
                return false;
            }
            // another worker's tick may be a little behind
            let new = (tick.max(last) << 16) | (tokens - 1);
            match self.control_tokens.compare_exchange_weak(
                state,
                new,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(current) => state = current,
            }
        }
    }

    pub fn touch_rx(&self, tick: u64, data: bool) {
        self.rx_activity.touch(tick, data);
    }

    /// Record that a packet was sent at `tick`; `data` is false for
    /// keepalives.
    pub fn touch_tx(&self, tick: u64, data: bool) {
        self.tx_activity.touch(tick, data);
    }

    /// When any packet (including keepalives) was last received.
    pub fn last_rx(&self) -> u64 {
        self.rx_activity.any.load(Ordering::Relaxed)
    }

    pub fn last_tx(&self) -> u64 {
        self.tx_activity.any.load(Ordering::Relaxed)
    }

    /// When data (not keepalives) was last received.
    pub fn last_rx_data(&self) -> u64 {
        self.rx_activity.data.load(Ordering::Relaxed)
    }

    pub fn last_tx_data(&self) -> u64 {
        self.tx_activity.data.load(Ordering::Relaxed)
    }

    /// Stop sending and receiving on this tunnel. Irreversible.
    /// Whether we may answer another of this tunnel's packets with an
    /// ICMP error (a firewall rejection, in either direction): at most
    /// `MAX_ANSWERS_PER_SECOND`, like the kernel limits its ICMP errors.
    pub fn may_answer(&self, tick: u64) -> bool {
        let second = tick / TICKS_PER_SECOND;
        let mut current = self.answered.load(Ordering::Relaxed);
        loop {
            let next = if current >> 32 != second {
                second << 32 | 1
            } else if current & 0xffff_ffff >= MAX_ANSWERS_PER_SECOND {
                return false;
            } else {
                current + 1
            };
            match self.answered.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    /// The ID for the next packet sent in fragments.
    pub fn next_fragment_id(&self) -> u32 {
        self.next_fragment_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }
}

#[derive(Default)]
struct Activity {
    any: AtomicU64,
    data: AtomicU64,
}

impl Activity {
    fn touch(&self, tick: u64, data: bool) {
        touch(&self.any, tick);
        if data {
            touch(&self.data, tick);
        }
    }
}

fn touch(timestamp: &AtomicU64, tick: u64) {
    if timestamp.load(Ordering::Relaxed) < tick {
        timestamp.fetch_max(tick, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::endpoint::UdpEndpoint;

    #[test]
    fn control_events_have_a_budget() {
        let (a, _) = pair();
        let tick = 1000;
        // a burst, then nothing more in the same tick
        assert!((0..CONTROL_BURST).all(|_| a.control_budget(tick)));
        assert!(!a.control_budget(tick));
        // a tick refills some, not more than that
        let taken = (0..1000).take_while(|_| a.control_budget(tick + 1)).count();
        assert_eq!(taken as u64, CONTROL_PER_TICK);
        // an older tick (another worker's) refills nothing
        assert!(!a.control_budget(tick));
        // after a long pause, a full burst again, never more
        let later = tick + 1_000_000;
        let taken = (0..1000).take_while(|_| a.control_budget(later)).count();
        assert_eq!(taken as u64, CONTROL_BURST);
    }

    const A: TunnelId = TunnelId(0x0010_0001); // generation 1, index 1
    const B: TunnelId = TunnelId(0x0020_0002); // generation 2, index 2

    /// Two ends of one tunnel: `a` sends to `b` and vice versa.
    fn pair() -> (DataTunnel, DataTunnel) {
        let k1 = Zeroizing::new([1u8; KEY_LEN]);
        let k2 = Zeroizing::new([2u8; KEY_LEN]);
        let params = |id,
                      remote_id,
                      send: &Zeroizing<[u8; KEY_LEN]>,
                      recv: &Zeroizing<[u8; KEY_LEN]>| DataTunnelParams {
            id,
            remote_id,
            peer_overlay: Ipv6Addr::LOCALHOST,
            addresses: vec![Ipv6Addr::LOCALHOST.into()],
            routed: vec![],
            endpoint: "[::1]:4242".parse::<std::net::SocketAddr>().unwrap().into(),
            algorithm: AeadAlgorithm::ChaCha20Poly1305,
            send_key: send.clone(),
            recv_key: recv.clone(),
            max_ciphertext_len: 1400,
            segments: vec![],
            rules: crate::dataplane::firewall::PeerRules::allow_all(),
        };
        (
            DataTunnel::new(params(A, B, &k1, &k2)),
            DataTunnel::new(params(B, A, &k2, &k1)),
        )
    }

    fn packet(plaintext: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; HEADER_LEN];
        p.extend_from_slice(plaintext);
        p.extend_from_slice(&[0u8; TAG_LEN]);
        p
    }

    #[test]
    fn padding() {
        assert_eq!(padded_len(0, 1420), 0);
        assert_eq!(padded_len(1, 1420), 16);
        assert_eq!(padded_len(16, 1420), 16);
        assert_eq!(padded_len(17, 1420), 32);
        // never beyond the maximum, never shorter than the payload
        assert_eq!(padded_len(1415, 1420), 1420);
        assert_eq!(padded_len(1420, 1420), 1420);
        assert_eq!(padded_len(1500, 1420), 1500);
        assert!(is_zero(&[]) && is_zero(&[0; 9]) && !is_zero(&[0, 1]));
    }

    #[test]
    fn tunnel_id_layout() {
        let id = TunnelId::new(TunnelId::MAX_INDEX, TunnelId::MAX_GENERATION);
        assert_eq!(id.raw(), u32::MAX);
        let id = TunnelId::new(5, 3);
        assert_eq!((id.index(), id.generation()), (5, 3));
        assert_eq!(TunnelId::from_raw(id.raw()), id);
    }

    #[test]
    fn header_layout() {
        let id = TunnelId::from_raw(0x0403_0201);
        let h = encode_header(id, 0x0c0b_0a09_0807_0605, false);
        assert_eq!(h, [3, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        let mut p = h.to_vec();
        p.extend_from_slice(&[0u8; TAG_LEN]);
        let header = DataHeader {
            id,
            counter: 0x0c0b_0a09_0807_0605,
            relayed: false,
        };
        assert_eq!(decode_header(&p), Some(header));
        assert_eq!(decode_header(&p[..OVERHEAD - 1]), None);
        // the relayed flag
        let relayed = encode_header(id, 0x0c0b_0a09_0807_0605, true);
        assert_eq!(relayed[1], FLAG_RELAYED);
        p[..HEADER_LEN].copy_from_slice(&relayed);
        assert_eq!(
            decode_header(&p),
            Some(DataHeader {
                relayed: true,
                ..header
            })
        );
        // reserved bits and bytes must be zero
        for (i, bit) in [(1, 0x02), (1, 0x80), (2, 0x01), (3, 0x80)] {
            let mut q = p.clone();
            q[i] |= bit;
            assert_eq!(decode_header(&q), None, "byte {i} bit {bit:#x}");
        }
        p[0] = 1;
        assert_eq!(decode_header(&p), None);
    }

    #[test]
    fn seal_open_roundtrip() {
        let (a, b) = pair();
        let mut p = packet(b"inner packet");
        let c = a.reserve_counters(1).unwrap();
        a.seal(c, &mut p, false);
        assert_eq!(decode_header(&p).map(|h| (h.id, h.counter)), Some((B, 0)));
        assert_eq!(b.open(&mut p).unwrap(), b"inner packet");
    }

    #[test]
    fn rejects_replays() {
        let (a, b) = pair();
        let mut p = packet(b"x");
        a.seal(a.reserve_counters(1).unwrap(), &mut p, false);
        let copy = p.clone();
        b.open(&mut p).unwrap();
        let mut p = copy;
        assert_eq!(b.open(&mut p), Err(RecvError::Replayed));
    }

    #[test]
    fn rejects_tampering_and_wrong_tunnel() {
        let (a, b) = pair();
        let mut p = packet(b"payload");
        a.seal(a.reserve_counters(1).unwrap(), &mut p, false);

        // reserved byte, counter, ciphertext, tag
        for i in [1, 8, HEADER_LEN, p.len() - 1] {
            let mut q = p.clone();
            q[i] ^= 1;
            assert_eq!(b.open(&mut q), Err(RecvError::AuthFailed), "byte {i}");
        }
        // a packet addressed to b is not accepted by a
        let mut q = p.clone();
        assert_eq!(a.open(&mut q), Err(RecvError::Malformed));
        // the untouched packet still works: failed attempts didn't mark it
        b.open(&mut p).unwrap();
    }

    #[test]
    fn counters_are_reserved_in_batches() {
        let (a, _) = pair();
        assert_eq!(a.reserve_counters(45), Some(0));
        assert_eq!(a.reserve_counters(1), Some(45));
        assert_eq!(a.reserve_counters(3), Some(46));
    }

    #[test]
    fn send_limit_is_enforced() {
        let (mut a, _) = pair();
        a.send.max_packets = 16;
        assert_eq!(a.reserve_counters(11), Some(0));
        assert!(!a.needs_rekey(true));
        // the initiator rekeys at 12 of 16, the responder at 14
        assert_eq!(a.reserve_counters(1), Some(11));
        assert!(a.needs_rekey(true));
        assert!(!a.needs_rekey(false));
        assert_eq!(a.reserve_counters(2), Some(12));
        assert!(a.needs_rekey(false));
        // would cross the limit: refused, and the tunnel is closed
        assert!(!a.is_closed());
        assert_eq!(a.reserve_counters(3), None);
        assert!(a.is_closed());
        assert_eq!(a.reserve_counters(1), None);
    }

    #[test]
    fn initiator_watches_the_peers_counter() {
        let (mut a, b) = pair();
        // with a limit of 1024, the initiator rekeys once the peer used 768
        a.send.max_packets = 1024;
        let seal_and_open = |counter: u64| {
            let mut p = packet(b"x");
            b.seal(counter, &mut p, false);
            a.open(&mut p).unwrap();
        };
        seal_and_open(700);
        assert!(!a.needs_rekey(true));
        seal_and_open(767);
        assert!(!a.needs_rekey(true), "block 704..768 doesn't reach 768 yet");
        seal_and_open(770);
        assert!(a.needs_rekey(true));
        // the responder doesn't watch the other direction
        assert!(!a.needs_rekey(false));
    }

    #[test]
    fn failed_decryption_limit_closes_tunnel() {
        let (a, mut b) = pair();
        b.recv.max_failed = 4;
        let mut p = packet(b"x");
        a.seal(a.reserve_counters(1).unwrap(), &mut p, false);
        let mut bad = p.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        for _ in 0..3 {
            assert_eq!(b.open(&mut bad.clone()), Err(RecvError::AuthFailed));
        }
        // both sides watch their own failed decryptions
        assert!(b.needs_rekey(true));
        assert!(b.needs_rekey(false));
        assert!(!b.is_closed());
        assert_eq!(b.open(&mut bad.clone()), Err(RecvError::AuthFailed));
        assert!(b.is_closed());
        assert_eq!(b.open(&mut p), Err(RecvError::Closed));
    }

    #[test]
    fn closed_tunnel_refuses_everything() {
        let (a, b) = pair();
        let mut p = packet(b"x");
        a.seal(a.reserve_counters(1).unwrap(), &mut p, false);
        a.close();
        b.close();
        assert_eq!(a.reserve_counters(1), None);
        assert_eq!(b.open(&mut p), Err(RecvError::Closed));
    }

    #[test]
    fn timestamps_only_move_forward() {
        let (a, _) = pair();
        a.touch_rx(5, true);
        a.touch_rx(3, true);
        assert_eq!(a.last_rx(), 5);
        // keepalives count as activity, but not as data
        a.touch_rx(6, false);
        assert_eq!((a.last_rx(), a.last_rx_data()), (6, 5));
        a.touch_tx(7, true);
        a.touch_tx(8, false);
        assert_eq!((a.last_tx(), a.last_tx_data()), (8, 7));
    }

    #[test]
    fn concurrent_send_and_receive() {
        const THREADS: u64 = 4;
        const PER_THREAD: u64 = 5_000;
        let (a, b) = pair();
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        std::thread::scope(|s| {
            for _ in 0..THREADS {
                let (a, tx) = (&a, tx.clone());
                s.spawn(move || {
                    for _ in 0..PER_THREAD {
                        let mut p = packet(b"data");
                        a.seal(a.reserve_counters(1).unwrap(), &mut p, false);
                        // send everything twice to provoke replay races
                        tx.send(p.clone()).unwrap();
                        tx.send(p).unwrap();
                    }
                });
            }
            drop(tx);
        });
        let packets: Vec<_> = rx.into_iter().collect();
        let total = THREADS * PER_THREAD;
        let accepted: Vec<AtomicU64> = (0..total).map(|_| AtomicU64::new(0)).collect();
        // round-robin, so the two copies of a packet go to different threads
        std::thread::scope(|s| {
            for t in 0..4 {
                let (b, accepted, packets) = (&b, &accepted, &packets);
                s.spawn(move || {
                    for p in packets.iter().skip(t).step_by(4) {
                        let counter = decode_header(p).unwrap().counter;
                        if b.open(&mut p.clone()).is_ok() {
                            accepted[counter as usize].fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        // threads run at different speeds, so some fresh packets may fall
        // behind the replay window, but none may ever be accepted twice
        let counts: Vec<u64> = accepted.iter().map(|a| a.load(Ordering::Relaxed)).collect();
        assert!(counts.iter().all(|&n| n <= 1));
        assert!(counts.iter().sum::<u64>() > total / 2);
    }

    #[test]
    fn answers_are_rate_limited() {
        let (a, _) = pair();
        let tick = 50 * TICKS_PER_SECOND;
        let answered = (0..150).filter(|_| a.may_answer(tick)).count();
        assert_eq!(answered as u64, MAX_ANSWERS_PER_SECOND);
        // a new second, a new budget
        assert!(a.may_answer(tick + TICKS_PER_SECOND));
    }

    #[test]
    fn path_limits_belong_to_their_path() {
        let (a, _) = pair();
        assert_eq!(a.payload_cap(), 1400 - TAG_LEN);
        let here = a.endpoint();
        let there: Endpoint = "[2001:db8::9]:4242"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into();
        // only for the current path
        a.set_path_limit(&there, Some(1000));
        assert_eq!(a.path_limit(), None);
        a.set_path_limit(&here, Some(1200));
        assert_eq!((a.path_limit(), a.payload_cap()), (Some(1200), 1200));
        // never above what we send at all
        a.set_path_limit(&here, Some(9000));
        assert_eq!(a.payload_cap(), 1400 - TAG_LEN);
        a.set_path_limit(&here, Some(1200));
        assert_eq!(a.padded_len(1190), 1200);
        // the same path from another local address keeps it, another
        // path doesn't
        let Endpoint::Udp(udp) = here else {
            unreachable!()
        };
        a.set_endpoint(Endpoint::Udp(UdpEndpoint::new(
            udp.remote,
            Some("::1".parse().unwrap()),
        )));
        assert_eq!(a.path_limit(), Some(1200));
        a.set_endpoint(there);
        assert_eq!(a.path_limit(), None);
        a.set_path_limit(&there, None);
        assert_eq!(a.payload_cap(), 1400 - TAG_LEN);
    }
}
