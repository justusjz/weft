//! Reliable transport for the three handshake messages (see
//! `docs/wire-format.md`, "Handshake Packets").
//!
//! `HandshakeTransport` is one side of one handshake, as a pure state
//! machine without any I/O: received packets and the current time go in,
//! completed messages and packets to send come out. The caller sends
//! whatever `poll_transmit` returns (until it returns `None`) after every
//! input, and calls `handle_timeout` at `next_deadline`.
//!
//! A handshake can run over several paths (endpoints) at once: the
//! initiator sends message 1 to all candidates (a large one in full only
//! to the preferred ones, fragment 0 to the others), and the same message 1
//! can reach the responder on several paths. Each path has its own token and
//! amplification limit; messages are reassembled from fragments of all
//! paths. Each side sends to all of its paths until it locks to one: the
//! initiator to the first that answers, the responder to the first that
//! proves its address after message 2 (see "Endpoints" in
//! docs/wire-format.md).
//!
//! Initiator: sends message 1, receives message 2, sends message 3.
//! Responder: receives message 1, sends message 2, receives message 3.

use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use crate::{
    controlplane::packet::{
        Body, FRAGMENT_PAYLOAD, HandshakeId, Header, MIN_FRAGMENT_PAYLOAD, NO_TOKEN, Packet,
        RELAYED_FRAGMENT_PAYLOAD, Token, bitmap_len, fragment_count,
    },
    dataplane::endpoint::Endpoint,
};

#[derive(Clone, Debug)]
pub struct Config {
    /// The largest message accepted from the peer.
    pub max_message: usize,
    pub initial_rto: Duration,
    pub min_rto: Duration,
    pub max_rto: Duration,
    /// How long the receiver waits after the last new fragment of an
    /// incomplete message before acknowledging what it has.
    pub ack_delay: Duration,
    /// The handshake is abandoned if it isn't done after this long.
    pub give_up: Duration,
    /// Initiator: how long message 2 may take once message 1 was
    /// acknowledged, before the path that acknowledged it counts as bad
    /// (see `stalled`).
    pub answer_wait: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            max_message: 128 << 10,
            initial_rto: Duration::from_millis(500),
            min_rto: Duration::from_millis(50),
            max_rto: Duration::from_secs(4),
            ack_delay: Duration::from_millis(10),
            give_up: Duration::from_secs(30),
            answer_wait: Duration::from_secs(10),
        }
    }
}

/// The most endpoints a handshake has: 8 direct addresses and 8 relays,
/// plus a tunnel's current endpoint on a rekey.
pub const MAX_ENDPOINTS: usize = 17;

/// Initiator: a message 1 of at most this many fragments goes to all
/// endpoints in full, a larger one only to the preferred ones (see
/// `initiator_with`).
pub const FULL_FRAGMENTS: usize = 2;

/// The amplification factor allowed before the initiator proved its address.
const AMPLIFICATION_FACTOR: u64 = 3;

/// Most copies of a message's fragments sent on one path: a safety net
/// above what the retransmission timer allows (about 10 within the
/// give-up time). Besides the timer, only acknowledgements that show
/// progress send fragments, at most once per timeout (see `handle_ack`),
/// so what any path gets is bounded by our own schedule, whatever
/// arrives, spoofed or not.
const MAX_COPIES: u64 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

/// A message that was received completely.
#[derive(Debug, PartialEq, Eq)]
pub struct Received {
    pub message: u8,
    pub data: Vec<u8>,
}

/// A message being sent, until it's fully acknowledged.
struct Outgoing {
    message: u8,
    data: Vec<u8>,
    /// The payload of every fragment but the last.
    size: usize,
    count: u16,
    acked: Vec<bool>,
    unacked: usize,
    /// When unacknowledged fragments are retransmitted.
    deadline: Instant,
    /// First transmission, for the round trip time sample.
    sent_at: Instant,
    /// No round trip sample is taken from retransmitted messages, since an
    /// acknowledgement can't be matched to a particular transmission.
    retransmitted: bool,
    /// How often the retransmission timeout expired.
    timeouts: u32,
    /// The last retransmission an acknowledgement triggered.
    last_round: Option<Instant>,
}

impl Outgoing {
    fn new(message: u8, data: Vec<u8>, size: usize, now: Instant, rto: Duration) -> Outgoing {
        let count = fragment_count(data.len(), size);
        Outgoing {
            message,
            data,
            size,
            count: u16::try_from(count).expect("message too large"),
            acked: vec![false; count],
            unacked: count,
            deadline: now + rto,
            sent_at: now,
            retransmitted: false,
            timeouts: 0,
            last_round: None,
        }
    }

    fn fragment(&self, index: u16) -> &[u8] {
        let start = usize::from(index) * self.size;
        let end = (start + self.size).min(self.data.len());
        &self.data[start..end]
    }
}

/// The most fragments a message of at most `max_message` bytes can have.
fn max_fragments(max_message: usize) -> usize {
    max_message.div_ceil(MIN_FRAGMENT_PAYLOAD).max(1)
}

/// Memory for reassembling messages, shared by the handshakes that draw
/// from it: the responder's, which anyone can start. Only what arrived of
/// messages that are still incomplete counts, not what they announce, so
/// filling it takes sending that much (see "Responder Limits" in
/// docs/wire-format.md). Responders also charge what they keep until
/// message 3 (`try_charge`).
#[derive(Clone, Debug)]
pub struct ReassemblyBudget {
    limit: usize,
    used: Arc<AtomicUsize>,
}

impl ReassemblyBudget {
    pub fn new(limit: usize) -> ReassemblyBudget {
        ReassemblyBudget {
            limit,
            used: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    /// Whether `bytes` more would fit.
    pub fn fits(&self, bytes: usize) -> bool {
        self.used().saturating_add(bytes) <= self.limit
    }

    /// Take `bytes` from the budget, if they fit.
    fn charge(&self, bytes: usize) -> bool {
        self.used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(bytes).filter(|&u| u <= self.limit)
            })
            .is_ok()
    }

    fn release(&self, bytes: usize) {
        self.used.fetch_sub(bytes, Ordering::Relaxed);
    }

    /// Take `bytes`, if they fit, to give back with `release_charged`
    /// (where a `BudgetCharge` can't be kept).
    pub fn charge_bytes(&self, bytes: usize) -> bool {
        self.charge(bytes)
    }

    pub fn release_charged(&self, bytes: usize) {
        self.release(bytes);
    }

    /// Take `bytes` until the returned charge is dropped, if they fit:
    /// for what a responder keeps besides reassembly (its copies of
    /// messages 1 and 2, data that arrives before message 3).
    pub fn try_charge(&self, bytes: usize) -> Option<BudgetCharge> {
        self.charge(bytes).then(|| BudgetCharge {
            budget: self.clone(),
            bytes,
        })
    }
}

/// Bytes taken from a `ReassemblyBudget`, given back when dropped.
#[derive(Debug)]
pub struct BudgetCharge {
    budget: ReassemblyBudget,
    bytes: usize,
}

impl Drop for BudgetCharge {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

/// A message being received.
struct Incoming {
    count: u16,
    received: Vec<bool>,
    missing: usize,
    /// The fragments that arrived, by index, until the message is complete.
    fragments: Vec<Option<Box<[u8]>>>,
    /// The bytes in `fragments`, charged to `budget` if there is one.
    stored: usize,
    budget: Option<ReassemblyBudget>,
    /// The size of all fragments but the last one, from the first of them
    /// that arrived (0 until then).
    size: usize,
    last_len: usize,
    complete: bool,
}

impl Incoming {
    fn new(count: u16, budget: Option<ReassemblyBudget>) -> Incoming {
        let n = usize::from(count);
        Incoming {
            count,
            received: vec![false; n],
            missing: n,
            fragments: vec![None; n],
            stored: 0,
            budget,
            size: 0,
            last_len: 0,
            complete: false,
        }
    }

    /// Whether fragment `index` of `len` bytes is consistent with those
    /// already received: all fragments but the last have the size of the
    /// first of them that arrived, and the last one is no larger. A
    /// fragment that isn't is dropped (the first copy counts, as for
    /// fragments with different contents, see "Injection" in
    /// docs/wire-format.md).
    fn fits(&self, index: u16, len: usize, max_message: usize) -> bool {
        let last = usize::from(self.count) - 1;
        if usize::from(index) == last {
            last == 0 || self.size == 0 || len <= self.size
        } else if self.size == 0 {
            last * len < max_message && (!self.received[last] || self.last_len <= len)
        } else {
            len == self.size
        }
    }

    /// Store fragment `index`; `false` if the budget has no room for it.
    fn store(&mut self, index: u16, payload: &[u8]) -> bool {
        if let Some(budget) = &self.budget
            && !budget.charge(payload.len())
        {
            return false;
        }
        self.stored += payload.len();
        let i = usize::from(index);
        self.fragments[i] = Some(payload.into());
        self.received[i] = true;
        self.missing -= 1;
        if i + 1 == usize::from(self.count) {
            self.last_len = payload.len();
        } else {
            self.size = payload.len();
        }
        true
    }

    /// The complete message, in one buffer; the fragments are freed.
    fn assemble(&mut self) -> Vec<u8> {
        self.complete = true;
        let mut data = Vec::with_capacity(self.stored);
        for fragment in std::mem::take(&mut self.fragments).into_iter().flatten() {
            data.extend_from_slice(&fragment);
        }
        self.release();
        data
    }

    fn release(&mut self) {
        if let Some(budget) = &self.budget {
            budget.release(self.stored);
        }
        self.stored = 0;
    }

    fn bitmap(&self) -> Vec<u8> {
        let mut bitmap = vec![0u8; bitmap_len(self.count)];
        for (i, &received) in self.received.iter().enumerate() {
            if received {
                bitmap[i / 8] |= 1 << (i % 8);
            }
        }
        bitmap
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        self.release();
    }
}

/// Whether a packet carries the token we handed out, compared in constant
/// time like `TokenJar::check` does: how long a comparison takes must not
/// tell how many of a guess's bytes were right.
fn same_token(ours: &Token, theirs: &Token) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(ours, theirs).is_ok()
}

/// One endpoint of the handshake.
struct Path {
    endpoint: Endpoint,
    /// The responder's token for this endpoint: our own as responder,
    /// learned as initiator (zero until then).
    token: Token,
    /// Initiator: a fragment of message 2 came here, and fixed `token`
    /// (see `accepts_token`).
    token_fixed: bool,
    /// Initiator: a fragment of message 2 that we didn't have yet came
    /// here (see `handle_packet`).
    delivered: bool,
    /// Fragments of the outgoing message to (re)transmit here, in order.
    queue: VecDeque<u16>,
    queued: Vec<bool>,
    /// Acknowledgements to send here, by message number.
    acks: VecDeque<u8>,
    /// Initiator: only fragment 0 of a large message 1 goes here until the
    /// handshake locks to this path (see "Endpoints" in
    /// docs/wire-format.md).
    first_only: bool,
    // amplification limit (responder only)
    received_bytes: u64,
    /// Payload bytes of the current outgoing message sent here (see
    /// `MAX_COPIES`).
    fragment_bytes: u64,
    /// Initiator: a COOKIE restarted message 1 here already (see
    /// `handle_cookie`).
    cookie_restarted: bool,
    sent_bytes: u64,
    validated: bool,
}

impl Path {
    fn new(endpoint: Endpoint, token: Token) -> Path {
        Path {
            endpoint,
            token,
            token_fixed: false,
            delivered: false,
            queue: VecDeque::new(),
            queued: Vec::new(),
            acks: VecDeque::new(),
            first_only: false,
            received_bytes: 0,
            fragment_bytes: 0,
            cookie_restarted: false,
            sent_bytes: 0,
            validated: false,
        }
    }

    /// Start over for a new outgoing message: queue all of its fragments,
    /// or none.
    fn reset_queue(&mut self, outgoing: &Outgoing, all: bool) {
        let count = usize::from(outgoing.count);
        self.queued = vec![false; count];
        self.queue.clear();
        self.fragment_bytes = 0;
        if all {
            self.requeue_unacked(outgoing);
        }
    }

    fn requeue_unacked(&mut self, outgoing: &Outgoing) {
        if self.queued.len() != usize::from(outgoing.count) {
            self.queued = vec![false; usize::from(outgoing.count)];
            self.queue.clear();
        }
        let end = if self.first_only { 1 } else { outgoing.count };
        for index in 0..end {
            let i = usize::from(index);
            if !outgoing.acked[i] && !self.queued[i] {
                self.queued[i] = true;
                self.queue.push_back(index);
            }
        }
    }

    fn queue_ack(&mut self, message: u8) {
        if !self.acks.contains(&message) {
            self.acks.push_back(message);
        }
    }

    /// The responder may send at most three times what it received here,
    /// until the initiator proved this address.
    fn within_budget(&self, role: Role, len: usize) -> bool {
        role == Role::Initiator
            || self.validated
            || self.sent_bytes + len as u64 <= AMPLIFICATION_FACTOR * self.received_bytes
    }
}

pub struct HandshakeTransport {
    role: Role,
    config: Config,
    handshake_id: HandshakeId,
    paths: Vec<Path>,
    /// The only path we send to, once known.
    locked: Option<usize>,
    /// The highest message number we started sending.
    last_sent: u8,
    outgoing: Option<Outgoing>,
    /// Messages being received or received, by message number - 1.
    incoming: [Option<Incoming>; 3],
    /// Pending acknowledgement timer: message number and deadline.
    ack_timer: Option<(u8, Instant)>,
    /// The retransmission timeout without backoff: from the first round
    /// trip sample, or the initial one.
    base_rto: Duration,
    /// The current retransmission timeout, doubled on every timeout and
    /// reset to `base_rto` whenever an acknowledgement shows progress.
    rto: Duration,
    has_rtt: bool,
    started: Instant,
    done: bool,
    failed: bool,
    /// The fragment size of the last message we sent.
    sent_size: usize,
    /// Where incoming messages' memory comes from (the responder's).
    budget: Option<ReassemblyBudget>,
    /// Initiator: when message 1 was fully acknowledged.
    first_acked: Option<Instant>,
    /// When the handshake was locked to a path.
    locked_at: Option<Instant>,
    /// Initiator: the path we gave up on (see `stalled`).
    stalled: Option<Endpoint>,
}

impl HandshakeTransport {
    fn new(role: Role, handshake_id: HandshakeId, config: Config, now: Instant) -> Self {
        let rto = config.initial_rto;
        HandshakeTransport {
            role,
            config,
            handshake_id,
            paths: Vec::new(),
            locked: None,
            last_sent: 0,
            outgoing: None,
            incoming: [None, None, None],
            ack_timer: None,
            base_rto: rto,
            rto,
            has_rtt: false,
            started: now,
            done: false,
            failed: false,
            sent_size: FRAGMENT_PAYLOAD,
            budget: None,
            first_acked: None,
            locked_at: None,
            stalled: None,
        }
    }

    /// Start a handshake as initiator, sending `message_1` to all of
    /// `endpoints` (at most `MAX_ENDPOINTS`, at least one), all of them
    /// preferred.
    #[cfg(any(test, fuzzing))]
    pub fn initiator(
        handshake_id: HandshakeId,
        message_1: Vec<u8>,
        endpoints: Vec<Endpoint>,
        config: Config,
        now: Instant,
    ) -> Self {
        let preferred = endpoints.clone();
        Self::initiator_with(
            handshake_id,
            message_1,
            endpoints,
            &preferred,
            FRAGMENT_PAYLOAD,
            config,
            now,
        )
    }

    /// Like `initiator`, with fragments of at most `max_fragment` bytes of
    /// payload (but at least the minimum), e.g. for a path known to take
    /// less (see "Path MTU" in docs/wire-format.md). If message 1 has more
    /// than `FULL_FRAGMENTS` fragments, endpoints other than `preferred`
    /// get only its first fragment until the handshake locks to one of
    /// them (see "Endpoints" in docs/wire-format.md).
    pub fn initiator_with(
        handshake_id: HandshakeId,
        message_1: Vec<u8>,
        endpoints: Vec<Endpoint>,
        preferred: &[Endpoint],
        max_fragment: usize,
        config: Config,
        now: Instant,
    ) -> Self {
        assert!(!endpoints.is_empty() && endpoints.len() <= MAX_ENDPOINTS);
        let mut t = Self::new(Role::Initiator, handshake_id, config, now);
        // smaller fragments if any path goes through a relay, since a
        // message is fragmented the same way on all paths
        let size = if endpoints.iter().any(Endpoint::is_relayed) {
            RELAYED_FRAGMENT_PAYLOAD
        } else {
            FRAGMENT_PAYLOAD
        };
        let size = size.min(max_fragment).max(MIN_FRAGMENT_PAYLOAD);
        let large = fragment_count(message_1.len(), size) > FULL_FRAGMENTS;
        for endpoint in endpoints {
            if !t.has_endpoint(&endpoint) {
                let mut path = Path::new(endpoint, NO_TOKEN);
                path.first_only = large && !preferred.iter().any(|p| p.same_path(&endpoint));
                t.paths.push(path);
            }
        }
        t.start_sending(Outgoing::new(1, message_1, size, now, t.rto));
        t
    }

    /// Accept a handshake as responder. Add the endpoint of the packet
    /// that started it with `add_endpoint`, then feed it the packet with
    /// `handle_packet`. Incoming messages draw from `budget`; fragments
    /// it has no room for are dropped (and retransmitted by the initiator).
    pub fn responder(
        handshake_id: HandshakeId,
        config: Config,
        budget: ReassemblyBudget,
        now: Instant,
    ) -> Self {
        let mut t = Self::new(Role::Responder, handshake_id, config, now);
        t.budget = Some(budget);
        t
    }

    #[cfg(test)]
    pub fn handshake_id(&self) -> HandshakeId {
        self.handshake_id
    }

    /// Responder: a new endpoint delivers fragments of message 1, with
    /// `token` as ours for it (checked or made by the caller, never zero).
    /// If message 2 was already made, it is sent there too. Returns `false`
    /// if the endpoint can't be added: there are too many, or the
    /// handshake is already locked to one.
    pub fn add_endpoint(&mut self, endpoint: Endpoint, token: Token) -> bool {
        assert_eq!(self.role, Role::Responder);
        assert_ne!(token, NO_TOKEN, "tokens are never zero");
        if self.has_endpoint(&endpoint) {
            return true;
        }
        if self.locked.is_some() || self.paths.len() >= MAX_ENDPOINTS {
            return false;
        }
        let mut path = Path::new(endpoint, token);
        if let Some(outgoing) = &self.outgoing {
            path.reset_queue(outgoing, true);
        }
        self.paths.push(path);
        true
    }

    /// Initiator: send message 1 to `endpoint` too, in full (a WebSocket
    /// connection, opened because the others got no answer). Returns
    /// `false` if it can't be added: it's there already, there are too
    /// many, or the handshake is past message 1 or locked to an endpoint.
    pub fn add_candidate(&mut self, endpoint: Endpoint) -> bool {
        assert_eq!(self.role, Role::Initiator);
        if self.has_endpoint(&endpoint)
            || self.locked.is_some()
            || self.paths.len() >= MAX_ENDPOINTS
        {
            return false;
        }
        let Some(outgoing) = self.outgoing.as_ref().filter(|o| o.message == 1) else {
            return false;
        };
        let mut path = Path::new(endpoint, NO_TOKEN);
        path.reset_queue(outgoing, true);
        self.paths.push(path);
        true
    }

    /// Stop using `endpoint`, e.g. after a rejection from it, or because
    /// it failed a check. Returns how many endpoints are left.
    pub fn remove_endpoint(&mut self, endpoint: &Endpoint) -> usize {
        if let Some(i) = self.path_index(endpoint) {
            self.paths.remove(i);
            self.locked = match self.locked {
                Some(l) if l == i => None,
                Some(l) if l > i => Some(l - 1),
                l => l,
            };
        }
        self.paths.len()
    }

    /// Whether `endpoint` is one of the handshake's (by its remote address).
    pub fn has_endpoint(&self, endpoint: &Endpoint) -> bool {
        self.path_index(endpoint).is_some()
    }

    fn path_index(&self, endpoint: &Endpoint) -> Option<usize> {
        self.paths
            .iter()
            .position(|p| p.endpoint.same_path(endpoint))
    }

    /// All endpoints of the handshake.
    pub fn endpoints(&self) -> impl Iterator<Item = Endpoint> + '_ {
        self.paths.iter().map(|p| p.endpoint)
    }

    /// The endpoint the handshake is locked to, if it is.
    pub fn endpoint(&self) -> Option<Endpoint> {
        self.locked.map(|l| self.paths[l].endpoint)
    }

    pub fn is_locked(&self) -> bool {
        self.locked.is_some()
    }

    /// Whether the transport finished: the initiator's message 3 was
    /// acknowledged, or the responder received message 3.
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Initiator: how often message 1 timed out without any of its full
    /// fragments getting through (the last one is smaller, and may be
    /// acknowledged alone): maybe they are too large for the path.
    pub fn unanswered_timeouts(&self) -> u32 {
        match &self.outgoing {
            Some(o) if self.role == Role::Initiator && o.message == 1 => {
                let full = usize::from(o.count).saturating_sub(1).max(1);
                if o.acked[..full].iter().any(|&a| a) {
                    0
                } else {
                    o.timeouts
                }
            }
            _ => 0,
        }
    }

    /// The fragment size of the message we're sending.
    pub fn fragment_payload(&self) -> usize {
        self.sent_size
    }

    /// When the handshake started.
    pub fn started(&self) -> Instant {
        self.started
    }

    pub fn has_failed(&self) -> bool {
        self.failed
    }

    /// Initiator: the path the handshake failed on, if it was locked to
    /// one that brought no complete message 2 in time, while there were
    /// other paths to try: within `answer_wait` of acknowledging all of
    /// message 1 (unless message 2 is on its way), and within twice that
    /// of the lock in any case (an ACK of part of message 1, or a stray
    /// fragment of message 2, locks too). ACKs cost nothing to forge, and
    /// anyone at a candidate address (a stale one, say) sees the
    /// handshake's ID: so a candidate could otherwise win the lock and
    /// hold the handshake until it gives up, attempt after attempt. The
    /// owner tries the others without it.
    pub fn stalled(&self) -> Option<Endpoint> {
        self.stalled
    }

    /// When the locked path counts as stalled (see `stalled`), if it may.
    fn stall_deadline(&self) -> Option<Instant> {
        let waiting = self.role == Role::Initiator
            && !self.done
            && !self.incoming[1].as_ref().is_some_and(|m| m.complete)
            && self.locked.is_some()
            && self.paths.len() > 1;
        if !waiting {
            return None;
        }
        let quiet = self
            .first_acked
            .filter(|_| self.incoming[1].is_none())
            .map(|at| at + self.config.answer_wait);
        let late = self.locked_at.map(|at| at + 2 * self.config.answer_wait);
        quiet.into_iter().chain(late).min()
    }

    /// Bytes stored of messages that are still being received (complete
    /// messages are handed out, and no longer count).
    #[cfg(any(fuzzing, test))]
    pub fn reassembly_bytes(&self) -> usize {
        self.incoming.iter().flatten().map(|m| m.stored).sum()
    }

    /// The paths we send to: the locked one, or all.
    fn sending(&self) -> std::ops::Range<usize> {
        match self.locked {
            Some(l) => l..l + 1,
            None => 0..self.paths.len(),
        }
    }

    fn start_sending(&mut self, outgoing: Outgoing) {
        let sending = self.sending();
        for (i, path) in self.paths.iter_mut().enumerate() {
            path.reset_queue(&outgoing, sending.contains(&i));
        }
        self.last_sent = outgoing.message;
        self.sent_size = outgoing.size;
        self.outgoing = Some(outgoing);
    }

    /// Send the next message: message 2 as responder (after message 1 was
    /// received), message 3 as initiator (after message 2 was received).
    pub fn send(&mut self, data: Vec<u8>, now: Instant) {
        let message = match self.role {
            Role::Responder => 2,
            Role::Initiator => 3,
        };
        let previous_received = self.incoming[usize::from(message) - 2]
            .as_ref()
            .is_some_and(|m| m.complete);
        assert!(previous_received, "message {message} sent too early");
        assert!(
            self.outgoing.is_none() && !self.failed,
            "message {message} sent twice"
        );
        let size = self.fragment_size();
        self.start_sending(Outgoing::new(message, data, size, now, self.rto));
    }

    /// The fragment size for messages 2 and 3: the initiator keeps the one
    /// of message 1, and the responder uses the initiator's, which knows
    /// whether it included a relay. If message 1 was a single fragment, the
    /// responder decides by its own endpoints.
    fn fragment_size(&self) -> usize {
        let message_1 = self.incoming[0].as_ref().map_or(0, |m| m.size);
        match self.role {
            Role::Initiator => self.sent_size,
            Role::Responder if message_1 != 0 => message_1,
            Role::Responder if self.paths.iter().any(|p| p.endpoint.is_relayed()) => {
                RELAYED_FRAGMENT_PAYLOAD
            }
            Role::Responder => FRAGMENT_PAYLOAD,
        }
    }

    /// The initiator received an authenticated data packet from the
    /// responder, which also acknowledges message 3.
    pub fn confirm(&mut self) {
        if self.role == Role::Initiator && self.outgoing.as_ref().is_some_and(|o| o.message == 3) {
            self.outgoing = None;
            self.done = true;
        }
    }

    /// From now on, send only to path `p`, all that's missing.
    fn lock(&mut self, p: usize, now: Instant) {
        self.locked = Some(p);
        self.locked_at = Some(now);
        let path = &mut self.paths[p];
        if path.first_only {
            path.first_only = false;
            if let Some(outgoing) = &self.outgoing {
                path.requeue_unacked(outgoing);
            }
        }
        for (i, path) in self.paths.iter_mut().enumerate() {
            if i != p {
                path.queue.clear();
                path.queued.fill(false);
                path.acks.clear();
            }
        }
    }

    /// Handle a received handshake packet from `src`. Returns a message
    /// once it is complete (each message only once).
    pub fn handle_packet(&mut self, src: Endpoint, bytes: &[u8], now: Instant) -> Option<Received> {
        if self.failed {
            return None;
        }
        let packet = Packet::parse(bytes)?;
        let header = packet.header;
        if header.handshake_id != self.handshake_id {
            return None;
        }
        let p = self.path_index(&src)?;
        if !self.accepts_token(p, &header, &packet.body) {
            return None;
        }
        // answer from the local address the peer's packets arrive at
        self.paths[p].endpoint = src;
        match self.role {
            Role::Responder => {
                let path = &mut self.paths[p];
                path.received_bytes += bytes.len() as u64;
                if same_token(&path.token, &header.token) {
                    path.validated = true;
                    // the first proof of an address after message 2 decides
                    // where the rest of the handshake goes
                    if self.locked.is_none() && self.last_sent == 2 {
                        self.lock(p, now);
                    }
                }
            }
            Role::Initiator => {
                // an ACK only counts as an answer if it's for the message
                // we're sending (an old one could lock onto a stale path)
                let current_ack = |count: u16| {
                    self.outgoing
                        .as_ref()
                        .is_some_and(|o| o.message == header.message && o.count == count)
                };
                let answer = match packet.body {
                    Body::Fragment { .. } => header.message == 2,
                    Body::Ack { count, .. } => current_ack(count),
                    _ => false,
                };
                // message 3 goes only to the locked path, and only that
                // one can acknowledge it: a forged ACK from another path
                // would confirm a tunnel the responder never got
                if matches!(packet.body, Body::Ack { .. })
                    && header.message == 3
                    && self.locked != Some(p)
                {
                    return None;
                }
                if answer {
                    // a path's token is fixed by its first fragment of
                    // message 2, so that a forged packet can't change it
                    // later
                    let path = &mut self.paths[p];
                    if !path.token_fixed {
                        path.token = header.token;
                        path.token_fixed = matches!(packet.body, Body::Fragment { .. });
                    }
                    // the first answer decides where the rest of message 1
                    // goes (until message 2 is complete, see below)
                    if self.locked.is_none() {
                        self.lock(p, now);
                    }
                }
            }
        }
        match packet.body {
            Body::Fragment {
                index,
                count,
                payload,
            } => {
                let missing = |t: &Self| t.incoming[1].as_ref().map(|m| m.missing);
                let before = missing(self);
                let received = self.handle_fragment(header.message, index, count, payload, now);
                if self.role == Role::Initiator && header.message == 2 {
                    let after = missing(self);
                    let new = after.is_some_and(|a| a < before.unwrap_or(usize::from(count)));
                    self.paths[p].delivered |= new;
                }
                // Initiator: if the path we're locked to brought nothing of
                // message 2, message 3 and the tunnel go where message 2
                // came from instead. An ACK of message 1 costs nothing to
                // forge for anyone at a candidate's address (who sees
                // fragment 0, and so the handshake ID), and message 2 may
                // still complete through the responder's own path: locked
                // to the forger, message 3 would never reach the responder,
                // and the tunnel would sit on the forger's address. (If the
                // locked path brought part of it, it stays: the responder
                // locks to where our acknowledgements go.)
                if self.role == Role::Initiator
                    && received.as_ref().is_some_and(|r| r.message == 2)
                    && self.locked.is_none_or(|l| !self.paths[l].delivered)
                {
                    self.lock(p, now);
                }
                received
            }
            Body::Ack { count, bitmap } => {
                self.handle_ack(header.message, count, bitmap, now);
                None
            }
            Body::Cookie => {
                self.handle_cookie(p, &header, now);
                None
            }
            // rejections are handled by whoever owns the handshake
            Body::Reject { .. } => None,
        }
    }

    /// Check the token of a packet from path `p`.
    fn accepts_token(&self, p: usize, header: &Header, body: &Body) -> bool {
        let token = self.paths[p].token;
        match self.role {
            // until the initiator received anything from us, it doesn't
            // know our token, so message 1 may come without it; everything
            // else proves the initiator's address
            Role::Responder => {
                same_token(&token, &header.token)
                    || (header.token == NO_TOKEN
                        && header.message == 1
                        && matches!(body, Body::Fragment { .. }))
            }
            Role::Initiator => match body {
                Body::Reject { .. } => header.token == NO_TOKEN,
                Body::Cookie => header.token != NO_TOKEN,
                // once a path delivered a fragment of message 2, its token
                // is fixed; other paths may still deliver fragments of
                // message 2 (with the responder's token for them)
                _ => {
                    header.token != NO_TOKEN
                        && (!self.paths[p].token_fixed || header.token == token)
                }
            },
        }
    }

    fn expects(&self, message: u8) -> bool {
        match self.role {
            Role::Initiator => message == 2,
            // message 3 only once message 2 was sent: completing it ends
            // the handshake's timeout, so an early one (which no honest
            // initiator sends) would keep the handshake forever
            Role::Responder => message == 1 || (message == 3 && self.last_sent == 2),
        }
    }

    /// Acknowledge `message` on every path we send to.
    fn queue_ack(&mut self, message: u8) {
        for i in self.sending() {
            self.paths[i].queue_ack(message);
        }
    }

    fn handle_fragment(
        &mut self,
        message: u8,
        index: u16,
        count: u16,
        payload: &[u8],
        now: Instant,
    ) -> Option<Received> {
        if !self.expects(message) || usize::from(count) > max_fragments(self.config.max_message) {
            return None;
        }
        // any fragment of the reply acknowledges our previous message
        if self
            .outgoing
            .as_ref()
            .is_some_and(|o| o.message + 1 == message)
        {
            self.complete_outgoing(now);
        }
        let slot = &mut self.incoming[usize::from(message) - 1];
        let max_message = self.config.max_message;
        let budget = &self.budget;
        let incoming = slot.get_or_insert_with(|| Incoming::new(count, budget.clone()));
        if incoming.count != count {
            return None;
        }
        if incoming.received[usize::from(index)] {
            // a duplicate: the sender may have missed our acknowledgement
            self.ack_timer = Some((message, now + self.config.ack_delay));
            return None;
        }
        if !incoming.fits(index, payload.len(), max_message) || !incoming.store(index, payload) {
            return None;
        }
        if incoming.missing > 0 {
            self.ack_timer = Some((message, now + self.config.ack_delay));
            return None;
        }
        let data = incoming.assemble();
        self.ack_timer = None;
        if message == 3 {
            // nothing else acknowledges message 3
            self.queue_ack(3);
            self.done = true;
        }
        Some(Received { message, data })
    }

    fn handle_ack(&mut self, message: u8, count: u16, bitmap: &[u8], now: Instant) {
        let Some(outgoing) = self.outgoing.as_mut() else {
            return;
        };
        if outgoing.message != message || outgoing.count != count {
            return;
        }
        let mut progress = false;
        for index in 0..count {
            let i = usize::from(index);
            if bitmap[i / 8] & (1 << (i % 8)) != 0 && !outgoing.acked[i] {
                outgoing.acked[i] = true;
                outgoing.unacked -= 1;
                progress = true;
            }
        }
        if outgoing.unacked == 0 {
            self.complete_outgoing(now);
            return;
        }
        self.sample_rtt(now);
        if !progress {
            // Acknowledgements cost nothing to forge (a peer, or anyone who
            // spoofs a candidate's address): one that shows nothing new
            // sends nothing, else they'd pull a flood towards wherever
            // they name. The gaps go when the timer expires.
            return;
        }
        // the path works again: drop the backoff, and retransmit the gaps
        // now (one lost fragment needn't wait for the timeout), but at
        // most once per retransmission timeout. A forged ACK that claims
        // progress only stops fragments from being sent; together with
        // `MAX_COPIES`, what a path gets stays bounded
        self.rto = self.base_rto;
        let rto = self.rto;
        let outgoing = self.outgoing.as_mut().unwrap();
        if outgoing.last_round.is_some_and(|at| now < at + rto) {
            return;
        }
        outgoing.last_round = Some(now);
        outgoing.retransmitted = true;
        outgoing.deadline = now + rto;
        for i in self.sending() {
            self.paths[i].requeue_unacked(self.outgoing.as_ref().unwrap());
        }
    }

    fn handle_cookie(&mut self, p: usize, header: &Header, now: Instant) {
        // only meaningful while message 1 hasn't reached the responder
        let sending_first = self.outgoing.as_ref().is_some_and(|o| o.message == 1);
        if self.role != Role::Initiator
            || header.message != 1
            || !sending_first
            || self.incoming[1].is_some()
            // the responder answers every fragment with the same token
            || header.token == self.paths[p].token
        {
            return;
        }
        self.paths[p].token = header.token;
        // a COOKIE is easy to spoof as well: only the first one on a path
        // sends message 1 there again, later ones only change the token
        if self.paths[p].cookie_restarted {
            return;
        }
        self.paths[p].cookie_restarted = true;
        // the responder kept nothing: everything goes again
        let rto = self.rto;
        let outgoing = self.outgoing.as_mut().unwrap();
        outgoing.acked.fill(false);
        outgoing.unacked = usize::from(outgoing.count);
        outgoing.deadline = now + rto;
        outgoing.retransmitted = true;
        let outgoing = self.outgoing.as_ref().unwrap();
        self.paths[p].reset_queue(outgoing, true);
    }

    fn sample_rtt(&mut self, now: Instant) {
        let Some(outgoing) = &self.outgoing else {
            return;
        };
        if !self.has_rtt && !outgoing.retransmitted {
            let rtt = now.saturating_duration_since(outgoing.sent_at);
            self.base_rto = (2 * rtt).clamp(self.config.min_rto, self.config.max_rto);
            self.rto = self.base_rto;
            self.has_rtt = true;
        }
    }

    fn complete_outgoing(&mut self, now: Instant) {
        self.sample_rtt(now);
        self.rto = self.base_rto;
        match self.outgoing.take() {
            Some(outgoing) if outgoing.message == 3 => self.done = true,
            Some(outgoing) if outgoing.message == 1 => self.first_acked = Some(now),
            _ => {}
        }
        for path in &mut self.paths {
            path.queue.clear();
            path.queued.clear();
        }
    }

    /// Handle timers. Call at `next_deadline` (calling it early is harmless).
    pub fn handle_timeout(&mut self, now: Instant) {
        if self.failed {
            return;
        }
        let stalled = self.stall_deadline().is_some_and(|at| now >= at);
        if stalled {
            self.stalled = self.locked.map(|l| self.paths[l].endpoint);
        }
        if stalled || (!self.done && now >= self.started + self.config.give_up) {
            self.failed = true;
            self.outgoing = None;
            self.ack_timer = None;
            for path in &mut self.paths {
                path.acks.clear();
                path.queue.clear();
            }
            return;
        }
        if let Some((message, deadline)) = self.ack_timer
            && now >= deadline
        {
            self.ack_timer = None;
            self.queue_ack(message);
        }
        let max_rto = self.config.max_rto;
        if let Some(outgoing) = self.outgoing.as_mut()
            && now >= outgoing.deadline
        {
            outgoing.retransmitted = true;
            outgoing.timeouts += 1;
            self.rto = (self.rto * 2).min(max_rto);
            outgoing.deadline = now + self.rto;
            for i in self.sending() {
                self.paths[i].requeue_unacked(self.outgoing.as_ref().unwrap());
            }
        }
    }

    /// When `handle_timeout` must be called next, if at all.
    pub fn next_deadline(&self) -> Option<Instant> {
        if self.failed {
            return None;
        }
        let give_up = (!self.done).then_some(self.started + self.config.give_up);
        let ack = self.ack_timer.map(|(_, deadline)| deadline);
        let retransmit = self.outgoing.as_ref().map(|o| o.deadline);
        [give_up, ack, retransmit, self.stall_deadline()]
            .into_iter()
            .flatten()
            .min()
    }

    /// The next packet to send and where to, if any.
    pub fn poll_transmit(&mut self) -> Option<(Endpoint, Vec<u8>)> {
        if self.failed {
            return None;
        }
        for p in self.sending() {
            if let Some(packet) = self.poll_path(p) {
                let path = &mut self.paths[p];
                path.sent_bytes += packet.len() as u64;
                return Some((path.endpoint, packet));
            }
        }
        None
    }

    /// The next packet for path `p`, if any is due and within its budget.
    fn poll_path(&mut self, p: usize) -> Option<Vec<u8>> {
        let (handshake_id, token) = (self.handshake_id, self.paths[p].token);
        let header = |message| Header {
            message,
            handshake_id,
            token,
        };
        while let Some(&message) = self.paths[p].acks.front() {
            let Some(incoming) = self.incoming[usize::from(message) - 1].as_ref() else {
                self.paths[p].acks.pop_front();
                continue;
            };
            let bytes = Packet {
                header: header(message),
                body: Body::Ack {
                    count: incoming.count,
                    bitmap: &incoming.bitmap(),
                },
            }
            .to_vec();
            if !self.paths[p].within_budget(self.role, bytes.len()) {
                return None;
            }
            self.paths[p].acks.pop_front();
            return Some(bytes);
        }
        let outgoing = self.outgoing.as_ref()?;
        // fragments acknowledged since they were queued are skipped
        let path = &mut self.paths[p];
        while let Some(&index) = path.queue.front() {
            if !outgoing.acked[usize::from(index)] {
                break;
            }
            path.queue.pop_front();
            path.queued[usize::from(index)] = false;
        }
        let &index = path.queue.front()?;
        let bytes = Packet {
            header: Header {
                message: outgoing.message,
                handshake_id: self.handshake_id,
                token: path.token,
            },
            body: Body::Fragment {
                index,
                count: outgoing.count,
                payload: outgoing.fragment(index),
            },
        }
        .to_vec();
        let payload = outgoing.fragment(index).len() as u64;
        if !path.within_budget(self.role, bytes.len())
            || path.fragment_bytes + payload > MAX_COPIES * outgoing.data.len() as u64
        {
            return None;
        }
        path.fragment_bytes += payload;
        path.queue.pop_front();
        path.queued[usize::from(index)] = false;
        Some(bytes)
    }
}

#[cfg(test)]
mod tests;
