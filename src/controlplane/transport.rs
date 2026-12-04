//! Reliable transport for the three handshake messages (see
//! `docs/wire-format.md`, "Handshake Packets").
//!
//! `HandshakeTransport` is one side of one handshake, as a pure state
//! machine without any I/O: received packets and the current time go in,
//! completed messages and packets to send come out. The caller sends
//! whatever `poll_transmit` returns (until it returns `None`) after every
//! input, and calls `handle_timeout` at `next_deadline`.
//!
//! Initiator: sends message 1, receives message 2, sends message 3.
//! Responder: receives message 1, sends message 2, receives message 3.

use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use crate::controlplane::packet::{
    Body, Cookie, FRAGMENT_PAYLOAD, HandshakeId, Header, NO_COOKIE, NO_RESPONDER_ID, Packet,
    ResponderId, bitmap_len, fragment_count,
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
}

impl Default for Config {
    fn default() -> Self {
        Config {
            max_message: 1 << 20,
            initial_rto: Duration::from_millis(500),
            min_rto: Duration::from_millis(50),
            max_rto: Duration::from_secs(4),
            ack_delay: Duration::from_millis(10),
            give_up: Duration::from_secs(30),
        }
    }
}

/// The amplification factor allowed before the initiator proved its address.
const AMPLIFICATION_FACTOR: u64 = 3;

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
    count: u16,
    acked: Vec<bool>,
    unacked: usize,
    /// Fragments to (re)transmit, in order.
    queue: VecDeque<u16>,
    queued: Vec<bool>,
    /// When unacknowledged fragments are retransmitted.
    deadline: Instant,
    /// First transmission, for the round trip time sample.
    sent_at: Instant,
    /// No round trip sample is taken from retransmitted messages, since an
    /// acknowledgement can't be matched to a particular transmission.
    retransmitted: bool,
}

impl Outgoing {
    fn new(message: u8, data: Vec<u8>, now: Instant, rto: Duration) -> Outgoing {
        let count = fragment_count(data.len());
        let count16 = u16::try_from(count).expect("message too large");
        Outgoing {
            message,
            data,
            count: count16,
            acked: vec![false; count],
            unacked: count,
            queue: (0..count16).collect(),
            queued: vec![true; count],
            deadline: now + rto,
            sent_at: now,
            retransmitted: false,
        }
    }

    fn requeue(&mut self, index: u16) {
        let i = usize::from(index);
        if !self.acked[i] && !self.queued[i] {
            self.queued[i] = true;
            self.queue.push_back(index);
        }
    }

    fn requeue_unacked(&mut self) {
        for index in 0..self.count {
            self.requeue(index);
        }
    }

    fn fragment(&self, index: u16) -> &[u8] {
        let start = usize::from(index) * FRAGMENT_PAYLOAD;
        let end = (start + FRAGMENT_PAYLOAD).min(self.data.len());
        &self.data[start..end]
    }
}

/// A message being received.
struct Incoming {
    count: u16,
    received: Vec<bool>,
    missing: usize,
    data: Vec<u8>,
    last_len: usize,
    complete: bool,
}

impl Incoming {
    fn new(count: u16) -> Incoming {
        let n = usize::from(count);
        Incoming {
            count,
            received: vec![false; n],
            missing: n,
            data: vec![0; n * FRAGMENT_PAYLOAD],
            last_len: 0,
            complete: false,
        }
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

pub struct HandshakeTransport {
    role: Role,
    config: Config,
    handshake_id: HandshakeId,
    /// The responder's ID: our own as responder, learned as initiator
    /// (zero until then).
    responder_id: ResponderId,
    /// The cookie the responder demanded (initiator only).
    cookie: Cookie,
    outgoing: Option<Outgoing>,
    /// Messages being received or received, by message number - 1.
    incoming: [Option<Incoming>; 3],
    /// Pending acknowledgement timer: message number and deadline.
    ack_timer: Option<(u8, Instant)>,
    /// Acknowledgements to send now, by message number.
    ack_queue: VecDeque<u8>,
    /// The retransmission timeout without backoff: from the first round
    /// trip sample, or the initial one.
    base_rto: Duration,
    /// The current retransmission timeout, doubled on every timeout and
    /// reset to `base_rto` whenever an acknowledgement shows progress.
    rto: Duration,
    has_rtt: bool,
    // amplification limit (responder only)
    received_bytes: u64,
    sent_bytes: u64,
    validated: bool,
    started: Instant,
    done: bool,
    failed: bool,
}

impl HandshakeTransport {
    fn new(
        role: Role,
        handshake_id: HandshakeId,
        responder_id: ResponderId,
        config: Config,
        now: Instant,
    ) -> Self {
        let rto = config.initial_rto;
        HandshakeTransport {
            role,
            config,
            handshake_id,
            responder_id,
            cookie: NO_COOKIE,
            outgoing: None,
            incoming: [None, None, None],
            ack_timer: None,
            ack_queue: VecDeque::new(),
            base_rto: rto,
            rto,
            has_rtt: false,
            received_bytes: 0,
            sent_bytes: 0,
            validated: false,
            started: now,
            done: false,
            failed: false,
        }
    }

    /// Start a handshake as initiator, sending `message_1`.
    pub fn initiator(
        handshake_id: HandshakeId,
        message_1: Vec<u8>,
        config: Config,
        now: Instant,
    ) -> Self {
        let mut t = Self::new(Role::Initiator, handshake_id, NO_RESPONDER_ID, config, now);
        t.outgoing = Some(Outgoing::new(1, message_1, now, t.rto));
        t
    }

    /// Accept a handshake as responder. Feed it the packet that started it
    /// with `handle_packet`. `responder_id` must be random.
    pub fn responder(
        handshake_id: HandshakeId,
        responder_id: ResponderId,
        config: Config,
        now: Instant,
    ) -> Self {
        assert_ne!(
            responder_id, NO_RESPONDER_ID,
            "responder ID must not be zero"
        );
        Self::new(Role::Responder, handshake_id, responder_id, config, now)
    }

    #[cfg(test)]
    pub fn handshake_id(&self) -> HandshakeId {
        self.handshake_id
    }

    /// Whether the transport finished: the initiator's message 3 was
    /// acknowledged, or the responder received message 3.
    pub fn is_done(&self) -> bool {
        self.done
    }

    pub fn has_failed(&self) -> bool {
        self.failed
    }

    /// Bytes reserved for messages that are still being received (complete
    /// messages are handed out, and no longer count).
    pub fn reassembly_bytes(&self) -> usize {
        self.incoming.iter().flatten().map(|m| m.data.len()).sum()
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
        self.outgoing = Some(Outgoing::new(message, data, now, self.rto));
    }

    /// The initiator received an authenticated data packet from the
    /// responder, which also acknowledges message 3.
    pub fn confirm(&mut self) {
        if self.role == Role::Initiator && self.outgoing.as_ref().is_some_and(|o| o.message == 3) {
            self.outgoing = None;
            self.done = true;
        }
    }

    /// Handle a received handshake packet. Returns a message once it is
    /// complete (each message only once).
    pub fn handle_packet(&mut self, bytes: &[u8], now: Instant) -> Option<Received> {
        if self.failed {
            return None;
        }
        let packet = Packet::parse(bytes)?;
        let header = packet.header;
        if header.handshake_id != self.handshake_id
            || !self.accepts_responder_id(&header, &packet.body)
        {
            return None;
        }
        match self.role {
            Role::Responder => {
                self.received_bytes += bytes.len() as u64;
                if header.responder_id == self.responder_id {
                    self.validated = true;
                }
            }
            Role::Initiator => {
                if self.responder_id == NO_RESPONDER_ID
                    && !matches!(packet.body, Body::Cookie | Body::Reject { .. })
                {
                    self.responder_id = header.responder_id;
                }
            }
        }
        match packet.body {
            Body::Fragment {
                index,
                count,
                payload,
            } => self.handle_fragment(header.message, index, count, payload, now),
            Body::Ack { count, bitmap } => {
                self.handle_ack(header.message, count, bitmap, now);
                None
            }
            Body::Cookie => {
                self.handle_cookie(&header, now);
                None
            }
            // rejections are handled by whoever owns the handshake
            Body::Reject { .. } => None,
        }
    }

    /// Check the responder ID of a packet from the peer.
    fn accepts_responder_id(&self, header: &Header, body: &Body) -> bool {
        match self.role {
            // until the initiator received anything from us, it doesn't
            // know our ID, so message 1 may come without it; everything
            // else proves the initiator's address
            Role::Responder => {
                header.responder_id == self.responder_id
                    || (header.responder_id == NO_RESPONDER_ID
                        && header.message == 1
                        && matches!(body, Body::Fragment { .. }))
            }
            // a cookie comes before the responder has an ID; afterwards,
            // everything must carry the ID we learned first
            Role::Initiator => match body {
                Body::Cookie | Body::Reject { .. } => header.responder_id == NO_RESPONDER_ID,
                _ => {
                    header.responder_id != NO_RESPONDER_ID
                        && (self.responder_id == NO_RESPONDER_ID
                            || header.responder_id == self.responder_id)
                }
            },
        }
    }

    fn expects(&self, message: u8) -> bool {
        match self.role {
            Role::Initiator => message == 2,
            Role::Responder => message == 1 || message == 3,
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
        if !self.expects(message) || usize::from(count) > fragment_count(self.config.max_message) {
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
        let incoming = slot.get_or_insert_with(|| Incoming::new(count));
        if incoming.count != count {
            return None;
        }
        let i = usize::from(index);
        if incoming.received[i] {
            // a duplicate: the sender may have missed our acknowledgement
            self.ack_timer = Some((message, now + self.config.ack_delay));
            return None;
        }
        incoming.received[i] = true;
        incoming.missing -= 1;
        let start = i * FRAGMENT_PAYLOAD;
        incoming.data[start..start + payload.len()].copy_from_slice(payload);
        if index + 1 == count {
            incoming.last_len = payload.len();
        }
        if incoming.missing > 0 {
            self.ack_timer = Some((message, now + self.config.ack_delay));
            return None;
        }
        incoming.complete = true;
        let len = (usize::from(count) - 1) * FRAGMENT_PAYLOAD + incoming.last_len;
        let mut data = std::mem::take(&mut incoming.data);
        data.truncate(len);
        self.ack_timer = None;
        if message == 3 {
            // nothing else acknowledges message 3
            self.ack_queue.push_back(3);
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
        if progress {
            // the path works again: drop the backoff
            self.rto = self.base_rto;
        }
        // retransmit the gaps right away
        let rto = self.rto;
        let outgoing = self.outgoing.as_mut().unwrap();
        outgoing.requeue_unacked();
        outgoing.retransmitted = true;
        outgoing.deadline = now + rto;
    }

    fn handle_cookie(&mut self, header: &Header, now: Instant) {
        // only meaningful while message 1 hasn't reached the responder
        let sending_first = self.outgoing.as_ref().is_some_and(|o| o.message == 1);
        if self.role != Role::Initiator
            || header.message != 1
            || !sending_first
            || self.incoming[1].is_some()
            // the responder answers every fragment with the same cookie
            || header.cookie == self.cookie
        {
            return;
        }
        self.cookie = header.cookie;
        let outgoing = self.outgoing.as_mut().unwrap();
        outgoing.acked.fill(false);
        outgoing.unacked = usize::from(outgoing.count);
        outgoing.requeue_unacked();
        outgoing.deadline = now + self.rto;
        outgoing.retransmitted = true;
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
        if let Some(outgoing) = self.outgoing.take()
            && outgoing.message == 3
        {
            self.done = true;
        }
    }

    /// Handle timers. Call at `next_deadline` (calling it early is harmless).
    pub fn handle_timeout(&mut self, now: Instant) {
        if self.failed {
            return;
        }
        if !self.done && now >= self.started + self.config.give_up {
            self.failed = true;
            self.outgoing = None;
            self.ack_timer = None;
            self.ack_queue.clear();
            return;
        }
        if let Some((message, deadline)) = self.ack_timer
            && now >= deadline
        {
            self.ack_timer = None;
            self.ack_queue.push_back(message);
        }
        let max_rto = self.config.max_rto;
        if let Some(outgoing) = self.outgoing.as_mut()
            && now >= outgoing.deadline
        {
            outgoing.requeue_unacked();
            outgoing.retransmitted = true;
            self.rto = (self.rto * 2).min(max_rto);
            outgoing.deadline = now + self.rto;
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
        [give_up, ack, retransmit].into_iter().flatten().min()
    }

    /// The next packet to send, if any.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        if self.failed {
            return None;
        }
        let packet = if let Some(&message) = self.ack_queue.front() {
            let incoming = self.incoming[usize::from(message) - 1].as_ref()?;
            let bitmap = incoming.bitmap();
            let bytes = Packet {
                header: self.header(message),
                body: Body::Ack {
                    count: incoming.count,
                    bitmap: &bitmap,
                },
            }
            .to_vec();
            if !self.within_budget(bytes.len()) {
                return None;
            }
            self.ack_queue.pop_front();
            bytes
        } else {
            let outgoing = self.outgoing.as_ref()?;
            let &index = outgoing.queue.front()?;
            let bytes = Packet {
                header: self.header(outgoing.message),
                body: Body::Fragment {
                    index,
                    count: outgoing.count,
                    payload: outgoing.fragment(index),
                },
            }
            .to_vec();
            if !self.within_budget(bytes.len()) {
                return None;
            }
            let outgoing = self.outgoing.as_mut().unwrap();
            outgoing.queue.pop_front();
            outgoing.queued[usize::from(index)] = false;
            bytes
        };
        self.sent_bytes += packet.len() as u64;
        Some(packet)
    }

    fn header(&self, message: u8) -> Header {
        Header {
            message,
            handshake_id: self.handshake_id,
            responder_id: self.responder_id,
            // only message 1 carries the cookie
            cookie: if message == 1 && self.role == Role::Initiator {
                self.cookie
            } else {
                NO_COOKIE
            },
        }
    }

    /// The responder may send at most three times what it received, until
    /// the initiator proved its address.
    fn within_budget(&self, len: usize) -> bool {
        self.role == Role::Initiator
            || self.validated
            || self.sent_bytes + len as u64 <= AMPLIFICATION_FACTOR * self.received_bytes
    }
}

#[cfg(test)]
mod tests;
