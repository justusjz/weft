//! Tests that drive an initiator and a responder against each other through
//! a simulated link with a controllable clock.

use std::net::SocketAddr;

use super::*;
use crate::controlplane::{
    packet::{HEADER_LEN, NO_TOKEN, fragment_count},
    token::TokenJar,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dir {
    ToResponder,
    ToInitiator,
}

/// Decides whether a packet is dropped: (direction, packet, time since start).
type DropFn = Box<dyn FnMut(Dir, &Packet, Duration) -> bool>;

struct Sim {
    start: Instant,
    now: Instant,
    initiator: HandshakeTransport,
    responder: Option<HandshakeTransport>,
    /// The responder's token for the initiator's address.
    token: Token,
    in_flight: Vec<(Instant, Dir, Vec<u8>)>,
    rng: u64,
    latency: Duration,
    jitter: Duration,
    loss: f64,
    duplicate: f64,
    drop: Option<DropFn>,
    /// The responder demands tokens (it's "under load").
    cookies: Option<TokenJar>,
    messages: [Vec<u8>; 3],
    received_by_initiator: Vec<Received>,
    received_by_responder: Vec<Received>,
    /// For checking the amplification limit independently.
    responder_received: u64,
    responder_sent: u64,
    validated: bool,
    /// Packets sent by each side.
    sent: [u64; 2],
}

/// The initiator's address, as the responder sees it.
fn i_addr() -> Endpoint {
    "[2001:db8::1]:4242".parse::<SocketAddr>().unwrap().into()
}

/// The responder's address, as the initiator sees it.
fn r_addr() -> Endpoint {
    "[2001:db8::2]:4242".parse::<SocketAddr>().unwrap().into()
}

/// The responder's path through a relay, as the initiator sees it.
fn r_relay() -> Endpoint {
    Endpoint::Relay {
        relay: "fd00::5".parse().unwrap(),
        peer: "fd00::2".parse().unwrap(),
    }
}

fn message(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

impl Sim {
    fn new(sizes: [usize; 3]) -> Sim {
        let start = Instant::now();
        let messages = [
            message(sizes[0], 1),
            message(sizes[1], 2),
            message(sizes[2], 3),
        ];
        Sim {
            start,
            now: start,
            initiator: HandshakeTransport::initiator(
                [7; 8],
                messages[0].clone(),
                vec![r_addr()],
                Config::default(),
                start,
            ),
            responder: None,
            token: [9; 16],
            in_flight: Vec::new(),
            rng: 0x1234_5678_9abc_def1,
            latency: Duration::from_millis(20),
            jitter: Duration::ZERO,
            loss: 0.0,
            duplicate: 0.0,
            drop: None,
            cookies: None,
            messages,
            received_by_initiator: Vec::new(),
            received_by_responder: Vec::new(),
            responder_received: 0,
            responder_sent: 0,
            validated: false,
            sent: [0, 0],
        }
    }

    /// Paranoid sizes: about 32 KB, 41 KB and 8 KB.
    fn paranoid() -> Sim {
        Sim::new([32_000, 41_000, 8_000])
    }

    fn random(&mut self) -> f64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        (self.rng >> 11) as f64 / (1u64 << 53) as f64
    }

    fn transmit(&mut self, dir: Dir, packet: Vec<u8>) {
        self.sent[dir as usize] += 1;
        if dir == Dir::ToInitiator {
            self.responder_sent += packet.len() as u64;
            if !self.validated {
                assert!(
                    self.responder_sent <= 3 * self.responder_received,
                    "amplification limit exceeded: sent {} for {} received",
                    self.responder_sent,
                    self.responder_received
                );
            }
        }
        let parsed = Packet::parse(&packet).expect("transport sent a malformed packet");
        let elapsed = self.now - self.start;
        let dropped = self.random() < self.loss
            || self.drop.as_mut().is_some_and(|f| f(dir, &parsed, elapsed));
        if dropped {
            return;
        }
        let copies = if self.random() < self.duplicate { 2 } else { 1 };
        for _ in 0..copies {
            let jitter = self.jitter.mul_f64(self.random());
            self.in_flight
                .push((self.now + self.latency + jitter, dir, packet.clone()));
        }
    }

    fn flush(&mut self) {
        while let Some((to, p)) = self.initiator.poll_transmit() {
            assert_eq!(to, r_addr());
            self.transmit(Dir::ToResponder, p);
        }
        while let Some((to, p)) = self.responder.as_mut().and_then(|r| r.poll_transmit()) {
            assert_eq!(to, i_addr());
            self.transmit(Dir::ToInitiator, p);
        }
    }

    fn deliver(&mut self, dir: Dir, bytes: Vec<u8>) {
        match dir {
            Dir::ToInitiator => {
                if let Some(received) = self.initiator.handle_packet(r_addr(), &bytes, self.now) {
                    assert_eq!(received.message, 2);
                    self.received_by_initiator.push(received);
                    self.initiator.send(self.messages[2].clone(), self.now);
                }
            }
            Dir::ToResponder => {
                let packet = Packet::parse(&bytes).unwrap();
                if self.responder.is_none() {
                    // what the control plane's dispatcher will do
                    if !matches!(packet.body, Body::Fragment { .. }) || packet.header.message != 1 {
                        return;
                    }
                    if let Some(jar) = self.cookies.as_mut() {
                        let id = packet.header.handshake_id;
                        if !jar.check(self.now, &i_addr(), &id, &packet.header.token) {
                            let token = jar.make(self.now, &i_addr(), &id);
                            let reply = Packet {
                                header: Header {
                                    message: 1,
                                    handshake_id: id,
                                    token,
                                },
                                body: Body::Cookie,
                            };
                            self.in_flight.push((
                                self.now + self.latency,
                                Dir::ToInitiator,
                                reply.to_vec(),
                            ));
                            return;
                        }
                        self.token = packet.header.token;
                    }
                    let mut responder = HandshakeTransport::responder(
                        packet.header.handshake_id,
                        Config::default(),
                        ReassemblyBudget::new(usize::MAX),
                        self.now,
                    );
                    assert!(responder.add_endpoint(i_addr(), self.token));
                    self.responder = Some(responder);
                }
                if packet.header.handshake_id == self.initiator.handshake_id() {
                    self.responder_received += bytes.len() as u64;
                }
                if packet.header.token == self.token {
                    self.validated = true;
                }
                let responder = self.responder.as_mut().unwrap();
                if let Some(received) = responder.handle_packet(i_addr(), &bytes, self.now) {
                    if received.message == 1 {
                        responder.send(self.messages[1].clone(), self.now);
                    }
                    self.received_by_responder.push(received);
                }
            }
        }
    }

    fn finished(&self) -> bool {
        let responder_done = self.responder.as_ref().is_some_and(|r| r.is_done());
        (self.initiator.is_done() && responder_done) || self.initiator.has_failed()
    }

    /// Run until both sides are done or the initiator gave up. Returns the
    /// time it took.
    fn run(&mut self) -> Duration {
        for _ in 0..1_000_000 {
            self.flush();
            if self.finished() {
                return self.now - self.start;
            }
            let next_packet = self.in_flight.iter().map(|(t, _, _)| *t).min();
            let next = [
                next_packet,
                self.initiator.next_deadline(),
                self.responder.as_ref().and_then(|r| r.next_deadline()),
            ]
            .into_iter()
            .flatten()
            .min()
            .expect("deadlock: nothing in flight and no timers");
            self.now = self.now.max(next);
            // deliver everything due, in arrival order
            self.in_flight.sort_by_key(|(t, _, _)| *t);
            let due = self
                .in_flight
                .iter()
                .take_while(|(t, _, _)| *t <= self.now)
                .count();
            let packets: Vec<_> = self.in_flight.drain(..due).collect();
            for (_, dir, bytes) in packets {
                self.deliver(dir, bytes);
            }
            self.initiator.handle_timeout(self.now);
            if let Some(r) = self.responder.as_mut() {
                r.handle_timeout(self.now);
            }
        }
        panic!("simulation didn't finish");
    }

    fn assert_complete(&self) {
        assert!(self.initiator.is_done(), "initiator not done");
        assert!(
            self.responder.as_ref().unwrap().is_done(),
            "responder not done"
        );
        let by_responder: Vec<_> = self
            .received_by_responder
            .iter()
            .map(|r| (r.message, &r.data))
            .collect();
        assert_eq!(
            by_responder,
            [(1, &self.messages[0]), (3, &self.messages[2])]
        );
        assert_eq!(self.received_by_initiator.len(), 1);
        assert_eq!(self.received_by_initiator[0].data, self.messages[1]);
    }
}

#[test]
fn lossless() {
    let mut sim = Sim::paranoid();
    let took = sim.run();
    sim.assert_complete();
    // messages 1, 2 and 3 plus the final ACK: four one-way trips of 20 ms
    assert_eq!(took, Duration::from_millis(80));
    // nothing was retransmitted: every fragment once, plus one ACK
    let fragments = |n: usize| fragment_count(n, FRAGMENT_PAYLOAD) as u64;
    assert_eq!(
        sim.sent[Dir::ToResponder as usize],
        fragments(32_000) + fragments(8_000)
    );
    assert_eq!(sim.sent[Dir::ToInitiator as usize], fragments(41_000) + 1);
}

#[test]
fn tiny_and_empty_messages() {
    let mut sim = Sim::new([0, 1, 0]);
    sim.run();
    sim.assert_complete();
}

#[test]
fn large_messages() {
    // up to the largest message accepted
    let max = Config::default().max_message;
    let mut sim = Sim::new([max - 1000, max, max / 2]);
    sim.run();
    sim.assert_complete();
}

#[test]
fn random_loss() {
    for seed in 1..=20u64 {
        let mut sim = Sim::paranoid();
        sim.rng = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        sim.loss = 0.2;
        sim.run();
        sim.assert_complete();
    }
}

#[test]
fn heavy_loss() {
    let mut completed = 0;
    for seed in 1..=20u64 {
        let mut sim = Sim::paranoid();
        sim.rng = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        sim.loss = 0.5;
        sim.run();
        if !sim.initiator.has_failed() {
            sim.assert_complete();
            completed += 1;
        }
    }
    // half of all packets lost in both directions, and still all of them
    // make it within the 30 seconds
    assert_eq!(completed, 20);
}

#[test]
fn duplicates_and_reordering() {
    for seed in 1..=10u64 {
        let mut sim = Sim::paranoid();
        sim.rng = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        sim.duplicate = 0.3;
        sim.jitter = Duration::from_millis(30);
        sim.loss = 0.05;
        sim.run();
        sim.assert_complete();
    }
}

#[test]
fn single_lost_fragment_is_recovered_by_ack() {
    let mut sim = Sim::paranoid();
    let mut dropped = false;
    sim.drop = Some(Box::new(move |dir, p, _| {
        let hit = dir == Dir::ToInitiator
            && matches!(p.body, Body::Fragment { index: 5, .. })
            && !dropped;
        dropped |= hit;
        hit
    }));
    let took = sim.run();
    sim.assert_complete();
    // the ACK after 10 ms of silence triggers the retransmission, long
    // before the 500 ms timeout
    assert!(took < Duration::from_millis(150), "took {took:?}");
}

#[test]
fn responder_waits_for_address_proof() {
    // everything from the responder is lost for the first 2 seconds
    let mut sim = Sim::paranoid();
    sim.drop = Some(Box::new(|dir, _, elapsed| {
        dir == Dir::ToInitiator && elapsed < Duration::from_secs(2)
    }));
    sim.run();
    sim.assert_complete();
    assert!(sim.validated);
}

#[test]
fn spoofed_acks_are_ignored() {
    let start = Instant::now();
    let mut r = HandshakeTransport::responder(
        [7; 8],
        Config::default(),
        ReassemblyBudget::new(usize::MAX),
        start,
    );
    r.add_endpoint(i_addr(), [9; 16]);
    let msg1 = Packet {
        header: Header {
            message: 1,
            handshake_id: [7; 8],
            token: NO_TOKEN,
        },
        body: Body::Fragment {
            index: 0,
            count: 1,
            payload: &[1; 1000],
        },
    }
    .to_vec();
    assert!(r.handle_packet(i_addr(), &msg1, start).is_some());
    r.send(vec![2; 1000], start);
    assert!(r.poll_transmit().is_some());
    assert!(r.poll_transmit().is_none());
    // an attacker without the token claims nothing arrived
    let ack = |token| {
        Packet {
            header: Header {
                message: 2,
                handshake_id: [7; 8],
                token,
            },
            body: Body::Ack {
                count: 1,
                bitmap: &[0],
            },
        }
        .to_vec()
    };
    r.handle_packet(i_addr(), &ack(NO_TOKEN), start);
    r.handle_packet(i_addr(), &ack([8; 16]), start);
    assert!(
        r.poll_transmit().is_none(),
        "spoofed ACK triggered a retransmission"
    );
    // the real initiator's ACK that shows nothing new doesn't either: the
    // timer does
    r.handle_packet(i_addr(), &ack([9; 16]), start);
    assert!(r.poll_transmit().is_none());
    r.handle_timeout(start + Config::default().initial_rto);
    assert!(r.poll_transmit().is_some());
}

/// However many acknowledgements arrive, with valid tokens or spoofed
/// from a candidate's address, they don't make us send more: ones without
/// progress send nothing, and those with progress at most one round per
/// timeout, which only shrinks. The timer and `MAX_COPIES` bound the rest.
#[test]
fn acknowledgements_pull_no_floods() {
    let start = Instant::now();
    let mut r = HandshakeTransport::responder(
        [7; 8],
        Config::default(),
        ReassemblyBudget::new(usize::MAX),
        start,
    );
    r.add_endpoint(i_addr(), [9; 16]);
    let msg1 = Packet {
        header: Header {
            message: 1,
            handshake_id: [7; 8],
            token: [9; 16],
        },
        body: Body::Fragment {
            index: 0,
            count: 1,
            payload: &[1; 1000],
        },
    }
    .to_vec();
    assert!(r.handle_packet(i_addr(), &msg1, start).is_some());
    // message 2 of 30 fragments, all sent once
    r.send(vec![2; 30 * FRAGMENT_PAYLOAD], start);
    let mut sent = 0;
    while r.poll_transmit().is_some() {
        sent += 1;
    }
    assert_eq!(sent, 30);
    let ack = |bitmap: &[u8]| {
        Packet {
            header: Header {
                message: 2,
                handshake_id: [7; 8],
                token: [9; 16],
            },
            body: Body::Ack { count: 30, bitmap },
        }
        .to_vec()
    };
    // a thousand ACKs claiming nothing arrived: nothing goes
    for _ in 0..1000 {
        r.handle_packet(i_addr(), &ack(&[0; 4]), start);
    }
    assert!(r.poll_transmit().is_none());
    // ACKs with progress, one more fragment each, all at once: one round
    // of what's missing
    let mut sent = 0;
    for n in 1..30usize {
        let mut bitmap = [0u8; 4];
        for i in 0..n {
            bitmap[i / 8] |= 1 << (i % 8);
        }
        r.handle_packet(i_addr(), &ack(&bitmap), start + Duration::from_millis(1));
        while r.poll_transmit().is_some() {
            sent += 1;
        }
    }
    assert_eq!(sent, 29);
}

#[test]
fn cookie_round_trip() {
    let mut sim = Sim::paranoid();
    sim.cookies = Some(TokenJar::new(sim.start));
    let took = sim.run();
    sim.assert_complete();
    // one extra round trip for the cookie
    assert_eq!(took, Duration::from_millis(120));
    // message 1 was sent exactly twice, despite one cookie per fragment
    let fragments = |n: usize| fragment_count(n, FRAGMENT_PAYLOAD) as u64;
    assert_eq!(
        sim.sent[Dir::ToResponder as usize],
        2 * fragments(32_000) + fragments(8_000)
    );
}

#[test]
fn gives_up_after_timeout() {
    let mut sim = Sim::paranoid();
    sim.loss = 1.0;
    let took = sim.run();
    assert!(sim.initiator.has_failed());
    assert_eq!(took, Config::default().give_up);
    assert_eq!(sim.initiator.next_deadline(), None);
    assert!(sim.initiator.poll_transmit().is_none());
}

#[test]
fn confirmation_replaces_lost_ack() {
    let mut sim = Sim::paranoid();
    // the ACK for message 3 never arrives
    sim.drop = Some(Box::new(|dir, p, _| {
        dir == Dir::ToInitiator && p.header.message == 3
    }));
    // run until the responder is done, then confirm through "data"
    for _ in 0..100 {
        sim.flush();
        if sim.responder.as_ref().is_some_and(|r| r.is_done()) {
            break;
        }
        let next = sim.in_flight.iter().map(|(t, _, _)| *t).min().unwrap();
        sim.now = next;
        sim.in_flight.sort_by_key(|(t, _, _)| *t);
        let due = sim
            .in_flight
            .iter()
            .take_while(|(t, _, _)| *t <= sim.now)
            .count();
        for (_, dir, bytes) in sim.in_flight.drain(..due).collect::<Vec<_>>() {
            sim.deliver(dir, bytes);
        }
    }
    assert!(!sim.initiator.is_done());
    sim.initiator.confirm();
    assert!(sim.initiator.is_done());
    assert!(sim.initiator.poll_transmit().is_none());
}

fn fragment_of(id: u8, index: u16, count: u16, payload: &[u8]) -> Vec<u8> {
    Packet {
        header: Header {
            message: 1,
            handshake_id: [id; 8],
            token: NO_TOKEN,
        },
        body: Body::Fragment {
            index,
            count,
            payload,
        },
    }
    .to_vec()
}

#[test]
fn rejects_oversized_messages() {
    let start = Instant::now();
    let config = Config {
        max_message: 2 * FRAGMENT_PAYLOAD,
        ..Config::default()
    };
    let responder = |id| {
        let mut r = HandshakeTransport::responder(
            [id; 8],
            config.clone(),
            ReassemblyBudget::new(usize::MAX),
            start,
        );
        r.add_endpoint(i_addr(), [9; 16]);
        r
    };
    // more fragments than the smallest fragments could fill
    let mut r = responder(1);
    assert!(
        r.handle_packet(i_addr(), &fragment_of(1, 5, 6, &[1; 10]), start)
            .is_none()
    );
    assert_eq!(r.reassembly_bytes(), 0);
    // three fragments fit, but not with the largest size
    let mut r = responder(2);
    let full = [1; FRAGMENT_PAYLOAD];
    assert!(
        r.handle_packet(i_addr(), &fragment_of(2, 0, 3, &full), start)
            .is_none()
    );
    assert!(
        r.handle_packet(i_addr(), &fragment_of(2, 1, 3, &full), start)
            .is_none()
    );
    assert!(
        r.handle_packet(i_addr(), &fragment_of(2, 0, 3, &[1; 600]), start)
            .is_none()
    );
    assert!(
        r.handle_packet(i_addr(), &fragment_of(2, 1, 3, &[1; 600]), start)
            .is_none()
    );
    let message = r.handle_packet(i_addr(), &fragment_of(2, 2, 3, &[1; 10]), start);
    assert_eq!(message.unwrap().data.len(), 1210);
    let mut r = responder(3);
    assert!(
        r.handle_packet(i_addr(), &fragment_of(3, 0, 1, &[1; 10]), start)
            .is_some()
    );
}

/// A responder's messages draw from the shared budget, by what arrived:
/// fragments beyond it are dropped, and dropping the handshake returns
/// what it took.
#[test]
fn incoming_fragments_are_charged_to_the_budget() {
    let start = Instant::now();
    let budget = ReassemblyBudget::new(2500);
    let mut r = HandshakeTransport::responder([1; 8], Config::default(), budget.clone(), start);
    r.add_endpoint(i_addr(), [9; 16]);
    // announced: 4 fragments of 1000 bytes, charged: what arrives
    assert!(
        r.handle_packet(i_addr(), &fragment_of(1, 0, 4, &[1; 1000]), start)
            .is_none()
    );
    assert_eq!(budget.used(), 1000);
    assert!(
        r.handle_packet(i_addr(), &fragment_of(1, 1, 4, &[1; 1000]), start)
            .is_none()
    );
    // no room for a third
    assert!(
        r.handle_packet(i_addr(), &fragment_of(1, 2, 4, &[1; 1000]), start)
            .is_none()
    );
    assert_eq!(budget.used(), 2000);
    assert_eq!(r.reassembly_bytes(), 2000);
    // a complete message no longer counts
    let mut small = HandshakeTransport::responder([2; 8], Config::default(), budget.clone(), start);
    small.add_endpoint(i_addr(), [9; 16]);
    let message = small.handle_packet(i_addr(), &fragment_of(2, 0, 1, &[2; 50]), start);
    assert_eq!(message.unwrap().data, [2; 50]);
    assert_eq!(budget.used(), 2000);
    drop(r);
    assert_eq!(budget.used(), 0);
}

/// Message 3 before message 2 was sent is dropped: completing it would end
/// the timeout of a handshake that can't finish, and keep it forever.
#[test]
fn early_message_3_is_ignored() {
    let start = Instant::now();
    let token = [9; 16];
    let mut r = HandshakeTransport::responder(
        [1; 8],
        Config::default(),
        ReassemblyBudget::new(usize::MAX),
        start,
    );
    r.add_endpoint(i_addr(), token);
    // the first fragment of a message 1 that never completes
    assert!(
        r.handle_packet(i_addr(), &fragment_of(1, 0, 2, &[1; 10]), start)
            .is_none()
    );
    let message_3 = Packet {
        header: Header {
            message: 3,
            handshake_id: [1; 8],
            token,
        },
        body: Body::Fragment {
            index: 0,
            count: 1,
            payload: &[3; 10],
        },
    }
    .to_vec();
    assert!(r.handle_packet(i_addr(), &message_3, start).is_none());
    assert!(!r.is_done());
    r.handle_timeout(start + Config::default().give_up);
    assert!(r.has_failed());
}

/// All fragments of a message but the last have the same size, which may
/// be smaller than the largest; the last one is no larger. The first
/// fragment that arrives decides, whatever order they come in.
#[test]
fn reassembles_smaller_fragments() {
    let start = Instant::now();
    let message: Vec<u8> = (0..2000u32).map(|i| i as u8).collect();
    let chunks: Vec<&[u8]> = message.chunks(700).collect();
    assert_eq!(chunks.len(), 3);
    for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0]] {
        let mut r = HandshakeTransport::responder(
            [4; 8],
            Config::default(),
            ReassemblyBudget::new(usize::MAX),
            start,
        );
        r.add_endpoint(i_addr(), [9; 16]);
        let mut received = None;
        for i in order {
            let packet = fragment_of(4, i, 3, chunks[usize::from(i)]);
            if let Some(m) = r.handle_packet(i_addr(), &packet, start) {
                received = Some(m.data);
            }
        }
        assert_eq!(received.as_deref(), Some(&message[..]));
    }

    // inconsistent sizes: the first fragment that arrives counts
    let mut r = HandshakeTransport::responder(
        [5; 8],
        Config::default(),
        ReassemblyBudget::new(usize::MAX),
        start,
    );
    r.add_endpoint(i_addr(), [9; 16]);
    let send = |r: &mut HandshakeTransport, index, payload: &[u8]| {
        r.handle_packet(i_addr(), &fragment_of(5, index, 3, payload), start)
    };
    assert!(send(&mut r, 2, &[1; 650]).is_none());
    // smaller than the last fragment
    assert!(send(&mut r, 0, &[1; 600]).is_none());
    assert!(send(&mut r, 0, &[1; 700]).is_none());
    // not the size of fragment 0
    assert!(send(&mut r, 1, &[1; 800]).is_none());
    let m = send(&mut r, 1, &[1; 700]).unwrap();
    assert_eq!(m.data.len(), 2050);

    // fragments but the last one can't be tiny, and the last one of
    // several can't be empty
    for (index, len) in [(0, MIN_FRAGMENT_PAYLOAD - 1), (2, 0)] {
        let packet = fragment_of(6, index, 3, &vec![1; len]);
        assert!(Packet::parse(&packet).is_none());
    }
}

#[test]
fn foreign_handshake_ids_are_ignored() {
    let start = Instant::now();
    let mut i = HandshakeTransport::initiator(
        [7; 8],
        vec![1; 100],
        vec![r_addr()],
        Config::default(),
        start,
    );
    let foreign = Packet {
        header: Header {
            message: 2,
            handshake_id: [8; 8],
            token: [9; 16],
        },
        body: Body::Fragment {
            index: 0,
            count: 1,
            payload: &[2; 10],
        },
    }
    .to_vec();
    assert!(i.handle_packet(r_addr(), &foreign, start).is_none());
    // message 1 is still unacknowledged
    assert!(i.poll_transmit().is_some());
}

/// The initiator's path through a relay, as the responder sees it.
fn i_relay() -> Endpoint {
    Endpoint::Relay {
        relay: "fd00::5".parse().unwrap(),
        peer: "fd00::1".parse().unwrap(),
    }
}

/// Two paths between an initiator and a responder: 0 is direct, 1 goes
/// through a relay.
struct TwoPaths {
    now: Instant,
    initiator: HandshakeTransport,
    responder: HandshakeTransport,
    messages: [Vec<u8>; 3],
    /// Received by the initiator and the responder.
    received: [Vec<u8>; 3],
    /// Packets sent towards the initiator / the responder, by path.
    sent: [[u64; 2]; 2],
}

const PATH_TOKENS: [Token; 2] = [[9; 16], [10; 16]];

impl TwoPaths {
    fn new() -> TwoPaths {
        Self::with_preferred(&[r_addr(), r_relay()])
    }

    fn with_preferred(preferred: &[Endpoint]) -> TwoPaths {
        let now = Instant::now();
        let messages = [message(5000, 1), message(7000, 2), message(3000, 3)];
        TwoPaths {
            now,
            initiator: HandshakeTransport::initiator_with(
                [7; 8],
                messages[0].clone(),
                vec![r_addr(), r_relay()],
                preferred,
                FRAGMENT_PAYLOAD,
                Config::default(),
                now,
            ),
            responder: HandshakeTransport::responder(
                [7; 8],
                Config::default(),
                ReassemblyBudget::new(usize::MAX),
                now,
            ),
            messages,
            received: Default::default(),
            sent: [[0; 2]; 2],
        }
    }

    /// Exchange packets until there are none left; `keep` decides which
    /// arrive: (towards the responder, path, packet).
    fn pump(&mut self, mut keep: impl FnMut(bool, usize, &Packet) -> bool) {
        for _ in 0..1000 {
            let mut any = false;
            while let Some((to, bytes)) = self.initiator.poll_transmit() {
                any = true;
                let path = usize::from(to != r_addr());
                assert_eq!(to, [r_addr(), r_relay()][path]);
                self.sent[1][path] += 1;
                if !keep(true, path, &Packet::parse(&bytes).unwrap()) {
                    continue;
                }
                let src = [i_addr(), i_relay()][path];
                if !self.responder.has_endpoint(&src) {
                    // what the control thread does for message 1 on a new path
                    let packet = Packet::parse(&bytes).unwrap();
                    if packet.header.message != 1 {
                        continue;
                    }
                    self.responder.add_endpoint(src, PATH_TOKENS[path]);
                }
                if let Some(r) = self.responder.handle_packet(src, &bytes, self.now) {
                    if r.message == 1 {
                        self.responder.send(self.messages[1].clone(), self.now);
                    }
                    self.received[usize::from(r.message) - 1] = r.data;
                }
            }
            while let Some((to, bytes)) = self.responder.poll_transmit() {
                any = true;
                let path = usize::from(to != i_addr());
                assert_eq!(to, [i_addr(), i_relay()][path]);
                self.sent[0][path] += 1;
                if !keep(false, path, &Packet::parse(&bytes).unwrap()) {
                    continue;
                }
                let src = [r_addr(), r_relay()][path];
                if let Some(r) = self.initiator.handle_packet(src, &bytes, self.now) {
                    self.initiator.send(self.messages[2].clone(), self.now);
                    self.received[1] = r.data;
                }
            }
            if !any {
                return;
            }
            self.now += Duration::from_millis(20);
            self.initiator.handle_timeout(self.now);
            self.responder.handle_timeout(self.now);
        }
        panic!("didn't settle");
    }

    fn assert_complete(&self) {
        assert!(self.initiator.is_done() && self.responder.is_done());
        assert_eq!(self.received, self.messages);
    }
}

#[test]
fn message_1_goes_to_all_paths_and_the_first_answer_locks() {
    let mut t = TwoPaths::new();
    // the direct path doesn't work
    t.pump(|_, path, _| path == 1);
    t.assert_complete();
    assert_eq!(t.initiator.endpoint(), Some(r_relay()));
    assert_eq!(t.responder.endpoint(), Some(i_relay()));
    // message 1 went both ways once; after the answer, only the relay
    let fragments = fragment_count(5000, FRAGMENT_PAYLOAD) as u64;
    assert_eq!(t.sent[1][0], fragments);
    assert_eq!(
        t.sent[1][1],
        fragments + fragment_count(3000, FRAGMENT_PAYLOAD) as u64
    );
}

/// With a relay among the paths, all three messages use the smaller
/// fragments, on every path: the responder follows the initiator.
#[test]
fn relayed_handshakes_use_smaller_fragments() {
    let mut t = TwoPaths::new();
    let mut sizes = [[0usize; 2]; 3];
    t.pump(|_, _, p| {
        if let Body::Fragment {
            index,
            count,
            payload,
        } = p.body
        {
            let m = usize::from(p.header.message) - 1;
            let last = usize::from(index + 1 == count);
            sizes[m][last] = sizes[m][last].max(payload.len());
        }
        true
    });
    t.assert_complete();
    for size in sizes {
        assert_eq!(size[0], RELAYED_FRAGMENT_PAYLOAD);
        assert!(size[1] <= RELAYED_FRAGMENT_PAYLOAD);
    }

    // direct paths only: the largest fragments
    let mut sim = Sim::new([5000, 7000, 3000]);
    sim.drop = Some(Box::new(|_, p, _| {
        if let Body::Fragment {
            index,
            count,
            payload,
        } = p.body
        {
            assert!(index + 1 == count || payload.len() == FRAGMENT_PAYLOAD);
        }
        false
    }));
    sim.run();
    sim.assert_complete();
}

#[test]
fn messages_are_combined_from_all_paths() {
    let mut t = TwoPaths::new();
    // each path loses every other fragment, in a different phase, until
    // the handshake is locked
    t.pump(|_, path, p| match p.body {
        Body::Fragment { index, .. } if p.header.message < 3 => usize::from(index) % 2 == path,
        _ => true,
    });
    t.assert_complete();
}

#[test]
fn responder_answers_every_path_and_locks_to_the_first_proof() {
    let mut t = TwoPaths::new();
    // message 1 arrives on both paths; the initiator only hears the
    // responder through the relay
    t.pump(|to_responder, path, _| to_responder || path == 1);
    t.assert_complete();
    // message 2 went out on both paths (within each one's limit), and the
    // rest only through the relay
    assert!(t.sent[0][0] > 0);
    assert_eq!(t.responder.endpoint(), Some(i_relay()));
}

#[test]
fn responder_amplification_limit_is_per_path() {
    let start = Instant::now();
    let mut r = HandshakeTransport::responder(
        [7; 8],
        Config::default(),
        ReassemblyBudget::new(usize::MAX),
        start,
    );
    r.add_endpoint(i_addr(), PATH_TOKENS[0]);
    let msg1 = |index, payload: &[u8]| {
        Packet {
            header: Header {
                message: 1,
                handshake_id: [7; 8],
                token: NO_TOKEN,
            },
            body: Body::Fragment {
                index,
                count: 2,
                payload,
            },
        }
        .to_vec()
    };
    // almost all of message 1 comes directly, a tiny last fragment through
    // the relay
    r.handle_packet(i_addr(), &msg1(0, &[1; FRAGMENT_PAYLOAD]), start);
    r.add_endpoint(i_relay(), PATH_TOKENS[1]);
    let small = msg1(1, &[1; 10]);
    assert!(r.handle_packet(i_relay(), &small, start).is_some());
    r.send(vec![2; 20_000], start);
    let mut sent = [0u64; 2];
    while let Some((to, bytes)) = r.poll_transmit() {
        sent[usize::from(to == i_relay())] += bytes.len() as u64;
    }
    let budget = |received: usize| 3 * received as u64;
    assert!(sent[0] > 0 && sent[0] <= budget(HEADER_LEN + 4 + FRAGMENT_PAYLOAD));
    assert!(sent[1] <= budget(small.len()));
}

#[test]
fn cookies_dont_lock_and_only_affect_their_path() {
    let start = Instant::now();
    let mut i = HandshakeTransport::initiator(
        [7; 8],
        vec![1; 100],
        vec![r_addr(), r_relay()],
        Config::default(),
        start,
    );
    while i.poll_transmit().is_some() {}
    let cookie = Packet {
        header: Header {
            message: 1,
            handshake_id: [7; 8],
            token: [5; 16],
        },
        body: Body::Cookie,
    }
    .to_vec();
    i.handle_packet(r_relay(), &cookie, start);
    assert!(!i.is_locked());
    // message 1 again, with the token, to that path only
    let (to, bytes) = i.poll_transmit().unwrap();
    assert_eq!(to, r_relay());
    assert_eq!(Packet::parse(&bytes).unwrap().header.token, [5; 16]);
    assert!(i.poll_transmit().is_none());
    // a COOKIE is easy to spoof: later ones only change the token, and
    // send nothing again
    for t in 6..100u8 {
        let mut again = Packet::parse(&cookie).unwrap();
        again.header.token = [t; 16];
        i.handle_packet(r_relay(), &again.to_vec(), start);
        assert!(i.poll_transmit().is_none());
    }
}

/// Only an acknowledgement of the message we're sending is an answer that
/// locks the initiator onto a path.
#[test]
fn only_current_acks_lock() {
    let start = Instant::now();
    let mut i = HandshakeTransport::initiator(
        [7; 8],
        vec![1; 100],
        vec![r_addr(), r_relay()],
        Config::default(),
        start,
    );
    while i.poll_transmit().is_some() {}
    let ack = |message, count| {
        Packet {
            header: Header {
                message,
                handshake_id: [7; 8],
                token: [5; 16],
            },
            body: Body::Ack {
                count,
                bitmap: &[0],
            },
        }
        .to_vec()
    };
    i.handle_packet(r_relay(), &ack(2, 1), start);
    i.handle_packet(r_relay(), &ack(1, 3), start);
    assert!(!i.is_locked());
    i.handle_packet(r_addr(), &ack(1, 1), start);
    assert!(i.is_locked());
}

/// Dec 18 review: someone at a candidate's address (here: the relay path,
/// which doesn't reach the responder) sees fragment 0 and forges an ACK of
/// message 1. The initiator locks to it, but message 2 comes through the
/// direct path: message 3 and the tunnel must go there, and only the
/// locked path may acknowledge message 3.
#[test]
fn forged_ack_of_message_1_doesnt_take_message_3() {
    let mut t = TwoPaths::new();
    let packet = |message, count: u16, bitmap: &[u8]| {
        Packet {
            header: Header {
                message,
                handshake_id: [7; 8],
                token: [5; 16],
            },
            body: Body::Ack { count, bitmap },
        }
        .to_vec()
    };
    // message 1 reaches the responder directly; its answer is late
    t.pump(|to_responder, path, _| to_responder && path == 0);
    assert_eq!(t.received[0], t.messages[0]);
    assert!(!t.initiator.is_locked());
    let count = fragment_count(5000, t.initiator.fragment_payload()) as u16;
    let none = vec![0; usize::from(count).div_ceil(8)];
    t.initiator
        .handle_packet(r_relay(), &packet(1, count, &none), t.now);
    assert_eq!(t.initiator.endpoint(), Some(r_relay()));
    // the relay path carries nothing, and message 3 doesn't arrive yet;
    // the responder sends message 2 again once its timer expires
    while t.received[1].is_empty() && !t.initiator.has_failed() {
        t.now += Duration::from_millis(100);
        t.initiator.handle_timeout(t.now);
        t.responder.handle_timeout(t.now);
        t.pump(|to_responder, path, p| path == 0 && !(to_responder && p.header.message == 3));
    }
    assert_eq!(t.received[1], t.messages[1]);
    assert_eq!(t.initiator.endpoint(), Some(r_addr()));
    // a forged ACK of all of message 3 from the relay path confirms nothing
    let count = fragment_count(3000, t.initiator.fragment_payload()) as u16;
    let all = vec![0xff; usize::from(count).div_ceil(8)];
    t.initiator
        .handle_packet(r_relay(), &packet(3, count, &all), t.now);
    assert!(!t.initiator.is_done());
    while !t.initiator.is_done() && !t.initiator.has_failed() {
        t.now += Duration::from_millis(100);
        t.initiator.handle_timeout(t.now);
        t.responder.handle_timeout(t.now);
        t.pump(|_, path, _| path == 0);
    }
    t.assert_complete();
    assert_eq!(t.initiator.endpoint(), Some(r_addr()));
    assert_eq!(t.responder.endpoint(), Some(i_addr()));
}

#[test]
fn tokens_are_fixed_once_message_2_arrives() {
    let start = Instant::now();
    let mut i = HandshakeTransport::initiator(
        [7; 8],
        vec![1; 100],
        vec![r_addr(), r_relay()],
        Config::default(),
        start,
    );
    while i.poll_transmit().is_some() {}
    let packet = |token, body| {
        Packet {
            header: Header {
                message: if matches!(body, Body::Cookie) { 1 } else { 2 },
                handshake_id: [7; 8],
                token,
            },
            body,
        }
        .to_vec()
    };
    let fragment = |index| Body::Fragment {
        index,
        count: 3,
        payload: &[2; FRAGMENT_PAYLOAD],
    };
    i.handle_packet(r_addr(), &packet([5; 16], fragment(0)), start);
    assert_eq!(i.endpoint(), Some(r_addr()));
    // a different token on the locked path, or a late cookie: ignored
    i.handle_packet(r_addr(), &packet([6; 16], fragment(1)), start);
    i.handle_packet(r_addr(), &packet([6; 16], Body::Cookie), start);
    i.handle_timeout(start + Duration::from_millis(20));
    let (to, ack) = i.poll_transmit().unwrap();
    assert_eq!(to, r_addr());
    let ack = Packet::parse(&ack).unwrap();
    assert_eq!(ack.header.token, [5; 16]);
    assert_eq!(
        ack.body,
        Body::Ack {
            count: 3,
            bitmap: &[0b001]
        }
    );
    // other paths may still deliver fragments
    i.handle_packet(r_relay(), &packet([7; 16], fragment(1)), start);
    i.handle_timeout(start + Duration::from_millis(40));
    let (_, ack) = i.poll_transmit().unwrap();
    assert_eq!(
        Packet::parse(&ack).unwrap().body,
        Body::Ack {
            count: 3,
            bitmap: &[0b011]
        }
    );
}

/// Only the preferred path gets all of a large message 1, the other one
/// its first fragment; an answer there locks and gets the rest.
#[test]
fn large_message_1_goes_in_full_only_to_preferred_paths() {
    let mut t = TwoPaths::with_preferred(&[r_addr()]);
    let mut first_round = [Vec::new(), Vec::new()];
    let mut answered = false;
    // the preferred direct path doesn't work
    t.pump(|to_responder, path, p| {
        if to_responder
            && !answered
            && let Body::Fragment { index, .. } = p.body
        {
            first_round[path].push(index);
        }
        answered |= !to_responder && path == 1;
        path == 1
    });
    t.assert_complete();
    assert_eq!(t.initiator.endpoint(), Some(r_relay()));
    let fragments = fragment_count(5000, RELAYED_FRAGMENT_PAYLOAD) as u16;
    assert!(fragments > FULL_FRAGMENTS as u16);
    assert_eq!(first_round[0], (0..fragments).collect::<Vec<_>>());
    assert_eq!(first_round[1], vec![0]);
    // message 1 went to the relay once in total, then message 3
    assert_eq!(t.sent[1][0], u64::from(fragments));
    assert_eq!(
        t.sent[1][1],
        u64::from(fragments) + fragment_count(3000, RELAYED_FRAGMENT_PAYLOAD) as u64
    );
}

/// Without any answer, retransmissions repeat only fragment 0 on paths
/// that aren't preferred; a cookie there asks for fragment 0 again.
#[test]
fn unpreferred_paths_only_ever_get_fragment_0_before_an_answer() {
    let start = Instant::now();
    let mut i = HandshakeTransport::initiator_with(
        [7; 8],
        vec![1; 5000],
        vec![r_addr(), r_relay()],
        &[r_relay()],
        FRAGMENT_PAYLOAD,
        Config::default(),
        start,
    );
    let fragments = fragment_count(5000, RELAYED_FRAGMENT_PAYLOAD);
    let drain = |i: &mut HandshakeTransport| {
        let mut sent = [Vec::new(), Vec::new()];
        while let Some((to, bytes)) = i.poll_transmit() {
            let Body::Fragment { index, .. } = Packet::parse(&bytes).unwrap().body else {
                panic!("not a fragment");
            };
            sent[usize::from(to == r_relay())].push(index);
        }
        sent
    };
    let all: Vec<u16> = (0..fragments as u16).collect();
    assert_eq!(drain(&mut i), [vec![0], all.clone()]);
    let mut now = start;
    for _ in 0..3 {
        now = i.next_deadline().unwrap();
        i.handle_timeout(now);
        assert_eq!(drain(&mut i), [vec![0], all.clone()]);
    }
    let cookie = Packet {
        header: Header {
            message: 1,
            handshake_id: [7; 8],
            token: [5; 16],
        },
        body: Body::Cookie,
    }
    .to_vec();
    i.handle_packet(r_addr(), &cookie, now);
    assert!(!i.is_locked());
    assert_eq!(drain(&mut i), [vec![0], vec![]]);
}

/// A message 1 of at most two fragments goes to every path in full.
#[test]
fn small_message_1_goes_to_all_paths_in_full() {
    let start = Instant::now();
    let mut i = HandshakeTransport::initiator_with(
        [7; 8],
        vec![1; 2000],
        vec![r_addr(), r_relay()],
        &[],
        FRAGMENT_PAYLOAD,
        Config::default(),
        start,
    );
    let mut sent = [0; 2];
    while let Some((to, _)) = i.poll_transmit() {
        sent[usize::from(to == r_relay())] += 1;
    }
    assert_eq!(sent, [2, 2]);
}

/// A WebSocket connection added to an initiator's handshake gets message 1
/// in full right away, even a large one that only the preferred paths get
/// in full otherwise; not once the handshake is locked.
#[test]
fn candidates_get_message_1_in_full() {
    let start = Instant::now();
    let large = vec![1; FRAGMENT_PAYLOAD * (FULL_FRAGMENTS + 2)];
    let stream = Endpoint::Stream(crate::dataplane::endpoint::StreamId(3));
    let mut i = HandshakeTransport::initiator_with(
        [7; 8],
        large,
        vec![r_addr()],
        &[],
        FRAGMENT_PAYLOAD,
        Config::default(),
        start,
    );
    while i.poll_transmit().is_some() {}
    assert!(i.add_candidate(stream));
    assert!(!i.add_candidate(stream), "only once");
    let mut fragments = Vec::new();
    while let Some((to, bytes)) = i.poll_transmit() {
        assert_eq!(to, stream);
        fragments.push(bytes);
    }
    assert_eq!(fragments.len(), FULL_FRAGMENTS + 2);
    assert_eq!(i.endpoints().count(), 2);

    let mut locked = HandshakeTransport::initiator(
        [7; 8],
        vec![1; 100],
        vec![r_addr()],
        Config::default(),
        start,
    );
    while locked.poll_transmit().is_some() {}
    let message_2 = Packet {
        header: Header {
            message: 2,
            handshake_id: [7; 8],
            token: [5; 16],
        },
        body: Body::Fragment {
            index: 0,
            count: 2,
            payload: &[2; FRAGMENT_PAYLOAD],
        },
    }
    .to_vec();
    locked.handle_packet(r_addr(), &message_2, start);
    assert!(locked.is_locked());
    assert!(!locked.add_candidate(stream));
}

/// A candidate that acknowledges message 1 and then stays quiet doesn't
/// hold the handshake until it gives up: after `answer_wait`, it fails
/// on that path, which the owner then leaves out (and after twice that
/// for one that only seems to answer).
#[test]
fn a_quiet_acknowledger_is_given_up() {
    let start = Instant::now();
    let config = Config::default();
    let mut i = HandshakeTransport::initiator(
        [7; 8],
        vec![1; 100],
        vec![r_addr(), r_relay()],
        config.clone(),
        start,
    );
    while i.poll_transmit().is_some() {}
    let ack = Packet {
        header: Header {
            message: 1,
            handshake_id: [7; 8],
            token: [5; 16],
        },
        body: Body::Ack {
            count: 1,
            bitmap: &[1],
        },
    }
    .to_vec();
    i.handle_packet(r_relay(), &ack, start);
    assert_eq!(i.endpoint(), Some(r_relay()));
    let deadline = start + config.answer_wait;
    assert_eq!(i.next_deadline(), Some(deadline));
    i.handle_timeout(deadline - Duration::from_millis(1));
    assert!(!i.has_failed());
    i.handle_timeout(deadline);
    assert!(i.has_failed());
    assert_eq!(i.stalled(), Some(r_relay()));

    // with message 2 on its way, it waits longer; with no other path, it
    // waits until it gives up
    let fragment = Packet {
        header: Header {
            message: 2,
            handshake_id: [7; 8],
            token: [5; 16],
        },
        body: Body::Fragment {
            index: 0,
            count: 3,
            payload: &[2; FRAGMENT_PAYLOAD],
        },
    }
    .to_vec();
    for endpoints in [vec![r_addr(), r_relay()], vec![r_relay()]] {
        let two = endpoints.len() == 2;
        let mut i =
            HandshakeTransport::initiator([7; 8], vec![1; 100], endpoints, config.clone(), start);
        while i.poll_transmit().is_some() {}
        i.handle_packet(r_relay(), &ack, start);
        if two {
            i.handle_packet(r_relay(), &fragment, start);
        }
        i.handle_timeout(start + config.answer_wait);
        assert!(!i.has_failed());
        assert_eq!(i.stalled(), None);
        i.handle_timeout(start + 2 * config.answer_wait);
        assert_eq!(i.has_failed(), two);
        assert_eq!(i.stalled(), two.then(r_relay));
    }

    // an ACK of none of message 1, or a stray fragment of message 2, locks
    // as well: the path is given up all the same, later
    let nothing = Packet {
        header: Header {
            message: 1,
            handshake_id: [7; 8],
            token: [5; 16],
        },
        body: Body::Ack {
            count: 1,
            bitmap: &[0],
        },
    }
    .to_vec();
    for answer in [&nothing, &fragment] {
        let mut i = HandshakeTransport::initiator(
            [7; 8],
            vec![1; 100],
            vec![r_addr(), r_relay()],
            config.clone(),
            start,
        );
        while i.poll_transmit().is_some() {}
        i.handle_packet(r_relay(), answer, start);
        assert_eq!(i.endpoint(), Some(r_relay()));
        let deadline = start + 2 * config.answer_wait;
        i.handle_timeout(deadline - Duration::from_millis(1));
        assert!(!i.has_failed());
        i.handle_timeout(deadline);
        assert!(i.has_failed());
        assert_eq!(i.stalled(), Some(r_relay()));
    }
}
