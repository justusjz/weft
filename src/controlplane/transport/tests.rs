//! Tests that drive an initiator and a responder against each other through
//! a simulated link with a controllable clock.

use std::net::SocketAddr;

use super::*;
use crate::controlplane::{cookie::CookieJar, packet::fragment_count};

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
    responder_id: ResponderId,
    in_flight: Vec<(Instant, Dir, Vec<u8>)>,
    rng: u64,
    latency: Duration,
    jitter: Duration,
    loss: f64,
    duplicate: f64,
    drop: Option<DropFn>,
    /// The responder demands cookies (it's "under load").
    cookies: Option<CookieJar>,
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

fn addr() -> SocketAddr {
    "[2001:db8::1]:4242".parse().unwrap()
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
                Config::default(),
                start,
            ),
            responder: None,
            responder_id: [9; 8],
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
        while let Some(p) = self.initiator.poll_transmit() {
            self.transmit(Dir::ToResponder, p);
        }
        while let Some(p) = self.responder.as_mut().and_then(|r| r.poll_transmit()) {
            self.transmit(Dir::ToInitiator, p);
        }
    }

    fn deliver(&mut self, dir: Dir, bytes: Vec<u8>) {
        match dir {
            Dir::ToInitiator => {
                if let Some(received) = self.initiator.handle_packet(&bytes, self.now) {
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
                        if !jar.check(self.now, addr(), &id, &packet.header.cookie) {
                            let cookie = jar.make(self.now, addr(), &id);
                            let reply = Packet {
                                header: Header {
                                    message: 1,
                                    handshake_id: id,
                                    responder_id: NO_RESPONDER_ID,
                                    cookie,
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
                    }
                    self.responder = Some(HandshakeTransport::responder(
                        packet.header.handshake_id,
                        self.responder_id,
                        Config::default(),
                        self.now,
                    ));
                }
                if packet.header.handshake_id == self.initiator.handshake_id() {
                    self.responder_received += bytes.len() as u64;
                }
                if packet.header.responder_id == self.responder_id {
                    self.validated = true;
                }
                let responder = self.responder.as_mut().unwrap();
                if let Some(received) = responder.handle_packet(&bytes, self.now) {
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
    let fragments = |n: usize| fragment_count(n) as u64;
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
    let mut sim = Sim::new([200_000, 500_000, 100_000]);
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
    let mut r = HandshakeTransport::responder([7; 8], [9; 8], Config::default(), start);
    let msg1 = Packet {
        header: Header {
            message: 1,
            handshake_id: [7; 8],
            responder_id: NO_RESPONDER_ID,
            cookie: NO_COOKIE,
        },
        body: Body::Fragment {
            index: 0,
            count: 1,
            payload: &[1; 1000],
        },
    }
    .to_vec();
    assert!(r.handle_packet(&msg1, start).is_some());
    r.send(vec![2; 1000], start);
    assert!(r.poll_transmit().is_some());
    assert!(r.poll_transmit().is_none());
    // an attacker without the responder ID claims nothing arrived
    let ack = |responder_id| {
        Packet {
            header: Header {
                message: 2,
                handshake_id: [7; 8],
                responder_id,
                cookie: NO_COOKIE,
            },
            body: Body::Ack {
                count: 1,
                bitmap: &[0],
            },
        }
        .to_vec()
    };
    r.handle_packet(&ack(NO_RESPONDER_ID), start);
    r.handle_packet(&ack([8; 8]), start);
    assert!(
        r.poll_transmit().is_none(),
        "spoofed ACK triggered a retransmission"
    );
    // the real initiator's ACK does
    r.handle_packet(&ack([9; 8]), start);
    assert!(r.poll_transmit().is_some());
}

#[test]
fn cookie_round_trip() {
    let mut sim = Sim::paranoid();
    sim.cookies = Some(CookieJar::new(sim.start));
    let took = sim.run();
    sim.assert_complete();
    // one extra round trip for the cookie
    assert_eq!(took, Duration::from_millis(120));
    // message 1 was sent exactly twice, despite one cookie per fragment
    let fragments = |n: usize| fragment_count(n) as u64;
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

#[test]
fn rejects_oversized_messages() {
    let start = Instant::now();
    let config = Config {
        max_message: 2 * FRAGMENT_PAYLOAD,
        ..Config::default()
    };
    let mut r = HandshakeTransport::responder([7; 8], [9; 8], config, start);
    let fragment = |count| {
        Packet {
            header: Header {
                message: 1,
                handshake_id: [7; 8],
                responder_id: NO_RESPONDER_ID,
                cookie: NO_COOKIE,
            },
            body: Body::Fragment {
                index: count - 1,
                count,
                payload: &[1; 10],
            },
        }
        .to_vec()
    };
    assert!(r.handle_packet(&fragment(3), start).is_none());
    assert!(r.handle_packet(&fragment(1), start).is_some());
}

#[test]
fn foreign_handshake_ids_are_ignored() {
    let start = Instant::now();
    let mut i = HandshakeTransport::initiator([7; 8], vec![1; 100], Config::default(), start);
    let foreign = Packet {
        header: Header {
            message: 2,
            handshake_id: [8; 8],
            responder_id: [9; 8],
            cookie: NO_COOKIE,
        },
        body: Body::Fragment {
            index: 0,
            count: 1,
            payload: &[2; 10],
        },
    }
    .to_vec();
    assert!(i.handle_packet(&foreign, start).is_none());
    // message 1 is still unacknowledged
    assert!(i.poll_transmit().is_some());
}
