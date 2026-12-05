//! Entry points for the fuzz targets in `fuzz/`: one function (or type) per
//! target, calling into the otherwise private modules. Only compiled with
//! `cfg(fuzzing)`, which cargo-fuzz sets, and in tests: they run every
//! target on its seeds, so that the harnesses keep up with the code.
//!
//! Besides not panicking, the targets check properties: encoding what was
//! parsed gives the same thing back, the handshake transport stays within
//! its amplification limit and memory bounds.

use std::{
    net::Ipv6Addr,
    sync::OnceLock,
    time::{Duration, Instant},
};

use crate::{
    controlplane::{
        cert::{Certificate, Tbs, TrustAnchor, TrustAnchors},
        handshake::{Identity, Initiator, respond as respond_to},
        kem::Suite,
        message::Message,
        packet::{Body, FRAGMENT_PAYLOAD, HandshakeId, Header, NO_TOKEN, Packet, Token},
        sign::{MLDSA44_ED25519, SigningKey},
        transport::{Config, HandshakeTransport, ReassemblyBudget, Received},
    },
    dataplane::{aead::AeadAlgorithm, endpoint::Endpoint, firewall::Flow},
    node::dns,
};

/// Handshake packets: whatever parses encodes to bytes that parse to the
/// same packet.
pub fn packet(data: &[u8]) {
    if let Some(packet) = Packet::parse(data) {
        let encoded = packet.to_vec();
        assert_eq!(Packet::parse(&encoded), Some(packet));
    }
}

/// Control messages (the payload after the type byte): whatever decodes
/// encodes to bytes that decode to the same message.
pub fn message(data: &[u8]) {
    if let Some(message) = Message::decode(data) {
        let encoded = message.encode();
        assert_eq!(Message::decode(&encoded[1..]), Some(message));
    }
}

/// The firewall's view of an IP packet. The result goes through
/// `black_box`: the parser is a pure function, and with its result unused,
/// the compiler removed most of it (the first runs never got past the IPv6
/// header).
pub fn flow(data: &[u8]) {
    std::hint::black_box(Flow::parse(data));
}

/// The name the DNS target's replies answer (with any query ID: the
/// target takes it from the reply, so that the fuzzer gets past the check).
const DNS_NAME: &str = "lh.example.org";

/// DNS replies, to A and AAAA queries for `DNS_NAME`. Whatever parses has at
/// most as many addresses as the reply has room for.
pub fn dns(data: &[u8]) {
    let id = data
        .get(..2)
        .map_or(0, |b| u16::from_be_bytes([b[0], b[1]]));
    for (qtype, len) in [(1, 4), (28, 16)] {
        if let Ok(addrs) = dns::parse_response(data, id, DNS_NAME, qtype) {
            assert!(addrs.len() * len <= data.len());
        }
    }
}

/// A reply to an A query for `DNS_NAME`: through a CNAME (with a pointer
/// back into the question) to an address.
fn dns_seed() -> Vec<u8> {
    let mut msg = dns::encode_query(0x1234, DNS_NAME, 1);
    msg.truncate(msg.len() - 11); // the OPT record
    msg[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    msg[6..12].copy_from_slice(&[0, 2, 0, 0, 0, 0]);
    // lh.example.org CNAME a.example.org (a, then a pointer to "example")
    msg.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 1, 44, 0, 4, 1, b'a', 0xc0, 15]);
    let target = msg.len() - 4;
    // a.example.org A 192.0.2.1
    msg.extend_from_slice(&[
        0xc0,
        target as u8,
        0,
        1,
        0,
        1,
        0,
        0,
        1,
        44,
        0,
        4,
        192,
        0,
        2,
        1,
    ]);
    msg
}

/// The time handshakes are checked at (certificates are valid around it).
const NOW: u64 = 1_800_000_000;

/// A CA, and two nodes it certified: the responder the fuzzer talks to, and
/// an initiator for building valid inputs. Their keys come from fixed
/// seeds, so that they're the same in every process: the seeds are written
/// by a test, and with random keys, even a valid message 1 would fail the
/// certificate check in the fuzzer (the first runs never reached the KEM).
struct Identities {
    responder: Identity,
    initiator: Identity,
}

fn identities() -> &'static Identities {
    static IDENTITIES: OnceLock<Identities> = OnceLock::new();
    IDENTITIES.get_or_init(|| {
        let key = |seed: u8| SigningKey::from_seeds(MLDSA44_ED25519, &[seed; 64]).unwrap();
        let ca = key(1);
        let identity = |address: &str, seed: u8| {
            let key = key(seed);
            let address: Ipv6Addr = address.parse().unwrap();
            let certificate = Certificate::issue(
                Tbs {
                    name: address.to_string(),
                    addresses: vec![crate::util::prefix::Prefix::new(address.into(), 64).unwrap()],
                    groups: vec!["fuzz".into()],
                    issued_at: NOW - 1000,
                    not_after: NOW + 1000,
                    public_key: key.public_key().clone(),
                },
                &ca,
            );
            Identity {
                certificate,
                key: key.into(),
                anchors: TrustAnchors::new([TrustAnchor {
                    public_key: ca.public_key().clone(),
                    name: None,
                    not_after: None,
                }]),
                suite: Suite::MlKem768X25519,
                accepted_suites: Suite::ALL.to_vec(),
                aeads: vec![AeadAlgorithm::ChaCha20Poly1305],
                psk: Default::default(),
            }
        };
        Identities {
            responder: identity("fd00::2", 2),
            initiator: identity("fd00::1", 3),
        }
    })
}

/// Message 1 to a responder (and, as a certificate, to certificate
/// decoding and verification).
pub fn respond(data: &[u8]) {
    let identity = &identities().responder;
    let _ = respond_to(identity, data, NOW, |_| true, || Some(1));
    if let Ok(certificate) = Certificate::decode(data) {
        let _ = certificate.verify(&identity.anchors, NOW);
    }
}

/// The handshake ID of the fuzzed transport, and the responder's tokens for
/// its two paths. Fixed, so that the fuzzer can find them (in reality, the
/// ID is random and the tokens are MACs).
pub const HANDSHAKE_ID: HandshakeId = [7; 8];
pub const TOKENS: [Token; 2] = [[9; 16], [10; 16]];

/// The two paths of the fuzzed transport, e.g. a direct one and one through
/// a relay.
fn path_endpoint(path: bool) -> Endpoint {
    if path {
        Endpoint::Relay {
            relay: Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 5),
            peer: Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
        }
    } else {
        "[2001:db8::1]:4242"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into()
    }
}

/// What a path of the fuzzed transport received and sent.
#[derive(Default)]
struct PathStats {
    /// Bytes we fed it (counting everything, also what it rejected).
    received: u64,
    /// Bytes it sent.
    sent: u64,
    /// Whether a packet with the path's token arrived (the address proof).
    validated: bool,
}

/// A responder's handshake transport with two paths, driven by the fuzzer
/// one step at a time. After every step, it checks that the transport stays
/// within its amplification limit on every path (until the initiator
/// proved that path's address, at most three times what it received there)
/// and its memory bounds.
pub struct Transport {
    inner: HandshakeTransport,
    now: Instant,
    paths: [PathStats; 2],
    message_1: bool,
    replied: bool,
}

impl Default for Transport {
    fn default() -> Self {
        let now = Instant::now();
        let mut inner = HandshakeTransport::responder(
            HANDSHAKE_ID,
            Config::default(),
            ReassemblyBudget::new(usize::MAX),
            now,
        );
        assert!(inner.add_endpoint(path_endpoint(false), TOKENS[0]));
        assert!(inner.add_endpoint(path_endpoint(true), TOKENS[1]));
        Transport {
            inner,
            now,
            paths: Default::default(),
            message_1: false,
            replied: false,
        }
    }
}

impl Transport {
    /// A packet from the initiator, on one of the two paths.
    pub fn packet(&mut self, path: bool, bytes: &[u8]) {
        let stats = &mut self.paths[usize::from(path)];
        stats.received += bytes.len() as u64;
        if Packet::parse(bytes).is_some_and(|p| p.header.token == TOKENS[usize::from(path)]) {
            stats.validated = true;
        }
        if let Some(Received { message, data }) =
            self.inner
                .handle_packet(path_endpoint(path), bytes, self.now)
        {
            assert!((1..=3).contains(&message));
            assert!(data.len() <= Config::default().max_message);
            self.message_1 |= message == 1;
        }
        self.drain();
    }

    /// Message 2, once message 1 arrived (as the control thread does).
    pub fn reply(&mut self, len: u32) {
        if self.message_1 && !self.replied && !self.inner.has_failed() {
            self.inner
                .send(vec![0x55; len as usize % 100_000], self.now);
            self.replied = true;
            self.drain();
        }
    }

    /// Let time pass, and handle timeouts.
    pub fn advance(&mut self, ms: u16) {
        self.now += Duration::from_millis(ms.into());
        self.inner.handle_timeout(self.now);
        self.drain();
    }

    fn drain(&mut self) {
        while let Some((to, packet)) = self.inner.poll_transmit() {
            let parsed = Packet::parse(&packet).expect("sent an invalid packet");
            let path = if to == path_endpoint(false) {
                false
            } else {
                assert_eq!(to, path_endpoint(true), "sent to an unknown endpoint");
                true
            };
            assert_eq!(parsed.header.token, TOKENS[usize::from(path)]);
            self.paths[usize::from(path)].sent += packet.len() as u64;
        }
        for (i, stats) in self.paths.iter().enumerate() {
            assert!(
                stats.validated || stats.sent <= 3 * stats.received,
                "amplification on path {i}: sent {} for {} received",
                stats.sent,
                stats.received
            );
        }
        let max = 3 * (Config::default().max_message + FRAGMENT_PAYLOAD);
        assert!(self.inner.reassembly_bytes() <= max);
    }

    #[cfg(test)]
    fn sent(&self) -> u64 {
        self.paths.iter().map(|p| p.sent).sum()
    }

    #[cfg(test)]
    fn received(&self) -> u64 {
        self.paths.iter().map(|p| p.received).sum()
    }
}

/// A fragment of a message to the fuzzed transport, with its handshake ID,
/// and the token of `path` if `validated`.
pub fn fragment(
    message: u8,
    index: u16,
    count: u16,
    payload: &[u8],
    path: bool,
    validated: bool,
) -> Vec<u8> {
    Packet {
        header: header(message, path, validated),
        body: Body::Fragment {
            index,
            count,
            payload,
        },
    }
    .to_vec()
}

/// An acknowledgement to the fuzzed transport, with its handshake ID, and
/// the token of `path` if `validated`.
pub fn ack(message: u8, count: u16, bitmap: &[u8], path: bool, validated: bool) -> Vec<u8> {
    Packet {
        header: header(message, path, validated),
        body: Body::Ack { count, bitmap },
    }
    .to_vec()
}

fn header(message: u8, path: bool, validated: bool) -> Header {
    Header {
        message,
        handshake_id: HANDSHAKE_ID,
        token: if validated {
            TOKENS[usize::from(path)]
        } else {
            NO_TOKEN
        },
    }
}

/// Valid inputs to start the corpora with: (target, input).
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let ids = identities();
    let (_, message_1) = Initiator::start(
        &ids.initiator,
        Suite::MlKem768X25519,
        "fd00::2".parse().unwrap(),
        1,
        NOW,
    );
    let first = fragment(
        1,
        0,
        1,
        &message_1[..message_1.len().min(FRAGMENT_PAYLOAD)],
        false,
        false,
    );
    let message = Message::Query {
        overlay: "fd00::2".parse().unwrap(),
    }
    .encode();
    let mut ipv6 = vec![0u8; 48];
    ipv6[0] = 0x60;
    ipv6[5] = 8;
    ipv6[6] = 17; // UDP
    let mut ipv4 = vec![0u8; 28];
    ipv4[0] = 0x45;
    ipv4[9] = 6; // TCP
    vec![
        ("respond", message_1),
        ("respond", ids.initiator.certificate.as_bytes().to_vec()),
        ("packet", first),
        ("packet", ack(2, 3, &[0b101], false, true)),
        ("message", message[1..].to_vec()),
        ("flow", ipv6),
        ("flow", ipv4),
        ("dns", dns_seed()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_accept_their_seeds() {
        for (target, input) in seeds() {
            match target {
                "packet" => packet(&input),
                "message" => message(&input),
                "flow" => flow(&input),
                "dns" => dns(&input),
                "respond" => respond(&input),
                _ => panic!("unknown target {target}"),
            }
        }
        // the DNS seed is a valid reply
        assert_eq!(
            dns::parse_response(&dns_seed(), 0x1234, DNS_NAME, 1),
            Ok(vec!["192.0.2.1".parse().unwrap()])
        );
        // the seeds pass the checks: message 1 gets an answer
        let (_, message_1) = Initiator::start(
            &identities().initiator,
            Suite::MlKem768X25519,
            "fd00::2".parse().unwrap(),
            1,
            NOW,
        );
        assert!(
            respond_to(
                &identities().responder,
                &message_1,
                NOW,
                |_| true,
                || Some(1)
            )
            .is_ok()
        );
        // a complete exchange through the transport target, with message 1
        // arriving on both paths
        let ids = identities();
        let (_, message_1) = Initiator::start(
            &ids.initiator,
            Suite::MlKem768X25519,
            "fd00::2".parse().unwrap(),
            1,
            NOW,
        );
        let count =
            crate::controlplane::packet::fragment_count(message_1.len(), FRAGMENT_PAYLOAD) as u16;
        let mut transport = Transport::default();
        for (i, chunk) in message_1.chunks(FRAGMENT_PAYLOAD).enumerate() {
            let path = i % 2 == 1;
            transport.packet(path, &fragment(1, i as u16, count, chunk, path, false));
        }
        assert!(transport.message_1);
        transport.advance(20);
        transport.reply(50_000);
        assert!(transport.sent() > 0 && transport.sent() <= 3 * transport.received());
        transport.packet(true, &ack(2, 42, &[0xff; 6], true, true));
        transport.advance(1000);
    }

    /// Writes the seeds to fuzz/corpus/<target>/ (run with --ignored).
    #[test]
    #[ignore]
    fn write_seeds() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus");
        for (i, (target, input)) in seeds().into_iter().enumerate() {
            let dir = root.join(target);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(format!("seed-{i}")), input).unwrap();
        }
    }
}
