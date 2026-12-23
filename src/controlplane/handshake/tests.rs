use std::time::{Duration, Instant};

use super::*;
use crate::controlplane::cert::Tbs;
use crate::{
    controlplane::{
        cert::TrustAnchor,
        sign,
        transport::{Config, HandshakeTransport, ReassemblyBudget},
    },
    dataplane::endpoint::Endpoint,
};

const NOW: u64 = 1_800_000_000;
const SUITE: Suite = Suite::MlKem768X25519;

// both steps at once, as with the only message that arrives
impl Initiator {
    fn handle_message_2(
        self,
        identity: &Identity,
        message_2: &[u8],
        now: u64,
    ) -> Result<(Vec<u8>, Established), HandshakeError> {
        let checked = self.check_message_2(identity, message_2, now)?;
        self.accept(checked)
    }
}

impl Responder {
    fn handle_message_3(self, message_3: &[u8]) -> Result<Established, HandshakeError> {
        self.check_message_3(message_3)?;
        Ok(self.accept())
    }
}

fn ip(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

fn anchor(ca: &SigningKey) -> TrustAnchor {
    TrustAnchor {
        public_key: ca.public_key().clone(),
        name: None,
        not_after: None,
    }
}

fn identity_with(ca: &SigningKey, address: &str, not_after: u64) -> Identity {
    let key = SigningKey::generate();
    let certificate = Certificate::issue(
        Tbs {
            name: address.into(),
            addresses: vec![crate::util::prefix::Prefix::new(ip(address).into(), 64).unwrap()],
            groups: vec!["test".into()],
            segments: vec![],
            hostnames: vec![],
            issued_at: NOW - 1000,
            not_after,
            public_key: key.public_key().clone(),
        },
        ca,
    );
    Identity {
        certificate,
        key: key.into(),
        anchors: TrustAnchors::new([anchor(ca)]),
        suite: SUITE,
        accepted_suites: vec![SUITE],
        aeads: vec![AeadAlgorithm::ChaCha20Poly1305],
        psk: Default::default(),
    }
}

fn identity(ca: &SigningKey, address: &str) -> Identity {
    identity_with(ca, address, NOW + 1000)
}

struct Pair {
    a: Identity,
    b: Identity,
}

fn pair() -> Pair {
    let ca = SigningKey::generate();
    Pair {
        a: identity(&ca, "fd00::1"),
        b: identity(&ca, "fd00::2"),
    }
}

fn allow_all(_: &Certificate) -> bool {
    true
}

/// Run a complete handshake from a to b.
fn handshake(p: &Pair) -> (Established, Established, [usize; 3]) {
    let (initiator, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 11, NOW);
    let (responder, m2) = respond(&p.b, &m1, NOW, allow_all, || Some(22)).unwrap();
    let (m3, a) = initiator.handle_message_2(&p.a, &m2, NOW).unwrap();
    let b = responder.handle_message_3(&m3).unwrap();
    (a, b, [m1.len(), m2.len(), m3.len()])
}

#[test]
fn complete_handshake() {
    let p = pair();
    let (a, b, sizes) = handshake(&p);
    assert_eq!(a.send_key, b.recv_key);
    assert_eq!(a.recv_key, b.send_key);
    assert_ne!(a.send_key, a.recv_key);
    assert_eq!(a.peer.tbs().address(), ip("fd00::2"));
    assert_eq!(b.peer.tbs().address(), ip("fd00::1"));
    assert_eq!((a.local_tunnel_id, a.remote_tunnel_id), (11, 22));
    assert_eq!((b.local_tunnel_id, b.remote_tunnel_id), (22, 11));
    assert_eq!(a.aead, AeadAlgorithm::ChaCha20Poly1305);
    assert_eq!(b.aead, AeadAlgorithm::ChaCha20Poly1305);
    assert_eq!((a.timestamp, b.timestamp), (NOW, NOW));
    assert_eq!(a.transcript_hash, b.transcript_hash);
    assert_eq!(a.transcript_hash.len(), 32);
    // ephemeral key and certificate; ciphertext, certificate and signature;
    // signature
    assert!(sizes[0] < 5_500, "{sizes:?}");
    assert!(sizes[1] < 8_000, "{sizes:?}");
    assert!(sizes[2] < 2_600, "{sizes:?}");
}

#[test]
fn conservative_algorithms() {
    // suite 2 and signature algorithm 2 for the nodes; the CA also uses
    // algorithm 2 here, since algorithm 3 signs too slowly in debug builds
    handshake_with(Suite::EFrodo976P384, sign::SLHDSA128F_P384);
}

#[test]
fn larger_lattices_and_p384() {
    handshake_with(Suite::MlKem1024P384, sign::MLDSA65_P384);
}

#[test]
fn diversified() {
    handshake_with(Suite::Sntrup1277Hqc192P384, sign::MLDSA65_P384);
}

#[test]
fn ultra_conservative() {
    handshake_with(Suite::EFrodo976Hqc192P384, sign::SLHDSA128F_P384);
}

#[test]
fn xor_key_schedule() {
    for suite in [
        Suite::EFrodo976P384V2,
        Suite::MlKem1024P384V2,
        Suite::EFrodo976Hqc192P384V2,
        Suite::Sntrup1277Hqc192P384V2,
    ] {
        handshake_with(suite, sign::MLDSA65_P384);
    }
}

#[test]
fn direct_transcript() {
    for suite in [
        Suite::EFrodo976P384V3,
        Suite::MlKem1024P384V3,
        Suite::EFrodo976Hqc192P384V3,
        Suite::Sntrup1277Hqc192P384V3,
    ] {
        handshake_with(suite, sign::MLDSA65_P384);
    }
    // the hash-based signatures sign the whole messages as well
    handshake_with(Suite::EFrodo976P384V3, sign::SLHDSA128F_P384);
    handshake_with(Suite::MlKem1024P384V3, sign::MLDSA44_ED25519);
}

/// A full handshake between two nodes whose CA and keys use `algorithm`.
fn handshake_with(suite: Suite, algorithm: u16) {
    let ca = SigningKey::generate_for(algorithm).unwrap();
    let conservative = |address: &str| {
        let key = SigningKey::generate_for(algorithm).unwrap();
        let certificate = Certificate::issue(
            Tbs {
                name: address.into(),
                addresses: vec![crate::util::prefix::Prefix::new(ip(address).into(), 64).unwrap()],
                groups: vec!["test".into()],
                segments: vec![],
                hostnames: vec![],
                issued_at: NOW - 1000,
                not_after: NOW + 1000,
                public_key: key.public_key().clone(),
            },
            &ca,
        );
        Identity {
            certificate,
            key: key.into(),
            anchors: TrustAnchors::new([anchor(&ca)]),
            suite,
            accepted_suites: vec![suite],
            aeads: vec![AeadAlgorithm::ChaCha20Poly1305],
            psk: Default::default(),
        }
    };
    let (a, b) = (conservative("fd00::1"), conservative("fd00::2"));
    let (initiator, m1) = Initiator::start(&a, suite, ip("fd00::2"), 11, NOW);
    let (responder, m2) = respond(&b, &m1, NOW, allow_all, || Some(22)).unwrap();
    let (m3, a) = initiator.handle_message_2(&a, &m2, NOW).unwrap();
    let b = responder.handle_message_3(&m3).unwrap();
    assert_eq!(a.send_key, b.recv_key);
    assert_eq!(a.recv_key, b.send_key);
    assert_eq!(a.transcript_hash, b.transcript_hash);
    assert_eq!(a.transcript_hash.len(), 48);
    // message 2 must fit the responder's amplification budget of 3x
    // message 1 when both sides use the same algorithms
    assert!(m2.len() < 3 * m1.len(), "{} {}", m1.len(), m2.len());
}

#[test]
fn fresh_keys_every_time() {
    let p = pair();
    let (a1, _, _) = handshake(&p);
    let (a2, _, _) = handshake(&p);
    assert_ne!(a1.send_key, a2.send_key);
}

fn reject(identity: &Identity, m1: &[u8], allow: bool) -> HandshakeError {
    let mut allocated = false;
    let err = respond(
        identity,
        m1,
        NOW,
        |_| allow,
        || {
            allocated = true;
            Some(1)
        },
    )
    .err()
    .unwrap();
    assert!(!allocated, "tunnel ID allocated for a rejected handshake");
    err
}

#[test]
fn responder_rejections() {
    let ca = SigningKey::generate();
    let a = identity(&ca, "fd00::1");
    let b = identity(&ca, "fd00::2");
    let (_, m1) = Initiator::start(&a, SUITE, ip("fd00::2"), 1, NOW);

    // policy
    let err = reject(&b, &m1, false);
    assert_eq!(err, HandshakeError::PeerNotAllowed);
    assert_eq!(err.reject_reason(), Some(REJECT_CERTIFICATE));

    // suite not accepted
    let picky = Identity {
        accepted_suites: vec![],
        ..identity(&ca, "fd00::2")
    };
    let err = reject(&picky, &m1, true);
    assert_eq!(err, HandshakeError::SuiteNotAccepted);
    assert_eq!(err.reject_reason(), Some(REJECT_SUITE));

    // foreign CA
    let stranger = identity(&SigningKey::generate(), "fd00::3");
    let (_, m1_stranger) = Initiator::start(&stranger, SUITE, ip("fd00::2"), 1, NOW);
    let err = reject(&b, &m1_stranger, true);
    assert_eq!(err, HandshakeError::Certificate(CertError::UnknownIssuer));
    assert_eq!(err.reject_reason(), Some(REJECT_CERTIFICATE));

    // expired certificate
    let old = identity_with(&ca, "fd00::4", NOW - 1);
    let (_, m1_old) = Initiator::start(&old, SUITE, ip("fd00::2"), 1, NOW);
    assert_eq!(
        reject(&b, &m1_old, true),
        HandshakeError::Certificate(CertError::Expired)
    );
}

/// Re-encode message 1 with a modification, as an attacker on the path
/// could.
fn modify_m1(m1: &[u8], f: impl FnOnce(&mut Message1)) -> Vec<u8> {
    let mut m: Message1 = decode_deterministic(m1).unwrap();
    f(&mut m);
    encode(&m)
}

#[test]
fn unknown_version_and_garbage() {
    let p = pair();
    let (_, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    let err = reject(&p.b, &modify_m1(&m1, |m| m.version = 2), true);
    assert_eq!(err, HandshakeError::UnknownVersion);
    assert_eq!(err.reject_reason(), Some(REJECT_UNKNOWN_VERSION));
    let err = reject(&p.b, b"garbage", true);
    assert_eq!(err, HandshakeError::Malformed);
    assert_eq!(err.reject_reason(), None);
}

#[test]
fn modified_offer_is_detected() {
    // an attacker changes the AEAD offer (or anything else) in message 1:
    // the responder signs what it received, the initiator what it sent
    let p = pair();
    let (initiator, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    let modified = modify_m1(&m1, |m| m.aeads.push(2));
    let (_, m2) = respond(&p.b, &modified, NOW, allow_all, || Some(2)).unwrap();
    assert_eq!(
        initiator.handle_message_2(&p.a, &m2, NOW).err(),
        Some(HandshakeError::BadSignature)
    );
}

/// Run a handshake between an initiator offering `offer` and a responder
/// accepting `accept`; returns the AEAD both ended up with.
fn negotiate(
    offer: &[AeadAlgorithm],
    accept: &[AeadAlgorithm],
) -> Result<AeadAlgorithm, HandshakeError> {
    let mut p = pair();
    p.a.aeads = offer.to_vec();
    p.b.aeads = accept.to_vec();
    let (initiator, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    let (responder, m2) = respond(&p.b, &m1, NOW, allow_all, || Some(2))?;
    let (m3, a) = initiator.handle_message_2(&p.a, &m2, NOW)?;
    let b = responder.handle_message_3(&m3)?;
    assert_eq!(a.aead, b.aead);
    Ok(a.aead)
}

#[test]
fn initiator_preference_decides_the_aead() {
    use AeadAlgorithm::{Aes256Gcm as Aes, ChaCha20Poly1305 as ChaCha};
    assert_eq!(negotiate(&[Aes, ChaCha], &[ChaCha, Aes]), Ok(Aes));
    assert_eq!(negotiate(&[ChaCha, Aes], &[Aes, ChaCha]), Ok(ChaCha));
    assert_eq!(negotiate(&[Aes, ChaCha], &[ChaCha]), Ok(ChaCha));
    assert_eq!(negotiate(&[ChaCha], &[Aes, ChaCha]), Ok(ChaCha));
    assert_eq!(
        negotiate(&[Aes], &[ChaCha]),
        Err(HandshakeError::NoCommonAead)
    );
}

#[test]
fn reordered_offer_is_detected() {
    // an attacker reorders the offer to force the weaker preference: the
    // responder follows it, but signs the offer it saw
    let mut p = pair();
    p.a.aeads = vec![AeadAlgorithm::Aes256Gcm, AeadAlgorithm::ChaCha20Poly1305];
    p.b.aeads = p.a.aeads.clone();
    let (initiator, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    let modified = modify_m1(&m1, |m| m.aeads.reverse());
    let (_, m2) = respond(&p.b, &modified, NOW, allow_all, || Some(2)).unwrap();
    assert_eq!(
        initiator.handle_message_2(&p.a, &m2, NOW).err(),
        Some(HandshakeError::BadSignature)
    );
}

#[test]
fn initiator_checks_the_responder() {
    let ca = SigningKey::generate();
    let a = identity(&ca, "fd00::1");
    let b = identity(&ca, "fd00::2");

    // we wanted to reach fd00::3: B rejects right away
    let (initiator, m1) = Initiator::start(&a, SUITE, ip("fd00::3"), 1, NOW);
    let err = respond(&b, &m1, NOW, allow_all, || panic!("allocated"))
        .err()
        .unwrap();
    assert_eq!(err, HandshakeError::NotRequestedPeer);
    assert_eq!(err.reject_reason(), Some(REJECT_NOT_REQUESTED_PEER));
    // and if B answered anyway (here: to a modified message 1), we notice
    let modified = modify_m1(&m1, |m| m.responder = ip("fd00::2").octets().to_vec());
    let (_, m2) = respond(&b, &modified, NOW, allow_all, || Some(2)).unwrap();
    assert_eq!(
        initiator.handle_message_2(&a, &m2, NOW).err(),
        Some(HandshakeError::WrongPeer)
    );

    // a man in the middle swaps the ciphertext for its own encapsulation
    let (initiator, m1) = Initiator::start(&a, SUITE, ip("fd00::2"), 1, NOW);
    let (_, m2) = respond(&b, &m1, NOW, allow_all, || Some(2)).unwrap();
    let mut outer: Message2 = decode_deterministic(&m2).unwrap();
    let mut body: Body2 = decode_deterministic(&outer.body).unwrap();
    let m1_parsed: Message1 = decode_deterministic(&m1).unwrap();
    body.ciphertext = SUITE.encapsulate(&m1_parsed.ephemeral_key).unwrap().0;
    outer.body = encode(&body);
    assert_eq!(
        initiator.handle_message_2(&a, &encode(&outer), NOW).err(),
        Some(HandshakeError::BadSignature)
    );

    // a responder with a certificate from another CA
    let stranger = identity(&SigningKey::generate(), "fd00::2");
    let stranger_trusting_a = Identity {
        anchors: TrustAnchors::new([anchor(&ca)]),
        ..stranger
    };
    let (initiator, m1) = Initiator::start(&a, SUITE, ip("fd00::2"), 1, NOW);
    let (_, m2) = respond(&stranger_trusting_a, &m1, NOW, allow_all, || Some(2)).unwrap();
    assert_eq!(
        initiator.handle_message_2(&a, &m2, NOW).err(),
        Some(HandshakeError::Certificate(CertError::UnknownIssuer))
    );
}

#[test]
fn responder_checks_message_3() {
    let p = pair();
    let (initiator, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    let (responder, m2) = respond(&p.b, &m1, NOW, allow_all, || Some(2)).unwrap();
    let (m3, _) = initiator.handle_message_2(&p.a, &m2, NOW).unwrap();

    // message 3 from another handshake between the same peers is useless
    let (other_initiator, other_m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    let (other_responder, other_m2) = respond(&p.b, &other_m1, NOW, allow_all, || Some(3)).unwrap();
    let (other_m3, _) = other_initiator
        .handle_message_2(&p.a, &other_m2, NOW)
        .unwrap();
    assert_eq!(
        responder.handle_message_3(&other_m3).err(),
        Some(HandshakeError::BadSignature)
    );
    assert!(other_responder.handle_message_3(&other_m3).is_ok());
    drop(m3);
}

#[test]
fn messages_use_byte_strings() {
    let p = pair();
    let (_, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    let value = Value::decode(&m1).unwrap();
    let fields = value.fields().unwrap();
    for name in ["ephemeral_key", "certificate", "psk_id"] {
        assert!(fields.get(name).unwrap().as_bytes().is_some(), "{name}");
    }
}

/// `map` (encoded) with `(key, 1)` added, keys sorted as in the
/// deterministic encoding, by hand: also a key it has already.
fn with_field(map: &[u8], key: Value) -> Vec<u8> {
    let Value::Map(mut pairs) = Value::decode(map).unwrap().into_owned() else {
        panic!("not a map");
    };
    pairs.push((key.into_owned(), Value::Uint(1)));
    pairs.sort_by_key(|(k, _)| k.encode());
    Value::Map(pairs).encode_as_is()
}

/// Message 1 and the body of message 2 ignore unknown text keys, which later
/// versions may add. Both are signed, so nobody else can add them.
#[test]
fn unknown_fields_in_signed_messages_are_ignored() {
    let p = pair();
    let (initiator, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    let extended = with_field(&m1, "extension".into());
    let (_, m2) = respond(&p.b, &extended, NOW, allow_all, || Some(2)).unwrap();
    // added on the way: the responder signed a different message 1
    assert_eq!(
        initiator.handle_message_2(&p.a, &m2, NOW).err(),
        Some(HandshakeError::BadSignature)
    );
    // integer keys (serde would read them as field indices), and duplicate
    // keys, are malformed
    for key in [Value::Uint(10), "version".into(), "extension".into()] {
        assert_eq!(
            reject(&p.b, &with_field(&extended, key), true),
            HandshakeError::Malformed
        );
    }

    // the same for the body of message 2, signed by the responder
    let extend_body = |m1: &[u8], m2: &[u8], sign: bool| {
        let outer: Message2 = decode_deterministic(m2).unwrap();
        let body = with_field(&outer.body, "extension".into());
        let signature = if sign {
            p.b.key.sign(RESPONDER_CONTEXT, &SUITE.hash(&[m1, &body]))
        } else {
            outer.signature
        };
        encode(&Message2 { body, signature })
    };
    let (initiator, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    let (_, m2) = respond(&p.b, &m1, NOW, allow_all, || Some(2)).unwrap();
    let signed = extend_body(&m1, &m2, true);
    assert!(initiator.handle_message_2(&p.a, &signed, NOW).is_ok());
    let (initiator, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    let (_, m2) = respond(&p.b, &m1, NOW, allow_all, || Some(2)).unwrap();
    let added_on_the_way = extend_body(&m1, &m2, false);
    assert_eq!(
        initiator
            .handle_message_2(&p.a, &added_on_the_way, NOW)
            .err(),
        Some(HandshakeError::BadSignature)
    );

    // the outer map of message 2, and message 3, aren't signed by
    // themselves, so they stay strict: an unknown field is malformed, even
    // in the deterministic encoding
    let with_sorted_field = |message: &[u8]| {
        let Value::Map(mut pairs) = Value::decode(message).unwrap() else {
            panic!("not a map");
        };
        pairs.push(("extension".into(), Value::Uint(1)));
        Value::Map(pairs).encode()
    };
    let (initiator, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    let (_, m2) = respond(&p.b, &m1, NOW, allow_all, || Some(2)).unwrap();
    let extended = with_sorted_field(&m2);
    assert_eq!(
        initiator.handle_message_2(&p.a, &extended, NOW).err(),
        Some(HandshakeError::Malformed)
    );
    let (initiator, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    let (responder, m2) = respond(&p.b, &m1, NOW, allow_all, || Some(2)).unwrap();
    let (m3, _) = initiator.handle_message_2(&p.a, &m2, NOW).unwrap();
    let extended = with_sorted_field(&m3);
    assert_eq!(
        responder.handle_message_3(&extended).err(),
        Some(HandshakeError::Malformed)
    );
}

/// The complete handshake, carried by the reliable transport.
#[test]
fn over_the_transport() {
    let p = pair();
    let start = Instant::now();
    let (initiator, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 11, NOW);
    let (to_i, to_r): (Endpoint, Endpoint) = (
        "[2001:db8::1]:1"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into(),
        "[2001:db8::2]:1"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into(),
    );
    let mut ti = HandshakeTransport::initiator([1; 8], m1, vec![to_r], Config::default(), start);
    let mut tr = HandshakeTransport::responder(
        [1; 8],
        Config::default(),
        ReassemblyBudget::new(usize::MAX),
        start,
    );
    tr.add_endpoint(to_i, [2; 16]);
    let mut initiator = Some(initiator);
    let mut responder = None;
    let mut done = (None, None);
    let now = start + Duration::from_millis(1);
    for _ in 0..1000 {
        while let Some((_, packet)) = ti.poll_transmit() {
            if let Some(received) = tr.handle_packet(to_i, &packet, now) {
                match received.message {
                    1 => {
                        let (r, m2) =
                            respond(&p.b, &received.data, NOW, allow_all, || Some(22)).unwrap();
                        responder = Some(r);
                        tr.send(m2, now);
                    }
                    3 => {
                        done.1 = Some(
                            responder
                                .take()
                                .unwrap()
                                .handle_message_3(&received.data)
                                .unwrap(),
                        )
                    }
                    _ => unreachable!(),
                }
            }
        }
        while let Some((_, packet)) = tr.poll_transmit() {
            if let Some(received) = ti.handle_packet(to_r, &packet, now) {
                let (m3, established) = initiator
                    .take()
                    .unwrap()
                    .handle_message_2(&p.a, &received.data, NOW)
                    .unwrap();
                ti.send(m3, now);
                done.0 = Some(established);
            }
        }
        if ti.is_done() && tr.is_done() {
            break;
        }
    }
    let (a, b) = (done.0.unwrap(), done.1.unwrap());
    assert_eq!(a.send_key, b.recv_key);
    assert_eq!(a.recv_key, b.send_key);
}

fn with_trailing_byte(bytes: &[u8]) -> Vec<u8> {
    [bytes, &[0]].concat()
}

#[test]
fn trailing_bytes_are_rejected() {
    let p = pair();
    let (_, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    assert_eq!(
        reject(&p.b, &with_trailing_byte(&m1), true),
        HandshakeError::Malformed
    );

    // after message 2, and after its signed body
    for in_body in [false, true] {
        let (initiator, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
        let (_, m2) = respond(&p.b, &m1, NOW, allow_all, || Some(2)).unwrap();
        let m2 = if in_body {
            let mut outer: Message2 = decode_deterministic(&m2).unwrap();
            outer.body.push(0);
            encode(&outer)
        } else {
            with_trailing_byte(&m2)
        };
        assert_eq!(
            initiator.handle_message_2(&p.a, &m2, NOW).err(),
            Some(HandshakeError::Malformed)
        );
    }

    let (initiator, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    let (responder, m2) = respond(&p.b, &m1, NOW, allow_all, || Some(2)).unwrap();
    let (m3, _) = initiator.handle_message_2(&p.a, &m2, NOW).unwrap();
    assert_eq!(
        responder.handle_message_3(&with_trailing_byte(&m3)).err(),
        Some(HandshakeError::Malformed)
    );
}

/// A man in the middle appends its own message 2 body X (the responder's
/// public certificate, and a ciphertext for the initiator's ephemeral key)
/// to message 1, and later prepends X to the responder's body. If the
/// responder ignored trailing bytes, and the transcript hash didn't frame its
/// parts, both sides would hash the same bytes `msg1 || X || body`: the
/// responder's signature would verify, and the initiator would accept the
/// responder's identity with keys the attacker knows.
#[test]
fn spliced_transcript_is_rejected() {
    let p = pair();
    let (_, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 11, NOW);
    let m1_parsed: Message1 = decode_deterministic(&m1).unwrap();
    let (ciphertext, _) = SUITE.encapsulate(&m1_parsed.ephemeral_key).unwrap();
    let x = encode(&Body2 {
        aead: AeadAlgorithm::ChaCha20Poly1305.id(),
        tunnel_id: 99,
        ciphertext,
        certificate: p.b.certificate.as_bytes().to_vec(),
        psk: false,
    });
    let spliced = [&m1[..], &x].concat();
    assert_eq!(reject(&p.b, &spliced, true), HandshakeError::Malformed);
    // the two ways to split the bytes hash differently
    assert_ne!(
        SUITE.hash(&[&spliced, b"body"]),
        SUITE.hash(&[&m1, &[&x[..], b"body"].concat()])
    );
}

#[test]
fn timestamps_far_in_the_future_are_rejected() {
    let p = pair();
    // up to MAX_CLOCK_AHEAD ahead is fine, and any time in the past
    for timestamp in [NOW + MAX_CLOCK_AHEAD, NOW - 100_000, 0] {
        let (_, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, timestamp);
        assert!(respond(&p.b, &m1, NOW, allow_all, || Some(2)).is_ok());
    }
    for timestamp in [NOW + MAX_CLOCK_AHEAD + 1, u64::MAX] {
        let (_, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, timestamp);
        let err = reject(&p.b, &m1, true);
        assert_eq!(err, HandshakeError::TimestampInFuture);
        assert_eq!(err.reject_reason(), Some(REJECT_TIMESTAMP));
    }
}

/// The transcript hash, and so the keys, cover messages 1 and 2 only: what
/// the initiator signs. Message 3 adds nothing the keys need, and leaving it
/// out keeps them independent of the exact bytes of a signature.
#[test]
fn transcript_hash_is_what_the_initiator_signs() {
    let p = pair();
    assert!(!SUITE.direct_transcript());
    let (initiator, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    let (responder, m2) = respond(&p.b, &m1, NOW, allow_all, || Some(2)).unwrap();
    let (m3, a) = initiator.handle_message_2(&p.a, &m2, NOW).unwrap();
    let b = responder.handle_message_3(&m3).unwrap();
    let th = SUITE.hash(&[&m1, &m2]);
    assert_eq!(a.transcript_hash, th);
    assert_eq!(b.transcript_hash, th);
    let m3: Message3 = decode_deterministic(&m3).unwrap();
    let key = p.a.key.public_key();
    assert!(key.verify(INITIATOR_CONTEXT, &th, &m3.signature));
}

/// A pair of nodes that use `suite`.
fn pair_with(suite: Suite) -> Pair {
    let mut p = pair();
    for identity in [&mut p.a, &mut p.b] {
        identity.suite = suite;
        identity.accepted_suites = vec![suite];
    }
    p
}

/// The v3 suites sign the messages themselves, not their hash, under their
/// own contexts; the keys come from the same messages. The tiebreaker for
/// tunnel selection is still the hash.
#[test]
fn v3_suites_sign_the_messages() {
    let suite = Suite::MlKem1024P384V3;
    assert!(suite.direct_transcript());
    let p = pair_with(suite);
    let (initiator, m1) = Initiator::start(&p.a, suite, ip("fd00::2"), 1, NOW);
    let (responder, m2) = respond(&p.b, &m1, NOW, allow_all, || Some(2)).unwrap();
    let (m3, a) = initiator.handle_message_2(&p.a, &m2, NOW).unwrap();
    let b = responder.handle_message_3(&m3).unwrap();
    let framed = |x: &[u8], y: &[u8]| {
        [
            &(x.len() as u64).to_le_bytes()[..],
            x,
            &(y.len() as u64).to_le_bytes(),
            y,
        ]
        .concat()
    };
    assert_eq!(suite.transcript(&m1, &m2), framed(&m1, &m2));
    assert_eq!(a.transcript_hash, suite.hash(&[&m1, &m2]));
    assert_eq!(b.transcript_hash, a.transcript_hash);
    let m2: Message2 = decode_deterministic(&m2).unwrap();
    let m3: Message3 = decode_deterministic(&m3).unwrap();
    let (ka, kb) = (p.a.key.public_key(), p.b.key.public_key());
    let whole = framed(&m1, &encode(&m2));
    let signed_body = framed(&m1, &m2.body);
    assert!(kb.verify(RESPONDER_CONTEXT_V3, &signed_body, &m2.signature));
    assert!(ka.verify(INITIATOR_CONTEXT_V3, &whole, &m3.signature));
    // not under the other suites' contexts, nor over the hashes
    assert!(!kb.verify(RESPONDER_CONTEXT, &signed_body, &m2.signature));
    assert!(!ka.verify(INITIATOR_CONTEXT, &whole, &m3.signature));
    let th = suite.hash(&[&m1, &encode(&m2)]);
    assert!(!ka.verify(INITIATOR_CONTEXT_V3, &th, &m3.signature));
}

/// A signature made for a v2 suite's transcript doesn't pass for a v3
/// suite, even with the same messages: the responder of a v3 handshake
/// rejects a message 3 signed as for suite 7.
#[test]
fn v2_signatures_dont_count_for_v3() {
    let suite = Suite::MlKem1024P384V3;
    let p = pair_with(suite);
    let (_, m1) = Initiator::start(&p.a, suite, ip("fd00::2"), 1, NOW);
    let (responder, m2) = respond(&p.b, &m1, NOW, allow_all, || Some(2)).unwrap();
    for (context, data) in [
        (
            INITIATOR_CONTEXT,
            Suite::MlKem1024P384V2.transcript(&m1, &m2),
        ),
        (INITIATOR_CONTEXT, suite.transcript(&m1, &m2)),
        (RESPONDER_CONTEXT_V3, suite.transcript(&m1, &m2)),
    ] {
        let m3 = encode(&Message3 {
            signature: p.a.key.sign(context, &data),
        });
        assert_eq!(
            responder.check_message_3(&m3).err(),
            Some(HandshakeError::BadSignature)
        );
    }
    let m3 = encode(&Message3 {
        signature: p
            .a
            .key
            .sign(INITIATOR_CONTEXT_V3, &suite.transcript(&m1, &m2)),
    });
    assert!(responder.check_message_3(&m3).is_ok());
}

/// The suite in message 1 decides how the responder signs: an initiator of
/// a v3 handshake doesn't accept a message 2 signed as for a v2 suite.
#[test]
fn initiator_checks_the_v3_signature() {
    let suite = Suite::MlKem1024P384V3;
    let p = pair_with(suite);
    let (initiator, m1) = Initiator::start(&p.a, suite, ip("fd00::2"), 1, NOW);
    let (_, m2) = respond(&p.b, &m1, NOW, allow_all, || Some(2)).unwrap();
    let body = decode_deterministic::<Message2>(&m2).unwrap().body;
    for (context, data) in [
        (
            RESPONDER_CONTEXT,
            Suite::MlKem1024P384V2.transcript(&m1, &body),
        ),
        (RESPONDER_CONTEXT, suite.transcript(&m1, &body)),
        (INITIATOR_CONTEXT_V3, suite.transcript(&m1, &body)),
    ] {
        let resigned = encode(&Message2 {
            body: body.clone(),
            signature: p.b.key.sign(context, &data),
        });
        assert_eq!(
            initiator.check_message_2(&p.a, &resigned, NOW).err(),
            Some(HandshakeError::BadSignature)
        );
    }
    assert!(initiator.check_message_2(&p.a, &m2, NOW).is_ok());
}

fn psks(send: Option<u8>, accepted: &[u8], require: bool) -> PskConfig {
    let psk = |byte: u8| Psk::new(Zeroizing::new([byte; crate::controlplane::psk::PSK_LEN]));
    PskConfig {
        send: send.map(psk),
        accepted: send.iter().chain(accepted).map(|&b| psk(b)).collect(),
        require,
    }
}

/// Run a handshake between A and B with these PSK configurations; returns
/// whether it used a PSK.
fn psk_handshake(a: PskConfig, b: PskConfig) -> Result<bool, HandshakeError> {
    psk_handshake_with(SUITE, a, b)
}

fn psk_handshake_with(suite: Suite, a: PskConfig, b: PskConfig) -> Result<bool, HandshakeError> {
    let mut p = pair();
    (p.a.psk, p.b.psk) = (a, b);
    p.b.accepted_suites = vec![suite];
    let (initiator, m1) = Initiator::start(&p.a, suite, ip("fd00::2"), 1, NOW);
    let (responder, m2) = respond(&p.b, &m1, NOW, allow_all, || Some(2))?;
    let (m3, a) = initiator.handle_message_2(&p.a, &m2, NOW)?;
    let b = responder.handle_message_3(&m3)?;
    assert_eq!(a.psk, b.psk);
    assert_eq!(a.send_key, b.recv_key);
    assert_eq!(a.recv_key, b.send_key);
    Ok(a.psk)
}

#[test]
fn psk_negotiation() {
    use HandshakeError::{PskNotUsed, PskRequired};
    let none = || psks(None, &[], false);
    // the same PSK
    assert_eq!(
        psk_handshake(psks(Some(1), &[], true), psks(Some(1), &[], true)),
        Ok(true)
    );
    assert_eq!(
        psk_handshake(psks(Some(1), &[], false), psks(Some(1), &[], false)),
        Ok(true)
    );
    // the responder accepts the initiator's PSK without sending it itself
    // (rotation)
    assert_eq!(
        psk_handshake(psks(Some(2), &[], true), psks(Some(1), &[2], true)),
        Ok(true)
    );
    assert_eq!(
        psk_handshake(psks(Some(2), &[], true), psks(None, &[2], false)),
        Ok(true)
    );
    // without a common PSK, only if neither side requires one
    assert_eq!(
        psk_handshake(psks(Some(1), &[], false), psks(Some(2), &[], false)),
        Ok(false)
    );
    assert_eq!(psk_handshake(none(), psks(Some(1), &[], false)), Ok(false));
    assert_eq!(psk_handshake(psks(Some(1), &[], false), none()), Ok(false));
    assert_eq!(psk_handshake(none(), none()), Ok(false));
    // the responder requires one: it rejects message 1
    let err = psk_handshake(none(), psks(Some(1), &[], true)).unwrap_err();
    assert_eq!(err, PskRequired);
    assert_eq!(err.reject_reason(), Some(REJECT_PSK));
    assert_eq!(
        psk_handshake(psks(Some(1), &[], false), psks(Some(2), &[], true)),
        Err(PskRequired)
    );
    // the initiator requires one: it aborts on message 2
    assert_eq!(
        psk_handshake(psks(Some(1), &[], true), psks(Some(2), &[], false)),
        Err(PskNotUsed)
    );
    assert_eq!(
        psk_handshake(psks(Some(1), &[], true), none()),
        Err(PskNotUsed)
    );
    assert_eq!(PskNotUsed.reject_reason(), None);
}

#[test]
fn psk_with_xor_key_schedule() {
    let suite = Suite::MlKem1024P384V2;
    assert_eq!(
        psk_handshake_with(suite, psks(Some(1), &[], true), psks(Some(1), &[], true)),
        Ok(true)
    );
    assert_eq!(
        psk_handshake_with(suite, psks(Some(1), &[], false), psks(None, &[], false)),
        Ok(false)
    );
}

#[test]
fn psk_with_direct_transcript() {
    let suite = Suite::MlKem1024P384V3;
    assert_eq!(
        psk_handshake_with(suite, psks(Some(1), &[], true), psks(Some(1), &[], true)),
        Ok(true)
    );
    assert_eq!(
        psk_handshake_with(suite, psks(Some(1), &[], false), psks(None, &[], false)),
        Ok(false)
    );
}

#[test]
fn stripped_psk_is_detected() {
    // an attacker removes the PSK ID from message 1, so that a responder
    // that doesn't require one goes on without: the responder signs what it
    // received, the initiator what it sent, even if it doesn't require a PSK
    let mut p = pair();
    (p.a.psk, p.b.psk) = (psks(Some(1), &[], false), psks(Some(1), &[], false));
    let (initiator, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    let stripped = modify_m1(&m1, |m| m.psk_id.clear());
    let (_, m2) = respond(&p.b, &stripped, NOW, allow_all, || Some(2)).unwrap();
    let body: Body2 =
        decode_deterministic(&decode_deterministic::<Message2>(&m2).unwrap().body).unwrap();
    assert!(!body.psk);
    assert_eq!(
        initiator.handle_message_2(&p.a, &m2, NOW).err(),
        Some(HandshakeError::BadSignature)
    );
}

#[test]
fn unexpected_psk_is_rejected() {
    // the initiator sent no PSK ID, but message 2 claims a PSK was used
    // (here: an attacker added the responder's PSK ID to message 1)
    let mut p = pair();
    p.b.psk = psks(Some(1), &[], false);
    let (initiator, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    let id = p.b.psk.send.as_ref().unwrap().id().to_vec();
    let modified = modify_m1(&m1, |m| m.psk_id = id);
    let (_, m2) = respond(&p.b, &modified, NOW, allow_all, || Some(2)).unwrap();
    assert_eq!(
        initiator.handle_message_2(&p.a, &m2, NOW).err(),
        Some(HandshakeError::UnexpectedPsk)
    );
}

#[test]
fn psk_id_in_message_1() {
    let mut p = pair();
    let (_, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    assert!(
        decode_deterministic::<Message1>(&m1)
            .unwrap()
            .psk_id
            .is_empty()
    );
    p.a.psk = psks(Some(1), &[], true);
    let (_, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    let id = &p.a.psk.send.as_ref().unwrap().id()[..];
    assert_eq!(decode_deterministic::<Message1>(&m1).unwrap().psk_id, id);
}

/// The outer maps of messages 2 and 3 aren't signed by themselves, so only
/// their deterministic encoding is accepted (found while writing the
/// handshake fuzz target): a re-encoded message 2 still passed the
/// responder's signature, but the initiator's transcript then didn't match
/// the responder's, and message 3 failed after the initiator had installed
/// the tunnel.
#[test]
fn only_the_deterministic_encoding_of_unsigned_maps_is_accepted() {
    let p = pair();
    let (initiator, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 11, NOW);
    let (responder, m2) = respond(&p.b, &m1, NOW, allow_all, || Some(22)).unwrap();
    // a byte string at the end with its 2-byte length (0x59) in the 4-byte
    // form (0x5a): longer than needed
    let longer_length = |m: &[u8], len: usize| {
        let at = m.len() - len - 3;
        assert_eq!(m[at], 0x59);
        [&m[..at], &[0x5a, 0, 0], &m[at + 1..]].concat()
    };
    // message 2: the keys the other way round, or a longer length
    let outer: Message2 = decode_deterministic(&m2).unwrap();
    let mut reordered = vec![0xa2];
    Value::from("signature").encode_into(&mut reordered);
    Value::from(outer.signature.as_slice()).encode_into(&mut reordered);
    Value::from("body").encode_into(&mut reordered);
    Value::from(outer.body.as_slice()).encode_into(&mut reordered);
    let signature_len = outer.signature.len();
    let longer = longer_length(&m2, signature_len);
    // the keys out of order still decode where that's allowed; a longer
    // length never does
    assert!(Value::decode(&reordered).is_some());
    assert!(Value::decode(&longer).is_none());
    for bad in [reordered, longer] {
        let (i, _) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 11, NOW);
        // (a different message 1, but the encoding is checked first)
        assert!(matches!(
            i.handle_message_2(&p.a, &bad, NOW),
            Err(HandshakeError::Malformed)
        ));
    }
    // the deterministic encoding works, and so does message 3's
    let (m3, _) = initiator.handle_message_2(&p.a, &m2, NOW).unwrap();
    let longer = longer_length(&m3, signature_len);
    let (responder2, _) = respond(&p.b, &m1, NOW, allow_all, || Some(22)).unwrap();
    assert!(matches!(
        responder2.handle_message_3(&longer),
        Err(HandshakeError::Malformed)
    ));
    assert!(responder.handle_message_3(&m3).is_ok());
}

/// `map` (encoded) with its fields in `order`, as nodes up to 0.1.6
/// encoded them (with ciborium, in the order of the struct's fields).
fn in_field_order(map: &[u8], order: &[&str]) -> Vec<u8> {
    let value = Value::decode(map).unwrap();
    let fields = value.fields().unwrap();
    assert_eq!(fields.iter().count(), order.len());
    let mut out = vec![0xa0 + order.len() as u8];
    for name in order {
        Value::from(*name).encode_into(&mut out);
        fields.get(name).unwrap().encode_into(&mut out);
    }
    out
}

/// Message 1 and the body of message 2 as nodes up to 0.1.6 wrote them,
/// with their keys in field order rather than sorted, are rejected: only
/// the deterministic encoding is accepted (since 0.2.0).
#[test]
fn messages_in_the_old_field_order() {
    let p = pair();
    let (initiator, m1) = Initiator::start(&p.a, SUITE, ip("fd00::2"), 1, NOW);
    let old_m1 = in_field_order(
        &m1,
        &[
            "version",
            "suite",
            "aeads",
            "timestamp",
            "tunnel_id",
            "responder",
            "psk_id",
            "ephemeral_key",
            "certificate",
        ],
    );
    assert_ne!(old_m1, m1);
    assert!(matches!(
        respond(&p.b, &old_m1, NOW, allow_all, || Some(2)),
        Err(HandshakeError::Malformed)
    ));
    let (_, m2) = respond(&p.b, &m1, NOW, allow_all, || Some(2)).unwrap();
    // the body as an old responder wrote it, signed again
    let outer: Message2 = decode_deterministic(&m2).unwrap();
    let body = in_field_order(
        &outer.body,
        &["aead", "tunnel_id", "ciphertext", "certificate", "psk"],
    );
    assert_ne!(body, outer.body);
    let signature = p.b.key.sign(RESPONDER_CONTEXT, &SUITE.hash(&[&m1, &body]));
    let old_m2 = encode(&Message2 { body, signature });
    assert!(matches!(
        initiator.handle_message_2(&p.a, &old_m2, NOW),
        Err(HandshakeError::Malformed)
    ));
}
