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

/// The CBOR codec: whatever decodes re-encodes deterministically, to
/// bytes that decode to a value with the same encoding. Bytes that decode
/// as the deterministic encoding are exactly what encoding gives.
pub fn cbor(data: &[u8]) {
    use crate::util::cbor::Value;
    if let Some(value) = Value::decode(data) {
        let encoded = value.encode();
        assert_eq!(encoded.len(), value.encoded_len());
        let again = Value::decode_deterministic(&encoded).expect("deterministic");
        assert_eq!(again.encode(), encoded);
        if Value::decode_deterministic(data).is_some() {
            assert_eq!(encoded, data);
        }
    } else {
        assert!(Value::decode_deterministic(data).is_none());
    }
}

/// The firewall's view of an IP packet. The result goes through
/// `black_box`: the parser is a pure function, and with its result unused,
/// the compiler removed most of it (the first runs never got past the IPv6
/// header).
pub fn flow(data: &[u8]) {
    std::hint::black_box(Flow::parse(data));
}

/// The enrollment server's HTTP (hyper, and what drives it), reading `data`
/// as a connection would, in chunks of a size the first byte picks. The
/// handler gets at most one request, whose body is as long as its
/// Content-Length (digits only; none: empty), right after the head; it
/// never gets a chunked one. The connection always ends, with one response
/// at most.
#[cfg(feature = "server")]
pub fn http(data: &[u8]) {
    use crate::enroll::http::{Clients, Response, exchange};
    use std::{io, sync::Mutex};
    let Some((&first, data)) = data.split_first() else {
        return;
    };
    /// A connection that gives at most `chunk` bytes at once.
    struct Chunks<'a> {
        data: &'a [u8],
        chunk: usize,
        output: Vec<u8>,
    }
    impl io::Read for Chunks<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(self.chunk).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }
    impl io::Write for Chunks<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let n = buf.len().min(self.chunk);
            self.output.extend_from_slice(&buf[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut stream = Chunks {
        data,
        chunk: usize::from(first) * 64 + 1,
        output: Vec::new(),
    };
    let peer = "192.0.2.1".parse().unwrap();
    let requests = Mutex::new(Vec::new());
    let clients = Clients::default();
    let forwarded = (first & 1 == 1).then_some(&clients);
    let head = std::sync::atomic::AtomicBool::new(false);
    let result = exchange(&mut stream, peer, forwarded, &head, &|request| {
        requests.lock().unwrap().push(request);
        Response::text(200, "ok")
    });
    if let Err(e) = result {
        assert_ne!(e.kind(), io::ErrorKind::Deadlock);
    }
    let output = std::str::from_utf8(&stream.output).unwrap();
    let output = output
        .strip_prefix("HTTP/1.1 100 Continue\r\n\r\n")
        .unwrap_or(output);
    assert!(output.matches("HTTP/1.").count() <= 1, "{output}");
    let status = output.split(' ').nth(1);
    let mut requests = requests.into_inner().unwrap();
    let Some(request) = requests.pop() else {
        assert!(
            matches!(status, None | Some("400" | "411" | "413" | "414" | "431")),
            "{output}"
        );
        return;
    };
    assert!(requests.is_empty());
    assert_eq!(status, Some("200"));
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut parsed = httparse::Request::new(&mut headers);
    let Ok(httparse::Status::Complete(head)) = parsed.parse(data) else {
        panic!("a request without a whole head");
    };
    let mut length = 0;
    for header in parsed.headers.iter() {
        assert!(!header.name.eq_ignore_ascii_case("transfer-encoding"));
        if header.name.eq_ignore_ascii_case("content-length") {
            let text = std::str::from_utf8(header.value).unwrap().trim();
            assert!(text.bytes().all(|b| b.is_ascii_digit()), "{text:?}");
            length = text.parse().unwrap();
            // several, if they agree
            assert_eq!(length, request.body.len());
        }
    }
    assert_eq!(request.body, data[head..head + length]);
}

/// A request with a body, a byte at a time, and one through a proxy.
#[cfg(feature = "server")]
fn http_seeds() -> [Vec<u8>; 2] {
    [
        [
            &[0][..],
            b"POST /v1/enroll HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc",
        ]
        .concat(),
        [
            &[1][..],
            b"GET /admin/api/session HTTP/1.1\r\nHost: weft.example.com\r\n\
              X-Forwarded-For: 198.51.100.1, 203.0.113.5\r\nCookie: __Host-weft-admin=x\r\n\r\n",
        ]
        .concat(),
    ]
}

mod datapath;

/// With WEFT_FUZZ_PANIC_LOG set, panic messages are appended to that file
/// (with -fork, libFuzzer discards the children's output).
fn log_panics() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let Some(path) = std::env::var_os("WEFT_FUZZ_PANIC_LOG") else {
            return;
        };
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(&path)
            {
                let exe = std::env::args().next().unwrap_or_default();
                let _ = writeln!(f, "{exe}: {info}");
            }
            previous(info);
        }));
    });
}

/// Two nodes' data paths (send path, receive path), with a tunnel between
/// them (see `fuzz/datapath.rs`).
pub fn datapath(data: &[u8]) {
    log_panics();
    datapath::run(data);
}

/// Complete nodes on a simulated network, driven by a sequence of
/// operations (see `controlplane/control/tests/sim_fuzz.rs`).
#[cfg(fuzzing)]
pub fn net(data: &[u8]) {
    log_panics();
    let result = std::panic::catch_unwind(|| {
        crate::controlplane::control::tests::sim_fuzz::run(data);
    });
    if let Err(panic) = result {
        // with -fork and without a sanitizer, libFuzzer lost some crashes:
        // keep the input (WEFT_FUZZ_CRASH_DIR) before passing the panic on
        if let Some(dir) = std::env::var_os("WEFT_FUZZ_CRASH_DIR") {
            use std::hash::{DefaultHasher, Hash, Hasher};
            let mut h = DefaultHasher::new();
            data.hash(&mut h);
            let path = std::path::Path::new(&dir).join(format!("net-{:016x}", h.finish()));
            let _ = std::fs::write(&path, data);
            let message = panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            let _ = std::fs::write(path.with_extension("txt"), message);
        }
        std::panic::resume_unwind(panic);
    }
}

/// The replay window against a model: a set of the counters seen. Every
/// counter is accepted at most once; a counter that wasn't seen is
/// accepted if it's newer than everything seen, or within the window
/// behind the newest; `is_fresh` agrees with `mark`.
pub fn replay(data: &[u8]) {
    use crate::util::replay::ReplayWindow;
    const WINDOW: u64 = 4096;
    const SLOT_BITS: u64 = 64;
    let window = ReplayWindow::new();
    let mut seen = std::collections::HashSet::new();
    let mut max: Option<u64> = None;
    let mut base = 0u64;
    for chunk in data.chunks(3) {
        // mostly small steps around a moving base, sometimes far jumps
        let (op, a, b) = (
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        );
        let delta = u64::from(u16::from_be_bytes([a, b]));
        let counter = match op % 8 {
            0..=3 => base.saturating_add(delta % 128),
            4 => base.saturating_sub(delta),
            5 => {
                base = base.saturating_add(delta << (op >> 3));
                base
            }
            6 => u64::MAX - delta,
            _ => delta << (op >> 2),
        };
        let fresh = window.is_fresh(counter);
        let marked = window.mark(counter);
        assert_eq!(fresh, marked, "is_fresh disagrees with mark for {counter}");
        let new = !seen.contains(&counter);
        if marked {
            assert!(new, "counter {counter} accepted twice");
            seen.insert(counter);
        } else if new {
            // rejecting is only allowed for counters well behind the newest
            let m = max.expect("rejected a counter before anything was seen");
            assert!(
                counter.saturating_add(WINDOW - SLOT_BITS) <= m,
                "rejected fresh counter {counter} with newest {m}"
            );
        }
        if marked {
            max = Some(max.map_or(counter, |m| m.max(counter)));
        }
        assert!(window.highest_block_start() <= max.unwrap_or(0));
    }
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

/// The name the resolver target's server replies answer, as the client
/// spelled it.
const RESOLVER_NAME: &str = "Host.Corp.Example";

/// Weft's resolver. The first byte picks what the rest is. Even: an
/// application's query; whatever parses gets error and truncated replies
/// with its ID and question, goes to zones' servers unchanged but for the
/// ID, and has a reply size within the limits; whatever doesn't, an error
/// reply with its ID, or nothing. Odd: a zone's server's reply to a query
/// for `RESOLVER_NAME` (with any ID); whatever is one reaches the client
/// unchanged but for the ID and the question's spelling.
pub fn resolver_query(data: &[u8]) {
    use crate::node::resolver::query::{Header, NotForwarded, Query, cap_ttls};
    let Some((&kind, data)) = data.split_first() else {
        return;
    };
    if kind % 2 == 1 {
        // a fallback's answer, whatever it is
        let mut capped = data.to_vec();
        cap_ttls(&mut capped, 10);
        assert_eq!(capped.len(), data.len());
        let query = Query::parse(&dns::encode_query(0x1234, RESOLVER_NAME, 1)).expect("a query");
        let id = data
            .get(..2)
            .map_or(0, |b| u16::from_be_bytes([b[0], b[1]]));
        if let Some(reply) = query.reply(data, id) {
            assert_eq!(reply.msg.len(), data.len());
            assert_eq!(&reply.msg[..2], &[0x12, 0x34]);
            let name = 12..12 + RESOLVER_NAME.len() + 2;
            assert_eq!(reply.msg[name.clone()], query.msg[name]);
            assert_eq!(
                reply.msg[12 + RESOLVER_NAME.len() + 6..],
                data[12 + RESOLVER_NAME.len() + 6..]
            );
        }
        return;
    }
    match Query::parse(data) {
        Ok(query) => {
            assert_eq!(query.msg, data);
            assert_eq!(query.upstream(0x4242)[2..], data[2..]);
            assert!((512..=1232).contains(&query.udp_size()));
            // a lighthouse's answer (see `node::serve`)
            let served = query.addresses(&[Ipv6Addr::LOCALHOST.into(); 50], 10);
            assert!(served.len() <= query.udp_size());
            assert!(Header::parse(&served).expect("a header").answers > 0);
            for reply in [query.error(2), query.truncated(data)] {
                let header = Header::parse(&reply).expect("a header");
                assert!(header.is_reply() && header.questions == 1);
                assert_eq!(header.id.to_be_bytes(), query.id());
                assert!(reply.len() <= data.len().max(12 + 255 + 4 + 11));
            }
        }
        Err(NotForwarded::Reply(error)) => {
            let header = Header::parse(&error).expect("a header");
            assert!(header.is_reply() && header.id.to_be_bytes() == data[..2]);
        }
        Err(NotForwarded::Drop) => {}
    }
}

/// Seeds for `resolver_query`: an application's query, and a server's
/// answer.
fn resolver_seeds() -> [Vec<u8>; 2] {
    let mut query = vec![0];
    query.extend(dns::encode_query(0x1234, RESOLVER_NAME, 1));
    let mut reply = vec![1];
    let mut msg = dns::encode_query(0x4242, &RESOLVER_NAME.to_ascii_lowercase(), 1);
    msg[2] |= 0x80;
    reply.extend(msg);
    [query, reply]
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

/// Message 2 to an initiator (first byte even), or message 3 to a
/// responder (odd), for the identities above: what an attacker who answers
/// a handshake, or completes one, can send before any signature is checked.
pub fn handshake(data: &[u8]) {
    let ids = identities();
    let Some((&mode, message)) = data.split_first() else {
        return;
    };
    let (initiator, message_1) = Initiator::start(
        &ids.initiator,
        Suite::MlKem768X25519,
        "fd00::2".parse().unwrap(),
        1,
        NOW,
    );
    if mode & 1 == 0 {
        if let Ok(checked) = initiator.check_message_2(&ids.initiator, message, NOW) {
            let _ = initiator.accept(checked);
        }
    } else {
        // the responder's state is consumed by message 3, so it's made
        // anew every time (from the same message 1)
        static MESSAGE_1: OnceLock<Vec<u8>> = OnceLock::new();
        let message_1 = MESSAGE_1.get_or_init(|| message_1);
        let (responder, _) =
            respond_to(&ids.responder, message_1, NOW, |_| true, || Some(1)).unwrap();
        if responder.check_message_3(message).is_ok() {
            responder.accept();
        }
    }
}

/// Local files: the configuration (TOML), keys, CAs, certificates and
/// PSKs (PEM), resolv.conf and /etc/hosts. The first byte picks the
/// parser; PEM bodies that decode encode back to the same bytes.
pub fn files(data: &[u8]) {
    use crate::node::{config::Config, dns as d, files as f};
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    match mode % 10 {
        0 | 1 => {
            let _ = Config::parse(text);
        }
        2 => {
            if let Ok(body) = f::decode_pem(f::LABEL_CERTIFICATE, text) {
                let again = f::encode_pem(f::LABEL_CERTIFICATE, &body);
                assert_eq!(*f::decode_pem(f::LABEL_CERTIFICATE, &again).unwrap(), *body);
            }
        }
        3 => {
            let _ = f::decode_key(f::LABEL_PRIVATE_KEY, text);
            let _ = f::decode_key(f::LABEL_CA_PRIVATE_KEY, text);
        }
        4 => {
            if let Ok(key) = f::decode_public_key(text) {
                let again = f::decode_public_key(&f::encode_public_key(&key)).unwrap();
                assert!(again == key);
            }
        }
        5 => {
            if let Ok(ca) = f::decode_ca(text) {
                let again = f::decode_ca(&f::encode_ca(&ca)).unwrap();
                assert!(again.public_key == ca.public_key);
                assert_eq!(again.name, ca.name);
                assert_eq!(again.not_after, ca.not_after);
            }
        }
        6 => {
            if let Ok(c) = f::decode_certificate(text) {
                let again = f::decode_certificate(&f::encode_certificate(&c)).unwrap();
                assert_eq!(again.as_bytes(), c.as_bytes());
            }
        }
        7 => {
            let _ = f::decode_psk(text);
            let _ = f::encrypted_key_params(text);
        }
        8 => {
            let _ =
                d::parse_resolv_conf(text, |name| (name.len() < 8).then_some(name.len() as u32));
        }
        _ => {
            let _ = d::parse_hosts(text);
        }
    }
}

/// The WebSocket frame decoder, which reads bytes from anyone who can
/// connect. The first byte picks the role and the chunk size the rest
/// arrives in. Whatever arrives in chunks gives the same events as all at
/// once; messages and control payloads stay within their limits, and what
/// the decoder holds back after asking for more bytes is less than one
/// frame. Messages encoded again decode to themselves.
pub fn websocket(data: &[u8]) {
    use crate::util::websocket::{self as ws, Decoder, Event, Role};
    let Some((&first, data)) = data.split_first() else {
        return;
    };
    let role = if first & 1 == 0 {
        Role::Client
    } else {
        Role::Server
    };
    let chunk = usize::from(first >> 1) + 1;
    #[derive(Debug, PartialEq, Eq)]
    enum Owned {
        Message(Vec<u8>),
        Ping(Vec<u8>),
        Close,
    }
    let run = |chunk: usize| {
        let mut d = Decoder::new(role);
        let mut events = Vec::new();
        for part in data.chunks(chunk) {
            d.feed(part);
            loop {
                match d.next() {
                    Ok(Some(Event::Message(m))) => {
                        assert!(m.len() <= ws::MAX_MESSAGE);
                        events.push(Owned::Message(m.to_vec()));
                    }
                    Ok(Some(Event::Ping(p))) => {
                        assert!(p.len() <= 125);
                        events.push(Owned::Ping(p.to_vec()));
                    }
                    Ok(Some(Event::Close)) => events.push(Owned::Close),
                    Ok(None) => {
                        assert!(d.pending() < ws::MAX_HEADER + ws::MAX_MESSAGE);
                        break;
                    }
                    Err(e) => return (events, Some(e)),
                }
            }
        }
        (events, None)
    };
    let whole = run(data.len().max(1));
    assert_eq!(run(chunk), whole);
    for event in &whole.0 {
        if let Owned::Message(m) = event {
            let (mask, peer) = match role {
                Role::Client => (None, Role::Client),
                Role::Server => (Some([1, 2, 3, 4]), Role::Server),
            };
            let mut encoded = Vec::new();
            ws::encode_binary(&mut encoded, m, mask);
            let mut d = Decoder::new(peer);
            d.feed(&encoded);
            assert_eq!(d.next(), Ok(Some(Event::Message(m))));
            assert_eq!(d.next(), Ok(None));
        }
    }
}

/// The receive path's coalescing (GRO) against the send path's
/// segmentation: segments of a TCP or UDP flow (and other packets in
/// between) are merged into superpackets, which `segment::split` cuts
/// again. That gives back exactly the original packets, apart from
/// checksums.
pub fn gro(data: &[u8]) {
    use crate::dataplane::{
        buffer::{BufferPool, OUTPUT_BUF_SIZE},
        gro::{Coalescer, TunOffload},
        pipeline::Output,
        rx::VIRTIO_NET_HDR_LEN,
        segment::{self, Transport},
    };
    static POOL: OnceLock<&'static BufferPool> = OnceLock::new();
    let pool = *POOL.get_or_init(|| BufferPool::leaked(2, OUTPUT_BUF_SIZE));
    let pos = std::cell::Cell::new(0usize);
    let next = || {
        let b = data.get(pos.get()).copied().unwrap_or(0);
        pos.set(pos.get() + 1);
        b
    };
    let flags = next();
    let v4 = flags & 1 != 0;
    let udp = flags & 2 != 0;
    let offload = if flags & 8 != 0 {
        TunOffload::None
    } else if flags & 4 != 0 {
        TunOffload::TcpUdp
    } else {
        TunOffload::Tcp
    };
    let ip_options = if v4 { usize::from(next() % 4) * 4 } else { 0 };
    let tcp_options = if udp { 0 } else { usize::from(next() % 4) * 4 };
    let ip_len = if v4 { 20 + ip_options } else { 40 };
    let l4_len = if udp { 8 } else { 20 + tcp_options };
    // the flow's headers
    let mut header = vec![0u8; ip_len + l4_len];
    if v4 {
        header[0] = 0x40 | (ip_len / 4) as u8;
        header[6] = 0x40; // DF
        header[8] = 64;
        header[9] = if udp { 17 } else { 6 };
        header[12..16].copy_from_slice(&[10, 0, 0, 1]);
        header[16..20].copy_from_slice(&[10, 0, 0, 2]);
        for b in &mut header[20..ip_len] {
            *b = 1; // NOP options
        }
    } else {
        header[0] = 0x60;
        header[6] = if udp { 17 } else { 6 };
        header[7] = 64;
        header[23] = 1;
        header[39] = 2;
    }
    header[ip_len..ip_len + 4].copy_from_slice(&[0x10, 0x00, 0x20, 0x00]);
    if !udp {
        header[ip_len + 12] = ((l4_len / 4) as u8) << 4;
        header[ip_len + 13] = 0x10; // ACK
        header[ip_len + 14] = 0xff;
        for b in &mut header[ip_len + 20..] {
            *b = 1;
        }
    }
    let mut seq: u32 = u32::from_be_bytes([next(), next(), next(), next()]);
    let mut id: u16 = u16::from_be_bytes([next(), next()]);
    let mut packets: Vec<Vec<u8>> = Vec::new();
    for _ in 0..64 {
        let op = next();
        if pos.get() > data.len() {
            break;
        }
        let mut p = header.clone();
        if op & 0xc0 == 0xc0 {
            // some other packet in between
            let len = usize::from(next());
            let mut other: Vec<u8> = (0..len).map(|_| next()).collect();
            if other.len() >= 40 {
                other[0] = 0x60;
                let l = (other.len() - 40) as u16;
                other[4..6].copy_from_slice(&l.to_be_bytes());
            }
            packets.push(other);
            continue;
        }
        let len = match op & 3 {
            0 => 100,
            1 => usize::from(next()) + 1,
            2 => 1200,
            _ => usize::from(u16::from_be_bytes([next(), next()]) % 9000) + 1,
        };
        let payload: Vec<u8> = (0..len).map(|i| (i as u8) ^ op).collect();
        if op & 4 != 0 {
            // change a header byte (TTL, ports, window, an option, ...)
            let at = usize::from(next()) % p.len();
            p[at] ^= next() | 1;
        }
        if !udp && op & 8 != 0 {
            p[ip_len + 13] |= next() & 0x3f; // FIN, SYN, RST, PSH, ACK, URG
        }
        if !udp && op & 0x30 == 0x30 {
            p[ip_len + 13] |= next() & 0xc0; // ECE, CWR
        }
        if op & 0x10 != 0 && op & 0x20 == 0 {
            seq = seq.wrapping_add(u32::from(next())); // a gap
        }
        if v4 && op & 0x20 != 0 && op & 0x10 == 0 {
            id = id.wrapping_add(u16::from(next())); // an ID jump
        }
        let total = p.len() + len;
        if (v4 && total > 0xffff) || (!v4 && total - 40 > 0xffff) {
            continue;
        }
        if v4 {
            p[4..6].copy_from_slice(&id.to_be_bytes());
            p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        } else {
            p[4..6].copy_from_slice(&((total - 40) as u16).to_be_bytes());
        }
        if udp {
            p[ip_len + 4..ip_len + 6].copy_from_slice(&((l4_len + len) as u16).to_be_bytes());
        } else {
            p[ip_len + 4..ip_len + 8].copy_from_slice(&seq.to_be_bytes());
        }
        p.extend_from_slice(&payload);
        let ihl = usize::from(p[0] & 0x0f) * 4;
        if v4 && ihl >= 20 && ihl <= p.len() {
            segment::set_ipv4_header_checksum(&mut p);
        }
        if let Some(t) = Transport::parse(&p) {
            segment::set_partial_checksum(&mut p, t);
        }
        seq = seq.wrapping_add(len as u32);
        id = id.wrapping_add(1);
        packets.push(p);
    }
    // coalesce, as the receive path does
    let mut output = Output::new(pool).unwrap();
    let mut coalescer = Coalescer::new(offload);
    let mut appended = 0;
    for p in &packets {
        if coalescer.append(&mut output, p).is_err() {
            break;
        }
        appended += 1;
    }
    // and segment again, as the send path does
    let mut segments: Vec<Vec<u8>> = Vec::new();
    for record in output.records() {
        let (vnet, packet) = record.split_at(VIRTIO_NET_HDR_LEN);
        let gso_type = vnet[1];
        let gso_size = usize::from(u16::from_ne_bytes([vnet[4], vnet[5]]));
        if gso_type == 0 {
            segments.push(packet.to_vec());
            continue;
        }
        let transport = Transport::parse(packet).expect("superpacket without a transport header");
        assert_eq!(
            usize::from(u16::from_ne_bytes([vnet[2], vnet[3]])),
            transport.headers_len(),
            "hdr_len"
        );
        let count = (packet.len() - transport.headers_len()).div_ceil(gso_size.max(1));
        let mut bufs = vec![vec![0u8; packet.len()]; count];
        let mut slots: Vec<&mut [u8]> = bufs.iter_mut().map(|b| &mut b[..]).collect();
        let mut sizes = vec![0usize; count];
        let n = segment::split(packet, transport, gso_size, &mut slots, &mut sizes, 0)
            .expect("superpacket that doesn't split");
        for (b, len) in bufs.iter().zip(&sizes).take(n) {
            segments.push(b[..*len].to_vec());
        }
    }
    // compare without checksums
    let normalize = |p: &[u8]| {
        let mut p = p.to_vec();
        if p.first().is_some_and(|b| b >> 4 == 4) && p.len() >= 20 {
            p[10..12].fill(0);
        }
        if let Some(t) = Transport::parse(&p) {
            let at = t.ip_len + if t.proto == 6 { 16 } else { 6 };
            p[at..at + 2].fill(0);
        }
        p
    };
    let expected: Vec<Vec<u8>> = packets[..appended].iter().map(|p| normalize(p)).collect();
    let got: Vec<Vec<u8>> = segments.iter().map(|p| normalize(p)).collect();
    assert_eq!(got.len(), expected.len(), "segment count");
    for (i, (g, e)) in got.iter().zip(&expected).enumerate() {
        assert_eq!(g, e, "segment {i} differs");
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

/// An initiator's handshake transport, sending message 1 on two paths (a
/// direct one and one through a relay), driven by the fuzzer: fragments
/// and acknowledgements from the responder (with any token), message 3
/// once message 2 arrived, endpoints going away, time passing. Checks that
/// it only sends to its endpoints, with the handshake's ID, within its
/// memory bounds, and that a complete message 2 is handed out once.
pub struct InitiatorTransport {
    inner: HandshakeTransport,
    now: Instant,
    message_2: bool,
    replied: bool,
}

impl Default for InitiatorTransport {
    fn default() -> Self {
        let now = Instant::now();
        let message_1: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
        InitiatorTransport {
            inner: HandshakeTransport::initiator(
                HANDSHAKE_ID,
                message_1,
                vec![path_endpoint(false), path_endpoint(true)],
                Config::default(),
                now,
            ),
            now,
            message_2: false,
            replied: false,
        }
    }
}

impl InitiatorTransport {
    /// A packet from the responder on one of the two paths (or from an
    /// endpoint the handshake doesn't have).
    pub fn packet(&mut self, path: u8, bytes: &[u8]) {
        let src = match path % 3 {
            0 => path_endpoint(false),
            1 => path_endpoint(true),
            _ => "[2001:db8::66]:4242"
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .into(),
        };
        if let Some(Received { message, data }) = self.inner.handle_packet(src, bytes, self.now) {
            assert_eq!(message, 2, "the initiator only receives message 2");
            assert!(!self.message_2, "message 2 handed out twice");
            assert!(data.len() <= Config::default().max_message);
            self.message_2 = true;
        }
        self.drain();
    }

    /// Message 3, once message 2 arrived (as the control thread does).
    pub fn reply(&mut self, len: u16) {
        if self.message_2 && !self.replied && !self.inner.has_failed() {
            self.inner.send(vec![0x33; usize::from(len) + 1], self.now);
            self.replied = true;
            self.drain();
        }
    }

    /// The responder confirmed message 3 (by data through the tunnel).
    pub fn confirm(&mut self) {
        if self.replied {
            self.inner.confirm();
            self.drain();
        }
    }

    pub fn remove(&mut self, path: bool) {
        self.inner.remove_endpoint(&path_endpoint(path));
        self.drain();
    }

    pub fn advance(&mut self, ms: u16) {
        self.now += Duration::from_millis(ms.into());
        self.inner.handle_timeout(self.now);
        self.drain();
    }

    fn drain(&mut self) {
        while let Some((to, packet)) = self.inner.poll_transmit() {
            let parsed = Packet::parse(&packet).expect("sent an invalid packet");
            assert_eq!(parsed.header.handshake_id, HANDSHAKE_ID);
            assert!(
                to == path_endpoint(false) || to == path_endpoint(true),
                "sent to an unknown endpoint {to:?}"
            );
            assert!(self.inner.has_endpoint(&to), "sent to a removed endpoint");
        }
        let max = 3 * (Config::default().max_message + FRAGMENT_PAYLOAD);
        assert!(self.inner.reassembly_bytes() <= max);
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

/// A fragment with the fuzzed transport's handshake ID and any token.
pub fn fragment_with(message: u8, index: u16, count: u16, payload: &[u8], token: Token) -> Vec<u8> {
    Packet {
        header: Header {
            message,
            handshake_id: HANDSHAKE_ID,
            token,
        },
        body: Body::Fragment {
            index,
            count,
            payload,
        },
    }
    .to_vec()
}

/// An acknowledgement with the fuzzed transport's handshake ID and any
/// token.
pub fn ack_with(message: u8, count: u16, bitmap: &[u8], token: Token) -> Vec<u8> {
    Packet {
        header: Header {
            message,
            handshake_id: HANDSHAKE_ID,
            token,
        },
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

/// Fragments of IPv6 packets (`dataplane::fragment`): split packets come
/// back whole in order, and through arbitrary orders, losses, duplicates,
/// tick jumps and garbage on other tunnels, whatever completes is exactly
/// the packet that was split, never a mix.
pub fn reassembly(data: &[u8]) {
    use crate::dataplane::fragment::{self as frag, HEADER_LEN, MAX_PACKET, Outcome, Reassembly};
    let mut input = data.iter().copied();
    let mut next = || input.next().unwrap_or(0);
    // up to four packets, each with its tunnel, ID and fragment size
    let count = usize::from(next() % 4) + 1;
    // (tunnel, ID, packet, its fragments)
    type Split = (u32, u32, Vec<u8>, Vec<Vec<u8>>);
    let mut packets: Vec<Split> = Vec::new();
    for p in 0..count {
        let len = usize::from(u16::from_le_bytes([next(), next()])) % MAX_PACKET + 1;
        let limit = HEADER_LEN + 1 + usize::from(u16::from_le_bytes([next(), next()])) % 1400;
        let tunnel = u32::from(next() % 3);
        let id = u32::from_le_bytes([next(), next(), next(), next()]);
        let seed = next();
        if packets
            .iter()
            .any(|(t, i, ..)| *t == tunnel && (i & 0xff_ffff) == (id & 0xff_ffff))
        {
            continue;
        }
        let packet: Vec<u8> = (0..len)
            .map(|k| (k as u8).wrapping_mul(31).wrapping_add(seed) ^ (p as u8))
            .collect();
        let mut buf = vec![0; limit];
        let mut fragments = Vec::new();
        frag::split(&packet, id, limit, &mut buf, |f| {
            assert!(f.len() <= limit && f.len() > HEADER_LEN);
            fragments.push(f.to_vec());
        });
        packets.push((tunnel, id, packet, fragments));
    }
    // in order, on a fresh reassembly, each packet completes at its last fragment
    let mut out = [0u8; MAX_PACKET];
    let mut fresh = Reassembly::new();
    for (tunnel, _, packet, fragments) in &packets {
        for (i, f) in fragments.iter().enumerate() {
            let parsed = frag::parse(f).expect("split wrote a malformed fragment");
            assert_eq!(parsed.last, i + 1 == fragments.len());
            let outcome = fresh.add(*tunnel, &parsed, false, 0, &mut out);
            if i + 1 < fragments.len() {
                assert_eq!(outcome, Outcome::Stored);
            } else {
                assert_eq!(
                    outcome,
                    Outcome::Complete {
                        len: packet.len(),
                        ce: false
                    }
                );
                assert_eq!(&out[..packet.len()], &packet[..]);
            }
        }
    }
    // then everything mixed up on another one
    let mut r = Reassembly::new();
    let mut tick = 0u64;
    let mut ce_sent = vec![false; packets.len()];
    let mut scratch = vec![0u8; 2 * MAX_PACKET];
    let mut ops = 0;
    while ops < 4096 {
        ops += 1;
        let Some(op) = input.next() else { break };
        match op % 6 {
            0..=2 if !packets.is_empty() => {
                // one fragment of a packet, maybe with zero padding
                let a = input.next().unwrap_or(0);
                let p = usize::from(a) % packets.len();
                let (tunnel, _, packet, fragments) = &packets[p];
                let f = &fragments[usize::from(a >> 2) % fragments.len()];
                let ce = op & 0x80 != 0;
                ce_sent[p] |= ce;
                let padding = usize::from(op >> 3 & 7);
                scratch[..f.len()].copy_from_slice(f);
                scratch[f.len()..f.len() + padding].fill(0);
                let parsed = frag::parse(&scratch[..f.len() + padding]).unwrap();
                if let Outcome::Complete { len, ce } = r.add(*tunnel, &parsed, ce, tick, &mut out) {
                    assert_eq!(&out[..len], &packet[..], "reassembled a different packet");
                    assert!(!ce || ce_sent[p], "congestion mark out of nowhere");
                }
            }
            3 => tick += u64::from(input.next().unwrap_or(0) >> 4),
            4 => tick += u64::from(input.next().unwrap_or(0)) * 1000,
            _ => {
                // garbage on tunnels the packets don't use (100..356)
                let tunnel = 100 + u32::from(input.next().unwrap_or(0));
                let len = usize::from(input.next().unwrap_or(0)) * 6;
                let bytes: Vec<u8> = input.by_ref().take(len).collect();
                if let Some(parsed) = frag::parse(&bytes) {
                    assert!(parsed.data.len() + HEADER_LEN <= bytes.len());
                    if let Outcome::Complete { len, .. } =
                        r.add(tunnel, &parsed, false, tick, &mut out)
                    {
                        assert!(len <= MAX_PACKET && len > 0);
                    }
                }
            }
        }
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
        connect: false,
    }
    .encode();
    let mut ipv6 = vec![0u8; 48];
    ipv6[0] = 0x60;
    ipv6[5] = 8;
    ipv6[6] = 17; // UDP
    let mut ipv4 = vec![0u8; 28];
    ipv4[0] = 0x45;
    ipv4[9] = 6; // TCP
    let (responder, message_2) =
        respond_to(&ids.responder, &message_1, NOW, |_| true, || Some(1)).unwrap();
    let _ = responder;
    let (initiator2, message_1b) = Initiator::start(
        &ids.initiator,
        Suite::MlKem768X25519,
        "fd00::2".parse().unwrap(),
        1,
        NOW,
    );
    let (responder2, message_2b) =
        respond_to(&ids.responder, &message_1b, NOW, |_| true, || Some(1)).unwrap();
    let checked = initiator2
        .check_message_2(&ids.initiator, &message_2b, NOW)
        .unwrap();
    let (message_3, _) = initiator2.accept(checked).unwrap();
    assert!(responder2.check_message_3(&message_3).is_ok());
    let tagged = |tag: u8, m: &[u8]| [&[tag][..], m].concat();
    use crate::node::files as f;
    let ca = TrustAnchor {
        public_key: ids.responder.key.public_key().clone(),
        name: Some("fuzz".into()),
        not_after: Some(NOW + 5),
    };
    #[allow(unused_mut)]
    let mut seeds = vec![
        ("files", tagged(2, f::encode_certificate(&ids.initiator.certificate).as_bytes())),
        ("files", tagged(4, f::encode_public_key(ids.initiator.key.public_key()).as_bytes())),
        ("files", tagged(5, f::encode_ca(&ca).as_bytes())),
        ("files", tagged(6, f::encode_certificate(&ids.initiator.certificate).as_bytes())),
        ("files", tagged(3, f::encode_key(f::LABEL_PRIVATE_KEY, &ids.initiator.key).as_bytes())),
        ("files", tagged(8, b"nameserver 192.0.2.53\nnameserver fe80::1%eth0\noptions ndots:1\n")),
        ("files", tagged(9, b"127.0.0.1 localhost\n::1 localhost ip6-localhost # x\n192.0.2.7 Lh.Example.org lh\n")),
        ("handshake", tagged(0, &message_2)),
        ("handshake", tagged(1, &message_3)),
        ("respond", message_1),
        ("respond", ids.initiator.certificate.as_bytes().to_vec()),
        ("packet", first),
        ("packet", ack(2, 3, &[0b101], false, true)),
        ("message", message[1..].to_vec()),
        ("flow", ipv6),
        ("flow", ipv4),
        ("dns", dns_seed()),
        ("resolver_query", resolver_seeds()[0].clone()),
        ("resolver_query", resolver_seeds()[1].clone()),
        ("websocket", websocket_seed()),
        ("reassembly", vec![1, 0x10, 0x02, 0x00, 0x02, 0, 7, 0, 0, 0, 9, 0, 1, 0, 5, 0, 4, 3, 2, 1, 0, 0x80, 4]),
    ];
    #[cfg(feature = "server")]
    seeds.extend(http_seeds().map(|seed| ("http", seed)));
    seeds
}

/// A server's view: a fragmented message with a Ping between its frames,
/// a single-frame message and a Close, arriving three bytes at a time.
fn websocket_seed() -> Vec<u8> {
    use crate::util::websocket as ws;
    let key = Some([0x37, 0xfa, 0x21, 0x3d]);
    let mut data = vec![(2 << 1) | 1];
    data.extend([0x02, 0x83, 0x37, 0xfa, 0x21, 0x3d]);
    data.extend([b'a' ^ 0x37, b'b' ^ 0xfa, b'c' ^ 0x21]);
    ws::encode_ping(&mut data, key);
    data.extend([0x80, 0x82, 0x37, 0xfa, 0x21, 0x3d, b'd' ^ 0x37, b'e' ^ 0xfa]);
    ws::encode_binary(&mut data, &[7; 300], key);
    ws::encode_close(&mut data, key);
    data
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
                "resolver_query" => resolver_query(&input),
                "respond" => respond(&input),
                "handshake" => handshake(&input),
                "files" => files(&input),
                "reassembly" => reassembly(&input),
                "websocket" => websocket(&input),
                #[cfg(feature = "server")]
                "http" => http(&input),
                _ => panic!("unknown target {target}"),
            }
        }
        // the DNS seed is a valid reply
        assert_eq!(
            dns::parse_response(&dns_seed(), 0x1234, DNS_NAME, 1),
            Ok(vec!["192.0.2.1".parse().unwrap()])
        );
        // the WebSocket seed decodes without an error, to the end
        let seed = websocket_seed();
        let mut d = crate::util::websocket::Decoder::new(crate::util::websocket::Role::Server);
        d.feed(&seed[1..]);
        let mut events = 0;
        while let Some(event) = d.next().unwrap() {
            events += 1;
            if event == crate::util::websocket::Event::Close {
                break;
            }
        }
        assert_eq!((events, d.pending()), (4, 0));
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
