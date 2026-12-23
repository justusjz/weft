use std::{
    collections::HashSet,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

use super::*;
use crate::dataplane::{
    buffer::{OUTPUT_BUF_SIZE, RECV_BUF_SIZE},
    pipeline::Sink,
    stream::{self, StreamSender},
    tx::{SEND_HEADER_LEN, write_send_header},
};
use crate::util::work_queue::bounded;

const REQUEST: &str = "GET /weft HTTP/1.1\r\nHost: relay.example.com\r\nUpgrade: websocket\r\n\
                       Connection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                       Sec-WebSocket-Version: 13\r\n\r\n";

/// Accepted connections stay below the limit of open descriptors, with
/// room for everything else.
#[test]
fn connections_fit_the_descriptor_limit() {
    assert_eq!(max_connections(1024), 1024 - 256);
    assert_eq!(max_connections(524_288), MAX_CONNECTIONS);
    assert_eq!(max_connections(u64::MAX), MAX_CONNECTIONS);
    assert_eq!(max_connections(100), 16);
}

#[test]
fn upgrade_requests() {
    let accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=".to_string();
    assert_eq!(
        upgrade(REQUEST.as_bytes(), "/weft"),
        Upgrade::Accept {
            len: REQUEST.len(),
            accept
        }
    );
    // a query doesn't matter, frames after the head don't belong to it
    let with_query = REQUEST.replace("/weft ", "/weft?x=1 ") + "x";
    assert!(
        matches!(upgrade(with_query.as_bytes(), "/weft"), Upgrade::Accept { len, .. } if len == with_query.len() - 1)
    );
    assert_eq!(
        upgrade(&REQUEST.as_bytes()[..40], "/weft"),
        Upgrade::Partial
    );
    for (from, to) in [
        ("/weft ", "/other "),
        ("GET", "POST"),
        ("Upgrade: websocket", "Upgrade: h2c"),
        ("keep-alive, Upgrade", "keep-alive"),
        ("Version: 13", "Version: 8"),
        ("dGhlIHNhbXBsZSBub25jZQ==", "c2hvcnQ="),
        ("HTTP/1.1", "HTTP/1.1\r\nbroken"),
    ] {
        let request = REQUEST.replace(from, to);
        assert_eq!(
            upgrade(request.as_bytes(), "/weft"),
            Upgrade::Reject,
            "{to}"
        );
    }
    // a head that never ends
    assert_eq!(upgrade(&[b'a'; MAX_HEAD], "/weft"), Upgrade::Reject);
}

struct Discard;
impl<'a> Sink<'a> for Discard {
    fn write(
        &self,
        outputs: &mut dyn Iterator<Item = Output<'a>>,
        _streams: Option<&mut StreamSender<'a>>,
    ) {
        outputs.for_each(drop);
    }
}

fn read_until(socket: &mut TcpStream, want: usize) -> Vec<u8> {
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while got.len() < want {
        let n = socket.read(&mut buf).unwrap();
        assert!(n > 0, "closed after {got:?}");
        got.extend_from_slice(&buf[..n]);
    }
    got
}

/// A relay's thread with a client: upgrade, datagrams both ways, Pings,
/// rejection, and closing.
#[test]
fn serves_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (pipeline, producer) = Pipeline::leaked(16, Box::new(Discard), None);
    let (mut txs, work) = bounded(16, 1, 1);
    let (control_tx, control_rx) = crossbeam_channel::bounded(16);
    let stop: &'static Stop = Box::leak(Box::new(Stop::new().unwrap()));
    let ids: &'static StreamIds = Box::leak(Box::default());
    let (mut senders, _commands, receiver) = stream::channel(1).unwrap();
    let io = WebSocketIo::new(
        Some(Listener {
            socket: listener,
            path: "/weft".into(),
            max_connections: MAX_CONNECTIONS,
        }),
        ids,
        receiver,
        BufferPool::leaked(64, RECV_BUF_SIZE),
        pipeline,
        producer,
        txs.pop().unwrap(),
        control_tx,
        stop,
        Connector::Direct,
        None,
    )
    .unwrap();
    let thread = thread::spawn(move || io.run());

    // another path: 404, then closed
    let mut other = TcpStream::connect(addr).unwrap();
    other
        .write_all(REQUEST.replace("/weft", "/").as_bytes())
        .unwrap();
    let mut answer = String::new();
    other.read_to_string(&mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 404 Not Found\r\n"), "{answer}");

    let mut client = TcpStream::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    // the request and a first datagram at once
    let mut first = REQUEST.as_bytes().to_vec();
    websocket::encode_binary(&mut first, b"\x01hello", Some([1, 2, 3, 4]));
    client.write_all(&first).unwrap();
    let head = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    assert_eq!(read_until(&mut client, head.len()), head);

    let deadline = Instant::now() + Duration::from_secs(5);
    let item = loop {
        if let Some(item) = work.try_recv() {
            break item;
        }
        assert!(Instant::now() < deadline, "no work item");
        thread::sleep(Duration::from_millis(5));
    };
    let MessageMeta::Datagrams { src, ecn, .. } = item.messages[0].meta else {
        panic!()
    };
    assert_eq!(&*item.messages[0].buf, b"\x01hello");
    assert_eq!(ecn, ECN_NOT_ECT);
    let Direct::Stream(id) = src else { panic!() };
    item.pipeline.complete(item.ticket, None);

    // a send group of two datagrams, through the queue
    let pool = BufferPool::leaked(4, OUTPUT_BUF_SIZE);
    let mut out = Output::new(pool).unwrap();
    let record = out.push(SEND_HEADER_LEN + 6).unwrap();
    write_send_header(&mut record[..SEND_HEADER_LEN], Direct::Stream(id), 3);
    record[SEND_HEADER_LEN..].copy_from_slice(b"abcdef");
    senders[0].send(out);
    assert_eq!(
        read_until(&mut client, 10),
        [0x82, 3, b'a', b'b', b'c', 0x82, 3, b'd', b'e', b'f']
    );

    // a Ping is answered
    let mut ping = Vec::new();
    websocket::encode_ping(&mut ping, Some([5, 6, 7, 8]));
    client.write_all(&ping).unwrap();
    assert_eq!(read_until(&mut client, 2), [0x8a, 0]);

    // an unmasked frame is a protocol error: closed, and reported
    let mut unmasked = Vec::new();
    websocket::encode_binary(&mut unmasked, b"x", None);
    client.write_all(&unmasked).unwrap();
    let mut rest = Vec::new();
    assert_eq!(client.read_to_end(&mut rest).unwrap(), 0);
    let closed: Vec<_> = (0..2)
        .map(|_| control_rx.recv_timeout(Duration::from_secs(5)).unwrap())
        .collect();
    assert!(
        closed.contains(&ControlEvent::StreamClosed { id }),
        "{closed:?}"
    );

    stop.stop();
    thread.join().unwrap().unwrap();
}

/// Closed connections reach the control thread even while its channel is
/// full: they wait, and go once there is room.
#[test]
fn closes_wait_for_room_in_the_control_channel() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (pipeline, producer) = Pipeline::leaked(16, Box::new(Discard), None);
    let (mut txs, _work) = bounded(16, 1, 1);
    let (control_tx, control_rx) = crossbeam_channel::bounded(1);
    let stop: &'static Stop = Box::leak(Box::new(Stop::new().unwrap()));
    let ids: &'static StreamIds = Box::leak(Box::default());
    let (_senders, _commands, receiver) = stream::channel(1).unwrap();
    let io = WebSocketIo::new(
        Some(Listener {
            socket: listener,
            path: "/weft".into(),
            max_connections: MAX_CONNECTIONS,
        }),
        ids,
        receiver,
        BufferPool::leaked(64, RECV_BUF_SIZE),
        pipeline,
        producer,
        txs.pop().unwrap(),
        control_tx,
        stop,
        Connector::Direct,
        None,
    )
    .unwrap();
    let thread = thread::spawn(move || io.run());
    // three connections that close at once: only one close fits
    for _ in 0..3 {
        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        let mut answer = Vec::new();
        let _ = client.read_to_end(&mut answer);
    }
    thread::sleep(Duration::from_millis(200));
    let mut closed = HashSet::new();
    while closed.len() < 3 {
        match control_rx.recv_timeout(Duration::from_secs(5)).unwrap() {
            ControlEvent::StreamClosed { id } => assert!(closed.insert(id)),
            other => panic!("{other:?}"),
        }
    }
    stop.stop();
    thread.join().unwrap().unwrap();
}

/// A WebSocket thread of its own, for tests.
struct Thread {
    work: crate::util::work_queue::Receiver<Work<'static, 'static>>,
    control: crossbeam_channel::Receiver<ControlEvent>,
    sender: StreamSender<'static>,
    commands: crate::dataplane::stream::CommandSender,
    ids: &'static StreamIds,
    stop: &'static Stop,
    thread: Option<thread::JoinHandle<io::Result<()>>>,
}

impl Thread {
    fn start(listener: Option<Listener>) -> Thread {
        Thread::start_with(listener, None)
    }

    /// With `broker`, connections come from it (see `util::connector`):
    /// it gets each request, and the WebSocket thread's doorbell and
    /// channel for the answer.
    fn start_with(listener: Option<Listener>, broker: Option<Broker>) -> Thread {
        let (pipeline, producer) = Pipeline::leaked(16, Box::new(Discard), None);
        let (mut txs, work) = bounded(16, 1, 1);
        let (control_tx, control) = crossbeam_channel::bounded(16);
        let stop: &'static Stop = Box::leak(Box::new(Stop::new().unwrap()));
        let ids: &'static StreamIds = Box::leak(Box::default());
        let (mut senders, commands, receiver) = stream::channel(1).unwrap();
        let (connector, connected) = match broker {
            Some(broker) => {
                let (tx, rx) = crossbeam_channel::bounded(16);
                let doorbell = receiver.doorbell.clone();
                let ask: crate::util::connector::Ask = Arc::new(move |id, addr| {
                    broker(id, addr, tx.clone(), doorbell.clone());
                    Ok(())
                });
                (Connector::Broker(ask), Some(rx))
            }
            None => (Connector::Direct, None),
        };
        let io = WebSocketIo::new(
            listener,
            ids,
            receiver,
            BufferPool::leaked(64, RECV_BUF_SIZE),
            pipeline,
            producer,
            txs.pop().unwrap(),
            control_tx,
            stop,
            connector,
            connected,
        )
        .unwrap();
        Thread {
            work,
            control,
            sender: senders.pop().unwrap(),
            commands,
            ids,
            stop,
            thread: Some(thread::spawn(move || io.run())),
        }
    }

    /// Send `datagram` to connection `id`.
    fn send(&mut self, id: StreamId, datagram: &[u8]) {
        let pool = BufferPool::leaked(1, OUTPUT_BUF_SIZE);
        let mut out = Output::new(pool).unwrap();
        let record = out.push(SEND_HEADER_LEN + datagram.len()).unwrap();
        write_send_header(
            &mut record[..SEND_HEADER_LEN],
            Direct::Stream(id),
            datagram.len(),
        );
        record[SEND_HEADER_LEN..].copy_from_slice(datagram);
        self.sender.send(out);
    }

    /// The next received datagram and its connection.
    fn receive(&self) -> (StreamId, Vec<u8>) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(item) = self.work.try_recv() {
                let MessageMeta::Datagrams {
                    src: Direct::Stream(id),
                    ..
                } = item.messages[0].meta
                else {
                    panic!("not from a connection")
                };
                let datagram = item.messages[0].buf.to_vec();
                item.pipeline.complete(item.ticket, None);
                return (id, datagram);
            }
            assert!(Instant::now() < deadline, "nothing received");
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn closed(&self) -> StreamId {
        match self.control.recv_timeout(Duration::from_secs(10)).unwrap() {
            ControlEvent::StreamClosed { id } => id,
            other => panic!("{other:?}"),
        }
    }
}

impl Drop for Thread {
    fn drop(&mut self) {
        self.stop.stop();
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap().unwrap();
        }
    }
}

/// A relay's thread behind a listener on loopback, and its address.
fn relay() -> (Thread, std::net::SocketAddr) {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let thread = Thread::start(Some(Listener {
        socket,
        path: "/weft".into(),
        max_connections: MAX_CONNECTIONS,
    }));
    (thread, addr)
}

/// Copy between two connections until either closes; `a` may be TLS.
fn splice(mut a: impl Read + Write, a_socket: &TcpStream, mut b: TcpStream) {
    let tick = Some(Duration::from_millis(5));
    a_socket.set_read_timeout(tick).unwrap();
    b.set_read_timeout(tick).unwrap();
    let mut buf = [0u8; 16384];
    let timed_out = |e: &io::Error| {
        matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        )
    };
    loop {
        match a.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => {
                if b.write_all(&buf[..n]).is_err() {
                    return;
                }
            }
            Err(e) if timed_out(&e) => {}
            Err(_) => return,
        }
        match b.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => {
                if a.write_all(&buf[..n]).and_then(|()| a.flush()).is_err() {
                    return;
                }
            }
            Err(e) if timed_out(&e) => {}
            Err(_) => return,
        }
    }
}

/// An HTTP proxy that takes one `CONNECT` (to anywhere, it goes to
/// `backend`), or refuses it with 407.
fn proxy(backend: std::net::SocketAddr, refuse: bool) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0u8];
            socket.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        assert!(head.starts_with(b"CONNECT relay.example.com:"), "{head:?}");
        if refuse {
            socket
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .unwrap();
            return;
        }
        socket
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .unwrap();
        let backend = TcpStream::connect(backend).unwrap();
        let clone = socket.try_clone().unwrap();
        splice(socket, &clone, backend);
    });
    addr
}

const TLS12_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

/// A TLS-terminating reverse proxy with a self-signed certificate (which
/// the node doesn't check), for one connection.
fn tls_terminator(backend: std::net::SocketAddr, tls12_only: bool) -> std::net::SocketAddr {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let certs = CertificateDer::pem_slice_iter(include_bytes!("../../testdata/websocket/cert.pem"))
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key =
        PrivateKeyDer::from_pem_slice(include_bytes!("../../testdata/websocket/key.pem")).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(if tls12_only {
                TLS12_ONLY
            } else {
                rustls::DEFAULT_VERSIONS
            })
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let clone = socket.try_clone().unwrap();
        let tls = rustls::StreamOwned::new(rustls::ServerConnection::new(config).unwrap(), socket);
        let backend = TcpStream::connect(backend).unwrap();
        splice(tls, &clone, backend);
    });
    addr
}

/// Answers a request for a connection: its ID and address, and where the
/// answer goes, with the doorbell to ring.
type Broker = Box<
    dyn Fn(
            u64,
            std::net::SocketAddr,
            crossbeam_channel::Sender<crate::util::connector::Connected>,
            Arc<crate::dataplane::stream::Doorbell>,
        ) + Send
        + Sync,
>;

/// A broker like the parent: connects (after `delay`), and hands over the
/// socket under way; refuses `refused`.
fn broker(delay: Duration, refused: Option<std::net::SocketAddr>) -> Broker {
    Box::new(move |id, addr, tx, doorbell| {
        thread::spawn(move || {
            thread::sleep(delay);
            let socket = match Some(addr) == refused {
                true => Err(io::Error::other("refused")),
                false => connector::connect(addr),
            };
            tx.send((id, socket)).unwrap();
            doorbell.ring();
        });
    })
}

/// A node's thread connects to `url` at `addr`, sends a datagram before
/// and after the connection opened, gets answers, and closes it.
fn exchange(url: &str, addr: std::net::SocketAddr, proxy: bool, relay: &mut Thread) {
    exchange_with(Thread::start(None), url, addr, proxy, relay);
}

fn exchange_with(
    mut node: Thread,
    url: &str,
    addr: std::net::SocketAddr,
    proxy: bool,
    relay: &mut Thread,
) {
    let id = node.ids.next();
    let target = Target {
        url: WsUrl::parse(url).unwrap(),
        addr,
        proxy,
    };
    assert!(node.commands.send(StreamCommand::Connect { id, target }));
    // before it's open: waits for it
    node.send(id, b"\x01early");
    let (at_relay, datagram) = relay.receive();
    assert_eq!(datagram, b"\x01early");
    node.send(id, b"\x01later");
    assert_eq!(relay.receive(), (at_relay, b"\x01later".to_vec()));
    relay.send(at_relay, b"\x01back");
    assert_eq!(node.receive(), (id, b"\x01back".to_vec()));

    assert!(node.commands.send(StreamCommand::Close { id }));
    assert_eq!(node.closed(), id);
    assert_eq!(relay.closed(), at_relay);
}

#[test]
fn connects_directly() {
    let (mut relay, addr) = relay();
    exchange("ws://relay.example.com/weft", addr, false, &mut relay);
}

/// In the sandbox, the parent opens the connections: datagrams sent
/// before its answer wait, too.
#[test]
fn connects_through_a_broker() {
    let (mut relay, addr) = relay();
    let node = Thread::start_with(None, Some(broker(Duration::from_millis(100), None)));
    exchange_with(node, "ws://relay.example.com/weft", addr, false, &mut relay);
}

#[test]
fn refused_and_late_answers_close_the_connection() {
    let (relay, addr) = relay();
    let mut node = Thread::start_with(None, Some(broker(Duration::from_millis(100), Some(addr))));
    let target = || Target {
        url: WsUrl::parse("ws://relay.example.com/weft").unwrap(),
        addr,
        proxy: false,
    };
    // refused
    let id = node.ids.next();
    assert!(node.commands.send(StreamCommand::Connect {
        id,
        target: target()
    }));
    assert_eq!(node.closed(), id);
    // closed before the answer: reported once, the answer dropped
    let id = node.ids.next();
    assert!(node.commands.send(StreamCommand::Connect {
        id,
        target: target()
    }));
    assert!(node.commands.send(StreamCommand::Close { id }));
    assert_eq!(node.closed(), id);
    thread::sleep(Duration::from_millis(300));
    assert!(node.control.try_recv().is_err());
    drop(relay);
}

#[test]
fn connects_through_a_proxy() {
    let (mut relay, addr) = relay();
    let proxy = proxy(addr, false);
    exchange("ws://relay.example.com/weft", proxy, true, &mut relay);
}

#[test]
fn connects_with_tls_through_a_proxy() {
    let (mut relay, addr) = relay();
    let proxy = proxy(tls_terminator(addr, false), false);
    exchange("wss://relay.example.com/weft", proxy, true, &mut relay);
}

/// Some TLS-intercepting firewalls only offer TLS 1.2.
#[test]
fn connects_with_tls_1_2() {
    let (mut relay, addr) = relay();
    exchange(
        "wss://relay.example.com/weft",
        tls_terminator(addr, true),
        false,
        &mut relay,
    );
}

#[test]
fn failures_are_reported() {
    let (relay, addr) = relay();
    let mut node = Thread::start(None);
    let mut fail = |url: &str, addr, proxy| {
        let id = node.ids.next();
        let target = Target {
            url: WsUrl::parse(url).unwrap(),
            addr,
            proxy,
        };
        assert!(node.commands.send(StreamCommand::Connect { id, target }));
        assert_eq!(node.closed(), id, "{url}");
    };
    // wrong path: 404
    fail("ws://relay.example.com/other", addr, false);
    // refused by the proxy
    fail("ws://relay.example.com/weft", proxy(addr, true), true);
    // nobody listening
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    fail("ws://relay.example.com/weft", closed, false);
    drop(relay);
}
