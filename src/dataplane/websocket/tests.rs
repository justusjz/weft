use std::{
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
    let (mut senders, receiver) = stream::channel(1).unwrap();
    let io = WebSocketIo::new(
        Some(Listener {
            socket: listener,
            path: "/weft".into(),
        }),
        ids,
        receiver,
        BufferPool::leaked(64, RECV_BUF_SIZE),
        pipeline,
        producer,
        txs.pop().unwrap(),
        control_tx,
        stop,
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
