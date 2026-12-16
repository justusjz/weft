//! WebSocket framing (RFC 6455), without I/O: the paths to lighthouses
//! and relays through WebSocket (docs/wire-format.md, WebSocket Paths)
//! carry each Weft datagram as one binary message.
//!
//! The encoder writes every message as a single frame, masked by clients
//! and unmasked by servers. The decoder takes bytes as they arrive, and
//! yields complete messages (reassembled if a proxy split them), Pings
//! (to be answered with a Pong) and Closes; it ignores Pongs. Anything
//! RFC 6455 calls a protocol error, and everything Weft doesn't use
//! (text messages, extensions), is an error, after which the connection
//! must be closed.

use aws_lc_rs::digest;
use base64::Engine;

/// Largest message, in either direction: any Weft datagram fits.
pub const MAX_MESSAGE: usize = 65_535;
/// Largest frame header: 2 bytes, 8 bytes of length, 4 of masking key.
pub const MAX_HEADER: usize = 14;
/// Largest payload of a control frame (RFC 6455, section 5.5).
const MAX_CONTROL: usize = 125;

const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xa;

const FIN: u8 = 0x80;
const RSV: u8 = 0x70;
const MASKED: u8 = 0x80;

/// Which side of the connection we are: clients mask what they send, and
/// servers require masked frames.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Client,
    Server,
}

/// `Sec-WebSocket-Accept` for a `Sec-WebSocket-Key` (RFC 6455, section
/// 4.2.2): SHA-1 is what the RFC prescribes; it proves nothing here
/// beyond that the server speaks WebSocket.
pub fn accept_key(key: &str) -> String {
    const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(key.as_bytes());
    ctx.update(GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(ctx.finish())
}

/// Appends a binary message as a single frame. Clients pass a fresh,
/// unpredictable masking key for every frame (RFC 6455, section 5.3),
/// servers `None`.
pub fn encode_binary(out: &mut Vec<u8>, payload: &[u8], mask: Option<[u8; 4]>) {
    debug_assert!(payload.len() <= MAX_MESSAGE);
    encode(out, OP_BINARY, payload, mask);
}

/// Appends the Pong that answers a Ping with `payload`.
pub fn encode_pong(out: &mut Vec<u8>, payload: &[u8], mask: Option<[u8; 4]>) {
    debug_assert!(payload.len() <= MAX_CONTROL);
    encode(out, OP_PONG, payload, mask);
}

/// Appends a Ping with an empty payload.
pub fn encode_ping(out: &mut Vec<u8>, mask: Option<[u8; 4]>) {
    encode(out, OP_PING, &[], mask);
}

/// Appends a Close without a status code.
pub fn encode_close(out: &mut Vec<u8>, mask: Option<[u8; 4]>) {
    encode(out, OP_CLOSE, &[], mask);
}

fn encode(out: &mut Vec<u8>, opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) {
    let masked = if mask.is_some() { MASKED } else { 0 };
    out.push(FIN | opcode);
    match payload.len() {
        len @ 0..=125 => out.push(masked | len as u8),
        len @ 126..=0xffff => {
            out.push(masked | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        len => {
            out.push(masked | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    let start = out.len();
    if let Some(key) = mask {
        out.extend_from_slice(&key);
    }
    let at = out.len();
    out.extend_from_slice(payload);
    if let Some(key) = mask {
        apply_mask(&mut out[at..], key);
        debug_assert_eq!(at - start, 4);
    }
}

/// XORs `data` with the repeated masking key (masking and unmasking are
/// the same), eight bytes at a time.
fn apply_mask(data: &mut [u8], key: [u8; 4]) {
    let wide = u64::from_ne_bytes([
        key[0], key[1], key[2], key[3], key[0], key[1], key[2], key[3],
    ]);
    let (chunks, rest) = data.as_chunks_mut::<8>();
    for chunk in chunks {
        *chunk = (u64::from_ne_bytes(*chunk) ^ wide).to_ne_bytes();
    }
    // the rest starts at a multiple of 8, so at key offset 0
    for (i, byte) in rest.iter_mut().enumerate() {
        *byte ^= key[i % 4];
    }
}

/// What the decoder found.
#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// A complete binary message: one Weft datagram.
    Message(&'a [u8]),
    /// A Ping: answer with a Pong carrying the same payload.
    Ping(&'a [u8]),
    /// The other side closes the connection.
    Close,
}

/// A violation of RFC 6455, or something Weft doesn't use: the
/// connection must be closed.
#[derive(Debug, PartialEq, Eq)]
pub struct Error(pub &'static str);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// Decodes the frames of one connection's direction from us: `feed` it
/// what arrives, then call `next` until it returns `None`.
pub struct Decoder {
    role: Role,
    /// Received bytes; those before `start` are consumed.
    buf: Vec<u8>,
    start: usize,
    /// The fragments so far of a message that arrives in several frames.
    message: Vec<u8>,
    fragmented: bool,
    /// `message` was handed out by the last `next`: clear it first.
    handed_out: bool,
    failed: bool,
}

impl Decoder {
    pub fn new(role: Role) -> Decoder {
        Decoder {
            role,
            buf: Vec::new(),
            start: 0,
            message: Vec::new(),
            fragmented: false,
            handed_out: false,
            failed: false,
        }
    }

    /// Adds received bytes.
    pub fn feed(&mut self, data: &[u8]) {
        if self.start > 0 {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        self.buf.extend_from_slice(data);
    }

    /// How many received bytes the decoder holds that no event used yet.
    #[cfg(any(fuzzing, test))]
    pub fn pending(&self) -> usize {
        self.buf.len() - self.start
    }

    /// The next event, `None` if more bytes are needed. After an error,
    /// every call returns that error again.
    pub fn next(&mut self) -> Result<Option<Event<'_>>, Error> {
        if self.failed {
            return Err(Error("the connection already failed"));
        }
        if self.handed_out {
            self.message.clear();
            self.handed_out = false;
        }
        loop {
            let frame = match self.frame() {
                Ok(Some(frame)) => frame,
                Ok(None) => return Ok(None),
                Err(e) => {
                    self.failed = true;
                    return Err(e);
                }
            };
            let Frame {
                fin,
                opcode,
                payload,
            } = frame;
            match opcode {
                OP_BINARY if fin => return Ok(Some(Event::Message(&self.buf[payload]))),
                OP_BINARY | OP_CONTINUATION => {
                    self.message.extend_from_slice(&self.buf[payload]);
                    if fin {
                        self.fragmented = false;
                        self.handed_out = true;
                        return Ok(Some(Event::Message(&self.message)));
                    }
                    self.fragmented = true;
                }
                OP_PING => return Ok(Some(Event::Ping(&self.buf[payload]))),
                OP_PONG => {}
                OP_CLOSE => return Ok(Some(Event::Close)),
                _ => unreachable!("frame() checks the opcode"),
            }
        }
    }

    /// Takes the next complete frame off the buffer, checked and unmasked.
    fn frame(&mut self) -> Result<Option<Frame>, Error> {
        let data = &self.buf[self.start..];
        if data.len() < 2 {
            return Ok(None);
        }
        let (b0, b1) = (data[0], data[1]);
        let fin = b0 & FIN != 0;
        let opcode = b0 & 0x0f;
        if b0 & RSV != 0 {
            return Err(Error("reserved bits set (no extensions were negotiated)"));
        }
        let masked = b1 & MASKED != 0;
        if masked != (self.role == Role::Server) {
            return Err(Error(match self.role {
                Role::Server => "unmasked frame from the client",
                Role::Client => "masked frame from the server",
            }));
        }
        let control = opcode & 0x8 != 0;
        match opcode {
            OP_TEXT => return Err(Error("text message")),
            OP_CONTINUATION if !self.fragmented => {
                return Err(Error("continuation frame without a message"));
            }
            OP_BINARY if self.fragmented => {
                return Err(Error("new message before the last one ended"));
            }
            OP_CONTINUATION | OP_BINARY | OP_CLOSE | OP_PING | OP_PONG => {}
            _ => return Err(Error("unknown opcode")),
        }
        if control && !fin {
            return Err(Error("fragmented control frame"));
        }
        let (len, mut at) = match b1 & 0x7f {
            126 => {
                let Some(bytes) = data.get(2..4) else {
                    return Ok(None);
                };
                (u16::from_be_bytes(bytes.try_into().unwrap()) as u64, 4)
            }
            127 => {
                let Some(bytes) = data.get(2..10) else {
                    return Ok(None);
                };
                (u64::from_be_bytes(bytes.try_into().unwrap()), 10)
            }
            len => (len as u64, 2),
        };
        if control && len > MAX_CONTROL as u64 {
            return Err(Error("control frame too large"));
        }
        // `len` comes from the peer: check it alone first, so that the sum
        // can't wrap. Afterwards at most MAX_MESSAGE, so the casts below
        // don't truncate and `at + len` doesn't overflow.
        let so_far = if opcode == OP_CONTINUATION {
            self.message.len() as u64
        } else {
            0
        };
        if len > MAX_MESSAGE as u64 || so_far + len > MAX_MESSAGE as u64 {
            return Err(Error("message too large"));
        }
        let len = len as usize;
        let key = if masked {
            let Some(bytes) = data.get(at..at + 4) else {
                return Ok(None);
            };
            at += 4;
            Some([bytes[0], bytes[1], bytes[2], bytes[3]])
        } else {
            None
        };
        if data.len() < at + len {
            return Ok(None);
        }
        let payload = self.start + at..self.start + at + len;
        if let Some(key) = key {
            apply_mask(&mut self.buf[payload.clone()], key);
        }
        self.start = payload.end;
        Ok(Some(Frame {
            fin,
            opcode,
            payload,
        }))
    }
}

struct Frame {
    fin: bool,
    opcode: u8,
    payload: std::ops::Range<usize>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];

    /// All events of `data`, fed at once and byte by byte (which must
    /// agree), with owned payloads.
    fn decode(role: Role, data: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, Error> {
        fn run(d: &mut Decoder, out: &mut Vec<(u8, Vec<u8>)>) -> Result<(), Error> {
            while let Some(event) = d.next()? {
                out.push(match event {
                    Event::Message(m) => (b'm', m.to_vec()),
                    Event::Ping(p) => (b'p', p.to_vec()),
                    Event::Close => (b'c', Vec::new()),
                });
            }
            Ok(())
        }
        let mut whole = Decoder::new(role);
        whole.feed(data);
        let mut all = Vec::new();
        let whole_result = run(&mut whole, &mut all);

        let mut bytewise = Decoder::new(role);
        let mut each = Vec::new();
        let mut bytewise_result = Ok(());
        for b in data {
            bytewise.feed(&[*b]);
            bytewise_result = run(&mut bytewise, &mut each);
            if bytewise_result.is_err() {
                break;
            }
        }
        assert_eq!(whole_result, bytewise_result);
        assert_eq!(all, each);
        whole_result.map(|()| all)
    }

    #[test]
    fn accept_key_of_rfc_6455() {
        // section 1.3
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn examples_of_rfc_6455() {
        // section 5.7, with binary instead of text messages
        let unmasked = [0x82, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f];
        let masked = [
            0x82, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
        ];
        let hello = vec![(b'm', b"Hello".to_vec())];
        assert_eq!(decode(Role::Client, &unmasked).unwrap(), hello);
        assert_eq!(decode(Role::Server, &masked).unwrap(), hello);
        let mut out = Vec::new();
        encode_binary(&mut out, b"Hello", None);
        assert_eq!(out, unmasked);
        out.clear();
        encode_binary(&mut out, b"Hello", Some(KEY));
        assert_eq!(out, masked);

        let fragmented = [0x02, 0x03, 0x48, 0x65, 0x6c, 0x80, 0x02, 0x6c, 0x6f];
        assert_eq!(decode(Role::Client, &fragmented).unwrap(), hello);

        // a 256-byte message has a 16-bit length
        out.clear();
        encode_binary(&mut out, &[7; 256], None);
        assert_eq!(out[..4], [0x82, 0x7e, 0x01, 0x00]);
        assert_eq!(
            decode(Role::Client, &out).unwrap(),
            vec![(b'm', vec![7; 256])]
        );
    }

    #[test]
    fn roundtrip_with_control_frames_between_fragments() {
        let mut out = Vec::new();
        for len in [0, 1, 7, 8, 9, 125, 126, 127, 1000, 0xffff, MAX_MESSAGE] {
            let payload: Vec<u8> = (0..len).map(|i| i as u8).collect();
            encode_binary(&mut out, &payload, Some([1, 2, 3, (len % 256) as u8]));
        }
        let events = decode(Role::Server, &out).unwrap();
        assert_eq!(events.len(), 11);
        assert!(
            events
                .iter()
                .all(|(kind, m)| *kind == b'm' && m.iter().enumerate().all(|(i, b)| *b == i as u8))
        );

        // a Ping and a Pong between two fragments, then a Close
        let frames = [
            0x02, 0x01, 0xaa, // first fragment
            0x89, 0x02, 0x01, 0x02, // Ping
            0x8a, 0x00, // Pong, ignored
            0x80, 0x01, 0xbb, // last fragment
            0x88, 0x00, // Close
        ];
        let events = decode(Role::Client, &frames).unwrap();
        assert_eq!(
            events,
            vec![(b'p', vec![1, 2]), (b'm', vec![0xaa, 0xbb]), (b'c', vec![])]
        );

        out.clear();
        encode_pong(&mut out, &[1, 2], Some(KEY));
        encode_ping(&mut out, Some(KEY));
        encode_close(&mut out, Some(KEY));
        assert_eq!(
            decode(Role::Server, &out).unwrap(),
            vec![(b'p', vec![]), (b'c', vec![])]
        );
    }

    #[test]
    fn protocol_errors() {
        let error = |role, data: &[u8]| decode(role, data).unwrap_err().0;
        assert_eq!(
            error(Role::Server, &[0x82, 0x00]),
            "unmasked frame from the client"
        );
        assert_eq!(
            error(Role::Client, &[0x82, 0x80, 0, 0, 0, 0]),
            "masked frame from the server"
        );
        assert_eq!(error(Role::Client, &[0x81, 0x00]), "text message");
        assert_eq!(
            error(Role::Client, &[0xc2, 0x00]),
            "reserved bits set (no extensions were negotiated)"
        );
        assert_eq!(error(Role::Client, &[0x83, 0x00]), "unknown opcode");
        assert_eq!(
            error(Role::Client, &[0x80, 0x00]),
            "continuation frame without a message"
        );
        assert_eq!(
            error(Role::Client, &[0x02, 0x00, 0x82, 0x00]),
            "new message before the last one ended"
        );
        assert_eq!(
            error(Role::Client, &[0x09, 0x00]),
            "fragmented control frame"
        );
        assert_eq!(
            error(Role::Client, &[0x89, 0x7e, 0x00, 0x7e]),
            "control frame too large"
        );
        assert_eq!(
            error(Role::Client, &[0x82, 0x7f, 0, 0, 0, 0, 0, 1, 0, 0]),
            "message too large"
        );
        // too large only in sum
        assert_eq!(
            error(
                Role::Client,
                &[0x02, 0x7e, 0xff, 0xff]
                    .iter()
                    .copied()
                    .chain([0; 0xffff])
                    .chain([0x80, 0x01, 0])
                    .collect::<Vec<_>>()
            ),
            "message too large"
        );

        // lengths that wrap when added to what was received so far
        let mut wrapping = vec![0x02, 0x81, 0, 0, 0, 0, 0xaa];
        wrapping.extend([0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        wrapping.extend([0, 0, 0, 0]);
        assert_eq!(error(Role::Server, &wrapping), "message too large");
        let mut wrapping = vec![0x02, 0x01, 0xaa, 0x80, 0x7f];
        wrapping.extend([0xff; 8]);
        assert_eq!(error(Role::Client, &wrapping), "message too large");
        // just below the wrap
        let mut wrapping = vec![0x02, 0x01, 0xaa, 0x80, 0x7f, 0xff, 0xff, 0xff];
        wrapping.extend([0xff, 0xff, 0xff, 0xff, 0xfe]);
        assert_eq!(error(Role::Client, &wrapping), "message too large");

        // an error sticks
        let mut d = Decoder::new(Role::Client);
        d.feed(&[0x81, 0x00, 0x82, 0x00]);
        assert!(d.next().is_err());
        assert!(d.next().is_err());
    }
}
