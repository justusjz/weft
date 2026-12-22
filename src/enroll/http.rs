//! A small HTTP/1.1 server for the reference server: one request per
//! connection (then it closes), over TLS from given certificate files or
//! plain (behind a reverse proxy, or for tests). Each connection gets a
//! thread that reads and parses the request, and answers it with the
//! handler: usually by sending it to the thread that owns the server's
//! state (`forward`), which sends the response back; signing in with OIDC
//! talks to the provider from the connection's thread first.

use std::{
    collections::HashMap,
    io::{self, Read, Write},
    net::{IpAddr, TcpListener, TcpStream},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use crossbeam_channel::{Sender, bounded};

/// Largest request head, and body.
const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 64 * 1024;
/// How long a connection may wait for each read or write.
const TIMEOUT: Duration = Duration::from_secs(10);
/// How long a connection may take to send all of its request (TLS
/// handshake included): one byte every few seconds doesn't keep it open.
const REQUEST_DEADLINE: Duration = Duration::from_secs(20);
/// Connections handled at once, and from one address (not behind a
/// reverse proxy, where every connection comes from the proxy's); more
/// are closed right away.
const MAX_CONNECTIONS: usize = 256;
const MAX_CONNECTIONS_PER_IP: usize = 32;

#[derive(Debug)]
pub struct Request {
    pub method: String,
    /// The path and query, as sent.
    pub target: String,
    pub body: Vec<u8>,
    /// The client's address: the connection's, or with `forwarded`, the
    /// last one in `X-Forwarded-For`.
    pub ip: IpAddr,
    /// The `Cookie` header, and `Origin` (for the web interface).
    pub cookie: Option<String>,
    pub origin: Option<String>,
    /// `Host`, for checking `Origin` before the server knows its URL.
    pub host: Option<String>,
    /// `X-CSRF-Token`, which the web interface's app sends.
    pub csrf: Option<String>,
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    /// For redirects.
    pub location: Option<String>,
    /// `Set-Cookie` headers.
    pub cookies: Vec<String>,
    /// `Cache-Control`, if not `no-store`.
    pub cache: Option<&'static str>,
}

impl Response {
    pub fn new(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Response {
        Response {
            status,
            content_type,
            body: body.into(),
            location: None,
            cookies: Vec::new(),
            cache: None,
        }
    }

    pub fn text(status: u16, text: &str) -> Response {
        Response::new(status, "text/plain; charset=utf-8", text)
    }

    pub fn redirect(location: String) -> Response {
        Response {
            location: Some(location),
            ..Response::new(303, "text/plain; charset=utf-8", "")
        }
    }
}

/// A request, and where its response goes.
pub type Job = (Request, Sender<Response>);

/// Answers a request, in its connection's thread.
pub type Handler = Arc<dyn Fn(Request) -> Response + Send + Sync>;

/// A handler that sends requests to `jobs`, and waits for the answer.
#[cfg(test)]
pub fn forward(jobs: Sender<Job>) -> Handler {
    Arc::new(move |request| ask(&jobs, request))
}

/// Send `request` to `jobs`, and wait for the answer.
pub fn ask(jobs: &Sender<Job>, request: Request) -> Response {
    let (reply, response) = bounded(1);
    if jobs.send((request, reply)).is_err() {
        return Response::text(503, "the server is stopping");
    }
    response
        .recv()
        .unwrap_or_else(|_| Response::text(500, "internal error"))
}

/// Accept connections forever, answering their requests with `handler`.
pub fn serve(
    listener: TcpListener,
    tls: Option<Arc<rustls::ServerConfig>>,
    forwarded: bool,
    handler: Handler,
) -> io::Result<()> {
    // connections by address, counted here alone: their threads say
    // when they're done
    let mut active: HashMap<IpAddr, usize> = HashMap::new();
    let mut total = 0;
    let (done_tx, done) = crossbeam_channel::unbounded::<IpAddr>();
    for stream in listener.incoming() {
        let release = |active: &mut HashMap<IpAddr, usize>, total: &mut usize, ip: IpAddr| {
            *total -= 1;
            if let Some(n) = active.get_mut(&ip) {
                *n -= 1;
                if *n == 0 {
                    active.remove(&ip);
                }
            }
        };
        for ip in done.try_iter() {
            release(&mut active, &mut total, ip);
        }
        let stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                log::debug!(error = e.to_string().as_str(); "accept failed");
                continue;
            }
        };
        let Ok(peer) = stream.peer_addr().map(|a| a.ip()) else {
            continue;
        };
        let from_peer = active.get(&peer).copied().unwrap_or(0);
        if total >= MAX_CONNECTIONS || (!forwarded && from_peer >= MAX_CONNECTIONS_PER_IP) {
            continue;
        }
        total += 1;
        *active.entry(peer).or_default() += 1;
        let (tls, handler, done_tx) = (tls.clone(), handler.clone(), done_tx.clone());
        let spawned = thread::Builder::new().spawn(move || {
            if let Err(e) = connection(stream, tls, forwarded, &*handler) {
                log::debug!(error = e.to_string().as_str(); "HTTP connection failed");
            }
            let _ = done_tx.send(peer);
        });
        if spawned.is_err() {
            release(&mut active, &mut total, peer);
        }
    }
    Ok(())
}

fn connection(
    stream: TcpStream,
    tls: Option<Arc<rustls::ServerConfig>>,
    forwarded: bool,
    handler: &(dyn Fn(Request) -> Response + Send + Sync),
) -> io::Result<()> {
    stream.set_write_timeout(Some(TIMEOUT))?;
    let peer = stream.peer_addr()?.ip();
    let stream = Deadline {
        stream,
        until: Some(Instant::now() + REQUEST_DEADLINE),
    };
    match tls {
        Some(config) => {
            let connection = rustls::ServerConnection::new(config).map_err(io::Error::other)?;
            let mut stream = rustls::StreamOwned::new(connection, stream);
            exchange(&mut stream, peer, forwarded, handler, |s| {
                s.sock.until = None
            })?;
            stream.conn.send_close_notify();
            stream.flush()
        }
        None => {
            let mut stream = stream;
            exchange(&mut stream, peer, forwarded, handler, |s| s.until = None)
        }
    }
}

/// A connection whose reads, until `until`, also have to be done by then
/// (see `REQUEST_DEADLINE`); each read waits at most `TIMEOUT`.
struct Deadline {
    stream: TcpStream,
    until: Option<Instant>,
}

impl Read for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut wait = TIMEOUT;
        if let Some(until) = self.until {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "request too slow"));
            }
            wait = wait.min(left);
        }
        self.stream.set_read_timeout(Some(wait))?;
        self.stream.read(buf)
    }
}

impl Write for Deadline {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Read the request, then (once it's all there, `relax`: the handler may
/// take a while) answer it.
fn exchange<S: Read + Write>(
    stream: &mut S,
    peer: IpAddr,
    forwarded: bool,
    handler: &(dyn Fn(Request) -> Response + Send + Sync),
    relax: impl FnOnce(&mut S),
) -> io::Result<()> {
    let response = match read_request(stream, peer, forwarded) {
        Ok(request) => {
            relax(stream);
            handler(request)
        }
        Err(Malformed(status)) => Response::text(status, "bad request"),
    };
    write_response(stream, &response)
}

pub(crate) struct Malformed(pub(crate) u16);

impl From<io::Error> for Malformed {
    fn from(_: io::Error) -> Malformed {
        Malformed(400)
    }
}

pub(crate) fn read_request(
    stream: &mut impl Read,
    peer: IpAddr,
    forwarded: bool,
) -> Result<Request, Malformed> {
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0; 4096];
    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(Malformed(400));
        }
        buffer.extend_from_slice(&chunk[..n]);
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut parsed = httparse::Request::new(&mut headers);
        match parsed.parse(&buffer) {
            Ok(httparse::Status::Partial) if buffer.len() < MAX_HEAD => continue,
            Ok(httparse::Status::Partial) => return Err(Malformed(431)),
            Err(_) => return Err(Malformed(400)),
            Ok(httparse::Status::Complete(head)) => {
                let header = |name: &str| {
                    parsed
                        .headers
                        .iter()
                        .find(|h| h.name.eq_ignore_ascii_case(name))
                        .and_then(|h| std::str::from_utf8(h.value).ok())
                        .map(str::trim)
                };
                if header("transfer-encoding").is_some() {
                    return Err(Malformed(411));
                }
                let length = content_length(parsed.headers)?;
                if length > MAX_BODY {
                    return Err(Malformed(413));
                }
                // the proxy's entry is the last one: of the last line, since
                // lines of one header count as one comma-separated list,
                // and a client may send its own lines first
                let ip = if forwarded {
                    parsed
                        .headers
                        .iter()
                        .rfind(|h| h.name.eq_ignore_ascii_case("x-forwarded-for"))
                        .and_then(|h| std::str::from_utf8(h.value).ok())
                        .and_then(|list| list.rsplit(',').next())
                        .and_then(|ip| ip.trim().parse().ok())
                        .unwrap_or(peer)
                } else {
                    peer
                };
                let request = Request {
                    method: parsed.method.unwrap_or_default().to_owned(),
                    target: parsed.path.unwrap_or_default().to_owned(),
                    body: Vec::new(),
                    ip,
                    cookie: header("cookie").map(str::to_owned),
                    origin: header("origin").map(str::to_owned),
                    host: header("host").map(str::to_owned),
                    csrf: header("x-csrf-token").map(str::to_owned),
                };
                let mut body = buffer[head..].to_vec();
                if body.len() > length {
                    return Err(Malformed(400));
                }
                let start = body.len();
                body.resize(length, 0);
                stream.read_exact(&mut body[start..])?;
                return Ok(Request { body, ..request });
            }
        }
    }
}

/// The body's length from `Content-Length`: digits only (Rust's parser
/// takes a sign too), and in one header, once (RFC 9112 6.3 says to refuse
/// several, even if they agree); none: no body.
fn content_length(headers: &[httparse::Header]) -> Result<usize, Malformed> {
    let mut lengths = headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("content-length"));
    match (lengths.next(), lengths.next()) {
        (None, _) => Ok(0),
        (Some(header), None) => std::str::from_utf8(header.value)
            .ok()
            .map(str::trim)
            .filter(|text| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|text| text.parse().ok())
            .ok_or(Malformed(400)),
        _ => Err(Malformed(400)),
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        303 => "See Other",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

/// Whether `value` may go into a header: no control characters (a CR or
/// LF would end it, and start headers, or the body, of the value's
/// choosing; a redirect's URL comes from the OIDC provider's discovery
/// document, say).
fn header_safe(value: &str) -> bool {
    !value.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn write_response(stream: &mut impl Write, response: &Response) -> io::Result<()> {
    if !(header_safe(response.content_type)
        && response.location.as_deref().is_none_or(header_safe)
        && response.cookies.iter().all(|c| header_safe(c)))
    {
        log::warn!(status = response.status; "HTTP response with control characters in a header, not sent");
        return write_response(stream, &Response::text(500, "internal error"));
    }
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\
         Cache-Control: {}\r\nX-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'self' 'unsafe-inline'; \
         script-src 'self'; connect-src 'self'; img-src 'self' data:; form-action 'none'; \
         frame-ancestors 'none'; base-uri 'none'\r\n",
        response.status,
        reason(response.status),
        response.content_type,
        response.body.len(),
        response.cache.unwrap_or("no-store"),
    );
    if let Some(location) = &response.location {
        head.push_str(&format!("Location: {location}\r\n"));
    }
    for cookie in &response.cookies {
        head.push_str(&format!("Set-Cookie: {cookie}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()
}

/// TLS from a certificate chain and key in PEM files.
pub fn tls_config(certificate: &str, key: &str) -> io::Result<Arc<rustls::ServerConfig>> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let invalid = |what: &str, e: rustls::pki_types::pem::Error| {
        io::Error::new(io::ErrorKind::InvalidData, format!("{what}: {e}"))
    };
    let chain = CertificateDer::pem_slice_iter(certificate.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| invalid("TLS certificate", e))?;
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(|e| invalid("TLS key", e))?;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .cipher_suites
        .retain(|suite| suite.version() == &rustls::version::TLS13);
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Dec 14 review #5: a client that sends a byte at a time, never
    /// waiting long enough for a read's timeout, still has to be done by
    /// the deadline.
    #[test]
    fn a_slow_request_runs_into_the_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = thread::spawn(move || {
            let mut stream = TcpStream::connect(addr).unwrap();
            for _ in 0..40 {
                if stream.write_all(b"G").is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(25));
            }
        });
        let (stream, _) = listener.accept().unwrap();
        let start = Instant::now();
        let mut stream = Deadline {
            stream,
            until: Some(start + Duration::from_millis(200)),
        };
        let result = read_request(&mut stream, "192.0.2.1".parse().unwrap(), false);
        assert!(matches!(result, Err(Malformed(400))));
        let took = start.elapsed();
        assert!(
            took >= Duration::from_millis(200) && took < Duration::from_millis(600),
            "{took:?}"
        );
        drop(stream);
        client.join().unwrap();
    }

    fn parse(bytes: &[u8]) -> Result<Request, u16> {
        read_request(&mut &bytes[..], "192.0.2.1".parse().unwrap(), true).map_err(|m| m.0)
    }

    #[test]
    fn requests() {
        let request =
            parse(b"POST /v1/enroll HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc").unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.target, "/v1/enroll");
        assert_eq!(request.body, b"abc");
        let forwarded =
            parse(b"GET / HTTP/1.1\r\nX-Forwarded-For: 198.51.100.1, 203.0.113.5\r\n\r\n").unwrap();
        assert_eq!(forwarded.ip, "203.0.113.5".parse::<IpAddr>().unwrap());
        // a client's own line comes first; the proxy's last
        let forwarded = parse(
            b"GET / HTTP/1.1\r\nX-Forwarded-For: 10.0.0.1\r\nX-Forwarded-For: 203.0.113.5\r\n\r\n",
        )
        .unwrap();
        assert_eq!(forwarded.ip, "203.0.113.5".parse::<IpAddr>().unwrap());
        assert_eq!(
            parse(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n").err(),
            Some(411)
        );
        assert_eq!(
            parse(b"POST / HTTP/1.1\r\nContent-Length: 999999\r\n\r\n").err(),
            Some(413)
        );
        assert_eq!(
            parse(b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nab").err(),
            Some(400)
        );
        assert_eq!(parse(b"garbage\r\n\r\n").err(), Some(400));
        // Content-Length: digits only, once
        for head in [
            &b"POST / HTTP/1.1\r\nContent-Length: +3\r\n\r\nabc"[..],
            b"POST / HTTP/1.1\r\nContent-Length: -0\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: \r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc",
            b"POST / HTTP/1.1\r\nContent-Length: 3\r\ncontent-length: 0\r\n\r\nabc",
        ] {
            assert_eq!(
                parse(head).err(),
                Some(400),
                "{}",
                String::from_utf8_lossy(head)
            );
        }
    }

    /// A header value with a CR or LF isn't sent: a 500 instead.
    #[test]
    fn header_values_with_control_characters() {
        let written = |response: Response| {
            let mut out = Vec::new();
            write_response(&mut out, &response).unwrap();
            String::from_utf8(out).unwrap()
        };
        let ok = written(Response::redirect("https://idp.example/auth?a=b".into()));
        assert!(ok.starts_with("HTTP/1.1 303 "));
        assert!(ok.contains("\r\nLocation: https://idp.example/auth?a=b\r\n"));
        for evil in [
            "https://idp.example/\r\nSet-Cookie: x=y",
            "https://idp.example/\n",
            "a\0b",
        ] {
            let out = written(Response::redirect(evil.into()));
            assert!(out.starts_with("HTTP/1.1 500 "), "{out}");
            assert!(!out.contains("Location") && !out.contains("x=y"), "{out}");
            let mut cookie = Response::text(200, "ok");
            cookie.cookies.push(evil.into());
            assert!(written(cookie).starts_with("HTTP/1.1 500 "));
        }
    }

    /// The client's transport against this server, with the protocol's
    /// state machine behind it.
    #[test]
    fn client_and_server() {
        use crate::{
            controlplane::{cert::TrustAnchor, sign::SigningKey},
            enroll::{
                client::{Client, Enrollment},
                https::Https,
                message::Invite,
                server::{Check, Context, Directory, Grant, Settings},
                store::Server,
            },
        };
        struct Allow;
        impl<T> Directory<T> for Allow {
            fn check(&mut self, _: &T, _: &str) -> crate::enroll::store::Result<Check> {
                Ok(Check::Allowed { groups: vec![] })
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let ca = SigningKey::generate();
        let anchor = TrustAnchor {
            public_key: ca.public_key().clone(),
            name: None,
            not_after: None,
        };
        let settings = Settings {
            url: url.clone(),
            cas: vec![anchor.clone()],
            networks: vec![crate::enroll::server::AddressRange::new(
                "fd00::/64".parse().unwrap(),
            )],
            reserved: vec![],
            certificate_lifetime: 86400,
            bundle_lifetime: 86400,
            poll_interval: 60,
            machine_poll_interval: 60,
            max_devices_per_user: 16,
            lighthouses: vec![],
            relays: vec![],
            hosts: vec![],
            dns_forward: Vec::new(),
            hostname_zone: None,
            routes: Vec::new(),
            segments: Vec::new(),
            blocked: vec![],
        };
        let mut server =
            Server::new(settings, ca, Allow, crate::enroll::store::Store::memory()).unwrap();
        let code = server
            .create_code(
                Grant {
                    name: "printer".into(),
                    groups: vec![],
                    user: None,
                    addresses: None,
                    machine: false,
                    expires: u64::MAX,
                },
                0,
            )
            .unwrap()
            .unwrap();
        let (jobs, requests) = crossbeam_channel::unbounded::<Job>();
        thread::spawn(move || serve(listener, None, false, forward(jobs)));
        thread::spawn(move || {
            for (request, reply) in requests {
                let now = crate::node::now();
                let answer = server.handle(
                    &request.body,
                    &Context {
                        now,
                        ip: Some(request.ip),
                    },
                );
                let _ = reply.send(Response::new(200, "application/cbor", answer));
            }
        });
        let invite = Invite {
            server: url,
            ca: Some(anchor.public_key.fingerprint()),
            code: Some(code),
            machine: false,
        };
        let mut client = Client::new(Https::new(&[], None));
        let enrollment = client
            .enroll(
                &invite,
                SigningKey::generate(),
                "printer",
                "linux",
                crate::node::now(),
            )
            .unwrap();
        assert!(matches!(enrollment, Enrollment::Done { .. }));
    }
}
