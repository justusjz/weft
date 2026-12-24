//! The reference server's HTTP/1.1, with hyper: one request per
//! connection (then it closes), over TLS from given certificate files or
//! plain (behind a reverse proxy, or for tests). Each connection gets a
//! thread that has hyper read and parse the request, and answers it with
//! the handler: usually by sending it to the thread that owns the server's
//! state (`forward`), which sends the response back; signing in with OIDC
//! talks to the provider from the connection's thread first.
//!
//! hyper is all there is to it: no async runtime. A connection's thread
//! polls hyper itself, and its reads and writes block (see `Blocking` and
//! `block_on`), so that timeouts are the socket's.

use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap},
    convert::Infallible,
    future::{Future, poll_fn},
    io::{self, Read, Write},
    net::{IpAddr, Ipv6Addr, Shutdown, TcpListener, TcpStream},
    pin::{Pin, pin},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    thread,
    time::{Duration, Instant},
};

use crossbeam_channel::{Sender, bounded};
use hyper::{
    HeaderMap, StatusCode,
    body::{Body, Bytes, Frame, Incoming, SizeHint},
    header::{self, HeaderValue},
    rt::ReadBufCursor,
    server::conn::http1,
    service::service_fn,
};

use super::server::client_network;

/// Largest request head, its most headers, and the largest body.
const MAX_HEAD: usize = 16 * 1024;
const MAX_HEADERS: usize = 32;
const MAX_BODY: usize = 64 * 1024;
/// How long a connection may wait for each read or write.
const TIMEOUT: Duration = Duration::from_secs(10);
/// How long a connection may take to send all of its request (TLS
/// handshake included): one byte every few seconds doesn't keep it open.
const REQUEST_DEADLINE: Duration = Duration::from_secs(20);
/// How long it may take to send the request's head (TLS handshake
/// included): a few packets, so that connections that send nothing, which
/// count for no client behind a reverse proxy, are gone soon.
const HEAD_DEADLINE: Duration = Duration::from_secs(5);
/// How long a client may take to receive the response: reading a few
/// bytes every few seconds doesn't keep the connection open.
const RESPONSE_DEADLINE: Duration = Duration::from_secs(120);
/// Connections handled at once, and from one client (see
/// `client_network`); more are closed right away. Behind a reverse proxy,
/// where every connection comes from the proxy's address, a client's
/// connections count once its request's head is there, and get a 429.
/// When all are taken, a new one takes the place of the oldest one whose
/// head isn't there yet (see `serve`).
const MAX_CONNECTIONS: usize = 256;
const MAX_CONNECTIONS_PER_IP: usize = 32;
/// Connections from one IPv6 /48 at once (see `Counts`).
const MAX_CONNECTIONS_PER_SITE: usize = 96;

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

/// The /48 of an IPv6 client (see `client_network`): what one customer
/// usually has, with 65536 clients in it; None for IPv4.
fn client_site(client: IpAddr) -> Option<IpAddr> {
    match client {
        IpAddr::V6(v6) => Some(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 80)).into()),
        IpAddr::V4(_) => None,
    }
}

/// How many connections each client has (`MAX_CONNECTIONS_PER_IP` at
/// most), and each IPv6 /48 (`MAX_CONNECTIONS_PER_SITE` at most): whoever
/// has one has many /64s, and would take all connections with a few of
/// them.
#[derive(Default)]
struct Counts {
    clients: HashMap<IpAddr, usize>,
    sites: HashMap<IpAddr, usize>,
}

impl Counts {
    /// One more from `client` (see `client_network`), until `remove`;
    /// false if it has too many already.
    fn add(&mut self, client: IpAddr) -> bool {
        let site = client_site(client);
        let of =
            |counts: &HashMap<IpAddr, usize>, key: IpAddr| counts.get(&key).copied().unwrap_or(0);
        if of(&self.clients, client) >= MAX_CONNECTIONS_PER_IP
            || site.is_some_and(|site| of(&self.sites, site) >= MAX_CONNECTIONS_PER_SITE)
        {
            return false;
        }
        *self.clients.entry(client).or_default() += 1;
        if let Some(site) = site {
            *self.sites.entry(site).or_default() += 1;
        }
        true
    }

    fn remove(&mut self, client: IpAddr) {
        let one_less = |counts: &mut HashMap<IpAddr, usize>, key| {
            if let Some(count) = counts.get_mut(&key) {
                *count -= 1;
                if *count == 0 {
                    counts.remove(&key);
                }
            }
        };
        one_less(&mut self.clients, client);
        if let Some(site) = client_site(client) {
            one_less(&mut self.sites, site);
        }
    }
}

/// How many requests each client has in progress, behind a reverse proxy.
#[derive(Default)]
pub(crate) struct Clients(Mutex<Counts>);

impl Clients {
    fn lock(&self) -> MutexGuard<'_, Counts> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// One more from `ip`, until the `Slot` is dropped; None if it has too
    /// many already.
    fn enter(&self, ip: IpAddr) -> Option<Slot<'_>> {
        let client = client_network(ip);
        // (a `Slot` only for one that's counted: dropping it counts down)
        let added = self.lock().add(client);
        added.then(|| Slot {
            clients: self,
            client,
        })
    }
}

/// See `Clients::enter`.
struct Slot<'a> {
    clients: &'a Clients,
    client: IpAddr,
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.clients.lock().remove(self.client);
    }
}

/// A connection `serve` has a thread for.
struct Open {
    /// Its client (see `client_network`).
    peer: IpAddr,
    /// To close it from outside its thread.
    stream: TcpStream,
    /// Whether its request's head is there.
    head: Arc<AtomicBool>,
}

/// Accept connections forever, answering their requests with `handler`.
pub fn serve(
    listener: TcpListener,
    tls: Option<Arc<rustls::ServerConfig>>,
    forwarded: bool,
    handler: Handler,
) -> io::Result<()> {
    // connections and their clients, counted here alone: their threads say
    // when they're done. Their numbers ascend: the first is the oldest.
    let mut open: BTreeMap<u64, Open> = BTreeMap::new();
    let mut active = Counts::default();
    let mut next = 0u64;
    let clients = forwarded.then(|| Arc::new(Clients::default()));
    let (done_tx, done) = crossbeam_channel::unbounded::<u64>();
    for stream in listener.incoming() {
        for number in done.try_iter() {
            // (one whose place was taken is gone already)
            if let Some(connection) = open.remove(&number) {
                active.remove(connection.peer);
            }
        }
        let stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                log::debug!(error = e.to_string().as_str(); "accept failed");
                continue;
            }
        };
        let Ok(peer) = stream.peer_addr().map(|a| client_network(a.ip())) else {
            continue;
        };
        let Ok(handle) = stream.try_clone() else {
            continue;
        };
        if !forwarded && !active.add(peer) {
            continue;
        }
        if open.len() >= MAX_CONNECTIONS {
            // the oldest one that hasn't sent its head makes way: those
            // that send nothing (which cost nothing, and count for no
            // client behind a reverse proxy) don't keep others out. One
            // that sent it is being answered, and has its client's limit.
            let waiting = open
                .iter()
                .find(|(_, connection)| !connection.head.load(Ordering::Relaxed))
                .map(|(number, _)| *number);
            let Some(connection) = waiting.and_then(|number| open.remove(&number)) else {
                if !forwarded {
                    active.remove(peer);
                }
                continue;
            };
            // its thread's read ends, and it with it
            let _ = connection.stream.shutdown(Shutdown::Both);
            if !forwarded {
                active.remove(connection.peer);
            }
        }
        let number = next;
        next += 1;
        let head = Arc::new(AtomicBool::new(false));
        let (tls, handler, done_tx) = (tls.clone(), handler.clone(), done_tx.clone());
        let clients = clients.clone();
        let noted = head.clone();
        let spawned = thread::Builder::new().spawn(move || {
            if let Err(e) = connection(stream, tls, clients.as_deref(), noted, &*handler) {
                log::debug!(error = e.to_string().as_str(); "HTTP connection failed");
            }
            let _ = done_tx.send(number);
        });
        if spawned.is_ok() {
            let stream = handle;
            open.insert(number, Open { peer, stream, head });
        } else if !forwarded {
            active.remove(peer);
        }
    }
    Ok(())
}

fn connection(
    stream: TcpStream,
    tls: Option<Arc<rustls::ServerConfig>>,
    forwarded: Option<&Clients>,
    head: Arc<AtomicBool>,
    handler: &(dyn Fn(Request) -> Response + Send + Sync),
) -> io::Result<()> {
    let peer = stream.peer_addr()?.ip();
    let noted = head.clone();
    let head_by = Instant::now() + HEAD_DEADLINE;
    let mut stream = Deadline::new(stream, REQUEST_DEADLINE, RESPONSE_DEADLINE).head(head_by, head);
    let head = &*noted;
    let result = match tls {
        Some(config) => rustls::ServerConnection::new(config)
            .map_err(io::Error::other)
            .and_then(|connection| {
                let mut stream = rustls::StreamOwned::new(connection, &mut stream);
                let result = exchange(&mut stream, peer, forwarded, head, handler);
                // also after an error: hyper has answered what isn't HTTP
                if !stream.conn.is_handshaking() {
                    stream.conn.send_close_notify();
                    stream.flush()?;
                }
                result
            }),
        None => exchange(&mut stream, peer, forwarded, head, handler),
    };
    // dropping it doesn't close it anymore: `serve` has it too, until it
    // gets to hear that this one is done
    let _ = stream.stream.shutdown(Shutdown::Both);
    result
}

/// A connection whose reads have to be done by `until` (see
/// `REQUEST_DEADLINE`; there are none after the request), those of the
/// request's head earlier (see `HEAD_DEADLINE`), and its writes `writing`
/// after the first one since the last read (see `RESPONSE_DEADLINE`); each
/// read and write waits at most `TIMEOUT`.
struct Deadline {
    stream: TcpStream,
    until: Instant,
    /// Until when the head has to be there, and whether it is.
    head: Option<(Instant, Arc<AtomicBool>)>,
    writing: Duration,
    written_until: Option<Instant>,
}

impl Deadline {
    fn new(stream: TcpStream, reading: Duration, writing: Duration) -> Deadline {
        Deadline {
            stream,
            until: Instant::now() + reading,
            head: None,
            writing,
            written_until: None,
        }
    }

    /// With the request's head there by `until`; `there` says when it is
    /// (see `exchange`).
    fn head(mut self, until: Instant, there: Arc<AtomicBool>) -> Deadline {
        self.head = Some((until, there));
        self
    }
}

impl Read for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let until = match &self.head {
            Some((until, there)) if !there.load(Ordering::Relaxed) => self.until.min(*until),
            _ => self.until,
        };
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "request too slow"));
        }
        self.stream.set_read_timeout(Some(TIMEOUT.min(left)))?;
        self.written_until = None;
        self.stream.read(buf)
    }
}

impl Write for Deadline {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let now = Instant::now();
        let until = *self.written_until.get_or_insert(now + self.writing);
        let left = until.saturating_duration_since(now);
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "client too slow"));
        }
        self.stream.set_write_timeout(Some(TIMEOUT.min(left)))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Read one request, and answer it. What isn't HTTP, or is too large,
/// hyper refuses by itself (400, 414 or 431). `forwarded`: the client's
/// address is in `X-Forwarded-For`, and its requests are limited here.
/// `head` is set once the request's head is there.
pub(crate) fn exchange<S: Read + Write>(
    stream: &mut S,
    peer: IpAddr,
    forwarded: Option<&Clients>,
    head: &AtomicBool,
    handler: &(dyn Fn(Request) -> Response + Send + Sync),
) -> io::Result<()> {
    // whether the request is over: all there, or refused
    let over = AtomicBool::new(false);
    let over = &over;
    // the client's place among its others, until the response is out
    let slot = RefCell::new(None);
    let service = service_fn(|request: hyper::Request<Incoming>| {
        head.store(true, Ordering::Relaxed);
        // here, not in the future: hyper reads some of the body before it
        // polls that
        let client = forwarded.and_then(|_| forwarded_for(request.headers()));
        if let (Some(clients), Some(ip)) = (forwarded, client) {
            *slot.borrow_mut() = clients.enter(ip);
        }
        let length = match client {
            Some(_) if slot.borrow().is_none() => Err(StatusCode::TOO_MANY_REQUESTS),
            _ => body_length(request.body()),
        };
        over.store(length.is_err(), Ordering::Relaxed);
        async move {
            let request = match length {
                Ok(length) => receive(request, length, client.unwrap_or(peer)).await,
                Err(status) => Err(status),
            };
            over.store(true, Ordering::Relaxed);
            let response = match request {
                // it may take a while: nothing else happens in this thread
                Ok(request) => handler(request),
                Err(StatusCode::TOO_MANY_REQUESTS) => {
                    Response::text(429, "too many requests at once")
                }
                Err(status) => Response::text(status.as_u16(), "bad request"),
            };
            Ok::<_, Infallible>(encode(response))
        }
    });
    let connection = http1::Builder::new()
        .keep_alive(false)
        // don't read on to notice a client that goes away meanwhile: the
        // read would block
        .half_close(true)
        // `Deadline` has the timeouts
        .header_read_timeout(None)
        .max_buf_size(MAX_HEAD)
        .max_headers(MAX_HEADERS)
        .title_case_headers(true)
        .serve_connection(
            Blocking {
                stream,
                yielded: false,
                over,
            },
            service,
        );
    block_on(connection)?.map_err(io::Error::other)
}

/// Run `future` in this thread. All it can wait for is itself (hyper's
/// connection and the service pass the body on to each other, and `Blocking`
/// wakes it), as reads and writes block: when it's pending and hasn't been woken, it never will
/// be, which is an error rather than a thread that hangs.
fn block_on<F: Future>(future: F) -> io::Result<F::Output> {
    struct Woken(AtomicBool);
    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let woken = Arc::new(Woken(AtomicBool::new(false)));
    let waker = Waker::from(woken.clone());
    let mut future = pin!(future);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut Context::from_waker(&waker)) {
            return Ok(output);
        }
        if !woken.0.swap(false, Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Deadlock,
                "HTTP connection stalled",
            ));
        }
    }
}

/// A blocking stream for hyper. Each read is pending once before it blocks:
/// hyper writes what it has until then, a `100 Continue` that the client may
/// be waiting for. Once the request is `over`, reads give the end of the
/// stream: hyper would otherwise wait for more of a body that was refused.
struct Blocking<'a, S> {
    stream: &'a mut S,
    /// Whether the read was pending already.
    yielded: bool,
    over: &'a AtomicBool,
}

impl<S: Read> hyper::rt::Read for Blocking<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.over.load(Ordering::Relaxed) {
            return Poll::Ready(Ok(()));
        }
        this.yielded = !this.yielded;
        if this.yielded {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        // a copy, as only unsafe code can read into hyper's buffer
        let mut chunk = [0; 4096];
        let most = chunk.len().min(buf.remaining());
        let n = this.stream.read(&mut chunk[..most])?;
        buf.put_slice(&chunk[..n]);
        Poll::Ready(Ok(()))
    }
}

impl<S: Write> hyper::rt::Write for Blocking<'_, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(self.get_mut().stream.write(buf))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.get_mut().stream.flush())
    }

    /// `connection` closes it.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

/// How long a request's body is, or the status to refuse it with: only
/// bodies with a Content-Length, or none, and no chunked ones.
fn body_length(body: &Incoming) -> Result<usize, StatusCode> {
    let length = body
        .size_hint()
        .exact()
        .ok_or(StatusCode::LENGTH_REQUIRED)?;
    usize::try_from(length)
        .ok()
        .filter(|&length| length <= MAX_BODY)
        .ok_or(StatusCode::PAYLOAD_TOO_LARGE)
}

fn text(value: &HeaderValue) -> Option<String> {
    let text = std::str::from_utf8(value.as_bytes()).ok()?;
    Some(text.trim().to_owned())
}

/// The client's address, as the reverse proxy says. Its entry is the last
/// one: of the last line, since lines of one header count as one
/// comma-separated list, and a client may send its own lines first.
fn forwarded_for(headers: &HeaderMap) -> Option<IpAddr> {
    let last = headers.get_all("x-forwarded-for").iter().next_back()?;
    text(last)?.rsplit(',').next()?.trim().parse().ok()
}

/// The handler's view of a request from `ip`, with all of its body (of
/// `length` bytes); or the status to refuse it with.
async fn receive(
    request: hyper::Request<Incoming>,
    length: usize,
    ip: IpAddr,
) -> Result<Request, StatusCode> {
    let (head, mut incoming) = request.into_parts();
    let mut body = Vec::with_capacity(length);
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut incoming).poll_frame(cx)).await {
        // the connection ended early, or was too slow
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Some(data) = frame.data_ref() {
            body.extend_from_slice(data);
        }
    }
    let header = |name: &str| head.headers.get(name).and_then(text);
    Ok(Request {
        method: head.method.as_str().to_owned(),
        target: head.uri.to_string(),
        body,
        ip,
        cookie: header("cookie"),
        origin: header("origin"),
        host: header("host"),
        csrf: header("x-csrf-token"),
    })
}

/// A response's body, in one piece.
struct Whole(Option<Bytes>);

impl Body for Whole {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(self.0.take().map(|data| Ok(Frame::data(data))))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.0.as_ref().map_or(0, |data| data.len() as u64))
    }
}

/// hyper's form of a response, with the headers every one has. hyper adds
/// `Content-Length`, `Connection: close` and `Date`.
fn encode(response: Response) -> hyper::Response<Whole> {
    let status = response.status;
    let (status, headers, body) = match headers(&response) {
        Ok(headers) => (
            StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            headers,
            response.body,
        ),
        Err(_) => {
            log::warn!(status; "HTTP response with control characters in a header, not sent");
            let error = Response::text(500, "internal error");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                headers(&error).expect("no control characters"),
                error.body,
            )
        }
    };
    let mut encoded = hyper::Response::new(Whole((!body.is_empty()).then(|| body.into())));
    *encoded.status_mut() = status;
    *encoded.headers_mut() = headers;
    encoded
}

/// A response's headers. `HeaderValue` takes no control characters (a CR or
/// LF would end it, and start headers, or the body, of the value's
/// choosing; a redirect's URL comes from the OIDC provider's discovery
/// document, say).
fn headers(response: &Response) -> Result<HeaderMap, header::InvalidHeaderValue> {
    let mut headers = HeaderMap::new();
    for (name, value) in [
        (header::CONTENT_TYPE, response.content_type),
        (header::CACHE_CONTROL, response.cache.unwrap_or("no-store")),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'self' 'unsafe-inline'; \
             script-src 'self'; connect-src 'self'; img-src 'self' data:; form-action 'none'; \
             frame-ancestors 'none'; base-uri 'none'",
        ),
    ] {
        headers.insert(name, HeaderValue::from_str(value)?);
    }
    if let Some(location) = &response.location {
        headers.insert(
            header::LOCATION,
            HeaderValue::from_bytes(location.as_bytes())?,
        );
    }
    for cookie in &response.cookies {
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_bytes(cookie.as_bytes())?,
        );
    }
    Ok(headers)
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

    /// A client's bytes, and what the server answered.
    struct Memory<'a> {
        input: &'a [u8],
        output: Vec<u8>,
        /// Whether reading past the input fails the test, rather than give
        /// the end of the stream: a client that waits, which would block.
        open: bool,
    }

    impl Read for Memory<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            assert!(!(self.open && self.input.is_empty()), "would block");
            self.input.read(buf)
        }
    }

    impl Write for Memory<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// What `exchange` gives the handler for `input`, and what it writes
    /// when the handler answers with `response`.
    fn run(input: &[u8], open: bool, response: fn() -> Response) -> (Vec<Request>, String) {
        let (seen, requests) = crossbeam_channel::unbounded();
        let mut stream = Memory {
            input,
            output: Vec::new(),
            open,
        };
        let result = exchange(
            &mut stream,
            "192.0.2.1".parse().unwrap(),
            Some(&Clients::default()),
            &AtomicBool::new(false),
            &move |request| {
                seen.send(request).unwrap();
                response()
            },
        );
        if let Err(e) = result {
            assert_ne!(e.kind(), io::ErrorKind::Deadlock);
        }
        (
            requests.try_iter().collect(),
            String::from_utf8(stream.output).unwrap(),
        )
    }

    /// The request the handler gets, or the status it's refused with.
    fn parse(input: &[u8]) -> Result<Request, u16> {
        let (mut requests, output) = run(input, true, || Response::text(200, "ok"));
        let status = output.split(' ').nth(1).unwrap().parse().unwrap();
        assert!(output.contains("\r\nConnection: close\r\n"), "{output}");
        assert_eq!(output.matches("HTTP/1.1 ").count(), 1, "{output}");
        match requests.pop() {
            Some(request) => {
                assert_eq!((status, requests.len()), (200, 0));
                Ok(request)
            }
            None => Err(status),
        }
    }

    /// Dec 14 review #5: a client that sends a byte at a time, never
    /// waiting long enough for a read's timeout, still has to be done by
    /// the deadline: with the head, and with the body.
    #[test]
    fn a_slow_request_runs_into_the_deadline() {
        for start in ["", "POST / HTTP/1.1\r\nContent-Length: 1000\r\n\r\n"] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let client = thread::spawn(move || {
                let mut stream = TcpStream::connect(addr).unwrap();
                stream.write_all(start.as_bytes()).unwrap();
                for _ in 0..40 {
                    if stream.write_all(b"G").is_err() {
                        return;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
            });
            let (stream, _) = listener.accept().unwrap();
            let start = Instant::now();
            let mut stream = Deadline::new(stream, Duration::from_millis(200), TIMEOUT);
            let head = AtomicBool::new(false);
            let _ = exchange(
                &mut stream,
                "192.0.2.1".parse().unwrap(),
                None,
                &head,
                &|_| panic!("not a whole request"),
            );
            let took = start.elapsed();
            assert!(
                took >= Duration::from_millis(200) && took < Duration::from_millis(600),
                "{took:?}"
            );
            drop(stream);
            client.join().unwrap();
        }
    }

    /// A client that takes the response a few bytes at a time runs into a
    /// deadline, too.
    #[test]
    fn a_slow_reader_runs_into_the_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        let (stream, _) = listener.accept().unwrap();
        let (stop, stopped) = bounded::<()>(0);
        let reader = thread::spawn(move || {
            let mut buf = [0; 65536];
            while stopped.recv_timeout(Duration::from_millis(5))
                == Err(crossbeam_channel::RecvTimeoutError::Timeout)
            {
                client.read_exact(&mut buf).unwrap();
            }
        });
        let start = Instant::now();
        let mut stream = Deadline::new(stream, TIMEOUT, Duration::from_millis(200));
        let head = AtomicBool::new(false);
        let result = exchange(
            &mut stream,
            "192.0.2.1".parse().unwrap(),
            None,
            &head,
            &|_| {
                // takes the reader seconds
                Response::text(200, &"x".repeat(64 << 20))
            },
        );
        assert!(result.is_err(), "sent in {:?}", start.elapsed());
        drop(stop);
        reader.join().unwrap();
    }

    /// Behind a proxy, one client can't take all connections.
    #[test]
    fn clients_behind_a_proxy_are_limited() {
        let clients = Clients::default();
        let status = |ip: &str| {
            let input = format!("GET / HTTP/1.1\r\nX-Forwarded-For: {ip}\r\n\r\n");
            let mut stream = Memory {
                input: input.as_bytes(),
                output: Vec::new(),
                open: false,
            };
            let peer = "192.0.2.1".parse().unwrap();
            let answer = |_| Response::text(200, "ok");
            let head = AtomicBool::new(false);
            exchange(&mut stream, peer, Some(&clients), &head, &answer).unwrap();
            let output = String::from_utf8(stream.output).unwrap();
            output.split(' ').nth(1).unwrap().to_owned()
        };
        let slots: Vec<Slot> = (0..MAX_CONNECTIONS_PER_IP)
            .map(|i| clients.enter(format!("2001:db8::{i:x}").parse().unwrap()))
            .collect::<Option<_>>()
            .unwrap();
        assert_eq!(status("2001:db8::ffff"), "429");
        assert_eq!(status("2001:db8:0:1::1"), "200");
        drop(slots);
        assert_eq!(status("2001:db8::ffff"), "200");
        // nor can one who has a /48, with a few of its /64s
        let slots: Vec<Slot> = (0..MAX_CONNECTIONS_PER_SITE)
            .map(|i| clients.enter(format!("2001:db8:0:{i:x}::1").parse().unwrap()))
            .collect::<Option<_>>()
            .unwrap();
        assert_eq!(status("2001:db8:0:ffff::1"), "429");
        assert_eq!(status("2001:db8:1::1"), "200");
        assert_eq!(status("192.0.2.7"), "200");
        drop(slots);
        assert_eq!(status("2001:db8:0:ffff::1"), "200");
        let counts = clients.lock();
        assert!(counts.clients.is_empty() && counts.sites.is_empty());
    }

    /// The head has less time than the whole request: a connection that
    /// sends none is gone by then, one that sent it has the rest.
    #[test]
    fn the_head_has_its_own_deadline() {
        for (start, least, most) in [
            ("GET / HTTP/1.1\r\nA: ", 100, 300),
            ("POST / HTTP/1.1\r\nContent-Length: 1000\r\n\r\n", 400, 800),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            client.write_all(start.as_bytes()).unwrap();
            let (stream, _) = listener.accept().unwrap();
            let started = Instant::now();
            let head = Arc::new(AtomicBool::new(false));
            let mut stream = Deadline::new(stream, Duration::from_millis(400), TIMEOUT)
                .head(started + Duration::from_millis(100), head.clone());
            let peer = "192.0.2.1".parse().unwrap();
            let _ = exchange(&mut stream, peer, None, &head, &|_| {
                panic!("not a whole request")
            });
            let took = started.elapsed().as_millis();
            assert!(took >= least && took < most, "{start:?}: {took} ms");
        }
    }

    /// When all connections are taken, a new one takes the place of the
    /// oldest that hasn't sent its request's head.
    #[test]
    fn idle_connections_make_way() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handler: Handler = Arc::new(|_| Response::text(200, "ok"));
        // (as behind a proxy: all of them are from one address here)
        thread::spawn(move || serve(listener, None, true, handler));
        let get = || {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
            stream.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
            let mut answer = String::new();
            let _ = stream.read_to_string(&mut answer);
            answer
        };
        let mut idle: Vec<TcpStream> = (0..MAX_CONNECTIONS)
            .map(|_| TcpStream::connect(addr).unwrap())
            .collect();
        // (the server has accepted them all once it answers a later one)
        for _ in 0..3 {
            assert!(get().starts_with("HTTP/1.1 200 "));
        }
        // the oldest ones were closed for these, and no others
        idle[0].set_read_timeout(Some(TIMEOUT)).unwrap();
        assert_eq!(idle[0].read(&mut [0; 1]).unwrap(), 0);
        let last = idle.last_mut().unwrap();
        last.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        let mut answer = String::new();
        last.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    }

    #[test]
    fn requests() {
        let request = parse(
            b"POST /v1/enroll?a=%20b HTTP/1.1\r\nHost: a\r\nCookie: c=d\r\nOrigin: https://a\r\n\
              x-csrf-token: t\r\nContent-Length: 3\r\n\r\nabc",
        )
        .unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.target, "/v1/enroll?a=%20b");
        assert_eq!(request.body, b"abc");
        assert_eq!(request.host.as_deref(), Some("a"));
        assert_eq!(request.cookie.as_deref(), Some("c=d"));
        assert_eq!(request.origin.as_deref(), Some("https://a"));
        assert_eq!(request.csrf.as_deref(), Some("t"));
        assert_eq!(request.ip, "192.0.2.1".parse::<IpAddr>().unwrap());
        // the largest body, in many reads
        let mut large =
            format!("POST / HTTP/1.1\r\nContent-Length: {MAX_BODY}\r\n\r\n").into_bytes();
        large.resize(large.len() + MAX_BODY, b'x');
        assert_eq!(parse(&large).unwrap().body, vec![b'x'; MAX_BODY]);
        let forwarded =
            parse(b"GET / HTTP/1.1\r\nX-Forwarded-For: 198.51.100.1, 203.0.113.5\r\n\r\n").unwrap();
        assert_eq!(forwarded.ip, "203.0.113.5".parse::<IpAddr>().unwrap());
        // a client's own line comes first; the proxy's last
        let forwarded = parse(
            b"GET / HTTP/1.1\r\nX-Forwarded-For: 10.0.0.1\r\nX-Forwarded-For: 203.0.113.5\r\n\r\n",
        )
        .unwrap();
        assert_eq!(forwarded.ip, "203.0.113.5".parse::<IpAddr>().unwrap());
        // one request per connection: a second one stays unanswered
        let first = parse(b"GET /1 HTTP/1.1\r\n\r\nGET /2 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(first.target, "/1");
    }

    /// Refused right away, without waiting for (the rest of) a body.
    #[test]
    fn refused_requests() {
        let long = |start: &str, n: usize| format!("{start}{}", "a".repeat(n)).into_bytes();
        let many = format!(
            "GET / HTTP/1.1\r\n{}\r\n",
            "A: b\r\n".repeat(MAX_HEADERS + 1)
        );
        for (input, status) in [
            (
                &b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
                411,
            ),
            (
                b"POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\nabc",
                411,
            ),
            (b"POST / HTTP/1.1\r\nContent-Length: 65537\r\n\r\n", 413),
            (
                b"POST / HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 65537\r\n\r\n",
                413,
            ),
            (b"garbage\r\n\r\n", 400),
            // Content-Length: digits only, and not two different ones
            (b"POST / HTTP/1.1\r\nContent-Length: +3\r\n\r\nabc", 400),
            (b"POST / HTTP/1.1\r\nContent-Length: -0\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nContent-Length: \r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nContent-Length: 3, 3\r\n\r\nabc", 400),
            (
                b"POST / HTTP/1.1\r\nContent-Length: 3\r\ncontent-length: 0\r\n\r\nabc",
                400,
            ),
            (many.as_bytes(), 431),
            (&long("GET / HTTP/1.1\r\nA: ", MAX_HEAD), 431),
            (&long("GET /", MAX_HEAD), 431),
        ] {
            assert_eq!(
                parse(input).err(),
                Some(status),
                "{}",
                String::from_utf8_lossy(&input[..input.len().min(100)])
            );
        }
        // clients that go away: before the end of the body, or of the head
        let ok = || Response::text(200, "ok");
        let (requests, output) = run(b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nab", false, ok);
        assert!(requests.is_empty() && output.starts_with("HTTP/1.1 400 "));
        for input in [&b""[..], b"GET / HT"] {
            let (requests, output) = run(input, false, ok);
            assert!(requests.is_empty() && output.is_empty(), "{output}");
        }
    }

    /// Over TLS, a refused request's answer ends with a close_notify too:
    /// without it, reading to the end is an error.
    #[test]
    fn tls_closes_cleanly() {
        use crate::dataplane::websocket::client;
        let config = tls_config(
            include_str!("../testdata/websocket/cert.pem"),
            include_str!("../testdata/websocket/key.pem"),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handler: Handler = Arc::new(|_| Response::text(200, "ok"));
        thread::spawn(move || serve(listener, Some(config), false, handler));
        for (request, status) in [("GET / HTTP/1.1\r\n\r\n", 200), ("garbage\r\n\r\n", 400)] {
            let name = "relay.example.com".try_into().unwrap();
            let connection = rustls::ClientConnection::new(client::tls_config(), name).unwrap();
            let socket = TcpStream::connect(addr).unwrap();
            let mut stream = rustls::StreamOwned::new(connection, socket);
            stream.write_all(request.as_bytes()).unwrap();
            let mut answer = String::new();
            stream.read_to_string(&mut answer).unwrap();
            assert!(
                answer.starts_with(&format!("HTTP/1.1 {status} ")),
                "{answer}"
            );
        }
    }

    /// A client that waits for the go-ahead before it sends its body gets
    /// it.
    #[test]
    fn expect_continue() {
        const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let handler: Handler = Arc::new(|request| Response::new(200, "text/plain", request.body));
        thread::spawn(move || serve(listener, None, false, handler));
        stream.set_read_timeout(Some(TIMEOUT / 2)).unwrap();
        stream
            .write_all(b"POST / HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n")
            .unwrap();
        let mut go_ahead = [0; CONTINUE.len()];
        stream.read_exact(&mut go_ahead).unwrap();
        assert_eq!(go_ahead, CONTINUE);
        stream.write_all(b"abc").unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n") && answer.ends_with("\r\n\r\nabc"));
    }

    #[test]
    fn responses() {
        const GET: &[u8] = b"GET / HTTP/1.1\r\n\r\n";
        let (_, output) = run(GET, true, || Response {
            cookies: vec!["a=b; Secure".into(), "c=d".into()],
            ..Response::text(200, "hello")
        });
        for line in [
            "Content-Type: text/plain; charset=utf-8",
            "Content-Length: 5",
            "Cache-Control: no-store",
            "X-Content-Type-Options: nosniff",
            "X-Frame-Options: DENY",
            "Referrer-Policy: no-referrer",
            "Set-Cookie: a=b; Secure",
            "Set-Cookie: c=d",
        ] {
            assert!(output.contains(&format!("\r\n{line}\r\n")), "{output}");
        }
        assert!(output.contains("\r\nContent-Security-Policy: default-src 'none'; "));
        assert!(output.ends_with("\r\n\r\nhello"), "{output}");
        // larger than hyper's buffer
        let (_, output) = run(GET, true, || Response::text(200, &"x".repeat(1 << 20)));
        let (_, body) = output.split_once("\r\n\r\n").unwrap();
        assert_eq!(body.len(), 1 << 20);
    }

    /// A header value with a CR or LF isn't sent: a 500 instead.
    #[test]
    fn header_values_with_control_characters() {
        let written = |response: fn() -> Response| run(b"GET / HTTP/1.1\r\n\r\n", true, response).1;
        let ok = written(|| Response::redirect("https://idp.example/auth?a=b".into()));
        assert!(ok.starts_with("HTTP/1.1 303 "));
        assert!(ok.contains("\r\nLocation: https://idp.example/auth?a=b\r\n"));
        assert!(ok.contains("\r\nContent-Length: 0\r\n"));
        let evil: [fn() -> Response; 4] = [
            || Response::redirect("https://idp.example/\r\nSet-Cookie: x=y".into()),
            || Response::redirect("https://idp.example/\n".into()),
            || Response::redirect("a\0b".into()),
            || Response {
                cookies: vec!["a\r\nSet-Cookie: x=y".into()],
                ..Response::text(200, "ok")
            },
        ];
        for evil in evil {
            let output = written(evil);
            assert!(output.starts_with("HTTP/1.1 500 "), "{output}");
            assert!(
                !output.contains("Location") && !output.contains("x=y"),
                "{output}"
            );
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
