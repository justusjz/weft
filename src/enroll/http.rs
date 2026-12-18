//! A small HTTP/1.1 server for the reference server: one request per
//! connection (then it closes), over TLS from given certificate files or
//! plain (behind a reverse proxy, or for tests). Each connection gets a
//! thread that reads and parses the request, and answers it with the
//! handler: usually by sending it to the thread that owns the server's
//! state (`forward`), which sends the response back; signing in with OIDC
//! talks to the provider from the connection's thread first.

use std::{
    io::{self, Read, Write},
    net::{IpAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

use crossbeam_channel::{Sender, bounded};

/// Largest request head, and body.
const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 64 * 1024;
/// How long a connection may take to send its request.
const TIMEOUT: Duration = Duration::from_secs(10);
/// Connections handled at once; more wait in the kernel's backlog.
const MAX_CONNECTIONS: usize = 256;

#[derive(Debug)]
pub struct Request {
    pub method: String,
    /// The path and query, as sent.
    pub target: String,
    pub body: Vec<u8>,
    /// The client's address: the connection's, or with `forwarded`, the
    /// last one in `X-Forwarded-For`.
    pub ip: IpAddr,
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    /// For redirects.
    pub location: Option<String>,
}

impl Response {
    pub fn new(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Response {
        Response {
            status,
            content_type,
            body: body.into(),
            location: None,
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
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                log::debug!(error = e.to_string().as_str(); "accept failed");
                continue;
            }
        };
        if active.fetch_add(1, Ordering::Relaxed) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::Relaxed);
            continue;
        }
        let (tls, handler, active) = (tls.clone(), handler.clone(), active.clone());
        thread::spawn(move || {
            if let Err(e) = connection(stream, tls, forwarded, &*handler) {
                log::debug!(error = e.to_string().as_str(); "HTTP connection failed");
            }
            active.fetch_sub(1, Ordering::Relaxed);
        });
    }
    Ok(())
}

fn connection(
    stream: TcpStream,
    tls: Option<Arc<rustls::ServerConfig>>,
    forwarded: bool,
    handler: &(dyn Fn(Request) -> Response + Send + Sync),
) -> io::Result<()> {
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    let peer = stream.peer_addr()?.ip();
    match tls {
        Some(config) => {
            let connection = rustls::ServerConnection::new(config).map_err(io::Error::other)?;
            let mut stream = rustls::StreamOwned::new(connection, stream);
            exchange(&mut stream, peer, forwarded, handler)?;
            stream.conn.send_close_notify();
            stream.flush()
        }
        None => {
            let mut stream = stream;
            exchange(&mut stream, peer, forwarded, handler)
        }
    }
}

fn exchange(
    stream: &mut (impl Read + Write),
    peer: IpAddr,
    forwarded: bool,
    handler: &(dyn Fn(Request) -> Response + Send + Sync),
) -> io::Result<()> {
    let response = match read_request(stream, peer, forwarded) {
        Ok(request) => handler(request),
        Err(Malformed(status)) => Response::text(status, "bad request"),
    };
    write_response(stream, &response)
}

struct Malformed(u16);

impl From<io::Error> for Malformed {
    fn from(_: io::Error) -> Malformed {
        Malformed(400)
    }
}

fn read_request(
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
                let length: usize = match header("content-length") {
                    None => 0,
                    Some(text) => text.parse().map_err(|_| Malformed(400))?,
                };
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
        _ => "Error",
    }
}

fn write_response(stream: &mut impl Write, response: &Response) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; \
         form-action 'self'\r\n",
        response.status,
        reason(response.status),
        response.content_type,
        response.body.len()
    );
    if let Some(location) = &response.location {
        head.push_str(&format!("Location: {location}\r\n"));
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
                server::{Check, Context, Directory, Grant, Server, Settings},
            },
        };
        struct Allow;
        impl Directory for Allow {
            fn check(&mut self, _: &str) -> Check {
                Check::Allowed { groups: vec![] }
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
            networks: vec!["fd00::/64".parse().unwrap()],
            reserved: vec![],
            certificate_lifetime: 86400,
            bundle_lifetime: 86400,
            poll_interval: 60,
            lighthouses: vec![],
            relays: vec![],
            hosts: vec![],
            blocked: vec![],
        };
        let mut server = Server::new(settings, ca, Allow);
        let code = server.create_code(Grant {
            name: "printer".into(),
            groups: vec![],
            addresses: None,
            expires: u64::MAX,
        });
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
