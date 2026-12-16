//! The node's side of WebSocket connections: URLs, TLS that accepts any
//! certificate, the proxy's `CONNECT`, and the upgrade request and its
//! answer (see docs/wire-format.md, Connections).

use std::{fmt, net::SocketAddr, sync::Arc};

use aws_lc_rs::rand;
use base64::Engine;
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime},
};

use crate::util::websocket::accept_key;

/// A `ws://` or `wss://` URL: no user, password or fragment.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WsUrl {
    pub tls: bool,
    /// A host name, an IPv4 address, or an IPv6 address (without the
    /// brackets of the URL).
    pub host: String,
    pub port: u16,
    /// The path and query, at least "/".
    pub path: String,
}

impl WsUrl {
    pub fn parse(url: &str) -> Result<WsUrl, String> {
        let invalid = |why: &str| format!("invalid WebSocket URL {url:?}: {why}");
        let (tls, rest) = if let Some(rest) = url.strip_prefix("wss://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("ws://") {
            (false, rest)
        } else {
            return Err(invalid("must start with wss:// (or ws://)"));
        };
        if rest.contains('#') {
            return Err(invalid("no fragment allowed"));
        }
        let (authority, path) = match rest.find(['/', '?']) {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, "/"),
        };
        let path = if path.starts_with('?') {
            format!("/{path}")
        } else {
            path.to_string()
        };
        if authority.contains('@') {
            return Err(invalid("no user or password allowed"));
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (host, after) = v6.split_once(']').ok_or_else(|| invalid("unclosed ["))?;
            if host.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(invalid("not an IPv6 address in [ ]"));
            }
            (host, after.strip_prefix(':'))
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            }
        };
        let valid_name = |h: &str| {
            !h.is_empty()
                && h.len() <= 253
                && h.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        };
        if !authority.starts_with('[') && !valid_name(host) {
            return Err(invalid("not a host name or address"));
        }
        let port = match port {
            None => {
                if tls {
                    443
                } else {
                    80
                }
            }
            Some(p) => p
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| invalid("not a port"))?,
        };
        if path.bytes().any(|b| !(b.is_ascii_graphic())) {
            return Err(invalid("the path must be printable ASCII without spaces"));
        }
        Ok(WsUrl {
            tls,
            host: host.to_ascii_lowercase(),
            port,
            path,
        })
    }

    /// The host and port as in `Host` and `CONNECT` (with the port only
    /// if it isn't the scheme's default, for `Host`).
    fn authority(&self, always_port: bool) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default = if self.tls { 443 } else { 80 };
        if always_port || self.port != default {
            format!("{host}:{}", self.port)
        } else {
            host
        }
    }
}

impl fmt::Display for WsUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = if self.tls { "wss" } else { "ws" };
        write!(f, "{scheme}://{}{}", self.authority(false), self.path)
    }
}

/// Where the WebSocket thread connects, as the control thread resolved it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub url: WsUrl,
    /// The address to connect to: the URL's host, or the proxy's.
    pub addr: SocketAddr,
    /// Whether `addr` is an HTTP proxy, which we ask to `CONNECT`.
    pub proxy: bool,
}

/// The proxy request to reach `url`.
pub fn connect_request(url: &WsUrl) -> String {
    let authority = url.authority(true);
    format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n")
}

/// A fresh `Sec-WebSocket-Key`.
pub fn new_key() -> String {
    let mut key = [0u8; 16];
    rand::fill(&mut key).expect("system randomness unavailable");
    base64::engine::general_purpose::STANDARD.encode(key)
}

/// The upgrade request for `url` with `key`.
pub fn upgrade_request(url: &WsUrl, key: &str) -> String {
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n",
        url.path,
        url.authority(false)
    )
}

/// What an HTTP answer says.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// More of the head is needed.
    Partial,
    /// What we wanted; the head is `len` bytes long.
    Ok { len: usize },
    /// Anything else: the status, if it got that far.
    Failed(Option<u16>),
}

/// Largest answer head.
const MAX_HEAD: usize = 8 * 1024;

/// An answer's headers.
struct Headers<'h>(&'h [httparse::Header<'h>]);

impl Headers<'_> {
    fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .and_then(|h| std::str::from_utf8(h.value).ok())
            .map(str::trim)
    }

    /// Whether the comma-separated header `name` has `token`.
    fn has_token(&self, name: &str, token: &str) -> bool {
        self.get(name)
            .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
    }
}

/// Parse the head of an answer, and check it with `check(status,
/// headers)`.
fn answer(head: &[u8], check: impl Fn(u16, &Headers) -> bool) -> Answer {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut response = httparse::Response::new(&mut headers);
    let len = match response.parse(head) {
        Ok(httparse::Status::Partial) if head.len() < MAX_HEAD => return Answer::Partial,
        Ok(httparse::Status::Complete(len)) => len,
        _ => return Answer::Failed(None),
    };
    let status = response.code.unwrap_or(0);
    if check(status, &Headers(response.headers)) {
        Answer::Ok { len }
    } else {
        Answer::Failed(Some(status))
    }
}

/// The proxy's answer to `CONNECT`: any 2xx.
pub fn proxy_answer(head: &[u8]) -> Answer {
    answer(head, |status, _| (200..300).contains(&status))
}

/// The server's answer to the upgrade request with `key`.
pub fn upgrade_answer(head: &[u8], key: &str) -> Answer {
    let accept = accept_key(key);
    answer(head, |status, headers| {
        status == 101
            && headers.has_token("upgrade", "websocket")
            && headers.has_token("connection", "upgrade")
            && headers.get("sec-websocket-accept") == Some(accept.as_str())
            // we asked for no extensions and no subprotocol
            && headers.get("sec-websocket-extensions").is_none()
            && headers.get("sec-websocket-protocol").is_none()
    })
}

/// The TLS configuration of every connection: TLS 1.2 and 1.3, ALPN
/// `http/1.1`, and any certificate. Weft's handshake authenticates the
/// lighthouse or relay; TLS is only there to look like any other HTTPS
/// connection, and must work through firewalls that intercept TLS with
/// certificates of their own.
pub fn tls_config() -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("aws-lc-rs supports TLS 1.2 and 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// The server name for SNI: the URL's host name (none for addresses).
pub fn server_name(url: &WsUrl) -> Option<ServerName<'static>> {
    let host = url.host.trim_end_matches('.');
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Some(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_string()).ok()
}

/// Accepts every certificate, and every signature made with it (see
/// `tls_config`).
#[derive(Debug)]
struct AnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let url = WsUrl::parse("wss://Relay.Example.com/weft").unwrap();
        assert_eq!(
            url,
            WsUrl {
                tls: true,
                host: "relay.example.com".into(),
                port: 443,
                path: "/weft".into()
            }
        );
        assert_eq!(url.to_string(), "wss://relay.example.com/weft");
        assert_eq!(WsUrl::parse("ws://10.0.0.1:8080").unwrap().path, "/");
        let v6 = WsUrl::parse("wss://[2001:db8::1]:8443?x=1").unwrap();
        assert_eq!(
            (v6.host.as_str(), v6.port, v6.path.as_str()),
            ("2001:db8::1", 8443, "/?x=1")
        );
        assert_eq!(v6.to_string(), "wss://[2001:db8::1]:8443/?x=1");
        for bad in [
            "https://relay.example.com/",
            "wss://user@relay.example.com/",
            "wss://relay.example.com:0/",
            "wss://relay.example.com:65536/",
            "wss://[relay]/",
            "wss:///weft",
            "wss://relay.example.com/a b",
            "wss://relay.example.com/#top",
            "wss://rel_ay/",
        ] {
            assert!(WsUrl::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn requests_and_answers() {
        let url = WsUrl::parse("wss://relay.example.com/weft").unwrap();
        assert_eq!(
            connect_request(&url),
            "CONNECT relay.example.com:443 HTTP/1.1\r\nHost: relay.example.com:443\r\n\r\n"
        );
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let request = upgrade_request(&url, key);
        assert!(request.starts_with("GET /weft HTTP/1.1\r\nHost: relay.example.com\r\n"));

        let ok = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                  Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        assert_eq!(
            upgrade_answer(ok.as_bytes(), key),
            Answer::Ok { len: ok.len() }
        );
        assert_eq!(upgrade_answer(&ok.as_bytes()[..20], key), Answer::Partial);
        let wrong = ok.replace("s3pP", "xxxx");
        assert_eq!(
            upgrade_answer(wrong.as_bytes(), key),
            Answer::Failed(Some(101))
        );
        let extension = ok.replace("\r\n\r\n", "\r\nSec-WebSocket-Extensions: x\r\n\r\n");
        assert_eq!(
            upgrade_answer(extension.as_bytes(), key),
            Answer::Failed(Some(101))
        );
        let not_found = "HTTP/1.1 404 Not Found\r\n\r\n";
        assert_eq!(
            upgrade_answer(not_found.as_bytes(), key),
            Answer::Failed(Some(404))
        );

        let established = "HTTP/1.1 200 Connection established\r\n\r\n";
        assert_eq!(
            proxy_answer(established.as_bytes()),
            Answer::Ok {
                len: established.len()
            }
        );
        let denied = "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n";
        assert_eq!(proxy_answer(denied.as_bytes()), Answer::Failed(Some(407)));
        assert_eq!(proxy_answer(b"garbage\r\n\r\n"), Answer::Failed(None));
    }

    #[test]
    fn server_names() {
        let name = |url: &str| server_name(&WsUrl::parse(url).unwrap()).unwrap();
        assert!(matches!(
            name("wss://relay.example.com/"),
            ServerName::DnsName(_)
        ));
        assert!(matches!(name("wss://[::1]/"), ServerName::IpAddress(_)));
        assert!(matches!(name("wss://192.0.2.1/"), ServerName::IpAddress(_)));
    }
}
