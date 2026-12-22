//! The enrollment client's HTTPS transport: `ureq` with rustls on
//! aws-lc-rs, TLS 1.3 only, preferring the hybrid post-quantum key exchange
//! X25519MLKEM768, and checking servers against the root certificates it's
//! given (normally the system's, see `system_roots`).

use std::{
    fmt,
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpStream},
    sync::{Arc, Weak},
    time::Duration,
};

use ureq::{
    Agent,
    config::Config,
    http::Uri,
    tls::{Certificate, RootCerts, TlsConfig, TlsProvider},
    unversioned::{
        resolver::{ResolvedSocketAddrs, Resolver},
        transport::{
            Buffers, ConnectProxyConnector, ConnectionDetails, Connector, DefaultConnector, Either,
            LazyBuffers, NextTimeout, RustlsConnector, ShutdownHandle, Transport as UreqTransport,
        },
    },
};

use crate::{
    enroll::{client::Transport, message::MAX_ANSWER},
    node::dns,
    util::connector,
};

/// How long a request may take, all in all.
const TIMEOUT: Duration = Duration::from_secs(30);

pub struct Https {
    agent: Agent,
}

/// The TLS provider: aws-lc-rs, TLS 1.3 only. Its key exchange groups come
/// with X25519MLKEM768 first (rustls's `prefer-post-quantum`).
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .cipher_suites
        .retain(|suite| suite.version() == &rustls::version::TLS13);
    Arc::new(provider)
}

/// Host names looked up with our DNS client (see `dns::Blocking`), not the
/// C library's, which the sandbox doesn't allow.
#[derive(Debug)]
struct Lookup(Option<dns::Blocking>);

impl Resolver for Lookup {
    fn resolve(
        &self,
        uri: &Uri,
        _config: &Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let authority = uri.authority().ok_or(ureq::Error::HostNotFound)?;
        let port = authority.port_u16().unwrap_or(443);
        let host = authority.host();
        let literal = host.trim_start_matches('[').trim_end_matches(']');
        let addresses = match literal.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => match &self.0 {
                Some(dns) => dns.lookup(host).map_err(ureq::Error::Io)?,
                None => return Err(ureq::Error::HostNotFound),
            },
        };
        let mut resolved = self.empty();
        for ip in addresses.into_iter().take(16) {
            resolved.push(SocketAddr::new(ip, port));
        }
        if resolved.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(resolved)
    }
}

/// An HTTPS client that trusts these root certificates (DER): TLS 1.3
/// only, no redirects, HTTP errors as answers. With `lookup`, host names
/// are looked up with it (in the sandbox), else with the system's
/// resolver. Also the reference server's client for OIDC.
pub fn agent(roots: &[Vec<u8>], lookup: Option<dns::Blocking>) -> Agent {
    agent_with(root_certs(roots), lookup, None, &Proxy::Environment)
}

/// Which HTTP proxy a client goes through.
pub enum Proxy {
    /// The one `HTTPS_PROXY` or `ALL_PROXY` names, if any (the command
    /// line's way).
    Environment,
    /// This one (an `http://` URL), or none: a node's `proxy` setting. The
    /// environment doesn't count: the node's comes from whatever started
    /// it, and its connections (opened by the parent) go only where the
    /// configuration says.
    Configured(Option<String>),
}

/// These root certificates (DER).
fn root_certs(roots: &[Vec<u8>]) -> RootCerts {
    let roots = roots
        .iter()
        .map(|der| Certificate::from_der(der).to_owned())
        .collect();
    RootCerts::Specific(Arc::new(roots))
}

/// Like `agent`, with connections from `tcp` (the parent's, in the
/// sandbox, see `util::connector`) if given.
fn agent_with(
    roots: RootCerts,
    lookup: Option<dns::Blocking>,
    tcp: Option<Arc<connector::Blocking>>,
    proxy: &Proxy,
) -> Agent {
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(provider())
        .root_certs(roots)
        .build();
    let mut config = Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(TIMEOUT))
        .max_redirects(0)
        .http_status_as_error(false)
        .user_agent(format!("weft/{}", env!("CARGO_PKG_VERSION")));
    if let Proxy::Configured(url) = proxy {
        // checked when the configuration was read
        let proxy = url.as_deref().and_then(|url| ureq::Proxy::new(url).ok());
        config = config.proxy(proxy);
    }
    let config = config.build();
    match (lookup, tcp) {
        // addresses only, or names with our DNS client; through a proxy,
        // the connection to it comes from the broker, and the CONNECT
        // over it is ours (as in ureq's own chain)
        (lookup, Some(tcp)) => Agent::with_parts(
            config,
            ConnectProxyConnector::default()
                .chain(Brokered(tcp))
                .chain(RustlsConnector::default()),
            Lookup(lookup),
        ),
        (Some(lookup), None) => {
            Agent::with_parts(config, DefaultConnector::default(), Lookup(Some(lookup)))
        }
        (None, None) => config.new_agent(),
    }
}

/// TCP connections from a broker (see `util::connector`): tries the
/// addresses in turn, like ureq's own connector, unless an earlier one in
/// the chain (the proxy's) has a connection already.
struct Brokered(Arc<connector::Blocking>);

impl fmt::Debug for Brokered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Brokered")
    }
}

impl<In: UreqTransport> Connector<In> for Brokered {
    type Out = Either<In, Plain>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        if let Some(transport) = chained {
            return Ok(Some(Either::A(transport)));
        }
        let timeout = details.timeout.not_zero().unwrap_or(TIMEOUT.into());
        let mut last = None;
        for addr in details.addrs.iter() {
            match self.0.connect(*addr, *timeout) {
                Ok(stream) => {
                    let config = details.config;
                    let transport = Plain {
                        stream: Arc::new(stream),
                        buffers: LazyBuffers::new(
                            config.input_buffer_size(),
                            config.output_buffer_size(),
                        ),
                    };
                    let handle = Arc::downgrade(&transport.stream) as Weak<dyn ShutdownHandle>;
                    (details.register_shutdown)(handle)?;
                    return Ok(Some(Either::B(transport)));
                }
                Err(e) => last = Some(e),
            }
        }
        Err(last.map_or(ureq::Error::ConnectionFailed, ureq::Error::Io))
    }
}

/// A plain TCP connection, under TLS (see `Brokered`).
struct Plain {
    stream: Arc<TcpStream>,
    buffers: LazyBuffers,
}

impl fmt::Debug for Plain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Plain")
    }
}

/// A timeout as an error ureq knows.
fn timed_out(e: io::Error, timeout: &NextTimeout) -> ureq::Error {
    match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ureq::Error::Timeout(timeout.reason),
        _ => ureq::Error::Io(e),
    }
}

impl UreqTransport for Plain {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        let timeout = timeout.for_write();
        self.stream
            .set_write_timeout(timeout.not_zero().map(|t| *t))?;
        let output = &self.buffers.output()[..amount];
        (&*self.stream)
            .write_all(output)
            .map_err(|e| timed_out(e, &timeout))
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        let timeout = timeout.for_read();
        self.stream
            .set_read_timeout(timeout.not_zero().map(|t| *t))?;
        let input = self.buffers.input_append_buf();
        let amount = loop {
            match (&*self.stream).read(input) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => break result.map_err(|e| timed_out(e, &timeout))?,
            }
        };
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        // one request per connection: never reused
        false
    }
}

impl Https {
    /// A transport that trusts what the system trusts, for the apps'
    /// enrollment (`enroll::embedded`).
    #[cfg(not(target_os = "ios"))]
    pub fn system() -> io::Result<Https> {
        Ok(Https::new(&system_roots()?, None))
    }

    /// iOS doesn't say which root certificates it trusts, but checks a
    /// server's certificate itself (`SecTrust`), by its own roots and
    /// those the user or their organization installed.
    #[cfg(target_os = "ios")]
    pub fn system() -> io::Result<Https> {
        Ok(Https {
            agent: agent_with(RootCerts::PlatformVerifier, None, None, &Proxy::Environment),
        })
    }

    /// A transport over `agent`'s client (see there).
    pub fn new(roots: &[Vec<u8>], lookup: Option<dns::Blocking>) -> Https {
        Https {
            agent: agent(roots, lookup),
        }
    }

    /// Like `new`, through `proxy`.
    pub fn with_proxy(roots: &[Vec<u8>], lookup: Option<dns::Blocking>, proxy: &Proxy) -> Https {
        Https {
            agent: agent_with(root_certs(roots), lookup, None, proxy),
        }
    }

    /// Like `with_proxy`, with connections from `tcp` (see
    /// `util::connector`).
    pub fn brokered(
        roots: &[Vec<u8>],
        lookup: Option<dns::Blocking>,
        tcp: Arc<connector::Blocking>,
        proxy: &Proxy,
    ) -> Https {
        Https {
            agent: agent_with(root_certs(roots), lookup, Some(tcp), proxy),
        }
    }
}

impl Transport for Https {
    fn post(&mut self, url: &str, body: &[u8]) -> Result<Vec<u8>, String> {
        let mut response = self
            .agent
            .post(url)
            .header("Content-Type", "application/cbor")
            .send(body)
            .map_err(|e| format!("{url}: {e}"))?;
        if response.status() != 200 {
            return Err(format!("{url}: HTTP status {}", response.status()));
        }
        response
            .body_mut()
            .with_config()
            .limit(MAX_ANSWER as u64)
            .read_to_vec()
            .map_err(|e| format!("{url}: {e}"))
    }
}

/// The system's root certificates (DER).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn system_roots() -> io::Result<Vec<Vec<u8>>> {
    let result = rustls_native_certs::load_native_certs();
    for error in &result.errors {
        log::warn!(error = error.to_string().as_str(); "can't read a root certificate");
    }
    if result.certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no root certificates found on this system",
        ));
    }
    Ok(result.certs.into_iter().map(|c| c.to_vec()).collect())
}

/// The system's root certificates (DER): Android keeps them as PEM files
/// in /system/etc/security/cacerts.
#[cfg(target_os = "android")]
pub fn system_roots() -> io::Result<Vec<Vec<u8>>> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = Vec::new();
    for entry in std::fs::read_dir("/system/etc/security/cacerts")? {
        let text = std::fs::read(entry?.path())?;
        roots.extend(
            CertificateDer::pem_slice_iter(&text)
                .filter_map(Result::ok)
                .map(|c| c.to_vec()),
        );
    }
    Ok(roots)
}
