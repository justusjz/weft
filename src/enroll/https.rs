//! The enrollment client's HTTPS transport: `ureq` with rustls on
//! aws-lc-rs, TLS 1.3 only, preferring the hybrid post-quantum key exchange
//! X25519MLKEM768, and checking servers against the root certificates it's
//! given (normally the system's, see `system_roots`).

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use ureq::{
    Agent,
    config::Config,
    http::Uri,
    tls::{Certificate, RootCerts, TlsConfig, TlsProvider},
    unversioned::{
        resolver::{ResolvedSocketAddrs, Resolver},
        transport::{DefaultConnector, NextTimeout},
    },
};

use crate::{
    enroll::{client::Transport, message::MAX_ANSWER},
    node::dns,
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
struct Lookup(dns::Blocking);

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
            Err(_) => self.0.lookup(host).map_err(ureq::Error::Io)?,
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
    let roots = roots
        .iter()
        .map(|der| Certificate::from_der(der).to_owned())
        .collect();
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(provider())
        .root_certs(RootCerts::Specific(Arc::new(roots)))
        .build();
    let config = Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(TIMEOUT))
        .max_redirects(0)
        .http_status_as_error(false)
        .user_agent(format!("weft/{}", env!("CARGO_PKG_VERSION")))
        .build();
    match lookup {
        Some(lookup) => Agent::with_parts(config, DefaultConnector::default(), Lookup(lookup)),
        None => config.new_agent(),
    }
}

impl Https {
    /// A transport over `agent`'s client (see there).
    pub fn new(roots: &[Vec<u8>], lookup: Option<dns::Blocking>) -> Https {
        Https {
            agent: agent(roots, lookup),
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
#[cfg(not(target_os = "android"))]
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
