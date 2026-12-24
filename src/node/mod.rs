//! Running a node: configuration, files, command line, and wiring the data
//! and control planes together.

// the command line, and running the node from it: on Linux, macOS, FreeBSD
// and Windows, where the TUN device is ours to create (on Android and
// iOS, the app has it)
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub mod api;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub mod cli;
pub mod config;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub mod daemon;
pub mod dns;
pub mod files;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod full_tunnel;
// Weft's own proxy for served networks (`gateway_proxy`)
#[cfg(target_os = "linux")]
pub mod gateway;
pub mod inbound;
pub mod instance;
pub mod interfaces;
pub mod logging;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub mod networks;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub mod passphrase;
pub mod serve;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub mod status;
// privilege separation: with the command line (on Android and iOS,
// the app is the parent)
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub mod privsep;
pub mod resolver;
#[cfg(target_os = "linux")]
pub mod sandbox;
#[cfg(target_os = "macos")]
pub mod seatbelt;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub mod system_dns;

use std::{
    io,
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::{
    controlplane::{
        cert::{CertError, Certificate, TrustAnchors},
        control::{Lighthouses, Relays, Server, Settings, Timers, WebSocketSettings},
        handshake::Identity,
        psk::{Psk, PskConfig},
        status::{EnrollmentStatus, NoticeStatus},
    },
    dataplane::aead::TAG_LEN,
    node::{
        config::{Config, HostAddr, Source, WebSocketMode},
        files::{LABEL_PRIVATE_KEY, decode_ca, decode_certificate, decode_key, decode_psk},
    },
};

/// The current Unix time, in seconds.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before 1970")
        .as_secs()
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

/// Load our identity: certificate, key, CAs, pins and blocklist. Checks that they fit
/// together, so that misconfigurations show up at startup.
fn load_identity(config: &Config) -> io::Result<Identity> {
    let (certificate, key) = match (&config.certificate, &config.key) {
        (Some(certificate), Some(key)) if config.enrolled.is_none() => (
            decode_certificate(&certificate.read()?)?,
            decode_key(LABEL_PRIVATE_KEY, &key.read_secret()?)?,
        ),
        _ => {
            let enrolled = config
                .enrolled
                .as_ref()
                .ok_or_else(|| invalid("the enrollment's files weren't read"))?;
            let network = enrolled.bundle.bundle().network.as_ref().expect("applied");
            (
                network.certificate.clone(),
                decode_key(LABEL_PRIVATE_KEY, &enrolled.key)?,
            )
        }
    };
    let anchors = verify_own(config, &certificate)?;
    if certificate.tbs().public_key != *key.public_key() {
        return Err(invalid("the key doesn't belong to the certificate"));
    }
    let load_psk = |source: &Source| {
        decode_psk(&source.read_secret()?)
            .map_err(|e| invalid(format!("{}: {e}", source.describe("PSK"))))
    };
    let send = config.psk.as_ref().map(load_psk).transpose()?;
    let mut accepted: Vec<Psk> = send.iter().map(Psk::duplicate).collect();
    for source in &config.accepted_psks {
        let psk = load_psk(source)?;
        if !accepted.iter().any(|p| p.id() == psk.id()) {
            accepted.push(psk);
        }
    }
    Ok(Identity {
        certificate,
        key: key.into(),
        anchors,
        suite: config.suite,
        accepted_suites: config.accepted_suites.clone(),
        aeads: config.aeads.clone(),
        psk: PskConfig {
            send,
            accepted,
            require: config.require_psk(),
        },
    })
}

/// The certificate of a configuration without enrollment, checked against
/// its CAs as `load_identity` does, without reading its key or PSKs: for
/// who only shows whose it is (see `instance::describe`).
fn load_certificate(config: &Config) -> io::Result<Certificate> {
    let source = config
        .certificate
        .as_ref()
        .ok_or_else(|| invalid("the configuration has no certificate"))?;
    let certificate = decode_certificate(&source.read()?)?;
    verify_own(config, &certificate)?;
    Ok(certificate)
}

/// The CAs, pins and blocklist, and whether our own `certificate` is valid
/// with them.
fn verify_own(config: &Config, certificate: &Certificate) -> io::Result<TrustAnchors> {
    let anchors = config
        .ca
        .iter()
        .map(|source| decode_ca(&source.read()?))
        .collect::<io::Result<Vec<_>>>()?;
    let anchors = TrustAnchors::new(anchors)
        .with_pinned(config.trusted.iter().copied())
        .with_blocklist(config.blocklist());
    for entry in config.expired_blocks(now()) {
        log::warn!(
            entry = entry.describe();
            "a blocked certificate or key has expired, and could be removed from the configuration"
        );
    }
    // an unsigned certificate is for our peers to pin, not us
    match certificate.verify(&anchors, now()) {
        Ok(_) | Err(CertError::NotPinned) => {}
        Err(e) => return Err(invalid(format!("our own certificate is not valid: {e:?}"))),
    }
    Ok(anchors)
}

/// Warn about routes over part of our overlay networks: they're kept for
/// the rest (if there is any), but overlay addresses never go through
/// their gateways (the overlay's addresses are the certificates' to give out; see
/// `Addressing::gateway`). A default route covers everything, as it's meant to.
fn warn_overlapping_routes(config: &Config, addresses: &[crate::util::prefix::Prefix]) {
    for route in config.routes.iter().filter(|r| r.prefix.len() > 0) {
        let overlapping = addresses
            .iter()
            .map(|a| a.network())
            .find(|net| net.covers(route.prefix) || route.prefix.covers(*net));
        match overlapping {
            Some(net) if net.covers(route.prefix) => log::warn!(
                route:% = route.prefix, network:% = net;
                "a route inside our overlay network carries nothing: overlay addresses never go \
                 through a gateway"
            ),
            Some(net) => log::warn!(
                route:% = route.prefix, network:% = net;
                "a route overlaps our overlay network: overlay addresses never go through its gateway"
            ),
            None => {}
        }
    }
}

/// What a node needs from the system besides its configuration: for host
/// names, the system's DNS servers and the names in its hosts file. Read up
/// front, since a node in the sandbox can't read them.
#[derive(Debug, Default)]
pub struct SystemInfo {
    pub dns_servers: Vec<SocketAddr>,
    /// The hosts file's text (empty if there is none).
    pub hosts: String,
    /// For Weft's resolver: the DNS servers of the system's networks (not
    /// in the apps, which ask the system themselves).
    pub usual_servers: Vec<SocketAddr>,
}

impl SystemInfo {
    /// Read them now, as far as the configuration needs them.
    pub fn read(config: &Config) -> io::Result<SystemInfo> {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        let usual_servers = Vec::new();
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        let usual_servers = match config.runs_resolver() {
            true => crate::sys::dns::servers(),
            false => Vec::new(),
        };
        let enrollment = config.enrolled.as_ref().is_some_and(|e| e.server_is_name());
        if !config.has_host_names() && !enrollment {
            return Ok(SystemInfo {
                usual_servers,
                ..SystemInfo::default()
            });
        }
        let path = crate::sys::system::hosts_file();
        let hosts = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
        };
        Ok(SystemInfo {
            dns_servers: crate::sys::system::dns_servers(),
            hosts,
            usual_servers,
        })
    }
}

/// Whether an enrolled node's certificate has expired: then it doesn't
/// start yet, but waits for a new one from the enrollment server (renewed,
/// or after signing in again), with only its enrollment thread and the
/// local API running.
pub fn must_wait(config: &Config) -> bool {
    config
        .enrolled
        .as_ref()
        .is_some_and(|e| !crate::enroll::state::certificate_valid(&e.bundle, now()))
}

/// The local API's answer while waiting (see `must_wait`).
pub const WAITING: &str =
    "waiting for a new certificate from the enrollment server: this node's has expired";

/// The DNS servers to ask: the configured ones, or the system's.
fn dns_servers(config: &Config, system: &[SocketAddr]) -> Vec<SocketAddr> {
    if config.dns_servers.is_empty() {
        system.to_vec()
    } else {
        config.dns_servers.clone()
    }
}

/// The enrollment thread's lookup of its server's name, in the sandbox
/// (None if the server is given by its address). Without DNS servers, only
/// the hosts file: the node runs without the enrollment server for a while.
pub fn enrollment_lookup(config: &Config, system: &SystemInfo) -> Option<dns::Blocking> {
    config.enrolled.as_ref().filter(|e| e.server_is_name())?;
    Some(dns::Blocking::new(
        dns_servers(config, &system.dns_servers),
        dns::parse_hosts(&system.hosts),
    ))
}

/// The DNS client for host names: the configured servers, or the system's,
/// and the names in the hosts file.
fn dns_client(config: &Config, system: &SystemInfo) -> io::Result<dns::Client> {
    let servers = dns_servers(config, &system.dns_servers);
    if servers.is_empty() {
        return Err(invalid(format!(
            "[hosts] has host names, but there are no DNS servers: set dns_servers, or configure \
             the system's ({})",
            crate::sys::system::DNS_SETTINGS
        )));
    }
    let hosts = dns::parse_hosts(&system.hosts);
    let list: Vec<String> = servers.iter().map(ToString::to_string).collect();
    log::debug!(servers = list.join(",").as_str(), hosts = hosts.len(); "DNS client ready");
    dns::Client::new(servers, hosts)
}

/// The control thread's settings from the configuration.
fn settings(config: &Config) -> Settings {
    let mut hosts = config.hosts();
    if config.websocket == WebSocketMode::Never {
        hosts.websockets.clear();
    }
    Settings {
        hosts,
        websocket: WebSocketSettings {
            always: config.websocket == WebSocketMode::Always,
            proxy: config.proxy.as_ref().and_then(|proxy| match proxy {
                HostAddr::Ip(addr) => Some(Server::Addr(*addr)),
                HostAddr::Name(name) => Some(Server::Name(name.clone())),
                // `proxy` is parsed from an http:// URL: never one
                HostAddr::WebSocket(_) => None,
            }),
        },
        lighthouse: Lighthouses {
            lighthouses: config.lighthouses.clone(),
            am_lighthouse: config.am_lighthouse,
            advertise: config.advertise.clone(),
            report_interval: (config.report_interval > 0)
                .then(|| Duration::from_secs(config.report_interval)),
        },
        relay: Relays {
            relays: config.relays.clone(),
            am_relay: config.am_relay,
        },
        rules: config.rules(),
        timers: Timers::with_lifetime(Duration::from_secs(config.tunnel_lifetime)),
        max_ciphertext_len: usize::from(config.mtu) + TAG_LEN,
        routes: config.routes(),
        segments: config.segments(),
        dns_zone: config.dns.serve.as_ref().map(|s| s.zone.clone()),
        enrollment: config.enrolled.as_ref().map(|enrolled| {
            let bundle = enrolled.bundle.bundle();
            EnrollmentStatus {
                server: bundle.server.clone(),
                bundle_expires: bundle.expires,
                notices: bundle
                    .notices
                    .iter()
                    .map(|n| NoticeStatus {
                        id: n.id,
                        time: n.time,
                        text: n.text.clone(),
                    })
                    .collect(),
                dir: enrolled.dir.display().to_string(),
                // the enrollment thread knows (see `agent::SignIn`)
                sign_in: false,
                machine: config.machine,
                routes: config.offered_routes.clone(),
                segments: config.offered_segments.clone(),
                zones: config.offered_zones.clone(),
            }
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controlplane::{
        cert::{Certificate, Tbs, TrustAnchor},
        sign::SigningKey,
    };
    use crate::node::files::{encode_ca, encode_certificate, encode_key, encode_psk};

    /// A whole identity inline in the configuration, or mixed with files.
    #[test]
    fn inline_and_mixed_identities() {
        let ca_key = SigningKey::generate();
        let ca = encode_ca(&TrustAnchor {
            public_key: ca_key.public_key().clone(),
            name: None,
            not_after: None,
        });
        let key = SigningKey::generate();
        let cert = Certificate::issue(
            Tbs {
                name: "web1".into(),
                addresses: vec!["fd00::2/64".parse().unwrap()],
                groups: vec![],
                segments: vec![],
                hostnames: vec![],
                issued_at: 0,
                not_after: now() + 86_400,
                public_key: key.public_key().clone(),
            },
            &ca_key,
        );
        let psk = Psk::generate();
        let key_text = encode_key(LABEL_PRIVATE_KEY, &key);
        let config = |ca: &str| {
            Config::parse(&format!(
                "listen = \"[::]:4242\"\ncertificate = \"\"\"\n{}\"\"\"\nkey = \"\"\"\n{}\"\"\"\n\
                 ca = [{ca}]\npsk = \"\"\"\n{}\"\"\"\n",
                encode_certificate(&cert),
                *key_text,
                *encode_psk(&psk),
            ))
            .unwrap()
        };

        let inline = config(&format!("\"\"\"\n{ca}\"\"\""));
        assert!(inline.has_inline_secrets());
        let identity = load_identity(&inline).unwrap();
        assert_eq!(identity.certificate, cert);
        assert_eq!(identity.psk.send.unwrap().id(), psk.id());
        // inline secrets stay out of debug output
        assert!(!format!("{inline:?}").contains("PRIVATE KEY"));

        let dir = std::env::temp_dir().join(format!("weft-inline-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_path = dir.join("ca.crt");
        std::fs::write(&ca_path, &ca).unwrap();
        let mixed = config(&format!("{:?}", ca_path.display().to_string()));
        assert_eq!(mixed.ca[0].path(), Some(ca_path.as_path()));
        load_identity(&mixed).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
