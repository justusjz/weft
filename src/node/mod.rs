//! Running a node: configuration, files, command line, and wiring the data
//! and control planes together.

// the command line, and running the node from it: on Linux, macOS and
// Windows, where the TUN device is ours to create (on Android, the app has
// it)
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod api;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod cli;
pub mod config;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod daemon;
pub mod dns;
pub mod files;
pub mod instance;
pub mod logging;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod passphrase;
// privilege separation: on Linux and macOS for now (Windows next)
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod privsep;
#[cfg(target_os = "linux")]
pub mod sandbox;

use std::{
    io,
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crossbeam_channel::Sender;

use crate::{
    controlplane::{
        cert::{CertError, TrustAnchors},
        control::{Lighthouses, Relays, Settings, Timers},
        handshake::Identity,
        hosts::Resolved,
        psk::{Psk, PskConfig},
    },
    dataplane::aead::TAG_LEN,
    node::{
        config::{Config, Source},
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
    let certificate = decode_certificate(&config.certificate.read()?)?;
    let key = decode_key(LABEL_PRIVATE_KEY, &config.key.read_secret()?)?;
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

/// What a node needs from the system besides its configuration: for host
/// names, the system's DNS servers and the names in its hosts file. Read up
/// front, since a node in the sandbox can't read them.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct SystemInfo {
    pub dns_servers: Vec<SocketAddr>,
    /// The hosts file's text (empty if there is none).
    pub hosts: String,
}

impl SystemInfo {
    /// Read them now, if the configuration has host names (else nothing).
    pub fn read(config: &Config) -> io::Result<SystemInfo> {
        if !config.has_host_names() {
            return Ok(SystemInfo::default());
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
        })
    }
}

/// The DNS client for host names: the configured servers, or the system's,
/// and the names in the hosts file.
fn dns_client(
    config: &Config,
    system: &SystemInfo,
    resolved: Sender<Resolved>,
) -> io::Result<dns::Client> {
    let servers = if config.dns_servers.is_empty() {
        system.dns_servers.clone()
    } else {
        config.dns_servers.clone()
    };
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
    dns::Client::new(servers, hosts, resolved)
}

/// The control thread's settings from the configuration.
fn settings(config: &Config) -> Settings {
    Settings {
        hosts: config.hosts(),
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
    #[cfg(target_os = "linux")]
    use std::path::Path;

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
        // nothing for the sandbox to check
        #[cfg(target_os = "linux")]
        sandbox::check_files(&inline, Path::new("/nonexistent")).unwrap();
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
        #[cfg(target_os = "linux")]
        {
            sandbox::check_files(&mixed, &dir.canonicalize().unwrap()).unwrap();
            assert!(sandbox::check_files(&mixed, Path::new("/nonexistent")).is_err());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
