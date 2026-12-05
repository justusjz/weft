//! Running a node: configuration, files, command line, and wiring the data
//! and control planes together.

pub mod cli;
pub mod config;
pub mod dns;
pub mod files;
pub mod instance;
pub mod logging;
pub mod memory;
pub mod passphrase;
pub mod sandbox;

use std::{io, path::Path, thread, time::Duration};

use crossbeam_channel::Sender;
use signal_hook::{
    consts::{SIGHUP, SIGINT, SIGTERM},
    iterator::Signals,
};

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
        config::{Config, Sandbox, Source},
        files::{LABEL_PRIVATE_KEY, decode_ca, decode_certificate, decode_key, decode_psk},
        instance::{Prepared, Tun},
    },
};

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
    for entry in config.expired_blocks(cli::now()) {
        log::warn!(
            entry = entry.describe();
            "a blocked certificate or key has expired, and could be removed from the configuration"
        );
    }
    // an unsigned certificate is for our peers to pin, not us
    match certificate.verify(&anchors, cli::now()) {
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

/// Warn if the configuration holds a secret but others may read it. Only
/// a warning, since Weft never checked this before.
fn warn_if_readable(path: &Path, config: &Config) {
    use std::os::unix::fs::PermissionsExt;
    if !config.has_inline_secrets() {
        return;
    }
    if let Ok(meta) = std::fs::metadata(path)
        && meta.permissions().mode() & 0o077 != 0
    {
        log::warn!(
            file:% = path.display(),
            mode = format!("{:o}", meta.permissions().mode() & 0o777).as_str();
            "the configuration holds an inline key or PSK, but others can read it: chmod 600 it"
        );
    }
}

/// Keep secrets out of swap and core dumps. Runs before any secret is loaded.
fn protect_memory(lock: bool) -> io::Result<()> {
    memory::no_dumps()?;
    if !lock {
        log::warn!("memory isn't locked (lock_memory = false): keys may be swapped out");
        return Ok(());
    }
    memory::lock_all().map_err(|reason| {
        invalid(format!(
            "can't lock memory ({reason}). Weft locks its memory so that keys can't end up in swap. \
             Run it as root or with CAP_IPC_LOCK (Docker: --cap-add IPC_LOCK), or raise the \
             memlock limit. Only if swapping is acceptable on this machine (no swap, or \
             encrypted swap), set lock_memory = false."
        ))
    })
}

/// Run a node with the given configuration file, until SIGINT or SIGTERM.
/// Errors are logged, and end the process.
pub fn run(config_path: &Path) -> io::Result<()> {
    logging::init();
    if let Err(e) = run_node(config_path) {
        log::error!("{e}");
        std::process::exit(1);
    }
    Ok(())
}

/// The command line's node: reads the configuration file (again on
/// SIGHUP), protects its memory, and runs the node in the sandbox.
fn run_node(config_path: &Path) -> io::Result<()> {
    let config = Config::load(config_path).map_err(invalid)?;
    logging::set_level(config.log_level);
    warn_if_readable(config_path, &config);
    protect_memory(config.lock_memory)?;
    let config_dir = sandbox::config_dir(config_path)?;
    let sandboxed = config.sandbox;
    if sandboxed.enabled() {
        sandbox::check_files(&config, &config_dir)?;
    }
    let lock_memory = config.lock_memory;
    // before the sandbox: this needs a socket pair and signal handlers
    let mut signals = Signals::new([SIGINT, SIGTERM, SIGHUP])?;
    let prepared = Prepared::new(config, Tun::Create)?;
    // before any thread starts, so that they all inherit it
    match sandboxed {
        Sandbox::On => sandbox::enter(&config_dir, lock_memory, false)?,
        Sandbox::Log => {
            sandbox::enter(&config_dir, lock_memory, true)?;
            log::warn!(
                "seccomp only logs system calls outside the allowlist (sandbox = \"log\"), \
                 instead of ending Weft"
            );
        }
        Sandbox::Off => log::warn!("no sandbox (sandbox = false): only for debugging"),
    }
    if sandboxed.enabled() {
        sandbox::check_readable(config_path, prepared.config())?;
    }
    // only now: a failed check above would make "started" misleading
    let node = prepared.start()?;
    let signals_handle = signals.handle();
    thread::scope(|scope| {
        let node = &node;
        thread::Builder::new()
            .name("signals".into())
            .spawn_scoped(scope, move || {
                for signal in signals.forever() {
                    if signal != SIGHUP {
                        let name = match signal {
                            SIGINT => "SIGINT",
                            SIGTERM => "SIGTERM",
                            _ => "?",
                        };
                        log::info!(signal = name; "stopping");
                        node.stop();
                        return;
                    }
                    let reloaded = reload(config_path, &config_dir, sandboxed).and_then(|config| {
                        let level = config.log_level;
                        node.reload(config)?;
                        Ok(level)
                    });
                    match reloaded {
                        Ok(level) => logging::set_level(level),
                        Err(e) => {
                            log::error!(error:% = e; "reload failed, keeping the current configuration")
                        }
                    }
                }
            })?;
        // stopped by a signal, or by an error; either way, the signal
        // thread is done
        let result = node.wait();
        signals_handle.close();
        result
    })
}

/// The DNS client for host names: the configured servers, or those in
/// /etc/resolv.conf, and the names in /etc/hosts, both read now.
fn dns_client(config: &Config, resolved: Sender<Resolved>) -> io::Result<dns::Client> {
    let servers = if config.dns_servers.is_empty() {
        let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
        dns::parse_resolv_conf(&text, |name| nix::net::if_::if_nametoindex(name).ok())
    } else {
        config.dns_servers.clone()
    };
    if servers.is_empty() {
        return Err(invalid(
            "[hosts] has host names, but there are no DNS servers: set dns_servers, or add a \
             nameserver to /etc/resolv.conf",
        ));
    }
    let hosts = match std::fs::read_to_string("/etc/hosts") {
        Ok(text) => dns::parse_hosts(&text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Default::default(),
        Err(e) => return Err(io::Error::new(e.kind(), format!("/etc/hosts: {e}"))),
    };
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

/// Read the configuration file again (on SIGHUP), for `Node::reload`.
fn reload(path: &Path, config_dir: &Path, sandboxed: Sandbox) -> io::Result<Config> {
    let config = Config::load(path).map_err(invalid)?;
    warn_if_readable(path, &config);
    if sandboxed.enabled() {
        sandbox::check_files(&config, config_dir)?;
    }
    Ok(config)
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
                issued_at: 0,
                not_after: cli::now() + 86_400,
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
        sandbox::check_files(&mixed, &dir.canonicalize().unwrap()).unwrap();
        assert!(sandbox::check_files(&mixed, Path::new("/nonexistent")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
