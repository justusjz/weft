//! Running a node: configuration, files, command line, and wiring the data
//! and control planes together.

pub mod cli;
pub mod config;
pub mod dns;
pub mod files;
pub mod logging;
pub mod memory;
pub mod passphrase;
pub mod sandbox;

use std::{
    io,
    path::Path,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use crossbeam_channel::{Sender, bounded};
use signal_hook::{
    consts::{SIGHUP, SIGINT, SIGTERM},
    iterator::Signals,
};

use crate::dataplane::addressing::{Addressing, Routes};
use crate::util::{
    prefix::{Prefix, PrefixSet},
    stop::Stop,
};
use crate::{
    controlplane::{
        cert::{CertError, TrustAnchors},
        control::{Command, Control, Lighthouses, NetIo, Relays, Reload, Settings, Timers},
        handshake::Identity,
        hosts::{Lookups, Resolved},
        psk::{Psk, PskConfig},
    },
    dataplane::{
        aead::TAG_LEN,
        buffer::{BufferPool, OUTPUT_BUF_SIZE, RECV_BUF_SIZE},
        firewall::Conntrack,
        pending::PendingTable,
        pipeline::Pipeline,
        table::TunnelTable,
        tun::{TunInput, TunSink, create_device},
        udp::{UdpInput, UdpSink, bind_sockets},
        worker::{self, Shared},
    },
    node::{
        config::{Config, Sandbox, Source},
        files::{LABEL_PRIVATE_KEY, decode_ca, decode_certificate, decode_key, decode_psk},
    },
};

/// Capacity of every reorder ring, in work items.
const RING_CAPACITY: usize = 256;
const PENDING_BUFFERS: usize = 256;
const PENDING_PER_PEER: usize = 16;
/// How long shutting down may wait for the control thread, each for
/// handing it the request and for its answer.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(500);
/// Connections tracked at most.
const CONNTRACK_MAX: usize = 65_536;
/// So that one peer can't fill the table (see `Conntrack`).
const CONNTRACK_PER_PEER: usize = CONNTRACK_MAX / 16;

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

fn run_node(config_path: &Path) -> io::Result<()> {
    let config = Config::load(config_path).map_err(invalid)?;
    logging::set_level(config.log_level);
    warn_if_readable(config_path, &config);
    protect_memory(config.lock_memory)?;
    let config_dir = sandbox::config_dir(config_path)?;
    if config.sandbox.enabled() {
        sandbox::check_files(&config, &config_dir)?;
    }
    let identity = load_identity(&config)?;
    let our_overlay = identity.certificate.tbs().address();
    let addresses = identity.certificate.tbs().addresses.clone();

    let devices = create_device(
        config.tun_name.as_deref(),
        &addresses,
        &config.routes.iter().map(|r| r.prefix).collect::<Vec<_>>(),
        config.mtu,
        config.tun_queues,
    )?;
    let sockets = bind_sockets(config.listen, config.udp_sockets)?;
    // for the "started" line, logged once in the sandbox, which may not
    // allow the system calls behind these
    let port = sockets[0].local_addr()?.port();
    let tun_name = devices[0].name()?;
    let inputs = config.udp_sockets + config.tun_queues;
    // every I/O thread holds up to 32 receive buffers, plus work in flight
    let recv_pool = BufferPool::new(512 + 64 * inputs, RECV_BUF_SIZE);
    // enough for every ring slot plus one per worker and the control thread,
    // so outputs never run out; a relay's UDP inputs may need a second one
    // per slot for forwarded datagrams
    let forward_outputs = if config.am_relay {
        config.udp_sockets * RING_CAPACITY
    } else {
        0
    };
    let output_pool = BufferPool::new(
        inputs * RING_CAPACITY + forward_outputs + config.threads + 1,
        OUTPUT_BUF_SIZE,
    );
    let pending_pool = BufferPool::new(PENDING_BUFFERS, RECV_BUF_SIZE);
    let (control_tx, control_rx) = bounded(1024);
    let (handshakes_tx, handshakes_rx) = bounded(1024);

    let shared = Shared {
        table: TunnelTable::new(),
        relay: Default::default(),
        conntrack: Conntrack::new(CONNTRACK_MAX, CONNTRACK_PER_PEER),
        pending: PendingTable::new(&pending_pool, PENDING_PER_PEER),
        output_pool: &output_pool,
        control: control_tx,
        handshakes: handshakes_tx,
        our_overlay,
        addressing: Addressing::new(
            PrefixSet::new(addresses.iter().map(|n| Prefix::host(n.addr()))),
            config.rules().served(),
            Routes::new(config.routes.iter().map(|r| (r.prefix, r.via))),
        ),
        mtu: usize::from(config.mtu),
        tun_uso: devices[0].udp_gso(),
        epoch: Instant::now(),
    };

    // before the sandbox: this needs a socket pair and signal handlers
    let mut signals = Signals::new([SIGINT, SIGTERM, SIGHUP])?;
    // and this an eventfd
    let stop = Stop::new()?;
    // before the sandbox too: this reads /etc and creates sockets. Only for
    // host names, so that nodes without them have no DNS sockets
    let (resolved_tx, resolved_rx) = bounded(64);
    let dns = if config.has_host_names() {
        Some(Arc::new(dns_client(&config, resolved_tx)?))
    } else {
        None
    };
    let dns_running = dns.is_some();
    // before any thread starts, so that they all inherit it
    match config.sandbox {
        Sandbox::On => sandbox::enter(&config_dir, config.lock_memory, false)?,
        Sandbox::Log => {
            sandbox::enter(&config_dir, config.lock_memory, true)?;
            log::warn!(
                "seccomp only logs system calls outside the allowlist (sandbox = \"log\"), \
                 instead of ending Weft"
            );
        }
        Sandbox::Off => log::warn!("no sandbox (sandbox = false): only for debugging"),
    }
    if config.sandbox.enabled() {
        sandbox::check_readable(config_path, &config)?;
    }
    // only now: a failed check above would make "started" misleading
    let tbs = identity.certificate.tbs();
    log::info!(
        name = tbs.name.as_str(),
        addresses = addresses.iter().map(Prefix::to_string).collect::<Vec<_>>().join(",").as_str(),
        groups = tbs.groups.join(",").as_str(),
        port,
        tun = tun_name.as_str();
        "started"
    );
    let served = config.rules().served();
    if !served.is_empty() {
        // a rule with a broad local_cidrs makes us forward far: say so
        log::info!(networks:% = served; "serving networks behind this node");
    }

    // UDP socket i writes received packets to TUN queue i % tun_queues,
    // TUN queue j sends through socket j % udp_sockets
    let mut udp_pipelines = Vec::with_capacity(sockets.len());
    for (i, socket) in sockets.iter().enumerate() {
        let sink = TunSink::new(devices[i % devices.len()].clone());
        // forwarded datagrams leave through the socket they arrived on
        let forward = UdpSink::new(socket.try_clone()?);
        udp_pipelines.push(Pipeline::with_side(
            RING_CAPACITY,
            Box::new(sink),
            Some(Box::new(forward)),
        ));
    }
    let mut tun_pipelines = Vec::with_capacity(devices.len());
    for (j, device) in devices.iter().enumerate() {
        let sink = UdpSink::new(sockets[j % sockets.len()].try_clone()?);
        // Packet Too Big goes back into the same queue
        let back = TunSink::new(device.clone());
        tun_pipelines.push(Pipeline::with_side(
            RING_CAPACITY,
            Box::new(sink),
            Some(Box::new(back)),
        ));
    }
    let (udp_pipelines, udp_producers): (Vec<_>, Vec<_>) = udp_pipelines.into_iter().unzip();
    let (tun_pipelines, tun_producers): (Vec<_>, Vec<_>) = tun_pipelines.into_iter().unzip();

    // after the pipelines: work items borrow them
    let (work_tx, work_rx) = bounded(inputs * RING_CAPACITY);

    // The first error of an I/O thread, which stops the node: the thread
    // ends the wait for signals below.
    let failure: Mutex<Option<io::Error>> = Mutex::new(None);
    let wake = signals.handle();
    let fail = |what: String, e: io::Error| {
        failure
            .lock()
            .unwrap()
            .get_or_insert_with(|| io::Error::new(e.kind(), format!("{what}: {e}")));
        wake.close();
    };
    let fail = &fail;

    // Every thread borrows the pools, pipelines and shared state above, so
    // they all end with the scope.
    thread::scope(|scope| {
        let result: io::Result<()> = (|| {
            for (i, ((socket, pipeline), producer)) in
                sockets.iter().zip(&udp_pipelines).zip(udp_producers).enumerate()
            {
                let input = UdpInput::new(
                    socket.try_clone()?,
                    &recv_pool,
                    pipeline,
                    producer,
                    work_tx.clone(),
                    &stop,
                );
                thread::Builder::new()
                    .name(format!("udp-{i}"))
                    .spawn_scoped(scope, move || {
                        if let Err(e) = input.run() {
                            fail(format!("UDP socket {i}"), e);
                        }
                    })?;
            }
            for (j, ((device, pipeline), producer)) in
                devices.iter().zip(&tun_pipelines).zip(tun_producers).enumerate()
            {
                let input = TunInput::new(
                    device.clone(),
                    &recv_pool,
                    pipeline,
                    producer,
                    work_tx.clone(),
                    &stop,
                );
                thread::Builder::new()
                    .name(format!("tun-{j}"))
                    .spawn_scoped(scope, move || {
                        if let Err(e) = input.run() {
                            fail(format!("TUN queue {j}"), e);
                        }
                    })?;
            }
            // the workers end once the I/O threads have, and with them
            // every sender of work
            drop(work_tx);

            for id in 0..config.threads {
                let work_rx = work_rx.clone();
                let shared = &shared;
                thread::Builder::new()
                    .name(format!("worker-{id}"))
                    .spawn_scoped(scope, move || worker::run(id, work_rx, shared, None))?;
            }

            let lookups: Option<Box<dyn Lookups>> = match dns {
                Some(client) => {
                    let runner = client.clone();
                    let stop = &stop;
                    thread::Builder::new()
                        .name("dns".into())
                        .spawn_scoped(scope, move || runner.run(stop))?;
                    Some(Box::new(client))
                }
                None => None,
            };
            let io = NetIo::new(sockets[0].try_clone()?, TunSink::new(devices[0].clone()));
            let control = Control::new(
                identity,
                &shared,
                Box::new(io),
                settings(&config),
                lookups,
                Instant::now(),
            );
            let (commands_tx, commands_rx) = bounded(1);
            thread::Builder::new()
                .name("control".into())
                .spawn_scoped(scope, move || {
                    control.run(control_rx, handshakes_rx, commands_rx, resolved_rx)
                })?;

            // ends on a signal to stop, or when a thread failed
            let mut shut = false;
            for signal in signals.forever() {
                if signal != SIGHUP {
                    let name = match signal {
                        SIGINT => "SIGINT",
                        SIGTERM => "SIGTERM",
                        _ => "?",
                    };
                    log::info!(signal = name; "stopping");
                    shut_down(&commands_tx);
                    shut = true;
                    break;
                }
                match reload(config_path, &config, &config_dir, &addresses, dns_running) {
                    Ok(reload) => {
                        if commands_tx.send(Command::Reload(Box::new(reload))).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        log::error!(error:% = e; "reload failed, keeping the current configuration")
                    }
                }
            }
            let failed = failure.lock().unwrap().take();
            if let Some(e) = failed {
                if !shut {
                    // still tell the peers: the other side may work
                    shut_down(&commands_tx);
                }
                return Err(e);
            }
            Ok(())
        })();
        // Stopped, or failed to start: the control thread has ended
        // (shut down above, or because the commands' sender is gone), and
        // this ends the others, which the scope then waits for.
        stop.stop();
        result
    })
}

/// Let the control thread tell all peers that their tunnels are closed, but
/// don't wait for it for long: stopping matters more. If it doesn't finish
/// in time, it ends once it gets to the next command (see `Control::run`).
fn shut_down(commands: &Sender<Command>) {
    let (done_tx, done_rx) = bounded(1);
    let sent = commands.send_timeout(Command::Shutdown(done_tx), SHUTDOWN_TIMEOUT);
    if sent.is_err() || done_rx.recv_timeout(SHUTDOWN_TIMEOUT).is_err() {
        log::warn!("the control thread didn't shut down in time, stopping the other threads anyway");
    }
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

/// Read the configuration and identity again (on SIGHUP). `running` is
/// the configuration the node was started with, with `addresses` from its
/// certificate: settings that only take effect on a restart are reported, and
/// keep their old values. Host names need the DNS client, which only starts
/// with them.
fn reload(
    path: &Path,
    running: &Config,
    config_dir: &Path,
    addresses: &[Prefix],
    dns_running: bool,
) -> io::Result<Reload> {
    let config = Config::load(path).map_err(invalid)?;
    warn_if_readable(path, &config);
    if config.has_host_names() && !dns_running {
        return Err(invalid(
            "[hosts] has host names now: the DNS client for them only starts with Weft, so this \
             needs a restart",
        ));
    }
    if running.sandbox.enabled() {
        sandbox::check_files(&config, config_dir)?;
    }
    let identity = load_identity(&config)?;
    if identity.certificate.tbs().addresses != addresses {
        return Err(invalid(
            "the new certificate has other addresses; changing them needs a restart",
        ));
    }
    let restart = [
        ("listen", config.listen != running.listen),
        ("tun_name", config.tun_name != running.tun_name),
        ("mtu", config.mtu != running.mtu),
        ("threads", config.threads != running.threads),
        ("udp_sockets", config.udp_sockets != running.udp_sockets),
        ("tun_queues", config.tun_queues != running.tun_queues),
        ("lock_memory", config.lock_memory != running.lock_memory),
        ("sandbox", config.sandbox != running.sandbox),
        ("dns_servers", config.dns_servers != running.dns_servers),
        ("routes", config.routes != running.routes),
    ];
    for (name, changed) in restart {
        if changed {
            log::warn!(setting = name; "a setting changed that only takes effect on a restart");
        }
    }
    logging::set_level(config.log_level);
    Ok(Reload {
        identity,
        settings: settings(&config),
    })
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
