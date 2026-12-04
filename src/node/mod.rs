//! Running a node: configuration, files, command line, and wiring the data
//! and control planes together.

pub mod cli;
pub mod config;
pub mod files;
pub mod logging;
pub mod memory;
pub mod passphrase;
pub mod resolver;
pub mod sandbox;

use std::{
    io,
    net::Ipv6Addr,
    path::Path,
    thread,
    time::{Duration, Instant},
};

use crossbeam_channel::{Sender, bounded};
use signal_hook::{
    consts::{SIGHUP, SIGINT, SIGTERM},
    iterator::Signals,
};

use crate::{
    controlplane::{
        cert::TrustAnchors,
        control::{Command, Control, Lighthouses, NetIo, Relays, Reload, Settings, Timers},
        handshake::Identity,
        hosts::{Lookups, Resolved},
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
        config::Config,
        files::{LABEL_PRIVATE_KEY, decode_ca, decode_certificate, decode_key, read, read_secret},
        resolver::Replies,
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

/// Load our identity: certificate, key, CAs and blocklist. Checks that they fit
/// together, so that misconfigurations show up at startup.
fn load_identity(config: &Config) -> io::Result<Identity> {
    let certificate = decode_certificate(&read(&config.certificate)?)?;
    let key = decode_key(LABEL_PRIVATE_KEY, &read_secret(&config.key)?)?;
    let anchors = config
        .ca
        .iter()
        .map(|path| decode_ca(&read(path)?))
        .collect::<io::Result<Vec<_>>>()?;
    let anchors = TrustAnchors::new(anchors).with_blocklist(config.blocklist());
    for entry in config.expired_blocks(cli::now()) {
        log::warn!(
            entry = entry.describe();
            "a blocked certificate or key has expired, and could be removed from the configuration"
        );
    }
    certificate
        .verify(&anchors, cli::now())
        .map_err(|e| invalid(format!("our own certificate is not valid: {e:?}")))?;
    if certificate.tbs().public_key != *key.public_key() {
        return Err(invalid("the key doesn't belong to the certificate"));
    }
    Ok(Identity {
        certificate,
        key,
        anchors,
        suite: config.suite,
        accepted_suites: config.accepted_suites.clone(),
        aeads: config.aeads.clone(),
    })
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
    protect_memory(config.lock_memory)?;
    let config_dir = sandbox::config_dir(config_path)?;
    if config.sandbox {
        sandbox::check_files(&config, &config_dir)?;
    }
    let identity = load_identity(&config)?;
    let our_overlay = identity.certificate.tbs().address;

    let devices = create_device(
        config.tun_name.as_deref(),
        our_overlay,
        config.prefix,
        config.mtu,
        config.tun_queues,
    )?;
    let sockets = bind_sockets(config.listen, config.udp_sockets)?;
    let tbs = identity.certificate.tbs();
    log::info!(
        name = tbs.name.as_str(),
        overlay:% = our_overlay,
        groups = tbs.groups.join(",").as_str(),
        port = sockets[0].local_addr()?.port(),
        tun = devices[0].name()?.as_str();
        "started"
    );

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
    let (work_tx, work_rx) = bounded(inputs * RING_CAPACITY);
    let (control_tx, control_rx) = bounded(1024);
    let (handshakes_tx, handshakes_rx) = bounded(1024);

    let shared: &'static Shared = Box::leak(Box::new(Shared {
        table: TunnelTable::new(),
        relay: Default::default(),
        conntrack: Conntrack::new(CONNTRACK_MAX, CONNTRACK_PER_PEER),
        pending: PendingTable::new(
            BufferPool::new(PENDING_BUFFERS, RECV_BUF_SIZE),
            PENDING_PER_PEER,
        ),
        output_pool,
        control: control_tx,
        handshakes: handshakes_tx,
        our_overlay,
        mtu: usize::from(config.mtu),
        tun_uso: devices[0].udp_gso(),
        epoch: Instant::now(),
    }));

    // before the sandbox: this needs a socket pair and signal handlers
    let mut signals = Signals::new([SIGINT, SIGTERM, SIGHUP])?;
    // before the sandbox too: this executes the helper. Only for host
    // names, since it needs root (to switch to user nobody)
    let resolver = if config.has_host_names() {
        Some(resolver::spawn(config.sandbox)?.split())
    } else {
        None
    };
    let resolver_running = resolver.is_some();
    // before any thread starts, so that they all inherit it
    if config.sandbox {
        sandbox::enter(&config_dir, config.lock_memory)?;
    } else {
        log::warn!("no sandbox (sandbox = false): only for debugging");
    }

    // UDP socket i writes received packets to TUN queue i % tun_queues,
    // TUN queue j sends through socket j % udp_sockets
    for (i, socket) in sockets.iter().enumerate() {
        let sink = TunSink::new(devices[i % devices.len()].clone());
        // forwarded datagrams leave through the socket they arrived on
        let forward = UdpSink::new(socket.try_clone()?);
        let (pipeline, producer) =
            Pipeline::with_side(RING_CAPACITY, Box::new(sink), Some(Box::new(forward)));
        let input = UdpInput::new(
            socket.try_clone()?,
            recv_pool,
            pipeline,
            producer,
            work_tx.clone(),
        );
        thread::Builder::new()
            .name(format!("udp-{i}"))
            .spawn(move || input.run().expect("UDP I/O thread failed"))?;
    }
    for (j, device) in devices.iter().enumerate() {
        let sink = UdpSink::new(sockets[j % sockets.len()].try_clone()?);
        // Packet Too Big goes back into the same queue
        let back = TunSink::new(device.clone());
        let (pipeline, producer) =
            Pipeline::with_side(RING_CAPACITY, Box::new(sink), Some(Box::new(back)));
        let input = TunInput::new(
            device.clone(),
            recv_pool,
            pipeline,
            producer,
            work_tx.clone(),
        );
        thread::Builder::new()
            .name(format!("tun-{j}"))
            .spawn(move || input.run().expect("TUN I/O thread failed"))?;
    }
    drop(work_tx);

    for id in 0..config.threads {
        let work_rx = work_rx.clone();
        thread::Builder::new()
            .name(format!("worker-{id}"))
            .spawn(move || worker::run(id, work_rx, shared, None))?;
    }

    let (resolved_tx, resolved_rx) = bounded(64);
    let lookups: Option<Box<dyn Lookups>> = match resolver {
        Some((requests, replies)) => {
            thread::Builder::new()
                .name("resolver".into())
                .spawn(move || read_replies(replies, resolved_tx))?;
            Some(Box::new(requests))
        }
        None => None,
    };
    let io = NetIo::new(sockets[0].try_clone()?, TunSink::new(devices[0].clone()));
    let control = Control::new(
        identity,
        shared,
        Box::new(io),
        settings(&config),
        lookups,
        Instant::now(),
    );
    let (commands_tx, commands_rx) = bounded(1);
    thread::Builder::new()
        .name("control".into())
        .spawn(move || control.run(control_rx, handshakes_rx, commands_rx, resolved_rx))?;

    for signal in signals.forever() {
        if signal != SIGHUP {
            let name = match signal {
                SIGINT => "SIGINT",
                SIGTERM => "SIGTERM",
                _ => "?",
            };
            log::info!(signal = name; "stopping");
            shut_down(&commands_tx);
            break;
        }
        match reload(
            config_path,
            &config,
            &config_dir,
            our_overlay,
            resolver_running,
        ) {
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
    Ok(())
}

/// Let the control thread tell all peers that their tunnels are closed, but
/// don't wait for it for long: exiting matters more.
fn shut_down(commands: &Sender<Command>) {
    let (done_tx, done_rx) = bounded(1);
    let sent = commands.send_timeout(Command::Shutdown(done_tx), SHUTDOWN_TIMEOUT);
    if sent.is_err() || done_rx.recv_timeout(SHUTDOWN_TIMEOUT).is_err() {
        log::warn!("the control thread didn't finish in time, exiting anyway");
    }
}

/// Pass the resolver's replies to the control thread until it exits (which
/// it only does if something went wrong). Dropping the channel tells the
/// control thread.
fn read_replies(mut replies: Replies, resolved: Sender<Resolved>) {
    loop {
        match replies.recv() {
            Ok(Some(reply)) => {
                if resolved.send(reply).is_err() {
                    return;
                }
            }
            Ok(None) => {
                let status = replies
                    .wait()
                    .map_or_else(|e| e.to_string(), |s| s.to_string());
                log::error!(
                    status = status.as_str();
                    "the resolver exited: host names won't be resolved anymore"
                );
                return;
            }
            Err(e) => {
                log::error!(error:% = e; "host names won't be resolved anymore");
                return;
            }
        }
    }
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
/// the configuration the node was started with, with `our_overlay` as its
/// address: settings that only take effect on a restart are reported, and
/// keep their old values. Host names need the resolver, which only starts
/// with them.
fn reload(
    path: &Path,
    running: &Config,
    config_dir: &Path,
    our_overlay: Ipv6Addr,
    resolver_running: bool,
) -> io::Result<Reload> {
    let config = Config::load(path).map_err(invalid)?;
    if config.has_host_names() && !resolver_running {
        return Err(invalid(
            "[hosts] has host names now: the resolver for them only starts with Weft, so this \
             needs a restart",
        ));
    }
    if running.sandbox {
        sandbox::check_files(&config, config_dir)?;
    }
    let identity = load_identity(&config)?;
    let address = identity.certificate.tbs().address;
    if address != our_overlay {
        return Err(invalid(format!(
            "the new certificate is for {address}; changing the overlay address needs a restart"
        )));
    }
    let restart = [
        ("listen", config.listen != running.listen),
        ("tun_name", config.tun_name != running.tun_name),
        ("mtu", config.mtu != running.mtu),
        ("prefix", config.prefix != running.prefix),
        ("threads", config.threads != running.threads),
        ("udp_sockets", config.udp_sockets != running.udp_sockets),
        ("tun_queues", config.tun_queues != running.tun_queues),
        ("lock_memory", config.lock_memory != running.lock_memory),
        ("sandbox", config.sandbox != running.sandbox),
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
