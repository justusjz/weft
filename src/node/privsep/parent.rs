//! The privileged parent (see `privsep`): reads the configuration and its
//! files, creates the TUN device, binds the sockets and the local API, and
//! starts the node with all of that. Then it waits: for stop signals and
//! SIGHUP, which it passes on, and for the node's messages. It reads the
//! configuration again for every reload, and exits when the node does.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    process::ExitStatus,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};

use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, bounded};

use super::{
    Link, Loaded, MAX_TO_PARENT, Requester, SocketKind, Start, ToNode, ToParent, TunInfo, tcp_ports,
};
use crate::{
    dataplane::{udp::bind_sockets, websocket},
    enroll::{message::SignedBundle, state},
    node::{
        daemon::{DeviceSettings, open_firewall, protect_memory, warn_if_readable},
        files,
        full_tunnel::FullTunnel,
        load_identity, logging, now,
        system_dns::SystemDns,
    },
    sys::{
        self,
        channel::{self, Channel, MAX_FDS, Passed},
        process::{Child, Killer, spawn_node},
        signals::{Signal, Signals},
    },
    util::prefix::PrefixSet,
};

/// How long the parent waits for the node to apply a reload.
const RELOAD_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the node may take to stop before the parent kills it.
const STOP_GRACE: Duration = Duration::from_secs(10);

/// Ask the node to stop, and kill it if it's still there after
/// `STOP_GRACE` (`gone` disconnects once the node closed the channel):
/// else a node that hangs would keep the parent (and the TUN device) from
/// ever going.
fn stop_node(link: &Link, killer: &Killer, gone: &Receiver<()>) {
    thread::scope(|scope| {
        // in a thread of its own: a hung node that doesn't read could
        // block the send (until it's killed, which ends it with an error)
        let sent = thread::Builder::new()
            .name("stop".into())
            .spawn_scoped(scope, || {
                let _ = link.send(&ToNode::Stop, &[]);
            });
        if sent.is_err() {
            let _ = link.send(&ToNode::Stop, &[]);
        }
        if let Err(RecvTimeoutError::Timeout) = gone.recv_timeout(STOP_GRACE) {
            log::warn!("the node didn't stop in time: killing it");
            killer.kill();
        }
    });
}

/// Who asked for a reload, and so gets the answer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asked {
    Signal,
    Node,
    /// The node's enrollment thread stored a new bundle.
    Enrollment,
}

/// Run the parent, until the node exits.
pub fn run(config_path: &Path) -> io::Result<()> {
    // the parent reads keys, too: memory is locked before (an inline key
    // is in the configuration itself, read just before)
    let (loaded, config) = Loaded::read(config_path, |config| {
        logging::set_level(config.log_level);
        protect_memory(config.lock_memory, false)?;
        secure_enrollment(config)
    })?;
    warn_if_readable(config_path, &config);
    if config.sandbox == crate::node::config::Sandbox::Log {
        log::warn!(
            "seccomp only logs system calls outside the allowlist (sandbox = \"log\"), instead \
             of ending Weft"
        );
    }
    // the queues (up to three handles each), the sockets, the WebSocket
    // listener and the local API's listener
    let websocket = usize::from(config.websocket_listen.is_some());
    if 3 * config.tun_queues + config.udp_sockets + websocket + 1 > MAX_FDS {
        return Err(io::Error::other(format!(
            "with the sandbox, tun_queues and udp_sockets are too many: at most {} handles \
             for the node (three per queue, one per socket)",
            MAX_FDS - 1 - websocket
        )));
    }
    // first: so that no signal goes unnoticed while switching from waiting
    let mut signals = Signals::new()?;
    // an enrolled node whose certificate expired waits for a new one
    let (loaded, mut config) = if crate::node::must_wait(&config) {
        if !wait_for_certificate(&config, loaded)? {
            return Ok(());
        }
        Loaded::read(config_path, |_| Ok(()))?
    } else {
        (loaded, config)
    };
    // before the TUN device: a node already listening there fails the
    // start
    let api = sys::api::Listener::bind(&config.local_api)?;
    // checks that the certificate, key and CAs fit, before anything is
    // created; the device gets the certificate's addresses
    let addresses = load_identity(&config)?.certificate.tbs().addresses.clone();
    let routes = config.device_routes();
    let tun = sys::tun::create(
        config.tun_name.as_deref(),
        &addresses,
        &routes,
        config.mtu,
        config.tun_queues,
    )?;
    let sockets = bind_sockets(config.listen, config.udp_sockets)?;
    let websocket = config.websocket_listen.map(websocket::bind).transpose()?;
    let device = DeviceSettings::new(tun.name.clone(), &config);
    // as long as we run
    let _firewall = open_firewall(&config, sockets[0].local_addr()?.port(), &tun.name)?;
    let mut system_dns = SystemDns::new(
        tun.name.clone(),
        addresses,
        &config,
        loaded.system.usual_servers.clone(),
    );
    let mut full_tunnel = FullTunnel::new(tun.name.clone());
    config.forget_files();

    let (mut ours, theirs) = Channel::pair()?;
    let mut child = spawn_node(theirs, &mut ours)
        .map_err(|e| io::Error::new(e.kind(), format!("can't start the node: {e}")))?;
    let link = Link::new(ours);
    // before the keys: the node locks its memory first
    let protect = ToNode::Protect {
        lock_memory: config.lock_memory,
    };
    if let Err(e) = link.send(&protect, &[]) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(
            e.kind(),
            format!("can't start the node: {e}"),
        ));
    }
    let start = ToNode::Start(Box::new(Start {
        loaded,
        tun: TunInfo {
            queues: tun.queues.len(),
            handles_per_queue: tun.queues[0].handles().len(),
            vnet_hdr: tun.vnet_hdr,
            udp_offload: tun.udp_offload,
            name: tun.name.clone(),
        },
        sockets: sockets.len(),
        websocket: websocket.is_some(),
    }));
    // a conversion only on Windows
    #[allow(clippy::useless_conversion)]
    let fds: Vec<Passed> = tun
        .queues
        .iter()
        .flat_map(|queue| queue.handles())
        .map(Passed::from)
        .chain(sockets.iter().map(channel::borrow_socket))
        .chain(websocket.iter().map(channel::borrow_socket))
        .chain([channel::borrow(&api)])
        .collect();
    if let Err(e) = link.send(&start, &fds) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(
            e.kind(),
            format!("can't start the node: {e}"),
        ));
    }
    // the node has its own copies; the device's queues stay open here, so
    // that the device lives as long as we do
    drop(fds);
    drop((start, api, websocket));
    // on Windows, the node takes a socket over only when it uses it, and
    // ours must stay open until then (see `sys::channel`)
    #[cfg(not(windows))]
    drop(sockets);
    #[cfg(windows)]
    let _sockets = sockets;
    #[cfg(target_os = "linux")]
    if let Err(e) = limit(config_path, &config) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }

    let stopping = AtomicBool::new(false);
    let removed = AtomicBool::new(false);
    let gateway = &Gateway::new(&config);
    let signals_handle = signals.handle();
    let (reloads_tx, reloads) = bounded::<Asked>(4);
    let (replies_tx, replies) = bounded::<Result<(), String>>(1);
    let (gone_tx, gone) = bounded::<()>(0);
    let killer = child.killer();
    let result = thread::scope(|scope| {
        let link = &link;
        let stopping = &stopping;
        let running = &config;
        let (killer, gone) = (&killer, &gone);
        let spawned = thread::Builder::new()
            .name("signals".into())
            .spawn_scoped(scope, {
                let reloads_tx = reloads_tx.clone();
                move || {
                    for signal in signals.forever() {
                        match signal {
                            Signal::Stop(name) => {
                                log::info!(signal = name; "stopping");
                                stopping.store(true, Ordering::Relaxed);
                                stop_node(link, killer, gone);
                                return;
                            }
                            Signal::Reload => {
                                let _ = reloads_tx.try_send(Asked::Signal);
                            }
                        }
                    }
                }
            })
            .and_then(|_| {
                thread::Builder::new()
                    .name("reload".into())
                    .spawn_scoped(scope, move || {
                        let tell = |underlay| link.send(&ToNode::Underlay(underlay), &[]);
                        // the network works without these, too
                        if let Err(e) = full_tunnel.apply(FullTunnel::wanted(running), &tell) {
                            log::error!("{e}");
                        }
                        if let Err(e) = system_dns.apply(system_dns.wanted(running)) {
                            log::error!("{e}");
                        }
                        loop {
                            let checks = [system_dns.next_check(), full_tunnel.next_check()];
                            let asked = match checks.into_iter().flatten().min() {
                                Some(after) => reloads.recv_timeout(after),
                                None => reloads
                                    .recv()
                                    .map_err(|_| RecvTimeoutError::Disconnected),
                            };
                            let result = match asked {
                                Ok(_) => reload(
                                    config_path,
                                    link,
                                    &replies,
                                    &device,
                                    gateway,
                                    &mut full_tunnel,
                                    &mut system_dns,
                                ),
                                Err(RecvTimeoutError::Timeout) => Ok(()),
                                Err(RecvTimeoutError::Disconnected) => return,
                            };
                            full_tunnel.check(&tell);
                            if let Some(servers) = system_dns.new_servers() {
                                let _ = link.send(&ToNode::UsualServers(servers), &[]);
                            }
                            let Ok(asked) = asked else {
                                continue;
                            };
                            if let Err(e) = &result {
                                log::error!(error:% = e; "reload failed, keeping the current configuration");
                            }
                            // whoever asked: the node keeps it for `weft status`
                            let _ = link.send(&ToNode::Reloaded(result.clone()), &[]);
                            if asked == Asked::Node {
                                let _ = link.send(&ToNode::ReloadAnswer(result), &[]);
                            }
                        }
                    })
            });
        let enrollment = config.enrollment.as_deref();
        let ports = tcp_ports(&config);
        let result = spawned.and_then(|_| {
            serve(
                link,
                &reloads_tx,
                &replies_tx,
                enrollment,
                &ports,
                gateway,
                stopping,
                &removed,
            )
        });
        // the node is gone (or misbehaved): so are the other threads
        link.close();
        signals_handle.close();
        drop(gone_tx);
        drop(reloads_tx);
        drop(replies_tx);
        result
    });
    let status = wait(&mut child, result.is_err())?;
    result?;
    if removed.load(Ordering::Relaxed) {
        return Err(io::Error::other(
            "the enrollment server removed this device from the network",
        ));
    }
    if !status.success() {
        return Err(io::Error::other(format!("the node stopped: {status}")));
    }
    if !stopping.load(Ordering::Relaxed) {
        return Err(io::Error::other("the node stopped on its own"));
    }
    Ok(())
}

/// Drop the capabilities we don't need anymore (see
/// `sandbox::limit_parent`), and check that we can still read the files a
/// reload reads: without `CAP_DAC_OVERRIDE`, file permissions apply to us
/// even as root, e.g. to a key owned by another user with mode 600 (as
/// with files mounted into a container), which was readable at startup.
#[cfg(target_os = "linux")]
fn limit(config_path: &Path, config: &crate::node::config::Config) -> io::Result<()> {
    crate::node::sandbox::limit_parent(config.lock_memory)?;
    let files = config.sources().filter_map(|source| source.path());
    // a renewal's new key comes and goes
    let enrollment: Vec<_> = config
        .enrollment_files()
        .into_iter()
        .filter(|f| f.exists())
        .collect();
    let files = files.chain(enrollment.iter().map(std::path::PathBuf::as_path));
    for file in std::iter::once(config_path).chain(files) {
        if let Err(e) = std::fs::File::open(file) {
            let hint = if e.kind() == io::ErrorKind::PermissionDenied {
                ". Weft drops its capabilities once it's set up, so file permissions apply to it \
                 even as root: make the user Weft runs as own the file (e.g. chown root)"
            } else {
                ""
            };
            return Err(io::Error::new(
                e.kind(),
                format!("{}: {e}{hint}", file.display()),
            ));
        }
    }
    if let Some(dir) = &config.enrollment {
        crate::enroll::state::check_writable(dir)?;
    }
    Ok(())
}

/// On Windows, an enrollment's state directory and files for
/// administrators only, before the key is read (see `state::secure`): one
/// that an older `weft enroll` created let Users read the key.
pub(crate) fn secure_enrollment(config: &crate::node::config::Config) -> io::Result<()> {
    #[cfg(windows)]
    if let Some(dir) = &config.enrollment {
        crate::enroll::state::secure(dir)?;
    }
    #[cfg(not(windows))]
    let _ = config;
    Ok(())
}

/// Take the node's messages until it closes the channel.
#[allow(clippy::too_many_arguments)]
fn serve(
    link: &Link,
    reloads: &Sender<Asked>,
    replies: &Sender<Result<(), String>>,
    enrollment: Option<&Path>,
    ports: &[u16],
    gateway: &Gateway,
    stopping: &AtomicBool,
    removed: &AtomicBool,
) -> io::Result<()> {
    loop {
        let Some((message, fds)) = link.recv::<ToParent>(MAX_TO_PARENT)? else {
            return Ok(());
        };
        if !fds.is_empty() {
            return Err(io::Error::other("the node sent file descriptors"));
        }
        match message {
            ToParent::Started => log::debug!("the node started"),
            ToParent::Reloaded(result) => {
                // dropped if nobody waits for it anymore (timed out)
                let _ = replies.try_send(result);
            }
            ToParent::ReloadRequest => {
                if reloads.try_send(Asked::Node).is_err() {
                    link.send(
                        &ToNode::ReloadAnswer(Err("too many reloads at once".into())),
                        &[],
                    )?;
                }
            }
            message @ (ToParent::StoreKey(_) | ToParent::StoreBundle(_)) => {
                let Some(bundle) = store(link, enrollment, message)? else {
                    continue;
                };
                if bundle.bundle().network.is_none() {
                    removed.store(true, Ordering::Relaxed);
                    stopping.store(true, Ordering::Relaxed);
                    link.send(&ToNode::Stop, &[])?;
                } else {
                    // if the queue is full, a queued reload reads it too
                    let _ = reloads.try_send(Asked::Enrollment);
                }
            }
            ToParent::Connect {
                requester,
                id,
                addr,
            } => connect_for(link, ports, requester, id, addr)?,
            ToParent::Open { id, kind, addr } => gateway.open(link, id, kind, addr)?,
        }
    }
}

/// The networks the node's gateway proxy may reach (see `node::gateway`):
/// those it serves, with `gateway_proxy` at the start (which only takes
/// effect on a restart), as the configuration has them since the last
/// reload.
pub struct Gateway {
    on: bool,
    served: arc_swap::ArcSwap<PrefixSet>,
}

impl Gateway {
    pub fn new(config: &crate::node::config::Config) -> Gateway {
        Gateway {
            on: config.uses_gateway_proxy(),
            served: arc_swap::ArcSwap::from_pointee(config.rules().served()),
        }
    }

    fn reload(&self, config: &crate::node::config::Config) {
        self.served.store(config.rules().served().into());
    }

    /// Open a socket for the node's proxy, and send it over. Only to the
    /// networks it serves, and never to this machine's loopback (which a
    /// default route covers): the node may be compromised.
    fn open(&self, link: &Link, id: u64, kind: SocketKind, addr: SocketAddr) -> io::Result<()> {
        let socket = if self.on && Gateway::allowed(&self.served.load(), addr.ip()) {
            open_socket(kind, addr)
        } else {
            crate::limited!(
                log::Level::Warn,
                addr:% = addr;
                "the node asked for a socket outside the networks its gateway proxy serves, \
                 refused"
            );
            Err(io::Error::other(format!("{} isn't served", addr.ip())))
        };
        let (result, fds) = match &socket {
            Ok(socket) => (Ok(()), vec![channel::borrow(socket)]),
            Err(e) => (Err(e.to_string()), Vec::new()),
        };
        link.send(&ToNode::Opened { id, result }, &fds)
    }

    /// Whether the proxy may reach `ip`: in a served network, a single
    /// host's, not loopback or unspecified, and no IPv4 address within an
    /// IPv6 one (a dual-stack socket reaches the IPv4 address).
    fn allowed(served: &PrefixSet, ip: IpAddr) -> bool {
        // ::ffff:a.b.c.d and the old ::a.b.c.d (::1 and :: too)
        let embedded = matches!(ip, IpAddr::V6(v6) if v6.to_ipv4().is_some());
        !embedded && !ip.is_loopback() && !ip.is_unspecified() && served.contains_unicast(ip)
    }
}

#[cfg(target_os = "linux")]
fn open_socket(kind: SocketKind, addr: SocketAddr) -> io::Result<std::os::fd::OwnedFd> {
    crate::node::gateway::open(kind, addr)
}

/// The gateway proxy runs on Linux only.
#[cfg(not(target_os = "linux"))]
fn open_socket(
    _kind: SocketKind,
    _addr: SocketAddr,
) -> io::Result<crate::sys::channel::OwnedHandle> {
    Err(io::Error::other("not supported on this system"))
}

/// Open a TCP connection for the node (see `ToParent::Connect`), and send
/// it the socket, still connecting: we don't wait for it, the node does.
/// Only to `ports`: the node may be compromised.
fn connect_for(
    link: &Link,
    ports: &[u16],
    requester: Requester,
    id: u64,
    addr: SocketAddr,
) -> io::Result<()> {
    let socket = if ports.contains(&addr.port()) {
        connect(addr)
    } else {
        crate::limited!(
            log::Level::Warn,
            addr:% = addr;
            "the node asked for a TCP connection to a port it doesn't use, refused"
        );
        Err(io::Error::other(format!(
            "port {} isn't allowed",
            addr.port()
        )))
    };
    let (result, fds) = match &socket {
        Ok(socket) => (Ok(()), vec![channel::borrow_socket(socket)]),
        Err(e) => (Err(e.to_string()), Vec::new()),
    };
    let answer = ToNode::Connected {
        requester,
        id,
        result,
    };
    link.send(&answer, &fds)
}

/// A non-blocking TCP connection to `addr`, under way.
#[cfg(unix)]
fn connect(addr: SocketAddr) -> io::Result<std::net::TcpStream> {
    crate::util::connector::connect(addr)
}

/// The node connects itself on Windows (see `node::connector`).
#[cfg(not(unix))]
fn connect(_addr: SocketAddr) -> io::Result<std::net::TcpStream> {
    Err(io::Error::other("not supported on this system"))
}

/// Store what an enrolled node's thread sends (a bundle checked again: the
/// node may be compromised), and answer it. Returns the stored bundle.
fn store(
    link: &Link,
    enrollment: Option<&Path>,
    message: ToParent,
) -> io::Result<Option<SignedBundle>> {
    let Some(dir) = enrollment else {
        link.send(&ToNode::Stored(Err("not enrolled".into())), &[])?;
        return Ok(None);
    };
    let (result, bundle) = match message {
        ToParent::StoreKey(key) => (
            files::decode_key(files::LABEL_PRIVATE_KEY, &key.0)
                .and_then(|key| state::store_new_key(dir, &key)),
            None,
        ),
        ToParent::StoreBundle(bytes) => match state::store_checked(dir, &bytes, now()) {
            Ok(bundle) => (Ok(()), Some(bundle)),
            Err(e) => (Err(e), None),
        },
        _ => unreachable!("only StoreKey and StoreBundle"),
    };
    link.send(&ToNode::Stored(result.map_err(|e| e.to_string())), &[])?;
    Ok(bundle)
}

/// How waiting for a certificate ended (see `wait_for_certificate`).
enum Waited {
    /// A bundle with a valid certificate is stored.
    Ready,
    Removed,
    /// The node is gone (after a stop signal, or on its own).
    Gone,
}

/// An enrolled node whose certificate expired: run a node that only waits
/// for a new one (`ToNode::Wait`), with the local API, but no TUN device
/// or sockets. True once a valid certificate is stored, false after a stop
/// signal.
fn wait_for_certificate(config: &crate::node::config::Config, loaded: Loaded) -> io::Result<bool> {
    log::warn!("{}", crate::node::WAITING);
    let mut signals = Signals::new()?;
    let api = sys::api::Listener::bind(&config.local_api)?;
    let (mut ours, theirs) = Channel::pair()?;
    let mut child = spawn_node(theirs, &mut ours)
        .map_err(|e| io::Error::new(e.kind(), format!("can't start the node: {e}")))?;
    let link = Link::new(ours);
    // before the keys: the node locks its memory first
    let protect = ToNode::Protect {
        lock_memory: config.lock_memory,
    };
    if let Err(e) = link.send(&protect, &[]) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(
            e.kind(),
            format!("can't start the node: {e}"),
        ));
    }
    if let Err(e) = link.send(&ToNode::Wait(Box::new(loaded)), &[channel::borrow(&api)]) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(
            e.kind(),
            format!("can't start the node: {e}"),
        ));
    }
    // the node has its own copy
    drop(api);
    let stopping = AtomicBool::new(false);
    let signals_handle = signals.handle();
    let enrollment = config.enrollment.as_deref();
    let ports = tcp_ports(config);
    let (gone_tx, gone) = bounded::<()>(0);
    let killer = child.killer();
    let result = thread::scope(|scope| {
        let link = &link;
        let stopping = &stopping;
        let (killer, gone) = (&killer, &gone);
        let spawned =
            thread::Builder::new()
                .name("signals".into())
                .spawn_scoped(scope, move || {
                    for signal in signals.forever() {
                        if let Signal::Stop(name) = signal {
                            log::info!(signal = name; "stopping");
                            stopping.store(true, Ordering::Relaxed);
                            stop_node(link, killer, gone);
                            return;
                        }
                    }
                });
        let result = spawned.and_then(|_| serve_waiting(link, enrollment, &ports));
        link.close();
        signals_handle.close();
        drop(gone_tx);
        result
    });
    let status = wait(&mut child, result.is_err())?;
    match result? {
        Waited::Ready => {
            log::info!("got a new certificate, starting");
            Ok(true)
        }
        Waited::Removed => Err(io::Error::other(
            "the enrollment server removed this device from the network",
        )),
        Waited::Gone if stopping.load(Ordering::Relaxed) => Ok(false),
        Waited::Gone => Err(io::Error::other(format!(
            "the node stopped on its own while waiting: {status}"
        ))),
    }
}

/// The waiting node's messages, until a valid certificate is stored (then
/// it's told to stop), the device was removed, or the node is gone.
fn serve_waiting(link: &Link, enrollment: Option<&Path>, ports: &[u16]) -> io::Result<Waited> {
    loop {
        let Some((message, fds)) = link.recv::<ToParent>(MAX_TO_PARENT)? else {
            return Ok(Waited::Gone);
        };
        if !fds.is_empty() {
            return Err(io::Error::other("the node sent file descriptors"));
        }
        match message {
            ToParent::ReloadRequest => {
                link.send(&ToNode::ReloadAnswer(Err(crate::node::WAITING.into())), &[])?
            }
            ToParent::Started | ToParent::Reloaded(_) | ToParent::Open { .. } => {
                return Err(io::Error::other(
                    "a message the node can't send while waiting",
                ));
            }
            message @ (ToParent::StoreKey(_) | ToParent::StoreBundle(_)) => {
                let Some(bundle) = store(link, enrollment, message)? else {
                    continue;
                };
                let waited = if bundle.bundle().network.is_none() {
                    Waited::Removed
                } else if state::certificate_valid(&bundle, now()) {
                    Waited::Ready
                } else {
                    continue;
                };
                link.send(&ToNode::Stop, &[])?;
                return Ok(waited);
            }
            ToParent::Connect {
                requester,
                id,
                addr,
            } => connect_for(link, ports, requester, id, addr)?,
        }
    }
}

/// Read the configuration again, have the node apply it, and then the TUN
/// device's MTU and routes where they changed (see `DeviceSettings`).
fn reload(
    config_path: &Path,
    link: &Link,
    replies: &Receiver<Result<(), String>>,
    device: &DeviceSettings,
    gateway: &Gateway,
    full_tunnel: &mut FullTunnel,
    system_dns: &mut SystemDns,
) -> Result<(), String> {
    let (loaded, config) = Loaded::read(config_path, |_| Ok(())).map_err(|e| e.to_string())?;
    warn_if_readable(config_path, &config);
    // an answer that came too late for an earlier reload
    while replies.try_recv().is_ok() {}
    link.send(&ToNode::Reload(Box::new(loaded)), &[])
        .map_err(|e| e.to_string())?;
    replies
        .recv_timeout(RELOAD_TIMEOUT)
        .map_err(|_| "the node didn't apply the configuration".to_string())??;
    device
        .apply(DeviceSettings::of(&config))
        .map_err(|e| e.to_string())?;
    gateway.reload(&config);
    logging::set_level(config.log_level);
    // the zones, too, if there can't be a default route
    let tunnel = full_tunnel.apply(FullTunnel::wanted(&config), &|underlay| {
        link.send(&ToNode::Underlay(underlay), &[])
    });
    let dns = system_dns.apply(system_dns.wanted(&config));
    tunnel.and(dns).map_err(|e| e.to_string())
}

/// Wait for the node to exit; kill it first if it misbehaved.
/// Wait for the node to exit, once it closed the channel (or misbehaved,
/// with `kill`). A node that closes the channel but doesn't exit is killed
/// after `STOP_GRACE`, as in `stop_node`.
fn wait(child: &mut Child, kill: bool) -> io::Result<ExitStatus> {
    if kill {
        let _ = child.kill();
    } else if !child.exits_within(STOP_GRACE)? {
        log::warn!("the node closed its channel but didn't exit: killing it");
        let _ = child.kill();
    }
    child.wait()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::node::privsep::MAX_TO_NODE;

    /// The parent connects for the node, to its ports only, and hands over
    /// the socket while it's connecting.
    #[test]
    fn connects_for_the_node_to_its_ports_only() {
        let (parent, node) = Channel::test_pair();
        let (parent, node) = (Link::new(parent), Link::new(node));
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        connect_for(&parent, &[addr.port()], Requester::WebSocket, 5, addr).unwrap();
        let (answer, fds) = node.recv::<ToNode>(MAX_TO_NODE).unwrap().unwrap();
        assert!(matches!(
            answer,
            ToNode::Connected {
                requester: Requester::WebSocket,
                id: 5,
                result: Ok(())
            }
        ));
        let [fd] = <[_; 1]>::try_from(fds).unwrap();
        let stream = channel::tcp_stream(fd);
        let (accepted, _) = server.accept().unwrap();
        assert_eq!(accepted.peer_addr().unwrap(), stream.local_addr().unwrap());
        // another port: refused, without a socket
        let other: SocketAddr = "127.0.0.1:1".parse().unwrap();
        connect_for(&parent, &[addr.port()], Requester::Enrollment, 6, other).unwrap();
        let (answer, fds) = node.recv::<ToNode>(MAX_TO_NODE).unwrap().unwrap();
        assert!(fds.is_empty());
        assert!(matches!(
            answer,
            ToNode::Connected {
                requester: Requester::Enrollment,
                id: 6,
                result: Err(_)
            }
        ));
    }
    /// The parent opens the gateway proxy's sockets only to the networks
    /// the node serves, and only with gateway_proxy.
    #[cfg(target_os = "linux")]
    #[test]
    fn opens_sockets_for_the_gateway_proxy_into_served_networks_only() {
        let (parent, node) = Channel::test_pair();
        let (parent, node) = (Link::new(parent), Link::new(node));
        let config = |text: &str| {
            crate::node::config::Config::parse(&format!(
                "listen = \"[::]:4242\"\ncertificate = \"c\"\nkey = \"k\"\nca = [\"ca\"]\n{text}\n\
                 [[inbound]]\nproto = \"any\"\nlocal_cidrs = [\"192.0.2.0/24\", \"127.0.0.0/8\"]\n"
            ))
            .unwrap()
        };
        let opened = |id| match node.recv::<ToNode>(MAX_TO_NODE).unwrap().unwrap() {
            (ToNode::Opened { id: got, result }, fds) => {
                assert_eq!(got, id);
                assert_eq!(fds.len(), usize::from(result.is_ok()));
                result
            }
            _ => panic!("not Opened"),
        };
        // a UDP socket connects without asking the network: only a system
        // without any route to 192.0.2.0/24 refuses it
        let gateway = Gateway::new(&config("gateway_proxy = true"));
        let addr: SocketAddr = "192.0.2.1:9".parse().unwrap();
        gateway.open(&parent, 1, SocketKind::Udp, addr).unwrap();
        if let Err(e) = opened(1) {
            assert!(e.contains("unreachable"), "{e}");
        }
        // outside the served networks, to loopback though served, or
        // without gateway_proxy: refused
        for (gateway, to) in [
            (&gateway, "10.0.0.1:53".parse().unwrap()),
            (&gateway, "127.0.0.1:53".parse().unwrap()),
            (&Gateway::new(&config("")), addr),
        ] {
            gateway.open(&parent, 2, SocketKind::Tcp, to).unwrap();
            assert!(opened(2).is_err(), "{to}");
        }
        // the served networks follow reloads
        let none = "listen = \"[::]:4242\"\ncertificate = \"c\"\nkey = \"k\"\nca = [\"ca\"]";
        gateway.reload(&crate::node::config::Config::parse(none).unwrap());
        gateway.open(&parent, 3, SocketKind::Udp, addr).unwrap();
        assert!(opened(3).is_err());
    }

    #[test]
    fn the_gateway_proxy_never_reaches_loopback() {
        let served = PrefixSet::new(["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()]);
        let allowed = |ip: &str| Gateway::allowed(&served, ip.parse().unwrap());
        for ip in ["192.0.2.1", "2001:db8::1", "fd00::1", "10.1.2.3"] {
            assert!(allowed(ip), "{ip}");
        }
        for ip in [
            "127.0.0.1",
            "127.1.2.3",
            "0.0.0.0",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:192.0.2.1",
            "::127.0.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "ff02::1",
        ] {
            assert!(!allowed(ip), "{ip}");
        }
        let narrow = PrefixSet::new(["192.168.1.0/24".parse().unwrap()]);
        assert!(Gateway::allowed(&narrow, "192.168.1.7".parse().unwrap()));
        assert!(!Gateway::allowed(&narrow, "192.168.2.7".parse().unwrap()));
    }
}
