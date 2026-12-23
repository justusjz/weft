//! A node's lifetime: prepared (everything opened that needs privileges),
//! then running in threads of its own until stopped.
//!
//! The two phases leave room for the sandbox in between (see `node::run`):
//! creating the TUN device and binding sockets needs capabilities that the
//! sandbox drops, and the sandbox has to be in place before any thread
//! starts, since every thread inherits it from the one that creates it.

use std::{
    io,
    net::{SocketAddr, TcpListener, UdpSocket},
    sync::{Arc, Mutex},
    thread::{self, JoinHandle},
    time::Instant,
};

use crossbeam_channel::{Receiver, Sender, bounded};

use super::{
    SystemInfo, dns, dns_client, dns_servers, invalid, load_identity, resolver, settings,
    warn_overlapping_routes,
};
use crate::{
    controlplane::{
        control::{Command, Control, NetIo, Reload, hostnames},
        handshake::Identity,
        hosts::{DnsReply, Lookups},
        status::{ConntrackStatus, DnsStatus, Hostmap, RelayStatus, Status},
    },
    dataplane::{
        addressing::Addressing,
        buffer::{BufferPool, OUTPUT_BUF_SIZE, RECV_BUF_SIZE},
        firewall::Conntrack,
        pending::PendingTable,
        pipeline::Pipeline,
        resolver::{Injector, ResolverTap, ServeTap, ZoneTap},
        stream::{self, Doorbell, StreamSender},
        table::TunnelTable,
        tun::{TunDevice, TunInput, TunSink},
        udp::{UdpInput, UdpSink, bind_sockets, gso_supported},
        websocket,
        worker::{self, Shared},
    },
    node::config::Config,
    util::{
        connector::{Connected, Connector},
        prefix::{Prefix, PrefixSet},
        stop::Stop,
    },
};

// How much a node may have in flight. iOS ends a packet tunnel extension
// that takes more than about 50 MiB, and there a pool's unused buffers may
// count too (its allocator may write zeros into them): all pools together
// take at most about 30 MB there, about 120 MB elsewhere, mostly untouched.
/// Capacity of every reorder ring, in work items.
const RING_CAPACITY: usize = if SMALL { 32 } else { 256 };
const PENDING_BUFFERS: usize = if SMALL { 32 } else { 256 };
const PENDING_PER_PEER: usize = 16;
/// Receive buffers: these, and as many for each input.
const RECV_BUFFERS: (usize, usize) = if SMALL { (32, 32) } else { (512, 64) };
const SMALL: bool = cfg!(target_os = "ios");
/// Connections tracked at most.
const CONNTRACK_MAX: usize = if SMALL { 8192 } else { 65_536 };
/// Connections opened by any one peer tracked at most, so that one peer
/// can't fill the table (see `Conntrack`).
const CONNTRACK_PER_PEER: usize = CONNTRACK_MAX / 16;

/// What a TUN device for a node needs, for whoever sets it up (Android's
/// `VpnService.Builder`).
#[derive(Debug, PartialEq, Eq)]
pub struct Interface {
    /// The certificate's name.
    pub name: String,
    /// Our addresses, from the certificate, with their networks' lengths.
    pub addresses: Vec<Prefix>,
    /// The overlay networks (those of our addresses), and the `routes`.
    pub routes: Vec<Prefix>,
    pub mtu: u16,
    /// With `[dns] resolver`: the resolver's addresses (see
    /// `node::resolver`), the system's DNS servers, each with a host route
    /// into the device.
    pub dns: Vec<std::net::IpAddr>,
}

/// Check a configuration as `Prepared::new` would (certificate, key, CAs,
/// PSKs), and say what its TUN device needs.
pub fn inspect(config: &Config) -> io::Result<Interface> {
    let identity = load_identity(config)?;
    let tbs = identity.certificate.tbs();
    let mut routes: Vec<Prefix> = Vec::new();
    let networks = tbs.addresses.iter().map(|a| a.network());
    for route in networks.chain(config.routes.iter().map(|r| r.prefix)) {
        if !routes.contains(&route) {
            routes.push(route);
        }
    }
    let dns = resolver_addresses(config, &tbs.addresses)?;
    Ok(Interface {
        name: tbs.name.clone(),
        addresses: tbs.addresses.clone(),
        routes,
        mtu: config.mtu,
        dns,
    })
}

/// With `[dns] resolver`, the zones that have servers of their own (the
/// profile's and the bundle's, `[[dns.forward]]`), for a system that asks
/// its DNS servers only for the names of some zones (iOS). Not part of
/// `Interface`: a running node takes new ones on a reload.
pub fn zones(config: &Config) -> Vec<String> {
    if !config.dns.resolver {
        return Vec::new();
    }
    let zones = config.dns.forward.iter().flat_map(|f| &f.zones);
    zones.map(ToString::to_string).collect()
}

/// With `[dns] resolver`, the resolver's addresses for our `addresses`
/// (see `node::resolver`); an error where it can't run. Without it, but
/// where the resolver runs anyway (see `Config::runs_resolver`), none if it
/// can't.
fn resolver_addresses(config: &Config, addresses: &[Prefix]) -> io::Result<Vec<std::net::IpAddr>> {
    if !config.runs_resolver() {
        return Ok(Vec::new());
    }
    let routes: Vec<Prefix> = config.routes.iter().map(|r| r.prefix).collect();
    if !config.dns.resolver {
        return Ok(resolver::addresses(addresses, &routes).unwrap_or_default());
    }
    if let Some(reason) = &config.no_resolver {
        return Err(invalid(format!("[dns] resolver can't be used: {reason}")));
    }
    resolver::overlay_servers(&config.dns.forward, addresses, &routes).map_err(invalid)?;
    resolver::addresses(addresses, &routes).map_err(invalid)
}

/// Where the node's TUN device comes from.
pub enum Tun {
    /// Create it, with the addresses from our certificate and the routes,
    /// name, MTU and queues from the configuration (not on Android and iOS).
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Create,
    /// A device someone else set up, with its addresses and routes, e.g.
    /// Android's `VpnService` (on iOS, a socket pair's end, see
    /// `sys::ios::tun`): one queue, plain packets without virtio-net
    /// headers. Its MTU must be the configuration's.
    #[cfg(unix)]
    Fd(std::os::fd::OwnedFd),
    /// The queues of a device the privileged parent created (see
    /// `privsep`), each as its handles, and how.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Given {
        queues: Vec<Vec<crate::sys::channel::OwnedHandle>>,
        vnet_hdr: bool,
        udp_offload: bool,
        name: String,
    },
}

/// A node with everything opened, nothing running yet.
pub struct Prepared {
    config: Arc<Config>,
    identity: Identity,
    devices: Vec<Arc<TunDevice>>,
    sockets: Vec<UdpSocket>,
    /// The same ones, which `sys::underlay` keeps out of the tunnel for as
    /// long as these are here.
    followed: Vec<Arc<UdpSocket>>,
    /// Whether the kernel supports UDP GSO.
    gso: bool,
    dns: Option<dns::Client>,
    dns_replies: Receiver<DnsReply>,
    dns_replies_tx: Sender<DnsReply>,
    /// With `[dns] resolver`: its addresses, and both sides of its
    /// upstream (see `Node::upstream`).
    resolver: Vec<std::net::IpAddr>,
    upstream: Option<(resolver::Asking, resolver::Upstream)>,
    /// The underlying network's DNS servers, if the resolver asks them
    /// itself instead of its upstream, later ones, and who opens its TCP
    /// connections (see `resolver::Own`).
    usual_servers: Option<Vec<SocketAddr>>,
    new_servers: (Sender<Vec<SocketAddr>>, Receiver<Vec<SocketAddr>>),
    resolver_connector: Connector,
    resolver_connected: (Sender<Connected>, Receiver<Connected>),
    /// New zones for the resolver, on a reload (see `Node::reload`).
    zones: (Sender<resolver::Zones>, Receiver<resolver::Zones>),
    /// Requests for the resolver's status (see `Node::status`).
    dns_status: (Sender<Sender<DnsStatus>>, Receiver<Sender<DnsStatus>>),
    /// For the zones' servers (`[[dns.forward]]`), made here, where the
    /// sandbox would still allow it.
    zone_sockets: resolver::ZoneSockets,
    /// The zones' servers in the overlay, and the ports on our addresses
    /// that the resolver asks them from.
    overlay_servers: Vec<std::net::IpAddr>,
    overlay_reserved: Vec<resolver::overlay::Reserved>,
    stop: Stop,
    /// For the "started" line: getting these may need system calls the
    /// sandbox doesn't allow.
    port: u16,
    tun_name: String,
    /// Whether someone else owns the device's MTU and routes (Android's
    /// `VpnService`), so that changing them needs a restart.
    fixed_device: bool,
    /// For WebSocket connections (see `Config::uses_websocket`): the
    /// listener (`websocket_listen`), and the WebSocket thread's doorbell,
    /// a socket made here because the sandbox doesn't allow it later.
    websocket_listener: Option<TcpListener>,
    /// How many connections the listener may accept at once, within the
    /// limit of open descriptors (read here, before the sandbox).
    websocket_max_connections: usize,
    doorbell: Option<Arc<Doorbell>>,
    /// Who opens the WebSocket thread's connections (see
    /// `util::connector`), and where the answers arrive if someone else
    /// does.
    connector: Connector,
    connected: Option<Receiver<Connected>>,
    /// With `gateway_proxy`: the proxy's parts, made here (its doorbell is
    /// a socket pair, which the sandbox doesn't allow later).
    #[cfg(target_os = "linux")]
    gateway: Option<GatewayParts>,
}

/// The gateway proxy's doorbell, who opens its sockets, and where the
/// answers arrive (see `node::gateway`).
#[cfg(target_os = "linux")]
struct GatewayParts {
    doorbell: Arc<Doorbell>,
    answers: crate::node::gateway::Answers,
    answers_rx: Receiver<(u64, io::Result<std::os::fd::OwnedFd>)>,
    open: crate::node::gateway::Open,
}

impl Prepared {
    /// Load the identity, and open the TUN device, the sockets and, for
    /// host names, the DNS client (with `system`'s DNS servers, unless the
    /// configuration has some, and hosts file).
    pub fn new(config: Config, system: &SystemInfo, tun: Tun) -> io::Result<Prepared> {
        Prepared::open(config, system, tun, None)
    }

    /// Like `new`, with the UDP sockets bound already (by the privileged
    /// parent, see `privsep`): as many as the configuration says, and the
    /// WebSocket listener if it says `websocket_listen`.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn with_sockets(
        config: Config,
        system: &SystemInfo,
        tun: Tun,
        sockets: Vec<UdpSocket>,
        websocket: Option<TcpListener>,
    ) -> io::Result<Prepared> {
        if sockets.len() != config.udp_sockets {
            return Err(invalid(format!(
                "{} UDP sockets for udp_sockets = {}",
                sockets.len(),
                config.udp_sockets
            )));
        }
        if websocket.is_some() != config.websocket_listen.is_some() {
            return Err(invalid(
                "a WebSocket listener without websocket_listen, or none with it",
            ));
        }
        Prepared::open(config, system, tun, Some((sockets, websocket)))
    }

    fn open(
        mut config: Config,
        system: &SystemInfo,
        tun: Tun,
        given: Option<(Vec<UdpSocket>, Option<TcpListener>)>,
    ) -> io::Result<Prepared> {
        let identity = load_identity(&config)?;
        warn_overlapping_routes(&config, &identity.certificate.tbs().addresses);
        let resolver = resolver_addresses(&config, &identity.certificate.tbs().addresses)?;
        // the files' texts (keys among them) aren't needed anymore
        config.forget_files();
        #[cfg(unix)]
        let fixed_device = matches!(tun, Tun::Fd(_));
        #[cfg(not(unix))]
        let fixed_device = false;
        let devices = match tun {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            Tun::Create => crate::dataplane::tun::create_device(
                config.tun_name.as_deref(),
                &identity.certificate.tbs().addresses,
                &config.device_routes(),
                config.mtu,
                config.tun_queues,
            )?,
            #[cfg(unix)]
            Tun::Fd(fd) => vec![Arc::new(TunDevice::from_fd(fd)?)],
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            Tun::Given {
                queues,
                vnet_hdr,
                udp_offload,
                name,
            } => queues
                .into_iter()
                .map(|handles| {
                    TunDevice::given(handles, vnet_hdr, udp_offload, name.clone()).map(Arc::new)
                })
                .collect::<io::Result<_>>()?,
        };
        let (sockets, websocket_listener) = match given {
            Some(given) => given,
            None => (
                bind_sockets(config.listen, config.udp_sockets)?,
                config.websocket_listen.map(websocket::bind).transpose()?,
            ),
        };
        let doorbell = config
            .uses_websocket()
            .then(Doorbell::new)
            .transpose()?
            .map(Arc::new);
        #[cfg(target_os = "linux")]
        let gateway = match config.uses_gateway_proxy() {
            true => {
                let doorbell = Arc::new(Doorbell::new()?);
                let (answers, answers_rx) = crate::node::gateway::Answers::new(doorbell.clone());
                Some(GatewayParts {
                    doorbell,
                    open: crate::node::gateway::direct(answers.clone()),
                    answers,
                    answers_rx,
                })
            }
            false => None,
        };
        // the proxy's sockets come out of the same descriptors (running out
        // would also lose a socket the parent sends, and stop the node)
        #[cfg(target_os = "linux")]
        let proxy_descriptors = match config.uses_gateway_proxy() {
            true => crate::node::gateway::MAX_SOCKETS as u64,
            false => 0,
        };
        #[cfg(not(target_os = "linux"))]
        let proxy_descriptors = 0;
        let descriptors = match websocket_listener.is_some() || proxy_descriptors > 0 {
            true => crate::sys::stream::descriptor_limit().saturating_sub(proxy_descriptors),
            false => 0,
        };
        let websocket_max_connections = match &websocket_listener {
            Some(_) => websocket::max_connections(descriptors),
            None => 0,
        };
        let followed = sockets
            .iter()
            .map(|s| s.try_clone().map(Arc::new))
            .collect::<io::Result<Vec<_>>>()?;
        followed.iter().for_each(crate::sys::underlay::follow);
        let port = sockets[0].local_addr()?.port();
        let gso = gso_supported(&sockets[0]);
        if !gso {
            log::debug!("the kernel doesn't support UDP GSO: sending datagrams one by one");
        }
        let tun_name = devices[0].name.clone().unwrap_or_else(|| "(given)".into());
        // only for host names, so that nodes without them have no DNS
        // sockets
        // datagrams for the DNS client, from its receiving thread; while
        // the control thread is behind, more are dropped
        let (dns_replies_tx, dns_replies) = bounded(64);
        let dns = if config.has_host_names() {
            Some(dns_client(&config, system)?)
        } else {
            None
        };
        // with the resolver, ready for zones that come with a reload
        let zone_sockets = match resolver.is_empty() {
            true => resolver::ZoneSockets { v4: None, v6: None },
            false => resolver::ZoneSockets::new(),
        };
        // on the TUN device's addresses: only now that it has them
        let addresses = &identity.certificate.tbs().addresses;
        let routes: Vec<Prefix> = config.routes.iter().map(|r| r.prefix).collect();
        let overlay_servers = match resolver.is_empty() {
            true => Vec::new(),
            false => resolver::overlay_servers(&config.dns.forward, addresses, &routes)
                .map_err(invalid)?,
        };
        // in the apps, the app asks the system
        let usual_servers = config
            .sets_system_dns()
            .then(|| resolver::usual_servers(&dns_servers(&config, &system.usual_servers)));
        let sources = match resolver.is_empty() {
            true => Vec::new(),
            false => resolver::overlay_sources(addresses),
        };
        let overlay_reserved = sources
            .into_iter()
            .map(|address| {
                resolver::overlay::Reserved::new(address).map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("can't reserve ports on {address} for the DNS resolver: {e}"),
                    )
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Prepared {
            config: Arc::new(config),
            identity,
            devices,
            sockets,
            followed,
            gso,
            dns,
            dns_replies,
            dns_replies_tx,
            upstream: (!resolver.is_empty()).then(resolver::upstream),
            usual_servers,
            new_servers: bounded(resolver::ZONES_QUEUE),
            resolver_connector: Connector::Direct,
            resolver_connected: bounded(resolver::MAX_WAITING),
            zones: bounded(resolver::ZONES_QUEUE),
            dns_status: bounded(1),
            zone_sockets,
            overlay_servers,
            overlay_reserved,
            resolver,
            stop: Stop::new()?,
            port,
            tun_name,
            fixed_device,
            websocket_listener,
            websocket_max_connections,
            doorbell,
            connector: Connector::Direct,
            connected: None,
            #[cfg(target_os = "linux")]
            gateway,
        })
    }

    /// Have `connector` open the WebSocket thread's connections (the
    /// parent's, in the sandbox): see `Node::connected` for its answers.
    pub fn set_connector(&mut self, connector: Connector) {
        self.connector = connector;
    }

    /// Have `connector` open the DNS resolver's TCP connections: see
    /// `Node::resolver_connected` for its answers.
    pub fn set_resolver_connector(&mut self, connector: Connector) {
        self.resolver_connector = connector;
    }

    /// Have `open` open the gateway proxy's sockets (the parent's, in the
    /// sandbox): see `Node::gateway_opened` for its answers.
    #[cfg(target_os = "linux")]
    pub fn set_gateway_open(&mut self, open: crate::node::gateway::Open) {
        if let Some(gateway) = &mut self.gateway {
            gateway.open = open;
        }
    }

    /// The UDP port the node listens on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The TUN device's name.
    pub fn tun_name(&self) -> &str {
        &self.tun_name
    }

    /// Our addresses, from the certificate.
    pub fn addresses(&self) -> &[Prefix] {
        &self.identity.certificate.tbs().addresses
    }

    /// The configuration the node runs with.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Start the node's threads. They run in a thread of the node's own,
    /// which owns what they share; errors after this point are returned
    /// by `Node::wait`.
    pub fn start(mut self) -> io::Result<Node> {
        let tbs = self.identity.certificate.tbs();
        let addresses = tbs.addresses.clone();
        log::info!(
            name = tbs.name.as_str(),
            addresses = addresses.iter().map(Prefix::to_string).collect::<Vec<_>>().join(",").as_str(),
            groups = tbs.groups.join(",").as_str(),
            port = self.port,
            tun = self.tun_name.as_str();
            "started"
        );
        let served = self.config.rules().served();
        if !served.is_empty() {
            // a rule with a broad local_cidrs makes us forward far: say so
            log::info!(networks:% = served; "serving networks behind this node");
        }
        let (commands_tx, commands_rx) = bounded(1);
        let (events_tx, events_rx) = bounded(16);
        let websocket_connected = match (&self.connector, &self.doorbell) {
            (Connector::Broker(_), Some(doorbell)) => {
                let (tx, rx) = bounded(CONNECTED_CAPACITY);
                self.connected = Some(rx);
                Some(WebSocketConnected {
                    tx,
                    doorbell: doorbell.clone(),
                })
            }
            _ => None,
        };
        let node = Node {
            #[cfg(target_os = "linux")]
            gateway_answers: self.gateway.as_ref().map(|g| g.answers.clone()),
            upstream: self.upstream.as_ref().map(|(_, upstream)| upstream.clone()),
            zones: self.upstream.is_some().then(|| self.zones.0.clone()),
            new_servers: self.new_servers.0.clone(),
            resolver_connected: self.resolver_connected.0.clone(),
            dns_status: self.upstream.is_some().then(|| self.dns_status.0.clone()),
            websocket_connected,
            config: self.config.clone(),
            fixed_device: self.fixed_device,
            addresses,
            has_dns: self.dns.is_some(),
            listen: SocketAddr::new(self.config.listen.ip(), self.port),
            commands: commands_tx.clone(),
            events: events_tx.clone(),
            thread: Mutex::new(None),
        };
        let thread = thread::Builder::new()
            .name("node".into())
            .spawn(move || self.run(commands_tx, commands_rx, events_tx, events_rx))?;
        *node.thread.lock().unwrap() = Some(thread);
        Ok(node)
    }

    /// The node's own thread: set up what the threads share, run them,
    /// and stop them on request or on the first error.
    fn run(
        self,
        commands_tx: Sender<Command>,
        commands_rx: Receiver<Command>,
        events_tx: Sender<Event>,
        events_rx: Receiver<Event>,
    ) -> io::Result<()> {
        let Prepared {
            config,
            identity,
            devices,
            sockets,
            followed: _followed,
            gso,
            dns,
            dns_replies,
            dns_replies_tx,
            resolver,
            upstream,
            usual_servers,
            new_servers: (_, new_servers),
            resolver_connector,
            resolver_connected: (_, resolver_connected),
            zones: (_, new_zones),
            dns_status: (_, dns_status),
            zone_sockets,
            overlay_servers,
            overlay_reserved,
            stop,
            websocket_listener,
            websocket_max_connections,
            doorbell,
            connector,
            connected,
            #[cfg(target_os = "linux")]
            gateway,
            ..
        } = self;
        #[cfg(not(target_os = "linux"))]
        let gateway: Option<()> = None;
        // with WebSocket connections, their thread is one more input
        // and with zones' servers in the overlay, the resolver
        let overlay = !overlay_reserved.is_empty();
        // and so is a lighthouse's DNS server
        let serve = config.dns.serve.is_some();
        let inputs = config.udp_sockets
            + config.tun_queues
            + usize::from(doorbell.is_some())
            + usize::from(overlay)
            + usize::from(serve)
            + usize::from(gateway.is_some());
        // every I/O thread holds up to 32 receive buffers, plus work in
        // flight
        let recv_pool = BufferPool::new(RECV_BUFFERS.0 + RECV_BUFFERS.1 * inputs, RECV_BUF_SIZE);
        // enough for every ring slot plus one per worker and the control
        // thread, so outputs never run out; a relay's UDP inputs may need a
        // second one per slot for forwarded datagrams. Whoever drains a UDP
        // input's ring may need two more: one to rebuild an output with the
        // packets it reassembled from fragments, and one for its firewall's
        // answers to them.
        let forward_outputs = if config.am_relay {
            config.udp_sockets * RING_CAPACITY
        } else {
            0
        };
        // With WebSocket connections, every pipeline and the control thread
        // hand outputs for them to the WebSocket thread, whose queues hold
        // up to QUEUE_CAPACITY each; its own pipeline receives like a UDP
        // input.
        let stream_senders = match doorbell {
            Some(_) => inputs + 1,
            None => 0,
        };
        let stream_outputs = match doorbell {
            Some(_) => {
                stream_senders * stream::QUEUE_CAPACITY
                    + forward_outputs / config.udp_sockets.max(1)
                    + 2
            }
            None => 0,
        };
        let output_pool = BufferPool::new(
            inputs * RING_CAPACITY
                + forward_outputs
                + 2 * config.udp_sockets
                + config.threads
                + 1
                + stream_outputs,
            OUTPUT_BUF_SIZE,
        );
        let pending_pool = BufferPool::new(PENDING_BUFFERS, RECV_BUF_SIZE);
        let (control_tx, control_rx) = bounded(1024);
        let (handshakes_tx, handshakes_rx) = bounded(1024);
        // ICMP errors, which anyone can send, in a channel of their own
        let (errors_tx, errors_rx) = bounded(crate::controlplane::control::ERRORS_CAPACITY);
        let addresses = &identity.certificate.tbs().addresses;
        // the resolver's packets, from the workers to its thread
        let (resolver_tx, resolver_rx) = bounded(crate::dataplane::resolver::QUEUE);
        let tap = (!resolver.is_empty()).then(|| ResolverTap::new(&resolver, resolver_tx));
        // the replies of zones' servers in the overlay, from the workers
        let (zone_tap_tx, zone_tap_rx) = bounded(crate::dataplane::resolver::QUEUE);
        let sources: Vec<_> = overlay_reserved.iter().map(|r| r.address()).collect();
        let zone_tap = overlay.then(|| {
            let ports = resolver::overlay::Reserved::ports(&overlay_reserved);
            ZoneTap::new(&sources, ports, zone_tap_tx)
        });
        // peers' DNS queries, from the workers to our server
        let (serve_tx, serve_rx) = bounded(crate::dataplane::resolver::QUEUE);
        let serve_tap = serve.then(|| ServeTap::new(serve_tx));
        // packets to the networks we serve, from the workers to the
        // gateway proxy
        let (gateway_tx, gateway_rx) = bounded::<Vec<u8>>(crate::dataplane::gateway::QUEUE);
        #[cfg(target_os = "linux")]
        let gateway_tap = gateway
            .as_ref()
            .map(|g| crate::dataplane::gateway::GatewayTap::new(gateway_tx, g.doorbell.clone()));
        #[cfg(not(target_os = "linux"))]
        let gateway_tap = {
            drop(gateway_tx);
            None
        };
        let shared = Shared {
            table: TunnelTable::new(),
            relay: Default::default(),
            conntrack: Conntrack::new(CONNTRACK_MAX, CONNTRACK_PER_PEER),
            pending: PendingTable::new(&pending_pool, PENDING_PER_PEER),
            output_pool: &output_pool,
            control: control_tx,
            handshakes: handshakes_tx,
            our_overlay: identity.certificate.tbs().address(),
            addressing: Addressing::new(
                PrefixSet::new(addresses.iter().map(|n| Prefix::host(n.addr()))),
                config.rules().served(),
                config.routes(),
            )
            .with_networks(addresses),
            tun_offload: devices[0].offload,
            epoch: Instant::now(),
            counters: worker::counters(config.threads),
            stream_ids: Default::default(),
            resolver: tap,
            zone_tap,
            serve_tap,
            gateway_tap,
        };

        // a sender to the WebSocket thread for every pipeline and the
        // control thread
        let (mut stream_senders, stream_commands, stream_receiver) = match doorbell {
            Some(doorbell) => {
                let (senders, commands, receiver) = stream::channel_with(doorbell, stream_senders);
                (senders, Some(commands), Some(receiver))
            }
            None => (Vec::new(), None, None),
        };
        let mut stream_sender = || -> Option<StreamSender> { stream_senders.pop() };

        // UDP socket i writes received packets to TUN queue i % tun_queues,
        // TUN queue j sends through socket j % udp_sockets
        let mut udp_pipelines = Vec::with_capacity(sockets.len());
        // for `weft status`
        let (mut udp_sinks, mut tun_sinks) = (Vec::new(), Vec::new());
        for (i, socket) in sockets.iter().enumerate() {
            let sink = TunSink::new(devices[i % devices.len()].clone());
            // forwarded datagrams leave through the socket they arrived on
            let forward = UdpSink::new(socket.try_clone()?, gso);
            tun_sinks.push(sink.stats.clone());
            udp_sinks.push(forward.stats.clone());
            udp_pipelines.push(Pipeline::receiving(
                RING_CAPACITY,
                Box::new(sink),
                Some(Box::new(forward)),
                stream_sender(),
            ));
        }
        let mut tun_pipelines = Vec::with_capacity(devices.len());
        for (j, device) in devices.iter().enumerate() {
            let sink = UdpSink::new(sockets[j % sockets.len()].try_clone()?, gso);
            // Packet Too Big goes back into the same queue
            let back = TunSink::new(device.clone());
            udp_sinks.push(sink.stats.clone());
            tun_sinks.push(back.stats.clone());
            tun_pipelines.push(Pipeline::with_side(
                RING_CAPACITY,
                Box::new(sink),
                Some(Box::new(back)),
                stream_sender(),
            ));
        }
        let (udp_pipelines, udp_producers): (Vec<_>, Vec<_>) = udp_pipelines.into_iter().unzip();
        let (tun_pipelines, tun_producers): (Vec<_>, Vec<_>) = tun_pipelines.into_iter().unzip();
        // datagrams from WebSocket connections, like those from a UDP
        // socket: forwarded ones leave through the first socket (or a
        // connection)
        let websocket_pipeline = match stream_receiver {
            Some(_) => {
                let sink = TunSink::new(devices[0].clone());
                let forward = UdpSink::new(sockets[0].try_clone()?, gso);
                tun_sinks.push(sink.stats.clone());
                udp_sinks.push(forward.stats.clone());
                Some(Pipeline::receiving(
                    RING_CAPACITY,
                    Box::new(sink),
                    Some(Box::new(forward)),
                    stream_sender(),
                ))
            }
            None => None,
        };
        let (websocket_pipeline, websocket_producer) = websocket_pipeline.unzip();
        // the resolver's queries to zones' servers in the overlay, like a
        // TUN queue's packets
        let resolver_pipeline = match overlay {
            true => {
                let sink = UdpSink::new(sockets[0].try_clone()?, gso);
                let back = TunSink::new(devices[0].clone());
                udp_sinks.push(sink.stats.clone());
                tun_sinks.push(back.stats.clone());
                Some(Pipeline::with_side(
                    RING_CAPACITY,
                    Box::new(sink),
                    Some(Box::new(back)),
                    stream_sender(),
                ))
            }
            false => None,
        };
        let (resolver_pipeline, resolver_producer) = resolver_pipeline.unzip();
        // the gateway proxy's answers, the same way
        let gateway_pipeline = match gateway.is_some() {
            true => {
                let sink = UdpSink::new(sockets[0].try_clone()?, gso);
                let back = TunSink::new(devices[0].clone());
                udp_sinks.push(sink.stats.clone());
                tun_sinks.push(back.stats.clone());
                Some(Pipeline::with_side(
                    RING_CAPACITY,
                    Box::new(sink),
                    Some(Box::new(back)),
                    stream_sender(),
                ))
            }
            false => None,
        };
        let (gateway_pipeline, gateway_producer) = gateway_pipeline.unzip();
        // and the DNS server's
        let serve_pipeline = match serve {
            true => {
                let sink = UdpSink::new(sockets[0].try_clone()?, gso);
                let back = TunSink::new(devices[0].clone());
                udp_sinks.push(sink.stats.clone());
                tun_sinks.push(back.stats.clone());
                Some(Pipeline::with_side(
                    RING_CAPACITY,
                    Box::new(sink),
                    Some(Box::new(back)),
                    stream_sender(),
                ))
            }
            false => None,
        };
        let (serve_pipeline, serve_producer) = serve_pipeline.unzip();
        let control_streams = stream_sender();

        // after the pipelines: work items borrow them
        // a queue per input: its reorder ring keeps at most RING_CAPACITY
        // items in flight
        let (work_txs, work_rx) =
            crate::util::work_queue::bounded(RING_CAPACITY, inputs, config.threads);
        let mut work_txs = work_txs.into_iter();

        // an I/O thread's error stops the node
        let fail = |what: String, e: io::Error| {
            let error = io::Error::new(e.kind(), format!("{what}: {e}"));
            let _ = events_tx.try_send(Event::Failed(error));
        };
        let fail = &fail;

        // Every thread borrows the pools, pipelines and shared state above,
        // so they all end with the scope.
        // the resolver thread waits on channels: it ends when this closes
        let (quit_tx, quit_rx) = bounded::<()>(0);
        thread::scope(|scope| {
            let mut control_running = false;
            let result: io::Result<()> = (|| {
                for (i, ((socket, pipeline), producer)) in sockets
                    .iter()
                    .zip(&udp_pipelines)
                    .zip(udp_producers)
                    .enumerate()
                {
                    let input = UdpInput::new(
                        socket.try_clone()?,
                        &recv_pool,
                        pipeline,
                        producer,
                        work_txs.next().expect("a work queue per input"),
                        errors_tx.clone(),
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
                for (j, ((device, pipeline), producer)) in devices
                    .iter()
                    .zip(&tun_pipelines)
                    .zip(tun_producers)
                    .enumerate()
                {
                    let input = TunInput::new(
                        device.clone(),
                        &recv_pool,
                        pipeline,
                        producer,
                        work_txs.next().expect("a work queue per input"),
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
                let mut websocket_stats = None;
                if let Some(((receiver, pipeline), producer)) = stream_receiver
                    .zip(websocket_pipeline.as_ref())
                    .zip(websocket_producer)
                {
                    let listener =
                        websocket_listener.map(|socket| crate::dataplane::websocket::Listener {
                            socket,
                            path: config.websocket_path.clone(),
                            max_connections: websocket_max_connections,
                        });
                    let io = crate::dataplane::websocket::WebSocketIo::new(
                        listener,
                        &shared.stream_ids,
                        receiver,
                        &recv_pool,
                        pipeline,
                        producer,
                        work_txs.next().expect("a work queue per input"),
                        shared.control.clone(),
                        &stop,
                        connector,
                        connected,
                    )?;
                    websocket_stats = Some(io.shared_stats());
                    thread::Builder::new()
                        .name("websocket".into())
                        .spawn_scoped(scope, move || {
                            if let Err(e) = io.run() {
                                fail("WebSocket connections".into(), e);
                            }
                        })?;
                }
                let resolver_work =
                    overlay.then(|| work_txs.next().expect("a work queue per input"));
                let gateway_work = gateway
                    .is_some()
                    .then(|| work_txs.next().expect("a work queue per input"));
                let serve_work = serve.then(|| work_txs.next().expect("a work queue per input"));
                // the workers end once the I/O threads have, and with them
                // every sender of work
                drop(work_txs);

                for id in 0..config.threads {
                    let work_rx = work_rx.clone();
                    let shared = &shared;
                    thread::Builder::new()
                        .name(format!("worker-{id}"))
                        .spawn_scoped(scope, move || worker::run(id, work_rx, shared, None))?;
                }

                #[cfg(target_os = "linux")]
                if let (Some(parts), Some(pipeline), Some(producer), Some(work)) = (
                    gateway,
                    gateway_pipeline.as_ref(),
                    gateway_producer,
                    gateway_work,
                ) {
                    let injector = Injector::new(&recv_pool, pipeline, producer, work);
                    let (stop, mtu) = (&stop, config.mtu);
                    thread::Builder::new().name("gateway".into()).spawn_scoped(
                        scope,
                        move || {
                            crate::node::gateway::run(
                                gateway_rx,
                                &parts.doorbell,
                                parts.open,
                                parts.answers_rx,
                                injector,
                                mtu,
                                stop,
                            )
                        },
                    )?;
                }
                #[cfg(not(target_os = "linux"))]
                let _ = (gateway_pipeline, gateway_producer, gateway_work, gateway_rx);

                let hostnames = hostnames::Published::default();
                if let Some(((pipeline, producer), work)) =
                    serve_pipeline.as_ref().zip(serve_producer).zip(serve_work)
                {
                    let injector = Injector::new(&recv_pool, pipeline, producer, work);
                    let (names, quit) = (hostnames.clone(), quit_rx.clone());
                    thread::Builder::new()
                        .name("dns-server".into())
                        .spawn_scoped(scope, move || {
                            super::serve::run(&names, serve_rx, injector, quit)
                        })?;
                }

                if let Some((asking, _)) = upstream {
                    // the zones' servers' replies, from a thread of their own
                    let (zone_tx, zone_rx) = bounded(resolver::MAX_WAITING);
                    let zone_sockets = &zone_sockets;
                    let (sockets, stop) = (zone_sockets.all(), &stop);
                    thread::Builder::new()
                        .name("resolver-zones".into())
                        .spawn_scoped(scope, move || dns::receive(&sockets, &zone_tx, stop))?;
                    let quit = quit_rx.clone();
                    let (resolver, device, mtu) = (&resolver, &devices[0], config.mtu);
                    let zones = resolver::Zones {
                        forwards: config.dns.forward.clone(),
                        overlay_servers,
                    };
                    let overlay = resolver_pipeline
                        .as_ref()
                        .zip(resolver_producer)
                        .zip(resolver_work)
                        .map(|((pipeline, producer), work)| {
                            resolver::Overlay::new(
                                Injector::new(&recv_pool, pipeline, producer, work),
                                zone_tap_rx,
                                overlay_reserved,
                                mtu,
                            )
                        });
                    let own = resolver::Own {
                        servers: usual_servers,
                        new_servers,
                        connector: resolver_connector,
                        connected: resolver_connected,
                    };
                    thread::Builder::new()
                        .name("resolver".into())
                        .spawn_scoped(scope, move || {
                            super::resolver::run(
                                resolver,
                                mtu,
                                device,
                                resolver_rx,
                                asking,
                                zones,
                                new_zones,
                                zone_sockets,
                                zone_rx,
                                own,
                                overlay,
                                dns_status,
                                quit,
                            )
                        })?;
                }
                // without a DNS client, the channel closes right away
                let lookups: Option<Box<dyn Lookups>> = match dns {
                    Some(client) => {
                        let sockets = client.sockets();
                        let stop = &stop;
                        thread::Builder::new()
                            .name("dns".into())
                            .spawn_scoped(scope, move || {
                                dns::receive(&sockets, &dns_replies_tx, stop)
                            })?;
                        Some(Box::new(client))
                    }
                    None => {
                        drop(dns_replies_tx);
                        None
                    }
                };
                // the control thread opens connections to lighthouses and
                // relays, and sends handshakes through all of them
                let io = NetIo::new(
                    sockets[0].try_clone()?,
                    control_streams.zip(stream_commands),
                    TunSink::new(devices[0].clone()),
                );
                let mut control = Control::new(
                    identity,
                    &shared,
                    Box::new(io),
                    settings(&config),
                    lookups,
                    Instant::now(),
                );
                control.watch_sinks(udp_sinks, tun_sinks);
                if serve {
                    control.publish_hostnames(hostnames);
                }
                if let Some(stats) = websocket_stats {
                    control.watch_websocket(stats);
                }
                thread::Builder::new()
                    .name("control".into())
                    .spawn_scoped(scope, move || {
                        control.run(
                            control_rx,
                            handshakes_rx,
                            errors_rx,
                            commands_rx,
                            dns_replies,
                        )
                    })?;
                control_running = true;

                // until stopped, or the first error
                match events_rx.recv() {
                    Ok(Event::Failed(e)) => Err(e),
                    Ok(Event::Stop) | Err(_) => Ok(()),
                }
            })();
            if control_running {
                // tell the peers, even after an error: the other side
                // (UDP or TUN) may still work
                shut_down(&commands_tx);
            }
            // this ends the other threads, which the scope then waits for
            stop.stop();
            drop(quit_tx);
            result
        })
    }
}

/// What the node's own thread waits for.
enum Event {
    Stop,
    Failed(io::Error),
}

/// A running node. Dropping it stops it, and waits for that.
/// How long `Node::status` waits for the control thread.
const STATUS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

pub struct Node {
    /// What it was started with, to compare reloads with.
    config: Arc<Config>,
    /// See `Prepared::fixed_device`: otherwise, whoever reloads sets the
    /// device's MTU and routes, and the node follows.
    fixed_device: bool,
    addresses: Vec<Prefix>,
    /// Whether there's a DNS client, for host names.
    has_dns: bool,
    /// Where the UDP sockets are bound (with the port, if `listen` left it
    /// to the system), for `status`.
    listen: SocketAddr,
    commands: Sender<Command>,
    events: Sender<Event>,
    thread: Mutex<Option<JoinHandle<io::Result<()>>>>,
    /// Where the answers to the WebSocket thread's requests for
    /// connections go (see `Prepared::set_connector`).
    websocket_connected: Option<WebSocketConnected>,
    /// Where the answers to the gateway proxy's requests for sockets go
    /// (see `Prepared::set_gateway_open`).
    #[cfg(target_os = "linux")]
    gateway_answers: Option<crate::node::gateway::Answers>,
    upstream: Option<resolver::Upstream>,
    /// With `[dns] resolver`: where new zones go, on a reload.
    zones: Option<Sender<resolver::Zones>>,
    /// Where the resolver learns of other DNS servers, and the answers to
    /// its requests for connections go.
    new_servers: Sender<Vec<SocketAddr>>,
    resolver_connected: Sender<Connected>,
    /// With `[dns] resolver`: where requests for its status go.
    dns_status: Option<Sender<Sender<DnsStatus>>>,
}

/// The WebSocket thread's answers (see `Node::connected`), and its doorbell
/// to wake it for them.
struct WebSocketConnected {
    tx: Sender<Connected>,
    doorbell: Arc<Doorbell>,
}

/// Answers on their way to the WebSocket thread at most: it asks for one
/// connection at a time per relay or lighthouse.
const CONNECTED_CAPACITY: usize = 256;

impl Node {
    /// The answer to the WebSocket thread's request for connection `id`
    /// (see `Prepared::set_connector`): the socket, still connecting.
    pub fn connected(&self, id: u64, result: io::Result<std::net::TcpStream>) {
        if let Some(connected) = &self.websocket_connected
            && connected.tx.try_send((id, result)).is_ok()
        {
            connected.doorbell.ring();
        }
    }

    /// The answer to the DNS resolver's request for connection `id` (see
    /// `Prepared::set_resolver_connector`).
    pub fn resolver_connected(&self, id: u64, result: io::Result<std::net::TcpStream>) {
        let _ = self.resolver_connected.try_send((id, result));
    }

    /// The system's networks have other DNS servers now: the resolver asks
    /// those for what the zones' servers don't know, unless `dns_servers`
    /// says which.
    pub fn usual_servers(&self, servers: Vec<SocketAddr>) {
        if self.config.dns_servers.is_empty() {
            let _ = self.new_servers.try_send(resolver::usual_servers(&servers));
        }
    }

    /// The answer to the gateway proxy's request for socket `id` (see
    /// `Prepared::set_gateway_open`).
    #[cfg(target_os = "linux")]
    pub fn gateway_opened(&self, id: u64, socket: io::Result<std::os::fd::OwnedFd>) {
        if let Some(answers) = &self.gateway_answers {
            answers.send(id, socket);
        }
    }

    /// Tell the peers that their tunnels are closed, and stop. Returns
    /// right away; `wait` waits for the end.
    pub fn stop(&self) {
        let _ = self.events.try_send(Event::Stop);
    }

    /// Apply a new configuration: identity, peers, rules and timers.
    /// Settings that only take effect on a restart are logged, and keep
    /// their old values. Fails if the configuration doesn't fit the
    /// running node, or the node has stopped.
    pub fn reload(&self, config: Config) -> io::Result<()> {
        let running = &self.config;
        if config.has_host_names() && !self.has_dns {
            return Err(invalid(
                "[hosts] has host names now: the DNS client for them only starts with Weft, so \
                 this needs a restart",
            ));
        }
        let identity = load_identity(&config)?;
        warn_overlapping_routes(&config, &identity.certificate.tbs().addresses);
        resolver_addresses(&config, &identity.certificate.tbs().addresses)?;
        // the resolver takes new zones right away (starting it needs a
        // restart, and in the apps, turning it off, too)
        let zones = match &self.zones {
            Some(tx) if config.dns.resolver || !self.fixed_device => {
                let routes: Vec<Prefix> = config.routes.iter().map(|r| r.prefix).collect();
                let forwards = config.dns.forward.clone();
                let overlay_servers =
                    resolver::overlay_servers(&forwards, &self.addresses, &routes)
                        .map_err(invalid)?;
                Some((
                    tx,
                    resolver::Zones {
                        forwards,
                        overlay_servers,
                    },
                ))
            }
            _ => None,
        };
        if identity.certificate.tbs().addresses != self.addresses {
            return Err(invalid(
                "the new certificate has other addresses; changing them needs a restart",
            ));
        }
        let restart = [
            ("listen", config.listen != running.listen),
            ("tun_name", config.tun_name != running.tun_name),
            ("mtu", self.fixed_device && config.mtu != running.mtu),
            ("threads", config.threads != running.threads),
            ("udp_sockets", config.udp_sockets != running.udp_sockets),
            ("tun_queues", config.tun_queues != running.tun_queues),
            ("lock_memory", config.lock_memory != running.lock_memory),
            ("sandbox", config.sandbox != running.sandbox),
            (
                "windows_firewall_bypass",
                config.windows_firewall_bypass != running.windows_firewall_bypass,
            ),
            (
                "windows_network_category",
                config.windows_network_category != running.windows_network_category,
            ),
            ("local_api", config.local_api != running.local_api),
            ("dns_servers", config.dns_servers != running.dns_servers),
            (
                "[dns] resolver",
                match self.fixed_device {
                    true => config.dns.resolver != running.dns.resolver,
                    false => config.dns.resolver && self.zones.is_none(),
                },
            ),
            (
                "[dns.serve]",
                config.dns.serve.is_some() != running.dns.serve.is_some(),
            ),
            (
                "routes",
                self.fixed_device && config.routes != running.routes,
            ),
            (
                "websocket_listen",
                config.websocket_listen != running.websocket_listen,
            ),
            (
                "websocket_path",
                config.websocket_path != running.websocket_path,
            ),
            ("enrollment", config.enrollment != running.enrollment),
            (
                "gateway_proxy",
                config.uses_gateway_proxy() != running.uses_gateway_proxy(),
            ),
            // the parent connects for the node only to the ports it had at
            // the start, and the WebSocket thread only starts if it had any
            (
                "WebSocket URLs on other ports, or through another proxy",
                !config
                    .websocket_ports()
                    .iter()
                    .all(|port| running.websocket_ports().contains(port)),
            ),
        ];
        for (name, changed) in restart {
            if changed {
                log::warn!(setting = name; "a setting changed that only takes effect on a restart");
            }
        }
        let reload = Reload {
            identity,
            settings: settings(&config),
        };
        self.commands
            .send(Command::Reload(Box::new(reload)))
            .map_err(|_| io::Error::other("the node has stopped"))?;
        if let Some((tx, zones)) = zones
            && tx.try_send(zones).is_err()
        {
            return Err(io::Error::other(
                "the DNS resolver didn't take the new [[dns.forward]] zones (stopped, or too \
                 many reloads at once)",
            ));
        }
        Ok(())
    }

    /// With `[dns] resolver`: where its queries for the underlying
    /// network's resolvers come out, for whoever asks them (on Android, the
    /// app).
    pub fn upstream(&self) -> Option<resolver::Upstream> {
        self.upstream.clone()
    }

    /// The network under the node changed, e.g. a phone moved from Wi-Fi
    /// to mobile data: tell the peers where we are now, and ask
    /// `dns_servers` for host names from now on (unless empty). Fails if
    /// the node has stopped.
    pub fn network_changed(&self, dns_servers: Vec<SocketAddr>) -> io::Result<()> {
        self.commands
            .send(Command::NetworkChanged { dns_servers })
            .map_err(|_| io::Error::other("the node has stopped"))
    }

    /// Tell the node how a reload went, whether or not it got as far as
    /// `reload` (e.g. a broken configuration file), for `weft status`.
    pub fn reloaded(&self, result: Result<(), String>) {
        let _ = self.commands.send(Command::Reloaded(result));
    }

    /// A snapshot of the node and its peers, from the control thread.
    /// Fails if the node has stopped, or the control thread doesn't answer
    /// in time (e.g. busy with a long reload).
    pub fn status(&self) -> io::Result<Status> {
        let mut status = self.ask(Command::Status)?;
        status.node.listen = Some(self.listen.to_string());
        status.dns = self.dns_status();
        Ok(status)
    }

    /// With `[dns] resolver`: its zones and counters, from its thread
    /// (`None` without, or if it doesn't answer in time).
    pub fn dns_status(&self) -> Option<DnsStatus> {
        let requests = self.dns_status.as_ref()?;
        // the resolver's thread answers between packets
        let (answer, receive) = bounded(1);
        requests.send_timeout(answer, STATUS_TIMEOUT).ok()?;
        receive.recv_timeout(STATUS_TIMEOUT).ok()
    }

    /// A lighthouse's records, from the control thread (see `status`).
    pub fn hostmap(&self) -> io::Result<Hostmap> {
        self.ask(Command::Hostmap)
    }

    /// A peer's connections in conntrack, by any of its overlay addresses
    /// (see `status`).
    pub fn conntrack(&self, peer: std::net::IpAddr) -> io::Result<ConntrackStatus> {
        let peer = match peer {
            std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            std::net::IpAddr::V6(v6) => v6,
        };
        self.ask(|answer| Command::Conntrack(peer, answer))
    }

    /// A relay's registrations and connections (see `status`).
    pub fn relay(&self) -> io::Result<RelayStatus> {
        self.ask(Command::Relay)
    }

    fn ask<T>(&self, command: impl FnOnce(Sender<T>) -> Command) -> io::Result<T> {
        let (answer, receive) = bounded(1);
        self.commands
            .send_timeout(command(answer), STATUS_TIMEOUT)
            .map_err(|_| io::Error::other("the node has stopped or is busy"))?;
        receive
            .recv_timeout(STATUS_TIMEOUT)
            .map_err(|_| io::Error::other("the node didn't answer in time"))
    }

    /// Wait until the node has stopped: `Ok` after `stop`, or the error
    /// that stopped it. Only the first call gets the result; later ones
    /// return `Ok` right away.
    pub fn wait(&self) -> io::Result<()> {
        let Some(thread) = self.thread.lock().unwrap().take() else {
            return Ok(());
        };
        thread
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("the node's thread panicked")))
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
        let _ = self.wait();
    }
}

/// Let the control thread tell all peers that their tunnels are closed and
/// end. It may be busy with a reload first; the scope waits for it either
/// way.
fn shut_down(commands: &Sender<Command>) {
    let _ = commands.send(Command::Shutdown);
}

// The tests run nodes on socket pairs as TUN devices, and UDP: so far Linux.
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use super::*;
    use crate::controlplane::{
        cert::{Certificate, Tbs, TrustAnchor},
        sign::SigningKey,
    };
    use crate::dataplane::segment::{checksum, pseudo_header_sum};
    use crate::node::files::{LABEL_PRIVATE_KEY, encode_ca, encode_certificate, encode_key};
    use nix::{
        poll::{PollFd, PollFlags, PollTimeout, poll},
        sys::socket::{AddressFamily, MsgFlags, SockFlag, SockType, recv, send, socketpair},
    };
    use std::net::IpAddr;
    use std::os::fd::{AsFd, AsRawFd, OwnedFd};

    /// A node's configuration, with its certificate and key inline.
    fn config(ca_key: &SigningKey, ca: &str, n: u8, extra: &str) -> Config {
        let key = SigningKey::generate();
        let cert = Certificate::issue(
            Tbs {
                name: format!("node{n}"),
                addresses: vec![format!("fd00::{n}/64").parse().unwrap()],
                groups: vec![],
                segments: vec![],
                hostnames: vec![],
                issued_at: 0,
                not_after: crate::node::now() + 86_400,
                public_key: key.public_key().clone(),
            },
            ca_key,
        );
        Config::parse(&format!(
            "listen = \"[::1]:0\"\ncertificate = \"\"\"\n{}\"\"\"\nkey = \"\"\"\n{}\"\"\"\n\
             ca = [\"\"\"\n{ca}\"\"\"]\nthreads = 1\n{extra}\n[[inbound]]\nproto = \"udp\"\n",
            encode_certificate(&cert),
            *encode_key(LABEL_PRIVATE_KEY, &key),
        ))
        .unwrap()
    }

    /// A TUN device without headers for a node, and its other end.
    fn device() -> (OwnedFd, OwnedFd) {
        socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )
        .unwrap()
    }

    /// An IPv6 UDP packet from fd00::2 to fd00::1 (checksum 0: the
    /// receiving node doesn't check it, and completes the partial one).
    fn packet() -> Vec<u8> {
        let payload = b"through the tunnel";
        let udp_len = 8 + payload.len();
        let mut p = vec![0u8; 40 + udp_len];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        p[6] = 17;
        p[7] = 64;
        p[8] = 0xfd;
        p[23] = 2;
        p[24] = 0xfd;
        p[39] = 1;
        p[40..42].copy_from_slice(&5000u16.to_be_bytes());
        p[42..44].copy_from_slice(&6000u16.to_be_bytes());
        p[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
        p[48..].copy_from_slice(payload);
        p
    }

    #[test]
    fn inspect_says_what_the_device_needs() {
        let ca_key = SigningKey::generate();
        let ca = encode_ca(&TrustAnchor {
            public_key: ca_key.public_key().clone(),
            name: None,
            not_after: None,
        });
        let routes = "mtu = 1280\n[[routes]]\nprefix = \"192.168.1.0/24\"\nvia = \"fd00::1\"\n\
                      [[routes]]\nprefix = \"fd00::/64\"\nvia = \"fd00::1\"\n";
        let interface = inspect(&config(&ca_key, &ca, 2, routes)).unwrap();
        assert_eq!(
            interface,
            Interface {
                name: "node2".into(),
                addresses: vec!["fd00::2/64".parse().unwrap()],
                // the overlay network only once
                routes: vec![
                    "fd00::/64".parse().unwrap(),
                    "192.168.1.0/24".parse().unwrap()
                ],
                mtu: 1280,
                dns: vec![],
            }
        );
        // the resolver, where it can run
        let mut resolver = config(&ca_key, &ca, 2, "[dns]\nresolver = true\n");
        assert_eq!(
            inspect(&resolver).unwrap().dns,
            vec![IpAddr::V6(resolver::IPV6)]
        );
        resolver.no_resolver = Some("no DNS".into());
        let error = inspect(&resolver).unwrap_err().to_string();
        assert!(error.contains("no DNS"), "{error}");
        // a key that doesn't belong to the certificate
        let other = config(&ca_key, &ca, 3, "");
        let mut broken = config(&ca_key, &ca, 2, "");
        broken.key = other.key;
        assert!(inspect(&broken).is_err());
    }

    /// Two nodes in one process, each with a TUN device handed to it (as
    /// on Android): a packet written into one comes out of the other, and
    /// both stop cleanly.
    #[test]
    fn two_nodes_with_given_devices() {
        let ca_key = SigningKey::generate();
        let ca = encode_ca(&TrustAnchor {
            public_key: ca_key.public_key().clone(),
            name: None,
            not_after: None,
        });
        // no host names, so nothing from the system
        let none = SystemInfo::default();
        // one node as the privileged parent would hand it its device and
        // sockets, the other as Android does
        let given = |fd| Tun::Given {
            queues: vec![vec![fd]],
            vnet_hdr: false,
            udp_offload: false,
            name: "given".into(),
        };
        let listen = "[::1]:0".parse().unwrap();
        // as many sockets as the configuration says
        let (other_tun, _other) = device();
        let two = crate::dataplane::udp::bind_sockets(listen, 2).unwrap();
        let wrong = Prepared::with_sockets(
            config(&ca_key, &ca, 1, ""),
            &none,
            given(other_tun),
            two,
            None,
        );
        assert!(wrong.is_err_and(|e| e.to_string().contains("2 UDP sockets")));
        let (a_tun, a_other) = device();
        let sockets = crate::dataplane::udp::bind_sockets(listen, 1).unwrap();
        let a = Prepared::with_sockets(
            config(&ca_key, &ca, 1, ""),
            &none,
            given(a_tun),
            sockets,
            None,
        )
        .unwrap();
        assert_eq!(a.tun_name, "given");
        let a_port = a.port;
        let a = a.start().unwrap();
        let (b_tun, b_other) = device();
        let hosts = format!("[hosts]\n\"fd00::1\" = [\"[::1]:{a_port}\"]\n");
        let b = Prepared::new(config(&ca_key, &ca, 2, &hosts), &none, Tun::Fd(b_tun))
            .unwrap()
            .start()
            .unwrap();

        // the first packet asks for the tunnel, and is sent once it's up
        let sent = packet();
        send(b_other.as_raw_fd(), &sent, MsgFlags::empty()).unwrap();
        let mut fds = [PollFd::new(a_other.as_fd(), PollFlags::POLLIN)];
        assert_eq!(poll(&mut fds, PollTimeout::from(10_000u16)).unwrap(), 1);
        let mut buf = vec![0; 2000];
        let n = recv(a_other.as_raw_fd(), &mut buf, MsgFlags::empty()).unwrap();
        let got = &buf[..n];
        // the same packet, with a valid checksum, which the sink completed
        assert_eq!(got[..46], sent[..46]);
        assert_eq!(got[48..], sent[48..]);
        let pseudo = pseudo_header_sum(got, 17, got.len() - 40);
        assert_eq!(checksum(&got[40..], u64::from(pseudo)), 0);

        b.stop();
        b.wait().unwrap();
        a.stop();
        a.wait().unwrap();
    }
}
