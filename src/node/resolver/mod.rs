//! Weft's own DNS resolver (`[dns] resolver`): where it answers.
//!
//! The resolver has fixed addresses outside the overlay, one per address
//! family, which the system gets as its DNS servers, with host routes into
//! the TUN device. Applications only reach the resolver over a family the
//! device has an address of (the source of their queries), so it only
//! answers on the families of our own addresses; either answers queries for
//! any record type.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use crossbeam_channel::{Receiver, Sender, after, bounded, never, select};

use crate::{
    controlplane::hosts::DnsReply,
    dataplane::{resolver::Injector, tun::TunDevice},
    util::prefix::Prefix,
};

mod compose;
pub mod overlay;
pub(crate) mod query;
pub(crate) mod stack;
mod tcp;
pub use crate::weft_enroll::zones;
pub use compose::{Question, Record};

use super::dns::{self, ServerCase};
use query::{NotForwarded, Query, RCODE_SERVFAIL};
use stack::{From, Incoming, Stack};
use zones::{Forward, Routes};

use crate::controlplane::status::{DnsCounters, DnsStatus, ZoneServerStatus, ZoneStatus};

pub use crate::weft_enroll::zones::{IPV4, IPV6};

/// The resolver's addresses, for the families of `addresses` (ours, from
/// the certificate), IPv6 first; or an error if an overlay network or a
/// route (`routes`) covers one of them: the resolver takes its packets
/// before they're routed, so a node there would be out of reach. A default
/// route (a full tunnel) covers everything, and doesn't count.
pub fn addresses(addresses: &[Prefix], routes: &[Prefix]) -> Result<Vec<IpAddr>, String> {
    let mut resolvers = Vec::new();
    for resolver in [IpAddr::V6(IPV6), IpAddr::V4(IPV4)] {
        if !addresses
            .iter()
            .any(|a| a.addr().is_ipv6() == resolver.is_ipv6())
        {
            continue;
        }
        let networks = addresses.iter().map(|a| a.network());
        let routes = routes.iter().copied().filter(|r| r.len() > 0);
        if let Some(prefix) = networks.chain(routes).find(|p| p.contains(resolver)) {
            return Err(format!(
                "the DNS resolver's address {resolver} is in {prefix}, which goes to the \
                 overlay: [dns] resolver can't be used with it"
            ));
        }
        resolvers.push(resolver);
    }
    Ok(resolvers)
}

/// The zones' servers that go through the overlay, like an application's
/// packets to them: those in an overlay network (of `addresses`, ours) or
/// a route (`routes`, a default route included). The others are asked from
/// the node's own sockets, outside the VPN. An error if one is our own
/// address, or we have no address of its family to ask it from.
pub fn overlay_servers(
    forwards: &[Forward],
    addresses: &[Prefix],
    routes: &[Prefix],
) -> Result<Vec<IpAddr>, String> {
    let networks = addresses.iter().map(|a| a.network());
    let overlay: Vec<Prefix> = networks.chain(routes.iter().copied()).collect();
    let mut servers = Vec::new();
    for &server in forwards.iter().flat_map(|f| &f.servers) {
        if addresses.iter().any(|a| a.addr() == server) {
            return Err(format!(
                "[[dns.forward]] server {server} is our own address"
            ));
        }
        let Some(prefix) = overlay.iter().find(|p| p.contains(server)) else {
            continue;
        };
        if !addresses
            .iter()
            .any(|a| a.addr().is_ipv6() == server.is_ipv6())
        {
            return Err(format!(
                "[[dns.forward]] server {server} is in {prefix}, which goes to the overlay, \
                 but we have no address of its family to ask it from"
            ));
        }
        if !servers.contains(&server) {
            servers.push(server);
        }
    }
    Ok(servers)
}

/// Whether the resolver can run here, or why not: something must send the
/// system's queries to it. On Android and iOS, the app does; elsewhere, we
/// set up the system's DNS ourselves (see `sys::dns`).
pub fn check() -> Result<(), String> {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    return Ok(());
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    crate::sys::dns::check()
}

/// `servers` (the system's, or `dns_servers`) without those that would ask
/// us again: the resolver itself, and systemd-resolved, which sends the
/// zones' names here.
pub fn usual_servers(servers: &[SocketAddr]) -> Vec<SocketAddr> {
    let asks_us: [IpAddr; 4] = [
        IPV6.into(),
        IPV4.into(),
        Ipv4Addr::new(127, 0, 0, 53).into(),
        Ipv4Addr::new(127, 0, 0, 54).into(),
    ];
    let usual = servers.iter().filter(|s| !asks_us.contains(&s.ip()));
    usual.copied().collect()
}

/// Our addresses that queries to zones' servers in the overlay come
/// from: the first of each family.
pub fn overlay_sources(addresses: &[Prefix]) -> Vec<IpAddr> {
    let mut sources: Vec<IpAddr> = Vec::new();
    for address in addresses.iter().map(|a| a.addr()) {
        if !sources.iter().any(|s| s.is_ipv6() == address.is_ipv6()) {
            sources.push(address);
        }
    }
    sources
}

/// The zones (`[[dns.forward]]`), and those of their servers that go
/// through the overlay (see `overlay_servers`): the resolver's at the
/// start, and again on a reload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Zones {
    pub forwards: Vec<Forward>,
    pub overlay_servers: Vec<IpAddr>,
}

/// New zones on their way to the resolver at most.
pub const ZONES_QUEUE: usize = 4;

/// Queries waiting for upstream at most; more get SERVFAIL.
pub const MAX_WAITING: usize = 256;
/// How long a query waits for upstream at most: the application has given
/// up long before (Android's resolver tries each server for 5 s at most).
const WAIT: Duration = Duration::from_secs(10);

/// A query for the underlying network's resolvers, as the application
/// sent it, under an ID for its answer.
#[derive(Debug, PartialEq, Eq)]
pub struct Ask {
    pub id: u64,
    pub msg: Vec<u8>,
}

/// The answer to an `Ask` with its ID: the reply as it came, or `None` if
/// there's none (the resolvers failed, or none could be reached).
type Answer = (u64, Option<Vec<u8>>);

/// The resolver's upstream, for whoever asks the underlying network's
/// resolvers for it (on Android, the app, with `DnsResolver.rawQuery`; on
/// iOS, its extension, with `DNSServiceQueryRecord`, see `compose`): it takes the queries, and hands back the answers.
#[derive(Clone)]
pub struct Upstream {
    queries: Receiver<Ask>,
    answers: Sender<Answer>,
}

impl Upstream {
    /// The next query to ask; blocks until there is one. `None` once the
    /// resolver has stopped.
    pub fn next(&self) -> Option<Ask> {
        self.queries.recv().ok()
    }

    /// The answer to a query (`None`: failed).
    pub fn answer(&self, id: u64, reply: Option<Vec<u8>>) {
        // too many: that query waits until it's given up
        let _ = self.answers.try_send((id, reply));
    }
}

/// The resolver's side of its upstream.
pub struct Asking {
    queries: Sender<Ask>,
    answers: Receiver<Answer>,
}

/// How the resolver asks servers itself.
pub struct Own {
    /// The underlying network's resolvers, if we ask them, instead of
    /// whoever has the `Upstream`: everywhere but in the apps, which ask
    /// the system.
    pub servers: Option<Vec<SocketAddr>>,
    /// Others, once the network changed.
    pub new_servers: Receiver<Vec<SocketAddr>>,
}

/// A new upstream: the resolver's side, and the other.
pub fn upstream() -> (Asking, Upstream) {
    let (queries_tx, queries) = bounded(MAX_WAITING);
    let (answers, answers_rx) = bounded(MAX_WAITING);
    let asking = Asking {
        queries: queries_tx,
        answers: answers_rx,
    };
    (asking, Upstream { queries, answers })
}

/// How long each of a zone's servers gets to answer, before the next one
/// is asked (or the underlying network's resolvers); over TCP, `tcp::TRY`.
const ZONE_TRY: Duration = Duration::from_secs(1);

/// How long each of the underlying network's resolvers gets, if we ask
/// them: they may have to ask others first.
const USUAL_TRY: Duration = Duration::from_secs(2);

/// How long clients may keep an answer the fallback gave, in seconds: the
/// zone's servers may know the name soon. A device that was off comes back,
/// while the public DNS lets clients keep "no such name" for a day.
const FALLBACK_TTL: u32 = 10;

/// A query waiting for its answer.
struct Waiting {
    query: Query,
    from: From,
    since: Instant,
    stage: Stage,
    /// The last reply from a zone's server that didn't know the name, for
    /// the client if nobody else answers.
    last: Option<Vec<u8>>,
    /// Asked upstream because its zone's servers don't know the name.
    fell_back: bool,
    /// The question as we spelled it for the server we ask, if the reply
    /// must have the same upper and lower case (see `spell`).
    spelled: Option<Vec<u8>>,
}

/// Who a waiting query waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// The underlying network's resolvers.
    Upstream,
    /// The `server`th server of the `forward`th forward (or, one past the
    /// last, of the underlying network's, see `Own`), under our `id`,
    /// until `until`; over TCP if `tcp` (as the client asked). The query
    /// started at the `first`th.
    Zone {
        forward: usize,
        server: usize,
        first: usize,
        id: u16,
        until: Instant,
        tcp: bool,
    },
}

/// What tells replies over UDP apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ZoneId {
    /// Whether the server was asked through the overlay: its reply must
    /// come back that way, or anyone in the local network could send one
    /// from its address, past the tunnel (and the other way round).
    overlay: bool,
    server: SocketAddr,
    id: u16,
}

/// A query for a zone's server, to send.
struct Out {
    /// The waiting query's.
    key: u64,
    server: SocketAddr,
    id: u16,
    msg: Vec<u8>,
    until: Instant,
    tcp: bool,
    /// Through the overlay (see `overlay`), or from the node's own sockets.
    overlay: bool,
}

/// The resolver's way to zones' servers in the overlay: its stack, the way
/// into the send path, and the replies the receive path took out.
pub struct Overlay<'n, 'a> {
    pub client: overlay::Client,
    pub injector: Injector<'n, 'a>,
    pub replies: Receiver<Vec<u8>>,
    /// The ports the client uses, reserved as long as this lives.
    _reserved: Vec<overlay::Reserved>,
}

impl<'n, 'a> Overlay<'n, 'a> {
    /// The way into the overlay, from the addresses and ports of
    /// `reserved`, for a device with `mtu`.
    pub fn new(
        injector: Injector<'n, 'a>,
        replies: Receiver<Vec<u8>>,
        reserved: Vec<overlay::Reserved>,
        mtu: u16,
    ) -> Overlay<'n, 'a> {
        let mut seed = [0; 8];
        // only for TCP's initial sequence numbers
        let _ = SystemRandom::new().fill(&mut seed);
        Overlay {
            client: overlay::Client::new(&reserved, mtu, u64::from_ne_bytes(seed)),
            injector,
            replies,
            _reserved: reserved,
        }
    }

    /// Hand the stack's packets to the send path; those that don't fit
    /// are dropped (the stack sends again, or the next server is asked).
    fn inject(&mut self) {
        let packets = self.client.output();
        let mut rest = &packets[..];
        while !rest.is_empty() {
            let sent = self.injector.send(rest);
            if sent == 0 {
                break;
            }
            rest = &rest[sent..];
        }
    }
}

/// The zones' servers (see `zones`): what to send them, and the sockets
/// for those outside the overlay.
pub struct ZoneSockets {
    pub v4: Option<Arc<UdpSocket>>,
    pub v6: Option<Arc<UdpSocket>>,
}

impl ZoneSockets {
    /// Sockets for both families, on random ports (either may fail, e.g.
    /// without IPv6); non-blocking, for `dns::receive`, which drains them
    /// and then waits for them or the stop.
    pub fn new() -> ZoneSockets {
        let bind = |addr: &str| {
            let socket = UdpSocket::bind(addr).ok()?;
            socket.set_nonblocking(true).ok()?;
            let socket = Arc::new(socket);
            crate::sys::underlay::follow(&socket);
            Some(socket)
        };
        ZoneSockets {
            v4: bind("0.0.0.0:0"),
            v6: bind("[::]:0"),
        }
    }

    pub fn all(&self) -> Vec<Arc<UdpSocket>> {
        self.v4.iter().chain(&self.v6).cloned().collect()
    }

    /// Send a query to a zone's server; `false` if it can't go.
    fn send(&self, server: SocketAddr, msg: &[u8]) -> bool {
        let socket = match server {
            SocketAddr::V4(_) => &self.v4,
            SocketAddr::V6(_) => &self.v6,
        };
        socket
            .as_ref()
            .is_some_and(|s| s.send_to(msg, server).is_ok())
    }
}

/// The resolver's thread: takes its packets from the send path (see
/// `dataplane::resolver`) into its stack, on its `addresses`, sends their
/// queries to the zones' servers (`zones`, and later those from
/// `new_zones`: in the overlay through `overlay`, the others through
/// `zone_sockets`, whose datagrams come in on `zone_replies`) or upstream,
/// and writes what it answers into `device` (with `mtu`), until `quit`
/// closes.
#[allow(clippy::too_many_arguments)]
pub fn run(
    addresses: &[IpAddr],
    mtu: u16,
    device: &TunDevice,
    packets: Receiver<Vec<u8>>,
    upstream: Asking,
    zones: Zones,
    new_zones: Receiver<Zones>,
    zone_sockets: &ZoneSockets,
    zone_replies: Receiver<DnsReply>,
    mut own: Own,
    mut overlay: Option<Overlay>,
    status: Receiver<Sender<DnsStatus>>,
    quit: Receiver<()>,
) {
    let mut seed = [0; 8];
    // only for TCP's initial sequence numbers and ports
    let _ = SystemRandom::new().fill(&mut seed);
    let mut stack = Stack::new(addresses, mtu, u64::from_ne_bytes(seed));
    let mut resolver = Resolver::new(upstream, &zones.forwards, zones.overlay_servers);
    resolver.usual = own.servers.take();
    let mut tcp = tcp::Pool::new();
    let overlay_replies = overlay.as_ref().map_or_else(never, |o| o.replies.clone());
    loop {
        let now = Instant::now();
        let smol = smoltcp::time::Instant::now();
        for query in stack.poll(smol) {
            resolver.ask(&mut stack, query, now);
        }
        if let Some(o) = &mut overlay {
            resolver.overlay_events(&mut stack, o.client.poll(smol), now);
        }
        while let Ok(answer) = resolver.upstream.answers.try_recv() {
            resolver.answer(&mut stack, answer);
        }
        while let Ok(reply) = zone_replies.try_recv() {
            resolver.zone_reply(&mut stack, false, reply.from, &reply.msg, now);
        }
        while let Ok(done) = tcp.done.try_recv() {
            resolver.tcp_reply(&mut stack, done, now);
        }
        resolver.expire(&mut stack, now);
        // what can't go fails over to the next at once
        while !resolver.zone_out.is_empty() {
            for out in std::mem::take(&mut resolver.zone_out) {
                let job = |out: Out| tcp::Job {
                    key: out.key,
                    id: out.id,
                    server: out.server,
                    msg: out.msg,
                    until: out.until,
                };
                let key = out.key;
                let sent = match (&mut overlay, out.overlay, out.tcp) {
                    (Some(o), true, true) => o.client.send_tcp(job(out), now),
                    (Some(o), true, false) => o.client.send_udp(out.server, &out.msg),
                    (None, true, _) => false,
                    (_, false, true) => tcp.send(job(out)),
                    (_, false, false) => zone_sockets.send(out.server, &out.msg),
                };
                if !sent {
                    resolver.silent(&mut stack, key, now);
                }
            }
        }
        // send the queries into the overlay (it only answers packets that
        // came in, and those were all taken above)
        if let Some(o) = &mut overlay {
            let events = o.client.poll(smol);
            resolver.overlay_events(&mut stack, events, now);
            o.inject();
        }
        // send the replies
        stack.flush(smol);
        for packet in stack.output() {
            // e.g. the system's queue is full: the application asks again
            device.write_packet(&packet);
        }
        let delay = stack
            .poll_delay(smoltcp::time::Instant::now())
            .map(Duration::from);
        let overlay_delay = overlay.as_mut().and_then(|o| {
            o.client
                .poll_delay(smoltcp::time::Instant::now())
                .map(Duration::from)
        });
        // queries that came up since they were sent: at once
        let queued = (!resolver.zone_out.is_empty()).then_some(Duration::ZERO);
        let delay = [
            delay,
            resolver.next_deadline(Instant::now()),
            overlay_delay,
            queued,
        ]
        .into_iter()
        .flatten()
        .min();
        let timer = delay.map_or_else(never, after);
        select! {
            recv(packets) -> packet => {
                let Ok(packet) = packet else { return };
                stack.input(packet);
                // and whatever else is there
                while let Ok(packet) = packets.try_recv() {
                    if !stack.input(packet) {
                        break;
                    }
                }
            }
            recv(resolver.upstream.answers) -> answer => {
                // sent with the next poll
                if let Ok(answer) = answer {
                    resolver.answer(&mut stack, answer);
                }
            }
            recv(zone_replies) -> reply => {
                if let Ok(reply) = reply {
                    resolver.zone_reply(&mut stack, false, reply.from, &reply.msg, Instant::now());
                }
            }
            recv(overlay_replies) -> packet => {
                // handled with the next poll
                if let (Ok(packet), Some(o)) = (packet, &mut overlay) {
                    o.client.input(packet);
                    while let Ok(packet) = o.replies.try_recv() {
                        if !o.client.input(packet) {
                            break;
                        }
                    }
                }
            }
            recv(own.new_servers) -> servers => {
                match servers {
                    Ok(servers) => resolver.new_usual(&mut stack, servers, Instant::now()),
                    Err(_) => own.new_servers = never(),
                }
            }
            recv(tcp.done) -> done => {
                if let Ok(done) = done {
                    resolver.tcp_reply(&mut stack, done, Instant::now());
                }
            }
            recv(status) -> answer => {
                if let Ok(answer) = answer {
                    let _ = answer.try_send(resolver.status());
                }
            }
            recv(new_zones) -> zones => {
                // the queries go out with the next round
                if let Ok(zones) = zones {
                    resolver.update(&mut stack, zones, Instant::now());
                }
            }
            recv(quit) -> _ => return,
            recv(timer) -> _ => {}
        }
    }
}

/// The queries on their way to their answers.
struct Resolver {
    upstream: Asking,
    forwards: Vec<Forward>,
    /// For each forward, the server that queries start at: the first one,
    /// until it stays silent, then the next one, and so on. So a server
    /// that's gone only delays the queries on their way by then. The last
    /// one is for `usual`.
    current: Vec<usize>,
    /// The underlying network's resolvers, if we ask them (see `Own`):
    /// like the servers of one more forward, after the others.
    usual: Option<Vec<SocketAddr>>,
    routes: Routes,
    waiting: HashMap<u64, Waiting>,
    next_id: u64,
    /// Queries waiting for zones' servers over UDP.
    zone_ids: HashMap<ZoneId, u64>,
    /// The servers outside the overlay that changed the case of names (see
    /// `spell`).
    case: HashMap<SocketAddr, ServerCase>,
    /// Queries to send to zones' servers.
    zone_out: Vec<Out>,
    /// The servers in the overlay (see `overlay_servers`).
    overlay_servers: Vec<IpAddr>,
    counters: DnsCounters,
    random: SystemRandom,
}

impl Resolver {
    fn new(upstream: Asking, forwards: &[Forward], overlay_servers: Vec<IpAddr>) -> Resolver {
        Resolver {
            upstream,
            forwards: forwards.to_vec(),
            routes: Routes::new(forwards),
            current: vec![0; forwards.len() + 1],
            usual: None,
            waiting: HashMap::new(),
            next_id: 0,
            zone_ids: HashMap::new(),
            case: HashMap::new(),
            zone_out: Vec::new(),
            overlay_servers,
            counters: DnsCounters::default(),
            random: SystemRandom::new(),
        }
    }

    /// New zones (if they are): the queries waiting for zones' servers
    /// start over under them (those waiting for upstream keep waiting).
    fn update(&mut self, stack: &mut Stack, zones: Zones, now: Instant) {
        if zones.forwards == self.forwards && zones.overlay_servers == self.overlay_servers {
            return;
        }
        self.routes = Routes::new(&zones.forwards);
        self.forwards = zones.forwards;
        self.current = vec![0; self.forwards.len() + 1];
        self.overlay_servers = zones.overlay_servers;
        self.start_over(stack, now);
    }

    /// Other resolvers of the underlying network, if we ask them.
    fn new_usual(&mut self, stack: &mut Stack, servers: Vec<SocketAddr>, now: Instant) {
        if self.usual.as_ref() == Some(&servers) {
            return;
        }
        self.usual = Some(servers);
        self.current[self.forwards.len()] = 0;
        self.start_over(stack, now);
    }

    /// Route the queries that wait for a server again: there are others
    /// now.
    fn start_over(&mut self, stack: &mut Stack, now: Instant) {
        // late replies to the old queries are dropped
        self.zone_ids.clear();
        let mut keys: Vec<u64> = self
            .waiting
            .iter()
            .filter(|(_, w)| w.stage != Stage::Upstream)
            .map(|(&key, _)| key)
            .collect();
        keys.sort_unstable();
        for key in keys {
            let Some(waiting) = self.waiting.get_mut(&key) else {
                continue;
            };
            waiting.last = None;
            // until routed again: nothing refers to the old zones
            waiting.stage = Stage::Upstream;
            waiting.fell_back = false;
            match self.routes.route(&waiting.query.name, waiting.query.qtype) {
                Some(forward) => self.try_first(stack, key, forward, now),
                None => self.ask_upstream(stack, key, now),
            }
        }
    }

    /// The zones and counters, for `weft status`.
    fn status(&self) -> DnsStatus {
        let zones = self
            .forwards
            .iter()
            .map(|f| ZoneStatus {
                zones: f.zones.clone(),
                servers: f
                    .servers
                    .iter()
                    .map(|s| ZoneServerStatus {
                        address: s.to_string(),
                        overlay: self.overlay_servers.contains(s),
                    })
                    .collect(),
                fallback: f.fallback,
            })
            .collect();
        DnsStatus {
            zones,
            counters: self.counters,
        }
    }

    /// A query that came in: to its zone's servers or upstream, or an
    /// answer of our own.
    fn ask(&mut self, stack: &mut Stack, Incoming { msg, from }: Incoming, now: Instant) {
        let query = match Query::parse(&msg) {
            Ok(query) => query,
            Err(NotForwarded::Reply(reply)) => {
                stack.reply(&reply, from);
                return;
            }
            Err(NotForwarded::Drop) => {
                stack.forget(from);
                return;
            }
        };
        self.counters.queries += 1;
        if self.waiting.len() >= MAX_WAITING {
            self.counters.servfail += 1;
            stack.reply(&query.error(RCODE_SERVFAIL), from);
            return;
        }
        let key = self.next_id;
        self.next_id += 1;
        let forward = self.routes.route(&query.name, query.qtype);
        self.waiting.insert(
            key,
            Waiting {
                query,
                from,
                since: now,
                stage: Stage::Upstream,
                last: None,
                fell_back: false,
                spelled: None,
            },
        );
        match forward {
            Some(forward) => self.try_first(stack, key, forward, now),
            None => self.ask_upstream(stack, key, now),
        }
    }

    /// Ask the underlying network's resolvers.
    fn ask_upstream(&mut self, stack: &mut Stack, key: u64, now: Instant) {
        match &self.usual {
            // a network without any, or no network
            Some(servers) if servers.is_empty() => {
                self.finish(stack, key, None);
                return;
            }
            Some(_) => {
                self.try_first(stack, key, self.forwards.len(), now);
                return;
            }
            None => {}
        }
        let Some(waiting) = self.waiting.get_mut(&key) else {
            return;
        };
        waiting.stage = Stage::Upstream;
        let ask = Ask {
            id: key,
            msg: waiting.query.msg.clone(),
        };
        if self.upstream.queries.try_send(ask).is_err() {
            self.answer(stack, (key, None));
        }
    }

    /// Ask the `forward`th forward's servers, from the current one on.
    fn try_first(&mut self, stack: &mut Stack, key: u64, forward: usize, now: Instant) {
        let first = self.current[forward];
        self.try_server(stack, key, forward, first, first, now);
    }

    /// Ask the `server`th server of the `forward`th forward, for a query
    /// that started at the `first`th.
    fn try_server(
        &mut self,
        stack: &mut Stack,
        key: u64,
        forward: usize,
        server: usize,
        first: usize,
        now: Instant,
    ) {
        let address = self.server_address(forward, server);
        let overlay = self.in_overlay(forward, address);
        let Some(id) = self.random_id(address, overlay) else {
            self.answer(stack, (key, None));
            return;
        };
        let Some(waiting) = self.waiting.get_mut(&key) else {
            return;
        };
        // a reply over TCP comes on its own connection: no ID to look up
        let tcp = matches!(waiting.from, From::Tcp(_));
        let mut msg = waiting.query.upstream(id);
        // nobody else gets to answer in the overlay, or over TCP
        waiting.spelled = None;
        let same_case = self
            .case
            .get(&sender(address))
            .is_some_and(|c| c.lowercase(now));
        if !tcp && !overlay && !same_case {
            let question = query::HEADER_LEN..waiting.query.question_end();
            spell(&mut msg[question.clone()], &self.random);
            waiting.spelled = Some(msg[question].to_vec());
        }
        let until = now
            + match (tcp, forward == self.forwards.len()) {
                (true, _) => tcp::TRY,
                (false, true) => USUAL_TRY,
                (false, false) => ZONE_TRY,
            };
        waiting.stage = Stage::Zone {
            forward,
            server,
            first,
            id,
            until,
            tcp,
        };
        if !tcp {
            self.zone_ids.insert(zone_id(overlay, address, id), key);
        }
        self.zone_out.push(Out {
            key,
            server: address,
            id,
            msg,
            until,
            tcp,
            overlay,
        });
    }

    /// Ask the same server again over TCP: its reply didn't keep the
    /// question's case (see `spell`), so it could be anyone's.
    fn ask_over_tcp(&mut self, key: u64, now: Instant) {
        let Some(waiting) = self.waiting.get_mut(&key) else {
            return;
        };
        let Stage::Zone {
            forward,
            server,
            id,
            until,
            tcp,
            ..
        } = &mut waiting.stage
        else {
            return;
        };
        (*until, *tcp) = (now + tcp::TRY, true);
        let (forward, server, id, until) = (*forward, *server, *id, *until);
        waiting.spelled = None;
        let msg = waiting.query.upstream(id);
        let address = self.server_address(forward, server);
        let overlay = self.in_overlay(forward, address);
        self.forget(key, forward, server, id);
        self.zone_out.push(Out {
            key,
            server: address,
            id,
            msg,
            until,
            tcp: true,
            overlay,
        });
    }

    /// Whether `address`, one of the `forward`th forward's servers, is asked
    /// through the overlay: the usual ones go wherever the system's routes
    /// lead.
    fn in_overlay(&self, forward: usize, address: SocketAddr) -> bool {
        forward < self.forwards.len() && self.overlay_servers.contains(&address.ip())
    }

    /// The waiting query `key` doesn't wait for this server anymore.
    fn forget(&mut self, key: u64, forward: usize, server: usize, id: u16) {
        let address = self.server_address(forward, server);
        let id = zone_id(self.in_overlay(forward, address), address, id);
        // over TCP, another query may have the ID
        if self.zone_ids.get(&id) == Some(&key) {
            self.zone_ids.remove(&id);
        }
    }

    /// The address of the `server`th server of the `forward`th forward.
    fn server_address(&self, forward: usize, server: usize) -> SocketAddr {
        match self.forwards.get(forward) {
            Some(forward) => SocketAddr::new(forward.servers[server], 53),
            None => self.usual()[server],
        }
    }

    /// How many servers the `forward`th forward has.
    fn server_count(&self, forward: usize) -> usize {
        self.forwards
            .get(forward)
            .map_or(self.usual().len(), |f| f.servers.len())
    }

    fn usual(&self) -> &[SocketAddr] {
        self.usual.as_deref().unwrap_or_default()
    }

    /// A query ID for `server` that no waiting query has.
    fn random_id(&self, server: SocketAddr, overlay: bool) -> Option<u16> {
        for _ in 0..16 {
            let mut id = [0; 2];
            self.random.fill(&mut id).ok()?;
            let id = u16::from_ne_bytes(id);
            if !self.zone_ids.contains_key(&zone_id(overlay, server, id)) {
                return Some(id);
            }
        }
        None
    }

    /// A zone's server stayed silent (or can't be asked): later queries
    /// start at the next one, and this one goes on.
    fn silent(&mut self, stack: &mut Stack, key: u64, now: Instant) {
        if let Some(&Waiting {
            stage: Stage::Zone {
                forward, server, ..
            },
            ..
        }) = self.waiting.get(&key)
        {
            if forward < self.forwards.len() {
                self.counters.silent += 1;
            }
            // not if another query found out already
            if self.current[forward] == server {
                self.current[forward] = (server + 1) % self.server_count(forward);
            }
        }
        self.next(stack, key, now);
    }

    /// After a zone's server didn't know the name (or stayed silent):
    /// the next server, or the underlying network's resolvers, or the last
    /// reply (or SERVFAIL).
    fn next(&mut self, stack: &mut Stack, key: u64, now: Instant) {
        let Some(waiting) = self.waiting.get(&key) else {
            return;
        };
        let Stage::Zone {
            forward,
            server,
            first,
            id,
            ..
        } = waiting.stage
        else {
            return;
        };
        let last = waiting.last.clone();
        self.forget(key, forward, server, id);
        let next = (server + 1) % self.server_count(forward);
        let fallback = self.forwards.get(forward).is_some_and(|f| f.fallback);
        if next != first {
            self.try_server(stack, key, forward, next, first, now);
        } else if fallback {
            self.counters.fallbacks += 1;
            if let Some(waiting) = self.waiting.get_mut(&key) {
                waiting.fell_back = true;
            }
            self.ask_upstream(stack, key, now);
        } else {
            self.finish(stack, key, last);
        }
    }

    /// A datagram from a zone's server, which came through the `overlay` or
    /// to our own sockets.
    fn zone_reply(
        &mut self,
        stack: &mut Stack,
        overlay: bool,
        from: SocketAddr,
        msg: &[u8],
        now: Instant,
    ) {
        let Some(&[high, low]) = msg.first_chunk::<2>() else {
            return;
        };
        let id = u16::from_be_bytes([high, low]);
        let from = SocketAddr::new(from.ip().to_canonical(), from.port());
        let Some(&key) = self.zone_ids.get(&zone_id(overlay, from, id)) else {
            return;
        };
        let Some(waiting) = self.waiting.get_mut(&key) else {
            return;
        };
        // forged, or broken: the server still has its time
        let Some(reply) = waiting.query.reply(msg, id) else {
            return;
        };
        let question = msg.get(query::HEADER_LEN..waiting.query.question_end());
        if let Some(spelled) = &waiting.spelled {
            if question != Some(spelled) {
                self.case.entry(from).or_default().strike(now);
                self.ask_over_tcp(key, now);
                return;
            }
            // it keeps the case
            self.case.remove(&from);
        }
        self.server_reply(stack, key, reply, now);
    }

    /// What came back from zones' servers in the overlay.
    fn overlay_events(&mut self, stack: &mut Stack, events: Vec<overlay::Event>, now: Instant) {
        for event in events {
            match event {
                overlay::Event::Udp { from, msg } => self.zone_reply(stack, true, from, &msg, now),
                overlay::Event::Tcp(done) => self.tcp_reply(stack, done, now),
            }
        }
    }

    /// A zone's server's reply over TCP (`None`: it failed), if the query
    /// still waits for it.
    fn tcp_reply(&mut self, stack: &mut Stack, done: tcp::Done, now: Instant) {
        let Some(waiting) = self.waiting.get(&done.key) else {
            return;
        };
        let Stage::Zone {
            forward,
            server,
            id,
            tcp: true,
            ..
        } = waiting.stage
        else {
            return;
        };
        // or a late reply to an earlier attempt
        if (self.server_address(forward, server), id) != (done.server, done.id) {
            return;
        }
        // a broken reply ends the connection, like a failure
        match done
            .reply
            .and_then(|msg| waiting.query.reply(&msg, done.id))
        {
            Some(reply) => self.server_reply(stack, done.key, reply, now),
            None => {
                self.silent(stack, done.key, now);
            }
        }
    }

    /// A zone's server's reply to the waiting query `key`: the answer, or
    /// on to the next.
    fn server_reply(&mut self, stack: &mut Stack, key: u64, reply: query::Reply, now: Instant) {
        match reply.fallback {
            None => self.finish(stack, key, Some(reply.msg)),
            Some(_) => {
                if let Some(waiting) = self.waiting.get_mut(&key) {
                    if matches!(waiting.stage, Stage::Zone { forward, .. }
                        if forward < self.forwards.len())
                    {
                        self.counters.passed_on += 1;
                    }
                    waiting.last = Some(reply.msg);
                }
                self.next(stack, key, now);
            }
        }
    }

    /// An answer from upstream, for its waiting query (if it still waits
    /// for upstream).
    fn answer(&mut self, stack: &mut Stack, (key, reply): Answer) {
        if self
            .waiting
            .get(&key)
            .is_some_and(|w| w.stage == Stage::Upstream)
        {
            self.finish(stack, key, reply);
        }
    }

    /// The end of a waiting query: `reply` (`None`: SERVFAIL) goes to the
    /// client with its ID; over UDP, cut down to an empty truncated one if
    /// it doesn't fit (the client asks again over TCP).
    fn finish(&mut self, stack: &mut Stack, key: u64, reply: Option<Vec<u8>>) {
        let Some(Waiting {
            query,
            from,
            stage,
            fell_back,
            ..
        }) = self.waiting.remove(&key)
        else {
            return;
        };
        if let Stage::Zone {
            forward,
            server,
            id,
            ..
        } = stage
        {
            self.forget(key, forward, server, id);
        }
        let reply = match reply {
            Some(mut reply) if reply.len() >= query::HEADER_LEN => {
                match stage {
                    Stage::Zone { forward, .. } if forward < self.forwards.len() => {
                        self.counters.zone_answers += 1;
                    }
                    _ => self.counters.upstream_answers += 1,
                }
                reply[..2].copy_from_slice(&query.id());
                if fell_back {
                    query::cap_ttls(&mut reply, FALLBACK_TTL);
                }
                match from {
                    From::Udp(_) if reply.len() > query.udp_size() => query.truncated(&reply),
                    _ => reply,
                }
            }
            _ => {
                self.counters.servfail += 1;
                query.error(RCODE_SERVFAIL)
            }
        };
        stack.reply(&reply, from);
    }

    /// Fail the queries that waited too long (SERVFAIL), and pass those
    /// whose zone's server stayed silent on.
    fn expire(&mut self, stack: &mut Stack, now: Instant) {
        let mut silent = Vec::new();
        let mut expired = Vec::new();
        for (&key, waiting) in &self.waiting {
            if now.duration_since(waiting.since) >= WAIT {
                expired.push(key);
            } else if let Stage::Zone { until, .. } = waiting.stage
                && now >= until
            {
                silent.push(key);
            }
        }
        for key in expired {
            self.finish(stack, key, None);
        }
        for key in silent {
            self.silent(stack, key, now);
        }
    }

    /// How soon `expire` has something to do.
    fn next_deadline(&self, now: Instant) -> Option<Duration> {
        self.waiting
            .values()
            .map(|w| match w.stage {
                Stage::Zone { until, .. } => until.min(w.since + WAIT),
                Stage::Upstream => w.since + WAIT,
            })
            .min()
            .map(|deadline| deadline.saturating_duration_since(now))
    }
}

/// A server's address as its datagrams' sender: without the interface of a
/// link-local one.
fn sender(server: SocketAddr) -> SocketAddr {
    SocketAddr::new(server.ip(), server.port())
}

fn zone_id(overlay: bool, server: SocketAddr, id: u16) -> ZoneId {
    ZoneId {
        overlay,
        server: sender(server),
        id,
    }
}

/// Choose the case of the letters in `question` (as in a message) at
/// random, like `dns::randomize_case`: an attacker who forges a reply must
/// guess them besides the ID, since all queries come from the same port.
/// The lengths in it are smaller than any letter, and the type and class
/// stay as they are.
fn spell(question: &mut [u8], random: &SystemRandom) {
    let len = question.len().saturating_sub(4);
    let mut bits = [0; dns::MAX_NAME_LEN + 2];
    let (name, bits) = match (question.get_mut(..len), bits.get_mut(..len)) {
        (Some(name), Some(bits)) => (name, bits),
        _ => return,
    };
    if random.fill(bits).is_err() {
        return;
    }
    for (b, bit) in name.iter_mut().zip(bits) {
        if b.is_ascii_alphabetic() {
            *b ^= *bit & 0x20;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use query::tests::query;
    use stack::tests::packet;

    /// A stack with a resolver, and the upstream's other side.
    fn resolver() -> (Stack, Resolver, Upstream) {
        with_forwards(&[])
    }

    fn with_forwards(forwards: &[Forward]) -> (Stack, Resolver, Upstream) {
        let (asking, upstream) = super::upstream();
        let resolver = Resolver::new(asking, forwards, Vec::new());
        (Stack::new(&[IPV6.into()], 1280, 1), resolver, upstream)
    }

    /// Run `packets` through the stack and the resolver, with `answers`
    /// from upstream; the DNS messages that come out.
    fn exchange(
        stack: &mut Stack,
        resolver: &mut Resolver,
        packets: Vec<Vec<u8>>,
        answers: Vec<Answer>,
    ) -> Vec<Vec<u8>> {
        for p in packets {
            stack.input(p);
        }
        let now = smoltcp::time::Instant::now();
        for query in stack.poll(now) {
            resolver.ask(stack, query, Instant::now());
        }
        for answer in answers {
            resolver.answer(stack, answer);
        }
        stack.poll(now);
        // IPv6 and UDP headers
        stack.output().iter().map(|p| p[48..].to_vec()).collect()
    }

    #[test]
    fn forwards_queries() {
        let (mut stack, mut r, upstream) = resolver();
        let q = query(0x1234, "example.com", Some(1232));
        let out = exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
        assert!(out.is_empty());
        let ask = upstream.queries.try_recv().unwrap();
        assert_eq!(ask.msg, q);
        // the answer gets the client's ID (Android's might have another)
        let mut reply = q.clone();
        reply[..2].copy_from_slice(&[9, 9]);
        reply[2] |= 0x80;
        let out = exchange(
            &mut stack,
            &mut r,
            vec![],
            vec![(ask.id, Some(reply.clone()))],
        );
        reply[..2].copy_from_slice(&[0x12, 0x34]);
        assert_eq!(out, vec![reply.clone()]);
        // only once
        assert!(exchange(&mut stack, &mut r, vec![], vec![(ask.id, Some(reply))]).is_empty());
    }

    #[test]
    fn fails_and_truncates() {
        let (mut stack, mut r, upstream) = resolver();
        let small = query(1, "example.com", None);
        let big = query(2, "example.com", Some(4096));
        let broken = query(3, "", None)[..5].to_vec();
        let packets = [&small, &big, &broken]
            .iter()
            .map(|q| packet(17, 4000, 53, q))
            .collect();
        let out = exchange(&mut stack, &mut r, packets, vec![]);
        // too short to be a query: dropped
        assert!(out.is_empty());
        let (a, b) = (upstream.next().unwrap(), upstream.next().unwrap());
        let mut long = big.clone();
        long[2] |= 0x80;
        long.resize(1300, 0);
        let out = exchange(
            &mut stack,
            &mut r,
            vec![],
            vec![(a.id, None), (b.id, Some(long))],
        );
        let small_q = Query::parse(&small).unwrap();
        let big_q = Query::parse(&big).unwrap();
        assert_eq!(out[0], small_q.error(RCODE_SERVFAIL));
        // more than the client's 1232 bytes: truncated, empty
        assert_eq!(out[1][2] & 0x02, 0x02);
        assert_eq!(out[1].len(), big.len());
        assert_eq!(out[1][..2], big_q.id());
    }

    #[test]
    fn keeps_limits() {
        let (mut stack, mut r, upstream) = resolver();
        let packets = (0..=MAX_WAITING as u16)
            .map(|id| packet(17, 4000, 53, &query(id, "example.com", None)))
            .collect::<Vec<_>>();
        // the stack takes a few at a time
        let mut out = Vec::new();
        for chunk in packets.chunks(32) {
            out.extend(exchange(&mut stack, &mut r, chunk.to_vec(), vec![]));
        }
        assert_eq!(r.waiting.len(), MAX_WAITING);
        // the last one: SERVFAIL
        assert_eq!(out.len(), 1);
        assert_eq!(out[0][3] & 0xf, RCODE_SERVFAIL as u8);
        // queries waiting too long fail
        r.expire(&mut stack, Instant::now() + WAIT);
        assert!(r.waiting.is_empty());
        stack.poll(smoltcp::time::Instant::now());
        let failed = stack.output();
        assert_eq!(failed.len(), MAX_WAITING);
        assert!(
            failed
                .iter()
                .all(|p| p[48 + 3] & 0xf == RCODE_SERVFAIL as u8)
        );
        let first = upstream.next().unwrap();
        assert!(exchange(&mut stack, &mut r, vec![], vec![(first.id, None)]).is_empty());
    }

    fn prefixes(list: &[&str]) -> Vec<Prefix> {
        list.iter().map(|p| p.parse().unwrap()).collect()
    }

    #[test]
    fn follows_our_families() {
        let v6 = prefixes(&["fd42::2/64"]);
        assert_eq!(addresses(&v6, &[]), Ok(vec![IpAddr::V6(IPV6)]));
        let v4 = prefixes(&["10.42.0.2/24"]);
        assert_eq!(addresses(&v4, &[]), Ok(vec![IpAddr::V4(IPV4)]));
        let both = prefixes(&["10.42.0.2/24", "fd42::2/64"]);
        assert_eq!(
            addresses(&both, &[]),
            Ok(vec![IpAddr::V6(IPV6), IpAddr::V4(IPV4)])
        );
    }

    #[test]
    fn not_inside_the_overlay() {
        let ours = prefixes(&["fd42::2/64", "100.64.0.2/10"]);
        let error = addresses(&ours, &[]).unwrap_err();
        assert!(error.contains("100.64.0.0/10"), "{error}");
        let ours = prefixes(&["fd42::2/64"]);
        assert!(addresses(&ours, &prefixes(&["fd98::/16"])).is_err());
        // a full tunnel, or a route of the other family, doesn't matter
        assert!(addresses(&ours, &prefixes(&["::/0", "100.64.0.0/10"])).is_ok());
    }

    const ZONE_SERVER: &str = "192.0.2.53:53";
    const OTHER_SERVER: &str = "192.0.2.54:53";

    fn forward(zones: &[&str], servers: &[&str], fallback: bool) -> Forward {
        Forward {
            zones: zones.iter().map(|z| z.to_string()).collect(),
            servers: servers.iter().map(|s| s.parse().unwrap()).collect(),
            fallback,
        }
    }

    /// A zone's server's reply to `up` (as it was sent) with `rcode`, and
    /// NS records in the authority section if `referral`.
    fn zone_answer(up: &[u8], rcode: u8, referral: bool) -> Vec<u8> {
        let mut msg = up.to_vec();
        msg[2] |= 0x80;
        msg[3] = 0x80 | rcode;
        if referral {
            msg[9] = 1;
            msg.extend_from_slice(&[0, 0, 2, 0, 1, 0, 0, 0, 60, 0, 1, 0]);
        }
        msg
    }

    /// What the resolver sends the zones' servers: (server, message).
    fn sent(r: &mut Resolver) -> Vec<(SocketAddr, Vec<u8>)> {
        std::mem::take(&mut r.zone_out)
            .into_iter()
            .map(|out| {
                assert!(!out.tcp);
                (out.server, out.msg)
            })
            .collect()
    }

    /// The DNS messages the stack sends the applications.
    fn replies(stack: &mut Stack) -> Vec<Vec<u8>> {
        stack.poll(smoltcp::time::Instant::now());
        stack.output().iter().map(|p| p[48..].to_vec()).collect()
    }

    #[test]
    fn zones_go_to_their_servers() {
        let forwards = [forward(&["internal"], &["192.0.2.53"], true)];
        let (mut stack, mut r, upstream) = with_forwards(&forwards);
        let q = query(0x1234, "Host.Internal", None);
        assert!(exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]).is_empty());
        let out = sent(&mut r);
        assert_eq!(out.len(), 1);
        let (server, up) = &out[0];
        assert_eq!(*server, ZONE_SERVER.parse().unwrap());
        assert!(up[2..].eq_ignore_ascii_case(&q[2..]));
        assert!(upstream.queries.try_recv().is_err());
        // another source, or a broken reply: ignored
        let now = Instant::now();
        let answer = zone_answer(up, 0, false);
        r.zone_reply(
            &mut stack,
            false,
            OTHER_SERVER.parse().unwrap(),
            &answer,
            now,
        );
        r.zone_reply(&mut stack, false, *server, &answer[..20], now);
        assert!(replies(&mut stack).is_empty());
        r.zone_reply(&mut stack, false, *server, &answer, now);
        // the client's ID and spelling
        assert_eq!(replies(&mut stack), vec![zone_answer(&q, 0, false)]);
        assert!(r.waiting.is_empty() && r.zone_ids.is_empty());
        // names outside the zones go upstream
        let q = query(7, "example.com", None);
        exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
        assert!(sent(&mut r).is_empty());
        assert_eq!(upstream.queries.try_recv().unwrap().msg, q);
    }

    /// Replies must have the question as we spelled it: others are asked
    /// again over TCP, and a server that never keeps the case gets the
    /// question as the client spelled it.
    #[test]
    fn replies_keep_the_case() {
        let forwards = [forward(&["internal"], &["192.0.2.53"], false)];
        let (mut stack, mut r, _upstream) = with_forwards(&forwards);
        let q = query(1, "a-long-enough-host-name.internal", None);
        let now = Instant::now();
        for _ in 0..3 {
            exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
            let (server, up) = sent(&mut r).remove(0);
            // spelled at random (the same by chance once in 2^28)
            assert_ne!(up[2..], q[2..]);
            assert!(up[2..].eq_ignore_ascii_case(&q[2..]));
            let mut lower = q.clone();
            lower[..2].copy_from_slice(&up[..2]);
            let answer = zone_answer(&lower, 0, false);
            r.zone_reply(&mut stack, false, server, &answer, now);
            assert!(replies(&mut stack).is_empty() && r.zone_ids.is_empty());
            let out = r.zone_out.remove(0);
            assert!(out.tcp && out.server == server && r.zone_out.is_empty());
            // the client gets what comes over TCP
            let done = tcp::Done {
                key: out.key,
                id: out.id,
                server,
                reply: Some(zone_answer(&out.msg, 0, false)),
            };
            r.tcp_reply(&mut stack, done, now);
            assert_eq!(replies(&mut stack), vec![zone_answer(&q, 0, false)]);
        }
        exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
        let (server, up) = sent(&mut r).remove(0);
        assert_eq!(up[2..], q[2..]);
        r.zone_reply(&mut stack, false, server, &zone_answer(&up, 0, false), now);
        assert_eq!(replies(&mut stack), vec![zone_answer(&q, 0, false)]);
        assert!(r.waiting.is_empty());
    }

    /// A server in the overlay only answers through it, and others only
    /// outside.
    #[test]
    fn replies_come_the_way_the_query_went() {
        for overlay in [true, false] {
            let forwards = [forward(&["internal"], &["192.0.2.53"], false)];
            let (mut stack, mut r, _upstream) = with_forwards(&forwards);
            if overlay {
                r.overlay_servers = vec!["192.0.2.53".parse().unwrap()];
            }
            let q = query(1, "host.internal", None);
            exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
            let (server, up) = sent(&mut r).remove(0);
            let answer = zone_answer(&up, 0, false);
            let now = Instant::now();
            r.zone_reply(&mut stack, !overlay, server, &answer, now);
            assert!(replies(&mut stack).is_empty());
            r.zone_reply(&mut stack, overlay, server, &answer, now);
            assert_eq!(replies(&mut stack), vec![zone_answer(&q, 0, false)]);
            assert!(r.zone_ids.is_empty());
        }
    }

    #[test]
    fn falls_back() {
        let forwards = [forward(
            &["example.com"],
            &["192.0.2.53", "192.0.2.54"],
            true,
        )];
        let (mut stack, mut r, upstream) = with_forwards(&forwards);
        let q = query(1, "www.example.com", None);
        exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
        let now = Instant::now();
        // the first sends us to the public servers, the second is silent
        let (server, up) = sent(&mut r).remove(0);
        r.zone_reply(&mut stack, false, server, &zone_answer(&up, 0, true), now);
        let (second, _) = sent(&mut r).remove(0);
        assert_eq!(second, OTHER_SERVER.parse().unwrap());
        assert_eq!(r.next_deadline(now), Some(ZONE_TRY));
        r.expire(&mut stack, now + ZONE_TRY);
        assert!(sent(&mut r).is_empty());
        // then the underlying network's resolvers
        let ask = upstream.queries.try_recv().unwrap();
        assert_eq!(ask.msg, q);
        let answer = zone_answer(&q, 0, false);
        r.answer(&mut stack, (ask.id, Some(answer.clone())));
        assert_eq!(replies(&mut stack), vec![answer]);
    }

    #[test]
    fn stays_with_the_server_that_replies() {
        let forwards = [forward(&["corp"], &["192.0.2.53", "192.0.2.54"], true)];
        let (mut stack, mut r, upstream) = with_forwards(&forwards);
        let first: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let second: SocketAddr = OTHER_SERVER.parse().unwrap();
        let ask = |stack: &mut Stack, r: &mut Resolver, port| {
            let q = query(port, "x.corp", None);
            exchange(stack, r, vec![packet(17, port, 53, &q)], vec![]);
        };
        // refused: the server is there, and stays the first
        ask(&mut stack, &mut r, 4000);
        let now = Instant::now();
        let (server, up) = sent(&mut r).remove(0);
        assert_eq!(server, first);
        r.zone_reply(&mut stack, false, server, &zone_answer(&up, 5, false), now);
        let (server, up) = sent(&mut r).remove(0);
        assert_eq!(server, second);
        r.zone_reply(&mut stack, false, server, &zone_answer(&up, 0, false), now);
        // silent, for two queries at once: both go on to the second
        ask(&mut stack, &mut r, 4001);
        ask(&mut stack, &mut r, 4002);
        let asked = sent(&mut r);
        assert!(asked.len() == 2 && asked.iter().all(|(s, _)| *s == first));
        r.expire(&mut stack, Instant::now() + ZONE_TRY);
        for (server, up) in sent(&mut r) {
            assert_eq!(server, second);
            r.zone_reply(&mut stack, false, server, &zone_answer(&up, 0, false), now);
        }
        assert!(r.waiting.is_empty());
        // later ones start there, and still ask the first one after it
        ask(&mut stack, &mut r, 4003);
        let (server, up) = sent(&mut r).remove(0);
        assert_eq!(server, second);
        r.zone_reply(&mut stack, false, server, &zone_answer(&up, 5, false), now);
        assert_eq!(sent(&mut r).remove(0).0, first);
        assert!(upstream.queries.try_recv().is_err());
        r.expire(&mut stack, Instant::now() + ZONE_TRY);
        // each once, then the fallback
        assert!(sent(&mut r).is_empty());
        assert!(upstream.queries.try_recv().is_ok());
        // the first's silence, asked second, changes nothing
        ask(&mut stack, &mut r, 4004);
        assert_eq!(sent(&mut r).remove(0).0, second);
        // new zones start over
        let forwards = vec![forward(&["corp"], &["192.0.2.53", "192.0.2.54"], false)];
        let zones = Zones {
            forwards,
            ..Zones::default()
        };
        r.update(&mut stack, zones, now);
        assert_eq!(sent(&mut r).remove(0).0, first);
    }

    #[test]
    fn tcp_queries_go_over_tcp() {
        let forwards = [forward(&["corp"], &["192.0.2.53", "192.0.2.54"], true)];
        let (mut stack, mut r, upstream) = with_forwards(&forwards);
        let q = query(0x1234, "x.corp", None);
        let now = Instant::now();
        let incoming = |msg: &[u8]| Incoming {
            msg: msg.to_vec(),
            from: From::Tcp(1),
        };
        r.ask(&mut stack, incoming(&q), now);
        let first = r.zone_out.remove(0);
        assert!(first.tcp && r.zone_ids.is_empty());
        assert_eq!(first.until, now + tcp::TRY);
        // the first fails: the second at once
        let failed = tcp::Done {
            key: first.key,
            id: first.id,
            server: first.server,
            reply: None,
        };
        r.tcp_reply(&mut stack, failed, now);
        let second = r.zone_out.remove(0);
        assert_eq!(second.server, OTHER_SERVER.parse().unwrap());
        // a late reply from the first doesn't count
        let late = tcp::Done {
            key: first.key,
            id: second.id,
            server: first.server,
            reply: Some(zone_answer(&second.msg, 0, false)),
        };
        r.tcp_reply(&mut stack, late, now);
        assert_eq!(r.waiting.len(), 1);
        // the second's answer is the answer (large, and not truncated)
        let mut answer = zone_answer(&second.msg, 0, false);
        answer.extend([0; 1000]);
        let done = tcp::Done {
            key: second.key,
            id: second.id,
            server: second.server,
            reply: Some(answer),
        };
        r.tcp_reply(&mut stack, done, now);
        assert!(r.waiting.is_empty());
        assert!(upstream.queries.try_recv().is_err());
        // silence over TCP: the next after tcp::TRY (it starts at the second,
        // since the first failed)
        r.ask(&mut stack, incoming(&q), now);
        r.zone_out.clear();
        r.expire(&mut stack, now + ZONE_TRY);
        assert!(r.zone_out.is_empty());
        r.expire(&mut stack, now + tcp::TRY);
        assert_eq!(
            r.zone_out.remove(0).server,
            "192.0.2.53:53".parse().unwrap()
        );
    }

    #[test]
    fn zone_sockets_stop_after_replies() {
        let sockets = ZoneSockets::new();
        let ours = sockets.v4.as_ref().unwrap().local_addr().unwrap();
        let stop = Arc::new(crate::util::stop::Stop::new().unwrap());
        let (tx, rx) = bounded(4);
        // not scoped: a thread that doesn't stop fails the test, rather than
        // keeping it from ending
        let (all, stopping) = (sockets.all(), stop.clone());
        let receiving = std::thread::spawn(move || crate::node::dns::receive(&all, &tx, &stopping));
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .send_to(b"reply", ("127.0.0.1", ours.port()))
            .unwrap();
        let reply = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(reply.msg, b"reply");
        // the thread waits for more, or the stop
        stop.stop();
        let until = Instant::now() + Duration::from_secs(5);
        while !receiving.is_finished() {
            assert!(Instant::now() < until, "still receiving");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn servers_in_the_overlay() {
        let ours = prefixes(&["fd42::2/64", "10.42.0.2/24"]);
        let forwards = [
            forward(&["a"], &["fd42::53", "192.0.2.53", "10.0.0.53"], true),
            forward(&["b"], &["fd42::53", "2001:db8::53"], true),
        ];
        // our networks, and the routes
        let routes = prefixes(&["10.0.0.0/8"]);
        let servers = overlay_servers(&forwards, &ours, &routes).unwrap();
        let expected: Vec<IpAddr> = vec!["fd42::53".parse().unwrap(), "10.0.0.53".parse().unwrap()];
        assert_eq!(servers, expected);
        assert_eq!(
            overlay_sources(&ours),
            vec![
                "fd42::2".parse::<IpAddr>().unwrap(),
                "10.42.0.2".parse().unwrap()
            ]
        );
        // a full tunnel takes them all
        let all = overlay_servers(&forwards, &ours, &prefixes(&["::/0", "0.0.0.0/0"])).unwrap();
        assert_eq!(all.len(), 4);
        // without an IPv4 address of ours, an IPv4 server in a route
        let v6 = prefixes(&["fd42::2/64"]);
        let error = overlay_servers(&forwards, &v6, &routes).unwrap_err();
        assert!(error.contains("10.0.0.53"), "{error}");
        // or our own address
        let own = [forward(&["c"], &["fd42::2"], true)];
        assert!(overlay_servers(&own, &ours, &[]).is_err());
    }

    #[test]
    fn overlay_servers_are_marked() {
        let forwards = [forward(&["corp"], &["192.0.2.53", "fd42::53"], true)];
        let (asking, _upstream) = super::upstream();
        let mut r = Resolver::new(asking, &forwards, vec!["fd42::53".parse().unwrap()]);
        let mut stack = Stack::new(&[IPV6.into()], 1280, 1);
        let q = query(1, "x.corp", None);
        exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
        let now = Instant::now();
        let first = r.zone_out.remove(0);
        assert!(!first.overlay);
        r.expire(&mut stack, now + ZONE_TRY);
        let second = r.zone_out.remove(0);
        assert!(second.overlay && !second.tcp);
        assert_eq!(second.server, "[fd42::53]:53".parse().unwrap());
    }

    #[test]
    fn asks_the_usual_servers_itself() {
        let forwards = [forward(&["corp"], &["192.0.2.53"], true)];
        let (mut stack, mut r, upstream) = with_forwards(&forwards);
        let scoped = std::net::SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, 7);
        r.usual = Some(vec!["192.0.2.1:53".parse().unwrap(), scoped.into()]);
        let now = Instant::now();
        let ask = |stack: &mut Stack, r: &mut Resolver, port, name| {
            let q = query(port, name, None);
            exchange(stack, r, vec![packet(17, port, 53, &q)], vec![]);
        };
        // refused by the zone's server: on to the first usual one, whose
        // "no such name" is the answer
        ask(&mut stack, &mut r, 4000, "x.corp");
        let (server, up) = sent(&mut r).remove(0);
        r.zone_reply(&mut stack, false, server, &zone_answer(&up, 5, false), now);
        let (usual, up) = sent(&mut r).remove(0);
        assert_eq!(usual, "192.0.2.1:53".parse().unwrap());
        r.zone_reply(&mut stack, false, usual, &zone_answer(&up, 3, false), now);
        assert!(r.waiting.is_empty() && r.zone_ids.is_empty());
        assert_eq!((r.counters.fallbacks, r.counters.passed_on), (1, 1));
        assert_eq!(
            (r.counters.upstream_answers, r.counters.zone_answers),
            (1, 0)
        );
        // silent: the next one, which has an interface that its datagrams'
        // sender doesn't show
        ask(&mut stack, &mut r, 4001, "example.com");
        assert_eq!(sent(&mut r).remove(0).0, usual);
        r.expire(&mut stack, now + USUAL_TRY + Duration::from_secs(1));
        let (second, up) = sent(&mut r).remove(0);
        assert_eq!(second, scoped.into());
        r.zone_reply(
            &mut stack,
            false,
            sender(second),
            &zone_answer(&up, 0, false),
            now,
        );
        assert!(r.waiting.is_empty());
        assert_eq!(r.counters.silent, 0);
        // another network, with fewer servers: the waiting query asks there
        ask(&mut stack, &mut r, 4002, "example.com");
        assert_eq!(sent(&mut r).remove(0).0, scoped.into());
        let new: SocketAddr = "198.51.100.1:53".parse().unwrap();
        r.new_usual(&mut stack, vec![new], now);
        assert_eq!(sent(&mut r).remove(0).0, new);
        // and none
        r.new_usual(&mut stack, vec![], now);
        assert!(r.waiting.is_empty());
        assert_eq!(r.counters.servfail, 1);
        // the app isn't asked
        assert!(upstream.queries.try_recv().is_err());
        // no zone's server is one of these
        assert_eq!(r.status().zones.len(), 1);
    }

    #[test]
    fn usual_servers_never_ask_us() {
        let servers = [
            "192.0.2.1:53",
            "100.100.100.53:53",
            "[fd98:fb49:5e44::53]:53",
            "127.0.0.53:53",
        ]
        .map(|s| s.parse().unwrap());
        assert_eq!(usual_servers(&servers), [servers[0]]);
    }

    #[test]
    fn new_zones_route_waiting_queries_again() {
        let forwards = [forward(&["corp"], &["192.0.2.53"], true)];
        let (mut stack, mut r, upstream) = with_forwards(&forwards);
        let now = Instant::now();
        let q = query(1, "x.corp", None);
        let other = query(2, "example.com", None);
        exchange(
            &mut stack,
            &mut r,
            vec![packet(17, 4000, 53, &q), packet(17, 4001, 53, &other)],
            vec![],
        );
        let (server, up) = sent(&mut r).remove(0);
        // the same zones: nothing happens
        let same = Zones {
            forwards: forwards.to_vec(),
            ..Zones::default()
        };
        r.update(&mut stack, same, now);
        assert!(r.zone_out.is_empty());
        // x.corp moves to a server in the overlay
        let zones = Zones {
            forwards: vec![forward(&["x.corp"], &["fd42::53"], false)],
            overlay_servers: vec!["fd42::53".parse().unwrap()],
        };
        r.update(&mut stack, zones, now);
        let moved = r.zone_out.remove(0);
        assert!(moved.overlay);
        assert_eq!(moved.server, "[fd42::53]:53".parse().unwrap());
        // the old server's late reply doesn't count
        r.zone_reply(&mut stack, false, server, &zone_answer(&up, 0, false), now);
        assert_eq!(r.waiting.len(), 2);
        // the new one's does
        r.zone_reply(
            &mut stack,
            true,
            moved.server,
            &zone_answer(&moved.msg, 0, false),
            now,
        );
        assert_eq!(r.waiting.len(), 1);
        // without zones, it goes upstream; the query already there stays
        exchange(&mut stack, &mut r, vec![packet(17, 4002, 53, &q)], vec![]);
        r.zone_out.clear();
        r.update(&mut stack, Zones::default(), now);
        assert!(r.zone_out.is_empty() && r.zone_ids.is_empty());
        let asked: Vec<Ask> = upstream.queries.try_iter().collect();
        assert_eq!(asked.len(), 2);
        assert_eq!(&asked[0].msg[2..], &other[2..]);
        assert_eq!(&asked[1].msg[2..], &q[2..]);
    }

    #[test]
    fn counters_and_status() {
        let forwards = [forward(&["corp"], &["192.0.2.53"], true)];
        let (mut stack, mut r, upstream) = with_forwards(&forwards);
        let now = Instant::now();
        // REFUSED, then the fallback answers
        let q = query(1, "x.corp", None);
        exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
        let (server, up) = sent(&mut r).remove(0);
        r.zone_reply(&mut stack, false, server, &zone_answer(&up, 5, false), now);
        let ask = upstream.queries.try_recv().unwrap();
        // which the client may only keep for a short time
        let with_soa = |ttl: u32| {
            let mut msg = zone_answer(&ask.msg, 3, false);
            msg[9] = 1;
            msg.extend([0, 0, 6, 0, 1]);
            msg.extend(ttl.to_be_bytes());
            msg.extend([0, 0]);
            msg
        };
        replies(&mut stack);
        r.answer(&mut stack, (ask.id, Some(with_soa(86400))));
        assert_eq!(replies(&mut stack), [with_soa(FALLBACK_TTL)]);
        // silent, and upstream fails too
        exchange(&mut stack, &mut r, vec![packet(17, 4001, 53, &q)], vec![]);
        sent(&mut r);
        r.expire(&mut stack, Instant::now() + ZONE_TRY);
        let ask = upstream.queries.try_recv().unwrap();
        r.answer(&mut stack, (ask.id, None));
        // the zone's server answers
        exchange(&mut stack, &mut r, vec![packet(17, 4002, 53, &q)], vec![]);
        let (server, up) = sent(&mut r).remove(0);
        r.zone_reply(&mut stack, false, server, &zone_answer(&up, 0, false), now);
        let status = r.status();
        assert_eq!(
            status.counters,
            DnsCounters {
                queries: 3,
                zone_answers: 1,
                upstream_answers: 1,
                servfail: 1,
                passed_on: 1,
                silent: 1,
                fallbacks: 2,
            }
        );
        assert_eq!(status.zones[0].zones, ["corp"]);
        assert_eq!(status.zones[0].servers[0].address, "192.0.2.53");
        assert!(!status.zones[0].servers[0].overlay && status.zones[0].fallback);
    }

    #[test]
    fn without_fallback_the_last_reply() {
        let forwards = [forward(&["corp"], &["192.0.2.53", "192.0.2.54"], false)];
        let (mut stack, mut r, upstream) = with_forwards(&forwards);
        let q = query(1, "x.corp", None);
        exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
        let now = Instant::now();
        let (server, up) = sent(&mut r).remove(0);
        let refused = zone_answer(&up, 5, false);
        r.zone_reply(&mut stack, false, server, &refused, now);
        // the second is silent: the first's REFUSED
        sent(&mut r);
        r.expire(&mut stack, now + ZONE_TRY);
        assert_eq!(replies(&mut stack), vec![zone_answer(&q, 5, false)]);
        assert!(upstream.queries.try_recv().is_err());
        // both silent: SERVFAIL
        exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
        let now = Instant::now();
        sent(&mut r);
        r.expire(&mut stack, now + ZONE_TRY);
        sent(&mut r);
        r.expire(&mut stack, now + ZONE_TRY * 2);
        let out = replies(&mut stack);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0][3] & 0xf, RCODE_SERVFAIL as u8);
    }
}
