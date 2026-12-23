//! Resolving host names: a small DNS client of our own, plus `/etc/hosts`.
//!
//! The node can't use the C library's resolver: it reads `/etc/resolv.conf`
//! and `/etc/hosts` on every lookup, and the sandbox can't allow that
//! without allowing all of `/etc` (Landlock rules belong to inodes, and
//! `resolv.conf` is usually replaced by renaming a new file over it), which
//! includes `/etc/shadow`, and the node stays root. So the servers come from
//! the configuration (`dns_servers`) or from `/etc/resolv.conf`, and
//! `/etc/hosts` is read once, both at startup, before the sandbox.
//!
//! Queries go over UDP (with EDNS0, so that replies up to 1232 bytes fit,
//! far more than a name's addresses need) from sockets created before the
//! sandbox, so it needs no new rights. A and AAAA are asked in parallel;
//! each try waits [`TRY_TIMEOUT`], then the next server is asked, as after a
//! server failure or a truncated reply.
//!
//! Replies are parsed strictly ([`parse_response`]): the ID, the question
//! and the sender must match the query, or the reply is ignored. So a
//! forged reply needs the query's ID (16 random bits), and can then only
//! point us at a wrong address, where the handshake fails: what anyone who
//! can tamper with DNS traffic can do anyway.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use crossbeam_channel::{Sender, TrySendError};

use crate::controlplane::hosts::{DnsReply, Lookups, Resolved};
use crate::sys::wait::{Readiness, wait};
use crate::util::stop::Stop;

/// Longest host name (in its text form, without a trailing dot).
pub(super) const MAX_NAME_LEN: usize = 253;
/// The UDP payload size we announce with EDNS0 (the usual safe value).
const UDP_SIZE: u16 = 1232;
/// How long one try waits for an answer.
pub const TRY_TIMEOUT: Duration = Duration::from_secs(2);
/// Compression pointers followed at most in a name (servers write one, at
/// its end): a message full of names that are long chains of them would keep
/// us busy.
const MAX_POINTERS: usize = 16;
/// CNAMEs followed at most.
const MAX_CNAMES: usize = 8;
/// Replies in a row with the question's case changed after which a server
/// gets lowercase names (see `randomize_case`): one forged reply (it needs
/// the query ID) mustn't turn the random case off.
const CASE_STRIKES: u8 = 3;
/// How long a server that changes the case gets lowercase names, before
/// it gets random case again.
const LOWERCASE_FOR: Duration = Duration::from_secs(3600);

const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_AAAA: u16 = 28;
pub(crate) const TYPE_OPT: u16 = 41;
const CLASS_IN: u16 = 1;

pub use crate::weft_enroll::host::is_valid_name;

// --- messages ---------------------------------------------------------------

/// A query for `name` (valid, see `is_valid_name`) of type `qtype`, with
/// recursion desired and an EDNS0 OPT record.
pub fn encode_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut msg = Vec::with_capacity(17 + name.len() + 11);
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    msg.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 1]); // 1 question, 1 additional
    for label in name.split('.') {
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&CLASS_IN.to_be_bytes());
    // OPT: root name, type, UDP size as class, TTL 0, no options
    msg.push(0);
    msg.extend_from_slice(&TYPE_OPT.to_be_bytes());
    msg.extend_from_slice(&UDP_SIZE.to_be_bytes());
    msg.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    msg
}

/// Why a reply has no addresses.
#[derive(Debug, PartialEq, Eq)]
pub enum ReplyError {
    /// Not a valid reply to our query (malformed, another ID or question):
    /// ignored, it may be forged or late.
    Ignored,
    /// The server couldn't answer completely (truncated, or an error such
    /// as SERVFAIL or REFUSED): another server may.
    Failed(String),
    /// The name doesn't exist (NXDOMAIN).
    NoSuchName,
    /// The question came back in other upper and lower case than we sent
    /// it: the server doesn't keep it (see `randomize_case`), or the reply
    /// is forged.
    CaseChanged,
}

/// `name` (lowercase) with each letter's case chosen at random, from
/// `random`: servers answer with the question as asked, so the reply must
/// have the same spelling. Every letter adds a bit an attacker who forges
/// replies must guess, besides the 16-bit query ID (the socket's port is
/// chosen once, before the sandbox: DNS 0x20, as resolvers do it).
pub fn randomize_case(name: &str, random: &dyn SecureRandom) -> String {
    let mut bits = [0u8; MAX_NAME_LEN.div_ceil(8)];
    if random.fill(&mut bits).is_err() {
        return name.to_owned();
    }
    name.bytes()
        .enumerate()
        .map(|(i, b)| {
            if bits[i / 8] & (1 << (i % 8)) != 0 {
                b.to_ascii_uppercase() as char
            } else {
                b as char
            }
        })
        .collect()
}

/// The addresses in a reply to our query `id` for `name` (as sent, see
/// `randomize_case`) and `qtype` (A or AAAA): those of the name, or of the
/// name a chain of CNAMEs in the reply leads to. Empty if the name exists,
/// but has no addresses of this type.
pub fn parse_response(
    msg: &[u8],
    id: u16,
    name: &str,
    qtype: u16,
) -> Result<Vec<IpAddr>, ReplyError> {
    use ReplyError::*;
    let u16_at = |pos: usize| -> Option<u16> {
        Some(u16::from_be_bytes(msg.get(pos..pos + 2)?.try_into().ok()?))
    };
    let header = || -> Option<(u16, u16, u16, u16)> {
        Some((u16_at(0)?, u16_at(2)?, u16_at(4)?, u16_at(6)?))
    };
    let (reply_id, flags, questions, answers) = header().ok_or(Ignored)?;
    let is_reply = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0xf;
    if reply_id != id || !is_reply || opcode != 0 || questions != 1 {
        return Err(Ignored);
    }
    let (qname, mut pos) = read_name_as(msg, 12, false).ok_or(Ignored)?;
    if !qname.eq_ignore_ascii_case(name.as_bytes())
        || u16_at(pos) != Some(qtype)
        || u16_at(pos + 2) != Some(CLASS_IN)
    {
        return Err(Ignored);
    }
    // only a name we sent in mixed case counts as changed
    if qname != name.as_bytes() && name.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(CaseChanged);
    }
    let name = name.to_ascii_lowercase();
    let name = name.as_str();
    pos += 4;
    if flags & 0x0200 != 0 {
        return Err(Failed("truncated reply".into()));
    }
    match flags & 0xf {
        0 => {}
        3 => return Err(NoSuchName),
        rcode => return Err(Failed(format!("server error (rcode {rcode})"))),
    }

    // the answer section: (owner, type, data)
    let mut records = Vec::with_capacity(usize::from(answers).min(32));
    for _ in 0..answers {
        let (owner, next) = read_name(msg, pos).ok_or(Ignored)?;
        let rtype = u16_at(next).ok_or(Ignored)?;
        let class = u16_at(next + 2).ok_or(Ignored)?;
        let len = usize::from(u16_at(next + 8).ok_or(Ignored)?);
        let start = next + 10;
        let data = msg.get(start..start + len).ok_or(Ignored)?;
        if class == CLASS_IN {
            records.push((owner, rtype, start, data));
        }
        pos = start + len;
    }

    // follow CNAMEs from the name we asked for
    let mut target = name.as_bytes().to_vec();
    for _ in 0..=MAX_CNAMES {
        let cname = records
            .iter()
            .find(|(owner, rtype, _, _)| *rtype == TYPE_CNAME && *owner == target);
        let Some((_, _, start, _)) = cname else {
            break;
        };
        target = read_name(msg, *start).ok_or(Ignored)?.0;
    }
    let mut addrs = Vec::new();
    for (owner, rtype, _, data) in &records {
        if *owner != target || *rtype != qtype {
            continue;
        }
        let addr = match (qtype, data.len()) {
            (TYPE_A, 4) => IpAddr::from(<[u8; 4]>::try_from(*data).unwrap()),
            (TYPE_AAAA, 16) => IpAddr::from(<[u8; 16]>::try_from(*data).unwrap()),
            _ => return Err(Ignored),
        };
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }
    Ok(addrs)
}

/// The name at `pos`, in lowercase text form without a trailing dot, and
/// the position after it. Compression pointers may only point backwards
/// (so there are no loops), a name takes `MAX_POINTERS` of them at most, and
/// labels may only contain printable ASCII other than dots.
fn read_name(msg: &[u8], pos: usize) -> Option<(Vec<u8>, usize)> {
    read_name_as(msg, pos, true)
}

/// `read_name`, keeping the case if `lower` is false.
pub(crate) fn read_name_as(msg: &[u8], pos: usize, lower: bool) -> Option<(Vec<u8>, usize)> {
    let mut name = Vec::new();
    let mut at = pos;
    let mut end = None;
    let mut pointers = 0;
    loop {
        let len = *msg.get(at)?;
        match len >> 6 {
            0 if len == 0 => {
                return Some((name, end.unwrap_or(at + 1)));
            }
            0 => {
                let label = msg.get(at + 1..at + 1 + usize::from(len))?;
                if label
                    .iter()
                    .any(|&b| !(0x21..=0x7e).contains(&b) || b == b'.')
                {
                    return None;
                }
                if !name.is_empty() {
                    name.push(b'.');
                }
                if lower {
                    name.extend(label.iter().map(u8::to_ascii_lowercase));
                } else {
                    name.extend_from_slice(label);
                }
                if name.len() > MAX_NAME_LEN {
                    return None;
                }
                at += 1 + usize::from(len);
            }
            3 => {
                let target = usize::from(u16::from_be_bytes([len, *msg.get(at + 1)?]) & 0x3fff);
                pointers += 1;
                if target >= at || pointers > MAX_POINTERS {
                    return None;
                }
                end.get_or_insert(at + 2);
                at = target;
            }
            _ => return None,
        }
    }
}

// --- system files -------------------------------------------------------------

/// The `nameserver` lines of a `resolv.conf`, at port 53. Link-local IPv6
/// addresses need their interface (`fe80::1%eth0`), which `scope` turns
/// into its index.
pub fn parse_resolv_conf(text: &str, scope: impl Fn(&str) -> Option<u32>) -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("nameserver") {
            continue;
        }
        let Some(addr) = words.next() else {
            continue;
        };
        let server = match addr.split_once('%') {
            Some((ip, interface)) => match (ip.parse::<Ipv6Addr>(), scope(interface)) {
                (Ok(ip), Some(index)) => SocketAddrV6::new(ip, 53, 0, index).into(),
                _ => continue,
            },
            None => match addr.parse::<IpAddr>() {
                Ok(ip) => SocketAddr::new(ip, 53),
                Err(_) => continue,
            },
        };
        if !servers.contains(&server) {
            servers.push(server);
        }
    }
    servers
}

/// The names of a hosts file (lowercase), with their addresses in the
/// order they appear. Entries with a scope (`fe80::1%eth0`) are skipped.
pub fn parse_hosts(text: &str) -> HashMap<String, Vec<IpAddr>> {
    let mut hosts: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut words = line.split_whitespace();
        let Some(Ok(ip)) = words.next().map(str::parse::<IpAddr>) else {
            continue;
        };
        for name in words {
            let addrs = hosts.entry(name.to_ascii_lowercase()).or_default();
            if !addrs.contains(&ip) {
                addrs.push(ip);
            }
        }
    }
    hosts
}

// --- the client ---------------------------------------------------------------

/// One query of a lookup (AAAA or A).
struct Query {
    qtype: u16,
    id: u16,
    /// Index of the server asked.
    server: usize,
    tries: usize,
    deadline: Instant,
    /// Why the last try failed, for the error if none succeeds.
    last_error: Option<String>,
    /// The name as the last try spelled it (see `randomize_case`).
    sent: String,
    result: Option<Result<Vec<IpAddr>, ReplyError>>,
}

struct Lookup {
    name: String,
    port: u16,
    queries: [Query; 2],
}

/// Whether a server changes the question's case (see `CASE_STRIKES`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ServerCase {
    /// Replies in a row that changed it.
    strikes: u8,
    /// Until when it gets lowercase names.
    lowercase_until: Option<Instant>,
}

impl ServerCase {
    pub(super) fn lowercase(&self, now: Instant) -> bool {
        self.lowercase_until.is_some_and(|until| now < until)
    }

    /// A reply changed the case: whether the server gets lowercase names
    /// from now on.
    pub(super) fn strike(&mut self, now: Instant) -> bool {
        if self.lowercase(now) {
            return false;
        }
        self.strikes += 1;
        if self.strikes < CASE_STRIKES {
            return false;
        }
        self.strikes = 0;
        self.lowercase_until = Some(now + LOWERCASE_FOR);
        true
    }
}

/// The DNS client, run by the control thread (`Lookups`). It owns all its
/// state; only the datagrams arriving on its sockets come from another
/// thread (`receive`).
pub struct Client {
    hosts: HashMap<String, Vec<IpAddr>>,
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
    /// Whom to ask (at least one): replaceable, see `set_servers`.
    servers: Vec<SocketAddr>,
    /// For each server: whether it changes the question's case.
    case: Vec<ServerCase>,
    lookups: HashMap<u32, Lookup>,
    /// Query ID → lookup.
    ids: HashMap<u16, u32>,
    /// Finished lookups, until `take_resolved`.
    resolved: Vec<Resolved>,
    random: SystemRandom,
}

impl Client {
    /// A client asking `servers` (at least one), after looking in `hosts`.
    /// Creates its sockets: call before the sandbox.
    pub fn new(
        servers: Vec<SocketAddr>,
        hosts: HashMap<String, Vec<IpAddr>>,
    ) -> io::Result<Client> {
        // a socket for each address family, since the servers may change;
        // only one the servers need now must work
        let socket = |any: IpAddr| -> io::Result<Option<Arc<UdpSocket>>> {
            let needed = servers.iter().any(|s| s.is_ipv4() == any.is_ipv4());
            let socket = UdpSocket::bind(SocketAddr::new(any, 0))
                .and_then(|socket| socket.set_nonblocking(true).map(|()| socket));
            match socket {
                Ok(socket) => {
                    let socket = Arc::new(socket);
                    crate::sys::underlay::follow(&socket);
                    Ok(Some(socket))
                }
                Err(_) if !needed => Ok(None),
                Err(e) => Err(e),
            }
        };
        let v4 = socket(Ipv4Addr::UNSPECIFIED.into())?;
        let v6 = socket(Ipv6Addr::UNSPECIFIED.into())?;
        Ok(Client {
            hosts,
            v4,
            v6,
            case: vec![ServerCase::default(); servers.len()],
            servers,
            lookups: HashMap::new(),
            ids: HashMap::new(),
            resolved: Vec::new(),
            random: SystemRandom::new(),
        })
    }

    /// The sockets replies arrive on, for `receive`.
    pub fn sockets(&self) -> Vec<Arc<UdpSocket>> {
        self.v4.iter().chain(&self.v6).cloned().collect()
    }

    /// A query ID no query in progress has.
    fn new_id(&self) -> u16 {
        loop {
            let mut bytes = [0; 2];
            self.random.fill(&mut bytes).expect("system randomness");
            let id = u16::from_be_bytes(bytes);
            if !self.ids.contains_key(&id) {
                return id;
            }
        }
    }

    /// Send a query's next try (to its current server). A failed send
    /// counts as a try without an answer: the next check moves on.
    fn send_try(&mut self, lookup_id: u32, index: usize, now: Instant) {
        let id = self.new_id();
        self.ids.insert(id, lookup_id);
        let lookup = self.lookups.get_mut(&lookup_id).unwrap();
        let query = &mut lookup.queries[index];
        query.id = id;
        query.tries += 1;
        query.last_error = None;
        query.deadline = now + TRY_TIMEOUT;
        let server = self.servers[query.server];
        let socket = if server.is_ipv4() { &self.v4 } else { &self.v6 };
        query.sent = if self.case[query.server].lowercase(now) {
            lookup.name.clone()
        } else {
            randomize_case(&lookup.name, &self.random)
        };
        let msg = encode_query(id, &query.sent, query.qtype);
        // non-blocking: a full send buffer is a lost query
        let sent = match socket {
            Some(socket) => socket.send_to(&msg, server).map(drop),
            None => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no socket for its address family",
            )),
        };
        if let Err(e) = sent {
            query.last_error = Some(format!("can't send to {server}: {e}"));
            query.deadline = now;
        }
    }

    /// A query's try failed: ask the next server, or give up after every
    /// server was asked twice.
    fn retry(&mut self, lookup_id: u32, index: usize, why: String, now: Instant) {
        let lookup = self.lookups.get_mut(&lookup_id).unwrap();
        let query = &mut lookup.queries[index];
        self.ids.remove(&query.id);
        query.last_error = Some(why);
        if query.tries >= 2 * self.servers.len() {
            let why = query.last_error.take().unwrap();
            query.result = Some(Err(ReplyError::Failed(why)));
            self.finish(lookup_id);
        } else {
            query.server = (query.server + 1) % self.servers.len();
            self.send_try(lookup_id, index, now);
        }
    }

    /// Report the lookup once both queries are done.
    fn finish(&mut self, lookup_id: u32) {
        let lookup = &self.lookups[&lookup_id];
        if lookup.queries.iter().any(|q| q.result.is_none()) {
            return;
        }
        let lookup = self.lookups.remove(&lookup_id).unwrap();
        let mut addrs = Vec::new();
        let mut errors = Vec::new();
        for query in lookup.queries {
            match query.result.unwrap() {
                Ok(found) => addrs.extend(found),
                Err(e) => errors.push(e),
            }
        }
        let result = if !addrs.is_empty() {
            Ok(addrs
                .into_iter()
                .map(|ip| SocketAddr::new(ip, lookup.port))
                .collect())
        } else if errors.len() == 2 && errors.iter().all(|e| *e == ReplyError::NoSuchName) {
            Err("no such host name".into())
        } else {
            match errors.into_iter().find(|e| *e != ReplyError::NoSuchName) {
                Some(ReplyError::Failed(why)) => Err(why),
                _ => Err("no addresses".into()),
            }
        };
        self.resolved.push(Resolved {
            id: lookup_id,
            result,
        });
    }
}

impl Lookups for Client {
    fn send(&mut self, id: u32, name: &str, port: u16) -> io::Result<()> {
        if let Some(addrs) = self.hosts.get(name) {
            let result = Ok(addrs.iter().map(|&ip| SocketAddr::new(ip, port)).collect());
            self.resolved.push(Resolved { id, result });
            return Ok(());
        }
        if !is_valid_name(name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{name:?} is not a valid host name"),
            ));
        }
        let now = Instant::now();
        let query = |qtype| Query {
            qtype,
            id: 0,
            server: 0,
            tries: 0,
            deadline: now,
            last_error: None,
            sent: String::new(),
            result: None,
        };
        self.lookups.insert(
            id,
            Lookup {
                name: name.to_ascii_lowercase(),
                port,
                queries: [query(TYPE_AAAA), query(TYPE_A)],
            },
        );
        self.send_try(id, 0, now);
        self.send_try(id, 1, now);
        Ok(())
    }

    fn reply(&mut self, from: SocketAddr, msg: &[u8], now: Instant) {
        let Some(id) = msg.get(..2).map(|b| u16::from_be_bytes([b[0], b[1]])) else {
            return;
        };
        let Some(&lookup_id) = self.ids.get(&id) else {
            return;
        };
        let lookup = &self.lookups[&lookup_id];
        // the other query may have finished with the same ID earlier
        let index = lookup
            .queries
            .iter()
            .position(|q| q.id == id && q.result.is_none())
            .unwrap();
        let query = &lookup.queries[index];
        if from != self.servers[query.server] {
            return;
        }
        match parse_response(msg, id, &query.sent, query.qtype) {
            Err(ReplyError::Ignored) => {}
            Err(ReplyError::CaseChanged) => {
                // a server that does it every time gets lowercase names for
                // a while; ask it again right away
                let server = query.server;
                let tries = query.tries;
                if self.case[server].strike(now) {
                    log::debug!(server:% = from; "DNS server doesn't keep the case of names");
                }
                if tries >= 2 * self.servers.len() + usize::from(CASE_STRIKES) {
                    let why = format!("{from}: the reply changed the name's case");
                    self.retry(lookup_id, index, why, now);
                } else {
                    self.ids.remove(&id);
                    self.send_try(lookup_id, index, now);
                }
            }
            Err(ReplyError::Failed(why)) => {
                let why = format!("{from}: {why}");
                self.retry(lookup_id, index, why, now);
            }
            result => {
                if !self.case[query.server].lowercase(now) {
                    self.case[query.server].strikes = 0;
                }
                self.ids.remove(&id);
                let lookup = self.lookups.get_mut(&lookup_id).unwrap();
                lookup.queries[index].result = Some(result);
                self.finish(lookup_id);
            }
        }
    }

    fn handle_timeouts(&mut self, now: Instant) {
        let servers = &self.servers;
        let expired: Vec<(u32, usize, SocketAddr)> = self
            .lookups
            .iter()
            .flat_map(|(&lookup_id, lookup)| {
                lookup
                    .queries
                    .iter()
                    .enumerate()
                    .filter(move |(_, q)| q.result.is_none() && now >= q.deadline)
                    .map(move |(i, q)| (lookup_id, i, servers[q.server]))
            })
            .collect();
        for (lookup_id, index, server) in expired {
            // a send that failed, or silence
            let query = &self.lookups[&lookup_id].queries[index];
            let why = query
                .last_error
                .clone()
                .unwrap_or_else(|| format!("no answer from {server}"));
            self.retry(lookup_id, index, why, now);
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.lookups
            .values()
            .flat_map(|l| l.queries.iter())
            .filter(|q| q.result.is_none())
            .map(|q| q.deadline)
            .min()
    }

    /// Lookups in progress start over with the new servers (the old ones
    /// may be out of reach).
    fn set_servers(&mut self, servers: Vec<SocketAddr>, now: Instant) {
        if servers.is_empty() {
            return;
        }
        self.case = vec![ServerCase::default(); servers.len()];
        self.servers = servers;
        let pending: Vec<(u32, usize)> = self
            .lookups
            .iter()
            .flat_map(|(&lookup_id, lookup)| {
                lookup
                    .queries
                    .iter()
                    .enumerate()
                    .filter(|(_, q)| q.result.is_none())
                    .map(move |(i, _)| (lookup_id, i))
            })
            .collect();
        for (lookup_id, index) in pending {
            let query = &mut self.lookups.get_mut(&lookup_id).unwrap().queries[index];
            let old = query.id;
            query.server = 0;
            query.tries = 0;
            self.ids.remove(&old);
            self.send_try(lookup_id, index, now);
        }
    }

    fn take_resolved(&mut self) -> Vec<Resolved> {
        std::mem::take(&mut self.resolved)
    }
}

/// Pass the datagrams arriving on `sockets` (`Client::sockets`) on to the
/// control thread, until stopped or the control thread is gone (in a
/// thread of its own). Never blocks on the control thread: if it's behind,
/// datagrams are dropped, like lost ones (the query is tried again).
pub fn receive(sockets: &[Arc<UdpSocket>], replies: &Sender<DnsReply>, stop: &Stop) {
    let mut buf = vec![0; usize::from(UDP_SIZE)];
    let readiness = match sockets
        .iter()
        .map(|s| Readiness::new(s))
        .collect::<io::Result<Vec<_>>>()
    {
        Ok(readiness) => readiness,
        Err(e) => {
            log::error!(error:% = e; "the DNS client can't wait for its sockets");
            return;
        }
    };
    let waiting: Vec<_> = sockets.iter().map(|s| &**s).zip(&readiness).collect();
    while !stop.is_stopped() {
        if wait(&waiting, stop.event(), None).is_err() {
            continue;
        }
        for socket in sockets {
            while let Ok((len, from)) = socket.recv_from(&mut buf) {
                let reply = DnsReply {
                    from,
                    msg: buf[..len].to_vec(),
                };
                if let Err(TrySendError::Disconnected(_)) = replies.try_send(reply) {
                    return;
                }
            }
        }
    }
}

/// A blocking lookup, for the one name the enrollment thread needs (its
/// server's): the hosts file, then the servers in turn, A and AAAA in
/// parallel, each try waiting [`TRY_TIMEOUT`]. Its sockets are created
/// before the sandbox.
#[derive(Debug)]
pub struct Blocking {
    hosts: HashMap<String, Vec<IpAddr>>,
    servers: Vec<SocketAddr>,
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
}

/// How long one receive waits, so that a try ends in time.
const BLOCKING_POLL: Duration = Duration::from_millis(250);

impl Blocking {
    pub fn new(servers: Vec<SocketAddr>, hosts: HashMap<String, Vec<IpAddr>>) -> Blocking {
        let socket = |any: IpAddr| {
            let needed = servers.iter().any(|s| s.is_ipv4() == any.is_ipv4());
            needed
                .then(|| UdpSocket::bind(SocketAddr::new(any, 0)).ok())
                .flatten()
                .filter(|s| s.set_read_timeout(Some(BLOCKING_POLL)).is_ok())
                .map(Arc::new)
                .inspect(crate::sys::underlay::follow)
        };
        Blocking {
            v4: socket(Ipv4Addr::UNSPECIFIED.into()),
            v6: socket(Ipv6Addr::UNSPECIFIED.into()),
            hosts,
            servers,
        }
    }

    /// The addresses of `name`.
    pub fn lookup(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        let name = name.to_ascii_lowercase();
        if let Some(addresses) = self.hosts.get(&name) {
            return Ok(addresses.clone());
        }
        if !is_valid_name(&name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{name}: not a valid host name"),
            ));
        }
        let mut last = io::Error::other(format!(
            "{name}: not in the hosts file, and there are no DNS servers: set dns_servers, or \
             configure the system's ({})",
            crate::sys::system::DNS_SETTINGS
        ));
        for server in &self.servers {
            let socket = if server.is_ipv4() { &self.v4 } else { &self.v6 };
            let Some(socket) = socket else {
                continue;
            };
            match self.ask(socket, *server, &name) {
                Ok(addresses) => return Ok(addresses),
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(e),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn ask(&self, socket: &UdpSocket, server: SocketAddr, name: &str) -> io::Result<Vec<IpAddr>> {
        let mut pending: Vec<(u16, u16)> = Vec::new();
        for qtype in [TYPE_A, TYPE_AAAA] {
            let mut id = [0; 2];
            SystemRandom::new()
                .fill(&mut id)
                .map_err(|_| io::Error::other("no randomness"))?;
            let id = u16::from_be_bytes(id);
            socket.send_to(&encode_query(id, name, qtype), server)?;
            pending.push((id, qtype));
        }
        let deadline = Instant::now() + TRY_TIMEOUT;
        let mut addresses = Vec::new();
        let mut buf = vec![0; usize::from(UDP_SIZE)];
        while !pending.is_empty() {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{name}: no answer from {server}"),
                ));
            }
            let len = match socket.recv_from(&mut buf) {
                Ok((len, from)) if from == server => len,
                Ok(_) => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
            let reply = &buf[..len];
            let mut answered = None;
            for (i, &(id, qtype)) in pending.iter().enumerate() {
                match parse_response(reply, id, name, qtype) {
                    Ok(found) => {
                        addresses.extend(found);
                        answered = Some(i);
                        break;
                    }
                    // sent in lowercase: the case can't have changed
                    Err(ReplyError::Ignored | ReplyError::CaseChanged) => {}
                    Err(ReplyError::NoSuchName) => {
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("{name}: no such name"),
                        ));
                    }
                    Err(ReplyError::Failed(e)) => {
                        return Err(io::Error::other(format!("{name}: {server}: {e}")));
                    }
                }
            }
            if let Some(i) = answered {
                pending.remove(i);
            }
        }
        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{name}: no addresses"),
            ));
        }
        Ok(addresses)
    }
}

#[cfg(test)]
pub mod tests {
    use std::{net::UdpSocket, thread};

    use crossbeam_channel::{Receiver, bounded};

    use super::*;

    /// A reply to `query` with `answers` (owner, type, data); the owner `@`
    /// is a pointer to the question's name.
    pub fn reply(query: &[u8], rcode: u16, answers: &[(&str, u16, Vec<u8>)]) -> Vec<u8> {
        // the header and question, without the OPT record
        let question_end = read_name(query, 12).unwrap().1 + 4;
        let mut msg = query[..question_end].to_vec();
        msg[2..4].copy_from_slice(&(0x8180u16 | rcode).to_be_bytes());
        msg[6..8].copy_from_slice(&(answers.len() as u16).to_be_bytes());
        msg[8..12].copy_from_slice(&[0, 0, 0, 0]);
        for (owner, rtype, data) in answers {
            if *owner == "@" {
                msg.extend_from_slice(&[0xc0, 12]);
            } else {
                for label in owner.split('.') {
                    msg.push(label.len() as u8);
                    msg.extend_from_slice(label.as_bytes());
                }
                msg.push(0);
            }
            msg.extend_from_slice(&rtype.to_be_bytes());
            msg.extend_from_slice(&CLASS_IN.to_be_bytes());
            msg.extend_from_slice(&300u32.to_be_bytes());
            msg.extend_from_slice(&(data.len() as u16).to_be_bytes());
            msg.extend_from_slice(data);
        }
        msg
    }

    fn name_data(name: &str) -> Vec<u8> {
        let mut data = Vec::new();
        for label in name.split('.') {
            data.push(label.len() as u8);
            data.extend_from_slice(label.as_bytes());
        }
        data.push(0);
        data
    }

    #[test]
    fn names() {
        assert!(is_valid_name("lighthouse-1.example.org"));
        assert!(is_valid_name("_srv.internal"));
        assert!(is_valid_name(&format!("{}.org", "a".repeat(63))));
        assert!(!is_valid_name(&format!("{}.org", "a".repeat(64))));
        assert!(!is_valid_name(&["a"; 128].join(".")));
        for bad in [
            "",
            ".",
            "a..b",
            "a.",
            ".a",
            "exa mple.org",
            "bücher.example",
            "a%eth0",
        ] {
            assert!(!is_valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn queries() {
        let query = encode_query(0x1234, "lh.example.org", TYPE_AAAA);
        assert_eq!(&query[..4], &[0x12, 0x34, 0x01, 0x00]);
        assert_eq!(
            read_name(&query, 12),
            Some((b"lh.example.org".to_vec(), 28))
        );
        assert_eq!(&query[28..32], &[0, 28, 0, 1]);
        // the OPT record announces 1232 bytes
        assert_eq!(&query[32..], &[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn replies() {
        let query = encode_query(7, "lh.example.org", TYPE_A);
        let parse = |msg: &[u8]| parse_response(msg, 7, "lh.example.org", TYPE_A);
        let a = |s: &str| s.parse::<Ipv4Addr>().unwrap().octets().to_vec();

        let msg = reply(
            &query,
            0,
            &[("@", TYPE_A, a("192.0.2.1")), ("@", TYPE_A, a("192.0.2.2"))],
        );
        assert_eq!(
            parse(&msg),
            Ok(vec![
                "192.0.2.1".parse().unwrap(),
                "192.0.2.2".parse().unwrap()
            ])
        );
        // through CNAMEs, ignoring other owners and types
        let msg = reply(
            &query,
            0,
            &[
                ("@", TYPE_CNAME, name_data("a.example.net")),
                ("a.example.net", TYPE_CNAME, name_data("b.example.net")),
                ("other.example", TYPE_A, a("198.51.100.1")),
                ("b.example.net", TYPE_AAAA, vec![0; 16]),
                ("B.Example.net", TYPE_A, a("192.0.2.3")),
            ],
        );
        assert_eq!(parse(&msg), Ok(vec!["192.0.2.3".parse().unwrap()]));
        // no addresses of this type
        assert_eq!(parse(&reply(&query, 0, &[])), Ok(vec![]));
        assert_eq!(parse(&reply(&query, 3, &[])), Err(ReplyError::NoSuchName));
        assert!(matches!(
            parse(&reply(&query, 2, &[])),
            Err(ReplyError::Failed(_))
        ));
        let mut truncated = reply(&query, 0, &[]);
        truncated[2] |= 0x02;
        assert!(matches!(parse(&truncated), Err(ReplyError::Failed(_))));
    }

    #[test]
    fn replies_that_dont_match_are_ignored() {
        let query = encode_query(7, "lh.example.org", TYPE_A);
        let good = reply(&query, 0, &[("@", TYPE_A, vec![192, 0, 2, 1])]);
        assert!(parse_response(&good, 7, "lh.example.org", TYPE_A).is_ok());
        // another ID, name or type, or a query instead of a reply
        assert_eq!(
            parse_response(&good, 8, "lh.example.org", TYPE_A),
            Err(ReplyError::Ignored)
        );
        assert_eq!(
            parse_response(&good, 7, "lx.example.org", TYPE_A),
            Err(ReplyError::Ignored)
        );
        assert_eq!(
            parse_response(&good, 7, "lh.example.org", TYPE_AAAA),
            Err(ReplyError::Ignored)
        );
        assert_eq!(
            parse_response(&query, 7, "lh.example.org", TYPE_A),
            Err(ReplyError::Ignored)
        );
        // cut off anywhere
        for len in 0..good.len() {
            assert_eq!(
                parse_response(&good[..len], 7, "lh.example.org", TYPE_A),
                Err(ReplyError::Ignored),
                "{len}"
            );
        }
        // an A record of the wrong size
        let bad = reply(&query, 0, &[("@", TYPE_A, vec![192, 0, 2])]);
        assert_eq!(
            parse_response(&bad, 7, "lh.example.org", TYPE_A),
            Err(ReplyError::Ignored)
        );
    }

    #[test]
    fn names_with_chains_of_pointers() {
        // each points to the one before, the first to the root
        let mut msg = vec![0];
        for i in 0..=MAX_POINTERS {
            let target = (2 * i).saturating_sub(1) as u16;
            msg.extend_from_slice(&(0xc000 | target).to_be_bytes());
        }
        let at = |i: usize| 2 * i - 1;
        assert!(read_name(&msg, at(MAX_POINTERS)).is_some());
        assert!(read_name(&msg, at(MAX_POINTERS + 1)).is_none());
    }

    #[test]
    fn names_with_pointers() {
        // a pointer forward, to itself, and a valid one backwards
        let mut msg = vec![0; 12];
        msg.extend_from_slice(&[2, b'l', b'h', 0]); // 12: "lh"
        msg.extend_from_slice(&[1, b'a', 0xc0, 12]); // 16: "a.lh"
        msg.extend_from_slice(&[0xc0, 20]); // 20: points to itself
        msg.extend_from_slice(&[0xc0, 30, 0, 0, 0, 0, 0, 0]); // 22: forward
        assert_eq!(read_name(&msg, 16), Some((b"a.lh".to_vec(), 20)));
        assert_eq!(read_name(&msg, 20), None);
        assert_eq!(read_name(&msg, 22), None);
        // labels with dots or unprintable bytes
        assert_eq!(read_name(&[1, b'.', 0], 0), None);
        assert_eq!(read_name(&[1, b' ', 0], 0), None);
        assert_eq!(read_name(&[0x40, 0], 0), None);
    }

    #[test]
    fn system_files() {
        let resolv = "# Generated\nnameserver 192.0.2.53\nnameserver 2001:db8::53 \n\
                      nameserver fe80::1%eth0\nnameserver fe80::2%nope\nsearch example.org\n\
                      nameserver bogus\nnameserver 192.0.2.53\n";
        let scope = |name: &str| (name == "eth0").then_some(2);
        assert_eq!(
            parse_resolv_conf(resolv, scope),
            [
                "192.0.2.53:53".parse().unwrap(),
                "[2001:db8::53]:53".parse().unwrap(),
                SocketAddr::from(SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, 2)),
            ]
        );
        let hosts = parse_hosts(
            "127.0.0.1 localhost\n::1 localhost ip6-localhost # comment\n\
             192.0.2.7 LH.example.org lh\n# 192.0.2.8 commented.example\nbogus line\n",
        );
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(hosts["localhost"], [ip("127.0.0.1"), ip("::1")]);
        assert_eq!(hosts["lh.example.org"], [ip("192.0.2.7")]);
        assert_eq!(hosts["lh"], [ip("192.0.2.7")]);
        assert!(!hosts.contains_key("commented.example"));
        assert_eq!(hosts.len(), 4);
    }

    /// A server answering every A and AAAA query with `answer`, or with
    /// NXDOMAIN without one, or refusing all of them.
    fn server(
        answer: Option<(IpAddr, IpAddr)>,
        refuse: bool,
    ) -> (SocketAddr, thread::JoinHandle<usize>) {
        server_with(answer, refuse, false)
    }

    /// `server`, which writes the question in lowercase if `lowercase`.
    fn server_with(
        answer: Option<(IpAddr, IpAddr)>,
        refuse: bool,
        lowercase: bool,
    ) -> (SocketAddr, thread::JoinHandle<usize>) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let addr = socket.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let mut buf = [0; 512];
            let mut queries = 0;
            while let Ok((len, from)) = socket.recv_from(&mut buf) {
                queries += 1;
                if lowercase {
                    // label lengths are below 64: no letters
                    let end = read_name(&buf[..len], 12).unwrap().1;
                    buf[12..end].make_ascii_lowercase();
                }
                let query = &buf[..len];
                let qtype = u16::from_be_bytes([query[len - 15], query[len - 14]]);
                let msg = match answer {
                    _ if refuse => reply(query, 5, &[]),
                    None => reply(query, 3, &[]),
                    Some((v4, v6)) => {
                        let data = match (qtype, v4, v6) {
                            (TYPE_A, IpAddr::V4(a), _) => a.octets().to_vec(),
                            (_, _, IpAddr::V6(a)) => a.octets().to_vec(),
                            _ => unreachable!(),
                        };
                        reply(query, 0, &[("@", qtype, data)])
                    }
                };
                socket.send_to(&msg, from).unwrap();
            }
            queries
        });
        (addr, handle)
    }

    /// For receiving threads that run until the test ends.
    fn never_stopped() -> &'static Stop {
        Box::leak(Box::new(Stop::new().unwrap()))
    }

    /// Start `client`'s receiving thread.
    fn start(client: &Client) -> Receiver<DnsReply> {
        let (tx, rx) = bounded(64);
        let sockets = client.sockets();
        thread::spawn(move || receive(&sockets, &tx, never_stopped()));
        rx
    }

    /// Run `client` as the control thread does, until `count` lookups
    /// finished.
    fn drive(client: &mut Client, replies: &Receiver<DnsReply>, count: usize) -> Vec<Resolved> {
        let give_up = Instant::now() + Duration::from_secs(10);
        let mut done = Vec::new();
        loop {
            done.extend(client.take_resolved());
            if done.len() >= count {
                return done;
            }
            assert!(Instant::now() < give_up, "no result");
            let timeout = client
                .next_deadline()
                .map_or(Duration::from_millis(100), |t| {
                    t.saturating_duration_since(Instant::now())
                });
            match replies.recv_timeout(timeout) {
                Ok(reply) => client.reply(reply.from, &reply.msg, Instant::now()),
                Err(_) => client.handle_timeouts(Instant::now()),
            }
        }
    }

    #[test]
    fn receiving_stops() {
        let server = "[::1]:53".parse().unwrap();
        let client = Client::new(vec![server], Default::default()).unwrap();
        let (tx, _rx) = bounded(16);
        let stop = Stop::new().unwrap();
        thread::scope(|s| {
            s.spawn(|| receive(&client.sockets(), &tx, &stop));
            stop.stop();
        });
    }

    /// The receiving thread never waits for the control thread: while it's
    /// behind, datagrams are dropped (once a deadlock: the client's thread
    /// waited for the control thread while holding what it needed).
    #[test]
    fn receiving_drops_what_the_control_thread_has_no_room_for() {
        let server = "127.0.0.1:53".parse().unwrap();
        let client = Client::new(vec![server], Default::default()).unwrap();
        let sockets = client.sockets();
        let to = sockets[0].local_addr().unwrap();
        let to = SocketAddr::new("127.0.0.1".parse().unwrap(), to.port());
        let (tx, rx) = bounded(1);
        let stop = Stop::new().unwrap();
        thread::scope(|s| {
            let receiving = s.spawn(|| receive(&sockets, &tx, &stop));
            let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
            for i in 0..10u8 {
                sender.send_to(&[i], to).unwrap();
            }
            // all of them received (the socket's queue is empty), one kept
            let deadline = Instant::now() + Duration::from_secs(10);
            while sockets[0].peek_from(&mut [0]).is_ok() {
                assert!(Instant::now() < deadline);
                thread::yield_now();
            }
            thread::sleep(Duration::from_millis(50));
            stop.stop();
            receiving.join().unwrap();
        });
        let kept: Vec<DnsReply> = rx.try_iter().collect();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].msg, [0]);
    }

    #[test]
    fn client_resolves_from_hosts_and_servers() {
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        // the first server refuses, the second answers
        let (refusing, _) = server(None, true);
        let (answering, _) = server(Some((v4, v6)), false);
        let (missing, _) = server(None, false);
        let hosts = parse_hosts("192.0.2.9 fixed.example\n");
        let mut client = Client::new(vec![refusing, answering], hosts.clone()).unwrap();
        let replies = start(&client);

        client.send(1, "fixed.example", 4242).unwrap();
        client.send(2, "lh.example.org", 4242).unwrap();
        let got: HashMap<u32, _> = drive(&mut client, &replies, 2)
            .into_iter()
            .map(|r| (r.id, r.result))
            .collect();
        assert_eq!(got[&1], Ok(vec!["192.0.2.9:4242".parse().unwrap()]));
        assert_eq!(
            got[&2],
            Ok(vec![SocketAddr::new(v6, 4242), SocketAddr::new(v4, 4242)])
        );

        // a name that doesn't exist
        let mut client = Client::new(vec![missing], hosts).unwrap();
        let replies = start(&client);
        client.send(3, "nope.example", 1).unwrap();
        let r = drive(&mut client, &replies, 1);
        assert_eq!(r[0].result, Err("no such host name".into()));
    }

    /// One forged reply with the case changed doesn't turn random case off
    /// (it needs the query ID too); a server that changes it every time
    /// gets lowercase names, for a while.
    #[test]
    fn lowercase_only_after_strikes_in_a_row() {
        let now = Instant::now();
        let mut case = ServerCase::default();
        assert!(!case.strike(now));
        assert!(!case.strike(now));
        // a reply that kept the case
        case.strikes = 0;
        assert!(!case.strike(now));
        assert!(!case.lowercase(now));
        assert!(!case.strike(now));
        assert!(case.strike(now));
        assert!(case.lowercase(now));
        assert!(!case.lowercase(now + LOWERCASE_FOR));
    }

    /// Names go out in random case (DNS 0x20), and a reply must spell the
    /// question as sent; a server that changes the case gets lowercase.
    #[test]
    fn names_go_out_in_random_case() {
        let random = SystemRandom::new();
        let name = "lighthouse.example.org";
        let spellings: std::collections::HashSet<String> =
            (0..8).map(|_| randomize_case(name, &random)).collect();
        assert!(spellings.len() > 1);
        assert!(spellings.iter().all(|s| s.eq_ignore_ascii_case(name)));

        let sent = "lH.ExAMple.oRg";
        let query = encode_query(7, sent, TYPE_A);
        let echoed = reply(&query, 0, &[("@", TYPE_A, vec![192, 0, 2, 1])]);
        assert!(parse_response(&echoed, 7, sent, TYPE_A).is_ok());
        let lowered = encode_query(7, &sent.to_ascii_lowercase(), TYPE_A);
        let lowered = reply(&lowered, 0, &[("@", TYPE_A, vec![192, 0, 2, 1])]);
        assert_eq!(
            parse_response(&lowered, 7, sent, TYPE_A),
            Err(ReplyError::CaseChanged)
        );
        // sent in lowercase, any case will do
        let upper = encode_query(7, "LH.EXAMPLE.ORG", TYPE_A);
        let upper = reply(&upper, 0, &[("@", TYPE_A, vec![192, 0, 2, 1])]);
        assert!(parse_response(&upper, 7, "lh.example.org", TYPE_A).is_ok());

        // a server that lowercases still answers, once it's known
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let (lowercasing, _) = server_with(Some((v4, v6)), false, true);
        let mut client = Client::new(vec![lowercasing], Default::default()).unwrap();
        let replies = start(&client);
        client.send(1, "lighthouse.example.org", 4242).unwrap();
        let r = drive(&mut client, &replies, 1);
        assert_eq!(
            r[0].result,
            Ok(vec![SocketAddr::new(v6, 4242), SocketAddr::new(v4, 4242)])
        );
        assert!(client.case[0].lowercase(Instant::now()));
    }

    #[test]
    fn client_gives_up_on_silent_servers() {
        // bound, but never answers
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut client = Client::new(vec![silent.local_addr().unwrap()], HashMap::new()).unwrap();
        let start = Instant::now();
        client.send(1, "lh.example.org", 1).unwrap();
        // two tries of TRY_TIMEOUT each
        let first = client.next_deadline().unwrap();
        assert!(first >= start + TRY_TIMEOUT);
        client.handle_timeouts(first - Duration::from_millis(1));
        assert!(client.take_resolved().is_empty());
        client.handle_timeouts(first);
        assert!(client.take_resolved().is_empty());
        let second = client.next_deadline().unwrap();
        assert_eq!(second, first + TRY_TIMEOUT);
        client.handle_timeouts(second);
        let r = client.take_resolved();
        assert_eq!(r.len(), 1);
        assert!(r[0].result.as_ref().unwrap_err().contains("no answer"));
        assert!(client.next_deadline().is_none());
    }

    /// After the network changed: lookups in progress move to the new
    /// servers right away, and so do later ones.
    #[test]
    fn client_moves_to_new_servers() {
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (answering, _) = server(Some((v4, v6)), false);
        let mut client = Client::new(vec![silent.local_addr().unwrap()], HashMap::new()).unwrap();
        let replies = start(&client);
        let start = Instant::now();
        client.send(1, "lh.example.org", 1).unwrap();
        client.set_servers(vec![answering], Instant::now());
        let r = drive(&mut client, &replies, 1);
        assert_eq!(r[0].id, 1);
        assert!(r[0].result.is_ok());
        // without waiting for the silent server
        assert!(start.elapsed() < TRY_TIMEOUT);
        client.send(2, "lh.example.org", 1).unwrap();
        let r = drive(&mut client, &replies, 1);
        assert_eq!(r[0].id, 2);
        assert!(r[0].result.is_ok());
        // no servers: nothing changes
        client.set_servers(vec![], Instant::now());
        client.send(3, "lh.example.org", 1).unwrap();
        assert!(drive(&mut client, &replies, 1)[0].result.is_ok());
    }

    #[test]
    fn blocking_lookup() {
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let (refusing, _) = server(None, true);
        let (answering, _) = server(Some((v4, v6)), false);
        let (missing, _) = server(None, false);
        let hosts = parse_hosts("192.0.2.9 fixed.example\n");
        let lookup = Blocking::new(vec![refusing, answering], hosts.clone());
        assert_eq!(
            lookup.lookup("Fixed.Example").unwrap(),
            ["192.0.2.9".parse::<IpAddr>().unwrap()]
        );
        let mut got = lookup.lookup("lh.example.org").unwrap();
        got.sort();
        assert_eq!(got, [v4, v6]);
        // twice: replies of the first are ignored
        assert_eq!(lookup.lookup("lh.example.org").unwrap().len(), 2);
        let lookup = Blocking::new(vec![missing], hosts);
        let e = lookup.lookup("nope.example").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        assert!(lookup.lookup("not a name").is_err());
    }
}
