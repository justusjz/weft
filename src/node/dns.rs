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
    sync::Mutex,
    time::{Duration, Instant},
};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use crossbeam_channel::Sender;

use crate::controlplane::hosts::{Lookups, Resolved};
use crate::sys::wait::{Readiness, wait};
use crate::util::stop::Stop;

/// Longest host name (in its text form, without a trailing dot).
const MAX_NAME_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;
/// The UDP payload size we announce with EDNS0 (the usual safe value).
const UDP_SIZE: u16 = 1232;
/// How long one try waits for an answer.
pub const TRY_TIMEOUT: Duration = Duration::from_secs(2);
/// CNAMEs followed at most.
const MAX_CNAMES: usize = 8;

const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_AAAA: u16 = 28;
const TYPE_OPT: u16 = 41;
const CLASS_IN: u16 = 1;

/// Whether `name` is a host name we look up: labels of letters, digits,
/// hyphens and underscores (some internal names have them), separated by
/// dots, at most 63 characters each and 253 in total.
pub fn is_valid_name(name: &str) -> bool {
    name.len() <= MAX_NAME_LEN
        && name.split('.').all(|label| {
            (1..=MAX_LABEL_LEN).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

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
}

/// The addresses in a reply to our query `id` for `name` (lowercase) and
/// `qtype` (A or AAAA): those of the name, or of the name a chain of
/// CNAMEs in the reply leads to. Empty if the name exists, but has no
/// addresses of this type.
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
    let (qname, mut pos) = read_name(msg, 12).ok_or(Ignored)?;
    if qname != name.as_bytes() || u16_at(pos) != Some(qtype) || u16_at(pos + 2) != Some(CLASS_IN) {
        return Err(Ignored);
    }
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
/// (so there are no loops), and labels may only contain printable ASCII
/// other than dots.
fn read_name(msg: &[u8], pos: usize) -> Option<(Vec<u8>, usize)> {
    let mut name = Vec::new();
    let mut at = pos;
    let mut end = None;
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
                name.extend(label.iter().map(u8::to_ascii_lowercase));
                if name.len() > MAX_NAME_LEN {
                    return None;
                }
                at += 1 + usize::from(len);
            }
            3 => {
                let target = usize::from(u16::from_be_bytes([len, *msg.get(at + 1)?]) & 0x3fff);
                if target >= at {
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
    result: Option<Result<Vec<IpAddr>, ReplyError>>,
}

struct Lookup {
    name: String,
    port: u16,
    queries: [Query; 2],
}

struct State {
    /// Whom to ask (at least one): replaceable, see `Client::set_servers`.
    servers: Vec<SocketAddr>,
    lookups: HashMap<u32, Lookup>,
    /// Query ID → lookup.
    ids: HashMap<u16, u32>,
}

/// The DNS client: `Lookups` for the control thread, and `run` for a thread
/// of its own, which receives replies and handles timeouts. Results go to
/// the control thread through `resolved`.
pub struct Client {
    hosts: HashMap<String, Vec<IpAddr>>,
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
    state: Mutex<State>,
    resolved: Sender<Resolved>,
    random: SystemRandom,
}

impl Client {
    /// A client asking `servers` (at least one), after looking in `hosts`.
    /// Creates its sockets: call before the sandbox.
    pub fn new(
        servers: Vec<SocketAddr>,
        hosts: HashMap<String, Vec<IpAddr>>,
        resolved: Sender<Resolved>,
    ) -> io::Result<Client> {
        // a socket for each address family, since the servers may change;
        // only one the servers need now must work
        let socket = |any: IpAddr| -> io::Result<Option<UdpSocket>> {
            let needed = servers.iter().any(|s| s.is_ipv4() == any.is_ipv4());
            let socket = UdpSocket::bind(SocketAddr::new(any, 0))
                .and_then(|socket| socket.set_nonblocking(true).map(|()| socket));
            match socket {
                Ok(socket) => Ok(Some(socket)),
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
            state: Mutex::new(State {
                servers,
                lookups: HashMap::new(),
                ids: HashMap::new(),
            }),
            resolved,
            random: SystemRandom::new(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Ask `servers` from now on, e.g. after the network changed (the old
    /// ones may be out of reach). Lookups in progress start over with
    /// them. Does nothing without servers.
    pub fn set_servers(&self, servers: Vec<SocketAddr>) {
        if servers.is_empty() {
            return;
        }
        let mut state = self.lock();
        let state = &mut *state;
        state.servers = servers;
        let now = Instant::now();
        let pending: Vec<(u32, usize)> = state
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
            let query = &mut state.lookups.get_mut(&lookup_id).unwrap().queries[index];
            let old = query.id;
            query.server = 0;
            query.tries = 0;
            state.ids.remove(&old);
            self.send_try(state, lookup_id, index, now);
        }
    }

    /// A query ID no query in progress has.
    fn new_id(&self, state: &State) -> u16 {
        loop {
            let mut bytes = [0; 2];
            self.random.fill(&mut bytes).expect("system randomness");
            let id = u16::from_be_bytes(bytes);
            if !state.ids.contains_key(&id) {
                return id;
            }
        }
    }

    /// Send a query's next try (to its current server). A failed send
    /// counts as a try without an answer: the next check moves on.
    fn send_try(&self, state: &mut State, lookup_id: u32, index: usize, now: Instant) {
        let id = self.new_id(state);
        state.ids.insert(id, lookup_id);
        let lookup = state.lookups.get_mut(&lookup_id).unwrap();
        let query = &mut lookup.queries[index];
        query.id = id;
        query.tries += 1;
        query.last_error = None;
        query.deadline = now + TRY_TIMEOUT;
        let server = state.servers[query.server];
        let socket = if server.is_ipv4() { &self.v4 } else { &self.v6 };
        let msg = encode_query(id, &lookup.name, query.qtype);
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
    fn retry(&self, state: &mut State, lookup_id: u32, index: usize, why: String, now: Instant) {
        let lookup = state.lookups.get_mut(&lookup_id).unwrap();
        let query = &mut lookup.queries[index];
        state.ids.remove(&query.id);
        query.last_error = Some(why);
        if query.tries >= 2 * state.servers.len() {
            let why = query.last_error.take().unwrap();
            query.result = Some(Err(ReplyError::Failed(why)));
            self.finish(state, lookup_id);
        } else {
            query.server = (query.server + 1) % state.servers.len();
            self.send_try(state, lookup_id, index, now);
        }
    }

    /// Report the lookup once both queries are done.
    fn finish(&self, state: &mut State, lookup_id: u32) {
        let lookup = &state.lookups[&lookup_id];
        if lookup.queries.iter().any(|q| q.result.is_none()) {
            return;
        }
        let lookup = state.lookups.remove(&lookup_id).unwrap();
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
        // the control thread drains its channel; blocking here only delays
        // other replies, never the control thread
        let _ = self.resolved.send(Resolved {
            id: lookup_id,
            result,
        });
    }

    fn handle_reply(&self, from: SocketAddr, msg: &[u8], now: Instant) {
        let Some(id) = msg.get(..2).map(|b| u16::from_be_bytes([b[0], b[1]])) else {
            return;
        };
        let mut state = self.lock();
        let Some(&lookup_id) = state.ids.get(&id) else {
            return;
        };
        let lookup = &state.lookups[&lookup_id];
        let index = lookup.queries.iter().position(|q| q.id == id).unwrap();
        let query = &lookup.queries[index];
        if from != state.servers[query.server] {
            return;
        }
        match parse_response(msg, id, &lookup.name, query.qtype) {
            Err(ReplyError::Ignored) => {}
            Err(ReplyError::Failed(why)) => {
                let why = format!("{from}: {why}");
                self.retry(&mut state, lookup_id, index, why, now);
            }
            result => {
                state.ids.remove(&id);
                let lookup = state.lookups.get_mut(&lookup_id).unwrap();
                lookup.queries[index].result = Some(result);
                self.finish(&mut state, lookup_id);
            }
        }
    }

    /// Retry the queries whose try timed out; returns when the next one will.
    fn handle_timeouts(&self, now: Instant) -> Option<Instant> {
        let mut state = self.lock();
        let servers = &state.servers;
        let expired: Vec<(u32, usize, SocketAddr)> = state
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
            let query = &state.lookups[&lookup_id].queries[index];
            let why = query
                .last_error
                .clone()
                .unwrap_or_else(|| format!("no answer from {server}"));
            self.retry(&mut state, lookup_id, index, why, now);
        }
        state
            .lookups
            .values()
            .flat_map(|l| l.queries.iter())
            .filter(|q| q.result.is_none())
            .map(|q| q.deadline)
            .min()
    }

    /// Receive replies and handle timeouts until stopped (in a thread of
    /// its own).
    pub fn run(&self, stop: &Stop) {
        let mut buf = vec![0; usize::from(UDP_SIZE)];
        let sockets: Vec<&UdpSocket> = self.v4.iter().chain(&self.v6).collect();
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
        let waiting: Vec<_> = sockets.iter().copied().zip(&readiness).collect();
        while !stop.is_stopped() {
            let next = self.handle_timeouts(Instant::now());
            // wake up at least every second: lookups started meanwhile have
            // deadlines too
            let timeout = next
                .map_or(Duration::from_secs(1), |t| {
                    t.saturating_duration_since(Instant::now())
                })
                .min(Duration::from_secs(1));
            if wait(&waiting, stop.event(), Some(timeout)).is_err() {
                continue;
            }
            for socket in &sockets {
                while let Ok((len, from)) = socket.recv_from(&mut buf) {
                    self.handle_reply(from, &buf[..len], Instant::now());
                }
            }
        }
    }
}

impl Lookups for std::sync::Arc<Client> {
    fn send(&self, id: u32, name: &str, port: u16) -> io::Result<()> {
        if let Some(addrs) = self.hosts.get(name) {
            let result = Ok(addrs.iter().map(|&ip| SocketAddr::new(ip, port)).collect());
            return self
                .resolved
                .try_send(Resolved { id, result })
                .map_err(|_| io::ErrorKind::WouldBlock.into());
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
            result: None,
        };
        let mut state = self.lock();
        state.lookups.insert(
            id,
            Lookup {
                name: name.to_ascii_lowercase(),
                port,
                queries: [query(TYPE_AAAA), query(TYPE_A)],
            },
        );
        self.send_try(&mut state, id, 0, now);
        self.send_try(&mut state, id, 1, now);
        Ok(())
    }
}

#[cfg(test)]
pub mod tests {
    use std::{net::UdpSocket, thread};

    use crossbeam_channel::bounded;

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

    /// For client threads that run until the test ends.
    fn never_stopped() -> &'static Stop {
        Box::leak(Box::new(Stop::new().unwrap()))
    }

    #[test]
    fn client_stops() {
        let (tx, _rx) = bounded(16);
        let server = "[::1]:53".parse().unwrap();
        let client = Client::new(vec![server], Default::default(), tx).unwrap();
        let stop = Stop::new().unwrap();
        thread::scope(|s| {
            s.spawn(|| client.run(&stop));
            stop.stop();
        });
    }

    #[test]
    fn client_resolves_from_hosts_and_servers() {
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        // the first server refuses, the second answers
        let (refusing, _) = server(None, true);
        let (answering, _) = server(Some((v4, v6)), false);
        let (missing, _) = server(None, false);
        let (tx, rx) = bounded(16);
        let hosts = parse_hosts("192.0.2.9 fixed.example\n");
        let client = std::sync::Arc::new(
            Client::new(vec![refusing, answering], hosts.clone(), tx.clone()).unwrap(),
        );
        let runner = client.clone();
        thread::spawn(move || runner.run(never_stopped()));

        client.send(1, "fixed.example", 4242).unwrap();
        client.send(2, "lh.example.org", 4242).unwrap();
        let mut got = HashMap::new();
        for _ in 0..2 {
            let r = rx.recv_timeout(Duration::from_secs(10)).unwrap();
            got.insert(r.id, r.result);
        }
        assert_eq!(got[&1], Ok(vec!["192.0.2.9:4242".parse().unwrap()]));
        assert_eq!(
            got[&2],
            Ok(vec![SocketAddr::new(v6, 4242), SocketAddr::new(v4, 4242)])
        );

        // a name that doesn't exist
        let client = std::sync::Arc::new(Client::new(vec![missing], hosts, tx).unwrap());
        let runner = client.clone();
        thread::spawn(move || runner.run(never_stopped()));
        client.send(3, "nope.example", 1).unwrap();
        let r = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(r.result, Err("no such host name".into()));
    }

    #[test]
    fn client_gives_up_on_silent_servers() {
        // bound, but never answers
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (tx, rx) = bounded(16);
        let client = std::sync::Arc::new(
            Client::new(vec![silent.local_addr().unwrap()], HashMap::new(), tx).unwrap(),
        );
        let runner = client.clone();
        thread::spawn(move || runner.run(never_stopped()));
        let start = Instant::now();
        client.send(1, "lh.example.org", 1).unwrap();
        let r = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(r.result.unwrap_err().contains("no answer"));
        // two tries of TRY_TIMEOUT each
        assert!(start.elapsed() >= TRY_TIMEOUT * 2);
    }

    /// After the network changed: lookups in progress move to the new
    /// servers right away, and so do later ones.
    #[test]
    fn client_moves_to_new_servers() {
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (answering, _) = server(Some((v4, v6)), false);
        let (tx, rx) = bounded(16);
        let client = std::sync::Arc::new(
            Client::new(vec![silent.local_addr().unwrap()], HashMap::new(), tx).unwrap(),
        );
        let runner = client.clone();
        thread::spawn(move || runner.run(never_stopped()));
        let start = Instant::now();
        client.send(1, "lh.example.org", 1).unwrap();
        client.set_servers(vec![answering]);
        let r = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(r.id, 1);
        assert!(r.result.is_ok());
        // without waiting for the silent server
        assert!(start.elapsed() < TRY_TIMEOUT);
        client.send(2, "lh.example.org", 1).unwrap();
        let r = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(r.id, 2);
        assert!(r.result.is_ok());
        // no servers: nothing changes
        client.set_servers(vec![]);
        client.send(3, "lh.example.org", 1).unwrap();
        assert!(
            rx.recv_timeout(Duration::from_secs(10))
                .unwrap()
                .result
                .is_ok()
        );
    }
}
