//! Static peers from `[hosts]`: IP addresses, and host names that are
//! resolved again and again.
//!
//! The control thread runs the DNS client (`node::dns`) itself, through
//! [`Lookups`], which never blocks: it sends queries, and a thread of the
//! client's only passes on the datagrams arriving on its sockets
//! ([`DnsReply`]). So no state is shared, and nothing waits for anything
//! while holding something. Each name is looked up every [`REFRESH`], at most one lookup per name at
//! a time, sooner after a failed lookup (with backoff), and sooner when a
//! handshake to a peer with names fails ([`Names::refresh`]). A failed
//! lookup keeps the addresses from the last one that worked.

use crate::dataplane::websocket::client::WsUrl;
use std::{
    collections::BTreeMap,
    io,
    net::{Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

use crate::controlplane::message::{MAX_ADDRS, is_usable};

/// How often a name is looked up again.
pub const REFRESH: Duration = Duration::from_secs(5 * 60);
/// After a failed lookup: the first retry, doubling up to [`REFRESH`].
const RETRY: Duration = Duration::from_secs(5);
/// After a failed handshake, a name is looked up again if its last lookup
/// is at least this old.
const MIN_REFRESH: Duration = Duration::from_secs(30);

/// A host name and the port to use with its addresses.
pub type Name = (String, u16);

/// The `[hosts]` section: per peer, IP addresses and host names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hosts {
    pub addrs: BTreeMap<Ipv6Addr, Vec<SocketAddr>>,
    pub names: BTreeMap<Ipv6Addr, Vec<Name>>,
    /// WebSocket URLs of lighthouses and relays (at most one each).
    pub websockets: BTreeMap<Ipv6Addr, WsUrl>,
}

/// The DNS client, run by the control thread. Never blocks.
pub trait Lookups: Send {
    /// Start looking `name` up; the result comes from `take_resolved`.
    fn send(&mut self, id: u32, name: &str, port: u16) -> io::Result<()>;
    /// A datagram arrived on one of the client's sockets.
    fn reply(&mut self, _from: SocketAddr, _msg: &[u8], _now: Instant) {}
    /// Retry or give up the queries whose time is up.
    fn handle_timeouts(&mut self, _now: Instant) {}
    /// When `handle_timeouts` has something to do next.
    fn next_deadline(&self) -> Option<Instant> {
        None
    }
    /// Ask `servers` from now on, e.g. after the network changed (unless
    /// empty).
    fn set_servers(&mut self, _servers: Vec<SocketAddr>, _now: Instant) {}
    /// The lookups that finished since the last call.
    fn take_resolved(&mut self) -> Vec<Resolved> {
        Vec::new()
    }
}

/// A datagram that arrived on one of the DNS client's sockets.
#[derive(Debug)]
pub struct DnsReply {
    pub from: SocketAddr,
    pub msg: Vec<u8>,
}

/// A lookup's result.
#[derive(Debug, PartialEq, Eq)]
pub struct Resolved {
    pub id: u32,
    /// The addresses (at least one), or why there are none.
    pub result: Result<Vec<SocketAddr>, String>,
}

struct Entry {
    /// From the last lookup that worked.
    addrs: Vec<SocketAddr>,
    /// The ID of the lookup in progress.
    pending: Option<u32>,
    /// When to look it up next (if none is in progress).
    next: Instant,
    /// When the last lookup finished.
    done: Option<Instant>,
    /// Lookups that failed since the last that worked.
    failures: u32,
}

impl Entry {
    fn new(now: Instant) -> Entry {
        Entry {
            addrs: Vec::new(),
            pending: None,
            next: now,
            done: None,
            failures: 0,
        }
    }
}

/// The host names of `[hosts]`, and what they resolved to.
pub struct Names {
    /// `None` without a DNS client (no names configured at startup), or
    /// once it failed.
    lookups: Option<Box<dyn Lookups>>,
    peers: BTreeMap<Ipv6Addr, Vec<Name>>,
    /// Names that aren't peers' addresses: WebSocket URLs' hosts, and the
    /// proxy's.
    others: Vec<Name>,
    entries: BTreeMap<Name, Entry>,
    next_id: u32,
}

impl Names {
    pub fn new(
        lookups: Option<Box<dyn Lookups>>,
        peers: BTreeMap<Ipv6Addr, Vec<Name>>,
        now: Instant,
    ) -> Names {
        let mut names = Names {
            lookups,
            peers: BTreeMap::new(),
            others: Vec::new(),
            entries: BTreeMap::new(),
            next_id: 0,
        };
        names.set(peers, now);
        names
    }

    /// Replace the configured names (on reload): names that stay keep their
    /// addresses and schedule, new ones are looked up right away.
    pub fn set(&mut self, peers: BTreeMap<Ipv6Addr, Vec<Name>>, now: Instant) {
        self.peers = peers;
        self.update_entries(now);
    }

    /// The same for the names that aren't peers' addresses.
    pub fn set_others(&mut self, others: Vec<Name>, now: Instant) {
        self.others = others;
        self.update_entries(now);
    }

    fn update_entries(&mut self, now: Instant) {
        let mut entries = BTreeMap::new();
        for name in self.peers.values().flatten().chain(&self.others) {
            let entry = self.entries.remove(name).unwrap_or_else(|| Entry::new(now));
            entries.insert(name.clone(), entry);
        }
        self.entries = entries;
    }

    /// What `name` resolved to (one of the names given to `set_others`).
    pub fn name_addrs(&self, name: &Name) -> &[SocketAddr] {
        self.entries.get(name).map_or(&[], |e| &e.addrs)
    }

    /// Connecting to `name`'s addresses failed: look it up again soon,
    /// unless that happened only recently.
    pub fn refresh_name(&mut self, name: &Name, now: Instant) {
        if let Some(entry) = self.entries.get_mut(name) {
            let soon = entry.done.map_or(now, |d| d + MIN_REFRESH).max(now);
            entry.next = entry.next.min(soon);
        }
    }

    /// The resolved addresses of `peer`'s names.
    pub fn addrs(&self, peer: Ipv6Addr) -> impl Iterator<Item = SocketAddr> + '_ {
        self.peers
            .get(&peer)
            .into_iter()
            .flatten()
            .filter_map(|name| self.entries.get(name))
            .flat_map(|e| e.addrs.iter().copied())
    }

    /// Whether `peer` has names, but none resolved (yet).
    pub fn unresolved(&self, peer: Ipv6Addr) -> bool {
        self.peers.contains_key(&peer) && self.addrs(peer).next().is_none()
    }

    /// When the next lookup is due, or the DNS client's next timeout.
    pub fn next_deadline(&self) -> Option<Instant> {
        let lookups = self.lookups.as_ref()?;
        self.entries
            .values()
            .filter(|e| e.pending.is_none())
            .map(|e| e.next)
            .chain(lookups.next_deadline())
            .min()
    }

    /// Handle the DNS client's timeouts, and send the lookups that are due.
    /// Returns the peers whose addresses changed.
    pub fn poll(&mut self, now: Instant) -> Vec<Ipv6Addr> {
        if let Some(lookups) = &mut self.lookups {
            lookups.handle_timeouts(now);
        }
        self.send_due(now);
        self.take_resolved(now)
    }

    /// A datagram for the DNS client. Returns the peers whose addresses
    /// changed.
    pub fn reply(&mut self, reply: DnsReply, now: Instant) -> Vec<Ipv6Addr> {
        let Some(lookups) = &mut self.lookups else {
            return Vec::new();
        };
        lookups.reply(reply.from, &reply.msg, now);
        self.take_resolved(now)
    }

    /// Ask `servers` from now on (unless empty).
    pub fn set_servers(&mut self, servers: Vec<SocketAddr>, now: Instant) {
        if let Some(lookups) = &mut self.lookups {
            lookups.set_servers(servers, now);
        }
    }

    /// Handle the lookups the DNS client finished.
    fn take_resolved(&mut self, now: Instant) -> Vec<Ipv6Addr> {
        let Some(lookups) = &mut self.lookups else {
            return Vec::new();
        };
        let mut changed = Vec::new();
        for resolved in lookups.take_resolved() {
            for peer in self.resolved(resolved, now) {
                if !changed.contains(&peer) {
                    changed.push(peer);
                }
            }
        }
        changed
    }

    /// Send the lookups that are due.
    fn send_due(&mut self, now: Instant) {
        let Some(lookups) = &mut self.lookups else {
            return;
        };
        let mut lost = false;
        for ((name, port), entry) in &mut self.entries {
            if entry.pending.is_some() || now < entry.next {
                continue;
            }
            let id = self.next_id;
            match lookups.send(id, name, *port) {
                Ok(()) => {
                    self.next_id = self.next_id.wrapping_add(1);
                    entry.pending = Some(id);
                }
                // the client is busy: later
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    entry.next = now + RETRY;
                }
                Err(e) => {
                    log::error!(
                        error:% = e;
                        "the resolver is gone, host names won't be resolved anymore"
                    );
                    lost = true;
                    break;
                }
            }
        }
        if lost {
            self.lost();
        }
    }

    /// A handshake to `peer` failed: look its names up again soon, unless
    /// that happened only recently.
    pub fn refresh(&mut self, peer: Ipv6Addr, now: Instant) {
        for name in self.peers.get(&peer).cloned().into_iter().flatten() {
            self.refresh_name(&name, now);
        }
    }

    /// Handle a lookup's result. Returns the peers whose addresses changed.
    pub fn resolved(&mut self, resolved: Resolved, now: Instant) -> Vec<Ipv6Addr> {
        let Some((name, entry)) = self
            .entries
            .iter_mut()
            .find(|(_, e)| e.pending == Some(resolved.id))
        else {
            // removed by a reload meanwhile
            return Vec::new();
        };
        entry.pending = None;
        entry.done = Some(now);
        let addrs = resolved.result.and_then(|addrs| {
            let usable: Vec<SocketAddr> = addrs
                .into_iter()
                .filter(is_usable)
                .take(MAX_ADDRS)
                .collect();
            if usable.is_empty() {
                Err("no usable addresses".into())
            } else {
                Ok(usable)
            }
        });
        let changed = match addrs {
            Ok(addrs) => {
                entry.failures = 0;
                entry.next = now + REFRESH;
                if addrs == entry.addrs {
                    false
                } else {
                    let list: Vec<String> = addrs.iter().map(ToString::to_string).collect();
                    log::info!(
                        name = name.0.as_str(),
                        addrs = list.join(",").as_str();
                        "host name resolved"
                    );
                    entry.addrs = addrs;
                    true
                }
            }
            Err(e) => {
                // only the first failure in a row, not every retry
                if entry.failures == 0 {
                    log::warn!(
                        name = name.0.as_str(),
                        error = e.as_str(),
                        keeping_previous = !entry.addrs.is_empty();
                        "can't resolve host name, retrying"
                    );
                } else {
                    log::debug!(name = name.0.as_str(), error = e.as_str(); "can't resolve host name");
                }
                let backoff = RETRY.saturating_mul(1 << entry.failures.min(16));
                entry.failures = entry.failures.saturating_add(1);
                entry.next = now + backoff.min(REFRESH);
                false
            }
        };
        if !changed {
            return Vec::new();
        }
        let name = name.clone();
        self.peers
            .iter()
            .filter(|(_, names)| names.contains(&name))
            .map(|(&peer, _)| peer)
            .collect()
    }

    /// The DNS client is gone: names keep their last addresses.
    pub fn lost(&mut self) {
        self.lookups = None;
        for entry in self.entries.values_mut() {
            entry.pending = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    type Sent = Arc<Mutex<Vec<(u32, String, u16)>>>;

    struct Recorder(Sent, Option<io::ErrorKind>);

    impl Lookups for Recorder {
        fn send(&mut self, id: u32, name: &str, port: u16) -> io::Result<()> {
            if let Some(kind) = self.1 {
                return Err(kind.into());
            }
            self.0.lock().unwrap().push((id, name.into(), port));
            Ok(())
        }
    }

    /// Answers the last lookup with 192.0.2.1 once a datagram (any)
    /// arrives.
    struct Answering {
        waiting: Vec<(u32, u16)>,
        done: Vec<Resolved>,
    }

    impl Lookups for Answering {
        fn send(&mut self, id: u32, _name: &str, port: u16) -> io::Result<()> {
            self.waiting.push((id, port));
            Ok(())
        }

        fn reply(&mut self, _from: SocketAddr, _msg: &[u8], _now: Instant) {
            if let Some((id, port)) = self.waiting.pop() {
                let result = Ok(vec![SocketAddr::new([192, 0, 2, 1].into(), port)]);
                self.done.push(Resolved { id, result });
            }
        }

        fn take_resolved(&mut self) -> Vec<Resolved> {
            std::mem::take(&mut self.done)
        }
    }

    /// What the DNS client finishes comes out of `reply` (and `poll`), with
    /// the peers whose addresses changed, each once.
    #[test]
    fn client_results_change_peers() {
        let now = Instant::now();
        let peers = [
            (peer(1), vec![name("a.example")]),
            (peer(2), vec![name("a.example")]),
        ]
        .into();
        let client = Answering {
            waiting: Vec::new(),
            done: Vec::new(),
        };
        let mut names = Names::new(Some(Box::new(client)), peers, now);
        assert!(names.poll(now).is_empty());
        let reply = DnsReply {
            from: addr("127.0.0.1:53"),
            msg: vec![],
        };
        assert_eq!(names.reply(reply, now), [peer(1), peer(2)]);
        assert_eq!(
            names.addrs(peer(2)).collect::<Vec<_>>(),
            [addr("192.0.2.1:4242")]
        );
    }

    /// Names that aren't peers' (WebSocket URLs, the proxy) are looked up
    /// too, and change no peer's addresses.
    #[test]
    fn other_names() {
        let now = Instant::now();
        let peers = [(peer(1), vec![name("a.example")])].into();
        let client = Answering {
            waiting: Vec::new(),
            done: Vec::new(),
        };
        let mut names = Names::new(Some(Box::new(client)), peers, now);
        let proxy = ("proxy.example".to_string(), 3128);
        names.set_others(vec![proxy.clone()], now);
        names.poll(now);
        let reply = || DnsReply {
            from: addr("127.0.0.1:53"),
            msg: vec![],
        };
        // the last lookup sent is answered first: the proxy's
        assert!(names.reply(reply(), now).is_empty());
        assert_eq!(names.name_addrs(&proxy), [addr("192.0.2.1:3128")]);
        assert!(names.unresolved(peer(1)));
        assert_eq!(names.reply(reply(), now), [peer(1)]);
        assert_eq!(names.addrs(peer(1)).count(), 1);
        // a reload of the peers' names keeps the others
        names.set([(peer(2), vec![name("b.example")])].into(), now);
        assert_eq!(names.name_addrs(&proxy), [addr("192.0.2.1:3128")]);
        names.set_others(Vec::new(), now);
        assert!(names.name_addrs(&proxy).is_empty());
    }

    fn peer(n: u16) -> Ipv6Addr {
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, n)
    }

    fn name(s: &str) -> Name {
        (s.into(), 4242)
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn setup(error: Option<io::ErrorKind>) -> (Names, Sent, Instant) {
        let sent = Sent::default();
        let now = Instant::now();
        let peers = [
            (peer(1), vec![name("a.example"), name("b.example")]),
            (peer(2), vec![name("b.example")]),
        ]
        .into();
        let names = Names::new(Some(Box::new(Recorder(sent.clone(), error))), peers, now);
        (names, sent, now)
    }

    fn take(sent: &Sent) -> Vec<(u32, String, u16)> {
        std::mem::take(&mut *sent.lock().unwrap())
    }

    #[test]
    fn looks_up_each_name_once_and_refreshes() {
        let (mut names, sent, now) = setup(None);
        assert_eq!(names.next_deadline(), Some(now));
        assert!(names.unresolved(peer(1)));
        names.poll(now);
        let requests = take(&sent);
        // b.example is shared, and looked up once
        assert_eq!(requests.len(), 2);
        assert_eq!(names.next_deadline(), None);
        // nothing new while the lookups are in progress
        names.poll(now + REFRESH);
        assert!(take(&sent).is_empty());

        let b = requests.iter().find(|r| r.1 == "b.example").unwrap().0;
        let changed = names.resolved(
            Resolved {
                id: b,
                result: Ok(vec![addr("192.0.2.2:4242"), addr("0.0.0.0:4242")]),
            },
            now,
        );
        assert_eq!(changed, [peer(1), peer(2)]);
        // unusable addresses are dropped
        assert_eq!(
            names.addrs(peer(2)).collect::<Vec<_>>(),
            [addr("192.0.2.2:4242")]
        );
        assert!(!names.unresolved(peer(1)));
        assert_eq!(names.next_deadline(), Some(now + REFRESH));

        // the same addresses again: no change
        names.poll(now + REFRESH);
        let again = take(&sent);
        assert_eq!(again.len(), 1);
        let changed = names.resolved(
            Resolved {
                id: again[0].0,
                result: Ok(vec![addr("192.0.2.2:4242")]),
            },
            now + REFRESH,
        );
        assert!(changed.is_empty());
    }

    #[test]
    fn failures_keep_addresses_and_back_off() {
        let (mut names, sent, now) = setup(None);
        names.poll(now);
        let requests = take(&sent);
        let a = requests.iter().find(|r| r.1 == "a.example").unwrap().0;
        names.resolved(
            Resolved {
                id: a,
                result: Ok(vec![addr("192.0.2.1:4242")]),
            },
            now,
        );
        let mut t = now + REFRESH;
        let mut delays = Vec::new();
        for _ in 0..4 {
            names.poll(t);
            let id = take(&sent).iter().find(|r| r.1 == "a.example").unwrap().0;
            names.resolved(
                Resolved {
                    id,
                    result: Err("Try again".into()),
                },
                t,
            );
            let next = names.entries[&name("a.example")].next;
            delays.push(next - t);
            t = next;
        }
        assert_eq!(delays, [RETRY, RETRY * 2, RETRY * 4, RETRY * 8]);
        assert_eq!(
            names.addrs(peer(1)).collect::<Vec<_>>(),
            [addr("192.0.2.1:4242")]
        );
    }

    #[test]
    fn failed_handshakes_refresh_soon() {
        let (mut names, sent, now) = setup(None);
        names.poll(now);
        for (id, _, _) in take(&sent) {
            names.resolved(
                Resolved {
                    id,
                    result: Ok(vec![addr("192.0.2.1:4242")]),
                },
                now,
            );
        }
        // not right after the last lookup, but MIN_REFRESH after it
        names.refresh(peer(2), now + Duration::from_secs(1));
        assert_eq!(names.next_deadline(), Some(now + MIN_REFRESH));
        names.poll(now + MIN_REFRESH);
        let requests = take(&sent);
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].1, "b.example");
    }

    #[test]
    fn reload_keeps_known_names() {
        let (mut names, sent, now) = setup(None);
        names.poll(now);
        let requests = take(&sent);
        let a = requests.iter().find(|r| r.1 == "a.example").unwrap().0;
        let b = requests.iter().find(|r| r.1 == "b.example").unwrap().0;
        names.resolved(
            Resolved {
                id: a,
                result: Ok(vec![addr("192.0.2.1:4242")]),
            },
            now,
        );
        names.set(
            [
                (peer(1), vec![name("a.example")]),
                (peer(3), vec![name("c.example")]),
            ]
            .into(),
            now,
        );
        assert_eq!(names.addrs(peer(1)).count(), 1);
        assert!(names.unresolved(peer(3)));
        // b's lookup, still in progress at the reload, is ignored
        let late = Resolved {
            id: b,
            result: Ok(vec![addr("192.0.2.2:4242")]),
        };
        assert!(names.resolved(late, now).is_empty());
        names.poll(now);
        assert_eq!(take(&sent).len(), 1);
    }

    #[test]
    fn busy_resolver_retries_and_lost_resolver_stops() {
        let (mut names, _, now) = setup(Some(io::ErrorKind::WouldBlock));
        names.poll(now);
        assert_eq!(names.next_deadline(), Some(now + RETRY));
        let (mut names, _, now) = setup(Some(io::ErrorKind::BrokenPipe));
        names.poll(now);
        assert_eq!(names.next_deadline(), None);
    }
}
