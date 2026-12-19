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
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant},
};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use crossbeam_channel::{Receiver, Sender, after, bounded, never, select};

use crate::{dataplane::tun::TunDevice, util::prefix::Prefix};

pub(crate) mod query;
mod stack;

use query::{NotForwarded, Query, RCODE_SERVFAIL};
use stack::{From, Incoming, Stack};

/// The resolver's IPv6 address: in a unique local prefix of its own
/// (random global ID 98fb495e44, RFC 4193), so that it collides with no
/// overlay.
pub const IPV6: Ipv6Addr = Ipv6Addr::new(0xfd98, 0xfb49, 0x5e44, 0, 0, 0, 0, 0x53);
/// The resolver's IPv4 address, in the shared address space (RFC 6598),
/// where it hardly collides with anything either.
pub const IPV4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 53);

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
/// resolvers for it (on Android, the app, with `DnsResolver.rawQuery`):
/// it takes the queries, and hands back the answers.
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

/// A query waiting for its answer from upstream.
struct Waiting {
    query: Query,
    from: From,
    since: Instant,
}

/// The resolver's thread: takes its packets from the send path (see
/// `dataplane::resolver`) into its stack, on its `addresses`, sends their
/// queries upstream, and writes what it answers into `device` (with
/// `mtu`), until `quit` closes.
pub fn run(
    addresses: &[IpAddr],
    mtu: u16,
    device: &TunDevice,
    packets: Receiver<Vec<u8>>,
    upstream: Asking,
    quit: Receiver<()>,
) {
    let mut seed = [0; 8];
    // only for TCP's initial sequence numbers and ports
    let _ = SystemRandom::new().fill(&mut seed);
    let mut stack = Stack::new(addresses, mtu, u64::from_ne_bytes(seed));
    let mut resolver = Resolver {
        upstream,
        waiting: HashMap::new(),
        next_id: 0,
    };
    loop {
        let now = smoltcp::time::Instant::now();
        let queries = stack.poll(now);
        let mut answered = false;
        for query in queries {
            answered |= resolver.ask(&mut stack, query);
        }
        while let Ok(answer) = resolver.upstream.answers.try_recv() {
            answered |= resolver.answer(&mut stack, answer);
        }
        if answered {
            // send the replies
            stack.poll(now);
        }
        for packet in stack.output() {
            // e.g. the system's queue is full: the application asks again
            device.write_packet(&packet);
        }
        if resolver.expire(&mut stack, Instant::now()) {
            stack.poll(smoltcp::time::Instant::now());
            for packet in stack.output() {
                device.write_packet(&packet);
            }
        }
        let delay = stack
            .poll_delay(smoltcp::time::Instant::now())
            .map(Into::into);
        // check for queries waiting too long every so often
        let delay = match resolver.waiting.is_empty() {
            true => delay,
            false => Some(delay.map_or(WAIT, |d: Duration| d.min(WAIT))),
        };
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
            recv(quit) -> _ => return,
            recv(timer) -> _ => {}
        }
    }
}

/// The queries on their way upstream.
struct Resolver {
    upstream: Asking,
    waiting: HashMap<u64, Waiting>,
    next_id: u64,
}

impl Resolver {
    /// A query that came in: upstream with it, or an answer of our own.
    /// Returns whether there's a reply to send.
    fn ask(&mut self, stack: &mut Stack, Incoming { msg, from }: Incoming) -> bool {
        let query = match Query::parse(&msg) {
            Ok(query) => query,
            Err(NotForwarded::Reply(reply)) => return stack.reply(&reply, from),
            Err(NotForwarded::Drop) => {
                stack.forget(from);
                return false;
            }
        };
        let id = self.next_id;
        self.next_id += 1;
        if self.waiting.len() >= MAX_WAITING
            || self
                .upstream
                .queries
                .try_send(Ask {
                    id,
                    msg: query.msg.clone(),
                })
                .is_err()
        {
            return stack.reply(&query.error(RCODE_SERVFAIL), from);
        }
        let since = Instant::now();
        self.waiting.insert(id, Waiting { query, from, since });
        false
    }

    /// An answer from upstream, for its waiting query (if it still
    /// waits): with the client's ID; over UDP, cut down to an empty
    /// truncated one if it doesn't fit (the client asks again over TCP).
    fn answer(&mut self, stack: &mut Stack, (id, reply): Answer) -> bool {
        let Some(Waiting { query, from, .. }) = self.waiting.remove(&id) else {
            return false;
        };
        let reply = match reply {
            Some(mut reply) if reply.len() >= query::HEADER_LEN => {
                reply[..2].copy_from_slice(&query.id());
                match from {
                    From::Udp(_) if reply.len() > query.udp_size() => query.truncated(&reply),
                    _ => reply,
                }
            }
            _ => query.error(RCODE_SERVFAIL),
        };
        stack.reply(&reply, from)
    }

    /// Fail the queries that waited too long (SERVFAIL); returns whether
    /// there were any.
    fn expire(&mut self, stack: &mut Stack, now: Instant) -> bool {
        let expired: Vec<u64> = self
            .waiting
            .iter()
            .filter(|(_, waiting)| now.duration_since(waiting.since) >= WAIT)
            .map(|(&id, _)| id)
            .collect();
        for &id in &expired {
            self.answer(stack, (id, None));
        }
        !expired.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use query::tests::query;
    use stack::tests::packet;

    /// A stack with a resolver, and the upstream's other side.
    fn resolver() -> (Stack, Resolver, Upstream) {
        let (asking, upstream) = super::upstream();
        let resolver = Resolver {
            upstream: asking,
            waiting: HashMap::new(),
            next_id: 0,
        };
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
            resolver.ask(stack, query);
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
        assert!(r.expire(&mut stack, Instant::now() + WAIT));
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
}
