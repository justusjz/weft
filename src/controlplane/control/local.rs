//! Addresses in local networks: ours, which we report to the lighthouses
//! (see `node::interfaces`), and peers', which need more care than public
//! ones (see "Private Addresses" in docs/wire-format.md).
//!
//! The same private address means another host in every network. So a
//! peer's may well be a stranger's here, who'd see what we send there, and
//! usually answers before the peer does:
//! - A handshake only goes to private addresses if the lighthouse sees us
//!   in the same place as the peer (`same_place`): message 1 has our
//!   certificate.
//! - Each of them gets a transport of its own there, so that whoever
//!   answers can only spoil that one (see `Control::start_handshake`).
//! - Otherwise, and for tunnels that are up, they only get Probes: nobody
//!   but the peer can read or answer them.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

use crate::{
    dataplane::endpoint::Endpoint,
    util::prefix::{Prefix, to_mapped},
};

use super::{Control, MAX_ADDRS, Probing, is_indirect};

/// Our addresses in the networks this node is connected to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalAddresses {
    /// Where peers there can reach us: what we report.
    pub addrs: Vec<SocketAddr>,
    /// The networks, whether or not we report our address in them.
    pub networks: Vec<Prefix>,
}

/// Whether `ip` is only valid within some network, so that it may be
/// another host in ours.
pub fn is_private(ip: IpAddr) -> bool {
    match to_mapped(ip).to_canonical() {
        IpAddr::V4(ip) => {
            ip.is_private() || ip.is_loopback() || ip.is_link_local() || is_shared(ip)
        }
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_loopback() || ip.is_unicast_link_local(),
    }
}

/// 100.64.0.0/10, between a provider's NAT and its customers.
fn is_shared(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 100 && b & 0xc0 == 64
}

/// Whether two public addresses are likely behind the same router: the same
/// IPv4 address (its NAT's), or the same IPv6 /64.
fn same_site(a: IpAddr, b: IpAddr) -> bool {
    match (to_mapped(a).to_canonical(), to_mapped(b).to_canonical()) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a == b,
        (IpAddr::V6(a), IpAddr::V6(b)) => a.octets()[..8] == b.octets()[..8],
        _ => false,
    }
}

/// Whether a peer that a lighthouse knows at `theirs` (first where it sees
/// the peer) is likely in the same network as us: they share a public
/// address with `ours`, or the lighthouse sees both of us at private ones
/// (`private`: whether it sees us at one), so that it's in there, too.
pub(super) fn same_place(ours: &[IpAddr], private: bool, theirs: &[SocketAddr]) -> bool {
    let shared = theirs
        .iter()
        .map(SocketAddr::ip)
        .filter(|&ip| !is_private(ip))
        .any(|ip| {
            ours.iter()
                .any(|&our| !is_private(our) && same_site(our, ip))
        });
    shared || (private && theirs.first().is_some_and(|a| is_private(a.ip())))
}

/// How a tunnel gets to its peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Path {
    /// Through a relay, or a WebSocket connection.
    Indirect,
    /// Over UDP, but maybe out to the internet and back.
    Direct,
    /// Within a local network: nothing better to look for.
    Local,
}

/// Rounds of Probes to a peer's local addresses, with a tunnel that's
/// direct already.
const LOCAL_ROUNDS: u32 = 2;

/// Local addresses remembered to have failed, at most.
const MAX_FAILED: usize = 1024;

/// Two failures of a local address within this time aren't a coincidence.
const FAILED_AGAIN: Duration = Duration::from_secs(10 * 60);

/// It's avoided for this long then, doubling with each further one.
const AVOID: Duration = Duration::from_secs(60);
const AVOID_MAX: Duration = Duration::from_secs(60 * 60);

/// Tunnels to a peer that died at one of its local addresses. A peer that
/// went away does that once. Again and again, it's likely a host there that
/// passes on our handshakes and Probes, and then drops the data: the only
/// way it could keep us from a path that works.
#[derive(Debug, Default)]
pub(super) struct Failed(HashMap<(Ipv6Addr, SocketAddr), Failures>);

#[derive(Debug)]
struct Failures {
    count: u32,
    /// Avoided until then, and forgotten `FAILED_AGAIN` later.
    until: Instant,
}

impl Failed {
    pub(super) fn add(&mut self, peer: Ipv6Addr, addr: SocketAddr, now: Instant) {
        self.0.retain(|_, f| now < f.until + FAILED_AGAIN);
        if self.0.len() >= MAX_FAILED && !self.0.contains_key(&(peer, addr)) {
            // only costs trying them again
            self.0.clear();
        }
        let failures = self.0.entry((peer, addr)).or_insert(Failures {
            count: 0,
            until: now,
        });
        failures.count += 1;
        failures.until = now
            + match failures.count {
                1 => Duration::ZERO,
                n => (AVOID * 2u32.saturating_pow(n.min(10) - 2)).min(AVOID_MAX),
            };
    }

    pub(super) fn avoid(&self, peer: Ipv6Addr, addr: SocketAddr, now: Instant) -> bool {
        self.0.get(&(peer, addr)).is_some_and(|f| now < f.until)
    }

    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
}

impl Control<'_, '_> {
    /// Our addresses changed, or are known for the first time. `moved`: we
    /// left a network or joined another one (see `network_changed`).
    pub fn set_local(&mut self, local: LocalAddresses, moved: bool, now: Instant) {
        if local.addrs != self.local.addrs {
            let list: Vec<String> = local.addrs.iter().map(ToString::to_string).collect();
            log::debug!(addrs = list.join(",").as_str(); "local addresses");
            if self.lighthouse.report_interval.is_some() {
                self.next_report = now;
            }
        }
        self.local = local;
        if moved {
            log::info!("the network changed");
            self.network_changed(now);
        }
    }

    /// What we report to the lighthouses besides where they see us:
    /// configured addresses first.
    pub(super) fn reported_addrs(&self) -> Vec<SocketAddr> {
        let mut addrs: Vec<SocketAddr> = Vec::new();
        for &addr in self.lighthouse.advertise.iter().chain(&self.local.addrs) {
            if !addrs.contains(&addr) && addrs.len() < MAX_ADDRS {
                addrs.push(addr);
            }
        }
        addrs
    }

    fn on_link(&self, ip: IpAddr) -> bool {
        self.local.networks.iter().any(|n| n.contains(ip))
    }

    /// Whether we could reach a peer at `addr`, as told by a lighthouse:
    /// not our own address, nor one that leads into a tunnel (an overlay
    /// address, or one in a network we route through a gateway, unless
    /// we're in that network ourselves). A tunnel through itself would go
    /// round in circles.
    pub(super) fn reachable(&self, addr: SocketAddr) -> bool {
        let addressing = &self.shared.addressing;
        let ip = addr.ip();
        !self.local.addrs.contains(&addr)
            && !addressing.in_overlay(ip)
            && (!is_private(ip)
                || self.on_link(ip)
                || addressing.gateway(&addressing.routes(), ip).is_none())
    }

    /// `same_place` for an answer from `lighthouse`.
    pub(super) fn same_place_as(&self, lighthouse: Ipv6Addr, theirs: &[SocketAddr]) -> bool {
        let seen = self
            .report_acks
            .get(&lighthouse)
            .and_then(|ack| ack.addr)
            .map(|a| a.ip());
        // it doesn't say (e.g. since we don't report): as we see it
        let private = seen
            .or_else(|| {
                let endpoint = self
                    .shared
                    .table
                    .with_overlay(&lighthouse, |t| t.endpoint())?;
                Some(endpoint.remote()?.ip())
            })
            .is_some_and(is_private);
        let local = self.local.addrs.iter().map(SocketAddr::ip);
        let ours: Vec<IpAddr> = seen.into_iter().chain(local).collect();
        same_place(&ours, private, theirs)
    }

    /// `same_place` for what we know as a lighthouse: nobody tells us where
    /// we are but our own addresses.
    pub(super) fn same_place_as_us(&self, theirs: &[SocketAddr]) -> bool {
        let ours: Vec<IpAddr> = self.reported_addrs().iter().map(SocketAddr::ip).collect();
        let private = ours.iter().all(|&ip| is_private(ip));
        same_place(&ours, private, theirs)
    }

    /// How the tunnel to `peer` gets there, if there is one.
    pub(super) fn path_to(&self, peer: Ipv6Addr) -> Option<Path> {
        let endpoint = self.shared.table.with_overlay(&peer, |t| t.endpoint())?;
        Some(match endpoint {
            e if is_indirect(&e) => Path::Indirect,
            Endpoint::Udp(udp) if is_private(udp.remote.ip()) || self.on_link(udp.remote.ip()) => {
                Path::Local
            }
            _ => Path::Direct,
        })
    }

    /// The tunnel to `peer` is direct, but may go out to the internet and
    /// back: see whether one of its local addresses works, for a few rounds.
    pub(super) fn look_for_local_path(&mut self, peer: Ipv6Addr, now: Instant) {
        if self.path_to(peer) != Some(Path::Direct) {
            return;
        }
        let round = self.timers.probe_round;
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        if p.probing.is_some() {
            return;
        }
        p.probing = Some(Probing {
            addrs: Vec::new(),
            left: 0,
            next_probe: now,
            next_round: now,
            interval: round,
            local_rounds: Some(LOCAL_ROUNDS),
        });
        self.probe_timeouts(now);
    }

    /// The tunnel to `peer` at `endpoint` died.
    pub(super) fn path_failed(&mut self, peer: Ipv6Addr, endpoint: Endpoint, now: Instant) {
        if let Some(addr) = endpoint.remote()
            && is_private(addr.ip())
        {
            self.failed_paths.add(peer, addr, now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_addresses() {
        for ip in [
            "10.1.2.3",
            "172.31.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "::ffff:192.168.1.1",
            "fd00::1",
            "fe80::1",
            "::1",
        ] {
            assert!(is_private(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["172.32.0.1", "100.128.0.1", "8.8.8.8", "2001:db8::1"] {
            assert!(!is_private(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn places() {
        let check = |ours: &[&str], private, theirs: &[&str]| {
            let ours: Vec<IpAddr> = ours.iter().map(|a| a.parse().unwrap()).collect();
            let theirs: Vec<SocketAddr> = theirs.iter().map(|a| a.parse().unwrap()).collect();
            same_place(&ours, private, &theirs)
        };
        // behind the same NAT, or not
        assert!(check(&["1.2.3.4"], false, &["1.2.3.4:9", "10.0.0.5:9"]));
        assert!(!check(&["1.2.3.4"], false, &["1.2.3.5:9", "10.0.0.5:9"]));
        // the same IPv6 network
        assert!(check(&["2001:db8::1"], false, &["[2001:db8::2]:9"]));
        assert!(!check(&["2001:db8::1"], false, &["[2001:db8:0:1::2]:9"]));
        // seen over IPv6, the peer over IPv4, but it reports its own
        assert!(check(
            &["2001:db8::1"],
            false,
            &["1.2.3.4:9", "[2001:db8::2]:9"]
        ));
        // the same private address says nothing by itself
        assert!(!check(&["10.0.0.5"], false, &["10.0.0.5:9"]));
        // a lighthouse within the network
        assert!(check(&["10.0.0.4"], true, &["10.0.0.5:9"]));
        assert!(!check(&["10.0.0.4"], true, &["1.2.3.4:9", "10.0.0.5:9"]));
        assert!(!check(&[], true, &[]));
    }

    #[test]
    fn paths_that_keep_failing_are_avoided() {
        let peer = "fd00::2".parse().unwrap();
        let addr = "192.168.1.2:4242".parse().unwrap();
        let mut failed = Failed::default();
        let mut now = Instant::now();
        // once: the peer may just have gone
        failed.add(peer, addr, now);
        assert!(!failed.avoid(peer, addr, now));
        now += Duration::from_secs(60);
        for minutes in [1, 2, 4, 8, 16, 32, 60, 60] {
            failed.add(peer, addr, now);
            let until = now + Duration::from_secs(minutes * 60);
            assert!(failed.avoid(peer, addr, until - Duration::from_secs(1)));
            assert!(!failed.avoid(peer, addr, until));
            now = until;
        }
        // forgotten after a while
        now += FAILED_AGAIN;
        failed.add(peer, addr, now);
        assert!(!failed.avoid(peer, addr, now));
    }
}
