//! Which addresses packets may have: our own, the networks behind us that
//! we serve, and the networks behind other nodes that we route to.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use arc_swap::ArcSwap;

use crate::{
    dataplane::multicast::Segments,
    util::prefix::{Prefix, PrefixSet},
};

/// Networks behind other nodes, by gateway, for the packets that aren't
/// for one of a peer's own addresses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Routes {
    /// Longest prefixes first, so that the first match is the best one.
    routes: Vec<Route>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Route {
    prefix: Prefix,
    /// At least one, the preferred ones first.
    gateways: Vec<Ipv6Addr>,
    /// Which one packets go through: the control thread's choice (see
    /// `controlplane::control::gateways`).
    active: usize,
}

impl Routes {
    /// Routes from prefixes with their gateways, the preferred ones first;
    /// a gateway is any of its addresses, in the 16-byte form. They go
    /// through the first ones.
    pub fn new(routes: impl IntoIterator<Item = (Prefix, Vec<Ipv6Addr>)>) -> Routes {
        let mut routes: Vec<Route> = routes
            .into_iter()
            .filter(|(_, gateways)| !gateways.is_empty())
            .map(|(prefix, gateways)| Route {
                prefix,
                gateways,
                active: 0,
            })
            .collect();
        routes.sort_by_key(|r| std::cmp::Reverse(r.prefix.len()));
        Routes { routes }
    }

    /// The gateway for `dst`: the route with the longest prefix that
    /// contains it.
    pub fn via(&self, dst: IpAddr) -> Option<Ipv6Addr> {
        self.routes
            .iter()
            .find(|r| r.prefix.contains(dst))
            .map(|r| r.gateways[r.active])
    }

    /// What a gateway for which `is_gateway` holds (e.g. one of the
    /// gateway's addresses) may send from: the networks routed through it,
    /// but not what a longer prefix inside one routes through others, or
    /// what `served` has there, which is behind us. A network of the same
    /// length as a served one is the gateway's (e.g. a default route of a
    /// node that serves everything it can reach). Networks that go through
    /// another of their gateways now are the gateway's, too: answers to
    /// what went through this one may still be on their way.
    pub fn through(
        &self,
        served: &PrefixSet,
        is_gateway: impl Fn(Ipv6Addr) -> bool,
    ) -> Vec<Routed> {
        let routes = self.routes.iter().map(|r| Routed {
            prefix: r.prefix,
            through: r.gateways.iter().any(|&via| is_gateway(via)),
        });
        let served = served.iter().map(|prefix| Routed {
            prefix,
            through: false,
        });
        let mut all: Vec<Routed> = routes.chain(served).collect();
        // keeps the routes before served networks of the same length
        all.sort_by_key(|r| std::cmp::Reverse(r.prefix.len()));
        // the others only matter inside the gateway's
        let gateway: Vec<Prefix> = all.iter().filter(|r| r.through).map(|r| r.prefix).collect();
        all.retain(|r| r.through || gateway.iter().any(|g| g.covers(r.prefix)));
        all
    }

    /// The routes with several gateways: the prefix, the gateways, and
    /// which one it goes through.
    pub fn with_choice(&self) -> impl Iterator<Item = (Prefix, &[Ipv6Addr], usize)> {
        self.routes
            .iter()
            .filter(|r| r.gateways.len() > 1)
            .map(|r| (r.prefix, r.gateways.as_slice(), r.active))
    }

    /// Choose the gateway of each route with several: `choice` gets what
    /// `with_choice` has, and returns the new one.
    pub fn choose(&mut self, mut choice: impl FnMut(Prefix, &[Ipv6Addr], usize) -> usize) {
        for r in self.routes.iter_mut().filter(|r| r.gateways.len() > 1) {
            r.active = choice(r.prefix, &r.gateways, r.active).min(r.gateways.len() - 1);
        }
    }
}

/// A network as far as one peer's packets are concerned: whether they may
/// come from it (see `Routes::through`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Routed {
    pub prefix: Prefix,
    /// Whether we route it through the peer.
    pub through: bool,
}

/// What a peer may send packets from: its own addresses, and the networks
/// we route through it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sources {
    addresses: Box<[IpAddr]>,
    /// Longest prefixes first: the first one that contains an address
    /// says whose it is.
    routed: Box<[Routed]>,
}

impl Sources {
    /// `routed` as `Routes::through` returns it.
    pub fn new(addresses: &[IpAddr], routed: &[Routed]) -> Sources {
        Sources {
            addresses: addresses.into(),
            routed: routed.into(),
        }
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        // the peer's own addresses, the common case
        self.addresses.contains(&addr)
            || self
                .routed
                .iter()
                .find(|r| r.prefix.contains(addr))
                .is_some_and(|r| r.through)
    }
}

#[derive(Debug, Default)]
pub struct Addressing {
    /// Our own addresses.
    pub own: PrefixSet,
    /// The networks behind us that peers may send to through us, and that
    /// we forward packets from: those the firewall rules name in
    /// `local_cidrs`. Changes when the rules are reloaded.
    served: ArcSwap<PrefixSet>,
    /// The networks behind other nodes. Changes when the routes are
    /// reloaded, and when one goes through another gateway.
    routes: ArcSwap<Routes>,
    /// The broadcast addresses of our own IPv4 networks (e.g. 10.0.0.255
    /// for 10.0.0.3/24), which no peer has.
    broadcasts: Vec<Ipv4Addr>,
    /// Our first IPv4 and IPv6 address: where multicast and broadcast in
    /// a segment is for, as far as the firewall rules are concerned.
    first_v4: Option<IpAddr>,
    first_v6: Option<IpAddr>,
    /// Our own networks (e.g. fd00::/64 for fd00::2/64): the overlay's
    /// addresses, which no route's gateway may stand in for.
    networks: Vec<Prefix>,
    /// Our segments and their members. Changes when the lighthouses
    /// answer, and when the configuration is reloaded.
    segments: ArcSwap<Segments>,
}

impl Addressing {
    pub fn new(own: PrefixSet, served: PrefixSet, routes: Routes) -> Addressing {
        Addressing {
            own,
            served: ArcSwap::from_pointee(served),
            routes: ArcSwap::from_pointee(routes),
            broadcasts: Vec::new(),
            first_v4: None,
            first_v6: None,
            segments: ArcSwap::from_pointee(Segments::default()),
            networks: Vec::new(),
        }
    }

    /// With the broadcast addresses of our own networks (/31 and /32 have
    /// none), and our first address of each family: `addresses` as our
    /// certificate has them, with their prefix lengths.
    pub fn with_networks(mut self, addresses: &[Prefix]) -> Addressing {
        let first = |v4: bool| {
            addresses
                .iter()
                .map(Prefix::addr)
                .find(|a| a.is_ipv4() == v4)
        };
        self.networks = addresses.iter().map(|a| a.network()).collect();
        self.first_v4 = first(true);
        self.first_v6 = first(false);
        self.broadcasts = addresses
            .iter()
            .filter_map(|prefix| match prefix.addr() {
                IpAddr::V4(addr) if prefix.len() <= 30 => {
                    let host_bits = u32::MAX >> prefix.len();
                    Some(Ipv4Addr::from(u32::from(addr) | host_bits))
                }
                _ => None,
            })
            .collect();
        self
    }

    /// Whether `dst` can be a single peer's: not multicast, nor a
    /// broadcast address (the overlay has neither).
    pub fn is_unicast(&self, dst: IpAddr) -> bool {
        match dst {
            IpAddr::V6(v6) => !v6.is_multicast(),
            IpAddr::V4(v4) => {
                !(v4.is_multicast() || v4.is_broadcast() || self.broadcasts.contains(&v4))
            }
        }
    }

    /// Only our own addresses: no routes, nothing served.
    #[cfg(any(test, all(feature = "insecure-test-mode", target_os = "linux")))]
    pub fn own(own: PrefixSet) -> Addressing {
        Addressing::new(own, PrefixSet::default(), Routes::default())
    }

    /// Whether packets to `addr` are for us (or a network we serve) when
    /// they arrive through a tunnel, and may come from us when we send
    /// them into one. Not the broadcast address of a network we serve:
    /// broadcasts only go where a segment says (see "Segments" in
    /// docs/wire-format.md).
    pub fn is_local(&self, addr: IpAddr) -> bool {
        // our own addresses, the common case, without touching `served`
        self.own.contains(addr) || self.served.load().contains_unicast(addr)
    }

    /// Our first address of the same family as `addr`: what multicast and
    /// broadcast to `addr` counts as for the firewall rules.
    pub fn first_like(&self, addr: IpAddr) -> Option<IpAddr> {
        if addr.is_ipv4() {
            self.first_v4
        } else {
            self.first_v6
        }
    }

    pub fn segments(&self) -> arc_swap::Guard<std::sync::Arc<Segments>> {
        self.segments.load()
    }

    /// Control thread only: our segments and their members from now on.
    pub fn set_segments(&self, segments: Segments) {
        self.segments.store(segments.into());
    }

    pub fn served(&self) -> arc_swap::Guard<std::sync::Arc<PrefixSet>> {
        self.served.load()
    }

    pub fn routes(&self) -> arc_swap::Guard<std::sync::Arc<Routes>> {
        self.routes.load()
    }

    /// What a gateway may send from, with the routes and served networks
    /// as they are now (see `Routes::through`).
    pub fn routed(&self, is_gateway: impl Fn(Ipv6Addr) -> bool) -> Vec<Routed> {
        self.routes.load().through(&self.served.load(), is_gateway)
    }

    /// Control thread only: the routes from now on.
    pub fn set_routes(&self, routes: Routes) {
        self.routes.store(routes.into());
    }

    /// Whether `addr` is in one of our own networks: an overlay address,
    /// which belongs to whoever's certificate has it, never to a route's
    /// gateway (see "Routes" in docs/configuration.md).
    pub fn in_overlay(&self, addr: IpAddr) -> bool {
        self.networks.iter().any(|n| n.contains(addr))
    }

    /// The gateway a packet to `dst` goes through: the best route's, unless
    /// `dst` is in the overlay.
    pub fn gateway(&self, routes: &Routes, dst: IpAddr) -> Option<Ipv6Addr> {
        if self.in_overlay(dst) {
            return None;
        }
        routes.via(dst)
    }

    /// Control thread only: the networks we serve from now on.
    pub fn set_served(&self, served: PrefixSet) {
        self.served.store(served.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Routes are for what's outside the overlay, even if they cover it.
    #[test]
    fn overlay_addresses_have_no_gateway() {
        let a = Addressing::own(PrefixSet::default()).with_networks(&[
            "10.42.0.1/24".parse().unwrap(),
            "fd00::1/64".parse().unwrap(),
        ]);
        let routes = Routes::new([
            ("10.0.0.0/8".parse().unwrap(), vec![gw("fd00::5")]),
            ("::/0".parse().unwrap(), vec![gw("fd00::6")]),
        ]);
        let through = |ip: &str| a.gateway(&routes, ip.parse().unwrap());
        assert_eq!(through("10.9.0.1"), Some(gw("fd00::5")));
        assert_eq!(through("2001:db8::1"), Some(gw("fd00::6")));
        assert_eq!(through("10.42.0.7"), None);
        assert_eq!(through("fd00::7"), None);
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn gw(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    #[test]
    fn multicast_and_broadcast_are_not_unicast() {
        let addresses: Vec<Prefix> = ["fd00::3/64", "10.99.0.3/24", "10.98.0.1/31", "10.97.0.1/32"]
            .iter()
            .map(|p| p.parse().unwrap())
            .collect();
        let a = Addressing::own(PrefixSet::default()).with_networks(&addresses);
        for dst in [
            "ff02::1",
            "ff05::1:3",
            "224.0.0.251",
            "239.255.255.250",
            "255.255.255.255",
            "10.99.0.255",
        ] {
            assert!(!a.is_unicast(ip(dst)), "{dst}");
        }
        // /31 and /32 have no broadcast address, other networks' are routed
        for dst in [
            "fd00::2",
            "10.99.0.4",
            "10.99.0.254",
            "10.98.0.1",
            "10.97.0.255",
            "192.168.1.255",
        ] {
            assert!(a.is_unicast(ip(dst)), "{dst}");
        }
    }

    #[test]
    fn longest_prefix_wins() {
        let routes = Routes::new([
            ("10.0.0.0/8".parse().unwrap(), vec![gw("fd00::5")]),
            ("10.1.0.0/16".parse().unwrap(), vec![gw("fd00::6")]),
            ("0.0.0.0/0".parse().unwrap(), vec![gw("fd00::7")]),
            ("2001:db8::/32".parse().unwrap(), vec![gw("fd00::8")]),
        ]);
        assert_eq!(routes.via(ip("10.1.2.3")), Some(gw("fd00::6")));
        assert_eq!(routes.via(ip("10.2.2.3")), Some(gw("fd00::5")));
        assert_eq!(routes.via(ip("192.0.2.1")), Some(gw("fd00::7")));
        assert_eq!(routes.via(ip("2001:db8::1")), Some(gw("fd00::8")));
        // IPv4 routes don't match IPv6, nor the other way around
        assert_eq!(routes.via(ip("2001:db9::1")), None);
        let all = routes.through(&PrefixSet::default(), |g| {
            g == gw("fd00::5") || g == gw("fd00::6")
        });
        assert_eq!(
            all,
            [routed("10.1.0.0/16", true), routed("10.0.0.0/8", true)]
        );
    }

    fn routed(prefix: &str, through: bool) -> Routed {
        Routed {
            prefix: prefix.parse().unwrap(),
            through,
        }
    }

    /// A gateway doesn't speak for what's inside its network but routed
    /// through others, or behind us.
    #[test]
    fn sources_follow_the_longest_prefix() {
        let routes = Routes::new([
            ("0.0.0.0/0".parse().unwrap(), vec![gw("fd00::5")]),
            ("10.1.0.0/16".parse().unwrap(), vec![gw("fd00::6")]),
            ("10.1.2.0/24".parse().unwrap(), vec![gw("fd00::5")]),
            (
                "10.3.0.0/16".parse().unwrap(),
                vec![gw("fd00::6"), gw("fd00::5")],
            ),
            ("2001:db8::/32".parse().unwrap(), vec![gw("fd00::6")]),
        ]);
        let served = PrefixSet::new([
            "192.168.1.0/24".parse().unwrap(),
            "2001:db8:1::/48".parse().unwrap(),
        ]);
        let sources = |gateway: &str| {
            let routed = routes.through(&served, |g| g == gw(gateway));
            Sources::new(&[ip(gateway)], &routed)
        };
        let broad = sources("fd00::5");
        for src in ["fd00::5", "192.0.2.1", "10.2.0.1", "10.1.2.3", "10.3.0.1"] {
            assert!(broad.contains(ip(src)), "{src}");
        }
        for src in [
            "10.1.0.1",
            "10.1.3.1",
            "192.168.1.9",
            "2001:db8::1",
            "fd00::6",
        ] {
            assert!(!broad.contains(ip(src)), "{src}");
        }
        let narrow = sources("fd00::6");
        for src in ["fd00::6", "10.1.0.1", "10.3.0.1", "2001:db8::1"] {
            assert!(narrow.contains(ip(src)), "{src}");
        }
        for src in ["10.1.2.3", "192.0.2.1", "192.168.1.9", "2001:db8:1::1"] {
            assert!(!narrow.contains(ip(src)), "{src}");
        }
        // what doesn't matter to a gateway isn't looked at for its packets
        assert_eq!(
            routes.through(&served, |g| g == gw("fd00::6")),
            [
                routed("2001:db8:1::/48", false),
                routed("2001:db8::/32", true),
                routed("10.1.2.0/24", false),
                routed("10.1.0.0/16", true),
                routed("10.3.0.0/16", true),
            ]
        );
    }

    /// A node that serves everything and has a default route itself gets
    /// the answers from its gateway.
    #[test]
    fn a_route_wins_over_a_served_network_of_the_same_length() {
        let routes = Routes::new([("0.0.0.0/0".parse().unwrap(), vec![gw("fd00::5")])]);
        let served = PrefixSet::new(["0.0.0.0/0".parse().unwrap()]);
        let routed = routes.through(&served, |g| g == gw("fd00::5"));
        assert!(Sources::new(&[], &routed).contains(ip("192.0.2.1")));
        // and a longer one over a network served around it
        let routes = Routes::new([("10.2.0.0/16".parse().unwrap(), vec![gw("fd00::5")])]);
        let routed = routes.through(&served, |g| g == gw("fd00::5"));
        assert_eq!(routed, [self::routed("10.2.0.0/16", true)]);
    }

    #[test]
    fn local_addresses() {
        let a = Addressing::new(
            PrefixSet::new([Prefix::host(ip("fd00::1"))]),
            PrefixSet::new(["192.168.1.0/24".parse().unwrap()]),
            Routes::default(),
        );
        assert!(a.is_local(ip("fd00::1")));
        assert!(a.is_local(ip("192.168.1.9")));
        assert!(!a.is_local(ip("192.168.2.9")));
        // a served network's broadcast address isn't any single host's
        assert!(!a.is_local(ip("192.168.1.255")));
        let a = Addressing::new(
            PrefixSet::default(),
            PrefixSet::new(["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()]),
            Routes::default(),
        );
        for dst in ["224.0.0.251", "255.255.255.255", "ff02::1"] {
            assert!(!a.is_local(ip(dst)), "{dst}");
        }
        assert!(a.is_local(ip("192.0.2.1")));
    }
}
