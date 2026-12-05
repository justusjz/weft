//! Which addresses packets may have: our own, the networks behind us that
//! we serve, and the networks behind other nodes that we route to.

use std::net::{IpAddr, Ipv6Addr};

use arc_swap::ArcSwap;

use crate::util::prefix::{Prefix, PrefixSet};

/// Networks behind other nodes, by gateway, for the packets that aren't
/// for one of a peer's own addresses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Routes {
    /// Longest prefixes first, so that the first match is the best one.
    routes: Vec<(Prefix, Ipv6Addr)>,
}

impl Routes {
    /// Routes from (prefix, gateway) pairs; the gateway is any of its
    /// addresses, in the 16-byte form.
    pub fn new(routes: impl IntoIterator<Item = (Prefix, Ipv6Addr)>) -> Routes {
        let mut routes: Vec<(Prefix, Ipv6Addr)> = routes.into_iter().collect();
        routes.sort_by_key(|(prefix, _)| std::cmp::Reverse(prefix.len()));
        Routes { routes }
    }

    /// The gateway for `dst`: the route with the longest prefix that
    /// contains it.
    pub fn via(&self, dst: IpAddr) -> Option<Ipv6Addr> {
        self.routes
            .iter()
            .find(|(prefix, _)| prefix.contains(dst))
            .map(|&(_, via)| via)
    }

    /// The networks routed through a gateway for which `is_gateway` holds
    /// (e.g. one of the gateway's addresses): what it may send from.
    pub fn through(&self, is_gateway: impl Fn(Ipv6Addr) -> bool) -> Vec<Prefix> {
        self.routes
            .iter()
            .filter(|&&(_, via)| is_gateway(via))
            .map(|&(prefix, _)| prefix)
            .collect()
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
    pub routes: Routes,
}

impl Addressing {
    pub fn new(own: PrefixSet, served: PrefixSet, routes: Routes) -> Addressing {
        Addressing {
            own,
            served: ArcSwap::from_pointee(served),
            routes,
        }
    }

    /// Only our own addresses: no routes, nothing served.
    #[cfg_attr(fuzzing, allow(dead_code))]
    pub fn own(own: PrefixSet) -> Addressing {
        Addressing::new(own, PrefixSet::default(), Routes::default())
    }

    /// Whether packets to `addr` are for us (or a network we serve) when
    /// they arrive through a tunnel, and may come from us when we send
    /// them into one.
    pub fn is_local(&self, addr: IpAddr) -> bool {
        // our own addresses, the common case, without touching `served`
        self.own.contains(addr) || self.served.load().contains(addr)
    }

    pub fn served(&self) -> arc_swap::Guard<std::sync::Arc<PrefixSet>> {
        self.served.load()
    }

    /// Control thread only: the networks we serve from now on.
    pub fn set_served(&self, served: PrefixSet) {
        self.served.store(served.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn gw(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    #[test]
    fn longest_prefix_wins() {
        let routes = Routes::new([
            ("10.0.0.0/8".parse().unwrap(), gw("fd00::5")),
            ("10.1.0.0/16".parse().unwrap(), gw("fd00::6")),
            ("0.0.0.0/0".parse().unwrap(), gw("fd00::7")),
            ("2001:db8::/32".parse().unwrap(), gw("fd00::8")),
        ]);
        assert_eq!(routes.via(ip("10.1.2.3")), Some(gw("fd00::6")));
        assert_eq!(routes.via(ip("10.2.2.3")), Some(gw("fd00::5")));
        assert_eq!(routes.via(ip("192.0.2.1")), Some(gw("fd00::7")));
        assert_eq!(routes.via(ip("2001:db8::1")), Some(gw("fd00::8")));
        // IPv4 routes don't match IPv6, nor the other way around
        assert_eq!(routes.via(ip("2001:db9::1")), None);
        assert_eq!(
            routes.through(|g| g == gw("fd00::5") || g == gw("fd00::6")),
            [
                "10.1.0.0/16".parse().unwrap(),
                "10.0.0.0/8".parse().unwrap()
            ]
        );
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
    }
}
