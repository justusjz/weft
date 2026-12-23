//! Routes with several gateways (see "External Routes" in
//! docs/configuration.md): which one each of them goes through.
//!
//! The gateways are in order of preference. A route leaves its gateway once
//! that one failed (it left our Probes unanswered, closed its tunnel, or
//! there's no tunnel to be had) and another one answered since: if none
//! does, it's likely our own network that's down, and changing gateways
//! would only break the connections that go on once it's back. For the same
//! reason, a gateway that failed as well is only used a few seconds after it
//! answers again: until then, the one the route had may be back, too. It
//! returns to a preferred gateway after that one answered for a while. Every node
//! decides for itself; the gateways don't know of each other.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv6Addr,
    time::{Duration, Instant},
};

use crate::controlplane::{
    message::Message,
    status::{GatewayState, GatewayStatus, RouteStatus},
};

use super::{Control, ticks};

/// How often a gateway is asked whether it's there (at most), and how often
/// it's connected to again while the route has no working one.
const INTERVAL: Duration = Duration::from_secs(1);

/// A route is in use for this long after the data plane last asked for a
/// tunnel to its gateway (and while there is one).
const USED_FOR: Duration = Duration::from_secs(60);

/// What we know about a gateway. The ticks are the data plane's.
#[derive(Debug, Default)]
struct Gateway {
    /// Failed, then: until it answered for `Timers::gateway_stable`.
    failed: Option<u64>,
    /// Failed, but answers again since then.
    up_since: Option<Instant>,
    /// The first Probe it hasn't answered yet.
    asked: Option<u64>,
    last_probe: Option<Instant>,
    /// Since when a tunnel to it is on its way, while there is none.
    waiting_since: Option<Instant>,
    /// When we last connected to it only to see whether it's back.
    last_try: Option<Instant>,
    /// When the data plane last asked for a tunnel to it.
    wanted: Option<Instant>,
    /// It closed the tunnel, or it's unreachable: for the next check.
    gone: bool,
}

/// The tunnels to a gateway, all together.
struct Tunnels {
    last_rx: u64,
    last_tx_data: u64,
}

/// The gateways of the routes that have several, by the address the routes
/// have.
#[derive(Debug, Default)]
pub(super) struct Gateways {
    known: BTreeMap<Ipv6Addr, Gateway>,
    /// Something happened: check them now, not at the next scan.
    pub(super) due: bool,
}

impl Gateways {
    /// The data plane wants a tunnel to `via`.
    pub(super) fn wanted(&mut self, via: Ipv6Addr, now: Instant) {
        if let Some(g) = self.known.get_mut(&via) {
            g.wanted = Some(now);
        }
    }

    /// Our network changed: what it didn't answer may never have reached
    /// it, and it may be reachable now.
    pub(super) fn network_changed(&mut self) {
        for g in self.known.values_mut() {
            g.asked = None;
            g.waiting_since = None;
            g.last_try = None;
        }
    }
}

impl Control<'_, '_> {
    /// The routes changed: watch their gateways. Those we know keep their
    /// state, and the routes use the first ones that work.
    pub(super) fn configure_gateways(&mut self) {
        let mut routes = (**self.shared.addressing.routes()).clone();
        let listed: BTreeSet<Ipv6Addr> = routes
            .with_choice()
            .flat_map(|(_, gateways, _)| gateways.iter().copied())
            .collect();
        let known = &mut self.gateways.known;
        known.retain(|via, _| listed.contains(via));
        for via in listed {
            known.entry(via).or_default();
        }
        routes.choose(|_, gateways, _| {
            let works = |via| known.get(via).is_none_or(|g| g.failed.is_none());
            // none: the next check finds one that answers
            gateways.iter().position(works).unwrap_or(0)
        });
        self.shared.addressing.set_routes(routes);
        self.gateways.due = true;
    }

    /// Something about `peer` changed that the next check should look at.
    pub(super) fn gateway_changed(&mut self, peer: Ipv6Addr) {
        self.gateways.due |= self.gateways.known.keys().any(|&g| self.resolve(g) == peer);
    }

    /// `peer` is gone for now, if it's a gateway.
    pub(super) fn gateway_gone(&mut self, peer: Ipv6Addr) {
        let vias: Vec<Ipv6Addr> = self.gateways.known.keys().copied().collect();
        for via in vias {
            if self.resolve(via) == peer {
                self.gateways.known.get_mut(&via).unwrap().gone = true;
                self.gateways.due = true;
            }
        }
    }

    fn gateway_tunnels(&self, via: Ipv6Addr) -> Option<Tunnels> {
        let tunnels = &self.peers.get(&self.resolve(via))?.tunnels;
        Some(Tunnels {
            last_rx: tunnels.iter().map(|t| t.tunnel.last_rx()).max()?,
            last_tx_data: tunnels.iter().map(|t| t.tunnel.last_tx_data()).max()?,
        })
    }

    /// Whether a tunnel to `via` is on its way.
    fn gateway_connecting(&self, via: Ipv6Addr) -> bool {
        let peer = self.resolve(via);
        [via, peer]
            .iter()
            .any(|p| self.connecting(*p) || self.lookups.contains_key(p))
    }

    /// See how the gateways are, choose the routes' among them, and ask
    /// those we need to know more about.
    pub(super) fn check_gateways(&mut self, now: Instant) {
        self.gateways.due = false;
        if self.gateways.known.is_empty() {
            return;
        }
        let tick = self.tick(now);
        let vias: Vec<Ipv6Addr> = self.gateways.known.keys().copied().collect();
        for &via in &vias {
            let tunnels = self.gateway_tunnels(via);
            let connecting = self.gateway_connecting(via);
            let g = self.gateways.known.get_mut(&via).unwrap();
            let (dead, stable) = (self.timers.gateway_dead, self.timers.gateway_stable);
            g.observe(tunnels.as_ref(), connecting, tick, now, dead, stable);
        }
        self.choose_gateways(now);
        self.ask_gateways(tick, now);
    }

    fn choose_gateways(&mut self, now: Instant) {
        let current = self.shared.addressing.routes().clone();
        let mut routes = (*current).clone();
        let answered: BTreeMap<Ipv6Addr, u64> = self
            .gateways
            .known
            .keys()
            .filter_map(|&via| Some((via, self.gateway_tunnels(via)?.last_rx)))
            .collect();
        let known = &self.gateways.known;
        let grace = self.timers.gateway_dead;
        routes.choose(|prefix, gateways, active| {
            let state = |i: usize| &known[&gateways[i]];
            // since the gateway in use failed, if it did
            let since = state(active).failed.unwrap_or(0);
            let heard = |i: usize| answered.get(&gateways[i]).is_some_and(|&at| at >= since);
            let steady = |i: usize| {
                let up_since = state(i).up_since;
                state(i).failed.is_none() || up_since.is_some_and(|t| now >= t + grace)
            };
            let better = (0..active).find(|&i| state(i).failed.is_none() && heard(i));
            // while it answers again, it's as good as another one
            let lost = state(active).failed.is_some() && state(active).up_since.is_none();
            let next = better.or_else(|| {
                (0..gateways.len()).find(|&i| lost && i != active && heard(i) && steady(i))
            });
            let Some(next) = next else {
                return active;
            };
            log::info!(
                route:% = prefix,
                via:% = gateways[next].to_canonical(),
                before:% = gateways[active].to_canonical(),
                reason = match lost {
                    true => "gateway not responding",
                    false => "back to a preferred gateway",
                };
                "the route goes through another gateway now"
            );
            next
        });
        if routes != *current {
            self.shared.addressing.set_routes(routes);
        }
    }

    /// Ask the gateways that matter now: the one in use, if it leaves data
    /// unanswered; those a route would rather use; and if its own failed,
    /// all of them. Nothing for routes nobody uses.
    fn ask_gateways(&mut self, tick: u64, now: Instant) {
        // with how often to connect to them, if there's no tunnel
        let mut ask: BTreeMap<Ipv6Addr, Duration> = BTreeMap::new();
        let routes = self.shared.addressing.routes().clone();
        for (_, gateways, active) in routes.with_choice() {
            let via = gateways[active];
            let g = &self.gateways.known[&via];
            let tunnels = self.gateway_tunnels(via);
            if tunnels.is_none() && g.wanted.is_none_or(|t| now >= t + USED_FOR) {
                continue;
            }
            let (which, retry) = match g.failed {
                Some(_) => (gateways, INTERVAL),
                None => (&gateways[..active], self.timers.gateway_retry),
            };
            for &gateway in which {
                let every = ask.entry(gateway).or_insert(retry);
                *every = retry.min(*every);
            }
            let unanswered = tunnels
                .is_some_and(|t| t.last_tx_data >= t.last_rx.saturating_add(ticks(INTERVAL)));
            if unanswered {
                ask.entry(via).or_insert(self.timers.gateway_retry);
            }
        }
        for (via, g) in &mut self.gateways.known {
            // not asked, so we don't know whether it still answers
            if !ask.contains_key(via) {
                g.up_since = None;
            }
        }
        for (via, retry) in ask {
            let due = |last: Option<Instant>, every| last.is_none_or(|t| now >= t + every);
            let peer = self.resolve(via);
            if self.gateway_tunnels(via).is_some() {
                let g = self.gateways.known.get_mut(&via).unwrap();
                if !due(g.last_probe, INTERVAL) {
                    continue;
                }
                g.last_probe = Some(now);
                g.asked.get_or_insert(tick);
                let seq = self.next_probe_seq;
                self.next_probe_seq = seq.wrapping_add(1);
                self.send_message(peer, &Message::Probe { seq: Some(seq) }, now);
                continue;
            }
            // after a handshake that failed, `need_tunnel` would do nothing
            let later = |p: &super::Peer| p.retry_at.is_some_and(|t| now < t);
            if self.gateway_connecting(via) || self.peers.get(&peer).is_some_and(later) {
                continue;
            }
            let g = self.gateways.known.get_mut(&via).unwrap();
            if due(g.last_try, retry) {
                g.last_try = Some(now);
                self.need_tunnel(via, now);
            }
        }
    }

    /// The routes with several gateways, for `weft status`.
    pub(super) fn gateway_status(&self) -> Vec<RouteStatus> {
        let routes = self.shared.addressing.routes();
        let status = |via: &Ipv6Addr, active| {
            let g = self.gateways.known.get(via);
            GatewayStatus {
                address: via.to_canonical().to_string(),
                active,
                state: match g.map(|g| (g.failed, g.up_since)) {
                    Some((Some(_), Some(_))) => GatewayState::Recovering,
                    Some((Some(_), None)) => GatewayState::Failed,
                    _ if self.gateway_tunnels(*via).is_some() => GatewayState::Up,
                    _ => GatewayState::Idle,
                },
            }
        };
        routes
            .with_choice()
            .map(|(prefix, gateways, active)| RouteStatus {
                prefix: prefix.to_string(),
                gateways: (gateways.iter().enumerate())
                    .map(|(i, via)| status(via, i == active))
                    .collect(),
            })
            .collect()
    }
}

impl Gateway {
    fn observe(
        &mut self,
        tunnels: Option<&Tunnels>,
        connecting: bool,
        tick: u64,
        now: Instant,
        dead: Duration,
        stable: Duration,
    ) {
        let gone = std::mem::take(&mut self.gone);
        let Some(tunnels) = tunnels else {
            self.asked = None;
            self.up_since = None;
            let waited = match connecting {
                true => now >= *self.waiting_since.get_or_insert(now) + dead,
                false => {
                    self.waiting_since = None;
                    false
                }
            };
            if gone || (waited && self.failed.is_none()) {
                self.failed = Some(tick);
            }
            return;
        };
        self.waiting_since = None;
        if self.asked.is_some_and(|since| tunnels.last_rx >= since) {
            self.asked = None;
        }
        if self.asked.is_some_and(|since| tick >= since + ticks(dead)) {
            self.failed = Some(tick);
            self.up_since = None;
            self.asked = None;
        }
        if self.failed.is_some_and(|since| tunnels.last_rx >= since)
            && now >= *self.up_since.get_or_insert(now) + stable
        {
            self.failed = None;
            self.up_since = None;
        }
    }
}
