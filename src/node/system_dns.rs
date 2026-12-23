//! Having the system ask Weft's resolver for the zones' names (see
//! `sys::dns`): a host route for each of the resolver's addresses, and the
//! zones. Whoever created the TUN device does that, since the sandboxed
//! node can't, and tells the node the DNS servers of the system's networks,
//! which it asks for what the zones' servers don't know.
//!
//! What others do to the system's DNS meanwhile (another network, a DHCP
//! client) is noticed every few seconds, and what outlives us is undone in
//! the end; or, if we were killed, by the next Weft that starts, or `weft
//! restore-dns`.
//!
//! The resolver's addresses are the same for every node, so only one per
//! machine can have zones.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use super::{config::Config, resolver};
use crate::{sys::dns, util::prefix::Prefix};

/// How often to look for other DNS servers, while there are zones: a laptop
/// that moved to another network.
pub const CHECK: Duration = Duration::from_secs(5);

/// What the system is to ask the resolver for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wanted {
    /// The resolver's.
    addresses: Vec<IpAddr>,
    zones: Vec<String>,
}

pub struct SystemDns {
    /// The TUN device's.
    name: String,
    /// Ours, from the certificate.
    addresses: Vec<Prefix>,
    /// Whether the node's resolver runs: that's settled at the start.
    runs: bool,
    /// What's set up.
    current: Option<Wanted>,
    /// The servers the node knows.
    servers: Vec<SocketAddr>,
}

impl SystemDns {
    /// For the device `name` with our `addresses`, and a node started with
    /// `config` and `servers`. Sets nothing up yet.
    pub fn new(
        name: String,
        addresses: Vec<Prefix>,
        config: &Config,
        servers: Vec<SocketAddr>,
    ) -> SystemDns {
        let routes: Vec<Prefix> = config.routes.iter().map(|r| r.prefix).collect();
        // not if a network or route has its addresses, either
        let runs = config.runs_resolver()
            && resolver::addresses(&addresses, &routes).is_ok_and(|a| !a.is_empty());
        SystemDns {
            name,
            addresses,
            runs,
            current: None,
            servers,
        }
    }

    /// Set up what's `wanted`, once the node has taken the configuration.
    pub fn apply(&mut self, wanted: Option<Wanted>) -> io::Result<()> {
        if wanted == self.current {
            return Ok(());
        }
        let Some(wanted) = wanted else {
            log::info!("the system doesn't ask Weft for any names anymore");
            return self.clear();
        };
        if self.current.as_ref().map(|c| &c.addresses) != Some(&wanted.addresses) {
            self.clear()?;
            for &address in &wanted.addresses {
                if let Err(e) = dns::add_route(&self.name, address) {
                    self.undo(&wanted);
                    return Err(route_error(address, e));
                }
            }
        }
        if let Err(e) = dns::set(&self.name, &wanted.addresses, &wanted.zones) {
            self.undo(&wanted);
            return Err(io::Error::new(
                e.kind(),
                format!("can't have the system ask Weft for the DNS zones' names: {e}"),
            ));
        }
        log::info!(zones = wanted.zones.join(",").as_str(); "the system asks Weft for these names");
        self.current = Some(wanted);
        Ok(())
    }

    /// What `config` wants the system to ask the resolver for, if anything.
    pub fn wanted(&self, config: &Config) -> Option<Wanted> {
        if !self.runs || !config.dns.resolver {
            return None;
        }
        let zones: Vec<String> = config
            .dns
            .forward
            .iter()
            .flat_map(|f| f.zones.clone())
            .collect();
        let routes: Vec<Prefix> = config.routes.iter().map(|r| r.prefix).collect();
        // the node has checked that already
        let addresses = resolver::addresses(&self.addresses, &routes).ok()?;
        (!zones.is_empty() && !addresses.is_empty()).then_some(Wanted { addresses, zones })
    }

    fn clear(&mut self) -> io::Result<()> {
        let Some(current) = self.current.take() else {
            return Ok(());
        };
        let cleared = dns::clear(&self.name);
        for &address in &current.addresses {
            dns::delete_route(&self.name, address)?;
        }
        cleared
    }

    /// After a failure halfway through setting up `wanted`: nothing goes to
    /// the resolver, rather than part of it.
    fn undo(&mut self, wanted: &Wanted) {
        self.current = None;
        let _ = dns::clear(&self.name);
        for &address in &wanted.addresses {
            let _ = dns::delete_route(&self.name, address);
        }
    }

    /// Make sure that the system still asks the resolver, and look which DNS
    /// servers it has otherwise: those, if they aren't the ones the node
    /// knows. Only while there are zones.
    pub fn new_servers(&mut self) -> Option<Vec<SocketAddr>> {
        let current = self.current.as_ref()?;
        let servers = dns::servers();
        match dns::keep(&self.name, &current.addresses, &current.zones) {
            Ok(false) => {}
            Ok(true) => log::info!("the system's DNS settings changed: it asks Weft again"),
            Err(e) => crate::limited!(
                log::Level::Warn,
                error:% = e;
                "can't have the system ask Weft for the DNS zones' names"
            ),
        }
        if servers == self.servers {
            return None;
        }
        self.servers.clone_from(&servers);
        Some(servers)
    }

    /// How long until `new_servers` should be asked again, if at all.
    pub fn next_check(&self) -> Option<Duration> {
        self.current.is_some().then_some(CHECK)
    }
}

/// What outlives the TUN device; the rest goes with it.
impl Drop for SystemDns {
    fn drop(&mut self) {
        if dns::STAYS
            && self.current.take().is_some()
            && let Err(e) = dns::clear(&self.name)
        {
            log::error!(error:% = e; "can't restore the system's DNS settings");
        }
    }
}

/// Undo what a Weft that's gone left behind in the system's DNS settings,
/// before they're read.
pub fn recover() {
    match dns::recover() {
        Ok(false) => {}
        Ok(true) => log::warn!("restored the DNS settings: Weft wasn't stopped cleanly before"),
        Err(e) => log::warn!(error:% = e; "can't restore the system's DNS settings"),
    }
}

fn route_error(address: IpAddr, e: io::Error) -> io::Error {
    let text = match e.kind() {
        io::ErrorKind::AlreadyExists => format!(
            "the DNS zones can't be used: something else on this machine has the address of \
             Weft's resolver ({address}), probably another Weft network. Only one network per \
             machine can have DNS zones: turn those of the others off with weft reject"
        ),
        _ => format!("can't route the DNS resolver's address {address}: {e}"),
    };
    io::Error::new(e.kind(), text)
}
