//! As a lighthouse with `[dns.serve]`: which nodes have which hostname,
//! from the certificates of those that report to us, for the thread that
//! answers DNS queries (see `node::serve`).

use std::{collections::HashMap, net::IpAddr, sync::Arc};

use arc_swap::ArcSwap;

use super::Control;

/// The names we answer for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hostnames {
    /// Lowercase, without a trailing dot.
    pub zone: String,
    /// By hostname, without the zone: the addresses of the nodes that have
    /// it, sorted.
    pub nodes: HashMap<String, Vec<IpAddr>>,
}

/// The current names: the control thread replaces them, and whoever
/// answers queries reads them.
pub type Published = Arc<ArcSwap<Hostnames>>;

impl Control<'_, '_> {
    /// Publish the names to `published` from now on.
    pub fn publish_hostnames(&mut self, published: Published) {
        self.hostnames = Some(published);
        self.update_hostnames();
    }

    /// Publish the names if they changed: ours, and those of the nodes that
    /// report to us. Put together from scratch with every scan, so that no
    /// way for a node to leave, or for its certificate to change, can be
    /// missed.
    pub(super) fn update_hostnames(&self) {
        let (Some(published), Some(zone)) = (&self.hostnames, &self.dns_zone) else {
            return;
        };
        let mut nodes: HashMap<String, Vec<IpAddr>> = HashMap::new();
        let reporting = self.records.keys().filter_map(|&node| self.peer_tbs(node));
        for tbs in reporting.chain([self.identity.certificate.tbs()]) {
            for hostname in &tbs.hostnames {
                nodes.entry(hostname.clone()).or_default().extend(tbs.ips());
            }
        }
        for addresses in nodes.values_mut() {
            addresses.sort();
            addresses.dedup();
        }
        let current = published.load();
        if current.nodes != nodes || current.zone != *zone {
            let zone = zone.clone();
            published.store(Arc::new(Hostnames { zone, nodes }));
        }
    }
}
