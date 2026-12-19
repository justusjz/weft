//! Weft's own DNS resolver (`[dns] resolver`): where it answers.
//!
//! The resolver has fixed addresses outside the overlay, one per address
//! family, which the system gets as its DNS servers, with host routes into
//! the TUN device. Applications only reach the resolver over a family the
//! device has an address of (the source of their queries), so it only
//! answers on the families of our own addresses; either answers queries for
//! any record type.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crossbeam_channel::{Receiver, select};

use crate::util::prefix::Prefix;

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

/// The resolver's thread: takes its packets from the send path (see
/// `dataplane::resolver`), until `quit` closes.
pub fn run(packets: Receiver<Vec<u8>>, quit: Receiver<()>) {
    loop {
        select! {
            recv(packets) -> packet => match packet {
                // nothing answers yet
                Ok(packet) => log::debug!(len = packet.len(); "a packet for the resolver"),
                Err(_) => return,
            },
            recv(quit) -> _ => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
