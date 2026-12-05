//! Which certificate an address belongs to, when several claim it: the
//! newest one (see "Address Collisions" in docs/wire-format.md).
//!
//! Two valid certificates can have an address in common, e.g. after a
//! node got a new certificate (likely with a new key), or when a CA gave an
//! address to a new node while the old node's certificate is still valid.
//! The one issued later wins: the older one is superseded, and not trusted
//! anymore until it expires, also for its other addresses. Certificates
//! issued in the same second don't supersede each other: there's no order
//! between them that every node would agree on and that's also right, and
//! picking one (e.g. by ID) would lock out a node whose renewal happened to
//! lose, until its old certificate expires.
//!
//! Only certificates of established tunnels claim addresses; others are only
//! checked against the claims. What a node knows is what it has seen since
//! it started.

use std::{collections::HashMap, net::Ipv6Addr};

use crate::{
    controlplane::{cert::Certificate, sign::Fingerprint},
    util::prefix::to_mapped,
};

struct Claim {
    id: Fingerprint,
    issued_at: u64,
    /// Unix seconds: when the certificate expires, and the claim with it.
    not_after: u64,
}

#[derive(Default)]
pub struct Claims {
    /// The newest certificate seen for each address (in the 16-byte form).
    by_address: HashMap<Ipv6Addr, Claim>,
    /// Certificates a newer one superseded, with their expiry.
    superseded: HashMap<Fingerprint, u64>,
}

impl Claims {
    /// Whether `certificate` may be trusted as far as the claims go: it
    /// wasn't superseded, and no newer certificate claims any of its
    /// addresses.
    pub fn allows(&self, certificate: &Certificate) -> bool {
        if self.superseded.contains_key(certificate.id()) {
            return false;
        }
        let ours = certificate.tbs().issued_at;
        certificate.tbs().ips().all(|addr| {
            self.by_address
                .get(&to_mapped(addr))
                .is_none_or(|claim| claim.issued_at <= ours)
        })
    }

    /// Record the addresses of `certificate`, which `allows` accepted, for
    /// an established tunnel. Returns the IDs of the certificates it
    /// supersedes.
    pub fn claim(&mut self, certificate: &Certificate) -> Vec<Fingerprint> {
        debug_assert!(self.allows(certificate));
        let tbs = certificate.tbs();
        let mut superseded = Vec::new();
        for addr in tbs.ips() {
            let claim = Claim {
                id: *certificate.id(),
                issued_at: tbs.issued_at,
                not_after: tbs.not_after,
            };
            let Some(previous) = self.by_address.insert(to_mapped(addr), claim) else {
                continue;
            };
            if previous.issued_at < tbs.issued_at {
                if !superseded.contains(&previous.id) {
                    superseded.push(previous.id);
                }
                self.superseded.insert(previous.id, previous.not_after);
            }
        }
        // the superseded certificates lose their other addresses, too
        self.by_address
            .retain(|_, claim| !superseded.contains(&claim.id));
        superseded
    }

    /// Forget what expired by `now` (Unix seconds).
    pub fn expire(&mut self, now: u64) {
        self.by_address.retain(|_, claim| now <= claim.not_after);
        self.superseded.retain(|_, &mut not_after| now <= not_after);
    }

    #[cfg(test)]
    fn len(&self) -> (usize, usize) {
        (self.by_address.len(), self.superseded.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controlplane::{cert::Tbs, sign::SigningKey};

    fn cert(ca: &SigningKey, addresses: &[&str], issued_at: u64) -> Certificate {
        let key = SigningKey::generate();
        Certificate::issue(
            Tbs {
                name: "n".into(),
                addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
                groups: vec![],
                issued_at,
                not_after: issued_at + 1000,
                public_key: key.public_key().clone(),
            },
            ca,
        )
    }

    #[test]
    fn newer_certificates_win() {
        let ca = SigningKey::generate();
        let mut claims = Claims::default();
        let old = cert(&ca, &["fd00::1/64", "10.42.0.1/24"], 100);
        assert!(claims.allows(&old));
        assert!(claims.claim(&old).is_empty());
        // unrelated certificates don't interfere
        let other = cert(&ca, &["fd00::2/64"], 50);
        assert!(claims.allows(&other));
        assert!(claims.claim(&other).is_empty());
        // a renewal with the same addresses (and a new key) supersedes it
        let renewed = cert(&ca, &["fd00::1/64", "10.42.0.1/24"], 200);
        assert!(claims.allows(&renewed));
        assert_eq!(claims.claim(&renewed), [*old.id()]);
        assert!(!claims.allows(&old));
        // the old one isn't trusted for anything anymore
        assert_eq!(claims.len(), (3, 1));
        // an older certificate for any of the addresses loses, too
        let stale = cert(&ca, &["10.42.0.1/24"], 150);
        assert!(!claims.allows(&stale));
        // the same certificate again is fine
        assert!(claims.allows(&renewed));
        assert!(claims.claim(&renewed).is_empty());
    }

    #[test]
    fn overlap_in_any_address_supersedes_the_whole_certificate() {
        let ca = SigningKey::generate();
        let mut claims = Claims::default();
        let a = cert(&ca, &["fd00::1/64", "10.42.0.1/24"], 100);
        claims.claim(&a);
        // a newer certificate that only shares the IPv4 address
        let b = cert(&ca, &["fd00::9/64", "10.42.0.1/24"], 200);
        assert_eq!(claims.claim(&b), [*a.id()]);
        // a's other address is free again, but a itself stays distrusted
        assert!(claims.allows(&cert(&ca, &["fd00::1/64"], 10)));
        assert!(!claims.allows(&a));
    }

    #[test]
    fn certificates_of_the_same_second_dont_supersede_each_other() {
        let ca = SigningKey::generate();
        let mut claims = Claims::default();
        let x = cert(&ca, &["fd00::1/64"], 100);
        let y = cert(&ca, &["fd00::1/64"], 100);
        claims.claim(&x);
        assert!(claims.allows(&y));
        assert!(claims.claim(&y).is_empty());
        assert!(claims.allows(&x) && claims.allows(&y));
        // a later one supersedes the one holding the claim
        let z = cert(&ca, &["fd00::1/64"], 101);
        assert_eq!(claims.claim(&z), [*y.id()]);
    }

    #[test]
    fn claims_expire_with_their_certificates() {
        let ca = SigningKey::generate();
        let mut claims = Claims::default();
        let old = cert(&ca, &["fd00::1/64"], 100);
        claims.claim(&old);
        claims.claim(&cert(&ca, &["fd00::1/64"], 200));
        assert_eq!(claims.len(), (1, 1));
        claims.expire(1101);
        assert_eq!(claims.len(), (1, 0));
        claims.expire(1201);
        assert_eq!(claims.len(), (0, 0));
    }
}
