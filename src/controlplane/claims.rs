//! Which certificate an address belongs to, when several claim it: the
//! newest one (see "Address Collisions" in docs/wire-format.md).
//!
//! Two valid certificates can have an address in common, e.g. after a
//! node got a new certificate (likely with a new key), or when a CA gave an
//! address to a new node while the old node's certificate is still valid.
//! The one issued later wins: the older one is superseded, and not trusted
//! anymore until it expires (or the newer one does), also for its other
//! addresses. Certificates issued in the same second don't supersede each
//! other: there's no order between them that every node would agree on and
//! that's also right, and picking one (e.g. by ID) would lock out a node
//! whose renewal happened to lose, until its old certificate expires.
//!
//! Pinned certificates come before all others, whatever their issue times:
//! a pin is a local, explicit decision, and the issue time of an unsigned
//! certificate is whatever its holder chose. So certificates are ranked by
//! (pinned, issued_at), and the higher rank wins. Whether a certificate is
//! pinned is looked up in the current trust anchors each time, so that a
//! reload that adds or removes pins takes effect on the claims, too.
//!
//! Only certificates of established tunnels claim addresses; others are only
//! checked against the claims. What a node knows is what it has seen since
//! it started.

use std::{collections::HashMap, net::Ipv6Addr};

use crate::{
    controlplane::{
        cert::{Certificate, TrustAnchors},
        sign::Fingerprint,
    },
    util::prefix::to_mapped,
};

struct Claim {
    id: Fingerprint,
    /// The CA's, and the certificate's key's: for `recheck`.
    issuer: Option<Fingerprint>,
    key: Fingerprint,
    issued_at: u64,
    /// Unix seconds: when the certificate expires, and the claim with it.
    not_after: u64,
}

impl Claim {
    fn rank(&self, anchors: &TrustAnchors) -> (bool, u64) {
        (anchors.is_pinned(&self.id), self.issued_at)
    }
}

/// A certificate a higher-ranked one superseded.
struct Superseded {
    /// Unix seconds: when the superseded certificate expires.
    not_after: u64,
    /// The one that superseded it; it only counts while it still ranks
    /// higher (pins may have changed since).
    by: Claim,
}

fn rank(certificate: &Certificate, anchors: &TrustAnchors) -> (bool, u64) {
    (
        anchors.is_pinned(certificate.id()),
        certificate.tbs().issued_at,
    )
}

#[derive(Default)]
pub struct Claims {
    /// The highest-ranked certificate seen for each address (in the 16-byte
    /// form).
    by_address: HashMap<Ipv6Addr, Claim>,
    superseded: HashMap<Fingerprint, Superseded>,
}

impl Claims {
    /// Whether `certificate` may be trusted as far as the claims go: it
    /// wasn't superseded by one that still ranks higher, and no
    /// higher-ranked certificate claims any of its addresses.
    pub fn allows(&self, certificate: &Certificate, anchors: &TrustAnchors) -> bool {
        let ours = rank(certificate, anchors);
        if let Some(superseded) = self.superseded.get(certificate.id())
            && superseded.by.rank(anchors) > ours
        {
            return false;
        }
        certificate.tbs().ips().all(|addr| {
            self.by_address
                .get(&to_mapped(addr))
                .is_none_or(|claim| claim.rank(anchors) <= ours)
        })
    }

    /// Record the addresses of `certificate`, which `allows` accepted, for
    /// an established tunnel. Returns the IDs of the certificates it
    /// supersedes.
    pub fn claim(&mut self, certificate: &Certificate, anchors: &TrustAnchors) -> Vec<Fingerprint> {
        debug_assert!(self.allows(certificate, anchors));
        let tbs = certificate.tbs();
        let ours = rank(certificate, anchors);
        let key = tbs.public_key.fingerprint();
        let claim = || Claim {
            id: *certificate.id(),
            issuer: certificate.issuer().copied(),
            key,
            issued_at: tbs.issued_at,
            not_after: tbs.not_after,
        };
        // superseded before, but it ranks higher now (it was pinned)
        self.superseded.remove(certificate.id());
        let mut superseded = Vec::new();
        for addr in tbs.ips() {
            let Some(previous) = self.by_address.insert(to_mapped(addr), claim()) else {
                continue;
            };
            if previous.rank(anchors) < ours {
                if !superseded.contains(&previous.id) {
                    superseded.push(previous.id);
                }
                self.superseded.insert(
                    previous.id,
                    Superseded {
                        not_after: previous.not_after,
                        by: claim(),
                    },
                );
            }
        }
        // the superseded certificates lose their other addresses, too
        self.by_address
            .retain(|_, claim| !superseded.contains(&claim.id));
        superseded
    }

    /// With other trust `anchors` (a reload): forget the claims of
    /// certificates that aren't trusted anymore, e.g. blocked now, and what
    /// they superseded. They'd keep the addresses' rightful owner out until
    /// they expire, although nobody can use them.
    pub fn recheck(&mut self, anchors: &TrustAnchors, now: u64) {
        let trusted = |c: &Claim| anchors.still_trusts(&c.id, c.issuer.as_ref(), &c.key, now);
        self.by_address.retain(|_, claim| trusted(claim));
        self.superseded.retain(|_, s| trusted(&s.by));
    }

    /// Forget what expired by `now` (Unix seconds): also what a certificate
    /// superseded that has expired itself. It may expire first (a
    /// short-lived renewal of a long-lived certificate), and then nobody
    /// holds the addresses anymore: the older one counts again, as after a
    /// reload that ends the newer one's trust (see `recheck`).
    pub fn expire(&mut self, now: u64) {
        self.by_address.retain(|_, claim| now <= claim.not_after);
        self.superseded
            .retain(|_, s| now <= s.not_after && now <= s.by.not_after);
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

    fn pins(certificates: &[&Certificate]) -> TrustAnchors {
        TrustAnchors::default().with_pinned(certificates.iter().map(|c| *c.id()))
    }

    fn cert(ca: &SigningKey, addresses: &[&str], issued_at: u64) -> Certificate {
        cert_until(ca, addresses, issued_at, issued_at + 1000)
    }

    fn cert_until(
        ca: &SigningKey,
        addresses: &[&str],
        issued_at: u64,
        not_after: u64,
    ) -> Certificate {
        let key = SigningKey::generate();
        Certificate::issue(
            Tbs {
                name: "n".into(),
                addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
                groups: vec![],
                segments: vec![],
                hostnames: vec![],
                issued_at,
                not_after,
                public_key: key.public_key().clone(),
            },
            ca,
        )
    }

    #[test]
    fn newer_certificates_win() {
        let ca = SigningKey::generate();
        let mut claims = Claims::default();
        let none = TrustAnchors::default();
        let old = cert(&ca, &["fd00::1/64", "10.42.0.1/24"], 100);
        assert!(claims.allows(&old, &none));
        assert!(claims.claim(&old, &none).is_empty());
        // unrelated certificates don't interfere
        let other = cert(&ca, &["fd00::2/64"], 50);
        assert!(claims.allows(&other, &none));
        assert!(claims.claim(&other, &none).is_empty());
        // a renewal with the same addresses (and a new key) supersedes it
        let renewed = cert(&ca, &["fd00::1/64", "10.42.0.1/24"], 200);
        assert!(claims.allows(&renewed, &none));
        assert_eq!(claims.claim(&renewed, &none), [*old.id()]);
        assert!(!claims.allows(&old, &none));
        // the old one isn't trusted for anything anymore
        assert_eq!(claims.len(), (3, 1));
        // an older certificate for any of the addresses loses, too
        let stale = cert(&ca, &["10.42.0.1/24"], 150);
        assert!(!claims.allows(&stale, &none));
        // the same certificate again is fine
        assert!(claims.allows(&renewed, &none));
        assert!(claims.claim(&renewed, &none).is_empty());
    }

    #[test]
    fn overlap_in_any_address_supersedes_the_whole_certificate() {
        let ca = SigningKey::generate();
        let mut claims = Claims::default();
        let none = TrustAnchors::default();
        let a = cert(&ca, &["fd00::1/64", "10.42.0.1/24"], 100);
        claims.claim(&a, &none);
        // a newer certificate that only shares the IPv4 address
        let b = cert(&ca, &["fd00::9/64", "10.42.0.1/24"], 200);
        assert_eq!(claims.claim(&b, &none), [*a.id()]);
        // a's other address is free again, but a itself stays distrusted
        assert!(claims.allows(&cert(&ca, &["fd00::1/64"], 10), &none));
        assert!(!claims.allows(&a, &none));
    }

    #[test]
    fn certificates_of_the_same_second_dont_supersede_each_other() {
        let ca = SigningKey::generate();
        let mut claims = Claims::default();
        let none = TrustAnchors::default();
        let x = cert(&ca, &["fd00::1/64"], 100);
        let y = cert(&ca, &["fd00::1/64"], 100);
        claims.claim(&x, &none);
        assert!(claims.allows(&y, &none));
        assert!(claims.claim(&y, &none).is_empty());
        assert!(claims.allows(&x, &none) && claims.allows(&y, &none));
        // a later one supersedes the one holding the claim
        let z = cert(&ca, &["fd00::1/64"], 101);
        assert_eq!(claims.claim(&z, &none), [*y.id()]);
    }

    #[test]
    fn claims_expire_with_their_certificates() {
        let ca = SigningKey::generate();
        let mut claims = Claims::default();
        let none = TrustAnchors::default();
        let old = cert(&ca, &["fd00::1/64"], 100);
        claims.claim(&old, &none);
        claims.claim(&cert(&ca, &["fd00::1/64"], 200), &none);
        assert_eq!(claims.len(), (1, 1));
        claims.expire(1101);
        assert_eq!(claims.len(), (1, 0));
        claims.expire(1201);
        assert_eq!(claims.len(), (0, 0));
    }

    /// A certificate that expires before the one it superseded (e.g. a
    /// short-lived renewal of a long-lived one) gives the addresses back,
    /// and the older one is trusted again.
    #[test]
    fn a_superseded_certificate_counts_again_once_the_newer_one_expired() {
        let ca = SigningKey::generate();
        let mut claims = Claims::default();
        let none = TrustAnchors::default();
        let old = cert_until(&ca, &["fd00::1/64"], 100, 5000);
        let short = cert_until(&ca, &["fd00::1/64"], 200, 300);
        claims.claim(&old, &none);
        assert_eq!(claims.claim(&short, &none), [*old.id()]);
        claims.expire(300);
        assert!(!claims.allows(&old, &none));
        claims.expire(301);
        assert!(claims.allows(&old, &none));
        assert_eq!(claims.len(), (0, 0));
    }

    /// Blocking a certificate, or its key, or removing its CA, gives its
    /// addresses back.
    #[test]
    fn claims_end_with_the_trust() {
        use crate::controlplane::cert::{Blocklist, TrustAnchor};
        let (ca, other_ca) = (SigningKey::generate(), SigningKey::generate());
        let anchors = |cas: &[&SigningKey]| {
            TrustAnchors::new(cas.iter().map(|ca| TrustAnchor {
                public_key: ca.public_key().clone(),
                name: None,
                not_after: None,
            }))
        };
        let both = anchors(&[&ca, &other_ca]);
        let old = cert(&ca, &["fd00::1/64"], 100);
        let thief = cert(&other_ca, &["fd00::1/64"], 200);
        let certificates = Blocklist {
            certificates: [*thief.id()].into(),
            ..Blocklist::default()
        };
        let keys = Blocklist {
            keys: [thief.tbs().public_key.fingerprint()].into(),
            ..Blocklist::default()
        };
        for now_trusted in [
            anchors(&[&ca]),
            anchors(&[&ca, &other_ca]).with_blocklist(certificates),
            anchors(&[&ca, &other_ca]).with_blocklist(keys),
        ] {
            let mut claims = Claims::default();
            claims.claim(&old, &both);
            claims.claim(&thief, &both);
            // the same anchors change nothing
            claims.recheck(&both, 300);
            assert!(!claims.allows(&old, &both));
            claims.recheck(&now_trusted, 300);
            assert!(claims.allows(&old, &now_trusted));
            assert_eq!(claims.len(), (0, 0));
        }
        // pinned, it needs no CA
        let pinned = anchors(&[&ca]).with_pinned([*thief.id()]);
        let mut claims = Claims::default();
        claims.claim(&thief, &both);
        claims.recheck(&pinned, 300);
        assert!(!claims.allows(&old, &pinned));
    }

    #[test]
    fn pinned_certificates_win_whatever_their_issue_times() {
        let ca = SigningKey::generate();
        let mut claims = Claims::default();
        let pinned = cert(&ca, &["fd00::1/64"], 100);
        let newer = cert(&ca, &["fd00::1/64", "fd00::5/64"], 200);
        let anchors = pins(&[&pinned]);
        claims.claim(&pinned, &anchors);
        // a newer unpinned certificate can't take the address
        assert!(!claims.allows(&newer, &anchors));
        // without the pin, newest wins as usual
        let none = TrustAnchors::default();
        assert!(claims.allows(&newer, &none));
        // and the other way round: a pinned one supersedes a newer unpinned
        // one that claimed the address first
        let mut claims = Claims::default();
        claims.claim(&newer, &anchors);
        assert!(claims.allows(&pinned, &anchors));
        assert_eq!(claims.claim(&pinned, &anchors), [*newer.id()]);
        assert!(!claims.allows(&newer, &anchors));
        // the superseded one loses its other address, too
        assert!(claims.allows(&cert(&ca, &["fd00::5/64"], 10), &anchors));
    }

    #[test]
    fn among_pinned_certificates_the_newest_wins() {
        let ca = SigningKey::generate();
        let mut claims = Claims::default();
        let old = cert(&ca, &["fd00::1/64"], 100);
        let renewed = cert(&ca, &["fd00::1/64"], 200);
        let anchors = pins(&[&old, &renewed]);
        claims.claim(&old, &anchors);
        assert_eq!(claims.claim(&renewed, &anchors), [*old.id()]);
        assert!(!claims.allows(&old, &anchors));
    }

    #[test]
    fn pins_changed_by_a_reload_take_effect() {
        let ca = SigningKey::generate();
        let mut claims = Claims::default();
        let none = TrustAnchors::default();
        let old = cert(&ca, &["fd00::1/64"], 100);
        let new = cert(&ca, &["fd00::1/64"], 200);
        claims.claim(&old, &none);
        assert_eq!(claims.claim(&new, &none), [*old.id()]);
        // pinning the superseded certificate brings it back, and it wins
        let anchors = pins(&[&old]);
        assert!(claims.allows(&old, &anchors));
        assert_eq!(claims.claim(&old, &anchors), [*new.id()]);
        assert!(!claims.allows(&new, &anchors));
        // removing the pin again: newest wins again
        assert!(claims.allows(&new, &none));
        assert_eq!(claims.claim(&new, &none), [*old.id()]);
        assert!(!claims.allows(&old, &none));
    }
}
