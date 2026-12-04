//! Stateless cookies, demanded by a responder under load.
//!
//! A cookie is HMAC-SHA256 (truncated to 16 bytes) over the initiator's
//! address and the handshake ID, keyed with a random secret that rotates
//! every two minutes. The current and the previous secret are accepted, so
//! a cookie stays valid for two to four minutes. How cookies are computed is
//! private to the responder; the initiator only echoes them.

use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use aws_lc_rs::{constant_time, hmac, rand};
use zeroize::Zeroizing;

use crate::controlplane::packet::{Cookie, HandshakeId};

const ROTATION: Duration = Duration::from_secs(120);

pub struct CookieJar {
    current: hmac::Key,
    previous: hmac::Key,
    rotated_at: Instant,
}

fn random_key() -> hmac::Key {
    let mut secret = Zeroizing::new([0u8; 32]);
    rand::fill(&mut secret[..]).expect("system randomness unavailable");
    hmac::Key::new(hmac::HMAC_SHA256, &secret[..])
}

fn compute(key: &hmac::Key, addr: SocketAddr, handshake_id: &HandshakeId) -> Cookie {
    let ip = match addr.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    };
    let mut ctx = hmac::Context::with_key(key);
    ctx.update(&ip.octets());
    ctx.update(&addr.port().to_le_bytes());
    ctx.update(handshake_id);
    ctx.sign().as_ref()[..16].try_into().unwrap()
}

impl CookieJar {
    pub fn new(now: Instant) -> CookieJar {
        CookieJar {
            current: random_key(),
            previous: random_key(),
            rotated_at: now,
        }
    }

    fn rotate(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.rotated_at);
        if elapsed >= 2 * ROTATION {
            // both secrets are stale
            self.current = random_key();
            self.previous = random_key();
            self.rotated_at = now;
        } else if elapsed >= ROTATION {
            self.previous = std::mem::replace(&mut self.current, random_key());
            self.rotated_at = now;
        }
    }

    /// The cookie for a handshake from `addr`.
    pub fn make(&mut self, now: Instant, addr: SocketAddr, handshake_id: &HandshakeId) -> Cookie {
        self.rotate(now);
        compute(&self.current, addr, handshake_id)
    }

    /// Whether `cookie` is valid for a handshake from `addr`.
    pub fn check(
        &mut self,
        now: Instant,
        addr: SocketAddr,
        handshake_id: &HandshakeId,
        cookie: &Cookie,
    ) -> bool {
        self.rotate(now);
        [&self.current, &self.previous].into_iter().any(|key| {
            constant_time::verify_slices_are_equal(&compute(key, addr, handshake_id), cookie)
                .is_ok()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr() -> SocketAddr {
        "[2001:db8::1]:4242".parse().unwrap()
    }

    #[test]
    fn valid_cookie_is_accepted() {
        let now = Instant::now();
        let mut jar = CookieJar::new(now);
        let cookie = jar.make(now, addr(), &[1; 8]);
        assert!(jar.check(now, addr(), &[1; 8], &cookie));
    }

    #[test]
    fn bound_to_address_and_handshake() {
        let now = Instant::now();
        let mut jar = CookieJar::new(now);
        let cookie = jar.make(now, addr(), &[1; 8]);
        assert!(!jar.check(now, "[2001:db8::1]:4243".parse().unwrap(), &[1; 8], &cookie));
        assert!(!jar.check(now, "[2001:db8::2]:4242".parse().unwrap(), &[1; 8], &cookie));
        assert!(!jar.check(now, addr(), &[2; 8], &cookie));
        assert!(!jar.check(now, addr(), &[1; 8], &[0; 16]));
    }

    #[test]
    fn ipv4_and_mapped_addresses_are_the_same() {
        let now = Instant::now();
        let mut jar = CookieJar::new(now);
        let cookie = jar.make(now, "10.0.0.1:1".parse().unwrap(), &[1; 8]);
        assert!(jar.check(
            now,
            "[::ffff:10.0.0.1]:1".parse().unwrap(),
            &[1; 8],
            &cookie
        ));
    }

    #[test]
    fn expires_after_two_rotations() {
        let start = Instant::now();
        let mut jar = CookieJar::new(start);
        let cookie = jar.make(start, addr(), &[1; 8]);
        // still valid after one rotation
        let t = start + ROTATION + Duration::from_secs(1);
        assert!(jar.check(t, addr(), &[1; 8], &cookie));
        // gone after the next one
        let t = t + ROTATION;
        assert!(!jar.check(t, addr(), &[1; 8], &cookie));
    }
}
