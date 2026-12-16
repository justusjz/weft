//! Tokens: the responder's proof that the initiator receives packets at an
//! endpoint (see "Tokens" in docs/wire-format.md).
//!
//! A token is HMAC-SHA256 (truncated to 16 bytes) over the endpoint and the
//! handshake ID, keyed with a random secret that rotates every two minutes.
//! The current and the previous secret are accepted, so a token can start
//! a handshake for two to four minutes. It is never zero, which means "no
//! token". How tokens are computed is private to the responder; the
//! initiator only echoes them.

use std::time::{Duration, Instant};

use aws_lc_rs::{constant_time, hmac, rand};
use zeroize::Zeroizing;

use crate::{
    controlplane::packet::{HandshakeId, NO_TOKEN, Token},
    dataplane::endpoint::Endpoint,
};

const ROTATION: Duration = Duration::from_secs(120);

pub struct TokenJar {
    current: hmac::Key,
    previous: hmac::Key,
    rotated_at: Instant,
}

fn random_key() -> hmac::Key {
    let mut secret = Zeroizing::new([0u8; 32]);
    rand::fill(&mut secret[..]).expect("system randomness unavailable");
    hmac::Key::new(hmac::HMAC_SHA256, &secret[..])
}

fn compute(key: &hmac::Key, endpoint: &Endpoint, handshake_id: &HandshakeId) -> Token {
    let mut ctx = hmac::Context::with_key(key);
    match endpoint {
        // the remote address only: the local one doesn't change who
        // receives our packets
        Endpoint::Udp(udp) => {
            let ip = match udp.remote.ip() {
                std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                std::net::IpAddr::V6(v6) => v6,
            };
            ctx.update(&[0]);
            ctx.update(&ip.octets());
            ctx.update(&udp.remote.port().to_le_bytes());
        }
        Endpoint::Stream(id) => {
            ctx.update(&[2]);
            ctx.update(&id.0.to_le_bytes());
        }
        Endpoint::Relay { relay, peer } => {
            ctx.update(&[1]);
            ctx.update(&relay.octets());
            ctx.update(&peer.octets());
        }
    }
    ctx.update(handshake_id);
    let mut token: Token = ctx.sign().as_ref()[..16].try_into().unwrap();
    if token == NO_TOKEN {
        token[15] = 1;
    }
    token
}

impl TokenJar {
    pub fn new(now: Instant) -> TokenJar {
        TokenJar {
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

    /// The token for a handshake at `endpoint`.
    pub fn make(&mut self, now: Instant, endpoint: &Endpoint, handshake_id: &HandshakeId) -> Token {
        self.rotate(now);
        compute(&self.current, endpoint, handshake_id)
    }

    /// Whether `token` is valid for a handshake at `endpoint`.
    pub fn check(
        &mut self,
        now: Instant,
        endpoint: &Endpoint,
        handshake_id: &HandshakeId,
        token: &Token,
    ) -> bool {
        self.rotate(now);
        [&self.current, &self.previous].into_iter().any(|key| {
            constant_time::verify_slices_are_equal(&compute(key, endpoint, handshake_id), token)
                .is_ok()
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr};

    use super::*;

    fn addr() -> Endpoint {
        "[2001:db8::1]:4242".parse::<SocketAddr>().unwrap().into()
    }

    fn udp(s: &str) -> Endpoint {
        s.parse::<SocketAddr>().unwrap().into()
    }

    #[test]
    fn valid_token_is_accepted() {
        let now = Instant::now();
        let mut jar = TokenJar::new(now);
        let token = jar.make(now, &addr(), &[1; 8]);
        assert_ne!(token, NO_TOKEN);
        assert!(jar.check(now, &addr(), &[1; 8], &token));
    }

    #[test]
    fn bound_to_endpoint_and_handshake() {
        let now = Instant::now();
        let mut jar = TokenJar::new(now);
        let token = jar.make(now, &addr(), &[1; 8]);
        assert!(!jar.check(now, &udp("[2001:db8::1]:4243"), &[1; 8], &token));
        assert!(!jar.check(now, &udp("[2001:db8::2]:4242"), &[1; 8], &token));
        assert!(!jar.check(now, &addr(), &[2; 8], &token));
        assert!(!jar.check(now, &addr(), &[1; 8], &NO_TOKEN));
        // relayed endpoints: bound to relay and sender
        let relayed = |relay: &str, peer: &str| Endpoint::Relay {
            relay: relay.parse().unwrap(),
            peer: peer.parse().unwrap(),
        };
        let token = jar.make(now, &relayed("fd00::1", "fd00::2"), &[1; 8]);
        assert!(jar.check(now, &relayed("fd00::1", "fd00::2"), &[1; 8], &token));
        assert!(!jar.check(now, &relayed("fd00::1", "fd00::3"), &[1; 8], &token));
        assert!(!jar.check(now, &relayed("fd00::3", "fd00::2"), &[1; 8], &token));
    }

    #[test]
    fn local_address_doesnt_matter() {
        let now = Instant::now();
        let mut jar = TokenJar::new(now);
        let remote: SocketAddr = "[2001:db8::1]:4242".parse().unwrap();
        let local: IpAddr = "2001:db8::9".parse().unwrap();
        let token = jar.make(now, &Endpoint::new(remote, Some(local)), &[1; 8]);
        assert!(jar.check(now, &remote.into(), &[1; 8], &token));
    }

    #[test]
    fn ipv4_and_mapped_addresses_are_the_same() {
        let now = Instant::now();
        let mut jar = TokenJar::new(now);
        let token = jar.make(now, &udp("10.0.0.1:1"), &[1; 8]);
        assert!(jar.check(now, &udp("[::ffff:10.0.0.1]:1"), &[1; 8], &token));
    }

    #[test]
    fn expires_after_two_rotations() {
        let start = Instant::now();
        let mut jar = TokenJar::new(start);
        let token = jar.make(start, &addr(), &[1; 8]);
        // still valid after one rotation
        let t = start + ROTATION + Duration::from_secs(1);
        assert!(jar.check(t, &addr(), &[1; 8], &token));
        // gone after the next one
        let t = t + ROTATION;
        assert!(!jar.check(t, &addr(), &[1; 8], &token));
    }
}
