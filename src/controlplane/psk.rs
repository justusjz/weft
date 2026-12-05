//! Pre-shared keys (see `docs/wire-format.md`, "Pre-Shared Keys").

use aws_lc_rs::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

pub const PSK_LEN: usize = 32;
pub const PSK_ID_LEN: usize = 8;
const ID_CONTEXT: &[u8] = b"weft psk id";

/// A network's pre-shared key, with its ID. The key is wiped when dropped.
pub struct Psk {
    key: Zeroizing<[u8; PSK_LEN]>,
    id: [u8; PSK_ID_LEN],
}

impl Psk {
    pub fn new(key: Zeroizing<[u8; PSK_LEN]>) -> Psk {
        // in a buffer that is wiped (aws-lc-rs' incremental contexts aren't,
        // and the key would stay in their unprocessed block)
        let mut input = Zeroizing::new([0u8; ID_CONTEXT.len() + PSK_LEN]);
        input[..ID_CONTEXT.len()].copy_from_slice(ID_CONTEXT);
        input[ID_CONTEXT.len()..].copy_from_slice(&key[..]);
        let hash = digest::digest(&digest::SHA256, &input[..]);
        let id = hash.as_ref()[..PSK_ID_LEN].try_into().unwrap();
        Psk { key, id }
    }

    pub fn generate() -> Psk {
        let mut key = Zeroizing::new([0u8; PSK_LEN]);
        SystemRandom::new()
            .fill(&mut key[..])
            .expect("the system's random number generator failed");
        Psk::new(key)
    }

    pub fn key(&self) -> &[u8; PSK_LEN] {
        &self.key
    }

    /// The ID sent in message 1: the first 8 bytes of
    /// SHA-256("weft psk id" || key).
    pub fn id(&self) -> &[u8; PSK_ID_LEN] {
        &self.id
    }

    pub fn duplicate(&self) -> Psk {
        Psk {
            key: self.key.clone(),
            id: self.id,
        }
    }
}

/// A node's PSK configuration.
#[derive(Default)]
pub struct PskConfig {
    /// The PSK sent in handshakes we start.
    pub send: Option<Psk>,
    /// The PSKs accepted in handshakes peers start (including `send`).
    pub accepted: Vec<Psk>,
    /// Never complete a handshake without a PSK.
    pub require: bool,
}

impl PskConfig {
    /// The accepted PSK with this ID.
    pub fn find(&self, id: &[u8]) -> Option<&Psk> {
        self.accepted.iter().find(|p| p.id[..] == *id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_known_answer() {
        // computed independently with Python's hashlib
        let psk = Psk::new(Zeroizing::new([7u8; PSK_LEN]));
        let hex: String = psk.id().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, ID_OF_SEVENS);
    }

    #[test]
    fn generated_keys_differ() {
        assert_ne!(Psk::generate().key(), Psk::generate().key());
    }

    const ID_OF_SEVENS: &str = "9243ed71b00540f4";
}
