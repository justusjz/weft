//! Symmetric AEAD abstraction for data packets.
//!
//! The algorithm is chosen per tunnel during the handshake. Dispatch is a
//! plain enum match, so adding an algorithm (e.g. AES-256-GCM) means adding
//! one variant to `AeadAlgorithm` and `AeadKey`, without making the rest of
//! the data plane generic.

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Tag, aead::inout::InOutBuf};

pub const KEY_LEN: usize = 32;
pub const TAG_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadAlgorithm {
    ChaCha20Poly1305,
}

impl AeadAlgorithm {
    /// Expand raw key material into a ready-to-use key.
    pub fn key(self, key: &[u8; KEY_LEN]) -> AeadKey {
        match self {
            AeadAlgorithm::ChaCha20Poly1305 => {
                AeadKey::ChaCha20Poly1305(ChaCha20Poly1305::new(key.into()))
            }
        }
    }

    /// The maximum number of packets that may be encrypted under one key,
    /// given the largest ciphertext the sender produces. ChaCha20-Poly1305
    /// has no practical limit, so this is effectively the counter space
    /// (capped at 2^63, so a counter can never wrap around).
    pub fn max_packets(self, _max_ciphertext_len: usize) -> u64 {
        match self {
            AeadAlgorithm::ChaCha20Poly1305 => 1 << 63,
        }
    }

    /// The maximum number of failed decryptions per key, after which the
    /// key must not be used anymore.
    pub fn max_failed_decryptions(self) -> u64 {
        match self {
            AeadAlgorithm::ChaCha20Poly1305 => 1 << 36,
        }
    }
}

/// An expanded key. Key material is zeroized on drop.
pub enum AeadKey {
    ChaCha20Poly1305(ChaCha20Poly1305),
}

#[derive(Debug, PartialEq, Eq)]
pub struct AuthError;

/// The 12-byte nonce: 4 zero bytes followed by the little-endian counter.
fn nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

impl AeadKey {
    /// Encrypt `payload` in place, authenticating `header` as associated
    /// data. Returns the authentication tag.
    pub fn seal(&self, counter: u64, header: &[u8], payload: &mut [u8]) -> [u8; TAG_LEN] {
        match self {
            AeadKey::ChaCha20Poly1305(cipher) => cipher
                .encrypt_inout_detached(&nonce(counter).into(), header, InOutBuf::from(payload))
                // only fails for payloads beyond ChaCha's 256 GiB message limit
                .expect("payload too long")
                .into(),
        }
    }

    /// Decrypt `payload` in place, verifying `tag` and the associated data
    /// `header`. On failure, the contents of `payload` are unspecified.
    pub fn open(
        &self,
        counter: u64,
        header: &[u8],
        payload: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), AuthError> {
        match self {
            AeadKey::ChaCha20Poly1305(cipher) => cipher
                .decrypt_inout_detached(
                    &nonce(counter).into(),
                    header,
                    InOutBuf::from(payload),
                    &Tag::from(*tag),
                )
                .map_err(|_| AuthError),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> AeadKey {
        AeadAlgorithm::ChaCha20Poly1305.key(&[7u8; KEY_LEN])
    }

    #[test]
    fn roundtrip() {
        let k = key();
        let header = [1u8; 16];
        let mut data = *b"hello, weft";
        let tag = k.seal(42, &header, &mut data);
        assert_ne!(&data, b"hello, weft");
        k.open(42, &header, &mut data, &tag).unwrap();
        assert_eq!(&data, b"hello, weft");
    }

    #[test]
    fn rejects_wrong_counter_header_tag_or_key() {
        let k = key();
        let header = [1u8; 16];
        let mut data = *b"hello, weft";
        let tag = k.seal(42, &header, &mut data);

        let mut d = data;
        assert_eq!(k.open(43, &header, &mut d, &tag), Err(AuthError));
        let mut d = data;
        let mut h = header;
        h[1] ^= 1;
        assert_eq!(k.open(42, &h, &mut d, &tag), Err(AuthError));
        let mut d = data;
        let mut t = tag;
        t[0] ^= 1;
        assert_eq!(k.open(42, &header, &mut d, &t), Err(AuthError));
        let mut d = data;
        let other = AeadAlgorithm::ChaCha20Poly1305.key(&[8u8; KEY_LEN]);
        assert_eq!(other.open(42, &header, &mut d, &tag), Err(AuthError));
    }

    /// The nonce is 4 zero bytes followed by the little-endian counter.
    #[test]
    fn nonce_layout() {
        assert_eq!(
            nonce(0x0102_0304_0506_0708),
            [0, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1]
        );
    }
}
