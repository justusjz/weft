//! Symmetric AEAD abstraction for data packets.
//!
//! The algorithm is chosen per tunnel during the handshake. Dispatch is a
//! plain enum match, so adding an algorithm (e.g. AES-256-GCM) means adding
//! one variant to `AeadAlgorithm` and `AeadKey`, without making the rest of
//! the data plane generic.
//!
//! The implementation comes from aws-lc-rs (AWS-LC's assembly), which in our
//! benchmarks is about 3.6 times as fast as RustCrypto's ChaCha20-Poly1305
//! for 1400-byte packets.

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};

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
            AeadAlgorithm::ChaCha20Poly1305 => AeadKey::ChaCha20Poly1305(LessSafeKey::new(
                UnboundKey::new(&CHACHA20_POLY1305, key).expect("valid key length"),
            )),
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

/// An expanded key. The key material lives inside AWS-LC, which clears it
/// when the key is freed.
pub enum AeadKey {
    ChaCha20Poly1305(LessSafeKey),
}

#[derive(Debug, PartialEq, Eq)]
pub struct AuthError;

/// The 12-byte nonce: 4 zero bytes followed by the little-endian counter.
fn nonce_bytes(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

fn nonce(counter: u64) -> Nonce {
    Nonce::assume_unique_for_key(nonce_bytes(counter))
}

impl AeadKey {
    /// Encrypt `payload` in place, authenticating `header` as associated
    /// data. Returns the authentication tag.
    pub fn seal(&self, counter: u64, header: &[u8], payload: &mut [u8]) -> [u8; TAG_LEN] {
        match self {
            AeadKey::ChaCha20Poly1305(key) => {
                let tag = key
                    .seal_in_place_separate_tag(nonce(counter), Aad::from(header), payload)
                    // only fails for absurdly long payloads
                    .expect("payload too long");
                tag.as_ref().try_into().unwrap()
            }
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
            AeadKey::ChaCha20Poly1305(key) => key
                .open_in_place_separate_tag(nonce(counter), Aad::from(header), tag, payload)
                .map(|_| ())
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

    /// RFC 8439 section 2.8.2: AEAD_CHACHA20_POLY1305 test vector. Its nonce
    /// doesn't follow our layout, so the backend is called directly.
    #[test]
    fn rfc8439_test_vector() {
        let key: Vec<u8> = (0x80..0xa0).collect();
        let key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &key).unwrap());
        let nonce = [
            0x07, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let mut data = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec();
        let tag = key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut data,
            )
            .unwrap();
        assert_eq!(
            &data[..16],
            &[
                0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef,
                0x7e, 0xc2
            ]
        );
        assert_eq!(
            tag.as_ref(),
            &[
                0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
                0x06, 0x91
            ]
        );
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
            nonce_bytes(0x0102_0304_0506_0708),
            [0, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1]
        );
    }
}
