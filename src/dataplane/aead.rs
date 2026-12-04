//! Symmetric AEAD abstraction for data packets.
//!
//! The algorithm is chosen per tunnel during the handshake. Dispatch is a
//! plain enum match, so adding an algorithm means adding one variant to
//! `AeadAlgorithm`, without making the rest of the data plane generic.
//!
//! The implementation comes from aws-lc-rs (AWS-LC's assembly), which in our
//! benchmarks is about 3.6 times as fast as RustCrypto's ChaCha20-Poly1305
//! for 1400-byte packets. AES-256-GCM is only used with hardware support
//! (see `AeadAlgorithm::hardware_supported`): in software it is slower than
//! ChaCha20-Poly1305, and not constant-time.

use aws_lc_rs::aead::{AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};

pub const KEY_LEN: usize = 32;
pub const TAG_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadAlgorithm {
    ChaCha20Poly1305,
    Aes256Gcm,
}

/// AES-GCM may encrypt at most this many AES blocks under one key, which
/// keeps the confidentiality bound at 2^-57.
const AES_GCM_MAX_BLOCKS: u64 = 1 << 36;

impl AeadAlgorithm {
    pub const ALL: [AeadAlgorithm; 2] = [AeadAlgorithm::Aes256Gcm, AeadAlgorithm::ChaCha20Poly1305];

    /// The identifier on the wire.
    pub fn id(self) -> u16 {
        match self {
            AeadAlgorithm::ChaCha20Poly1305 => 1,
            AeadAlgorithm::Aes256Gcm => 2,
        }
    }

    pub fn from_id(id: u16) -> Option<AeadAlgorithm> {
        AeadAlgorithm::ALL.into_iter().find(|a| a.id() == id)
    }

    /// The name in the configuration.
    pub fn name(self) -> &'static str {
        match self {
            AeadAlgorithm::ChaCha20Poly1305 => "chacha20-poly1305",
            AeadAlgorithm::Aes256Gcm => "aes-256-gcm",
        }
    }

    pub fn from_name(name: &str) -> Option<AeadAlgorithm> {
        AeadAlgorithm::ALL.into_iter().find(|a| a.name() == name)
    }

    /// Whether this CPU runs the algorithm in hardware. AES-GCM needs AES
    /// and carry-less multiplication instructions.
    pub fn hardware_supported(self) -> bool {
        match self {
            AeadAlgorithm::ChaCha20Poly1305 => true,
            AeadAlgorithm::Aes256Gcm => {
                #[cfg(target_arch = "x86_64")]
                {
                    std::arch::is_x86_feature_detected!("aes")
                        && std::arch::is_x86_feature_detected!("pclmulqdq")
                }
                #[cfg(target_arch = "aarch64")]
                {
                    std::arch::is_aarch64_feature_detected!("aes")
                        && std::arch::is_aarch64_feature_detected!("pmull")
                }
                #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                {
                    false
                }
            }
        }
    }

    /// The AEADs offered and accepted by default, in order of preference:
    /// AES-256-GCM first if the CPU supports it.
    pub fn defaults() -> Vec<AeadAlgorithm> {
        AeadAlgorithm::ALL
            .into_iter()
            .filter(|a| a.hardware_supported())
            .collect()
    }

    /// Expand raw key material into a ready-to-use key.
    pub fn key(self, key: &[u8; KEY_LEN]) -> AeadKey {
        let algorithm = match self {
            AeadAlgorithm::ChaCha20Poly1305 => &CHACHA20_POLY1305,
            AeadAlgorithm::Aes256Gcm => &AES_256_GCM,
        };
        AeadKey(LessSafeKey::new(
            UnboundKey::new(algorithm, key).expect("valid key length"),
        ))
    }

    /// The maximum number of packets that may be encrypted under one key,
    /// given the largest ciphertext (including the tag) the sender
    /// produces. ChaCha20-Poly1305 has no practical limit, so this is
    /// effectively the counter space (capped at 2^63, so a counter can
    /// never wrap around). For AES-GCM, every packet uses one AES block per
    /// 16 bytes of plaintext, plus one for the tag.
    pub fn max_packets(self, max_ciphertext_len: usize) -> u64 {
        match self {
            AeadAlgorithm::ChaCha20Poly1305 => 1 << 63,
            AeadAlgorithm::Aes256Gcm => {
                let plaintext = max_ciphertext_len.saturating_sub(TAG_LEN);
                AES_GCM_MAX_BLOCKS / (plaintext.div_ceil(16) as u64 + 1)
            }
        }
    }

    /// The maximum number of failed decryptions per key, after which the
    /// key must not be used anymore.
    pub fn max_failed_decryptions(self) -> u64 {
        match self {
            AeadAlgorithm::ChaCha20Poly1305 => 1 << 36,
            AeadAlgorithm::Aes256Gcm => 1 << 52,
        }
    }
}

/// An expanded key. The key material lives inside AWS-LC, which clears it
/// when the key is freed.
pub struct AeadKey(LessSafeKey);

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
        let tag = self
            .0
            .seal_in_place_separate_tag(nonce(counter), Aad::from(header), payload)
            // only fails for absurdly long payloads
            .expect("payload too long");
        tag.as_ref().try_into().unwrap()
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
        self.0
            .open_in_place_separate_tag(nonce(counter), Aad::from(header), tag, payload)
            .map(|_| ())
            .map_err(|_| AuthError)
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
        for algorithm in AeadAlgorithm::ALL {
            let k = algorithm.key(&[7u8; KEY_LEN]);
            let header = [1u8; 16];
            let mut data = *b"hello, weft";
            let tag = k.seal(42, &header, &mut data);
            assert_ne!(&data, b"hello, weft");
            k.open(42, &header, &mut data, &tag).unwrap();
            assert_eq!(&data, b"hello, weft");
            // the other algorithm with the same key can't open it
            let other = AeadAlgorithm::ALL
                .into_iter()
                .find(|&a| a != algorithm)
                .unwrap();
            let mut d = data;
            assert_eq!(
                other.key(&[7u8; KEY_LEN]).open(42, &header, &mut d, &tag),
                Err(AuthError)
            );
        }
    }

    /// Test case 16 from McGrew & Viega, "The Galois/Counter Mode of
    /// Operation" (AES-256, with associated data). Its nonce doesn't follow
    /// our layout, so the backend is called directly.
    #[test]
    fn aes_gcm_test_vector() {
        let key = hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        let iv: [u8; 12] = hex("cafebabefacedbaddecaf888").try_into().unwrap();
        let aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let mut data = hex(concat!(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72",
            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
        ));
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).unwrap());
        let tag = key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(iv),
                Aad::from(&aad),
                &mut data,
            )
            .unwrap();
        assert_eq!(
            data,
            hex(concat!(
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa",
                "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
            ))
        );
        assert_eq!(tag.as_ref(), &hex("76fc6ece0f4e1768cddf8853bb2d551b")[..]);
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn ids_and_names() {
        for a in AeadAlgorithm::ALL {
            assert_eq!(AeadAlgorithm::from_id(a.id()), Some(a));
            assert_eq!(AeadAlgorithm::from_name(a.name()), Some(a));
        }
        assert_eq!(AeadAlgorithm::from_id(3), None);
        assert_eq!(AeadAlgorithm::from_name("aes-128-gcm"), None);
        let defaults = AeadAlgorithm::defaults();
        assert_eq!(defaults.last(), Some(&AeadAlgorithm::ChaCha20Poly1305));
    }

    #[test]
    fn aes_gcm_packet_limit() {
        // 1420-byte MTU: 89 blocks of plaintext plus one for the tag
        let limit = AeadAlgorithm::Aes256Gcm.max_packets(1420 + TAG_LEN);
        assert_eq!(limit, (1u64 << 36) / 90);
        // 64 KiB ciphertexts: 4095 + 1 blocks
        assert_eq!(AeadAlgorithm::Aes256Gcm.max_packets(65_536), 1 << 24);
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
