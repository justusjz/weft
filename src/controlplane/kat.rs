//! Helpers for known-answer tests (only built for tests).

use std::convert::Infallible;

use aws_lc_rs::digest;

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decode hex, ignoring whitespace (for values split across lines).
pub fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

pub fn sha256(bytes: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, bytes).as_ref())
}

/// The NIST AES-256 CTR DRBG used to generate the official known-answer
/// test vectors (`rng.c` in the NIST PQC submission package).
pub struct NistDrbg {
    key: [u8; 32],
    v: [u8; 16],
}

impl NistDrbg {
    pub fn new(seed: &[u8; 48]) -> NistDrbg {
        let mut drbg = NistDrbg {
            key: [0; 32],
            v: [0; 16],
        };
        drbg.update(Some(seed));
        drbg
    }

    /// `randombytes()` of `rng.c`: each call starts at a fresh block and
    /// updates the state afterwards.
    pub fn randombytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(16) {
            let block = self.block();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        self.update(None);
    }

    fn block(&mut self) -> [u8; 16] {
        use aws_lc_rs::cipher::{AES_256, EncryptingKey, UnboundCipherKey};
        for byte in self.v.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
        let key = EncryptingKey::ecb(UnboundCipherKey::new(&AES_256, &self.key).unwrap()).unwrap();
        let mut block = self.v;
        key.encrypt(&mut block).unwrap();
        block
    }

    fn update(&mut self, provided: Option<&[u8; 48]>) {
        let mut temp = [0u8; 48];
        for chunk in temp.chunks_mut(16) {
            chunk.copy_from_slice(&self.block());
        }
        if let Some(provided) = provided {
            temp.iter_mut().zip(provided).for_each(|(t, p)| *t ^= p);
        }
        self.key.copy_from_slice(&temp[..32]);
        self.v.copy_from_slice(&temp[32..]);
    }
}

impl rand_core::TryRng for NistDrbg {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unimplemented!("KEMs only use fill_bytes")
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unimplemented!("KEMs only use fill_bytes")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.randombytes(dst);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for NistDrbg {}
