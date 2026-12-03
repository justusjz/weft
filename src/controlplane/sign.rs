//! Signature algorithms (see `docs/wire-format.md`, "Algorithms").
//!
//! The algorithm is a property of the public key; signatures carry no
//! algorithm identifier. Every signature covers a context string followed by
//! the signed data, so that a signature made for one purpose is never valid
//! for another.

use aws_lc_rs::{
    digest, rand,
    signature::{
        ED25519, Ed25519KeyPair, KeyPair, ML_DSA_44, ML_DSA_44_SIGNING, PqdsaKeyPair,
        UnparsedPublicKey,
    },
};
use zeroize::Zeroizing;

/// ML-DSA-44 and Ed25519: keys and signatures are concatenated, and both
/// signatures must verify.
pub const MLDSA44_ED25519: u16 = 1;

const MLDSA44_PUBLIC_KEY_LEN: usize = 1312;
const MLDSA44_SIGNATURE_LEN: usize = 2420;
const ED25519_PUBLIC_KEY_LEN: usize = 32;
const ED25519_SIGNATURE_LEN: usize = 64;
const SEED_LEN: usize = 32;

pub type Fingerprint = [u8; 32];

#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    UnknownAlgorithm,
    InvalidKey,
}

/// A public key together with its signature algorithm.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PublicKey {
    algorithm: u16,
    key: Vec<u8>,
}

impl PublicKey {
    /// Accept a public key of a known algorithm with the right length.
    pub fn new(algorithm: u16, key: Vec<u8>) -> Result<PublicKey, KeyError> {
        match algorithm {
            MLDSA44_ED25519 if key.len() == MLDSA44_PUBLIC_KEY_LEN + ED25519_PUBLIC_KEY_LEN => {
                Ok(PublicKey { algorithm, key })
            }
            MLDSA44_ED25519 => Err(KeyError::InvalidKey),
            _ => Err(KeyError::UnknownAlgorithm),
        }
    }

    pub fn algorithm(&self) -> u16 {
        self.algorithm
    }

    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// `SHA-256(algorithm as 2 bytes little-endian || key)`. Only a lookup
    /// key: security rests on verifying signatures with the key itself.
    pub fn fingerprint(&self) -> Fingerprint {
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(&self.algorithm.to_le_bytes());
        ctx.update(&self.key);
        ctx.finish().as_ref().try_into().unwrap()
    }

    /// Verify `signature` over `context || data`.
    #[must_use]
    pub fn verify(&self, context: &[u8], data: &[u8], signature: &[u8]) -> bool {
        let message = [context, data].concat();
        match self.algorithm {
            MLDSA44_ED25519 => {
                if signature.len() != MLDSA44_SIGNATURE_LEN + ED25519_SIGNATURE_LEN {
                    return false;
                }
                let (mldsa_key, ed_key) = self.key.split_at(MLDSA44_PUBLIC_KEY_LEN);
                let (mldsa_sig, ed_sig) = signature.split_at(MLDSA44_SIGNATURE_LEN);
                // both must verify
                let mldsa = UnparsedPublicKey::new(&ML_DSA_44, mldsa_key)
                    .verify(&message, mldsa_sig)
                    .is_ok();
                let ed = UnparsedPublicKey::new(&ED25519, ed_key)
                    .verify(&message, ed_sig)
                    .is_ok();
                mldsa && ed
            }
            _ => false,
        }
    }
}

/// A private signing key. The key material is two 32-byte seeds (ML-DSA-44
/// and Ed25519), which are zeroized on drop.
pub struct SigningKey {
    seeds: Zeroizing<[u8; 2 * SEED_LEN]>,
    mldsa: PqdsaKeyPair,
    ed25519: Ed25519KeyPair,
    public_key: PublicKey,
}

impl SigningKey {
    /// Generate a new key for the default algorithm.
    pub fn generate() -> SigningKey {
        let mut seeds = Zeroizing::new([0u8; 2 * SEED_LEN]);
        rand::fill(seeds.as_mut()).expect("system randomness unavailable");
        Self::from_seeds(MLDSA44_ED25519, &seeds[..]).expect("freshly generated key")
    }

    /// Reconstruct a key from its algorithm and seeds (as from `seeds`).
    pub fn from_seeds(algorithm: u16, seeds: &[u8]) -> Result<SigningKey, KeyError> {
        if algorithm != MLDSA44_ED25519 {
            return Err(KeyError::UnknownAlgorithm);
        }
        let seeds: [u8; 2 * SEED_LEN] = seeds.try_into().map_err(|_| KeyError::InvalidKey)?;
        let seeds = Zeroizing::new(seeds);
        let mldsa = PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &seeds[..SEED_LEN])
            .map_err(|_| KeyError::InvalidKey)?;
        let ed25519 = Ed25519KeyPair::from_seed_unchecked(&seeds[SEED_LEN..])
            .map_err(|_| KeyError::InvalidKey)?;
        let key = [mldsa.public_key().as_ref(), ed25519.public_key().as_ref()].concat();
        let public_key = PublicKey::new(algorithm, key)?;
        Ok(SigningKey {
            seeds,
            mldsa,
            ed25519,
            public_key,
        })
    }

    /// The secret seeds, for storing the key.
    pub fn seeds(&self) -> &[u8] {
        &self.seeds[..]
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Sign `context || data`.
    pub fn sign(&self, context: &[u8], data: &[u8]) -> Vec<u8> {
        let message = [context, data].concat();
        let mut signature = vec![0u8; MLDSA44_SIGNATURE_LEN + ED25519_SIGNATURE_LEN];
        let len = self
            .mldsa
            .sign(&message, &mut signature[..MLDSA44_SIGNATURE_LEN])
            .expect("ML-DSA signing failed");
        assert_eq!(len, MLDSA44_SIGNATURE_LEN);
        signature[MLDSA44_SIGNATURE_LEN..].copy_from_slice(self.ed25519.sign(&message).as_ref());
        signature
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let key = SigningKey::generate();
        let sig = key.sign(b"ctx", b"data");
        assert_eq!(sig.len(), MLDSA44_SIGNATURE_LEN + ED25519_SIGNATURE_LEN);
        assert!(key.public_key().verify(b"ctx", b"data", &sig));
    }

    #[test]
    fn context_and_data_are_both_covered() {
        let key = SigningKey::generate();
        let sig = key.sign(b"ctx", b"data");
        let pk = key.public_key();
        assert!(!pk.verify(b"other", b"data", &sig));
        assert!(!pk.verify(b"ctx", b"datb", &sig));
        let other = SigningKey::generate();
        assert!(!other.public_key().verify(b"ctx", b"data", &sig));
    }

    #[test]
    fn both_halves_must_verify() {
        let key = SigningKey::generate();
        let sig = key.sign(b"ctx", b"data");
        // break only the ML-DSA part, then only the Ed25519 part
        for at in [10, MLDSA44_SIGNATURE_LEN + 10] {
            let mut bad = sig.clone();
            bad[at] ^= 1;
            assert!(!key.public_key().verify(b"ctx", b"data", &bad), "byte {at}");
        }
        // a valid Ed25519 signature with a foreign ML-DSA part
        let other = SigningKey::generate().sign(b"ctx", b"data");
        let mut mixed = other[..MLDSA44_SIGNATURE_LEN].to_vec();
        mixed.extend_from_slice(&sig[MLDSA44_SIGNATURE_LEN..]);
        assert!(!key.public_key().verify(b"ctx", b"data", &mixed));
        assert!(!key.public_key().verify(b"ctx", b"data", &sig[..100]));
    }

    #[test]
    fn seeds_roundtrip() {
        let key = SigningKey::generate();
        let restored = SigningKey::from_seeds(MLDSA44_ED25519, key.seeds()).unwrap();
        assert_eq!(restored.public_key(), key.public_key());
        let sig = restored.sign(b"ctx", b"data");
        assert!(key.public_key().verify(b"ctx", b"data", &sig));
        assert!(SigningKey::from_seeds(2, key.seeds()).is_err());
        assert!(SigningKey::from_seeds(MLDSA44_ED25519, &key.seeds()[1..]).is_err());
    }

    #[test]
    fn public_key_validation_and_fingerprint() {
        let key = SigningKey::generate();
        let pk = key.public_key().clone();
        assert_eq!(
            PublicKey::new(MLDSA44_ED25519, pk.key()[1..].to_vec()),
            Err(KeyError::InvalidKey)
        );
        assert_eq!(
            PublicKey::new(9, pk.key().to_vec()),
            Err(KeyError::UnknownAlgorithm)
        );
        assert_eq!(pk.fingerprint(), pk.clone().fingerprint());
        assert_ne!(
            pk.fingerprint(),
            SigningKey::generate().public_key().fingerprint()
        );
        // the algorithm is part of the fingerprint
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(pk.key());
        assert_ne!(ctx.finish().as_ref(), pk.fingerprint());
    }
}
