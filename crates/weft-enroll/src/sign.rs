//! Signature algorithms (see `docs/wire-format.md`, "Algorithms").
//!
//! The algorithm is a property of the public key; signatures carry no
//! algorithm identifier. Every signature covers a length-prefixed context
//! string and the algorithm ID before the signed data, so that a signature
//! made for one purpose is never valid for another, and no component of a
//! composite passes for another algorithm. All algorithms are composites:
//! keys and signatures are concatenated, and all components must verify.

use aws_lc_rs::{
    agreement, digest,
    encoding::AsBigEndian,
    rand::{self, SystemRandom},
    signature::{
        ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING, ED25519, EcdsaKeyPair,
        Ed25519KeyPair, KeyPair, ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING,
        PqdsaKeyPair, UnparsedPublicKey,
    },
};
use slh_dsa::{ParameterSet, Sha2_128f, Sha2_128s, signature::Keypair};
use zeroize::Zeroizing;

/// ML-DSA-44 and Ed25519: the smallest, and the default until version 0.2.0.
pub const MLDSA44_ED25519: u16 = 1;
/// SLH-DSA-SHA2-128f and ECDSA-P-384-SHA-384: conservative, for nodes.
pub const SLHDSA128F_P384: u16 = 2;
/// SLH-DSA-SHA2-128s and ECDSA-P-384-SHA-384: conservative, for CAs (small
/// signatures, slow signing).
pub const SLHDSA128S_P384: u16 = 3;
/// ML-DSA-65 and ECDSA-P-384-SHA-384: the default, a larger lattice and curve
/// than algorithm 1, still small and fast.
pub const MLDSA65_P384: u16 = 4;

/// All algorithms with their names (for the command line and printing).
pub const ALGORITHMS: [(u16, &str); 4] = [
    (MLDSA44_ED25519, "mldsa44-ed25519"),
    (SLHDSA128F_P384, "slhdsa128f-p384"),
    (SLHDSA128S_P384, "slhdsa128s-p384"),
    (MLDSA65_P384, "mldsa65-p384"),
];

const MLDSA44_PUBLIC_KEY_LEN: usize = 1312;
const MLDSA44_SIGNATURE_LEN: usize = 2420;
const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
const MLDSA65_SIGNATURE_LEN: usize = 3309;
const ED25519_PUBLIC_KEY_LEN: usize = 32;
const ED25519_SIGNATURE_LEN: usize = 64;
const SEED_LEN: usize = 32;
const SLHDSA128_PUBLIC_KEY_LEN: usize = 32;
const SLHDSA128F_SIGNATURE_LEN: usize = 17088;
const SLHDSA128S_SIGNATURE_LEN: usize = 7856;
/// SK.seed, SK.prf and PK.seed, 16 bytes each.
const SLHDSA128_SEEDS_LEN: usize = 48;
/// Uncompressed point: `0x04 || x || y`.
const P384_PUBLIC_KEY_LEN: usize = 97;
/// Fixed-length `r || s`.
const P384_SIGNATURE_LEN: usize = 96;
const P384_PRIVATE_KEY_LEN: usize = 48;

pub type Fingerprint = [u8; 32];

#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    UnknownAlgorithm,
    InvalidKey,
}

/// The algorithm's name, if known.
pub fn algorithm_name(algorithm: u16) -> Option<&'static str> {
    ALGORITHMS
        .iter()
        .find(|(id, _)| *id == algorithm)
        .map(|(_, name)| *name)
}

pub fn algorithm_from_name(name: &str) -> Option<u16> {
    ALGORITHMS
        .iter()
        .find(|(_, n)| *n == name)
        .map(|(id, _)| *id)
}

/// Lengths of an algorithm's (public key, signature, secret seeds).
fn lengths(algorithm: u16) -> Option<(usize, usize, usize)> {
    match algorithm {
        MLDSA44_ED25519 => Some((
            MLDSA44_PUBLIC_KEY_LEN + ED25519_PUBLIC_KEY_LEN,
            MLDSA44_SIGNATURE_LEN + ED25519_SIGNATURE_LEN,
            2 * SEED_LEN,
        )),
        SLHDSA128F_P384 | SLHDSA128S_P384 => Some((
            SLHDSA128_PUBLIC_KEY_LEN + P384_PUBLIC_KEY_LEN,
            if algorithm == SLHDSA128F_P384 {
                SLHDSA128F_SIGNATURE_LEN
            } else {
                SLHDSA128S_SIGNATURE_LEN
            } + P384_SIGNATURE_LEN,
            SLHDSA128_SEEDS_LEN + P384_PRIVATE_KEY_LEN,
        )),
        MLDSA65_P384 => Some((
            MLDSA65_PUBLIC_KEY_LEN + P384_PUBLIC_KEY_LEN,
            MLDSA65_SIGNATURE_LEN + P384_SIGNATURE_LEN,
            SEED_LEN + P384_PRIVATE_KEY_LEN,
        )),
        _ => None,
    }
}

/// The message every signature covers (see "Algorithms" in
/// docs/wire-format.md): `len(context) || context || algorithm || data`,
/// with the length and the algorithm ID as 2 bytes little-endian. The length
/// prefix keeps contexts apart even if one is a prefix of another; the
/// algorithm ID binds each component of a composite to the whole composite.
fn signed_message(algorithm: u16, context: &[u8], data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(context.len()).expect("context strings are short");
    let mut message = Vec::with_capacity(4 + context.len() + data.len());
    message.extend_from_slice(&len.to_le_bytes());
    message.extend_from_slice(context);
    message.extend_from_slice(&algorithm.to_le_bytes());
    message.extend_from_slice(data);
    message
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
        let (len, _, _) = lengths(algorithm).ok_or(KeyError::UnknownAlgorithm)?;
        if key.len() != len {
            return Err(KeyError::InvalidKey);
        }
        Ok(PublicKey { algorithm, key })
    }

    pub fn algorithm(&self) -> u16 {
        self.algorithm
    }

    /// The length of this key's signatures.
    pub fn signature_len(&self) -> usize {
        lengths(self.algorithm).expect("a known algorithm").1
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

    /// Verify `signature` over `data` with `context` (see `signed_message`).
    #[must_use]
    pub fn verify(&self, context: &[u8], data: &[u8], signature: &[u8]) -> bool {
        let Some((_, signature_len, _)) = lengths(self.algorithm) else {
            return false;
        };
        if signature.len() != signature_len {
            return false;
        }
        let message = signed_message(self.algorithm, context, data);
        // all components are always checked, without short-circuiting
        match self.algorithm {
            MLDSA44_ED25519 => {
                let (mldsa_key, ed_key) = self.key.split_at(MLDSA44_PUBLIC_KEY_LEN);
                let (mldsa_sig, ed_sig) = signature.split_at(MLDSA44_SIGNATURE_LEN);
                let mldsa = UnparsedPublicKey::new(&ML_DSA_44, mldsa_key)
                    .verify(&message, mldsa_sig)
                    .is_ok();
                let ed = UnparsedPublicKey::new(&ED25519, ed_key)
                    .verify(&message, ed_sig)
                    .is_ok();
                mldsa && ed
            }
            SLHDSA128F_P384 => verify_slhdsa_p384::<Sha2_128f>(&self.key, &message, signature),
            SLHDSA128S_P384 => verify_slhdsa_p384::<Sha2_128s>(&self.key, &message, signature),
            MLDSA65_P384 => {
                let (mldsa_key, p384_key) = self.key.split_at(MLDSA65_PUBLIC_KEY_LEN);
                let (mldsa_sig, p384_sig) = signature.split_at(MLDSA65_SIGNATURE_LEN);
                let mldsa = UnparsedPublicKey::new(&ML_DSA_65, mldsa_key)
                    .verify(&message, mldsa_sig)
                    .is_ok();
                let p384 = verify_p384(p384_key, &message, p384_sig);
                mldsa && p384
            }
            _ => false,
        }
    }
}

/// ECDSA-P-384-SHA-384 with an uncompressed key and a fixed-length
/// signature.
fn verify_p384(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    key[0] == 0x04
        && UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, key)
            .verify(message, signature)
            .is_ok()
}

/// Pure SLH-DSA with an empty context string, and ECDSA-P-384-SHA-384.
/// Lengths are already checked.
fn verify_slhdsa_p384<P: ParameterSet>(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (slh_key, p384_key) = key.split_at(SLHDSA128_PUBLIC_KEY_LEN);
    let (slh_sig, p384_sig) = signature.split_at(signature.len() - P384_SIGNATURE_LEN);
    let slh = match (
        slh_dsa::VerifyingKey::<P>::try_from(slh_key),
        slh_dsa::Signature::<P>::try_from(slh_sig),
    ) {
        (Ok(key), Ok(sig)) => key.try_verify_with_context(message, &[], &sig).is_ok(),
        _ => false,
    };
    let p384 = verify_p384(p384_key, message, p384_sig);
    slh && p384
}

/// A private signing key, stored as its secret seeds (zeroized on drop).
pub struct SigningKey {
    seeds: Zeroizing<Vec<u8>>,
    inner: Inner,
    public_key: PublicKey,
}

enum Inner {
    MlDsa44Ed25519 {
        mldsa: PqdsaKeyPair,
        ed25519: Ed25519KeyPair,
    },
    SlhDsa128fP384 {
        slh: Box<slh_dsa::SigningKey<Sha2_128f>>,
        p384: EcdsaKeyPair,
    },
    SlhDsa128sP384 {
        slh: Box<slh_dsa::SigningKey<Sha2_128s>>,
        p384: EcdsaKeyPair,
    },
    MlDsa65P384 {
        mldsa: PqdsaKeyPair,
        p384: EcdsaKeyPair,
    },
}

impl SigningKey {
    /// Generate a new key for algorithm 1 (small and fast, for tests).
    #[cfg(any(test, fuzzing, feature = "testing"))]
    pub fn generate() -> SigningKey {
        Self::generate_for(MLDSA44_ED25519).expect("algorithm 1 is known")
    }

    /// Generate a new key for the given algorithm.
    pub fn generate_for(algorithm: u16) -> Result<SigningKey, KeyError> {
        let (_, _, seeds_len) = lengths(algorithm).ok_or(KeyError::UnknownAlgorithm)?;
        let mut seeds = Zeroizing::new(vec![0u8; seeds_len]);
        match algorithm {
            MLDSA44_ED25519 => {
                rand::fill(&mut seeds).expect("system randomness unavailable");
            }
            _ => {
                // the post-quantum seeds, then the P-384 scalar
                let pq_seeds_len = seeds_len - P384_PRIVATE_KEY_LEN;
                rand::fill(&mut seeds[..pq_seeds_len]).expect("system randomness unavailable");
                // a P-384 private key must be below the group order, so let
                // aws-lc generate it
                let p384 = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING)
                    .expect("P-384 key generation");
                let scalar = p384.private_key().as_be_bytes().expect("P-384 private key");
                seeds[pq_seeds_len..].copy_from_slice(scalar.as_ref());
            }
        }
        Self::from_seeds(algorithm, &seeds)
    }

    /// Reconstruct a key from its algorithm and seeds (as from `seeds`).
    pub fn from_seeds(algorithm: u16, seeds: &[u8]) -> Result<SigningKey, KeyError> {
        let (_, _, seeds_len) = lengths(algorithm).ok_or(KeyError::UnknownAlgorithm)?;
        if seeds.len() != seeds_len {
            return Err(KeyError::InvalidKey);
        }
        let seeds = Zeroizing::new(seeds.to_vec());
        let (inner, key) = match algorithm {
            MLDSA44_ED25519 => {
                let mldsa = PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &seeds[..SEED_LEN])
                    .map_err(|_| KeyError::InvalidKey)?;
                let ed25519 = Ed25519KeyPair::from_seed_unchecked(&seeds[SEED_LEN..])
                    .map_err(|_| KeyError::InvalidKey)?;
                let key = [mldsa.public_key().as_ref(), ed25519.public_key().as_ref()].concat();
                (Inner::MlDsa44Ed25519 { mldsa, ed25519 }, key)
            }
            SLHDSA128F_P384 => {
                let (slh, slh_key) = slhdsa_from_seeds::<Sha2_128f>(&seeds);
                let p384 = p384_from_scalar(&seeds[SLHDSA128_SEEDS_LEN..])?;
                let key = [&slh_key[..], p384.public_key().as_ref()].concat();
                (Inner::SlhDsa128fP384 { slh, p384 }, key)
            }
            SLHDSA128S_P384 => {
                let (slh, slh_key) = slhdsa_from_seeds::<Sha2_128s>(&seeds);
                let p384 = p384_from_scalar(&seeds[SLHDSA128_SEEDS_LEN..])?;
                let key = [&slh_key[..], p384.public_key().as_ref()].concat();
                (Inner::SlhDsa128sP384 { slh, p384 }, key)
            }
            MLDSA65_P384 => {
                let mldsa = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seeds[..SEED_LEN])
                    .map_err(|_| KeyError::InvalidKey)?;
                let p384 = p384_from_scalar(&seeds[SEED_LEN..])?;
                let key = [mldsa.public_key().as_ref(), p384.public_key().as_ref()].concat();
                (Inner::MlDsa65P384 { mldsa, p384 }, key)
            }
            _ => return Err(KeyError::UnknownAlgorithm),
        };
        let public_key = PublicKey::new(algorithm, key)?;
        Ok(SigningKey {
            seeds,
            inner,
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

    /// Sign `data` with `context` (see `signed_message`).
    pub fn sign(&self, context: &[u8], data: &[u8]) -> Vec<u8> {
        let message = signed_message(self.public_key.algorithm, context, data);
        match &self.inner {
            Inner::MlDsa44Ed25519 { mldsa, ed25519 } => {
                let mut signature = vec![0u8; MLDSA44_SIGNATURE_LEN + ED25519_SIGNATURE_LEN];
                let len = mldsa
                    .sign(&message, &mut signature[..MLDSA44_SIGNATURE_LEN])
                    .expect("ML-DSA signing failed");
                assert_eq!(len, MLDSA44_SIGNATURE_LEN);
                signature[MLDSA44_SIGNATURE_LEN..].copy_from_slice(ed25519.sign(&message).as_ref());
                signature
            }
            Inner::SlhDsa128fP384 { slh, p384 } => {
                [sign_slhdsa(slh, &message), sign_p384(p384, &message)].concat()
            }
            Inner::SlhDsa128sP384 { slh, p384 } => {
                [sign_slhdsa(slh, &message), sign_p384(p384, &message)].concat()
            }
            Inner::MlDsa65P384 { mldsa, p384 } => {
                let mut signature = vec![0u8; MLDSA65_SIGNATURE_LEN];
                let len = mldsa
                    .sign(&message, &mut signature)
                    .expect("ML-DSA signing failed");
                assert_eq!(len, MLDSA65_SIGNATURE_LEN);
                signature.extend_from_slice(&sign_p384(p384, &message));
                signature
            }
        }
    }
}

/// FIPS 205 `slh_keygen_internal` from SK.seed, SK.prf and PK.seed. Returns
/// the key and the encoded public key.
fn slhdsa_from_seeds<P: ParameterSet>(seeds: &[u8]) -> (Box<slh_dsa::SigningKey<P>>, Vec<u8>) {
    let key =
        slh_dsa::SigningKey::<P>::slh_keygen_internal(&seeds[..16], &seeds[16..32], &seeds[32..48]);
    let public = key.verifying_key().to_vec();
    (Box::new(key), public)
}

/// The ECDSA key pair for a P-384 private key (big-endian scalar).
fn p384_from_scalar(scalar: &[u8]) -> Result<EcdsaKeyPair, KeyError> {
    // aws-lc only builds an ECDSA key pair from both halves; the public key
    // is computed through the ECDH interface
    let public = agreement::PrivateKey::from_private_key(&agreement::ECDH_P384, scalar)
        .map_err(|_| KeyError::InvalidKey)?
        .compute_public_key()
        .map_err(|_| KeyError::InvalidKey)?;
    EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P384_SHA384_FIXED_SIGNING,
        scalar,
        public.as_ref(),
    )
    .map_err(|_| KeyError::InvalidKey)
}

/// Pure SLH-DSA with an empty context string, hedged with fresh randomness
/// (FIPS 205 recommends this over deterministic signing, e.g. against
/// fault attacks).
fn sign_slhdsa<P: ParameterSet>(key: &slh_dsa::SigningKey<P>, message: &[u8]) -> Vec<u8> {
    let mut randomness = [0u8; 16];
    rand::fill(&mut randomness).expect("system randomness unavailable");
    key.try_sign_with_context(message, &[], Some(&randomness))
        .expect("an empty context is valid")
        .to_vec()
}

fn sign_p384(key: &EcdsaKeyPair, message: &[u8]) -> Vec<u8> {
    let signature = key
        .sign(&SystemRandom::new(), message)
        .expect("ECDSA signing failed");
    assert_eq!(signature.as_ref().len(), P384_SIGNATURE_LEN);
    signature.as_ref().to_vec()
}

// After every inherent impl: hax names those by their position (see
// verification/hax/README.md).
impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for KeyError {}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [u16; 4] = [
        MLDSA44_ED25519,
        SLHDSA128F_P384,
        SLHDSA128S_P384,
        MLDSA65_P384,
    ];
    /// SLH-DSA-128s signs very slowly in debug builds (seconds), and shares
    /// its code with 128f, so the more expensive tests skip it.
    const FAST: [u16; 3] = [MLDSA44_ED25519, SLHDSA128F_P384, MLDSA65_P384];

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn sha256(bytes: &[u8]) -> String {
        digest::digest(&digest::SHA256, bytes)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn names() {
        for algorithm in ALL {
            let name = algorithm_name(algorithm).unwrap();
            assert_eq!(algorithm_from_name(name), Some(algorithm));
        }
        assert_eq!(algorithm_name(SLHDSA128F_P384), Some("slhdsa128f-p384"));
        assert_eq!(algorithm_name(9), None);
        assert_eq!(algorithm_from_name("2"), None);
    }

    #[test]
    fn sign_and_verify() {
        // sizes as documented in docs/wire-format.md
        for (algorithm, key_len, sig_len) in [
            (MLDSA44_ED25519, 1344, 2484),
            (SLHDSA128F_P384, 129, 17184),
            (SLHDSA128S_P384, 129, 7952),
            (MLDSA65_P384, 2049, 3405),
        ] {
            let key = SigningKey::generate_for(algorithm).unwrap();
            assert_eq!(key.public_key().algorithm(), algorithm);
            assert_eq!(key.public_key().key().len(), key_len);
            let sig = key.sign(b"ctx", b"data");
            assert_eq!(sig.len(), sig_len);
            assert!(key.public_key().verify(b"ctx", b"data", &sig));
            // context and data are both covered
            let pk = key.public_key();
            assert!(!pk.verify(b"other", b"data", &sig));
            assert!(!pk.verify(b"ctx", b"datb", &sig));
            assert!(!pk.verify(b"ctx", b"data", &sig[..100]));
            // signing is randomized
            if algorithm != SLHDSA128S_P384 {
                assert_ne!(key.sign(b"ctx", b"data"), sig);
            }
        }
    }

    #[test]
    fn signed_message_layout() {
        assert_eq!(
            signed_message(0x0201, b"ab", b"xy"),
            [2, 0, b'a', b'b', 0x01, 0x02, b'x', b'y']
        );
    }

    #[test]
    fn contexts_are_length_prefixed() {
        // without the length prefix, "ab" || "cdata" == "abc" || "data"
        let key = SigningKey::generate();
        let sig = key.sign(b"ab", b"cdata");
        assert!(!key.public_key().verify(b"abc", b"data", &sig));
    }

    #[test]
    fn components_are_bound_to_the_composite() {
        // the ML-DSA half doesn't verify over the message without the
        // algorithm ID, as it would for a different algorithm
        let key = SigningKey::generate();
        let sig = key.sign(b"ctx", b"data");
        let mldsa_key = &key.public_key().key()[..MLDSA44_PUBLIC_KEY_LEN];
        let mldsa_sig = &sig[..MLDSA44_SIGNATURE_LEN];
        let verify = |message: &[u8]| {
            UnparsedPublicKey::new(&ML_DSA_44, mldsa_key)
                .verify(message, mldsa_sig)
                .is_ok()
        };
        assert!(verify(&signed_message(MLDSA44_ED25519, b"ctx", b"data")));
        assert!(!verify(b"ctxdata"));
        assert!(!verify(&signed_message(SLHDSA128F_P384, b"ctx", b"data")));
    }

    #[test]
    fn signatures_are_bound_to_the_key() {
        for algorithm in FAST {
            let sig = SigningKey::generate_for(algorithm)
                .unwrap()
                .sign(b"ctx", b"data");
            let other = SigningKey::generate_for(algorithm).unwrap();
            assert!(!other.public_key().verify(b"ctx", b"data", &sig));
        }
    }

    #[test]
    fn all_components_must_verify() {
        for (algorithm, first_sig_len) in [
            (MLDSA44_ED25519, MLDSA44_SIGNATURE_LEN),
            (SLHDSA128F_P384, SLHDSA128F_SIGNATURE_LEN),
            (MLDSA65_P384, MLDSA65_SIGNATURE_LEN),
        ] {
            let key = SigningKey::generate_for(algorithm).unwrap();
            let sig = key.sign(b"ctx", b"data");
            // break only the first component, then only the second one
            for at in [10, first_sig_len + 10] {
                let mut bad = sig.clone();
                bad[at] ^= 1;
                assert!(
                    !key.public_key().verify(b"ctx", b"data", &bad),
                    "algorithm {algorithm}, byte {at}"
                );
            }
            // a valid second component with a foreign first one
            let other = SigningKey::generate_for(algorithm)
                .unwrap()
                .sign(b"ctx", b"data");
            let mut mixed = other[..first_sig_len].to_vec();
            mixed.extend_from_slice(&sig[first_sig_len..]);
            assert!(!key.public_key().verify(b"ctx", b"data", &mixed));
        }
    }

    #[test]
    fn seeds_roundtrip() {
        for algorithm in FAST {
            let key = SigningKey::generate_for(algorithm).unwrap();
            let restored = SigningKey::from_seeds(algorithm, key.seeds()).unwrap();
            assert_eq!(restored.public_key(), key.public_key());
            let sig = restored.sign(b"ctx", b"data");
            assert!(key.public_key().verify(b"ctx", b"data", &sig));
            assert!(SigningKey::from_seeds(9, key.seeds()).is_err());
            assert!(SigningKey::from_seeds(algorithm, &key.seeds()[1..]).is_err());
        }
        // 128s without signing
        let key = SigningKey::generate_for(SLHDSA128S_P384).unwrap();
        let restored = SigningKey::from_seeds(SLHDSA128S_P384, key.seeds()).unwrap();
        assert_eq!(restored.public_key(), key.public_key());
        // a P-384 private key must be below the group order
        for algorithm in [SLHDSA128F_P384, MLDSA65_P384] {
            let mut seeds = SigningKey::generate_for(algorithm)
                .unwrap()
                .seeds()
                .to_vec();
            let at = seeds.len() - P384_PRIVATE_KEY_LEN;
            seeds[at..].fill(0xff);
            assert_eq!(
                SigningKey::from_seeds(algorithm, &seeds).err(),
                Some(KeyError::InvalidKey)
            );
        }
    }

    #[test]
    fn mldsa65_p384_key_layout() {
        // seeds: the ML-DSA-65 seed, then the P-384 scalar; the public key
        // concatenates the components' keys in the same order
        let key = SigningKey::generate_for(MLDSA65_P384).unwrap();
        let (seed, scalar) = key.seeds().split_at(SEED_LEN);
        assert_eq!(scalar.len(), P384_PRIVATE_KEY_LEN);
        let mldsa = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).unwrap();
        let p384 = p384_from_scalar(scalar).unwrap();
        assert_eq!(
            key.public_key().key(),
            [mldsa.public_key().as_ref(), p384.public_key().as_ref()].concat()
        );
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
            PublicKey::new(SLHDSA128F_P384, pk.key().to_vec()),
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

    #[test]
    fn rejects_compressed_p384_keys() {
        for algorithm in [SLHDSA128F_P384, MLDSA65_P384] {
            let key = SigningKey::generate_for(algorithm).unwrap();
            let sig = key.sign(b"ctx", b"data");
            let mut bad = key.public_key().key().to_vec();
            let at = bad.len() - P384_PUBLIC_KEY_LEN;
            bad[at] = 0x02;
            let bad = PublicKey::new(algorithm, bad).unwrap();
            assert!(!bad.verify(b"ctx", b"data", &sig));
        }
    }

    /// FIPS 205 key generation, first test case of each parameter set in
    /// NIST's ACVP vectors (`SLH-DSA-keyGen-FIPS205/internalProjection.json`
    /// in github.com/usnistgov/ACVP-Server).
    #[test]
    fn slhdsa_keygen_known_answer() {
        for (parameters, seeds, public) in [
            (
                "SHA2-128s",
                "1010A04FBDBBE331EF54E52B4E58BCB00A7334AC5998AF386CD155D989D6246C\
                 50DB57E8F03F02B7C670E4611F07C8CF",
                "50DB57E8F03F02B7C670E4611F07C8CF3C91E93CD3E8586312337465D64B2056",
            ),
            (
                "SHA2-128f",
                "E5A7E79DC46B94BDE6CBFFC93ECAD53C2598A43798E5E2B37CE6554EE2E0B94A\
                 0FE9F62E3BFE273BA8E205BF8B4D8E24",
                "0FE9F62E3BFE273BA8E205BF8B4D8E2487BDF348EE063567C9E4F05FBD7BD7A6",
            ),
        ] {
            let seeds = unhex(&seeds.replace(' ', ""));
            let computed = match parameters {
                "SHA2-128s" => slhdsa_from_seeds::<Sha2_128s>(&seeds).1,
                _ => slhdsa_from_seeds::<Sha2_128f>(&seeds).1,
            };
            assert_eq!(computed, unhex(public), "{parameters}");
        }
    }

    /// FIPS 205 pure, deterministic signing: the shortest test case of each
    /// parameter set in NIST's ACVP vectors
    /// (`SLH-DSA-sigGen-FIPS205/internalProjection.json`, tcId 4 and 160).
    /// The signatures are compared by their SHA-256.
    #[test]
    fn slhdsa_sign_known_answer() {
        fn check<P: ParameterSet>(sk: &str, message: &str, context: &str, signature: &str) {
            let key = slh_dsa::SigningKey::<P>::try_from(&unhex(sk)[..]).unwrap();
            let sig = key
                .try_sign_with_context(&unhex(message), &unhex(context), None)
                .unwrap();
            assert_eq!(sha256(&sig.to_vec()), signature);
            assert!(
                key.verifying_key()
                    .try_verify_with_context(&unhex(message), &unhex(context), &sig)
                    .is_ok()
            );
        }
        check::<Sha2_128f>(
            "752364B11C55174659B4F7FB2DDC81DF0365D75A7CC3291A18481E1ACF6435C6\
             CD5FE6E49FC41D8235A6AFEC23AA4EF68FF25FD2B175C845D1C119E4A114927D",
            "B2",
            "C775C2F94D6EB8224BE18E524116740943105EE4ED109BD8CE24907DD4A9D184\
             4A92BFCE30A7B0EEB0FFEC44426EB6E0F7DD99A843BDBB8744F3A1FE5D692137\
             26D0C0F8F76CE7DCB9A2A2A897DFCC7022EDE7F5E1F7550B8AB63B17846A9053\
             A884240FDED9CEDED37AA098C8453D7F0B2668EEBCC9BB4BDF9FD1C64BBA5759\
             3A6AEED55FD7978BDCA3BF9C4335AA5C7C86D2DCC4CBBD975984E77564AA8292\
             17E3CD73A2BA06DD022CBA7A6015CFC6153570CE4C6E3D08DE909065B599B896\
             1E1FB212FBC091ED541E4A01D49C27EAEA9C0F1C41A1B2C9F6C93433A85AFC4D\
             2E8E178800BA632552B16FFF3734D212C439C0B1E6E62435A8",
            "1fc7c2f71d5ce21ea1aaf22d59fe793e69a54c7ca17cd31f67bed5ef4cc634d9",
        );
        check::<Sha2_128s>(
            "CA58593F2303FB6EAF4784AB999F13DA13A87CAE95364FB9A5D11BCFB9967396\
             D4E33A6B717C95B9248FBA2ECDDA072EE8640389B0C5CC723BD07642F59F6357",
            "E7",
            "EBEE60C0E22046D478968A115C54AB447B1D8A9407D634DA348B1B8659272D15\
             02AE626C7F3A609E3A0072E3DB9B8A7F38F5F053F200B14E5BDFFA42BF80D4EB\
             7A66AC",
            "174d85454652fac6a43517dbc38012de37acf14ff603291ba754d46c4a0cc83a",
        );
    }
}
