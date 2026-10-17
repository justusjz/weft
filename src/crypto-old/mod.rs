use std::fmt::Display;

use ed25519_dalek::ed25519::signature::Signer;
use hkdf::Hkdf;
use oqs::sig;
use pqcrypto::{
    kem::mlkem768,
    traits::kem::{Ciphertext, PublicKey, SharedSecret},
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sha3::Digest;

use crate::pem::{decode_pem, encode_pem};

mod mldsa65ed25519;
mod oqs_ed25519;

#[derive(Serialize, Deserialize, Clone, Copy)]
pub enum SigType {
    Mldsa65Ed25519 = 1,
    Ed25519 = 2,
    Mayo3Ed25519 = 3,
}

impl SigType {
    pub fn from_str(sig_type: &str) -> Option<SigType> {
        match sig_type.to_lowercase().as_str() {
            "mldsa" | "mldsa65" | "mldsa65ed25519" => Some(SigType::Mldsa65Ed25519),
            "ed25519" => Some(SigType::Ed25519),
            "mayo" | "mayo3" | "mayo3ed25519" => Some(SigType::Mayo3Ed25519),
            _ => None,
        }
    }
}

impl Display for SigType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SigType::Mldsa65Ed25519 => write!(f, "mldsa65ed25519"),
            SigType::Ed25519 => write!(f, "ed25519"),
            SigType::Mayo3Ed25519 => write!(f, "mayo3ed25519"),
        }
    }
}

pub enum Hasher {
    Sha3_256(sha3::Sha3_256),
    Sha3_384(sha3::Sha3_384),
}

impl Hasher {
    pub fn update(self, msg: &[u8]) -> Hasher {
        match self {
            Hasher::Sha3_256(hasher) => Hasher::Sha3_256(hasher.chain_update(msg)),
            Hasher::Sha3_384(hasher) => Hasher::Sha3_384(hasher.chain_update(msg)),
        }
    }

    pub fn finalize(self) -> Vec<u8> {
        match self {
            Hasher::Sha3_256(hasher) => hasher.finalize().to_vec(),
            Hasher::Sha3_384(hasher) => hasher.finalize().to_vec(),
        }
    }
}

pub enum SignatureSecretKey {
    Mldsa65Ed25519(mldsa65ed25519::SecretKey),
    /// WARNING: Not secure against quantum computers
    Ed25519(ed25519_dalek::SigningKey),
    OqsEd25519(oqs_ed25519::SecretKey, SigType),
}

#[derive(Serialize, Deserialize)]
struct RawSignatureSecretKey {
    sig_type: SigType,
    #[serde(with = "serde_bytes")]
    secret_key: Vec<u8>,
}

impl SignatureSecretKey {
    pub fn from_pem(pem: &str) -> Option<SignatureSecretKey> {
        let bytes = decode_pem(pem, "SECRET KEY")?;
        let raw: RawSignatureSecretKey = match ciborium::from_reader(bytes.as_slice()) {
            Ok(raw) => raw,
            Err(_) => return None,
        };
        match raw.sig_type {
            SigType::Mldsa65Ed25519 => mldsa65ed25519::SecretKey::from_bytes(&raw.secret_key)
                .map(|sk| SignatureSecretKey::Mldsa65Ed25519(sk)),
            SigType::Ed25519 => {
                if raw.secret_key.len() == ed25519_dalek::SECRET_KEY_LENGTH {
                    Some(SignatureSecretKey::Ed25519(
                        // unwrap here is safe due to the above length check
                        ed25519_dalek::SigningKey::from_bytes(raw.secret_key.as_array().unwrap()),
                    ))
                } else {
                    None
                }
            }
            SigType::Mayo3Ed25519 => {
                oqs_ed25519::SecretKey::from_bytes(&raw.secret_key, sig::Algorithm::Mayo3)
                    .map(|sk| SignatureSecretKey::OqsEd25519(sk, SigType::Mayo3Ed25519))
            }
        }
    }

    pub fn as_pem(&self) -> String {
        let (sig_type, secret_key) = match self {
            SignatureSecretKey::Ed25519(sk) => (SigType::Ed25519, sk.as_bytes().to_vec()),
            SignatureSecretKey::Mldsa65Ed25519(sk) => (SigType::Mldsa65Ed25519, sk.as_bytes()),
            SignatureSecretKey::OqsEd25519(sk, sig_type) => (*sig_type, sk.as_bytes()),
        };
        let mut result = Vec::new();
        ciborium::into_writer(
            &RawSignatureSecretKey {
                sig_type,
                secret_key,
            },
            &mut result,
        )
        .unwrap();
        encode_pem(&result, "SECRET KEY")
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        match self {
            SignatureSecretKey::Ed25519(sk) => sk.sign(msg).to_vec(),
            SignatureSecretKey::Mldsa65Ed25519(sk) => sk.sign(msg),
            SignatureSecretKey::OqsEd25519(sk, _sig_type) => sk.sign(msg),
        }
    }

    /// Get a hash with appropriate security level
    /// for this signature secret key.
    pub fn hasher(&self) -> Hasher {
        match self {
            SignatureSecretKey::Ed25519(_) => Hasher::Sha3_256(sha3::Sha3_256::new()),
            SignatureSecretKey::Mldsa65Ed25519(_) => Hasher::Sha3_384(sha3::Sha3_384::new()),
            SignatureSecretKey::OqsEd25519(_, sig_type) => match sig_type {
                SigType::Mayo3Ed25519 => Hasher::Sha3_384(sha3::Sha3_384::new()),
                _ => unreachable!(),
            },
        }
    }
}

pub enum SignaturePublicKey {
    Mldsa65Ed25519(mldsa65ed25519::PublicKey),
    Ed25519(ed25519_dalek::VerifyingKey),
    OqsEd25519(oqs_ed25519::PublicKey, SigType),
}

#[derive(Serialize, Deserialize)]
pub struct RawSignaturePublicKey {
    sig_type: SigType,
    #[serde(with = "serde_bytes")]
    public_key: Vec<u8>,
}

impl SignaturePublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Option<SignaturePublicKey> {
        let raw: RawSignaturePublicKey = match ciborium::from_reader(bytes) {
            Ok(raw) => raw,
            Err(_) => return None,
        };
        match raw.sig_type {
            SigType::Mldsa65Ed25519 => mldsa65ed25519::PublicKey::from_bytes(&raw.public_key)
                .map(|pk| SignaturePublicKey::Mldsa65Ed25519(pk)),
            SigType::Ed25519 => {
                if raw.public_key.len() == ed25519_dalek::PUBLIC_KEY_LENGTH {
                    // unwrap here is safe due to the above length check
                    let pk =
                        ed25519_dalek::VerifyingKey::from_bytes(raw.public_key.as_array().unwrap());
                    if let Ok(pk) = pk {
                        Some(SignaturePublicKey::Ed25519(pk))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            SigType::Mayo3Ed25519 => {
                oqs_ed25519::PublicKey::from_bytes(&raw.public_key, sig::Algorithm::Mayo3)
                    .map(|pk| SignaturePublicKey::OqsEd25519(pk, SigType::Mayo3Ed25519))
            }
        }
    }

    pub fn as_bytes(&self) -> Vec<u8> {
        let (sig_type, public_key) = match self {
            SignaturePublicKey::Ed25519(pk) => (SigType::Ed25519, pk.as_bytes().to_vec()),
            SignaturePublicKey::Mldsa65Ed25519(pk) => (SigType::Mldsa65Ed25519, pk.as_bytes()),
            SignaturePublicKey::OqsEd25519(pk, sig_type) => (*sig_type, pk.as_bytes()),
        };
        let mut result = Vec::new();
        ciborium::into_writer(
            &RawSignaturePublicKey {
                sig_type,
                public_key,
            },
            &mut result,
        )
        .unwrap();
        result
    }

    pub fn verify(&self, sig: &[u8], msg: &[u8]) -> bool {
        match self {
            SignaturePublicKey::Ed25519(pk) => {
                if sig.len() == ed25519_dalek::SIGNATURE_LENGTH {
                    // safe due to the above length check
                    let sig = &ed25519_dalek::Signature::from_bytes(sig.try_into().unwrap());
                    pk.verify_strict(msg, sig).is_ok()
                } else {
                    false
                }
            }
            SignaturePublicKey::Mldsa65Ed25519(pk) => pk.verify(sig, msg),
            SignaturePublicKey::OqsEd25519(pk, _sig_type) => pk.verify(sig, msg),
        }
    }

    pub fn from_pem(pem: &str) -> Option<SignaturePublicKey> {
        decode_pem(pem, "CA").and_then(|bytes| SignaturePublicKey::from_bytes(&bytes))
    }

    pub fn as_pem(&self) -> String {
        encode_pem(&self.as_bytes(), "CA")
    }

    /// Get a hash with appropriate security level
    /// for this signature public key.
    pub fn hasher(&self) -> Hasher {
        match self {
            SignaturePublicKey::Ed25519(_) => Hasher::Sha3_256(sha3::Sha3_256::new()),
            SignaturePublicKey::Mldsa65Ed25519(_) => Hasher::Sha3_384(sha3::Sha3_384::new()),
            SignaturePublicKey::OqsEd25519(_, sig_type) => match sig_type {
                SigType::Mayo3Ed25519 => Hasher::Sha3_384(sha3::Sha3_384::new()),
                _ => unreachable!(),
            },
        }
    }
}

/// Generate a fresh hybrid signature keypair, consisting of one public key and one
/// secret key.
pub fn generate_signature_keypair(sig_type: SigType) -> (SignaturePublicKey, SignatureSecretKey) {
    match sig_type {
        SigType::Ed25519 => {
            let sk = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
            (
                SignaturePublicKey::Ed25519(sk.verifying_key()),
                SignatureSecretKey::Ed25519(sk),
            )
        }
        SigType::Mldsa65Ed25519 => {
            let (pk, sk) = mldsa65ed25519::generate_signature_keypair();
            (
                SignaturePublicKey::Mldsa65Ed25519(pk),
                SignatureSecretKey::Mldsa65Ed25519(sk),
            )
        }
        SigType::Mayo3Ed25519 => {
            let (pk, sk) = oqs_ed25519::generate_signature_keypair(sig::Algorithm::Mayo3);
            (
                SignaturePublicKey::OqsEd25519(pk, SigType::Mayo3Ed25519),
                SignatureSecretKey::OqsEd25519(sk, SigType::Mayo3Ed25519),
            )
        }
    }
}

/// A parsed hybrid KEM secret key.
pub struct KemSecretKey {
    x25519: x25519_dalek::StaticSecret,
    mlkem: mlkem768::SecretKey,
}

/// Construct a SHA-256 HKDF instance from an X25519 shared secret and
/// an MLKEM shared secret. Both shared secrets are used in the
/// HKDF construction. As long as one is secure, the HKDF instance
/// is secure.
fn create_hkdf(
    x25519: &x25519_dalek::SharedSecret,
    mlkem: &mlkem768::SharedSecret,
) -> Hkdf<Sha256> {
    let mut shared_secret = [0u8; 64];
    shared_secret[0..32].copy_from_slice(x25519.as_bytes());
    shared_secret[32..].copy_from_slice(mlkem.as_bytes());

    Hkdf::<Sha256>::new(None, &shared_secret)
}

/// Helper function for decoding raw bytes into an X25519 public key. This function
/// panics if the slice does not have the correct length (which is 32).
fn x25519_public_key_from_bytes(bytes: &[u8]) -> x25519_dalek::PublicKey {
    let x25519_public_key_raw: [u8; 32] = bytes.try_into().unwrap();
    x25519_dalek::PublicKey::from(x25519_public_key_raw)
}

pub struct KemError {}

impl KemSecretKey {
    /// Decapsulate a hybrid KEM ciphertext into an HKDF instance. TODO: this function
    /// panics if the given ciphertext is not a valid encoding.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Hkdf<Sha256>, KemError> {
        if ciphertext.len() != kem_ciphertext_bytes() {
            return Err(KemError {});
        }
        // public keys in x25519 are the ciphertexts in KEMs (more powerful than that
        // actually, but we don't need that here)
        // due to the check above, this slicing will always succeed
        let x25519_public_key = x25519_public_key_from_bytes(&ciphertext[0..32]);
        let x25519_shared_secret = self.x25519.diffie_hellman(&x25519_public_key);

        let mlkem_ciphertext = match mlkem768::Ciphertext::from_bytes(&ciphertext[32..]) {
            Ok(ct) => ct,
            Err(_) => return Err(KemError {}),
        };
        let mlkem_shared_secret = mlkem768::decapsulate(&mlkem_ciphertext, &self.mlkem);

        Ok(create_hkdf(&x25519_shared_secret, &mlkem_shared_secret))
    }
}

/// A parsed hybrid KEM public key.
pub struct KemPublicKey {
    x25519: x25519_dalek::PublicKey,
    mlkem: mlkem768::PublicKey,
}

/// The size of a hybrid KEM public key in bytes. Always 1216.
pub const fn kem_public_key_bytes() -> usize {
    32 + mlkem768::public_key_bytes()
}

/// The size of a hybrid KEM ciphertext in bytes. Always 1120.
pub const fn kem_ciphertext_bytes() -> usize {
    32 + mlkem768::ciphertext_bytes()
}

impl KemPublicKey {
    /// Encapsulate a shared secret for this hybrid KEM public key. It returns a secure HKDF,
    /// which can be expanded into more secrets. `encapsulate` also returns a hybrid KEM
    /// ciphertext, which can be transmitted across the network securely. Only the owner of
    /// the secret key associated with this public key can decapsulate the ciphertext, and
    /// reconstruct the shared HKDF.
    pub fn encapsulate(&self) -> (Hkdf<Sha256>, [u8; kem_ciphertext_bytes()]) {
        let x25519_secret = x25519_dalek::EphemeralSecret::random_from_rng(&mut rand_core::OsRng);
        // the ephemeral x25519 public key is the ciphertext, we can combine our secret key with
        // the receiver's public key, and the receiver can combine their secret key with our
        // ciphertext / public key to get the shared secret
        let x25519_public_key = x25519_dalek::PublicKey::from(&x25519_secret);
        let x25519_shared_secret = x25519_secret.diffie_hellman(&self.x25519);

        let (mlkem_shared_secret, mlkem_ciphertext) = mlkem768::encapsulate(&self.mlkem);

        let hk = create_hkdf(&x25519_shared_secret, &mlkem_shared_secret);

        let mut ciphertext = [0u8; kem_ciphertext_bytes()];
        ciphertext[0..32].copy_from_slice(x25519_public_key.as_bytes());
        ciphertext[32..].copy_from_slice(mlkem_ciphertext.as_bytes());

        (hk, ciphertext)
    }

    /// Serialize this hybrid KEM public key into raw bytes.
    pub fn as_bytes(&self) -> Vec<u8> {
        let mut result = Vec::new();
        result.extend_from_slice(self.x25519.as_bytes());
        result.extend_from_slice(self.mlkem.as_bytes());
        result
    }

    /// Parse a hybrid KEM public key from raw bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<KemPublicKey, KemError> {
        if bytes.len() != kem_public_key_bytes() {
            return Err(KemError {});
        }
        let x25519 = x25519_public_key_from_bytes(&bytes[0..32]);
        let mlkem = match mlkem768::PublicKey::from_bytes(&bytes[32..]) {
            Ok(pk) => pk,
            Err(_) => return Err(KemError {}),
        };
        Ok(KemPublicKey { x25519, mlkem })
    }
}

/// Generate a fresh hybrid KEM keypair, consisting of a public key and a secret key.
pub fn generate_kem_keypair() -> (KemPublicKey, KemSecretKey) {
    let x25519_secret_key = x25519_dalek::StaticSecret::random_from_rng(&mut rand_core::OsRng);
    let x25519_public_key = x25519_dalek::PublicKey::from(&x25519_secret_key);

    let (mlkem_public_key, mlkem_secret_key) = mlkem768::keypair();

    (
        KemPublicKey {
            x25519: x25519_public_key,
            mlkem: mlkem_public_key,
        },
        KemSecretKey {
            x25519: x25519_secret_key,
            mlkem: mlkem_secret_key,
        },
    )
}
