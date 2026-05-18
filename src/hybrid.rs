use ed25519_dalek::ed25519::signature::Signer;
use hkdf::Hkdf;
use pqcrypto::{
    kem::mlkem768,
    sign::mldsa65::{self},
    traits::{
        kem::{Ciphertext, PublicKey, SharedSecret},
        sign::{DetachedSignature, PublicKey as SignPublicKey, SecretKey},
    },
};
use sha2::Sha256;

use crate::pem::{decode_pem, encode_pem};

/// Stores a parsed hybrid signature secret key.
pub struct SignatureSecretKey {
    eddsa: ed25519_dalek::SigningKey,
    mldsa: mldsa65::SecretKey,
}

/// Returns the number of bytes in a hybrid signature. Always 3373.
pub const fn signature_bytes() -> usize {
    ed25519_dalek::SIGNATURE_LENGTH + mldsa65::signature_bytes()
}

/// Returns the number of bytes in a hybrid signature public key. Always 1984.
pub const fn signature_public_key_bytes() -> usize {
    ed25519_dalek::PUBLIC_KEY_LENGTH + mldsa65::public_key_bytes()
}

#[derive(Debug)]
pub struct KeyDecodeError {}

impl SignatureSecretKey {
    /// Parse a PEM-encoded hybrid signature secret key.
    pub fn from_pem(pem: &str) -> Result<SignatureSecretKey, KeyDecodeError> {
        let bytes = match decode_pem(pem, "SECRET KEY") {
            Ok(bytes) => bytes,
            Err(_) => return Err(KeyDecodeError {}),
        };
        if bytes.len() != ed25519_dalek::SECRET_KEY_LENGTH + mldsa65::secret_key_bytes() {
            return Err(KeyDecodeError {});
        }
        let eddsa = ed25519_dalek::SigningKey::from_bytes(
            bytes[0..ed25519_dalek::SECRET_KEY_LENGTH]
                .try_into()
                // this can't panic, since the slice above definitely has length 32
                .unwrap(),
        );
        let mldsa = match mldsa65::SecretKey::from_bytes(&bytes[ed25519_dalek::SECRET_KEY_LENGTH..])
        {
            Ok(sk) => sk,
            Err(_) => return Err(KeyDecodeError {}),
        };
        Ok(SignatureSecretKey { eddsa, mldsa })
    }

    /// Encode the hybrid signature secret key as PEM, useful for storing
    /// in a somewhat human-readable format.
    pub fn as_pem(&self) -> String {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(self.eddsa.as_bytes());
        bytes.extend_from_slice(self.mldsa.as_bytes());
        encode_pem(&bytes, "SECRET KEY")
    }

    /// Sign a message using this hybrid signature secret key.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let mldsa_sig = mldsa65::detached_sign(msg, &self.mldsa);
        let eddsa_sig = self.eddsa.sign(msg);
        let mut result = Vec::new();
        result.extend_from_slice(&eddsa_sig.to_bytes());
        result.extend_from_slice(mldsa_sig.as_bytes());
        result
    }
}

/// A parsed hybrid signature public key.
#[derive(PartialEq)]
pub struct SignaturePublicKey {
    eddsa: ed25519_dalek::VerifyingKey,
    mldsa: mldsa65::PublicKey,
}

pub struct SignatureError {}

impl SignaturePublicKey {
    /// Parse a raw hybrid signature public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<SignaturePublicKey, KeyDecodeError> {
        if bytes.len() != signature_public_key_bytes() {
            return Err(KeyDecodeError {});
        }
        let eddsa = match ed25519_dalek::VerifyingKey::from_bytes(
            bytes[0..ed25519_dalek::PUBLIC_KEY_LENGTH]
                .try_into()
                // this is safe, the slice definitely has length 32
                .unwrap(),
        ) {
            Ok(pk) => pk,
            Err(_) => return Err(KeyDecodeError {}),
        };
        let mldsa = match mldsa65::PublicKey::from_bytes(&bytes[32..]) {
            Ok(pk) => pk,
            Err(_) => return Err(KeyDecodeError {}),
        };
        Ok(SignaturePublicKey { eddsa, mldsa })
    }

    /// Serialize a hybrid signature public key as raw bytes.
    pub fn as_bytes(&self) -> Vec<u8> {
        let mut result = Vec::new();
        result.extend_from_slice(self.eddsa.as_bytes());
        result.extend_from_slice(self.mldsa.as_bytes());
        result
    }

    /// Parse a PEM-encoded hybrid signature public key.
    /// Expects `----- BEGIN/END WEFT CA -----` headers.
    pub fn from_pem(pem: &str) -> Result<SignaturePublicKey, KeyDecodeError> {
        let bytes = match decode_pem(pem, "CA") {
            Ok(bytes) => bytes,
            Err(_) => return Err(KeyDecodeError {}),
        };
        SignaturePublicKey::from_bytes(&bytes)
    }

    /// Encode hybrid signature public key as PEM. The PEM header is
    /// always `CA`, because this is intended for use with CA
    /// certificates.
    pub fn as_pem(&self) -> String {
        encode_pem(&self.as_bytes(), "CA")
    }

    /// Verify that the given `sig` is a valid signature for this `msg` and hybrid
    /// signature public key.
    pub fn verify(&self, sig: &[u8], msg: &[u8]) -> Result<(), SignatureError> {
        if sig.len() != signature_bytes() {
            return Err(SignatureError {});
        }
        let eddsa_sig = ed25519_dalek::Signature::from_bytes(
            // this is safe, because the slice always has length 64
            sig[0..ed25519_dalek::SIGNATURE_LENGTH].try_into().unwrap(),
        );
        let mldsa_sig =
            match mldsa65::DetachedSignature::from_bytes(&sig[ed25519_dalek::SIGNATURE_LENGTH..]) {
                Ok(sig) => sig,
                Err(_) => return Err(SignatureError {}),
            };
        if self.eddsa.verify_strict(msg, &eddsa_sig).is_ok()
            && mldsa65::verify_detached_signature(&mldsa_sig, msg, &self.mldsa).is_ok()
        {
            Ok(())
        } else {
            Err(SignatureError {})
        }
    }
}

/// Generate a fresh hybrid signature keypair, consisting of one public key and one
/// secret key.
pub fn generate_signature_keypair() -> (SignaturePublicKey, SignatureSecretKey) {
    let (mldsa_public_key, mldsa_secret_key) = mldsa65::keypair();
    let eddsa_secret_key = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
    (
        SignaturePublicKey {
            eddsa: eddsa_secret_key.verifying_key(),
            mldsa: mldsa_public_key,
        },
        SignatureSecretKey {
            eddsa: eddsa_secret_key,
            mldsa: mldsa_secret_key,
        },
    )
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
