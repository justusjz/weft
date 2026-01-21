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

pub struct SignatureSecretKey {
    eddsa: ed25519_dalek::SigningKey,
    mldsa: mldsa65::SecretKey,
}

pub fn signature_bytes() -> usize {
    ed25519_dalek::SIGNATURE_LENGTH + mldsa65::signature_bytes()
}

pub fn signature_public_key_bytes() -> usize {
    ed25519_dalek::PUBLIC_KEY_LENGTH + mldsa65::public_key_bytes()
}

impl SignatureSecretKey {
    pub fn from_pem(pem: &str) -> SignatureSecretKey {
        let bytes = decode_pem(pem, "SECRET KEY");
        let eddsa = ed25519_dalek::SigningKey::from_bytes(
            bytes[0..ed25519_dalek::SECRET_KEY_LENGTH]
                .try_into()
                .unwrap(),
        );
        let mldsa =
            mldsa65::SecretKey::from_bytes(&bytes[ed25519_dalek::SECRET_KEY_LENGTH..]).unwrap();
        SignatureSecretKey { eddsa, mldsa }
    }

    pub fn as_pem(&self) -> String {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(self.eddsa.as_bytes());
        bytes.extend_from_slice(self.mldsa.as_bytes());
        encode_pem(&bytes, "SECRET KEY")
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let mldsa_sig = mldsa65::detached_sign(msg, &self.mldsa);
        let eddsa_sig = self.eddsa.sign(msg);
        let mut result = Vec::new();
        result.extend_from_slice(&eddsa_sig.to_bytes());
        result.extend_from_slice(mldsa_sig.as_bytes());
        result
    }
}

#[derive(PartialEq)]
pub struct SignaturePublicKey {
    eddsa: ed25519_dalek::VerifyingKey,
    mldsa: mldsa65::PublicKey,
}

pub enum SignatureError {
    Unspecified,
}

impl SignaturePublicKey {
    pub fn from_bytes(bytes: &[u8]) -> SignaturePublicKey {
        SignaturePublicKey {
            eddsa: ed25519_dalek::VerifyingKey::from_bytes(
                bytes[0..ed25519_dalek::PUBLIC_KEY_LENGTH]
                    .try_into()
                    .unwrap(),
            )
            .unwrap(),
            mldsa: mldsa65::PublicKey::from_bytes(&bytes[32..]).unwrap(),
        }
    }

    pub fn as_bytes(&self) -> Vec<u8> {
        let mut result = Vec::new();
        result.extend_from_slice(self.eddsa.as_bytes());
        result.extend_from_slice(self.mldsa.as_bytes());
        result
    }

    pub fn from_pem(pem: &str) -> SignaturePublicKey {
        SignaturePublicKey::from_bytes(&decode_pem(pem, "CA"))
    }

    pub fn as_pem(&self) -> String {
        encode_pem(&self.as_bytes(), "CA")
    }

    pub fn verify(&self, sig: &[u8], msg: &[u8]) -> Result<(), SignatureError> {
        let eddsa_sig = ed25519_dalek::Signature::from_bytes(
            sig[0..ed25519_dalek::SIGNATURE_LENGTH].try_into().unwrap(),
        );
        let mldsa_sig =
            mldsa65::DetachedSignature::from_bytes(&sig[ed25519_dalek::SIGNATURE_LENGTH..])
                .unwrap();
        if self.eddsa.verify_strict(msg, &eddsa_sig).is_ok()
            && mldsa65::verify_detached_signature(&mldsa_sig, msg, &self.mldsa).is_ok()
        {
            Ok(())
        } else {
            Err(SignatureError::Unspecified)
        }
    }
}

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

pub struct KemSecretKey {
    x25519: x25519_dalek::StaticSecret,
    mlkem: mlkem768::SecretKey,
}

fn create_hkdf(
    x25519: &x25519_dalek::SharedSecret,
    mlkem: &mlkem768::SharedSecret,
) -> Hkdf<Sha256> {
    let mut shared_secret = [0u8; 64];
    shared_secret[0..32].copy_from_slice(x25519.as_bytes());
    shared_secret[32..].copy_from_slice(mlkem.as_bytes());

    Hkdf::<Sha256>::new(None, &shared_secret)
}

fn x25519_public_key_from_bytes(bytes: &[u8]) -> x25519_dalek::PublicKey {
    let x25519_public_key_raw: [u8; 32] = bytes.try_into().unwrap();
    x25519_dalek::PublicKey::from(x25519_public_key_raw)
}

impl KemSecretKey {
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Hkdf<Sha256> {
        let x25519_public_key = x25519_public_key_from_bytes(&ciphertext[0..32]);
        let x25519_shared_secret = self.x25519.diffie_hellman(&x25519_public_key);

        let mlkem_ciphertext = mlkem768::Ciphertext::from_bytes(&ciphertext[32..]).unwrap();
        let mlkem_shared_secret = mlkem768::decapsulate(&mlkem_ciphertext, &self.mlkem);

        create_hkdf(&x25519_shared_secret, &mlkem_shared_secret)
    }
}

pub struct KemPublicKey {
    x25519: x25519_dalek::PublicKey,
    mlkem: mlkem768::PublicKey,
}

pub const fn kem_public_key_bytes() -> usize {
    32 + mlkem768::public_key_bytes()
}

pub const fn kem_ciphertext_bytes() -> usize {
    32 + mlkem768::ciphertext_bytes()
}

impl KemPublicKey {
    pub fn encapsulate(&self) -> (Hkdf<Sha256>, [u8; kem_ciphertext_bytes()]) {
        let x25519_secret = x25519_dalek::EphemeralSecret::random_from_rng(&mut rand_core::OsRng);
        let x25519_public_key = x25519_dalek::PublicKey::from(&x25519_secret);
        let x25519_shared_secret = x25519_secret.diffie_hellman(&self.x25519);

        let (mlkem_shared_secret, mlkem_ciphertext) = mlkem768::encapsulate(&self.mlkem);

        let hk = create_hkdf(&x25519_shared_secret, &mlkem_shared_secret);

        let mut ciphertext = [0u8; kem_ciphertext_bytes()];
        ciphertext[0..32].copy_from_slice(x25519_public_key.as_bytes());
        ciphertext[32..].copy_from_slice(mlkem_ciphertext.as_bytes());

        (hk, ciphertext)
    }

    pub fn as_bytes(&self) -> Vec<u8> {
        let mut result = Vec::new();
        result.extend_from_slice(self.x25519.as_bytes());
        result.extend_from_slice(self.mlkem.as_bytes());
        result
    }

    pub fn from_bytes(bytes: &[u8]) -> KemPublicKey {
        let x25519 = x25519_public_key_from_bytes(&bytes[0..32]);
        let mlkem = mlkem768::PublicKey::from_bytes(&bytes[32..]).unwrap();
        KemPublicKey { x25519, mlkem }
    }
}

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
