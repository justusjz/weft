use ed25519_dalek::Signer;
use pqcrypto::{
    sign::mldsa65,
    traits::sign::{DetachedSignature, PublicKey as PublicKeyTrait, SecretKey as SecretKeyTrait},
};

pub struct SecretKey {
    eddsa: ed25519_dalek::SigningKey,
    mldsa: mldsa65::SecretKey,
}

impl SecretKey {
    pub fn from_bytes(bytes: &[u8]) -> Option<SecretKey> {
        let eddsa = ed25519_dalek::SigningKey::from_bytes(
            bytes[0..ed25519_dalek::SECRET_KEY_LENGTH]
                .try_into()
                // this can't panic, since the slice above definitely has length 32
                .unwrap(),
        );
        let mldsa = match mldsa65::SecretKey::from_bytes(&bytes[ed25519_dalek::SECRET_KEY_LENGTH..])
        {
            Ok(sk) => sk,
            Err(_) => return None,
        };
        Some(SecretKey { eddsa, mldsa })
    }

    pub fn as_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(self.eddsa.as_bytes());
        bytes.extend_from_slice(self.mldsa.as_bytes());
        bytes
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

#[derive(Debug)]
pub struct PublicKey {
    eddsa: ed25519_dalek::VerifyingKey,
    mldsa: mldsa65::PublicKey,
}

impl PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Option<PublicKey> {
        if bytes.len() != ed25519_dalek::PUBLIC_KEY_LENGTH + mldsa65::public_key_bytes() {
            return None;
        }
        let eddsa = match ed25519_dalek::VerifyingKey::from_bytes(
            bytes[0..ed25519_dalek::PUBLIC_KEY_LENGTH]
                .try_into()
                // this is safe, the slice definitely has length 32
                .unwrap(),
        ) {
            Ok(pk) => pk,
            Err(_) => return None,
        };
        let mldsa = match mldsa65::PublicKey::from_bytes(&bytes[ed25519_dalek::PUBLIC_KEY_LENGTH..])
        {
            Ok(pk) => pk,
            Err(_) => return None,
        };
        Some(PublicKey { eddsa, mldsa })
    }

    pub fn as_bytes(&self) -> Vec<u8> {
        let mut result = Vec::new();
        result.extend_from_slice(self.eddsa.as_bytes());
        result.extend_from_slice(self.mldsa.as_bytes());
        result
    }

    pub fn verify(&self, sig: &[u8], msg: &[u8]) -> bool {
        if sig.len() != ed25519_dalek::SIGNATURE_LENGTH + mldsa65::signature_bytes() {
            return false;
        }
        let eddsa_sig = ed25519_dalek::Signature::from_bytes(
            // this is safe, because the slice always has length 64
            sig[0..ed25519_dalek::SIGNATURE_LENGTH].try_into().unwrap(),
        );
        let mldsa_sig =
            match mldsa65::DetachedSignature::from_bytes(&sig[ed25519_dalek::SIGNATURE_LENGTH..]) {
                Ok(sig) => sig,
                Err(_) => return false,
            };
        if self.eddsa.verify_strict(msg, &eddsa_sig).is_ok()
            && mldsa65::verify_detached_signature(&mldsa_sig, msg, &self.mldsa).is_ok()
        {
            true
        } else {
            false
        }
    }
}

pub fn generate_signature_keypair() -> (PublicKey, SecretKey) {
    let (mldsa_public_key, mldsa_secret_key) = mldsa65::keypair();
    let eddsa_secret_key = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
    (
        PublicKey {
            eddsa: eddsa_secret_key.verifying_key(),
            mldsa: mldsa_public_key,
        },
        SecretKey {
            eddsa: eddsa_secret_key,
            mldsa: mldsa_secret_key,
        },
    )
}
