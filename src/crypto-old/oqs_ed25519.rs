use ed25519_dalek::Signer;
use oqs::sig;

pub struct SecretKey {
    oqs_alg: sig::Sig,
    oqs: sig::SecretKey,
    eddsa: ed25519_dalek::SigningKey,
}

impl SecretKey {
    pub fn from_bytes(bytes: &[u8], alg: sig::Algorithm) -> Option<SecretKey> {
        if bytes.len() <= ed25519_dalek::SECRET_KEY_LENGTH {
            return None;
        }
        let oqs_alg = sig::Sig::new(alg).unwrap();
        let eddsa = ed25519_dalek::SigningKey::from_bytes(
            bytes[0..ed25519_dalek::SECRET_KEY_LENGTH]
                .try_into()
                .unwrap(),
        );
        let oqs = oqs_alg
            .secret_key_from_bytes(&bytes[ed25519_dalek::SECRET_KEY_LENGTH..])?
            .to_owned();
        Some(SecretKey {
            oqs_alg,
            oqs,
            eddsa,
        })
    }

    pub fn as_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(self.eddsa.as_bytes());
        bytes.extend_from_slice(self.oqs.as_ref());
        bytes
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let oqs_sig = self.oqs_alg.sign(msg, &self.oqs).unwrap().into_vec();
        let eddsa_sig = self.eddsa.sign(msg);
        let mut result = Vec::new();
        result.extend_from_slice(&eddsa_sig.to_bytes());
        result.extend_from_slice(oqs_sig.as_slice());
        result
    }
}

pub struct PublicKey {
    oqs_alg: sig::Sig,
    oqs: sig::PublicKey,
    eddsa: ed25519_dalek::VerifyingKey,
}

impl PublicKey {
    pub fn from_bytes(bytes: &[u8], alg: sig::Algorithm) -> Option<PublicKey> {
        if bytes.len() <= ed25519_dalek::PUBLIC_KEY_LENGTH {
            return None;
        }
        let oqs_alg = sig::Sig::new(alg).unwrap();
        let eddsa = match ed25519_dalek::VerifyingKey::from_bytes(
            bytes[0..ed25519_dalek::PUBLIC_KEY_LENGTH]
                .try_into()
                .unwrap(),
        ) {
            Ok(pk) => pk,
            Err(_) => return None,
        };
        let oqs = oqs_alg
            .public_key_from_bytes(&bytes[ed25519_dalek::PUBLIC_KEY_LENGTH..])?
            .to_owned();
        Some(PublicKey {
            oqs_alg,
            oqs,
            eddsa,
        })
    }

    pub fn as_bytes(&self) -> Vec<u8> {
        let mut result = Vec::new();
        result.extend_from_slice(self.eddsa.as_bytes());
        result.extend_from_slice(self.oqs.as_ref());
        result
    }

    pub fn verify(&self, sig: &[u8], msg: &[u8]) -> bool {
        if sig.len() <= ed25519_dalek::SIGNATURE_LENGTH {
            return false;
        }
        let eddsa_sig = ed25519_dalek::Signature::from_bytes(
            sig[0..ed25519_dalek::SIGNATURE_LENGTH].try_into().unwrap(),
        );
        let oqs_sig = match self
            .oqs_alg
            .signature_from_bytes(&sig[ed25519_dalek::SIGNATURE_LENGTH..])
        {
            Some(sig) => sig,
            None => return false,
        };
        self.eddsa.verify_strict(msg, &eddsa_sig).is_ok()
            && self.oqs_alg.verify(msg, &oqs_sig, &self.oqs).is_ok()
    }
}

pub fn generate_signature_keypair(alg: sig::Algorithm) -> (PublicKey, SecretKey) {
    let oqs_alg = sig::Sig::new(alg).unwrap();
    let (oqs_public_key, oqs_secret_key) = oqs_alg.keypair().unwrap();
    let eddsa_secret_key = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
    (
        PublicKey {
            oqs_alg,
            eddsa: eddsa_secret_key.verifying_key(),
            oqs: oqs_public_key,
        },
        SecretKey {
            oqs_alg: sig::Sig::new(alg).unwrap(),
            eddsa: eddsa_secret_key,
            oqs: oqs_secret_key,
        },
    )
}
