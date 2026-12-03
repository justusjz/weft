//! KEM suites and the key schedule (see `docs/wire-format.md`,
//! "Algorithms" and "Key Schedule").
//!
//! A suite is an ordered list of component KEMs plus a hash. Public keys
//! and ciphertexts are the concatenations of the components', shared secrets
//! likewise. The same generic construction is used for every suite: the
//! shared secrets go into HKDF-Extract, the transcript into HKDF-Expand.

use aws_lc_rs::{
    agreement, digest, hkdf,
    kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768},
};
use zeroize::Zeroizing;

const MLKEM768_PUBLIC_KEY_LEN: usize = 1184;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
const X25519_LEN: usize = 32;

const SALT: &[u8] = b"weft v1";
const LABEL_I_TO_R: &[u8] = b"weft v1 initiator to responder";
const LABEL_R_TO_I: &[u8] = b"weft v1 responder to initiator";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    /// ML-KEM-768 and X25519, with SHA-256.
    MlKem768X25519,
}

#[derive(Debug, PartialEq, Eq)]
pub enum KemError {
    /// Wrong length or otherwise invalid public key or ciphertext.
    Invalid,
    /// X25519 produced an all-zero result (a low-order point).
    LowOrderPoint,
}

impl Suite {
    pub fn from_id(id: u16) -> Option<Suite> {
        match id {
            1 => Some(Suite::MlKem768X25519),
            _ => None,
        }
    }

    pub fn id(self) -> u16 {
        match self {
            Suite::MlKem768X25519 => 1,
        }
    }

    pub fn public_key_len(self) -> usize {
        match self {
            Suite::MlKem768X25519 => MLKEM768_PUBLIC_KEY_LEN + X25519_LEN,
        }
    }

    pub fn ciphertext_len(self) -> usize {
        match self {
            Suite::MlKem768X25519 => MLKEM768_CIPHERTEXT_LEN + X25519_LEN,
        }
    }

    /// The suite's hash, used for transcripts.
    pub fn hash(self, parts: &[&[u8]]) -> Vec<u8> {
        let algorithm = match self {
            Suite::MlKem768X25519 => &digest::SHA256,
        };
        let mut ctx = digest::Context::new(algorithm);
        for part in parts {
            ctx.update(part);
        }
        ctx.finish().as_ref().to_vec()
    }

    fn hkdf(self) -> hkdf::Algorithm {
        match self {
            Suite::MlKem768X25519 => hkdf::HKDF_SHA256,
        }
    }

    /// Generate an ephemeral key pair (initiator). Returns the secret and
    /// the public key for message 1.
    pub fn generate(self) -> (EphemeralSecret, Vec<u8>) {
        match self {
            Suite::MlKem768X25519 => {
                let mlkem = DecapsulationKey::generate(&ML_KEM_768).expect("ML-KEM key generation");
                let x25519 = agreement::PrivateKey::generate(&agreement::X25519)
                    .expect("X25519 key generation");
                let mut public = mlkem
                    .encapsulation_key()
                    .and_then(|k| k.key_bytes())
                    .expect("ML-KEM public key")
                    .as_ref()
                    .to_vec();
                public.extend_from_slice(
                    x25519
                        .compute_public_key()
                        .expect("X25519 public key")
                        .as_ref(),
                );
                (
                    EphemeralSecret {
                        suite: self,
                        mlkem,
                        x25519,
                    },
                    public,
                )
            }
        }
    }

    /// Encapsulate to an ephemeral public key (responder). Returns the
    /// ciphertext for message 2 and the shared secrets.
    pub fn encapsulate(self, public_key: &[u8]) -> Result<(Vec<u8>, SharedSecrets), KemError> {
        if public_key.len() != self.public_key_len() {
            return Err(KemError::Invalid);
        }
        match self {
            Suite::MlKem768X25519 => {
                let (mlkem_key, x25519_key) = public_key.split_at(MLKEM768_PUBLIC_KEY_LEN);
                let mlkem =
                    EncapsulationKey::new(&ML_KEM_768, mlkem_key).map_err(|_| KemError::Invalid)?;
                let (mlkem_ct, mlkem_ss) = mlkem.encapsulate().map_err(|_| KemError::Invalid)?;
                let ours = agreement::PrivateKey::generate(&agreement::X25519)
                    .expect("X25519 key generation");
                let x25519_ss = x25519(&ours, x25519_key)?;
                let mut ciphertext = mlkem_ct.as_ref().to_vec();
                ciphertext.extend_from_slice(
                    ours.compute_public_key()
                        .expect("X25519 public key")
                        .as_ref(),
                );
                let mut secrets = Zeroizing::new(mlkem_ss.as_ref().to_vec());
                secrets.extend_from_slice(&x25519_ss[..]);
                Ok((
                    ciphertext,
                    SharedSecrets {
                        suite: self,
                        secrets,
                    },
                ))
            }
        }
    }
}

/// X25519 with the all-zero check.
fn x25519(ours: &agreement::PrivateKey, theirs: &[u8]) -> Result<Zeroizing<[u8; 32]>, KemError> {
    let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, theirs);
    let secret = agreement::agree(ours, peer, KemError::LowOrderPoint, |ss| {
        Ok(Zeroizing::new(
            <[u8; 32]>::try_from(ss).map_err(|_| KemError::Invalid)?,
        ))
    })?;
    if secret.iter().all(|&b| b == 0) {
        return Err(KemError::LowOrderPoint);
    }
    Ok(secret)
}

/// The initiator's ephemeral secret. Used exactly once.
pub struct EphemeralSecret {
    suite: Suite,
    mlkem: DecapsulationKey<aws_lc_rs::kem::AlgorithmId>,
    x25519: agreement::PrivateKey,
}

impl EphemeralSecret {
    /// Decapsulate the responder's ciphertext. Only call this once the
    /// responder's signature over the ciphertext was verified.
    pub fn decapsulate(self, ciphertext: &[u8]) -> Result<SharedSecrets, KemError> {
        if ciphertext.len() != self.suite.ciphertext_len() {
            return Err(KemError::Invalid);
        }
        match self.suite {
            Suite::MlKem768X25519 => {
                let (mlkem_ct, x25519_ct) = ciphertext.split_at(MLKEM768_CIPHERTEXT_LEN);
                let mlkem_ss = self
                    .mlkem
                    .decapsulate(Ciphertext::from(mlkem_ct))
                    .map_err(|_| KemError::Invalid)?;
                let x25519_ss = x25519(&self.x25519, x25519_ct)?;
                let mut secrets = Zeroizing::new(mlkem_ss.as_ref().to_vec());
                secrets.extend_from_slice(&x25519_ss[..]);
                Ok(SharedSecrets {
                    suite: self.suite,
                    secrets,
                })
            }
        }
    }
}

/// The components' shared secrets, concatenated in the suite's order.
pub struct SharedSecrets {
    suite: Suite,
    secrets: Zeroizing<Vec<u8>>,
}

/// The two data keys of a tunnel.
pub struct DataKeys {
    pub initiator_to_responder: Zeroizing<[u8; 32]>,
    pub responder_to_initiator: Zeroizing<[u8; 32]>,
}

impl SharedSecrets {
    /// Derive the data keys, given the hash of the full transcript
    /// (`H(msg1 || msg2 || msg3)`). Consumes the secrets.
    pub fn derive(self, transcript_hash: &[u8]) -> DataKeys {
        let prk = hkdf::Salt::new(self.suite.hkdf(), SALT).extract(&self.secrets);
        let expand = |label: &[u8]| {
            let mut key = Zeroizing::new([0u8; 32]);
            prk.expand(&[label, transcript_hash], KeyLen32)
                .and_then(|okm| okm.fill(key.as_mut()))
                .expect("HKDF output length is valid");
            key
        };
        DataKeys {
            initiator_to_responder: expand(LABEL_I_TO_R),
            responder_to_initiator: expand(LABEL_R_TO_I),
        }
    }
}

struct KeyLen32;

impl hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUITE: Suite = Suite::MlKem768X25519;

    #[test]
    fn ids() {
        assert_eq!(Suite::from_id(1), Some(SUITE));
        assert_eq!(SUITE.id(), 1);
        assert_eq!(Suite::from_id(2), None);
    }

    #[test]
    fn both_sides_derive_the_same_keys() {
        let (secret, public) = SUITE.generate();
        assert_eq!(public.len(), SUITE.public_key_len());
        let (ciphertext, responder) = SUITE.encapsulate(&public).unwrap();
        assert_eq!(ciphertext.len(), SUITE.ciphertext_len());
        let initiator = secret.decapsulate(&ciphertext).unwrap();
        assert_eq!(&initiator.secrets[..], &responder.secrets[..]);
        let th = SUITE.hash(&[b"transcript"]);
        let (a, b) = (initiator.derive(&th), responder.derive(&th));
        assert_eq!(a.initiator_to_responder, b.initiator_to_responder);
        assert_eq!(a.responder_to_initiator, b.responder_to_initiator);
        // one key per direction
        assert_ne!(a.initiator_to_responder, a.responder_to_initiator);
    }

    /// Known answer, computed independently with Python's hmac/hashlib:
    /// guards the labels, salt and order of the key schedule.
    #[test]
    fn key_schedule_known_answer() {
        let mut secrets = vec![1u8; 32];
        secrets.extend_from_slice(&[2u8; 32]);
        let keys = SharedSecrets {
            suite: SUITE,
            secrets: Zeroizing::new(secrets),
        }
        .derive(&[3u8; 32]);
        let hex = |k: &[u8; 32]| k.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(&keys.initiator_to_responder),
            "0480c535fe71ff9e0ce3bcc2948fdfece7c7840773b1d48001faa3134ef3e418"
        );
        assert_eq!(
            hex(&keys.responder_to_initiator),
            "bbf5be43297c5394e174e9c03aa8f10065ba33028024ad79c16fd86476841464"
        );
    }

    #[test]
    fn keys_depend_on_the_transcript() {
        let (secret, public) = SUITE.generate();
        let (ciphertext, responder) = SUITE.encapsulate(&public).unwrap();
        let initiator = secret.decapsulate(&ciphertext).unwrap();
        let a = initiator.derive(&SUITE.hash(&[b"one transcript"]));
        let b = responder.derive(&SUITE.hash(&[b"another transcript"]));
        assert_ne!(a.initiator_to_responder, b.initiator_to_responder);
    }

    #[test]
    fn modified_ciphertext_gives_different_secrets() {
        let (secret, public) = SUITE.generate();
        let (mut ciphertext, responder) = SUITE.encapsulate(&public).unwrap();
        // ML-KEM rejects implicitly: a modified ciphertext yields a
        // pseudorandom, different secret instead of an error
        ciphertext[0] ^= 1;
        let initiator = secret.decapsulate(&ciphertext).unwrap();
        assert_ne!(&initiator.secrets[..], &responder.secrets[..]);
    }

    #[test]
    fn rejects_bad_lengths() {
        let (secret, public) = SUITE.generate();
        assert_eq!(
            SUITE.encapsulate(&public[1..]).err(),
            Some(KemError::Invalid)
        );
        assert_eq!(secret.decapsulate(&[0; 10]).err(), Some(KemError::Invalid));
    }

    #[test]
    fn rejects_low_order_x25519_points() {
        let (secret, public) = SUITE.generate();
        let (ciphertext, _) = SUITE.encapsulate(&public).unwrap();
        // replace the X25519 share with the point of order 1 (u = 1) and
        // the all-zero encoding
        for point in [[0u8; 32], {
            let mut p = [0u8; 32];
            p[0] = 1;
            p
        }] {
            let mut bad = ciphertext.clone();
            bad[MLKEM768_CIPHERTEXT_LEN..].copy_from_slice(&point);
            let (secret, _) = SUITE.generate();
            assert_eq!(
                secret.decapsulate(&bad).err(),
                Some(KemError::LowOrderPoint)
            );
        }
        drop(secret);
        let mut bad_public = public.clone();
        bad_public[MLKEM768_PUBLIC_KEY_LEN..].fill(0);
        assert_eq!(
            SUITE.encapsulate(&bad_public).err(),
            Some(KemError::LowOrderPoint)
        );
    }
}
