use hkdf::Hkdf;
use ml_dsa::KeyExport;
use ml_kem::{Decapsulate, Encapsulate};
use serde::{Deserialize, Serialize};
use sha3::Sha3_256;

#[repr(u8)]
#[derive(Serialize, Deserialize)]
enum KemType {
    Mlkem768X25519,
}

#[derive(Clone)]
enum EncapsulationKeyEnum {
    Mlkem768X25519(
        ml_kem::EncapsulationKey<ml_kem::MlKem768>,
        x25519_dalek::PublicKey,
    ),
}

#[derive(Serialize, Deserialize)]
struct RawEncapsulationKey {
    kem_type: KemType,
    #[serde(with = "serde_bytes")]
    data: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(try_from = "RawEncapsulationKey", into = "RawEncapsulationKey")]
pub struct EncapsulationKey {
    key: EncapsulationKeyEnum,
}

const MLKEM768_EK_LEN: usize = 1184;
const X25519_EK_LEN: usize = 32;

impl TryFrom<RawEncapsulationKey> for EncapsulationKey {
    type Error = String;
    fn try_from(value: RawEncapsulationKey) -> Result<Self, Self::Error> {
        match value.kem_type {
            KemType::Mlkem768X25519 => {
                if value.data.len() != MLKEM768_EK_LEN + X25519_EK_LEN {
                    return Err(format!(
                        "Expected encapsulation key of length {} but got length {}",
                        MLKEM768_EK_LEN + X25519_EK_LEN,
                        value.data.len()
                    ));
                }
                let mlkem = ml_kem::EncapsulationKey::<ml_kem::MlKem768>::new(
                    value.data[0..MLKEM768_EK_LEN].try_into().unwrap(),
                )
                .map_err(|e| e.to_string())?;
                let ecdh_bytes: [u8; X25519_EK_LEN] =
                    value.data[MLKEM768_EK_LEN..].try_into().unwrap();
                let ecdh = x25519_dalek::PublicKey::from(ecdh_bytes);
                Ok(EncapsulationKey {
                    key: EncapsulationKeyEnum::Mlkem768X25519(mlkem, ecdh),
                })
            }
        }
    }
}

impl Into<RawEncapsulationKey> for EncapsulationKey {
    fn into(self) -> RawEncapsulationKey {
        match &self.key {
            EncapsulationKeyEnum::Mlkem768X25519(mlkem, ecdh) => {
                let mut bytes = Vec::new();
                bytes.extend_from_slice(&mlkem.to_bytes());
                bytes.extend_from_slice(&ecdh.to_bytes());
                RawEncapsulationKey {
                    kem_type: KemType::Mlkem768X25519,
                    data: bytes,
                }
            }
        }
    }
}

// TODO(handshake): the combiner only hashes the two shared secrets. The X25519
// half is not IND-CCA on its own, so its ciphertext and public key should be
// bound into the KDF input as well (cf. X-Wing). Fix together with the handshake.
fn create_hkdf(
    mlkem_shared_secret: ml_kem::SharedKey,
    ecdh_shared_secret: x25519_dalek::SharedSecret,
) -> Hkdf<Sha3_256> {
    let mut shared_secret = [0u8; 64];
    shared_secret[0..32].copy_from_slice(&mlkem_shared_secret);
    shared_secret[32..64].copy_from_slice(ecdh_shared_secret.as_bytes());
    Hkdf::new(None, &shared_secret)
}

impl EncapsulationKey {
    pub fn encapsulate(&self) -> ([u8; MLKEM768_CT_LEN + X25519_CT_LEN], SharedSecret) {
        match &self.key {
            EncapsulationKeyEnum::Mlkem768X25519(mlkem, ecdh) => {
                let (mlkem_ciphertext, mlkem_shared_secret) =
                    mlkem.encapsulate_with_rng(&mut rand::rng());
                let ecdh_ephemeral =
                    x25519_dalek::EphemeralSecret::random_from_rng(&mut rand::rng());
                let ecdh_ciphertext = x25519_dalek::PublicKey::from(&ecdh_ephemeral);
                let ecdh_shared_secret = ecdh_ephemeral.diffie_hellman(ecdh);

                let mut ciphertext = [0u8; MLKEM768_CT_LEN + X25519_CT_LEN];
                ciphertext[0..MLKEM768_CT_LEN].copy_from_slice(&mlkem_ciphertext);
                ciphertext[MLKEM768_CT_LEN..].copy_from_slice(ecdh_ciphertext.as_bytes());

                (
                    ciphertext,
                    SharedSecret {
                        hkdf: create_hkdf(mlkem_shared_secret, ecdh_shared_secret),
                    },
                )
            }
        }
    }
}

enum DecapsulationKeyEnum {
    Mlkem768X25519(
        ml_kem::DecapsulationKey<ml_kem::MlKem768>,
        x25519_dalek::EphemeralSecret,
    ),
}

pub struct DecapsulationKey {
    key: DecapsulationKeyEnum,
}

pub struct SharedSecret {
    hkdf: Hkdf<Sha3_256>,
}

const MLKEM768_CT_LEN: usize = 1_088;
const X25519_CT_LEN: usize = 32;

impl DecapsulationKey {
    pub fn decapsulate(self, ciphertext: &[u8]) -> Result<SharedSecret, String> {
        match self.key {
            DecapsulationKeyEnum::Mlkem768X25519(mlkem, ecdh) => {
                if ciphertext.len() != MLKEM768_CT_LEN + X25519_CT_LEN {
                    // TODO(handshake): message and lengths below refer to the
                    // encapsulation key, should be MLKEM768_CT_LEN + X25519_CT_LEN.
                    return Err(format!(
                        "Expected encapsulation key of length {} but got length {}",
                        MLKEM768_EK_LEN + X25519_EK_LEN,
                        ciphertext.len()
                    ));
                }

                let mlkem_ciphertext_bytes: [u8; MLKEM768_CT_LEN] =
                    ciphertext[0..MLKEM768_CT_LEN].try_into().unwrap();
                let mlkem_ciphertext =
                    ml_kem::Ciphertext::<ml_kem::MlKem768>::from(mlkem_ciphertext_bytes);
                // BUG(handshake): this reads the first 32 bytes of the ML-KEM
                // ciphertext instead of the X25519 share; must be
                // ciphertext[MLKEM768_CT_LEN..]. Both sides will derive different keys.
                let ecdh_ciphertext_bytes: [u8; X25519_CT_LEN] =
                    ciphertext[0..X25519_CT_LEN].try_into().unwrap();
                let ecdh_ciphertext = x25519_dalek::PublicKey::from(ecdh_ciphertext_bytes);

                Ok(SharedSecret {
                    hkdf: create_hkdf(
                        mlkem.decapsulate(&mlkem_ciphertext),
                        ecdh.diffie_hellman(&ecdh_ciphertext),
                    ),
                })
            }
        }
    }
}
