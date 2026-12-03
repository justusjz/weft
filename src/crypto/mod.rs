use ml_dsa::{KeyExport, Keypair, Signer, Verifier};
use serde::{Deserialize, Serialize};

use crate::crypto::VerifyingKeyEnum::Mldsa44Ed25519;

pub mod kem;

#[derive(Clone)]
enum VerifyingKeyEnum {
    Mldsa44Ed25519(
        ml_dsa::VerifyingKey<ml_dsa::MlDsa44>,
        ed25519_dalek::VerifyingKey,
    ),
}

#[repr(u8)]
#[derive(Serialize, Deserialize)]
enum SigType {
    Mldsa44Ed25519,
}

#[derive(Serialize, Deserialize)]
struct RawVerifyingKey {
    sig_type: SigType,
    #[serde(with = "serde_bytes")]
    data: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(try_from = "RawVerifyingKey", into = "RawVerifyingKey")]
pub struct VerifyingKey {
    key: VerifyingKeyEnum,
}

const MLDSA44_VK_LEN: usize = size_of::<ml_dsa::EncodedVerifyingKey<ml_dsa::MlDsa44>>();
const ED25519_VK_LEN: usize = ed25519_dalek::PUBLIC_KEY_LENGTH;

impl TryFrom<RawVerifyingKey> for VerifyingKey {
    type Error = String;
    fn try_from(value: RawVerifyingKey) -> Result<Self, Self::Error> {
        match value.sig_type {
            SigType::Mldsa44Ed25519 => {
                if value.data.len() != MLDSA44_VK_LEN + ED25519_VK_LEN {
                    return Err(format!(
                        "Expected verifying key of length {} but got length {}",
                        MLDSA44_VK_LEN + ED25519_VK_LEN,
                        value.data.len()
                    ));
                }
                let mldsa = ml_dsa::VerifyingKey::<ml_dsa::MlDsa44>::decode(
                    value.data[0..MLDSA44_VK_LEN].try_into().unwrap(),
                );
                let eddsa = ed25519_dalek::VerifyingKey::from_bytes(
                    value.data[MLDSA44_VK_LEN..].try_into().unwrap(),
                )
                .map_err(|e| e.to_string())?;
                Ok(VerifyingKey {
                    key: VerifyingKeyEnum::Mldsa44Ed25519(mldsa, eddsa),
                })
            }
        }
    }
}

impl Into<RawVerifyingKey> for VerifyingKey {
    fn into(self) -> RawVerifyingKey {
        match &self.key {
            VerifyingKeyEnum::Mldsa44Ed25519(mldsa, eddsa) => {
                let mut bytes = Vec::new();
                bytes.extend_from_slice(&mldsa.to_bytes());
                bytes.extend_from_slice(&eddsa.to_bytes());
                RawVerifyingKey {
                    sig_type: SigType::Mldsa44Ed25519,
                    data: bytes,
                }
            }
        }
    }
}

const MLDSA44_SIG_LEN: usize = size_of::<ml_dsa::EncodedSignature<ml_dsa::MlDsa44>>();
const ED25519_SIG_LEN: usize = ed25519_dalek::SIGNATURE_LENGTH;

impl VerifyingKey {
    #[must_use]
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        match &self.key {
            Mldsa44Ed25519(mldsa, eddsa) => {
                if sig.len() != MLDSA44_SIG_LEN + ED25519_SIG_LEN {
                    return false;
                }
                let mldsa_signature = match ml_dsa::Signature::<ml_dsa::MlDsa44>::decode(
                    // unwrap is safe here because we determined the length above
                    sig[0..MLDSA44_SIG_LEN].try_into().unwrap(),
                ) {
                    Some(mldsa_signature) => mldsa_signature,
                    None => return false,
                };
                let eddsa_signature = ed25519_dalek::Signature::from_bytes(
                    // unwrap is safe here because we determined the length above
                    sig[MLDSA44_SIG_LEN..].try_into().unwrap(),
                );
                mldsa.verify(msg, &mldsa_signature).is_ok()
                    && eddsa.verify_strict(msg, &eddsa_signature).is_ok()
            }
        }
    }
}

#[derive(Clone)]
enum SigningKeyEnum {
    Mldsa44Ed25519(
        ml_dsa::SigningKey<ml_dsa::MlDsa44>,
        ed25519_dalek::SigningKey,
    ),
}

#[derive(Serialize, Deserialize)]
struct RawSigningKey {
    sig_type: SigType,
    #[serde(with = "serde_bytes")]
    data: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(try_from = "RawSigningKey", into = "RawSigningKey")]
pub struct SigningKey {
    key: SigningKeyEnum,
}

const MLDSA44_SK_LEN: usize = size_of::<ml_dsa::Seed>();
const ED25519_SK_LEN: usize = ed25519_dalek::SECRET_KEY_LENGTH;

impl TryFrom<RawSigningKey> for SigningKey {
    type Error = String;

    fn try_from(value: RawSigningKey) -> Result<Self, Self::Error> {
        match value.sig_type {
            SigType::Mldsa44Ed25519 => {
                if value.data.len() != MLDSA44_SK_LEN + ED25519_SK_LEN {
                    return Err(format!(
                        "Expected signing key of length {} but got length {}",
                        MLDSA44_SK_LEN + ED25519_SK_LEN,
                        value.data.len()
                    ));
                }
                let mldsa = ml_dsa::SigningKey::from_seed(
                    value.data[0..MLDSA44_SK_LEN].try_into().unwrap(),
                );
                let eddsa = ed25519_dalek::SigningKey::from_bytes(
                    value.data[MLDSA44_SK_LEN..].try_into().unwrap(),
                );
                Ok(SigningKey {
                    key: SigningKeyEnum::Mldsa44Ed25519(mldsa, eddsa),
                })
            }
        }
    }
}

impl Into<RawSigningKey> for SigningKey {
    fn into(self) -> RawSigningKey {
        match &self.key {
            SigningKeyEnum::Mldsa44Ed25519(mldsa, eddsa) => {
                let mut bytes = Vec::new();
                bytes.extend_from_slice(&mldsa.to_seed());
                bytes.extend_from_slice(&eddsa.to_bytes());
                RawSigningKey {
                    sig_type: SigType::Mldsa44Ed25519,
                    data: bytes,
                }
            }
        }
    }
}

impl SigningKey {
    pub fn verifying_key(&self) -> VerifyingKey {
        match &self.key {
            SigningKeyEnum::Mldsa44Ed25519(mldsa, eddsa) => VerifyingKey {
                key: VerifyingKeyEnum::Mldsa44Ed25519(mldsa.verifying_key(), eddsa.verifying_key()),
            },
        }
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        match &self.key {
            SigningKeyEnum::Mldsa44Ed25519(mldsa, eddsa) => {
                let mut sig = Vec::new();
                sig.extend_from_slice(&mldsa.sign(msg).encode());
                sig.extend_from_slice(&eddsa.sign(msg).to_bytes());
                sig
            }
        }
    }
}
