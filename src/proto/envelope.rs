use serde::{Deserialize, Serialize};

use crate::crypto::VerifyingKey;

/// CBOR-encoded envelope for signed data. Contains the signature
/// and the message. Used for handshake messages and certificates.
#[derive(Serialize, Deserialize)]
pub struct Envelope {
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub msg: Vec<u8>,
}

impl Envelope {
    pub fn is_valid(&self, verifying_key: &VerifyingKey) -> bool {
        verifying_key.verify(&self.msg, &self.sig)
    }
}
