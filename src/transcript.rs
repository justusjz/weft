use pqcrypto::sign::mldsa65;

pub struct Transcript {
    message: Vec<u8>,
}

impl Transcript {
    pub fn new() -> Transcript {
        Transcript {
            message: Vec::new(),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.message
            .extend_from_slice(&u32::to_le_bytes(data.len() as u32));
        self.message.extend_from_slice(data);
    }

    pub fn sign(&self, secret_key: &mldsa65::SecretKey) -> mldsa65::DetachedSignature {
        mldsa65::detached_sign(&self.message, secret_key)
    }

    pub fn is_valid_signature(
        &self,
        signature: &mldsa65::DetachedSignature,
        public_key: &mldsa65::PublicKey,
    ) -> bool {
        mldsa65::verify_detached_signature(signature, &self.message, public_key).is_ok()
    }
}
