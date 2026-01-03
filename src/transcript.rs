use crate::hybrid;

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

    pub fn sign(&self, secret_key: &hybrid::SignatureSecretKey) -> Vec<u8> {
        secret_key.sign(&self.message)
    }

    pub fn is_valid_signature(
        &self,
        signature: &[u8],
        public_key: &hybrid::SignaturePublicKey,
    ) -> bool {
        public_key.verify(signature, &self.message).is_ok()
    }
}
