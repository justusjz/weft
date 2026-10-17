use std::time::SystemTime;

use serde::{Deserialize, Serialize};

/*#[derive(Serialize, Deserialize)]
struct RawHandshakeInit {
    /// The tunnel ID that should be used in data packets to the initiator.
    tunnel_id: u32,
    /// The timestamp this message was sent at.
    timestamp: SystemTime,
    /// The KEM public key for this handshake.
    #[serde(with = "serde_bytes")]
    kem_public_key: Vec<u8>,
    /// The certificate of the initiator.
    #[serde(with = "serde_bytes")]
    certificate: Vec<u8>,
}

impl HandshakeInit {
    pub fn encode(
        tunnel_id: u32,
        timestamp: SystemTime,
        kem_public_key: Vec<u8>,
        certificate: Vec<u8>,
        signature_secret_key: &crypto::SignatureSecretKey,
        handshake_id: u128,
    ) -> Vec<u8> {
        let mut msg = Vec::new();
        ciborium::into_writer(
            &RawHandshakeInit {
                tunnel_id,
                timestamp,
                certificate,
                kem_public_key,
            },
            &mut msg,
        )
        .unwrap();
        let transcript_hash = signature_secret_key
            .hasher()
            .update(&msg)
            .update(&handshake_id.to_le_bytes())
            .finalize();
        let sig = signature_secret_key.sign(&transcript_hash);
        let mut envelope = Vec::new();
        ciborium::into_writer(&HandshakeEnvelope { msg, sig }, &mut envelope).unwrap();
        envelope
    }
}*/
