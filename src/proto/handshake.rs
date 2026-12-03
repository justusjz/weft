use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::{
    crypto::{SigningKey, kem::EncapsulationKey},
    proto::certificate::Certificate,
};

#[derive(Serialize, Deserialize)]
struct HandshakeInit {
    /// The tunnel ID that should be used in data packets to the initiator.
    tunnel_id: u32,
    /// The timestamp this message was sent at.
    timestamp: SystemTime,
    /// The KEM public key for this handshake.
    encapsulation_key: EncapsulationKey,
    /// The certificate of the initiator.
    certificate: Certificate,
}

impl HandshakeInit {
    /*pub fn encode(
        tunnel_id: u32,
        timestamp: SystemTime,
        encapsulation_key: EncapsulationKey,
        certificate: Certificate,
        signing_key: &SigningKey,
        handshake_id: u128,
    ) -> Vec<u8> {
        let mut msg = Vec::new();
        ciborium::into_writer(
            &HandshakeInit {
                tunnel_id,
                timestamp,
                encapsulation_key,
                certificate,
            },
            &mut msg,
        )
        .unwrap();
        let transcript_hash = signing_key
            .hasher()
            .update(&msg)
            .update(&handshake_id.to_le_bytes())
            .finalize();
        let sig = signature_secret_key.sign(&transcript_hash);
        let mut envelope = Vec::new();
        ciborium::into_writer(&HandshakeEnvelope { msg, sig }, &mut envelope).unwrap();
        envelope
    }*/
}
