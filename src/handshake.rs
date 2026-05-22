use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    certificate::{Certificate, CertificateTBS},
    hybrid,
};

const MLDSA65ED25519: u32 = 1;

#[derive(Serialize, Deserialize)]
struct HandshakeEnvelope {
    pub sig_type: u32,
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub msg: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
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

pub struct HandshakeInit {
    pub tunnel_id: u32,
    pub timestamp: SystemTime,
    pub kem_public_key: hybrid::KemPublicKey,
    pub certificate: CertificateTBS,
}

#[derive(Serialize, Deserialize)]
struct RawHandshakeRespond {
    /// The tunnel ID that should be used in data packets to the responder.
    tunnel_id: u32,
    /// The KEM ciphertext for the initiator's KEM public key.
    #[serde(with = "serde_bytes")]
    kem_ciphertext: Vec<u8>,
    /// The certificate of the responder.
    #[serde(with = "serde_bytes")]
    certificate: Vec<u8>,
}

pub struct HandshakeRespond {
    pub tunnel_id: u32,
    pub kem_ciphertext: Vec<u8>,
    pub certificate: CertificateTBS,
}

impl HandshakeInit {
    pub fn encode(
        tunnel_id: u32,
        timestamp: SystemTime,
        kem_public_key: Vec<u8>,
        certificate: Vec<u8>,
        signature_secret_key: &hybrid::SignatureSecretKey,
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
        let transcript_hash = Sha256::new()
            .chain_update(&msg)
            .chain_update(handshake_id.to_le_bytes())
            .finalize();
        let sig = signature_secret_key.sign(&transcript_hash);
        let mut envelope = Vec::new();
        ciborium::into_writer(
            &HandshakeEnvelope {
                msg,
                sig,
                sig_type: MLDSA65ED25519,
            },
            &mut envelope,
        )
        .unwrap();
        envelope
    }

    pub fn parse(
        bytes: &[u8],
        ca_public_key: &hybrid::SignaturePublicKey,
        handshake_id: u128,
    ) -> Result<HandshakeInit, ()> {
        let envelope: HandshakeEnvelope = match ciborium::from_reader(bytes) {
            Ok(envelope) => envelope,
            Err(_) => return Err(()),
        };
        let handshake_init: RawHandshakeInit = match ciborium::from_reader(envelope.msg.as_slice())
        {
            Ok(msg) => msg,
            Err(_) => return Err(()),
        };
        if SystemTime::now()
            .duration_since(handshake_init.timestamp)
            .unwrap_or_else(|e| e.duration())
            > Duration::from_secs(60)
        {
            // handshake timestamp is off by more than 60 seconds in either direction,
            // handshake was almost certainly replayed
            return Err(());
        }
        let certificate = match Certificate::from_bytes(&handshake_init.certificate, ca_public_key)
        {
            Ok(cert) => cert,
            Err(_) => return Err(()),
        };
        let transcript_hash = &Sha256::new()
            .chain_update(&envelope.msg)
            .chain_update(handshake_id.to_le_bytes())
            .finalize();
        if !certificate
            .public_key
            .verify(&envelope.sig, &transcript_hash)
            .is_ok()
        {
            return Err(());
        }
        let kem_public_key = match hybrid::KemPublicKey::from_bytes(&handshake_init.kem_public_key)
        {
            Ok(pk) => pk,
            Err(_) => return Err(()),
        };
        Ok(HandshakeInit {
            tunnel_id: handshake_init.tunnel_id,
            timestamp: handshake_init.timestamp,
            kem_public_key,
            certificate,
        })
    }
}

impl HandshakeRespond {
    pub fn encode(
        tunnel_id: u32,
        kem_ciphertext: Vec<u8>,
        certificate: Vec<u8>,
        init_hash: &[u8],
        signature_secret_key: &hybrid::SignatureSecretKey,
        handshake_id: u128,
    ) -> Vec<u8> {
        let mut msg = Vec::new();
        ciborium::into_writer(
            &RawHandshakeRespond {
                tunnel_id,
                kem_ciphertext,
                certificate,
            },
            &mut msg,
        )
        .unwrap();
        let transcript_hash = Sha256::new()
            .chain_update(init_hash)
            .chain_update(&msg)
            .chain_update(handshake_id.to_le_bytes())
            .finalize();
        let sig = signature_secret_key.sign(&transcript_hash);
        let mut envelope = Vec::new();
        ciborium::into_writer(
            &HandshakeEnvelope {
                msg,
                sig,
                sig_type: MLDSA65ED25519,
            },
            &mut envelope,
        )
        .unwrap();
        envelope
    }

    pub fn parse(
        bytes: &[u8],
        ca_public_key: &hybrid::SignaturePublicKey,
        init_hash: &[u8],
        handshake_id: u128,
    ) -> Result<HandshakeRespond, ()> {
        let envelope: HandshakeEnvelope = match ciborium::from_reader(bytes) {
            Ok(envelope) => envelope,
            Err(_) => return Err(()),
        };
        let handshake_respond: RawHandshakeRespond =
            match ciborium::from_reader(envelope.msg.as_slice()) {
                Ok(msg) => msg,
                Err(_) => return Err(()),
            };
        let certificate =
            match Certificate::from_bytes(&handshake_respond.certificate, ca_public_key) {
                Ok(cert) => cert,
                Err(_) => return Err(()),
            };
        let transcript_hash = sha2::Sha256::new()
            .chain_update(init_hash)
            .chain_update(&envelope.msg)
            .chain_update(handshake_id.to_le_bytes())
            .finalize();
        if !certificate
            .public_key
            .verify(&envelope.sig, &transcript_hash)
            .is_ok()
        {
            return Err(());
        }
        Ok(HandshakeRespond {
            tunnel_id: handshake_respond.tunnel_id,
            kem_ciphertext: handshake_respond.kem_ciphertext,
            certificate,
        })
    }
}
