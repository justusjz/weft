//! The handshake messages and their processing (see `docs/wire-format.md`,
//! "Handshake").
//!
//! This is the cryptographic core only: it turns messages into messages and
//! finally into the parameters of an established tunnel. Carrying messages
//! (`transport`), allocating tunnel IDs and installing tunnels are up to the
//! caller.

use std::net::Ipv6Addr;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    controlplane::{
        cert::{CertError, Certificate, Tbs, TrustAnchors},
        kem::{EphemeralSecret, KemError, SharedSecrets, Suite},
        sign::SigningKey,
    },
    dataplane::aead::AeadAlgorithm,
    util::cbor,
};

const VERSION: u64 = 1;
const RESPONDER_CONTEXT: &[u8] = b"weft handshake v1 responder";
const INITIATOR_CONTEXT: &[u8] = b"weft handshake v1 initiator";

/// AEAD identifiers on the wire.
const AEAD_CHACHA20_POLY1305: u16 = 1;
/// AEADs in the order of preference fixed by the protocol.
const AEAD_PRIORITY: [u16; 2] = [2, AEAD_CHACHA20_POLY1305];

fn aead_algorithm(id: u16) -> Option<AeadAlgorithm> {
    match id {
        AEAD_CHACHA20_POLY1305 => Some(AeadAlgorithm::ChaCha20Poly1305),
        _ => None,
    }
}

/// The AEADs this implementation offers: only those it runs efficiently.
/// AES-256-GCM (2) is not supported yet.
pub const SUPPORTED_AEADS: &[u16] = &[AEAD_CHACHA20_POLY1305];

// Wire representations; all binary fields are CBOR byte strings.

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Message1 {
    version: u64,
    suite: u16,
    aeads: Vec<u16>,
    timestamp: u64,
    tunnel_id: u32,
    /// The overlay address the initiator wants to reach (16 bytes).
    #[serde(with = "serde_bytes")]
    responder: Vec<u8>,
    #[serde(with = "serde_bytes")]
    ephemeral_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    certificate: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Message2 {
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
    #[serde(with = "serde_bytes")]
    signature: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Body2 {
    aead: u16,
    tunnel_id: u32,
    #[serde(with = "serde_bytes")]
    ciphertext: Vec<u8>,
    #[serde(with = "serde_bytes")]
    certificate: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Message3 {
    #[serde(with = "serde_bytes")]
    signature: Vec<u8>,
}

fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).expect("CBOR encoding into a Vec can't fail");
    out
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, HandshakeError> {
    cbor::decode(bytes).ok_or(HandshakeError::Malformed)
}

#[derive(Debug, PartialEq, Eq)]
pub enum HandshakeError {
    Malformed,
    UnknownVersion,
    SuiteNotAccepted,
    Certificate(CertError),
    /// The certificate is valid, but local policy rejects the peer.
    PeerNotAllowed,
    /// Message 1 is meant for a different overlay address than ours.
    NotRequestedPeer,
    /// The initiator's clock is too far ahead of ours.
    TimestampInFuture,
    /// The responder's certificate isn't for the address we wanted to reach.
    WrongPeer,
    /// The chosen AEAD wasn't offered, or none of the offered ones is usable.
    NoCommonAead,
    BadSignature,
    Kem(KemError),
    /// No local tunnel ID available.
    NoTunnelId,
}

/// Reason bytes of `REJECT` packets.
pub const REJECT_UNKNOWN_VERSION: u8 = 1;
pub const REJECT_SUITE: u8 = 2;
pub const REJECT_CERTIFICATE: u8 = 3;
pub const REJECT_NOT_REQUESTED_PEER: u8 = 4;
pub const REJECT_TIMESTAMP: u8 = 5;

/// How far (in seconds) the timestamp in message 1 may be ahead of the
/// responder's clock. The timestamp decides tunnel selection, so one far in
/// the future would keep its tunnel preferred until it expires, e.g. after
/// a clock that ran ahead was corrected.
pub const MAX_CLOCK_AHEAD: u64 = 5 * 60;

/// A description of a `REJECT` reason, for logging.
pub fn reject_reason_text(reason: u8) -> &'static str {
    match reason {
        REJECT_UNKNOWN_VERSION => "unknown handshake version",
        REJECT_SUITE => "KEM suite not accepted",
        REJECT_CERTIFICATE => "certificate rejected",
        REJECT_NOT_REQUESTED_PEER => "not the requested peer",
        REJECT_TIMESTAMP => "our clock is too far ahead of the responder's",
        _ => "unknown reason",
    }
}

impl HandshakeError {
    /// The reason to send in a `REJECT` packet, if this error is one the
    /// responder reports when processing message 1.
    pub fn reject_reason(&self) -> Option<u8> {
        match self {
            HandshakeError::UnknownVersion => Some(REJECT_UNKNOWN_VERSION),
            HandshakeError::SuiteNotAccepted => Some(REJECT_SUITE),
            HandshakeError::Certificate(_) | HandshakeError::PeerNotAllowed => {
                Some(REJECT_CERTIFICATE)
            }
            HandshakeError::NotRequestedPeer => Some(REJECT_NOT_REQUESTED_PEER),
            HandshakeError::TimestampInFuture => Some(REJECT_TIMESTAMP),
            _ => None,
        }
    }
}

/// Our own identity and trust configuration.
pub struct Identity {
    pub certificate: Certificate,
    pub key: SigningKey,
    pub anchors: TrustAnchors,
    /// KEM suite used as initiator.
    pub suite: Suite,
    /// KEM suites accepted as responder.
    pub accepted_suites: Vec<Suite>,
}

/// The parameters of an established tunnel.
pub struct Established {
    /// The peer's certificate, already verified.
    pub peer: Certificate,
    pub local_tunnel_id: u32,
    pub remote_tunnel_id: u32,
    pub aead: AeadAlgorithm,
    pub send_key: Zeroizing<[u8; 32]>,
    pub recv_key: Zeroizing<[u8; 32]>,
    /// The timestamp from message 1, for tunnel selection.
    pub timestamp: u64,
    /// `H(msg1, msg2, msg3)`, the tiebreaker for tunnel selection:
    /// both peers compute the same value, and it is authenticated.
    pub transcript_hash: Vec<u8>,
}

fn verify_certificate(
    bytes: &[u8],
    identity: &Identity,
    now: u64,
) -> Result<Certificate, HandshakeError> {
    let certificate = Certificate::decode(bytes).map_err(HandshakeError::Certificate)?;
    certificate
        .verify(&identity.anchors, now)
        .map_err(HandshakeError::Certificate)?;
    Ok(certificate)
}

/// The initiator's state between messages 1 and 2.
pub struct Initiator {
    suite: Suite,
    secret: EphemeralSecret,
    message_1: Vec<u8>,
    peer: Ipv6Addr,
    local_tunnel_id: u32,
    timestamp: u64,
}

impl Initiator {
    /// Start a handshake with the peer at overlay address `peer`. Returns
    /// the state and message 1.
    pub fn start(
        identity: &Identity,
        suite: Suite,
        peer: Ipv6Addr,
        local_tunnel_id: u32,
        timestamp: u64,
    ) -> (Initiator, Vec<u8>) {
        let (secret, ephemeral_key) = suite.generate();
        let message_1 = encode(&Message1 {
            version: VERSION,
            suite: suite.id(),
            aeads: SUPPORTED_AEADS.to_vec(),
            timestamp,
            tunnel_id: local_tunnel_id,
            responder: peer.octets().to_vec(),
            ephemeral_key,
            certificate: identity.certificate.as_bytes().to_vec(),
        });
        (
            Initiator {
                suite,
                secret,
                message_1: message_1.clone(),
                peer,
                local_tunnel_id,
                timestamp,
            },
            message_1,
        )
    }

    /// Process message 2 at time `now` (Unix seconds). Returns message 3
    /// and the tunnel; the initiator may send data once message 3 is out.
    pub fn handle_message_2(
        self,
        identity: &Identity,
        message_2: &[u8],
        now: u64,
    ) -> Result<(Vec<u8>, Established), HandshakeError> {
        let outer: Message2 = decode(message_2)?;
        let body: Body2 = decode(&outer.body)?;
        let peer = verify_certificate(&body.certificate, identity, now)?;
        if peer.tbs().address != self.peer {
            return Err(HandshakeError::WrongPeer);
        }
        let aead = aead_algorithm(body.aead)
            .filter(|_| SUPPORTED_AEADS.contains(&body.aead))
            .ok_or(HandshakeError::NoCommonAead)?;
        // verify before decapsulating: we never touch a ciphertext the
        // responder didn't sign
        let signed = self.suite.hash(&[&self.message_1, &outer.body]);
        if !peer
            .tbs()
            .public_key
            .verify(RESPONDER_CONTEXT, &signed, &outer.signature)
        {
            return Err(HandshakeError::BadSignature);
        }
        let secrets = self
            .secret
            .decapsulate(&body.ciphertext)
            .map_err(HandshakeError::Kem)?;
        let to_sign = self.suite.hash(&[&self.message_1, message_2]);
        let message_3 = encode(&Message3 {
            signature: identity.key.sign(INITIATOR_CONTEXT, &to_sign),
        });
        let transcript_hash = self.suite.hash(&[&self.message_1, message_2, &message_3]);
        let keys = secrets.derive(&transcript_hash);
        Ok((
            message_3,
            Established {
                peer,
                local_tunnel_id: self.local_tunnel_id,
                remote_tunnel_id: body.tunnel_id,
                aead,
                send_key: keys.initiator_to_responder,
                recv_key: keys.responder_to_initiator,
                timestamp: self.timestamp,
                transcript_hash,
            },
        ))
    }
}

/// The responder's state between messages 2 and 3.
pub struct Responder {
    suite: Suite,
    secrets: SharedSecrets,
    message_1: Vec<u8>,
    message_2: Vec<u8>,
    peer: Certificate,
    local_tunnel_id: u32,
    remote_tunnel_id: u32,
    aead: AeadAlgorithm,
    timestamp: u64,
}

/// Process message 1 at time `now` (Unix seconds). `allow` is the local
/// policy for the peer's certificate. It runs before the certificate's
/// signature is checked, so that rejecting is cheap, and may only reject:
/// the certificate is verified afterwards either way. `allocate` provides
/// our tunnel ID, and is only called once all checks passed. Returns the state and
/// message 2, or an error (see `HandshakeError::reject_reason`).
pub fn respond(
    identity: &Identity,
    message_1: &[u8],
    now: u64,
    allow: impl FnOnce(&Tbs) -> bool,
    allocate: impl FnOnce() -> Option<u32>,
) -> Result<(Responder, Vec<u8>), HandshakeError> {
    // check the version first, so that a newer format is reported as such
    let value: ciborium::Value = decode(message_1)?;
    let version = value
        .as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("version")))
        .and_then(|(_, v)| v.as_integer());
    if version.is_none_or(|v| u64::try_from(v) != Ok(VERSION)) {
        return Err(HandshakeError::UnknownVersion);
    }
    let m1: Message1 = decode(message_1)?;
    let suite = Suite::from_id(m1.suite)
        .filter(|s| identity.accepted_suites.contains(s))
        .ok_or(HandshakeError::SuiteNotAccepted)?;
    // the cheap checks come before any expensive work
    if m1.responder != identity.certificate.tbs().address.octets() {
        return Err(HandshakeError::NotRequestedPeer);
    }
    if m1.timestamp > now.saturating_add(MAX_CLOCK_AHEAD) {
        return Err(HandshakeError::TimestampInFuture);
    }
    let peer = Certificate::decode(&m1.certificate).map_err(HandshakeError::Certificate)?;
    if !allow(peer.tbs()) {
        return Err(HandshakeError::PeerNotAllowed);
    }
    peer.verify(&identity.anchors, now)
        .map_err(HandshakeError::Certificate)?;
    let aead_id = AEAD_PRIORITY
        .into_iter()
        .find(|id| m1.aeads.contains(id) && SUPPORTED_AEADS.contains(id))
        .ok_or(HandshakeError::NoCommonAead)?;
    let aead = aead_algorithm(aead_id).ok_or(HandshakeError::NoCommonAead)?;
    let (ciphertext, secrets) = suite
        .encapsulate(&m1.ephemeral_key)
        .map_err(HandshakeError::Kem)?;
    let local_tunnel_id = allocate().ok_or(HandshakeError::NoTunnelId)?;
    let body = encode(&Body2 {
        aead: aead_id,
        tunnel_id: local_tunnel_id,
        ciphertext,
        certificate: identity.certificate.as_bytes().to_vec(),
    });
    let signed = suite.hash(&[message_1, &body]);
    let signature = identity.key.sign(RESPONDER_CONTEXT, &signed);
    let message_2 = encode(&Message2 { body, signature });
    Ok((
        Responder {
            suite,
            secrets,
            message_1: message_1.to_vec(),
            message_2: message_2.clone(),
            peer,
            local_tunnel_id,
            remote_tunnel_id: m1.tunnel_id,
            aead,
            timestamp: m1.timestamp,
        },
        message_2,
    ))
}

impl Responder {
    /// Process message 3. Returns the tunnel; the responder may send data
    /// from now on.
    pub fn handle_message_3(self, message_3: &[u8]) -> Result<Established, HandshakeError> {
        let m3: Message3 = decode(message_3)?;
        let signed = self.suite.hash(&[&self.message_1, &self.message_2]);
        if !self
            .peer
            .tbs()
            .public_key
            .verify(INITIATOR_CONTEXT, &signed, &m3.signature)
        {
            return Err(HandshakeError::BadSignature);
        }
        let transcript_hash = self
            .suite
            .hash(&[&self.message_1, &self.message_2, message_3]);
        let keys = self.secrets.derive(&transcript_hash);
        Ok(Established {
            peer: self.peer,
            local_tunnel_id: self.local_tunnel_id,
            remote_tunnel_id: self.remote_tunnel_id,
            aead: self.aead,
            send_key: keys.responder_to_initiator,
            recv_key: keys.initiator_to_responder,
            timestamp: self.timestamp,
            transcript_hash,
        })
    }
}

#[cfg(test)]
mod tests;
