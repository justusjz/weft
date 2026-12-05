//! The handshake messages and their processing (see `docs/wire-format.md`,
//! "Handshake").
//!
//! This is the cryptographic core only: it turns messages into messages and
//! finally into the parameters of an established tunnel. Carrying messages
//! (`transport`), allocating tunnel IDs and installing tunnels are up to the
//! caller.

use std::{net::Ipv6Addr, sync::Arc};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    controlplane::{
        cert::{CertError, Certificate, TrustAnchors},
        kem::{EphemeralSecret, KemError, SharedSecrets, Suite},
        psk::{Psk, PskConfig},
        sign::SigningKey,
    },
    dataplane::aead::AeadAlgorithm,
    util::cbor,
};

const VERSION: u64 = 1;
const RESPONDER_CONTEXT: &[u8] = b"weft handshake v1 responder";
const INITIATOR_CONTEXT: &[u8] = b"weft handshake v1 initiator";

// Wire representations; all binary fields are CBOR byte strings.
//
// Message 1 and the body of message 2 ignore unknown fields, so that later
// versions can add optional ones (see "Extensions" in
// docs/wire-format.md): both signatures cover their exact bytes, so nobody
// can add or strip fields on the way. The outer map of message 2 and
// message 3 aren't covered by a signature by themselves, so they stay
// strict: no unknown fields, and only the deterministic encoding (RFC 8949,
// section 4.2.1), which is what `encode` produces.

#[derive(Serialize, Deserialize)]
struct Message1 {
    version: u64,
    suite: u16,
    aeads: Vec<u16>,
    timestamp: u64,
    tunnel_id: u32,
    /// The overlay address the initiator wants to reach (16 bytes).
    #[serde(with = "serde_bytes")]
    responder: Vec<u8>,
    /// The ID of the initiator's PSK (8 bytes), or empty.
    #[serde(with = "serde_bytes")]
    psk_id: Vec<u8>,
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
struct Body2 {
    aead: u16,
    tunnel_id: u32,
    #[serde(with = "serde_bytes")]
    ciphertext: Vec<u8>,
    #[serde(with = "serde_bytes")]
    certificate: Vec<u8>,
    /// Whether the responder used the initiator's PSK.
    psk: bool,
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

/// Decode a message that ignores unknown fields (message 1, or the body of
/// message 2) from its decoded CBOR value. It must be a map with distinct
/// text keys: serde would take an integer key for the index of a field,
/// which would give the same message a second encoding.
fn from_map<T: serde::de::DeserializeOwned>(value: &ciborium::Value) -> Result<T, HandshakeError> {
    let map = value.as_map().ok_or(HandshakeError::Malformed)?;
    let mut keys = std::collections::HashSet::new();
    for (key, _) in map {
        if !key.as_text().is_some_and(|k| keys.insert(k)) {
            return Err(HandshakeError::Malformed);
        }
    }
    value.deserialized().map_err(|_| HandshakeError::Malformed)
}

#[derive(Debug, PartialEq, Eq)]
pub enum HandshakeError {
    Malformed,
    UnknownVersion,
    SuiteNotAccepted,
    Certificate(CertError),
    /// The certificate is valid, but local policy rejects the peer.
    PeerNotAllowed,
    /// A newer certificate claims some of the peer's addresses.
    Superseded,
    /// Message 1 is meant for a different overlay address than ours.
    NotRequestedPeer,
    /// The initiator's clock is too far ahead of ours.
    TimestampInFuture,
    /// The responder's certificate isn't for the address we wanted to reach.
    WrongPeer,
    /// The chosen AEAD wasn't offered, or none of the offered ones is usable.
    NoCommonAead,
    /// We require a PSK, and message 1 has none we accept.
    PskRequired,
    /// We require a PSK, and the responder didn't use it.
    PskNotUsed,
    /// The responder claims to have used a PSK, but we sent none.
    UnexpectedPsk,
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
pub const REJECT_PSK: u8 = 6;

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
        REJECT_PSK => "the responder requires a pre-shared key it accepts",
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
            HandshakeError::PskRequired => Some(REJECT_PSK),
            _ => None,
        }
    }
}

/// Our own identity and trust configuration.
pub struct Identity {
    pub certificate: Certificate,
    /// Shared with the handshakes started under this identity (see
    /// `Initiator::key`).
    pub key: Arc<SigningKey>,
    pub anchors: TrustAnchors,
    /// KEM suite used as initiator.
    pub suite: Suite,
    /// KEM suites accepted as responder.
    pub accepted_suites: Vec<Suite>,
    /// AEADs offered as initiator, in order of preference, and accepted as
    /// responder.
    pub aeads: Vec<AeadAlgorithm>,
    pub psk: PskConfig,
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
    /// `H(msg1, msg2)`, the tiebreaker for tunnel selection:
    /// both peers compute the same value, and it is authenticated.
    pub transcript_hash: Vec<u8>,
    /// Whether the keys depend on a PSK.
    pub psk: bool,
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
    /// The AEAD identifiers offered in message 1.
    offered: Vec<u16>,
    secret: EphemeralSecret,
    message_1: Vec<u8>,
    peer: Ipv6Addr,
    local_tunnel_id: u32,
    timestamp: u64,
    /// The PSK sent in message 1, and whether we require it: as configured
    /// when the handshake started.
    psk: Option<Psk>,
    require_psk: bool,
    /// The key of the certificate in message 1, which signs message 3: a
    /// reload may replace the identity's while the handshake runs.
    key: Arc<SigningKey>,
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
        let offered: Vec<u16> = identity.aeads.iter().map(|a| a.id()).collect();
        let psk = identity.psk.send.as_ref().map(Psk::duplicate);
        let message_1 = encode(&Message1 {
            version: VERSION,
            suite: suite.id(),
            aeads: offered.clone(),
            timestamp,
            tunnel_id: local_tunnel_id,
            responder: peer.octets().to_vec(),
            psk_id: psk.as_ref().map_or(Vec::new(), |p| p.id().to_vec()),
            ephemeral_key,
            certificate: identity.certificate.as_bytes().to_vec(),
        });
        (
            Initiator {
                suite,
                offered,
                secret,
                message_1: message_1.clone(),
                peer,
                local_tunnel_id,
                timestamp,
                psk,
                require_psk: identity.psk.require,
                key: identity.key.clone(),
            },
            message_1,
        )
    }

    /// Process message 2 at time `now` (Unix seconds), checking the
    /// responder's certificate against `identity`'s current trust anchors.
    /// Returns message 3 and the tunnel; the initiator may send data once
    /// message 3 is out.
    pub fn handle_message_2(
        self,
        identity: &Identity,
        message_2: &[u8],
        now: u64,
    ) -> Result<(Vec<u8>, Established), HandshakeError> {
        let outer: Message2 = decode(message_2)?;
        // the transcript covers the bytes, the signature only the body:
        // another encoding of the same map would pass the signature check,
        // and fail message 3 at the responder
        if encode(&outer) != message_2 {
            return Err(HandshakeError::Malformed);
        }
        let body: Body2 = from_map(&decode(&outer.body)?)?;
        let peer = verify_certificate(&body.certificate, identity, now)?;
        // we may know the peer by any of its addresses
        if !peer.tbs().has_address(self.peer) {
            return Err(HandshakeError::WrongPeer);
        }
        let aead = AeadAlgorithm::from_id(body.aead)
            .filter(|_| self.offered.contains(&body.aead))
            .ok_or(HandshakeError::NoCommonAead)?;
        let psk = match (body.psk, &self.psk) {
            (true, None) => return Err(HandshakeError::UnexpectedPsk),
            (true, Some(psk)) => Some(psk.key()),
            (false, _) if self.require_psk => return Err(HandshakeError::PskNotUsed),
            (false, _) => None,
        };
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
        // what we sign is also the transcript hash for the keys: message 3
        // adds nothing the keys need (see docs/wire-format.md, "Key
        // Schedule")
        let transcript_hash = self.suite.hash(&[&self.message_1, message_2]);
        let message_3 = encode(&Message3 {
            signature: self.key.sign(INITIATOR_CONTEXT, &transcript_hash),
        });
        let keys = secrets.derive(psk, &transcript_hash);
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
                psk: psk.is_some(),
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
    /// The initiator's PSK, if we use it.
    psk: Option<Psk>,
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
    allow: impl FnOnce(&Certificate) -> bool,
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
    let m1: Message1 = from_map(&value)?;
    let suite = Suite::from_id(m1.suite)
        .filter(|s| identity.accepted_suites.contains(s))
        .ok_or(HandshakeError::SuiteNotAccepted)?;
    // the cheap checks come before any expensive work
    // any of our addresses, since the initiator may know us by any of them
    let requested = <[u8; 16]>::try_from(m1.responder.as_slice()).map(Ipv6Addr::from);
    if !requested.is_ok_and(|r| identity.certificate.tbs().has_address(r)) {
        return Err(HandshakeError::NotRequestedPeer);
    }
    if m1.timestamp > now.saturating_add(MAX_CLOCK_AHEAD) {
        return Err(HandshakeError::TimestampInFuture);
    }
    // the initiator's PSK if we accept it (an empty ID never matches);
    // otherwise, we go on without one unless we require it
    let psk = match identity.psk.find(&m1.psk_id) {
        Some(psk) => Some(psk.duplicate()),
        _ if identity.psk.require => return Err(HandshakeError::PskRequired),
        _ => None,
    };
    let peer = Certificate::decode(&m1.certificate).map_err(HandshakeError::Certificate)?;
    if !allow(&peer) {
        return Err(HandshakeError::PeerNotAllowed);
    }
    peer.verify(&identity.anchors, now)
        .map_err(HandshakeError::Certificate)?;
    // the initiator's most preferred AEAD that we accept
    let aead = m1
        .aeads
        .iter()
        .filter_map(|&id| AeadAlgorithm::from_id(id))
        .find(|a| identity.aeads.contains(a))
        .ok_or(HandshakeError::NoCommonAead)?;
    let (ciphertext, secrets) = suite
        .encapsulate(&m1.ephemeral_key)
        .map_err(HandshakeError::Kem)?;
    let local_tunnel_id = allocate().ok_or(HandshakeError::NoTunnelId)?;
    let body = encode(&Body2 {
        aead: aead.id(),
        tunnel_id: local_tunnel_id,
        ciphertext,
        certificate: identity.certificate.as_bytes().to_vec(),
        psk: psk.is_some(),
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
            psk,
        },
        message_2,
    ))
}

impl Responder {
    /// The initiator's certificate from message 1 (verified).
    pub fn peer(&self) -> &Certificate {
        &self.peer
    }

    /// Process message 3. Returns the tunnel; the responder may send data
    /// from now on.
    pub fn handle_message_3(self, message_3: &[u8]) -> Result<Established, HandshakeError> {
        let m3: Message3 = decode(message_3)?;
        if encode(&m3) != message_3 {
            return Err(HandshakeError::Malformed);
        }
        let transcript_hash = self.suite.hash(&[&self.message_1, &self.message_2]);
        if !self
            .peer
            .tbs()
            .public_key
            .verify(INITIATOR_CONTEXT, &transcript_hash, &m3.signature)
        {
            return Err(HandshakeError::BadSignature);
        }
        let keys = self
            .secrets
            .derive(self.psk.as_ref().map(Psk::key), &transcript_hash);
        Ok(Established {
            peer: self.peer,
            local_tunnel_id: self.local_tunnel_id,
            remote_tunnel_id: self.remote_tunnel_id,
            aead: self.aead,
            send_key: keys.responder_to_initiator,
            recv_key: keys.initiator_to_responder,
            timestamp: self.timestamp,
            transcript_hash,
            psk: self.psk.is_some(),
        })
    }
}

#[cfg(test)]
mod tests;
