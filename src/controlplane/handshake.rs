//! The handshake messages and their processing (see `docs/wire-format.md`,
//! "Handshake").
//!
//! This is the cryptographic core only: it turns messages into messages and
//! finally into the parameters of an established tunnel. Carrying messages
//! (`transport`), allocating tunnel IDs and installing tunnels are up to the
//! caller.
//!
//! `verification/hax` extracts the processing of the messages into a
//! ProVerif model. Its translation doesn't handle closures or the CBOR
//! code, so the protocol functions do without closures, and what the model
//! replaces by hand lives in separate items: the encoding (`wire`), the
//! list helpers below, and the caller's callbacks (`ResponderPolicy`).

use std::{net::Ipv6Addr, sync::Arc};

use zeroize::Zeroizing;

use crate::{
    controlplane::{
        cert::{CertError, Certificate, TrustAnchors},
        kem::{EphemeralSecret, KemError, SharedSecrets, Suite},
        psk::{Psk, PskConfig},
        sign::SigningKey,
    },
    dataplane::aead::AeadAlgorithm,
    util::cbor::Value,
};

const VERSION: u64 = 1;
const RESPONDER_CONTEXT: &[u8] = b"weft handshake v1 responder";
const INITIATOR_CONTEXT: &[u8] = b"weft handshake v1 initiator";
/// The contexts of the v3 suites, which sign the messages themselves
/// rather than their hash (see `Suite::transcript`): distinct from the
/// others, so that no signature counts for both.
const RESPONDER_CONTEXT_V3: &[u8] = b"weft handshake v3 responder";
const INITIATOR_CONTEXT_V3: &[u8] = b"weft handshake v3 initiator";

/// The responder's signature context for `suite`.
fn responder_context(suite: Suite) -> &'static [u8] {
    if suite.direct_transcript() {
        RESPONDER_CONTEXT_V3
    } else {
        RESPONDER_CONTEXT
    }
}

/// The initiator's signature context for `suite`.
fn initiator_context(suite: Suite) -> &'static [u8] {
    if suite.direct_transcript() {
        INITIATOR_CONTEXT_V3
    } else {
        INITIATOR_CONTEXT
    }
}

// Wire representations; all binary fields are CBOR byte strings.
//
// Message 1 and the body of message 2 ignore unknown fields, so that later
// versions can add optional ones (see "Extensions" in
// docs/wire-format.md): both signatures cover their exact bytes, so nobody
// can add or strip fields on the way. The outer map of message 2 and
// message 3 aren't covered by a signature by themselves, so they stay
// strict: no unknown fields, and only the deterministic encoding (RFC 8949,
// section 4.2.1), which is what `encode` produces. All maps must have
// distinct text keys (`Value::fields`).

struct Message1 {
    version: u64,
    suite: u16,
    aeads: Vec<u16>,
    timestamp: u64,
    tunnel_id: u32,
    /// The overlay address the initiator wants to reach (16 bytes).
    responder: Vec<u8>,
    /// The ID of the initiator's PSK (8 bytes), or empty.
    psk_id: Vec<u8>,
    ephemeral_key: Vec<u8>,
    certificate: Vec<u8>,
}

struct Message2 {
    body: Vec<u8>,
    signature: Vec<u8>,
}

struct Body2 {
    aead: u16,
    tunnel_id: u32,
    ciphertext: Vec<u8>,
    certificate: Vec<u8>,
    /// Whether the responder used the initiator's PSK.
    psk: bool,
}

struct Message3 {
    signature: Vec<u8>,
}

/// The CBOR encoding of the messages (modelled by hand in
/// verification/hax: an injective encoding and its inverse).
mod wire {
    use super::*;

    /// A message (or the body of message 2) and its CBOR map.
    pub(super) trait Wire: Sized {
        fn to_value(&self) -> Value<'_>;
        /// `None` if a field is missing or has the wrong type, or (for the
        /// strict maps) there are unknown fields.
        fn from_value(value: &Value) -> Option<Self>;
    }

    impl Wire for Message1 {
        fn to_value(&self) -> Value<'_> {
            Value::map([
                ("version", self.version.into()),
                ("suite", u64::from(self.suite).into()),
                (
                    "aeads",
                    Value::Array(self.aeads.iter().map(|&a| u64::from(a).into()).collect()),
                ),
                ("timestamp", self.timestamp.into()),
                ("tunnel_id", u64::from(self.tunnel_id).into()),
                ("responder", self.responder.as_slice().into()),
                ("psk_id", self.psk_id.as_slice().into()),
                ("ephemeral_key", self.ephemeral_key.as_slice().into()),
                ("certificate", self.certificate.as_slice().into()),
            ])
        }

        fn from_value(value: &Value) -> Option<Message1> {
            let f = value.fields()?;
            Some(Message1 {
                version: f.get("version")?.as_uint()?,
                suite: f.get("suite")?.as_uint()?,
                aeads: f
                    .get("aeads")?
                    .as_array()?
                    .iter()
                    .map(Value::as_uint)
                    .collect::<Option<_>>()?,
                timestamp: f.get("timestamp")?.as_uint()?,
                tunnel_id: f.get("tunnel_id")?.as_uint()?,
                responder: f.get("responder")?.as_bytes()?.to_vec(),
                psk_id: f.get("psk_id")?.as_bytes()?.to_vec(),
                ephemeral_key: f.get("ephemeral_key")?.as_bytes()?.to_vec(),
                certificate: f.get("certificate")?.as_bytes()?.to_vec(),
            })
        }
    }

    impl Wire for Message2 {
        fn to_value(&self) -> Value<'_> {
            Value::map([
                ("body", self.body.as_slice().into()),
                ("signature", self.signature.as_slice().into()),
            ])
        }

        fn from_value(value: &Value) -> Option<Message2> {
            let f = value.fields().filter(|f| f.only(&["body", "signature"]))?;
            Some(Message2 {
                body: f.get("body")?.as_bytes()?.to_vec(),
                signature: f.get("signature")?.as_bytes()?.to_vec(),
            })
        }
    }

    impl Wire for Body2 {
        fn to_value(&self) -> Value<'_> {
            Value::map([
                ("aead", u64::from(self.aead).into()),
                ("tunnel_id", u64::from(self.tunnel_id).into()),
                ("ciphertext", self.ciphertext.as_slice().into()),
                ("certificate", self.certificate.as_slice().into()),
                ("psk", self.psk.into()),
            ])
        }

        fn from_value(value: &Value) -> Option<Body2> {
            let f = value.fields()?;
            Some(Body2 {
                aead: f.get("aead")?.as_uint()?,
                tunnel_id: f.get("tunnel_id")?.as_uint()?,
                ciphertext: f.get("ciphertext")?.as_bytes()?.to_vec(),
                certificate: f.get("certificate")?.as_bytes()?.to_vec(),
                psk: f.get("psk")?.as_bool()?,
            })
        }
    }

    impl Wire for Message3 {
        fn to_value(&self) -> Value<'_> {
            Value::map([("signature", self.signature.as_slice().into())])
        }

        fn from_value(value: &Value) -> Option<Message3> {
            let f = value.fields().filter(|f| f.only(&["signature"]))?;
            Some(Message3 {
                signature: f.get("signature")?.as_bytes()?.to_vec(),
            })
        }
    }

    /// The deterministic encoding (see `cbor`).
    pub(super) fn encode<T: Wire>(message: &T) -> Vec<u8> {
        message.to_value().encode()
    }

    /// Decode a message: only the deterministic encoding. For the outer map of
    /// message 2 and for message 3, so that they can't be re-encoded on the way;
    /// for message 1 and the body of message 2, so that there's only one
    /// encoding of each.
    pub(super) fn decode_deterministic<T: Wire>(bytes: &[u8]) -> Result<T, HandshakeError> {
        let value = Value::decode_deterministic(bytes).ok_or(HandshakeError::Malformed)?;
        T::from_value(&value).ok_or(HandshakeError::Malformed)
    }
}

use wire::{decode_deterministic, encode};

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

/// The AEAD identifiers to offer, in order of preference.
fn aead_ids(aeads: &[AeadAlgorithm]) -> Vec<u16> {
    aeads.iter().map(|a| a.id()).collect()
}

/// The initiator's most preferred AEAD that we accept.
fn choose_aead(offered: &[u16], accepted: &[AeadAlgorithm]) -> Option<AeadAlgorithm> {
    offered
        .iter()
        .filter_map(|&id| AeadAlgorithm::from_id(id))
        .find(|a| accepted.contains(a))
}

/// An overlay address (16 bytes).
fn address(bytes: &[u8]) -> Option<Ipv6Addr> {
    <[u8; 16]>::try_from(bytes).ok().map(Ipv6Addr::from)
}

/// The version field of message 1, checked first so that a newer format
/// is reported as such (even if it encodes differently).
fn message_version(message_1: &[u8]) -> Result<u64, HandshakeError> {
    let value = Value::decode(message_1).ok_or(HandshakeError::Malformed)?;
    value
        .as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("version")))
        .and_then(|(_, v)| v.as_uint::<u64>())
        .ok_or(HandshakeError::UnknownVersion)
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
    pub suite: Suite,
    pub aead: AeadAlgorithm,
    pub send_key: Zeroizing<[u8; 32]>,
    pub recv_key: Zeroizing<[u8; 32]>,
    /// The timestamp from message 1, for tunnel selection.
    pub timestamp: u64,
    /// `H(msg1, msg2)`, the tiebreaker for tunnel selection:
    /// both peers compute the same value, and it is authenticated. Only an
    /// order, of no cryptographic relevance: for the v3 suites, neither
    /// the signatures nor the keys depend on it.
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

/// A message 2 that passed all checks (see `Initiator::check_message_2`).
pub struct CheckedMessage2 {
    message_2: Vec<u8>,
    /// The responder's certificate (verified).
    pub peer: Certificate,
    aead: AeadAlgorithm,
    remote_tunnel_id: u32,
    ciphertext: Vec<u8>,
    /// Whether the responder used our PSK.
    psk: bool,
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
        let offered = aead_ids(&identity.aeads);
        // no closures or function values in the protocol core (see the
        // module docs)
        #[allow(clippy::manual_map)]
        let psk = match &identity.psk.send {
            Some(psk) => Some(psk.duplicate()),
            None => None,
        };
        let psk_id = match &psk {
            Some(psk) => psk.id().to_vec(),
            None => Vec::new(),
        };
        let message_1 = encode(&Message1 {
            version: VERSION,
            suite: suite.id(),
            aeads: offered.clone(),
            timestamp,
            tunnel_id: local_tunnel_id,
            responder: peer.octets().to_vec(),
            psk_id,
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

    /// Check message 2 at time `now` (Unix seconds), and the responder's
    /// certificate against `identity`'s current trust anchors: everything
    /// but the ciphertext. Doesn't touch the ephemeral key, so a message 2
    /// that fails changes nothing, and another one may still pass.
    pub fn check_message_2(
        &self,
        identity: &Identity,
        message_2: &[u8],
        now: u64,
    ) -> Result<CheckedMessage2, HandshakeError> {
        // the transcript covers the bytes, the signature only the body:
        // another encoding of the same map would pass the signature check,
        // and fail message 3 at the responder
        let outer: Message2 = decode_deterministic(message_2)?;
        let body: Body2 = decode_deterministic(&outer.body)?;
        let peer = verify_certificate(&body.certificate, identity, now)?;
        // we may know the peer by any of its addresses
        if !peer.tbs().has_address(self.peer) {
            return Err(HandshakeError::WrongPeer);
        }
        let aead = match AeadAlgorithm::from_id(body.aead) {
            Some(aead) if self.offered.contains(&body.aead) => aead,
            _ => return Err(HandshakeError::NoCommonAead),
        };
        match (body.psk, &self.psk) {
            (true, None) => return Err(HandshakeError::UnexpectedPsk),
            (false, _) if self.require_psk => return Err(HandshakeError::PskNotUsed),
            _ => {}
        }
        // verify before decapsulating: we never touch a ciphertext the
        // responder didn't sign
        let signed = self.suite.transcript(&self.message_1, &outer.body);
        if !peer
            .tbs()
            .public_key
            .verify(responder_context(self.suite), &signed, &outer.signature)
        {
            return Err(HandshakeError::BadSignature);
        }
        Ok(CheckedMessage2 {
            message_2: message_2.to_vec(),
            peer,
            aead,
            remote_tunnel_id: body.tunnel_id,
            ciphertext: body.ciphertext,
            psk: body.psk,
        })
    }

    /// Complete the handshake with a message 2 that passed
    /// `check_message_2` of this handshake. Returns message 3 and the
    /// tunnel; the initiator may send data once message 3 is out. Consumes
    /// the state, so each ephemeral key decapsulates at most once.
    pub fn accept(
        self,
        checked: CheckedMessage2,
    ) -> Result<(Vec<u8>, Established), HandshakeError> {
        let secrets = self
            .secret
            .decapsulate(&checked.ciphertext)
            .map_err(HandshakeError::Kem)?;
        let psk = match (checked.psk, &self.psk) {
            (true, Some(psk)) => Some(psk.key()),
            _ => None,
        };
        // what we sign is also the transcript for the keys: message 3 adds
        // nothing the keys need (see docs/wire-format.md, "Key Schedule")
        let transcript = self.suite.transcript(&self.message_1, &checked.message_2);
        let message_3 = encode(&Message3 {
            signature: self.key.sign(initiator_context(self.suite), &transcript),
        });
        let keys = secrets.derive(psk, &transcript);
        let transcript_hash = self.suite.hash(&[&self.message_1, &checked.message_2]);
        Ok((
            message_3,
            Established {
                peer: checked.peer,
                local_tunnel_id: self.local_tunnel_id,
                remote_tunnel_id: checked.remote_tunnel_id,
                suite: self.suite,
                aead: checked.aead,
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
    respond_with(
        identity,
        message_1,
        now,
        &mut Callbacks {
            allow: Some(allow),
            allocate: Some(allocate),
        },
    )
}

/// The caller's part in `respond`.
trait ResponderPolicy {
    /// Whether the peer's certificate may connect (see `respond`).
    fn allow(&mut self, peer: &Certificate) -> bool;
    /// Our tunnel ID.
    fn allocate(&mut self) -> Option<u32>;
}

/// `ResponderPolicy` for the closures given to `respond`.
mod callbacks {
    use super::*;

    pub(super) struct Callbacks<A, B> {
        pub(super) allow: Option<A>,
        pub(super) allocate: Option<B>,
    }

    impl<A: FnOnce(&Certificate) -> bool, B: FnOnce() -> Option<u32>> ResponderPolicy
        for Callbacks<A, B>
    {
        fn allow(&mut self, peer: &Certificate) -> bool {
            self.allow.take().is_some_and(|allow| allow(peer))
        }

        fn allocate(&mut self) -> Option<u32> {
            self.allocate.take().and_then(|allocate| allocate())
        }
    }
}

use callbacks::Callbacks;

/// `respond`, with the caller's part as a trait.
fn respond_with(
    identity: &Identity,
    message_1: &[u8],
    now: u64,
    policy: &mut impl ResponderPolicy,
) -> Result<(Responder, Vec<u8>), HandshakeError> {
    // check the version first, so that a newer format is reported as such
    // (even if it encodes differently); then require the deterministic
    // encoding
    if message_version(message_1)? != VERSION {
        return Err(HandshakeError::UnknownVersion);
    }
    let m1: Message1 = decode_deterministic(message_1)?;
    let suite = match Suite::from_id(m1.suite) {
        Some(suite) if identity.accepted_suites.contains(&suite) => suite,
        _ => return Err(HandshakeError::SuiteNotAccepted),
    };
    // the cheap checks come before any expensive work
    // any of our addresses, since the initiator may know us by any of them
    match address(&m1.responder) {
        Some(requested) if identity.certificate.tbs().has_address(requested) => {}
        _ => return Err(HandshakeError::NotRequestedPeer),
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
    if !policy.allow(&peer) {
        return Err(HandshakeError::PeerNotAllowed);
    }
    peer.verify(&identity.anchors, now)
        .map_err(HandshakeError::Certificate)?;
    // the initiator's most preferred AEAD that we accept
    let aead = match choose_aead(&m1.aeads, &identity.aeads) {
        Some(aead) => aead,
        None => return Err(HandshakeError::NoCommonAead),
    };
    let (ciphertext, secrets) = suite
        .encapsulate(&m1.ephemeral_key)
        .map_err(HandshakeError::Kem)?;
    let local_tunnel_id = policy.allocate().ok_or(HandshakeError::NoTunnelId)?;
    let body = encode(&Body2 {
        aead: aead.id(),
        tunnel_id: local_tunnel_id,
        ciphertext,
        certificate: identity.certificate.as_bytes().to_vec(),
        psk: psk.is_some(),
    });
    let signed = suite.transcript(message_1, &body);
    let signature = identity.key.sign(responder_context(suite), &signed);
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

    /// Our message 2, for sending it on another path the same message 1
    /// arrived on.
    pub fn message_2(&self) -> &[u8] {
        &self.message_2
    }

    /// Check message 3. One that fails changes nothing: another one may
    /// still pass.
    pub fn check_message_3(&self, message_3: &[u8]) -> Result<(), HandshakeError> {
        let m3: Message3 = decode_deterministic(message_3)?;
        let transcript = self.suite.transcript(&self.message_1, &self.message_2);
        if !self.peer.tbs().public_key.verify(
            initiator_context(self.suite),
            &transcript,
            &m3.signature,
        ) {
            return Err(HandshakeError::BadSignature);
        }
        Ok(())
    }

    /// The tunnel, once a message 3 passed `check_message_3`; the
    /// responder may send data from now on.
    pub fn accept(self) -> Established {
        let transcript = self.suite.transcript(&self.message_1, &self.message_2);
        let transcript_hash = self.suite.hash(&[&self.message_1, &self.message_2]);
        #[allow(clippy::manual_map)] // see the module docs
        let psk = match &self.psk {
            Some(psk) => Some(psk.key()),
            None => None,
        };
        let keys = self.secrets.derive(psk, &transcript);
        Established {
            peer: self.peer,
            local_tunnel_id: self.local_tunnel_id,
            remote_tunnel_id: self.remote_tunnel_id,
            suite: self.suite,
            aead: self.aead,
            send_key: keys.responder_to_initiator,
            recv_key: keys.initiator_to_responder,
            timestamp: self.timestamp,
            transcript_hash,
            psk: self.psk.is_some(),
        }
    }
}

#[cfg(test)]
mod tests;
