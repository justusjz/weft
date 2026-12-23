//! Certificates and trust anchors (see `docs/wire-format.md`,
//! "Certificates").
//!
//! A certificate is CBOR: the TBS ("to be signed") part as an exact byte
//! string, and the CA's signature over `"weft certificate v1" || tbs`. CAs
//! are not certificates, but trust anchors configured locally: a public key,
//! plus an optional name and expiry. Certificates name their CA by the
//! fingerprint of its key. Certificates and keys can be blocked locally, by
//! their IDs (see `Blocklist`).
//!
//! A certificate can also be pinned: trusted by its ID, whoever signed it.
//! Then a signature adds nothing (the ID fixes the TBS, and the handshake
//! proves possession of the key), so a certificate may be unsigned: no
//! issuer, no signature, and only valid where it's pinned.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv6Addr},
};

use aws_lc_rs::digest;

use super::{
    cbor::Value,
    prefix::{Prefix, to_mapped},
    sign::{Fingerprint, PublicKey, SigningKey},
};

pub const CERTIFICATE_CONTEXT: &[u8] = b"weft certificate v1";
const VERSION: u64 = 1;

/// The TBS fields this version knows; others are ignored (see `RawTbs`).
const KNOWN_FIELDS: [&str; 10] = [
    "version",
    "name",
    "addresses",
    "groups",
    "segments",
    "hostnames",
    "issued_at",
    "not_after",
    "public_key",
    "issuer",
];

// The wire representation. All binary fields are byte strings (CBOR major
// type 2), never arrays of integers, which would almost double their size.
// All maps have distinct text keys (`Value::fields`).

/// Strict: no unknown fields.
struct RawCertificate {
    tbs: Vec<u8>,
    signature: Vec<u8>,
}

impl RawCertificate {
    fn encode(&self) -> Vec<u8> {
        Value::map([
            ("tbs", self.tbs.as_slice().into()),
            ("signature", self.signature.as_slice().into()),
        ])
        .encode()
    }

    fn decode(bytes: &[u8]) -> Option<RawCertificate> {
        let value = Value::decode(bytes)?;
        let f = value.fields().filter(|f| f.only(&["tbs", "signature"]))?;
        Some(RawCertificate {
            tbs: f.get("tbs")?.as_bytes()?.to_vec(),
            signature: f.get("signature")?.as_bytes()?.to_vec(),
        })
    }
}

/// Strict: no unknown fields.
struct RawPublicKey {
    algorithm: u16,
    key: Vec<u8>,
}

// Unknown fields are ignored, so that later versions can add optional
// information without every peer understanding it first. Anything older
// peers must not ignore (a restriction) needs a new `version`, which they
// reject. Known fields are still checked strictly.
struct RawTbs {
    version: u64,
    name: String,
    addresses: Vec<Vec<u8>>,
    groups: Vec<String>,
    /// Optional: absent means none, and it's left out then, so that
    /// certificates without segments encode as before.
    segments: Vec<String>,
    /// Optional like `segments`.
    hostnames: Vec<String>,
    issued_at: u64,
    not_after: u64,
    public_key: RawPublicKey,
    issuer: Vec<u8>,
}

impl RawTbs {
    fn new(tbs: &Tbs, ca: Option<&PublicKey>) -> RawTbs {
        RawTbs {
            version: VERSION,
            name: tbs.name.clone(),
            addresses: tbs.addresses.iter().map(|n| n.to_wire().to_vec()).collect(),
            groups: tbs.groups.clone(),
            segments: tbs.segments.clone(),
            hostnames: tbs.hostnames.clone(),
            issued_at: tbs.issued_at,
            not_after: tbs.not_after,
            public_key: RawPublicKey {
                algorithm: tbs.public_key.algorithm(),
                key: tbs.public_key.key().to_vec(),
            },
            issuer: ca.map_or_else(Vec::new, |ca| ca.fingerprint().to_vec()),
        }
    }

    fn to_value(&self) -> Value<'_> {
        // left out when empty
        let segments = optional_names("segments", &self.segments);
        let hostnames = optional_names("hostnames", &self.hostnames);
        Value::map(
            [
                ("version", self.version.into()),
                ("name", self.name.as_str().into()),
                (
                    "addresses",
                    Value::Array(self.addresses.iter().map(|a| a.as_slice().into()).collect()),
                ),
                (
                    "groups",
                    Value::Array(self.groups.iter().map(|g| g.as_str().into()).collect()),
                ),
                ("issued_at", self.issued_at.into()),
                ("not_after", self.not_after.into()),
                (
                    "public_key",
                    Value::map([
                        ("algorithm", u64::from(self.public_key.algorithm).into()),
                        ("key", self.public_key.key.as_slice().into()),
                    ]),
                ),
                ("issuer", self.issuer.as_slice().into()),
            ]
            .into_iter()
            .chain(segments)
            .chain(hostnames),
        )
    }

    fn encode(&self) -> Vec<u8> {
        self.to_value().encode()
    }

    fn from_value(value: &Value) -> Option<RawTbs> {
        let f = value.fields()?;
        let key = f
            .get("public_key")?
            .fields()
            .filter(|k| k.only(&["algorithm", "key"]))?;
        Some(RawTbs {
            version: f.get("version")?.as_uint()?,
            name: f.get("name")?.as_text()?.to_owned(),
            addresses: bounded(f.get("addresses")?, MAX_ADDRESSES)?
                .iter()
                .map(|a| Some(a.as_bytes()?.to_vec()))
                .collect::<Option<_>>()?,
            groups: f
                .get("groups")?
                .as_array()?
                .iter()
                .map(|g| Some(g.as_text()?.to_owned()))
                .collect::<Option<_>>()?,
            segments: names(f.get("segments"), MAX_SEGMENTS)?,
            hostnames: names(f.get("hostnames"), MAX_HOSTNAMES)?,
            issued_at: f.get("issued_at")?.as_uint()?,
            not_after: f.get("not_after")?.as_uint()?,
            public_key: RawPublicKey {
                algorithm: key.get("algorithm")?.as_uint()?,
                key: key.get("key")?.as_bytes()?.to_vec(),
            },
            issuer: f.get("issuer")?.as_bytes()?.to_vec(),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertError {
    Malformed,
    UnknownVersion,
    Expired,
    /// No configured CA with this fingerprint, or it expired.
    UnknownIssuer,
    /// An unsigned certificate whose ID isn't pinned.
    NotPinned,
    BadSignature,
    /// The certificate or its key is on the blocklist.
    Blocked,
}

/// `not_after` of a certificate that never expires. Only `weft cert` makes
/// such certificates, unsigned ones; to the protocol, it's just a time
/// that never comes.
pub const NEVER: u64 = u64::MAX;

/// The longest certificate (its encoding, signature included). Receivers
/// check this before decoding anything else, so that a peer's certificate
/// costs little work before its signature is checked. The largest honest
/// ones are about 20 KB (an SLH-DSA-128f signature by the CA and an
/// ML-DSA-65 + P-384 key).
pub const MAX_CERTIFICATE_LEN: usize = 32 << 10;

/// An array of at most `max` items: longer ones are rejected before their
/// items are decoded.
fn bounded<'v, 'a>(value: &'v Value<'a>, max: usize) -> Option<&'v [Value<'a>]> {
    value.as_array().filter(|items| items.len() <= max)
}

/// An optional field with a list of names: absent means none.
fn names(value: Option<&Value>, max: usize) -> Option<Vec<String>> {
    match value {
        None => Some(Vec::new()),
        Some(v) => bounded(v, max)?
            .iter()
            .map(|s| Some(s.as_text()?.to_owned()))
            .collect(),
    }
}

/// The field for `names`, left out if there are none.
fn optional_names<'a>(field: &'a str, names: &'a [String]) -> Option<(&'a str, Value<'a>)> {
    let items = || names.iter().map(|s| s.as_str().into()).collect();
    (!names.is_empty()).then(|| (field, Value::Array(items())))
}

/// A certificate has at least one and at most this many addresses.
pub const MAX_ADDRESSES: usize = 8;

/// A certificate is in at most this many segments.
pub const MAX_SEGMENTS: usize = 4;

/// A segment's name has at least 1 and at most this many bytes.
pub const MAX_SEGMENT_NAME: usize = 64;

/// Whether `segments` are valid for a certificate: at most
/// `MAX_SEGMENTS`, each name 1 to `MAX_SEGMENT_NAME` bytes, and no name
/// twice.
pub fn valid_segments(segments: &[String]) -> bool {
    // the count first: the check for duplicates is quadratic
    segments.len() <= MAX_SEGMENTS
        && segments
            .iter()
            .all(|s| (1..=MAX_SEGMENT_NAME).contains(&s.len()))
        && segments
            .iter()
            .enumerate()
            .all(|(i, s)| !segments[..i].contains(s))
}

/// A certificate has at most this many hostnames.
pub const MAX_HOSTNAMES: usize = 8;

/// A hostname has at most this many bytes (a DNS label).
pub const MAX_HOSTNAME: usize = 63;

/// Whether `name` is a hostname as certificates have them: a single label
/// of 1 to `MAX_HOSTNAME` lowercase ASCII letters, digits and hyphens, not
/// starting or ending with a hyphen.
pub fn valid_hostname(name: &str) -> bool {
    (1..=MAX_HOSTNAME).contains(&name.len())
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Whether `hostnames` are valid for a certificate: at most
/// `MAX_HOSTNAMES`, each a `valid_hostname`, and none twice.
pub fn valid_hostnames(hostnames: &[String]) -> bool {
    // the count first: the check for duplicates is quadratic
    hostnames.len() <= MAX_HOSTNAMES
        && hostnames.iter().all(|h| valid_hostname(h))
        && hostnames
            .iter()
            .enumerate()
            .all(|(i, h)| !hostnames[..i].contains(h))
}

/// The contents of a certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tbs {
    pub name: String,
    /// The node's own addresses, each with the prefix length of its
    /// network. See `address` for the one that identifies the node.
    pub addresses: Vec<Prefix>,
    pub groups: Vec<String>,
    /// The broadcast domains the node is in (see `valid_segments`).
    pub segments: Vec<String>,
    /// The names the CA lets the node have in the network's DNS (see
    /// `valid_hostnames`), without the zone. Several nodes can share one.
    /// `name` is only a label, and gives the node no name in DNS.
    pub hostnames: Vec<String>,
    /// Unix seconds. When the certificate was issued: only informational
    /// (for debugging), never checked, so that a peer whose clock is a bit
    /// behind the CA's accepts new certificates.
    pub issued_at: u64,
    /// Unix seconds.
    pub not_after: u64,
    pub public_key: PublicKey,
}

impl Tbs {
    /// The address that identifies the node: the certificate's first one,
    /// IPv4 or IPv6 (in the 16-byte form, IPv4 as IPv4-mapped).
    pub fn address(&self) -> Ipv6Addr {
        to_mapped(self.addresses[0].addr())
    }

    /// All of the node's own addresses.
    pub fn ips(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.addresses.iter().map(Prefix::addr)
    }

    /// Whether `addr` (in the 16-byte form, IPv4 as IPv4-mapped) is one of
    /// the node's own addresses.
    pub fn has_address(&self, addr: Ipv6Addr) -> bool {
        self.ips().any(|a| to_mapped(a) == addr)
    }
}

/// Whether `addresses` are valid for a certificate: at least one, at most
/// `MAX_ADDRESSES`, and no address twice.
pub fn valid_addresses(addresses: &[Prefix]) -> bool {
    // the count first: the check for duplicates is quadratic
    !addresses.is_empty()
        && addresses.len() <= MAX_ADDRESSES
        && addresses
            .iter()
            .enumerate()
            .all(|(i, n)| addresses[..i].iter().all(|m| m.addr() != n.addr()))
}

/// A decoded certificate. Decoding does not check it; use `verify`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    /// The encoded certificate, as received or issued.
    bytes: Vec<u8>,
    tbs_bytes: Vec<u8>,
    signature: Vec<u8>,
    tbs: Tbs,
    /// None for an unsigned certificate (and then the signature is empty).
    issuer: Option<Fingerprint>,
    id: Fingerprint,
}

impl Certificate {
    /// Issue a certificate signed by `ca`. Its addresses, segments
    /// and hostnames must be valid (`valid_addresses`, `valid_segments`,
    /// `valid_hostnames`), and it must fit (`fits`).
    pub fn issue(tbs: Tbs, ca: &SigningKey) -> Certificate {
        Certificate::build(tbs, Some(ca))
    }

    /// An unsigned certificate, only valid where its ID is pinned. Its
    /// contents must be valid and fit, as for `issue`.
    pub fn unsigned(tbs: Tbs) -> Certificate {
        Certificate::build(tbs, None)
    }

    /// Whether a certificate with these contents, signed by `ca` (or
    /// unsigned), would be at most `MAX_CERTIFICATE_LEN` bytes long, as
    /// `issue` and `unsigned` require. Its contents must be valid, as
    /// for `issue`.
    pub fn fits(tbs: &Tbs, ca: Option<&PublicKey>) -> bool {
        let raw = RawTbs::new(tbs, ca);
        let bytes = RawCertificate {
            tbs: raw.encode(),
            // signatures have a fixed length per algorithm
            signature: vec![0; ca.map_or(0, PublicKey::signature_len)],
        }
        .encode();
        bytes.len() <= MAX_CERTIFICATE_LEN
    }

    fn build(tbs: Tbs, ca: Option<&SigningKey>) -> Certificate {
        assert!(valid_addresses(&tbs.addresses));
        assert!(valid_segments(&tbs.segments));
        assert!(valid_hostnames(&tbs.hostnames));
        let raw = RawTbs::new(&tbs, ca.map(SigningKey::public_key));
        let tbs_bytes = raw.encode();
        let signature = ca.map_or_else(Vec::new, |ca| ca.sign(CERTIFICATE_CONTEXT, &tbs_bytes));
        let bytes = RawCertificate {
            tbs: tbs_bytes,
            signature,
        }
        .encode();
        assert!(
            bytes.len() <= MAX_CERTIFICATE_LEN,
            "certificate too large (check with `fits`)"
        );
        Certificate::decode(&bytes).expect("freshly issued certificate")
    }

    /// Decode a certificate without checking it.
    pub fn decode(bytes: &[u8]) -> Result<Certificate, CertError> {
        if bytes.len() > MAX_CERTIFICATE_LEN {
            return Err(CertError::Malformed);
        }
        let raw = RawCertificate::decode(bytes).ok_or(CertError::Malformed)?;

        // the version is checked first, so that a newer format is reported
        // as such rather than as malformed
        let value = Value::decode(&raw.tbs).ok_or(CertError::Malformed)?;
        let version = value
            .as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("version")))
            .and_then(|(_, v)| v.as_uint::<u64>());
        if version != Some(VERSION) {
            return Err(CertError::UnknownVersion);
        }
        let tbs = RawTbs::from_value(&value).ok_or(CertError::Malformed)?;
        let addresses = tbs
            .addresses
            .iter()
            .map(|n| Prefix::from_wire(n))
            .collect::<Option<Vec<Prefix>>>()
            .filter(|n| valid_addresses(n))
            .ok_or(CertError::Malformed)?;
        if !valid_segments(&tbs.segments) || !valid_hostnames(&tbs.hostnames) {
            return Err(CertError::Malformed);
        }
        // unsigned: neither an issuer nor a signature; signed: both
        let issuer = match (tbs.issuer.len(), raw.signature.is_empty()) {
            (0, true) => None,
            (32, false) => Some(tbs.issuer.try_into().unwrap()),
            _ => return Err(CertError::Malformed),
        };
        let public_key = PublicKey::new(tbs.public_key.algorithm, tbs.public_key.key)
            .map_err(|_| CertError::Malformed)?;
        let id = digest::digest(&digest::SHA256, &raw.tbs)
            .as_ref()
            .try_into()
            .unwrap();
        Ok(Certificate {
            bytes: bytes.to_vec(),
            tbs_bytes: raw.tbs,
            signature: raw.signature,
            tbs: Tbs {
                name: tbs.name,
                addresses,
                groups: tbs.groups,
                segments: tbs.segments,
                hostnames: tbs.hostnames,
                issued_at: tbs.issued_at,
                not_after: tbs.not_after,
                public_key,
            },
            issuer,
            id,
        })
    }

    /// Check the certificate against the configured CAs and pins at time
    /// `now` (Unix seconds), and return its contents if it's valid.
    pub fn verify(&self, anchors: &TrustAnchors, now: u64) -> Result<&Tbs, CertError> {
        if now > self.tbs.not_after {
            return Err(CertError::Expired);
        }
        if anchors.blocked.blocks(self) {
            return Err(CertError::Blocked);
        }
        // the ID fixes the whole TBS: no signature needed, also no CA's
        if anchors.is_pinned(&self.id) {
            return Ok(&self.tbs);
        }
        let Some(issuer) = &self.issuer else {
            return Err(CertError::NotPinned);
        };
        let candidates = anchors.find(issuer, now);
        if candidates.is_empty() {
            return Err(CertError::UnknownIssuer);
        }
        // several CAs could share a fingerprint; any of them may vouch
        let signed = candidates.iter().any(|ca| {
            ca.public_key
                .verify(CERTIFICATE_CONTEXT, &self.tbs_bytes, &self.signature)
        });
        if signed {
            Ok(&self.tbs)
        } else {
            Err(CertError::BadSignature)
        }
    }

    /// The TBS fields this version doesn't know, in their encoded order, so
    /// that whoever pins the certificate can see everything it approves.
    pub fn unknown_fields(&self) -> Vec<(String, Value<'_>)> {
        let value = Value::decode(&self.tbs_bytes).expect("decoded before");
        let fields = value.fields().expect("decoded before");
        fields
            .iter()
            .filter(|(k, _)| !KNOWN_FIELDS.contains(k))
            .map(|(k, v)| (k.to_owned(), v.clone()))
            .collect()
    }

    /// The contents, unchecked.
    pub fn tbs(&self) -> &Tbs {
        &self.tbs
    }

    /// Until when (Unix seconds) the certificate stays valid with these
    /// CAs and pins: its own expiry or its CA's, whichever comes first (a
    /// pinned one doesn't depend on a CA). Assumes it was verified with
    /// them.
    pub fn valid_until(&self, anchors: &TrustAnchors) -> u64 {
        if anchors.is_pinned(&self.id) {
            return self.tbs.not_after;
        }
        let ca = self
            .issuer
            .and_then(|issuer| anchors.by_fingerprint.get(&issuer))
            .into_iter()
            .flatten()
            .map(|ca| ca.not_after.unwrap_or(u64::MAX))
            .max()
            .unwrap_or(0);
        self.tbs.not_after.min(ca)
    }

    /// `SHA-256(tbs)`: identifies the certificate, e.g. on the blocklist.
    /// The TBS rather than the whole certificate, because a TBS can have
    /// several valid signatures (signing is randomized).
    pub fn id(&self) -> &Fingerprint {
        &self.id
    }

    /// The CA's fingerprint; None if the certificate is unsigned.
    pub fn issuer(&self) -> Option<&Fingerprint> {
        self.issuer.as_ref()
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// A CA, configured locally.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustAnchor {
    pub public_key: PublicKey,
    pub name: Option<String>,
    /// Unix seconds; after this, certificates of this CA are rejected.
    pub not_after: Option<u64>,
}

/// Certificates and keys that are not trusted, even if a CA signed them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Blocklist {
    /// Certificate IDs (`Certificate::id`).
    pub certificates: HashSet<Fingerprint>,
    /// Key fingerprints (`PublicKey::fingerprint`).
    pub keys: HashSet<Fingerprint>,
}

impl Blocklist {
    fn blocks(&self, certificate: &Certificate) -> bool {
        self.certificates.contains(certificate.id())
            || self
                .keys
                .contains(&certificate.tbs.public_key.fingerprint())
    }
}

/// The set of configured CAs, the pinned certificates, and the blocklist:
/// everything `verify` checks a certificate against.
#[derive(Default)]
pub struct TrustAnchors {
    by_fingerprint: HashMap<Fingerprint, Vec<TrustAnchor>>,
    /// IDs (`Certificate::id`) of certificates trusted without a CA.
    pinned: HashSet<Fingerprint>,
    blocked: Blocklist,
}

impl TrustAnchors {
    pub fn new(anchors: impl IntoIterator<Item = TrustAnchor>) -> TrustAnchors {
        let mut by_fingerprint: HashMap<Fingerprint, Vec<TrustAnchor>> = HashMap::new();
        for anchor in anchors {
            by_fingerprint
                .entry(anchor.public_key.fingerprint())
                .or_default()
                .push(anchor);
        }
        TrustAnchors {
            by_fingerprint,
            pinned: HashSet::new(),
            blocked: Blocklist::default(),
        }
    }

    pub fn with_blocklist(self, blocked: Blocklist) -> TrustAnchors {
        TrustAnchors { blocked, ..self }
    }

    /// Trust these certificates (by ID) too, whether a CA signed them or
    /// not. The blocklist still applies.
    pub fn with_pinned(self, pinned: impl IntoIterator<Item = Fingerprint>) -> TrustAnchors {
        TrustAnchors {
            pinned: pinned.into_iter().collect(),
            ..self
        }
    }

    /// Whether the certificate with this ID is pinned.
    pub fn is_pinned(&self, id: &Fingerprint) -> bool {
        self.pinned.contains(id)
    }

    /// Whether `verify` would still accept a certificate it accepted before,
    /// from what's left of it: its ID, its CA's fingerprint, and its key's.
    /// Its own expiry isn't checked.
    pub fn still_trusts(
        &self,
        id: &Fingerprint,
        issuer: Option<&Fingerprint>,
        key: &Fingerprint,
        now: u64,
    ) -> bool {
        !self.blocked.certificates.contains(id)
            && !self.blocked.keys.contains(key)
            && (self.is_pinned(id) || issuer.is_some_and(|ca| !self.find(ca, now).is_empty()))
    }

    fn find(&self, fingerprint: &Fingerprint, now: u64) -> Vec<&TrustAnchor> {
        self.by_fingerprint
            .get(fingerprint)
            .into_iter()
            .flatten()
            .filter(|ca| ca.not_after.is_none_or(|t| now <= t))
            .collect()
    }
}

// After every inherent impl: hax names those by their position (see
// verification/hax/README.md).
impl std::fmt::Display for CertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for CertError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// The map pairs of a decoded TBS, owned, to edit.
    type Pairs = Vec<(Value<'static>, Value<'static>)>;

    trait Encode {
        fn bytes(&self) -> Vec<u8>;
    }

    impl Encode for RawCertificate {
        fn bytes(&self) -> Vec<u8> {
            RawCertificate::encode(self)
        }
    }

    impl Encode for RawTbs {
        fn bytes(&self) -> Vec<u8> {
            RawTbs::encode(self)
        }
    }

    /// As it is, also with duplicate keys.
    impl Encode for Value<'_> {
        fn bytes(&self) -> Vec<u8> {
            self.encode_as_is()
        }
    }

    fn encode<T: Encode>(value: &T) -> Vec<u8> {
        value.bytes()
    }

    const NOW: u64 = 1_800_000_000;

    fn tbs(key: &SigningKey) -> Tbs {
        Tbs {
            name: "node-a".into(),
            addresses: vec![
                Prefix::new("fd00::1".parse::<Ipv6Addr>().unwrap().into(), 64).unwrap(),
            ],
            groups: vec!["servers".into(), "ssh".into()],
            segments: vec![],
            hostnames: vec![],
            issued_at: NOW - 100,
            not_after: NOW + 100,
            public_key: key.public_key().clone(),
        }
    }

    fn anchor(ca: &SigningKey) -> TrustAnchor {
        TrustAnchor {
            public_key: ca.public_key().clone(),
            name: Some("test CA".into()),
            not_after: None,
        }
    }

    #[test]
    fn issue_decode_verify() {
        let ca = SigningKey::generate();
        let node = SigningKey::generate();
        let cert = Certificate::issue(tbs(&node), &ca);
        let decoded = Certificate::decode(cert.as_bytes()).unwrap();
        assert_eq!(decoded, cert);
        let anchors = TrustAnchors::new([anchor(&ca)]);
        assert_eq!(decoded.verify(&anchors, NOW), Ok(&tbs(&node)));
        assert_eq!(decoded.issuer(), Some(&ca.public_key().fingerprint()));
    }

    #[test]
    fn binary_fields_are_byte_strings() {
        let ca = SigningKey::generate();
        let node = SigningKey::generate();
        let cert = Certificate::issue(tbs(&node), &ca);
        let outer = Value::decode(cert.as_bytes()).unwrap();
        let field = |v: &Value<'static>, name: &str| -> Value<'static> {
            v.fields().unwrap().get(name).unwrap().clone()
        };
        let outer = outer.into_owned();
        assert!(field(&outer, "tbs").as_bytes().is_some());
        assert!(field(&outer, "signature").as_bytes().is_some());
        let tbs = Value::decode(field(&outer, "tbs").as_bytes().unwrap())
            .unwrap()
            .into_owned();
        let addresses = field(&tbs, "addresses");
        let is_bytes = |v: &Value| v.as_bytes().is_some();
        assert!(addresses.as_array().unwrap().iter().all(is_bytes));
        assert!(is_bytes(&field(&tbs, "issuer")));
        assert!(is_bytes(&field(&field(&tbs, "public_key"), "key")));
        // the encoding adds little beyond the raw binary data; as arrays of
        // integers, each byte >= 24 would take two bytes instead of one
        let raw = 2484 + 1344 + 32 + 17;
        let len = cert.as_bytes().len();
        assert!(len > raw && len < raw + 200, "{len} bytes");
    }

    /// New certificates use the deterministic encoding, outside and in the
    /// TBS (older ones had the keys in field order; see the 0.1.6 fixtures
    /// in `files`).
    #[test]
    fn issued_certificates_are_deterministic() {
        let ca = SigningKey::generate();
        for cert in [
            Certificate::issue(tbs(&SigningKey::generate()), &ca),
            Certificate::unsigned(tbs(&SigningKey::generate())),
        ] {
            assert!(Value::decode_deterministic(cert.as_bytes()).is_some());
            assert!(Value::decode_deterministic(&cert.tbs_bytes).is_some());
        }
    }

    #[test]
    fn validity_period() {
        let ca = SigningKey::generate();
        let cert = Certificate::issue(tbs(&SigningKey::generate()), &ca);
        let anchors = TrustAnchors::new([anchor(&ca)]);
        // the issue time isn't checked: a peer whose clock is behind the
        // CA's accepts a new certificate
        assert!(cert.verify(&anchors, NOW - 1000).is_ok());
        assert!(cert.verify(&anchors, NOW - 100).is_ok());
        assert!(cert.verify(&anchors, NOW + 100).is_ok());
        assert_eq!(cert.verify(&anchors, NOW + 101), Err(CertError::Expired));
    }

    #[test]
    fn unknown_or_expired_issuer() {
        let ca = SigningKey::generate();
        let cert = Certificate::issue(tbs(&SigningKey::generate()), &ca);
        let other = TrustAnchors::new([anchor(&SigningKey::generate())]);
        assert_eq!(cert.verify(&other, NOW), Err(CertError::UnknownIssuer));
        let expired = TrustAnchors::new([TrustAnchor {
            not_after: Some(NOW - 1),
            ..anchor(&ca)
        }]);
        assert_eq!(cert.verify(&expired, NOW), Err(CertError::UnknownIssuer));
    }

    #[test]
    fn tampering_is_detected() {
        let ca = SigningKey::generate();
        let cert = Certificate::issue(tbs(&SigningKey::generate()), &ca);
        let anchors = TrustAnchors::new([anchor(&ca)]);
        // change the name inside the TBS, keeping the CBOR valid
        let mut raw: RawCertificate = RawCertificate::decode(cert.as_bytes()).unwrap();
        let pos = raw.tbs.windows(6).position(|w| w == b"node-a").unwrap();
        raw.tbs[pos + 5] = b'b';
        let forged = Certificate::decode(&encode(&raw)).unwrap();
        assert_eq!(forged.tbs().name, "node-b");
        assert_eq!(forged.verify(&anchors, NOW), Err(CertError::BadSignature));
    }

    #[test]
    fn rejects_unknown_versions() {
        let ca = SigningKey::generate();
        let node = SigningKey::generate();
        let raw = |version: u64| RawTbs {
            version,
            name: "x".into(),
            addresses: vec!["fd00::1/64".parse::<Prefix>().unwrap().to_wire().to_vec()],
            groups: vec![],
            segments: vec![],
            hostnames: vec![],
            issued_at: 0,
            not_after: 1,
            public_key: RawPublicKey {
                algorithm: node.public_key().algorithm(),
                key: node.public_key().key().to_vec(),
            },
            issuer: vec![0; 32],
        };
        let wrap = |tbs: Vec<u8>| {
            encode(&RawCertificate {
                signature: ca.sign(CERTIFICATE_CONTEXT, &tbs),
                tbs,
            })
        };
        assert!(Certificate::decode(&wrap(encode(&raw(1)))).is_ok());
        assert_eq!(
            Certificate::decode(&wrap(encode(&raw(2)))),
            Err(CertError::UnknownVersion)
        );
        // invalid addresses: none, a wrong length, the same address twice,
        // an IPv4-mapped address with too short a prefix, too many
        let network = |text: &str| text.parse::<Prefix>().unwrap().to_wire().to_vec();
        let mut mapped_short = network("10.0.0.1/8");
        mapped_short[16] = 90;
        let too_many = (1..=9).map(|i| network(&format!("fd00::{i}/64"))).collect();
        for addresses in [
            vec![],
            vec![vec![0; 16]],
            vec![network("fd00::1/64"), network("fd00::1/120")],
            vec![mapped_short],
            too_many,
        ] {
            let mut bad = raw(1);
            bad.addresses = addresses;
            assert_eq!(
                Certificate::decode(&wrap(encode(&bad))),
                Err(CertError::Malformed)
            );
        }
        assert_eq!(Certificate::decode(b"garbage"), Err(CertError::Malformed));
        // trailing bytes, after the certificate or inside the signed TBS
        let mut trailing = wrap(encode(&raw(1)));
        trailing.push(0);
        assert_eq!(Certificate::decode(&trailing), Err(CertError::Malformed));
        let mut tbs = encode(&raw(1));
        tbs.push(0);
        assert_eq!(Certificate::decode(&wrap(tbs)), Err(CertError::Malformed));
    }

    /// The TBS as a CBOR map, with `edit` applied, signed by `ca`.
    fn edited(ca: &SigningKey, node: &SigningKey, edit: impl FnOnce(&mut Pairs)) -> Vec<u8> {
        let cert = Certificate::issue(tbs(node), ca);
        let mut value = Value::decode(&cert.tbs_bytes).unwrap().into_owned();
        edit(value.as_map_mut().unwrap());
        let tbs = encode(&value);
        encode(&RawCertificate {
            signature: ca.sign(CERTIFICATE_CONTEXT, &tbs),
            tbs,
        })
    }

    #[test]
    fn ignores_unknown_fields() {
        let ca = SigningKey::generate();
        let node = SigningKey::generate();
        let anchors = TrustAnchors::new([anchor(&ca)]);
        // optional information a later version adds
        let bytes = edited(&ca, &node, |m| {
            m.push((
                "routes".into(),
                Value::Array(vec![Value::from(vec![1; 17])]),
            ));
            m.push(("comment".into(), "hello".into()));
        });
        let cert = Certificate::decode(&bytes).unwrap();
        assert_eq!(cert.verify(&anchors, NOW), Ok(&tbs(&node)));
        assert_eq!(
            cert.unknown_fields(),
            vec![
                (
                    "routes".into(),
                    Value::Array(vec![Value::from(vec![1; 17])])
                ),
                ("comment".into(), "hello".into()),
            ]
        );
        // they are part of the TBS: signed, and part of the ID
        assert_ne!(cert.id(), Certificate::issue(tbs(&node), &ca).id());
        assert!(
            Certificate::issue(tbs(&node), &ca)
                .unknown_fields()
                .is_empty()
        );
        // but keys are still distinct text strings, also in the public key
        for edit in [
            (|m: &mut Pairs| m.push((Value::Uint(9), Value::Null))) as fn(&mut Pairs),
            |m| {
                m.push(("x".into(), Value::Null));
                m.push(("x".into(), Value::Null));
            },
            |m| {
                let name = m
                    .iter()
                    .find(|(k, _)| k.as_text() == Some("name"))
                    .unwrap()
                    .clone();
                m.push(name);
            },
            |m| {
                let key = m
                    .iter_mut()
                    .find(|(k, _)| k.as_text() == Some("public_key"))
                    .unwrap();
                let fields = key.1.as_map_mut().unwrap();
                // a field under its index instead of its name
                fields[0].0 = Value::Uint(0);
            },
            |m| {
                let key = m
                    .iter_mut()
                    .find(|(k, _)| k.as_text() == Some("public_key"))
                    .unwrap();
                key.1.as_map_mut().unwrap().push(("x".into(), Value::Null));
            },
        ] {
            assert_eq!(
                Certificate::decode(&edited(&ca, &node, edit)),
                Err(CertError::Malformed)
            );
        }
        // known fields are still checked strictly
        let wrong_type = edited(&ca, &node, |m| {
            let groups = m
                .iter_mut()
                .find(|(k, _)| k.as_text() == Some("groups"))
                .unwrap();
            groups.1 = "servers".into();
        });
        assert_eq!(Certificate::decode(&wrong_type), Err(CertError::Malformed));
        let missing = edited(&ca, &node, |m| {
            m.retain(|(k, _)| k.as_text() != Some("groups"))
        });
        assert_eq!(Certificate::decode(&missing), Err(CertError::Malformed));
    }

    #[test]
    fn segments() {
        let ca = SigningKey::generate();
        let node = SigningKey::generate();
        let anchors = TrustAnchors::new([anchor(&ca)]);
        let segment_names = |cert: &Certificate| -> Option<Value<'static>> {
            let value = Value::decode(&cert.tbs_bytes).unwrap().into_owned();
            value.fields().unwrap().get("segments").cloned()
        };
        // without segments, the field is left out: such certificates encode
        // as before segments existed
        let plain = Certificate::issue(tbs(&node), &ca);
        assert_eq!(segment_names(&plain), None);
        let with = Tbs {
            segments: vec!["friends".into(), "printer".into()],
            ..tbs(&node)
        };
        let cert = Certificate::issue(with.clone(), &ca);
        assert_eq!(
            segment_names(&cert),
            Some(Value::Array(vec!["friends".into(), "printer".into()]))
        );
        let decoded = Certificate::decode(cert.as_bytes()).unwrap();
        assert_eq!(decoded.verify(&anchors, NOW), Ok(&with));
        assert!(decoded.unknown_fields().is_empty());
        // at most 4, distinct, 1 to 64 bytes each
        let five: Vec<String> = (0..5).map(|i| i.to_string()).collect();
        assert!(valid_segments(&five[..4]));
        assert!(!valid_segments(&five));
        assert!(!valid_segments(&["a".into(), "a".into()]));
        assert!(!valid_segments(&["".into()]));
        assert!(valid_segments(&["x".repeat(64)]));
        assert!(!valid_segments(&["x".repeat(65)]));
        for segments in [
            Value::Array(five.iter().map(|s| s.as_str().into()).collect()),
            Value::Array(vec!["a".into(), "a".into()]),
            Value::Array(vec!["".into()]),
            Value::Array(vec![Value::Uint(1)]),
            "friends".into(),
        ] {
            let bytes = edited(&ca, &node, |m| {
                m.push(("segments".into(), segments.clone().into_owned()))
            });
            assert_eq!(Certificate::decode(&bytes), Err(CertError::Malformed));
        }
    }

    #[test]
    fn hostnames() {
        let ca = SigningKey::generate();
        let node = SigningKey::generate();
        let anchors = TrustAnchors::new([anchor(&ca)]);
        let field = |cert: &Certificate| -> Option<Value<'static>> {
            let value = Value::decode(&cert.tbs_bytes).unwrap().into_owned();
            value.fields().unwrap().get("hostnames").cloned()
        };
        // without hostnames, certificates encode as before they existed
        assert_eq!(field(&Certificate::issue(tbs(&node), &ca)), None);
        let with = Tbs {
            hostnames: vec!["web1".into(), "web".into()],
            ..tbs(&node)
        };
        let cert = Certificate::issue(with.clone(), &ca);
        assert_eq!(
            field(&cert),
            Some(Value::Array(vec!["web1".into(), "web".into()]))
        );
        let decoded = Certificate::decode(cert.as_bytes()).unwrap();
        assert_eq!(decoded.verify(&anchors, NOW), Ok(&with));
        assert!(decoded.unknown_fields().is_empty());

        for good in ["a", "7", "web-1", "xn--bcher-kva", &"x".repeat(63)] {
            assert!(valid_hostname(good), "{good}");
        }
        let long = "x".repeat(64);
        let bad = [
            "",
            "-a",
            "a-",
            "Web",
            "a.b",
            "a.",
            "a_b",
            "a b",
            "*",
            "b\u{fc}cher",
            "a\0",
            &long,
        ];
        for bad in bad {
            assert!(!valid_hostname(bad), "{bad}");
        }
        // at most 8, none twice
        let nine: Vec<String> = (0..9).map(|i| i.to_string()).collect();
        assert!(valid_hostnames(&nine[..8]));
        assert!(!valid_hostnames(&nine));
        assert!(!valid_hostnames(&["a".into(), "a".into()]));
        for hostnames in [
            Value::Array(nine.iter().map(|s| s.as_str().into()).collect()),
            Value::Array(vec!["a".into(), "a".into()]),
            Value::Array(vec!["a.b".into()]),
            Value::Array(vec![Value::Uint(1)]),
            "web".into(),
        ] {
            let bytes = edited(&ca, &node, |m| {
                m.push(("hostnames".into(), hostnames.clone().into_owned()))
            });
            assert_eq!(Certificate::decode(&bytes), Err(CertError::Malformed));
        }
    }

    /// Certificates are at most `MAX_CERTIFICATE_LEN` bytes long; the
    /// largest honest ones fit easily.
    #[test]
    fn size_limit() {
        use super::super::sign::{MLDSA65_P384, SLHDSA128F_P384};
        // the largest signature (by the CA) and the largest key
        let ca = SigningKey::generate_for(SLHDSA128F_P384).unwrap();
        let node = SigningKey::generate_for(MLDSA65_P384).unwrap();
        let largest = Tbs {
            name: "x".repeat(64),
            addresses: (1..=MAX_ADDRESSES)
                .map(|i| format!("fd00::{i}/64").parse().unwrap())
                .collect(),
            groups: (0..16).map(|i| format!("group-{i:02}")).collect(),
            segments: (0..MAX_SEGMENTS)
                .map(|i| "s".repeat(60) + &i.to_string())
                .collect(),
            hostnames: (0..MAX_HOSTNAMES)
                .map(|i| "h".repeat(62) + &i.to_string())
                .collect(),
            ..tbs(&node)
        };
        assert!(Certificate::fits(&largest, Some(ca.public_key())));
        let len = Certificate::issue(largest, &ca).as_bytes().len();
        assert!(len < 21_000, "{len} bytes");

        // `fits` agrees with what `issue` makes: grow the groups until it
        // doesn't fit any more
        let ca = SigningKey::generate();
        let with_groups = |n: usize| Tbs {
            groups: (0..n).map(|i| format!("{i:0>60}")).collect(),
            ..tbs(&node)
        };
        let mut n = 0;
        while Certificate::fits(&with_groups(n + 1), Some(ca.public_key())) {
            n += 1;
        }
        let len = Certificate::issue(with_groups(n), &ca).as_bytes().len();
        assert!(
            len <= MAX_CERTIFICATE_LEN && len > MAX_CERTIFICATE_LEN - 70,
            "{len}"
        );
        assert!(Certificate::fits(&with_groups(n), None));

        // receivers: an unknown field (otherwise ignored) makes the
        // certificate just fit, or not
        let padded = |extra: usize| {
            edited(&ca, &node, |m| {
                m.push(("padding".into(), Value::Bytes(vec![0; extra].into())))
            })
        };
        // (the CBOR headers grow with the padding)
        let mut extra = MAX_CERTIFICATE_LEN - padded(0).len();
        while padded(extra).len() > MAX_CERTIFICATE_LEN {
            extra -= 1;
        }
        let fitting = padded(extra);
        assert!(fitting.len() > MAX_CERTIFICATE_LEN - 8, "{}", fitting.len());
        assert!(Certificate::decode(&fitting).is_ok());
        let over = padded(extra + 1);
        assert!(over.len() > MAX_CERTIFICATE_LEN);
        assert_eq!(Certificate::decode(&over), Err(CertError::Malformed));
    }

    /// Too many addresses or segments are rejected before they're checked
    /// for duplicates (quadratic): thousands of distinct names, within the
    /// size limit, are cheap to reject.
    #[test]
    fn long_lists_are_rejected_early() {
        let ca = SigningKey::generate();
        let node = SigningKey::generate();
        let names: Vec<Value<'static>> = (0..6000)
            .map(|i| Value::Text(format!("{i:03x}").into()))
            .collect();
        let bytes = edited(&ca, &node, |m| {
            m.push(("segments".into(), Value::Array(names.clone())))
        });
        assert!(bytes.len() <= MAX_CERTIFICATE_LEN, "{}", bytes.len());
        assert_eq!(Certificate::decode(&bytes), Err(CertError::Malformed));
        let segments: Vec<String> = (0..6000).map(|i| format!("{i:03x}")).collect();
        assert!(!valid_segments(&segments));
        let addresses: Vec<Prefix> = (1..2000u32)
            .map(|i| Prefix::new(Ipv6Addr::from(u128::from(i)).into(), 128).unwrap())
            .collect();
        assert!(!valid_addresses(&addresses));
    }

    #[test]
    fn identity_and_addresses() {
        let key = SigningKey::generate();
        let with = |addresses: &[&str]| Tbs {
            addresses: addresses.iter().map(|n| n.parse().unwrap()).collect(),
            ..tbs(&key)
        };
        // the first address, whichever family it is
        let both = with(&["10.42.0.2/24", "fd00::2/64", "fd00::3/64"]);
        assert_eq!(
            both.address(),
            "::ffff:10.42.0.2".parse::<Ipv6Addr>().unwrap()
        );
        let v6_first = with(&["fd00::2/64", "10.42.0.2/24"]);
        assert_eq!(v6_first.address(), "fd00::2".parse::<Ipv6Addr>().unwrap());
        assert!(both.has_address("::ffff:10.42.0.2".parse().unwrap()));
        assert!(both.has_address("fd00::3".parse().unwrap()));
        assert!(!both.has_address("fd00::4".parse().unwrap()));
        // the addresses survive encoding
        let ca = SigningKey::generate();
        let cert = Certificate::issue(both.clone(), &ca);
        let decoded = Certificate::decode(cert.as_bytes()).unwrap();
        assert_eq!(decoded.tbs().addresses, both.addresses);
    }

    #[test]
    fn several_cas() {
        let ca1 = SigningKey::generate();
        let ca2 = SigningKey::generate();
        let anchors = TrustAnchors::new([anchor(&ca1), anchor(&ca2)]);
        for ca in [&ca1, &ca2] {
            let cert = Certificate::issue(tbs(&SigningKey::generate()), ca);
            assert!(cert.verify(&anchors, NOW).is_ok());
        }
    }

    #[test]
    fn blocklist() {
        let ca = SigningKey::generate();
        let node = SigningKey::generate();
        let cert = Certificate::issue(tbs(&node), &ca);
        let anchors = |blocked: Blocklist| TrustAnchors::new([anchor(&ca)]).with_blocklist(blocked);
        let by_id = Blocklist {
            certificates: HashSet::from([*cert.id()]),
            ..Blocklist::default()
        };
        assert_eq!(
            cert.verify(&anchors(by_id.clone()), NOW),
            Err(CertError::Blocked)
        );
        // the same TBS with another signature (signing is randomized)
        let mut raw: RawCertificate = RawCertificate::decode(cert.as_bytes()).unwrap();
        raw.signature = ca.sign(CERTIFICATE_CONTEXT, &raw.tbs);
        let resigned = Certificate::decode(&encode(&raw)).unwrap();
        assert_ne!(resigned.as_bytes(), cert.as_bytes());
        assert!(resigned.verify(&anchors(Blocklist::default()), NOW).is_ok());
        assert_eq!(
            resigned.verify(&anchors(by_id.clone()), NOW),
            Err(CertError::Blocked)
        );
        // a new certificate for the same key is only blocked by key
        let renewed = Certificate::issue(
            Tbs {
                not_after: NOW + 200,
                ..tbs(&node)
            },
            &ca,
        );
        assert!(renewed.verify(&anchors(by_id), NOW).is_ok());
        let by_key = Blocklist {
            keys: HashSet::from([node.public_key().fingerprint()]),
            ..Blocklist::default()
        };
        for c in [&cert, &renewed] {
            assert_eq!(
                c.verify(&anchors(by_key.clone()), NOW),
                Err(CertError::Blocked)
            );
        }
        // other certificates are unaffected
        let other = Certificate::issue(tbs(&SigningKey::generate()), &ca);
        assert!(other.verify(&anchors(by_key), NOW).is_ok());
    }

    #[test]
    fn unsigned_certificates_are_only_valid_where_pinned() {
        let node = SigningKey::generate();
        let cert = Certificate::unsigned(tbs(&node));
        let decoded = Certificate::decode(cert.as_bytes()).unwrap();
        assert_eq!(decoded, cert);
        assert_eq!(decoded.issuer(), None);
        // only the TBS and an empty signature: no CA signature to carry
        let raw: RawCertificate = RawCertificate::decode(cert.as_bytes()).unwrap();
        assert!(raw.signature.is_empty());
        let ca = SigningKey::generate();
        let with_ca = TrustAnchors::new([anchor(&ca)]);
        assert_eq!(cert.verify(&with_ca, NOW), Err(CertError::NotPinned));
        let pinned = TrustAnchors::new([]).with_pinned([*cert.id()]);
        assert_eq!(cert.verify(&pinned, NOW), Ok(&tbs(&node)));
        assert_eq!(cert.valid_until(&pinned), NOW + 100);
        // still subject to expiry and the blocklist
        assert_eq!(cert.verify(&pinned, NOW + 101), Err(CertError::Expired));
        let blocked = TrustAnchors::new([])
            .with_pinned([*cert.id()])
            .with_blocklist(Blocklist {
                keys: HashSet::from([node.public_key().fingerprint()]),
                ..Blocklist::default()
            });
        assert_eq!(cert.verify(&blocked, NOW), Err(CertError::Blocked));
        // the pin covers exactly this TBS
        let other = Certificate::unsigned(Tbs {
            not_after: NOW + 200,
            ..tbs(&node)
        });
        assert_eq!(other.verify(&pinned, NOW), Err(CertError::NotPinned));
    }

    #[test]
    fn pinned_signed_certificates_need_no_ca() {
        let ca = SigningKey::generate();
        let cert = Certificate::issue(tbs(&SigningKey::generate()), &ca);
        let pinned = TrustAnchors::new([]).with_pinned([*cert.id()]);
        assert!(cert.verify(&pinned, NOW).is_ok());
        assert_eq!(cert.valid_until(&pinned), NOW + 100);
        // the CA's expiry doesn't matter for a pinned certificate
        let expired_ca = TrustAnchors::new([TrustAnchor {
            not_after: Some(NOW - 1),
            ..anchor(&ca)
        }]);
        assert_eq!(cert.verify(&expired_ca, NOW), Err(CertError::UnknownIssuer));
        assert!(
            cert.verify(&expired_ca.with_pinned([*cert.id()]), NOW)
                .is_ok()
        );
    }

    #[test]
    fn issuer_and_signature_come_together() {
        let ca = SigningKey::generate();
        let node = SigningKey::generate();
        let signed = Certificate::issue(tbs(&node), &ca);
        let unsigned = Certificate::unsigned(tbs(&node));
        let parts = |c: &Certificate| RawCertificate::decode(c.as_bytes()).unwrap();
        // a signed TBS without its signature
        let mut raw = parts(&signed);
        raw.signature = vec![];
        assert_eq!(
            Certificate::decode(&encode(&raw)),
            Err(CertError::Malformed)
        );
        // an unsigned TBS with a signature
        let mut raw = parts(&unsigned);
        raw.signature = ca.sign(CERTIFICATE_CONTEXT, &raw.tbs);
        assert_eq!(
            Certificate::decode(&encode(&raw)),
            Err(CertError::Malformed)
        );
        // the issuer is part of the TBS, so the two have different IDs
        assert_ne!(signed.id(), unsigned.id());
    }
}
