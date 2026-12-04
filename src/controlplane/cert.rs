//! Certificates and trust anchors (see `docs/wire-format.md`,
//! "Certificates").
//!
//! A certificate is CBOR: the TBS ("to be signed") part as an exact byte
//! string, and the CA's signature over `"weft certificate v1" || tbs`. CAs
//! are not certificates, but trust anchors configured locally: a public key,
//! plus an optional name and expiry. Certificates name their CA by the
//! fingerprint of its key. Certificates and keys can be blocked locally, by
//! their IDs (see `Blocklist`).

use std::{
    collections::{HashMap, HashSet},
    net::Ipv6Addr,
};

use aws_lc_rs::digest;

use serde::{Deserialize, Serialize};

use crate::{
    controlplane::sign::{Fingerprint, PublicKey, SigningKey},
    util::cbor,
};

pub const CERTIFICATE_CONTEXT: &[u8] = b"weft certificate v1";
const VERSION: u64 = 1;

// The wire representation. All binary fields are byte strings (CBOR major
// type 2), never arrays of integers, which would almost double their size.

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCertificate {
    #[serde(with = "serde_bytes")]
    tbs: Vec<u8>,
    #[serde(with = "serde_bytes")]
    signature: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPublicKey {
    algorithm: u16,
    #[serde(with = "serde_bytes")]
    key: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTbs {
    version: u64,
    name: String,
    #[serde(with = "serde_bytes")]
    address: Vec<u8>,
    groups: Vec<String>,
    not_before: u64,
    not_after: u64,
    public_key: RawPublicKey,
    #[serde(with = "serde_bytes")]
    issuer: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CertError {
    Malformed,
    UnknownVersion,
    NotYetValid,
    Expired,
    /// No configured CA with this fingerprint, or it expired.
    UnknownIssuer,
    BadSignature,
    /// The certificate or its key is on the blocklist.
    Blocked,
}

/// The contents of a certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tbs {
    pub name: String,
    pub address: Ipv6Addr,
    pub groups: Vec<String>,
    /// Unix seconds.
    pub not_before: u64,
    pub not_after: u64,
    pub public_key: PublicKey,
}

fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).expect("CBOR encoding into a Vec can't fail");
    out
}

/// A decoded certificate. Decoding does not check it; use `verify`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    /// The encoded certificate, as received or issued.
    bytes: Vec<u8>,
    tbs_bytes: Vec<u8>,
    signature: Vec<u8>,
    tbs: Tbs,
    issuer: Fingerprint,
    id: Fingerprint,
}

impl Certificate {
    /// Issue a certificate signed by `ca`.
    pub fn issue(tbs: Tbs, ca: &SigningKey) -> Certificate {
        let raw = RawTbs {
            version: VERSION,
            name: tbs.name.clone(),
            address: tbs.address.octets().to_vec(),
            groups: tbs.groups.clone(),
            not_before: tbs.not_before,
            not_after: tbs.not_after,
            public_key: RawPublicKey {
                algorithm: tbs.public_key.algorithm(),
                key: tbs.public_key.key().to_vec(),
            },
            issuer: ca.public_key().fingerprint().to_vec(),
        };
        let tbs_bytes = encode(&raw);
        let signature = ca.sign(CERTIFICATE_CONTEXT, &tbs_bytes);
        let bytes = encode(&RawCertificate {
            tbs: tbs_bytes,
            signature,
        });
        Certificate::decode(&bytes).expect("freshly issued certificate")
    }

    /// Decode a certificate without checking it.
    pub fn decode(bytes: &[u8]) -> Result<Certificate, CertError> {
        let raw: RawCertificate = cbor::decode(bytes).ok_or(CertError::Malformed)?;
        // the version is checked first, so that a newer format is reported
        // as such rather than as malformed
        let version: ciborium::Value = cbor::decode(&raw.tbs).ok_or(CertError::Malformed)?;
        let version_matches = version
            .as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("version")))
            .and_then(|(_, v)| v.as_integer())
            .is_some_and(|v| u64::try_from(v) == Ok(VERSION));
        if !version_matches {
            return Err(CertError::UnknownVersion);
        }
        let tbs: RawTbs = cbor::decode(&raw.tbs).ok_or(CertError::Malformed)?;
        let address: [u8; 16] = tbs.address.try_into().map_err(|_| CertError::Malformed)?;
        let issuer: Fingerprint = tbs.issuer.try_into().map_err(|_| CertError::Malformed)?;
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
                address: Ipv6Addr::from(address),
                groups: tbs.groups,
                not_before: tbs.not_before,
                not_after: tbs.not_after,
                public_key,
            },
            issuer,
            id,
        })
    }

    /// Check the certificate against the configured CAs at time `now` (Unix
    /// seconds), and return its contents if it's valid.
    pub fn verify(&self, anchors: &TrustAnchors, now: u64) -> Result<&Tbs, CertError> {
        if now < self.tbs.not_before {
            return Err(CertError::NotYetValid);
        }
        if now > self.tbs.not_after {
            return Err(CertError::Expired);
        }
        if anchors.blocked.blocks(self) {
            return Err(CertError::Blocked);
        }
        let candidates = anchors.find(&self.issuer, now);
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

    /// The contents, unchecked.
    pub fn tbs(&self) -> &Tbs {
        &self.tbs
    }

    /// Until when (Unix seconds) the certificate stays valid with these
    /// CAs: its own expiry or its CA's, whichever comes first. Assumes it
    /// was verified with them.
    pub fn valid_until(&self, anchors: &TrustAnchors) -> u64 {
        let ca = anchors
            .by_fingerprint
            .get(&self.issuer)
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

    pub fn issuer(&self) -> &Fingerprint {
        &self.issuer
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// A CA, configured locally.
#[derive(Clone, Debug)]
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

/// The set of configured CAs, and the blocklist: everything `verify` checks
/// a certificate against.
#[derive(Default)]
pub struct TrustAnchors {
    by_fingerprint: HashMap<Fingerprint, Vec<TrustAnchor>>,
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
            blocked: Blocklist::default(),
        }
    }

    pub fn with_blocklist(self, blocked: Blocklist) -> TrustAnchors {
        TrustAnchors { blocked, ..self }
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

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn tbs(key: &SigningKey) -> Tbs {
        Tbs {
            name: "node-a".into(),
            address: "fd00::1".parse().unwrap(),
            groups: vec!["servers".into(), "ssh".into()],
            not_before: NOW - 100,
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
        assert_eq!(decoded.issuer(), &ca.public_key().fingerprint());
    }

    #[test]
    fn binary_fields_are_byte_strings() {
        use ciborium::Value;
        let ca = SigningKey::generate();
        let node = SigningKey::generate();
        let cert = Certificate::issue(tbs(&node), &ca);
        let outer: Value = ciborium::from_reader(cert.as_bytes()).unwrap();
        let field = |v: &Value, name: &str| {
            v.as_map()
                .unwrap()
                .iter()
                .find(|(k, _)| k.as_text() == Some(name))
                .unwrap()
                .1
                .clone()
        };
        assert!(field(&outer, "tbs").is_bytes());
        assert!(field(&outer, "signature").is_bytes());
        let tbs: Value =
            ciborium::from_reader(field(&outer, "tbs").as_bytes().unwrap().as_slice()).unwrap();
        assert!(field(&tbs, "address").is_bytes());
        assert!(field(&tbs, "issuer").is_bytes());
        assert!(field(&field(&tbs, "public_key"), "key").is_bytes());
        // the encoding adds little beyond the raw binary data; as arrays of
        // integers, each byte >= 24 would take two bytes instead of one
        let raw = 2484 + 1344 + 32 + 16;
        let len = cert.as_bytes().len();
        assert!(len > raw && len < raw + 200, "{len} bytes");
    }

    #[test]
    fn validity_period() {
        let ca = SigningKey::generate();
        let cert = Certificate::issue(tbs(&SigningKey::generate()), &ca);
        let anchors = TrustAnchors::new([anchor(&ca)]);
        assert_eq!(
            cert.verify(&anchors, NOW - 101),
            Err(CertError::NotYetValid)
        );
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
        let mut raw: RawCertificate = ciborium::from_reader(cert.as_bytes()).unwrap();
        let pos = raw.tbs.windows(6).position(|w| w == b"node-a").unwrap();
        raw.tbs[pos + 5] = b'b';
        let forged = Certificate::decode(&encode(&raw)).unwrap();
        assert_eq!(forged.tbs().name, "node-b");
        assert_eq!(forged.verify(&anchors, NOW), Err(CertError::BadSignature));
    }

    #[test]
    fn rejects_unknown_versions_and_fields() {
        let ca = SigningKey::generate();
        let node = SigningKey::generate();
        let raw = |version: u64| RawTbs {
            version,
            name: "x".into(),
            address: vec![0; 16],
            groups: vec![],
            not_before: 0,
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
        // an extra field, e.g. a restriction an old node wouldn't know
        let mut value: ciborium::Value = ciborium::from_reader(encode(&raw(1)).as_slice()).unwrap();
        if let ciborium::Value::Map(m) = &mut value {
            m.push(("routes".into(), ciborium::Value::Array(vec![])));
        }
        assert_eq!(
            Certificate::decode(&wrap(encode(&value))),
            Err(CertError::Malformed)
        );
        // wrong address length
        let mut short = raw(1);
        short.address = vec![0; 4];
        assert_eq!(
            Certificate::decode(&wrap(encode(&short))),
            Err(CertError::Malformed)
        );
        assert_eq!(Certificate::decode(b"garbage"), Err(CertError::Malformed));
        // trailing bytes, after the certificate or inside the signed TBS
        let mut trailing = wrap(encode(&raw(1)));
        trailing.push(0);
        assert_eq!(Certificate::decode(&trailing), Err(CertError::Malformed));
        let mut tbs = encode(&raw(1));
        tbs.push(0);
        assert_eq!(Certificate::decode(&wrap(tbs)), Err(CertError::Malformed));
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
        let mut raw: RawCertificate = ciborium::from_reader(cert.as_bytes()).unwrap();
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
}
