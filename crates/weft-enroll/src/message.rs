//! The enrollment protocol's messages (see docs/enrollment.md): requests,
//! answers, bundles, invites and hand-back codes.
//!
//! Everything is CBOR in the deterministic encoding, with text keys. The
//! signed maps (`Request`, `Bundle`) ignore fields they don't know; the
//! envelopes around them (`SignedRequest`, `SignedBundle`) don't. Answers
//! ignore unknown fields too: nothing in them is trusted.

use std::{
    borrow::Cow,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use aws_lc_rs::rand;

use super::{
    cbor::{Fields, Value},
    cert::{
        Blocklist, CertError, Certificate, MAX_SEGMENT_NAME, MAX_SEGMENTS, Tbs, TrustAnchor,
        TrustAnchors,
    },
    host::HostAddr,
    prefix::{Prefix, to_mapped},
    segments::{self, Segment},
    sign::{Fingerprint, PublicKey, SigningKey},
    zones::{self, Forward},
};

pub const REQUEST_CONTEXT: &[u8] = b"weft enrollment v1 request";
pub const BUNDLE_CONTEXT: &[u8] = b"weft enrollment v1 bundle";
const VERSION: u64 = 1;

/// Largest request a server accepts, and largest answer a client accepts.
pub const MAX_REQUEST: usize = 64 * 1024;
pub const MAX_ANSWER: usize = 1024 * 1024;
/// Largest signed bundle the server issues: an answer around it stays
/// within `MAX_ANSWER`.
pub const MAX_BUNDLE: usize = MAX_ANSWER - 1024;

/// How far a request's time may be off the server's clock, in seconds.
pub const MAX_CLOCK_SKEW: u64 = 5 * 60;

/// Limits on IDs and texts that no one but the server reads.
const MAX_ID: usize = 32;
const MAX_TEXT: usize = 1024;

/// Bundle limits.
pub const MAX_CAS: usize = 16;
pub const MAX_ADDRESSES: usize = 8;
pub const MAX_HOSTS: usize = 64;
/// Routes in a bundle at most.
pub const MAX_ROUTES: usize = 32;
/// Gateways of a route at most, the first one included.
pub const MAX_GATEWAYS: usize = 8;
/// The longest zone name in `dns` (checked further by `zones::validate`).
const MAX_ZONE_LEN: usize = 253;
pub const MAX_ENDPOINTS: usize = 8;
pub const MAX_BLOCKED: usize = 65_536;
const MAX_NOTICES: usize = 16;
/// A machine's firewall rules in a bundle at most (see `Machine`).
pub const MAX_RULES: usize = 128;
/// Groups or prefixes of peers in one of them at most, and prefixes on the
/// device's side (many, where a served network leaves out others).
pub const MAX_RULE_PEERS: usize = 32;
const MAX_RULE_LOCAL: usize = 4096;
const MAX_GROUP_LEN: usize = 256;

/// The letters of hand-back codes: none that are easily confused (B/8,
/// G/6, I/1, O/0, S/5, Z/2).
pub const HANDBACK_ALPHABET: &[u8; 20] = b"ACDEFHJKLMNPQRTUVWXY";
pub const HANDBACK_LEN: usize = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageError {
    Malformed,
    UnknownVersion,
    BadSignature,
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    rand::fill(&mut out).expect("system randomness unavailable");
    out
}

fn bounded_text(value: &Value, max: usize) -> Option<String> {
    value
        .as_text()
        .filter(|t| t.len() <= max)
        .map(str::to_owned)
}

fn bounded_bytes(value: &Value, max: usize) -> Option<Vec<u8>> {
    value
        .as_bytes()
        .filter(|b| b.len() <= max)
        .map(<[u8]>::to_vec)
}

fn fixed<const N: usize>(value: &Value) -> Option<[u8; N]> {
    value.as_bytes()?.try_into().ok()
}

fn optional<'v, 'a, T>(
    f: &Fields<'v, 'a>,
    name: &str,
    read: impl FnOnce(&'v Value<'a>) -> Option<T>,
) -> Option<Option<T>> {
    match f.get(name) {
        None => Some(None),
        Some(v) => read(v).map(Some),
    }
}

fn encode_key(key: &PublicKey) -> Value<'_> {
    Value::map([
        ("algorithm", u64::from(key.algorithm()).into()),
        ("key", key.key().into()),
    ])
}

fn decode_key(value: &Value) -> Option<PublicKey> {
    let f = value.fields().filter(|f| f.only(&["algorithm", "key"]))?;
    PublicKey::new(
        f.get("algorithm")?.as_uint()?,
        f.get("key")?.as_bytes()?.to_vec(),
    )
    .ok()
}

/// The `version` of a signed map, checked before anything else, so that a
/// newer version is reported as such rather than as malformed.
fn check_version(value: &Value) -> Result<(), MessageError> {
    let f = value.fields().ok_or(MessageError::Malformed)?;
    match f.get("version").and_then(Value::as_uint::<u64>) {
        Some(VERSION) => Ok(()),
        Some(_) => Err(MessageError::UnknownVersion),
        None => Err(MessageError::Malformed),
    }
}

// Requests

/// What a request asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Enroll {
        name: String,
        platform: String,
        code: Option<String>,
        /// The device's user agreed that the server manages its firewall
        /// (see `Invite::machine`).
        machine: bool,
    },
    Collect {
        enrollment: Vec<u8>,
        code: Option<String>,
    },
    Config {
        serial: u64,
    },
    Renew {
        new_key: PublicKey,
    },
    Reauth,
}

impl Body {
    pub fn type_name(&self) -> &'static str {
        match self {
            Body::Enroll { .. } => "enroll",
            Body::Collect { .. } => "collect",
            Body::Config { .. } => "config",
            Body::Renew { .. } => "renew",
            Body::Reauth => "reauth",
        }
    }
}

/// A request, signed by `key` (and for Renew, also by `new_key`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub server: String,
    pub time: u64,
    pub nonce: [u8; 16],
    pub key: PublicKey,
    pub body: Body,
    /// The latest challenge from the server's answers, if any: proves the
    /// request was made since (see `server::Challenges`). Optional, so that
    /// older clients still work; only removals need it.
    pub challenge: Option<Vec<u8>>,
}

/// The largest challenge (the server makes them, see `server::Challenges`).
pub const MAX_CHALLENGE: usize = 64;

impl Request {
    /// A new request with a random nonce.
    pub fn new(server: &str, time: u64, key: &PublicKey, body: Body) -> Request {
        Request {
            server: server.to_owned(),
            time,
            nonce: random(),
            key: key.clone(),
            body,
            challenge: None,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut fields = vec![
            ("version", VERSION.into()),
            ("type", self.body.type_name().into()),
            ("server", self.server.as_str().into()),
            ("time", self.time.into()),
            ("nonce", self.nonce.as_slice().into()),
            ("key", encode_key(&self.key)),
        ];
        if let Some(challenge) = &self.challenge {
            fields.push(("challenge", challenge.as_slice().into()));
        }
        match &self.body {
            Body::Enroll {
                name,
                platform,
                code,
                machine,
            } => {
                fields.push(("name", name.as_str().into()));
                fields.push(("platform", platform.as_str().into()));
                if *machine {
                    fields.push(("machine", true.into()));
                }
                if let Some(code) = code {
                    fields.push(("code", code.as_str().into()));
                }
            }
            Body::Collect { enrollment, code } => {
                fields.push(("enrollment", enrollment.as_slice().into()));
                if let Some(code) = code {
                    fields.push(("code", code.as_str().into()));
                }
            }
            Body::Config { serial } => fields.push(("serial", (*serial).into())),
            Body::Renew { new_key } => fields.push(("new_key", encode_key(new_key))),
            Body::Reauth => {}
        }
        Value::map(fields).encode()
    }

    fn decode(bytes: &[u8]) -> Result<Request, MessageError> {
        let value = Value::decode_deterministic(bytes).ok_or(MessageError::Malformed)?;
        check_version(&value)?;
        let read = || {
            let f = value.fields()?;
            let text = |name| bounded_text(f.get(name)?, MAX_TEXT);
            let body = match f.get("type")?.as_text()? {
                "enroll" => Body::Enroll {
                    name: text("name")?,
                    platform: text("platform")?,
                    code: optional(&f, "code", |v| bounded_text(v, MAX_TEXT))?,
                    machine: optional(&f, "machine", Value::as_bool)?.unwrap_or(false),
                },
                "collect" => Body::Collect {
                    enrollment: bounded_bytes(f.get("enrollment")?, MAX_ID)?,
                    code: optional(&f, "code", |v| bounded_text(v, MAX_TEXT))?,
                },
                "config" => Body::Config {
                    serial: f.get("serial")?.as_uint()?,
                },
                "renew" => Body::Renew {
                    new_key: decode_key(f.get("new_key")?)?,
                },
                "reauth" => Body::Reauth,
                _ => return None,
            };
            Some(Request {
                server: text("server")?,
                time: f.get("time")?.as_uint()?,
                nonce: fixed(f.get("nonce")?)?,
                key: decode_key(f.get("key")?)?,
                body,
                challenge: optional(&f, "challenge", |v| bounded_bytes(v, MAX_CHALLENGE))?,
            })
        };
        read().ok_or(MessageError::Malformed)
    }

    /// The SignedRequest: signed by `key`, and for Renew also by `new_key`
    /// (which must then be given, and match).
    pub fn sign(&self, key: &SigningKey, new_key: Option<&SigningKey>) -> Vec<u8> {
        assert_eq!(key.public_key(), &self.key);
        let request = self.encode();
        let mut signatures = vec![key.sign(REQUEST_CONTEXT, &request)];
        match (&self.body, new_key) {
            (Body::Renew { new_key: public }, Some(new_key)) => {
                assert_eq!(new_key.public_key(), public);
                signatures.push(new_key.sign(REQUEST_CONTEXT, &request));
            }
            (Body::Renew { .. }, None) => panic!("a renewal needs the new key"),
            (_, None) => {}
            (_, Some(_)) => panic!("only a renewal is signed by a new key"),
        }
        Value::map([
            ("request", request.into()),
            (
                "signatures",
                Value::Array(signatures.into_iter().map(Value::from).collect()),
            ),
        ])
        .encode()
    }

    /// Decode a SignedRequest and verify its signatures. The server still
    /// has to check `server`, `time` and `nonce`.
    pub fn verify(bytes: &[u8]) -> Result<Request, MessageError> {
        if bytes.len() > MAX_REQUEST {
            return Err(MessageError::Malformed);
        }
        let value = Value::decode_deterministic(bytes).ok_or(MessageError::Malformed)?;
        let read = || {
            let f = value
                .fields()
                .filter(|f| f.only(&["request", "signatures"]))?;
            let signatures = f
                .get("signatures")?
                .as_array()?
                .iter()
                .map(Value::as_bytes)
                .collect::<Option<Vec<_>>>()?;
            Some((f.get("request")?.as_bytes()?, signatures))
        };
        let (bytes, signatures) = read().ok_or(MessageError::Malformed)?;
        let request = Request::decode(bytes)?;
        let keys: Vec<&PublicKey> = match &request.body {
            Body::Renew { new_key } => vec![&request.key, new_key],
            _ => vec![&request.key],
        };
        if signatures.len() != keys.len() {
            return Err(MessageError::Malformed);
        }
        // every signature is checked, even after one failed
        let valid = keys.iter().zip(&signatures).fold(true, |ok, (key, sig)| {
            key.verify(REQUEST_CONTEXT, bytes, sig) & ok
        });
        if valid {
            Ok(request)
        } else {
            Err(MessageError::BadSignature)
        }
    }
}

// Answers

/// The errors of the protocol, by name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    Malformed,
    Time,
    Replayed,
    Unknown,
    Code,
    Expired,
    Denied,
    Busy,
    /// The request needs a fresh challenge: retry with the one in the
    /// answer.
    Challenge,
    /// Also any error this version doesn't know.
    Internal,
}

impl ErrorCode {
    const ALL: [(ErrorCode, &'static str); 10] = [
        (ErrorCode::Malformed, "malformed"),
        (ErrorCode::Time, "time"),
        (ErrorCode::Replayed, "replayed"),
        (ErrorCode::Unknown, "unknown"),
        (ErrorCode::Code, "code"),
        (ErrorCode::Expired, "expired"),
        (ErrorCode::Denied, "denied"),
        (ErrorCode::Busy, "busy"),
        (ErrorCode::Challenge, "challenge"),
        (ErrorCode::Internal, "internal"),
    ];

    pub fn name(self) -> &'static str {
        Self::ALL.iter().find(|(c, _)| *c == self).unwrap().1
    }

    fn from_name(name: &str) -> ErrorCode {
        Self::ALL
            .iter()
            .find(|(_, n)| *n == name)
            .map_or(ErrorCode::Internal, |(c, _)| *c)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// A SignedBundle, not checked yet.
    Ok {
        bundle: Vec<u8>,
    },
    Unchanged,
    Pending {
        enrollment: Vec<u8>,
        url: Option<String>,
    },
    Reauth {
        url: String,
    },
    /// A SignedBundle with `removed` set, not checked yet.
    Removed {
        bundle: Vec<u8>,
    },
    Error {
        error: ErrorCode,
        message: Option<String>,
        time: Option<u64>,
        retry_after: Option<u64>,
    },
}

impl Answer {
    /// An error answer without details.
    pub fn error(error: ErrorCode) -> Answer {
        Answer::Error {
            error,
            message: None,
            time: None,
            retry_after: None,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        self.encode_with(None)
    }

    /// Encoded with a fresh `challenge` for the client's next request (see
    /// `Request::challenge`).
    pub fn encode_with(&self, challenge: Option<&[u8]>) -> Vec<u8> {
        let mut fields = vec![("version", VERSION.into())];
        if let Some(challenge) = challenge {
            fields.push(("challenge", challenge.into()));
        }
        match self {
            Answer::Ok { bundle } => {
                fields.push(("status", "ok".into()));
                fields.push(("bundle", bundle.as_slice().into()));
            }
            Answer::Unchanged => fields.push(("status", "unchanged".into())),
            Answer::Pending { enrollment, url } => {
                fields.push(("status", "pending".into()));
                fields.push(("enrollment", enrollment.as_slice().into()));
                if let Some(url) = url {
                    fields.push(("url", url.as_str().into()));
                }
            }
            Answer::Reauth { url } => {
                fields.push(("status", "reauth".into()));
                fields.push(("url", url.as_str().into()));
            }
            Answer::Removed { bundle } => {
                fields.push(("status", "removed".into()));
                fields.push(("bundle", bundle.as_slice().into()));
            }
            Answer::Error {
                error,
                message,
                time,
                retry_after,
            } => {
                fields.push(("status", "error".into()));
                fields.push(("error", error.name().into()));
                if let Some(message) = message {
                    fields.push(("message", message.as_str().into()));
                }
                if let Some(time) = time {
                    fields.push(("time", (*time).into()));
                }
                if let Some(retry_after) = retry_after {
                    fields.push(("retry_after", (*retry_after).into()));
                }
            }
        }
        Value::map(fields).encode()
    }

    pub fn decode(bytes: &[u8]) -> Result<Answer, MessageError> {
        Answer::decode_with(bytes).map(|(answer, _)| answer)
    }

    /// Decoded, with the challenge it carries (see `encode_with`).
    pub fn decode_with(bytes: &[u8]) -> Result<(Answer, Option<Vec<u8>>), MessageError> {
        if bytes.len() > MAX_ANSWER {
            return Err(MessageError::Malformed);
        }
        let value = Value::decode_deterministic(bytes).ok_or(MessageError::Malformed)?;
        check_version(&value)?;
        let read = || {
            let f = value.fields()?;
            let bytes = |name| Some(f.get(name)?.as_bytes()?.to_vec());
            Some(match f.get("status")?.as_text()? {
                "ok" => Answer::Ok {
                    bundle: bytes("bundle")?,
                },
                "unchanged" => Answer::Unchanged,
                "pending" => Answer::Pending {
                    enrollment: bounded_bytes(f.get("enrollment")?, MAX_ID)?,
                    url: optional(&f, "url", |v| bounded_text(v, MAX_TEXT))?,
                },
                "reauth" => Answer::Reauth {
                    url: bounded_text(f.get("url")?, MAX_TEXT)?,
                },
                "removed" => Answer::Removed {
                    bundle: bytes("bundle")?,
                },
                "error" => Answer::Error {
                    error: ErrorCode::from_name(f.get("error")?.as_text()?),
                    message: optional(&f, "message", |v| bounded_text(v, MAX_TEXT))?,
                    time: optional(&f, "time", Value::as_uint)?,
                    retry_after: optional(&f, "retry_after", Value::as_uint)?,
                },
                _ => return None,
            })
            .zip(optional(&f, "challenge", |v| {
                bounded_bytes(v, MAX_CHALLENGE)
            }))
        };
        read().ok_or(MessageError::Malformed)
    }
}

// Bundles

/// A blocklist entry of a bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockedEntry {
    pub what: Blocked,
    pub not_after: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blocked {
    /// A certificate's ID.
    Certificate(Fingerprint),
    /// A key's fingerprint.
    Key(Fingerprint),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub id: u64,
    pub time: u64,
    pub text: String,
}

/// What a bundle says about the network, unless the device was removed.
#[derive(Clone, Debug)]
pub struct Network {
    pub certificate: Certificate,
    pub cas: Vec<TrustAnchor>,
    pub blocked: Vec<BlockedEntry>,
    pub lighthouses: Vec<Ipv6Addr>,
    pub relays: Vec<Ipv6Addr>,
    /// Overlay address and endpoints, each valid as in `[hosts]`. A
    /// WebSocket URL among them (at most one) travels in the host's
    /// `websocket` field, not in `endpoints`, which nodes up to 0.2.0 check
    /// for UDP addresses only.
    pub hosts: Vec<(Ipv6Addr, Vec<String>)>,
    /// Split DNS: zones with servers of their own, in the form and limits
    /// of `[[dns.forward]]` (see `zones::validate`); empty if none. What a
    /// device uses of them is its own decision (see `node::config`).
    pub dns_forward: Vec<Forward>,
    /// Networks that don't run Weft, behind gateways in the overlay: what
    /// a device routes of them is its own decision (it asks its user, see
    /// "Routes" in docs/enrollment.md). Empty if none.
    pub routes: Vec<Route>,
    /// The device's segments, and the multicast and broadcast destinations
    /// each one carries (see `segments::validate`): which of those a
    /// device uses is its own decision, too (see "Segments" in
    /// docs/enrollment.md). Empty if none.
    pub segments: Vec<Segment>,
    /// What the server configures on a machine; None for other devices.
    /// A device only takes it if it enrolled as a machine (see "Machines"
    /// in docs/enrollment.md).
    pub machine: Option<Machine>,
    pub renew_after: u64,
    pub poll_interval: u64,
}

/// What the server configures on a machine: a device whose user agreed to
/// that when it enrolled.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Machine {
    /// Firewall rules, besides the device's own.
    pub inbound: Vec<Rule>,
    /// Rules this version doesn't understand (a later one's, say): not in
    /// `inbound`. Rules only ever allow, so leaving one out is safe.
    pub left_out: usize,
}

/// A firewall rule, as a node's `[[inbound]]`: what peers may send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub proto: Proto,
    /// First and last port (TCP and UDP only); None: all.
    pub ports: Option<(u16, u16)>,
    /// Peers in one of these groups, or with an address in one of `cidrs`
    /// (not both); all peers if both are empty.
    pub groups: Vec<String>,
    pub cidrs: Vec<Prefix>,
    /// The networks behind the device it serves with this rule; empty: the
    /// rule is for the device's own addresses.
    pub local_cidrs: Vec<Prefix>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Any,
    Icmp,
    Tcp,
    Udp,
}

impl Proto {
    pub fn name(self) -> &'static str {
        match self {
            Proto::Any => "any",
            Proto::Icmp => "icmp",
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }

    pub fn from_name(name: &str) -> Option<Proto> {
        [Proto::Any, Proto::Icmp, Proto::Tcp, Proto::Udp]
            .into_iter()
            .find(|p| p.name() == name)
    }
}

impl Rule {
    /// What's wrong with it, if anything.
    pub fn check(&self) -> Result<(), String> {
        if let Some((first, last)) = self.ports {
            if !matches!(self.proto, Proto::Tcp | Proto::Udp) {
                return Err("ports are only for tcp and udp".into());
            }
            if first > last {
                return Err(format!("the ports {first}-{last} end before they start"));
            }
        }
        if !self.groups.is_empty() && !self.cidrs.is_empty() {
            return Err("a rule is for groups or for addresses: make two rules for both".into());
        }
        if self.groups.len() > MAX_RULE_PEERS || self.cidrs.len() > MAX_RULE_PEERS {
            return Err(format!(
                "at most {MAX_RULE_PEERS} groups or addresses in a rule"
            ));
        }
        if self
            .groups
            .iter()
            .any(|g| g.is_empty() || g.len() > MAX_GROUP_LEN || g.chars().any(char::is_control))
        {
            return Err("a group's name is empty, too long, or has control characters".into());
        }
        if self.local_cidrs.len() > MAX_RULE_LOCAL {
            return Err(format!(
                "at most {MAX_RULE_LOCAL} served networks in a rule"
            ));
        }
        Ok(())
    }

    fn encode(&self) -> Value<'_> {
        let prefixes = |list: &[Prefix]| {
            Value::Array(list.iter().map(|p| p.to_wire().to_vec().into()).collect())
        };
        let mut fields = vec![("proto", self.proto.name().into())];
        if let Some((first, last)) = self.ports {
            let ports = [first, last].map(|p| Value::from(u64::from(p)));
            fields.push(("ports", Value::Array(ports.to_vec())));
        }
        if !self.groups.is_empty() {
            let groups = self.groups.iter().map(|g| Value::from(g.as_str()));
            fields.push(("groups", Value::Array(groups.collect())));
        }
        if !self.cidrs.is_empty() {
            fields.push(("cidrs", prefixes(&self.cidrs)));
        }
        if !self.local_cidrs.is_empty() {
            fields.push(("local_cidrs", prefixes(&self.local_cidrs)));
        }
        Value::map(fields)
    }

    /// None if this version doesn't understand it: also with a field it
    /// doesn't know, which may restrict the rule, and with an empty list,
    /// which mustn't mean "everyone".
    fn decode(value: &Value) -> Option<Rule> {
        let f = value
            .fields()
            .filter(|f| f.only(&["proto", "ports", "groups", "cidrs", "local_cidrs"]))?;
        let prefixes = |name, max| {
            let list = list(&f, name, max, |v| Prefix::from_wire(v.as_bytes()?))?;
            (f.get(name).is_none() || !list.is_empty()).then_some(list)
        };
        let groups = list(&f, "groups", MAX_RULE_PEERS, |v| {
            bounded_text(v, MAX_GROUP_LEN)
        })?;
        (f.get("groups").is_none() || !groups.is_empty()).then_some(())?;
        let rule = Rule {
            proto: Proto::from_name(f.get("proto")?.as_text()?)?,
            ports: optional(&f, "ports", |v| match v.as_array()? {
                [first, last] => Some((first.as_uint()?, last.as_uint()?)),
                _ => None,
            })?,
            groups,
            cidrs: prefixes("cidrs", MAX_RULE_PEERS)?,
            local_cidrs: prefixes("local_cidrs", MAX_RULE_LOCAL)?,
        };
        rule.check().ok()?;
        Some(rule)
    }
}

/// E.g. `tcp 22 from admins`, for logs and `weft print`.
impl std::fmt::Display for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let join = |list: &[Prefix]| {
            let texts: Vec<String> = list.iter().map(Prefix::to_string).collect();
            texts.join(", ")
        };
        write!(f, "{}", self.proto.name())?;
        match self.ports {
            None => {}
            Some((first, last)) if first == last => write!(f, " {first}")?,
            Some((first, last)) => write!(f, " {first}-{last}")?,
        }
        match (self.groups.is_empty(), self.cidrs.is_empty()) {
            (false, _) => write!(f, " from {}", self.groups.join(", "))?,
            (true, false) => write!(f, " from {}", join(&self.cidrs))?,
            (true, true) => write!(f, " from everyone")?,
        }
        match self.local_cidrs.is_empty() {
            true => Ok(()),
            false => write!(f, " to {}", join(&self.local_cidrs)),
        }
    }
}

/// Rules as a database keeps them (see `storage::Device::rules`).
pub fn encode_rules(rules: &[Rule]) -> Vec<u8> {
    Value::Array(rules.iter().map(Rule::encode).collect()).encode()
}

/// None if a rule is malformed.
pub fn decode_rules(bytes: &[u8]) -> Option<Vec<Rule>> {
    let value = Value::decode(bytes)?;
    value.as_array()?.iter().map(Rule::decode).collect()
}

/// A network behind a gateway (a node that serves it), as a node's
/// `[[routes]]` entry.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Route {
    /// No host bits set.
    pub prefix: Prefix,
    /// The gateway's overlay address (its certificate's first).
    pub via: Ipv6Addr,
    /// The gateways to use while that one doesn't work, in this order.
    pub backups: Vec<Ipv6Addr>,
}

impl Route {
    /// All its gateways, the preferred ones first.
    pub fn gateways(&self) -> impl Iterator<Item = Ipv6Addr> {
        std::iter::once(self.via).chain(self.backups.iter().copied())
    }

    /// The gateways, as text.
    pub fn through(&self) -> String {
        let list: Vec<String> = self
            .gateways()
            .map(|g| g.to_canonical().to_string())
            .collect();
        list.join(", then ")
    }

    /// Whether there are too many gateways, or one twice.
    fn has_bad_gateways(&self) -> bool {
        let gateways: Vec<Ipv6Addr> = self.gateways().collect();
        gateways.len() > MAX_GATEWAYS
            || (1..gateways.len()).any(|i| gateways[..i].contains(&gateways[i]))
    }
}

impl Network {
    pub fn blocklist(&self) -> Blocklist {
        let mut blocklist = Blocklist::default();
        for entry in &self.blocked {
            match entry.what {
                Blocked::Certificate(id) => blocklist.certificates.insert(id),
                Blocked::Key(fingerprint) => blocklist.keys.insert(fingerprint),
            };
        }
        blocklist
    }
}

/// A bundle's contents.
#[derive(Clone, Debug)]
pub struct Bundle {
    pub server: String,
    pub device: Vec<u8>,
    pub serial: u64,
    pub issued_at: u64,
    pub expires: u64,
    /// None if the device was removed.
    pub network: Option<Network>,
    pub notices: Vec<Notice>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleError {
    Malformed,
    UnknownVersion,
    /// Not signed by one of the CAs it has to be signed by.
    UnknownIssuer,
    BadSignature,
    WrongServer,
    WrongDevice,
    /// Not newer than the current bundle.
    OldSerial,
    /// The certificate isn't signed by the bundle's CAs, or is blocked.
    Certificate(CertError),
    /// The certificate is for another key than the device expects.
    WrongKey,
    /// The certificate's networks aren't the current certificate's.
    OtherNetworks,
    /// At enrollment: a network that isn't private (see `Networks`).
    PublicNetwork,
    /// When issuing: larger than `MAX_BUNDLE`, or beyond the lists'
    /// limits (too many blocked keys, say).
    TooLarge,
}

impl From<MessageError> for BundleError {
    fn from(e: MessageError) -> BundleError {
        match e {
            MessageError::Malformed => BundleError::Malformed,
            MessageError::UnknownVersion => BundleError::UnknownVersion,
            MessageError::BadSignature => BundleError::BadSignature,
        }
    }
}

/// What a device expects of a bundle (see "Bundles" in
/// docs/enrollment.md).
pub struct Expect<'a> {
    /// The CAs that may have signed it: the current bundle's, or at
    /// enrollment the one the invite names (or, without, the bundle's own).
    pub cas: Signers<'a>,
    pub server: &'a str,
    /// The device's ID; None at enrollment.
    pub device: Option<&'a [u8]>,
    /// The current bundle's serial; None at enrollment.
    pub serial: Option<u64>,
    /// The keys the certificate may be for: the current one, and during a
    /// renewal the new one.
    pub keys: &'a [&'a PublicKey],
    /// The current time, for the signer's expiry.
    pub now: u64,
    pub networks: Networks<'a>,
}

/// What the networks of the certificate's addresses may be. They become
/// the device's routes into the tunnel, and routes are the device's own
/// decision, not the server's (see "Networks" in docs/enrollment.md): the
/// first certificate's networks must be private, and later ones the same.
#[derive(Clone, Copy, Debug)]
pub enum Networks<'a> {
    /// Exactly these, the current certificate's (`networks`).
    Same(&'a [Prefix]),
    /// At enrollment: only private networks (`is_private`).
    Private,
    /// Any: at an enrollment where the user allowed public networks, or
    /// for a stored bundle, checked when it was stored.
    Any,
}

/// A certificate's networks: its addresses' networks, sorted, each once.
pub fn networks(tbs: &Tbs) -> Vec<Prefix> {
    let mut networks: Vec<Prefix> = tbs.addresses.iter().map(|a| a.network()).collect();
    networks.sort_by_key(|n| (n.addr(), n.len()));
    networks.dedup();
    networks
}

/// Whether a network is private: within unique local IPv6 addresses
/// (fc00::/7), or the private (RFC 1918) or shared (RFC 6598) IPv4 ones.
pub fn is_private(network: Prefix) -> bool {
    let v4 = |a: [u8; 4], len| Prefix::new(IpAddr::V4(Ipv4Addr::from(a)), len).unwrap();
    let private = [
        Prefix::new(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7).unwrap(),
        v4([10, 0, 0, 0], 8),
        v4([172, 16, 0, 0], 12),
        v4([192, 168, 0, 0], 16),
        v4([100, 64, 0, 0], 10),
    ];
    private.iter().any(|p| p.covers(network))
}

pub enum Signers<'a> {
    These(&'a [TrustAnchor]),
    /// At enrollment with a CA fingerprint in the invite: that CA, which
    /// the bundle must contain.
    Fingerprint(Fingerprint),
    /// At enrollment without one: any of the bundle's own CAs.
    Own,
}

/// A bundle with the CA's signature, as received or issued.
#[derive(Clone, Debug)]
pub struct SignedBundle {
    bytes: Vec<u8>,
    body: Vec<u8>,
    signature: Vec<u8>,
    issuer: Fingerprint,
    bundle: Bundle,
}

impl SignedBundle {
    /// Sign a bundle with `ca`, unless it's beyond the limits devices
    /// accept (`TooLarge`).
    pub fn issue(bundle: Bundle, ca: &SigningKey) -> Result<SignedBundle, BundleError> {
        let issuer = ca.public_key().fingerprint();
        let body = encode_bundle(&bundle, &issuer);
        let signature = ca.sign(BUNDLE_CONTEXT, &body);
        let bytes = Value::map([
            ("bundle", body.as_slice().into()),
            ("signature", signature.as_slice().into()),
        ])
        .encode();
        if bytes.len() > MAX_BUNDLE {
            return Err(BundleError::TooLarge);
        }
        SignedBundle::decode(&bytes).map_err(|_| BundleError::TooLarge)
    }

    /// Decode a SignedBundle without checking it.
    pub fn decode(bytes: &[u8]) -> Result<SignedBundle, BundleError> {
        let value = Value::decode_deterministic(bytes).ok_or(BundleError::Malformed)?;
        let read = || {
            let f = value
                .fields()
                .filter(|f| f.only(&["bundle", "signature"]))?;
            Some((
                f.get("bundle")?.as_bytes()?.to_vec(),
                f.get("signature")?.as_bytes()?.to_vec(),
            ))
        };
        let (body, signature) = read().ok_or(BundleError::Malformed)?;
        let (bundle, issuer) = decode_bundle(&body)?;
        Ok(SignedBundle {
            bytes: bytes.to_vec(),
            body,
            signature,
            issuer,
            bundle,
        })
    }

    pub fn bundle(&self) -> &Bundle {
        &self.bundle
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn issuer(&self) -> &Fingerprint {
        &self.issuer
    }

    /// Check the bundle the way a device does before accepting it.
    pub fn check(&self, expect: &Expect) -> Result<(), BundleError> {
        let bundle = &self.bundle;
        let own: Vec<TrustAnchor>;
        let signers: &[TrustAnchor] = match &expect.cas {
            Signers::These(cas) => cas,
            Signers::Fingerprint(fingerprint) => {
                own = bundle
                    .network
                    .iter()
                    .flat_map(|n| &n.cas)
                    .filter(|ca| ca.public_key.fingerprint() == *fingerprint)
                    .cloned()
                    .collect();
                &own
            }
            Signers::Own => bundle.network.as_ref().map_or(&[], |n| &n.cas),
        };
        let candidates: Vec<&TrustAnchor> = signers
            .iter()
            .filter(|ca| ca.public_key.fingerprint() == self.issuer)
            .filter(|ca| ca.not_after.is_none_or(|t| expect.now <= t))
            .collect();
        if candidates.is_empty() {
            return Err(BundleError::UnknownIssuer);
        }
        if !candidates.iter().any(|ca| {
            ca.public_key
                .verify(BUNDLE_CONTEXT, &self.body, &self.signature)
        }) {
            return Err(BundleError::BadSignature);
        }
        if bundle.server != expect.server {
            return Err(BundleError::WrongServer);
        }
        if expect.device.is_some_and(|d| d != bundle.device) {
            return Err(BundleError::WrongDevice);
        }
        if expect.serial.is_some_and(|s| bundle.serial <= s) {
            return Err(BundleError::OldSerial);
        }
        if let Some(network) = &bundle.network {
            // signed by the bundle's own CAs, and not blocked by its
            // blocklist. Neither the certificate's expiry nor the CAs'
            // matters: a device whose user has to sign in again still gets
            // bundles while its certificate runs out. Time 0 is before
            // every expiry.
            let anchors =
                TrustAnchors::new(network.cas.iter().cloned()).with_blocklist(network.blocklist());
            network
                .certificate
                .verify(&anchors, 0)
                .map_err(BundleError::Certificate)?;
            let tbs = network.certificate.tbs();
            if !expect.keys.contains(&&tbs.public_key) {
                return Err(BundleError::WrongKey);
            }
            match expect.networks {
                Networks::Same(current) if networks(tbs) != current => {
                    return Err(BundleError::OtherNetworks);
                }
                Networks::Private if !networks(tbs).into_iter().all(is_private) => {
                    return Err(BundleError::PublicNetwork);
                }
                _ => {}
            }
        }
        Ok(())
    }
}

fn encode_bundle(bundle: &Bundle, issuer: &Fingerprint) -> Vec<u8> {
    let addresses = |list: &[Ipv6Addr]| {
        Value::Array(
            list.iter()
                .map(|a| Value::from(a.octets().to_vec()))
                .collect(),
        )
    };
    let mut fields = vec![
        ("version", VERSION.into()),
        ("server", bundle.server.as_str().into()),
        ("device", bundle.device.as_slice().into()),
        ("serial", bundle.serial.into()),
        ("issuer", issuer.as_slice().into()),
        ("issued_at", bundle.issued_at.into()),
        ("expires", bundle.expires.into()),
    ];
    match &bundle.network {
        None => fields.push(("removed", true.into())),
        Some(n) => {
            fields.push(("certificate", n.certificate.as_bytes().into()));
            let cas = n.cas.iter().map(|ca| {
                let mut map = vec![
                    ("algorithm", u64::from(ca.public_key.algorithm()).into()),
                    ("key", ca.public_key.key().into()),
                ];
                if let Some(name) = &ca.name {
                    map.push(("name", name.as_str().into()));
                }
                if let Some(not_after) = ca.not_after {
                    map.push(("not_after", not_after.into()));
                }
                Value::map(map)
            });
            fields.push(("cas", Value::Array(cas.collect())));
            if !n.blocked.is_empty() {
                let blocked = n.blocked.iter().map(|entry| {
                    let mut map = vec![match &entry.what {
                        Blocked::Certificate(id) => ("certificate", id.as_slice().into()),
                        Blocked::Key(fingerprint) => ("key", fingerprint.as_slice().into()),
                    }];
                    if let Some(not_after) = entry.not_after {
                        map.push(("not_after", not_after.into()));
                    }
                    Value::map(map)
                });
                fields.push(("blocked", Value::Array(blocked.collect())));
            }
            if !n.lighthouses.is_empty() {
                fields.push(("lighthouses", addresses(&n.lighthouses)));
            }
            if !n.relays.is_empty() {
                fields.push(("relays", addresses(&n.relays)));
            }
            if !n.hosts.is_empty() {
                let hosts = n.hosts.iter().map(|(address, endpoints)| {
                    let is_url =
                        |e: &&String| matches!(HostAddr::parse(e), Ok(HostAddr::WebSocket(_)));
                    let udp = endpoints.iter().filter(|e| !is_url(e));
                    let mut fields = vec![
                        ("address", address.octets().to_vec().into()),
                        (
                            "endpoints",
                            Value::Array(udp.map(|e| Value::from(e.as_str())).collect()),
                        ),
                    ];
                    if let Some(url) = endpoints.iter().find(is_url) {
                        fields.push(("websocket", Value::from(url.as_str())));
                    }
                    Value::map(fields)
                });
                fields.push(("hosts", Value::Array(hosts.collect())));
            }
            if !n.dns_forward.is_empty() {
                let forward = n.dns_forward.iter().map(|f| {
                    let zones = f.zones.iter().map(|z| Value::from(z.as_str()));
                    let servers = f.servers.iter().map(|s| {
                        let mapped = match s {
                            IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                            IpAddr::V6(v6) => *v6,
                        };
                        Value::from(mapped.octets().to_vec())
                    });
                    let mut fields = vec![
                        ("zones", Value::Array(zones.collect())),
                        ("servers", Value::Array(servers.collect())),
                    ];
                    // true by default
                    if !f.fallback {
                        fields.push(("fallback", Value::Bool(false)));
                    }
                    Value::map(fields)
                });
                fields.push((
                    "dns",
                    Value::map([("forward", Value::Array(forward.collect()))]),
                ));
            }
            if !n.routes.is_empty() {
                let routes = n.routes.iter().map(|r| {
                    let mut fields = vec![
                        ("prefix", r.prefix.to_wire().to_vec().into()),
                        ("via", r.via.octets().to_vec().into()),
                    ];
                    // apart from `via`: devices from before there were
                    // several use that one, and ignore these
                    if !r.backups.is_empty() {
                        let backups = r.backups.iter().map(|b| b.octets().to_vec().into());
                        fields.push(("backups", Value::Array(backups.collect())));
                    }
                    Value::map(fields)
                });
                fields.push(("routes", Value::Array(routes.collect())));
            }
            if !n.segments.is_empty() {
                let segments = n.segments.iter().map(|s| {
                    let forward = s.forward.iter().map(|f| {
                        let address = to_mapped(f.addr).octets().to_vec();
                        let mut fields = vec![("address", address.into())];
                        if let Some(port) = f.port {
                            fields.push(("port", u64::from(port).into()));
                        }
                        Value::map(fields)
                    });
                    Value::map([
                        ("name", s.name.as_str().into()),
                        ("forward", Value::Array(forward.collect())),
                    ])
                });
                fields.push(("segments", Value::Array(segments.collect())));
            }
            if let Some(machine) = &n.machine {
                let mut map = Vec::new();
                if !machine.inbound.is_empty() {
                    let rules = machine.inbound.iter().map(Rule::encode);
                    map.push(("inbound", Value::Array(rules.collect())));
                }
                fields.push(("machine", Value::map(map)));
            }
            fields.push(("renew_after", n.renew_after.into()));
            fields.push(("poll_interval", n.poll_interval.into()));
        }
    }
    if !bundle.notices.is_empty() {
        let notices = bundle.notices.iter().map(|notice| {
            Value::map([
                ("id", notice.id.into()),
                ("time", notice.time.into()),
                ("text", notice.text.as_str().into()),
            ])
        });
        fields.push(("notices", Value::Array(notices.collect())));
    }
    Value::map(fields).encode()
}

/// A list of at most `max` items, each read by `item`. Absent: empty.
fn list<'v, 'a, T>(
    f: &Fields<'v, 'a>,
    name: &str,
    max: usize,
    item: impl FnMut(&'v Value<'a>) -> Option<T>,
) -> Option<Vec<T>> {
    match f.get(name) {
        None => Some(Vec::new()),
        Some(v) => {
            let items = v.as_array().filter(|items| items.len() <= max)?;
            items.iter().map(item).collect()
        }
    }
}

fn address(value: &Value) -> Option<Ipv6Addr> {
    fixed::<16>(value).map(Ipv6Addr::from)
}

fn decode_bundle(bytes: &[u8]) -> Result<(Bundle, Fingerprint), BundleError> {
    let value = Value::decode_deterministic(bytes).ok_or(BundleError::Malformed)?;
    check_version(&value)?;
    let read = || {
        let f = value.fields()?;
        let removed = optional(&f, "removed", |v| v.as_bool().filter(|&b| b))?.is_some();
        let network = if removed {
            let present = ["certificate", "cas", "renew_after", "poll_interval"];
            if present.iter().any(|name| f.get(name).is_some()) {
                return None;
            }
            None
        } else {
            Some(decode_network(&f)?)
        };
        let notices = list(&f, "notices", MAX_NOTICES, |v| {
            let n = v.fields()?;
            Some(Notice {
                id: n.get("id")?.as_uint()?,
                time: n.get("time")?.as_uint()?,
                text: bounded_text(n.get("text")?, MAX_TEXT)?,
            })
        })?;
        let bundle = Bundle {
            server: bounded_text(f.get("server")?, MAX_TEXT)?,
            device: bounded_bytes(f.get("device")?, MAX_ID)?,
            serial: f.get("serial")?.as_uint()?,
            issued_at: f.get("issued_at")?.as_uint()?,
            expires: f.get("expires")?.as_uint()?,
            network,
            notices,
        };
        Some((bundle, fixed(f.get("issuer")?)?))
    };
    read().ok_or(BundleError::Malformed)
}

fn decode_network(f: &Fields) -> Option<Network> {
    let certificate = Certificate::decode(f.get("certificate")?.as_bytes()?).ok()?;
    let cas = list(f, "cas", MAX_CAS, |v| {
        let ca = v.fields()?;
        Some(TrustAnchor {
            public_key: PublicKey::new(
                ca.get("algorithm")?.as_uint()?,
                ca.get("key")?.as_bytes()?.to_vec(),
            )
            .ok()?,
            name: optional(&ca, "name", |v| bounded_text(v, MAX_TEXT))?,
            not_after: optional(&ca, "not_after", Value::as_uint)?,
        })
    })?;
    if cas.is_empty() || f.get("cas").is_none() {
        return None;
    }
    let blocked = list(f, "blocked", MAX_BLOCKED, |v| {
        let b = v.fields()?;
        let what = match (b.get("certificate"), b.get("key")) {
            (Some(id), None) => Blocked::Certificate(fixed(id)?),
            (None, Some(key)) => Blocked::Key(fixed(key)?),
            _ => return None,
        };
        Some(BlockedEntry {
            what,
            not_after: optional(&b, "not_after", Value::as_uint)?,
        })
    })?;
    let hosts = list(f, "hosts", MAX_HOSTS, |v| {
        let h = v.fields()?;
        let mut endpoints = list(&h, "endpoints", MAX_ENDPOINTS, |e| {
            let text = e.as_text()?;
            HostAddr::parse_udp(text).ok()?;
            Some(text.to_owned())
        })?;
        if let Some(url) = optional(&h, "websocket", Value::as_text)? {
            let Ok(HostAddr::WebSocket(_)) = HostAddr::parse(url) else {
                return None;
            };
            endpoints.push(url.to_owned());
        }
        Some((address(h.get("address")?)?, endpoints))
    })?;
    let dns_forward = optional(f, "dns", |v| {
        let d = v.fields()?;
        let forward = list(&d, "forward", zones::MAX_FORWARDS, |v| {
            let f = v.fields()?;
            Some(Forward {
                zones: list(&f, "zones", zones::MAX_ZONES, |z| {
                    bounded_text(z, MAX_ZONE_LEN)
                })?,
                servers: list(&f, "servers", zones::MAX_SERVERS, |a| {
                    Some(IpAddr::V6(address(a)?).to_canonical())
                })?,
                fallback: optional(&f, "fallback", Value::as_bool)?.unwrap_or(true),
            })
        })?;
        let resolvers = [IpAddr::V6(zones::IPV6), IpAddr::V4(zones::IPV4)];
        zones::validate(&forward, &resolvers).ok()?;
        Some(forward)
    })?
    .unwrap_or_default();
    let routes = list(f, "routes", MAX_ROUTES, |v| {
        let r = v.fields()?;
        let prefix = Prefix::from_wire(r.get("prefix")?.as_bytes()?)?;
        // a network, not a host in it
        (prefix.network() == prefix).then_some(())?;
        let route = Route {
            prefix,
            via: address(r.get("via")?)?,
            backups: list(&r, "backups", MAX_GATEWAYS - 1, address)?,
        };
        (!route.has_bad_gateways()).then_some(route)
    })?;
    let segments = list(f, "segments", MAX_SEGMENTS, |v| {
        let s = v.fields()?;
        Some(Segment {
            name: bounded_text(s.get("name")?, MAX_SEGMENT_NAME)?,
            forward: list(&s, "forward", segments::MAX_FORWARD, |v| {
                let d = v.fields()?;
                Some(segments::Forward {
                    addr: IpAddr::V6(address(d.get("address")?)?).to_canonical(),
                    port: optional(&d, "port", Value::as_uint)?,
                })
            })?,
        })
    })?;
    segments::validate_bundle(&segments).ok()?;
    let machine = optional(f, "machine", |v| {
        let m = v.fields()?;
        let rules = list(&m, "inbound", MAX_RULES, |v| Some(Rule::decode(v)))?;
        let left_out = rules.iter().filter(|r| r.is_none()).count();
        Some(Machine {
            inbound: rules.into_iter().flatten().collect(),
            left_out,
        })
    })?;
    Some(Network {
        certificate,
        cas,
        blocked,
        lighthouses: list(f, "lighthouses", MAX_ADDRESSES, address)?,
        relays: list(f, "relays", MAX_ADDRESSES, address)?,
        hosts,
        dns_forward,
        routes,
        segments,
        machine,
        renew_after: f.get("renew_after")?.as_uint()?,
        poll_interval: f.get("poll_interval")?.as_uint()?,
    })
}

// Invites and URLs

/// A URL's scheme, host and port, and the path after them.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Url<'a> {
    https: bool,
    /// Lowercase; an IPv6 address in brackets.
    host: String,
    port: u16,
    path: &'a str,
}

fn parse_url(url: &str) -> Option<Url<'_>> {
    let (https, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else {
        (false, url.strip_prefix("http://")?)
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    // no user names, which only serve to mislead
    if authority.contains('@') || authority.is_empty() {
        return None;
    }
    let (host, port) = match authority.rfind(':') {
        Some(i) if !authority[i..].contains(']') => {
            (&authority[..i], authority[i + 1..].parse().ok()?)
        }
        _ => (authority, if https { 443 } else { 80 }),
    };
    let valid = if let Some(ip) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        ip.parse::<Ipv6Addr>().is_ok()
    } else {
        !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    };
    // no spaces or control characters in the rest either: URLs end up in
    // headers (a redirect's Location), in browsers and on terminals, where
    // a CR, LF or escape would start something of the sender's choosing
    let clean = path.bytes().all(|b| b > 0x20 && b != 0x7f);
    (valid && clean && port != 0).then(|| Url {
        https,
        host: host.to_ascii_lowercase(),
        port,
        path,
    })
}

fn is_loopback(host: &str) -> bool {
    host == "localhost"
        || host == "[::1]"
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Whether `server` is a valid server URL: `https`, or `http` to a
/// loopback address (for testing), with no query or fragment.
pub fn valid_server(server: &str) -> bool {
    parse_url(server)
        .is_some_and(|url| (url.https || is_loopback(&url.host)) && !url.path.contains(['?', '#']))
}

/// Whether `url` is https, or http to a loopback address (for tests), with
/// any path and query: for the URLs of an OIDC provider.
pub fn valid_https(url: &str) -> bool {
    parse_url(url).is_some_and(|url| url.https || is_loopback(&url.host))
}

/// The host (an IPv6 address in brackets) and port of `server`.
pub fn server_host_port(server: &str) -> Option<(String, u16)> {
    parse_url(server).map(|url| (url.host, url.port))
}

/// The URL of a request of type `name` to `server`.
pub fn request_url(server: &str, name: &str) -> String {
    format!("{}/v1/{name}", server.trim_end_matches('/'))
}

/// Whether `url` (from an answer) has the same scheme, host and port as
/// `server`: an interceptor must not be able to send the user elsewhere.
pub fn same_origin(server: &str, url: &str) -> bool {
    match (parse_url(server), parse_url(url)) {
        (Some(a), Some(b)) => a.https == b.https && a.host == b.host && a.port == b.port,
        _ => false,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    pub server: String,
    pub ca: Option<Fingerprint>,
    pub code: Option<String>,
    /// The device enrolls as a machine: the server manages its firewall
    /// and the networks it serves, which its user has to agree to. The
    /// server refuses the code if the device doesn't say so.
    pub machine: bool,
}

impl Invite {
    /// Parse `weft://enroll?server=…&ca=sha256:…&code=…`, or the same
    /// fields in a link to a server's join page, `https://…/join#server=…`
    /// (what QR codes hold: cameras open https links). A join page's link
    /// must be at the server it names: one on a trusted site mustn't lead
    /// elsewhere.
    pub fn parse(text: &str) -> Result<Invite, String> {
        let text = text.trim();
        /// The page (up to `#`) and the fields.
        fn join(text: &str) -> Option<(&str, &str)> {
            let rest = text
                .strip_prefix("https://")
                .or_else(|| text.strip_prefix("http://"))?;
            let (page, query) = rest.split_once('#')?;
            page.ends_with("/join")
                .then_some((&text[..text.len() - rest.len() + page.len()], query))
        }
        /// `scheme://host[:port]`
        fn origin(url: &str) -> &str {
            let after = url.find("://").map_or(0, |i| i + 3);
            url[after..].find('/').map_or(url, |i| &url[..after + i])
        }
        let (page, query) = match text.strip_prefix("weft://enroll?") {
            Some(query) => (None, query),
            None => {
                let (page, query) = join(text).ok_or(
                    "an invite starts with weft://enroll? (or is a link to a join page, \
                     https://…/join#…)",
                )?;
                (Some(page), query)
            }
        };
        let mut invite = Invite {
            server: String::new(),
            ca: None,
            code: None,
            machine: false,
        };
        let mut seen = Vec::new();
        for pair in query.split('&') {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value = percent_decode(value).ok_or(format!("invalid encoding of {name}"))?;
            if seen.contains(&name) {
                return Err(format!("{name} appears twice"));
            }
            seen.push(name);
            match name {
                "server" => invite.server = value,
                "ca" => {
                    let hex = value
                        .strip_prefix("sha256:")
                        .ok_or("ca must be sha256: and the CA's fingerprint")?;
                    invite.ca = Some(parse_hex(hex).ok_or("ca must be 64 hexadecimal digits")?);
                }
                "code" if !value.is_empty() && value.len() <= MAX_TEXT => {
                    invite.code = Some(value);
                }
                "code" => return Err("invalid code".into()),
                "machine" if value == "1" => invite.machine = true,
                "machine" => return Err("invalid machine: only 1".into()),
                // later versions may add parameters
                _ => {}
            }
        }
        if !valid_server(&invite.server) {
            return Err(format!(
                "invalid server {:?}: it must be an https URL",
                invite.server
            ));
        }
        if let Some(page) = page
            && !origin(page).eq_ignore_ascii_case(origin(&invite.server))
        {
            return Err(format!(
                "a join page at {} with an invite to another server, {}",
                origin(page),
                invite.server
            ));
        }
        Ok(invite)
    }

    pub fn encode(&self) -> String {
        let mut text = format!("weft://enroll?server={}", percent_encode(&self.server));
        if let Some(ca) = &self.ca {
            text.push_str("&ca=sha256:");
            text.push_str(&hex(ca));
        }
        if let Some(code) = &self.code {
            text.push_str("&code=");
            text.push_str(&percent_encode(code));
        }
        if self.machine {
            text.push_str("&machine=1");
        }
        text
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn parse_hex(text: &str) -> Option<[u8; 32]> {
    parse_hex_bytes(text)?.try_into().ok()
}

/// Any number of bytes in hexadecimal.
pub fn parse_hex_bytes(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

pub fn percent_decode(text: &str) -> Option<String> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'%' => {
                let pair = [bytes.next()?, bytes.next()?];
                out.push(u8::from_str_radix(std::str::from_utf8(&pair).ok()?, 16).ok()?);
            }
            b'+' => out.push(b' '),
            _ => out.push(b),
        }
    }
    String::from_utf8(out).ok()
}

pub fn percent_encode(text: &str) -> Cow<'_, str> {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-._~".contains(&b);
    if text.bytes().all(plain) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() * 3);
    for b in text.bytes() {
        if plain(b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    Cow::Owned(out)
}

// Hand-back codes

/// A new random hand-back code.
pub fn new_handback_code() -> String {
    let mut code = String::with_capacity(HANDBACK_LEN);
    while code.len() < HANDBACK_LEN {
        // rejection sampling: 240 = 12 * 20, so every letter is equally
        // likely
        let [b] = random::<1>();
        if b < 240 {
            code.push(char::from(HANDBACK_ALPHABET[usize::from(b) % 20]));
        }
    }
    code
}

/// A hand-back code as the user typed it, normalized: upper case, without
/// spaces and dashes. None if it can't be one.
pub fn normalize_handback_code(input: &str) -> Option<String> {
    let code: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (code.len() == HANDBACK_LEN && code.bytes().all(|b| HANDBACK_ALPHABET.contains(&b)))
        .then_some(code)
}

// After every inherent impl: hax names those by their position (see
// verification/hax/README.md).
impl std::fmt::Display for MessageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for MessageError {}

impl std::fmt::Display for BundleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for BundleError {}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER: &str = "https://weft.example.com";

    fn ca() -> (SigningKey, TrustAnchor) {
        let key = SigningKey::generate();
        let anchor = TrustAnchor {
            public_key: key.public_key().clone(),
            name: Some("test".into()),
            not_after: None,
        };
        (key, anchor)
    }

    fn certificate(ca: &SigningKey, key: &PublicKey) -> Certificate {
        Certificate::issue(
            Tbs {
                name: "phone".into(),
                addresses: vec!["fd00::7/64".parse::<Prefix>().unwrap()],
                groups: vec!["staff".into()],
                segments: vec![],
                hostnames: vec![],
                issued_at: 1000,
                not_after: 2000,
                public_key: key.clone(),
            },
            ca,
        )
    }

    fn bundle(ca: &SigningKey, anchor: &TrustAnchor, key: &PublicKey, serial: u64) -> Bundle {
        Bundle {
            server: SERVER.into(),
            device: vec![1, 2, 3],
            serial,
            issued_at: 1000,
            expires: 5000,
            network: Some(Network {
                certificate: certificate(ca, key),
                cas: vec![anchor.clone()],
                blocked: vec![BlockedEntry {
                    what: Blocked::Key([7; 32]),
                    not_after: Some(3000),
                }],
                lighthouses: vec!["fd00::1".parse().unwrap()],
                relays: vec!["fd00::2".parse().unwrap()],
                hosts: vec![(
                    "fd00::1".parse().unwrap(),
                    vec!["192.0.2.1:4242".into(), "lh.example.org:4242".into()],
                )],
                dns_forward: Vec::new(),
                routes: Vec::new(),
                segments: Vec::new(),
                machine: None,
                renew_after: 1500,
                poll_interval: 3600,
            }),
            notices: vec![Notice {
                id: 1,
                time: 1000,
                text: "New device joined".into(),
            }],
        }
    }

    fn expect<'a>(cas: &'a [TrustAnchor], keys: &'a [&'a PublicKey]) -> Expect<'a> {
        Expect {
            cas: Signers::These(cas),
            server: SERVER,
            device: Some(&[1, 2, 3]),
            serial: Some(4),
            keys,
            now: 1000,
            networks: Networks::Any,
        }
    }

    #[test]
    fn requests_roundtrip_and_verify() {
        let key = SigningKey::generate();
        let new_key = SigningKey::generate();
        let bodies = [
            Body::Enroll {
                name: "laptop".into(),
                platform: "linux".into(),
                code: Some("abc".into()),
                machine: false,
            },
            Body::Enroll {
                name: "gateway".into(),
                platform: "linux".into(),
                code: Some("abc".into()),
                machine: true,
            },
            Body::Collect {
                enrollment: vec![9; 16],
                code: None,
            },
            Body::Config { serial: 5 },
            Body::Renew {
                new_key: new_key.public_key().clone(),
            },
            Body::Reauth,
        ];
        for body in bodies {
            let renew = matches!(body, Body::Renew { .. });
            let request = Request::new(SERVER, 1234, key.public_key(), body);
            let signed = request.sign(&key, renew.then_some(&new_key));
            assert_eq!(Request::verify(&signed), Ok(request));
        }
    }

    #[test]
    fn requests_with_bad_signatures_are_rejected() {
        let key = SigningKey::generate();
        let other = SigningKey::generate();
        let request = Request::new(
            SERVER,
            1,
            key.public_key(),
            Body::Renew {
                new_key: other.public_key().clone(),
            },
        );
        // the new key's signature is checked too
        let signed = request.sign(&key, Some(&other));
        let value = Value::decode(&signed).unwrap();
        let f = value.fields().unwrap();
        let bytes = f.get("request").unwrap().as_bytes().unwrap();
        let first = f.get("signatures").unwrap().as_array().unwrap()[0].clone();
        let wrong = key.sign(REQUEST_CONTEXT, bytes);
        let tampered = Value::map([
            ("request", bytes.into()),
            (
                "signatures",
                Value::Array(vec![first.clone(), wrong.into()]),
            ),
        ])
        .encode();
        assert_eq!(Request::verify(&tampered), Err(MessageError::BadSignature));
        // a renewal needs both signatures
        let one = Value::map([
            ("request", bytes.into()),
            ("signatures", Value::Array(vec![first])),
        ])
        .encode();
        assert_eq!(Request::verify(&one), Err(MessageError::Malformed));
        // a signature with another context isn't valid
        let config = Request::new(SERVER, 1, key.public_key(), Body::Config { serial: 1 });
        let bytes = config.encode();
        let handshake = key.sign(b"weft handshake v1 initiator", &bytes);
        let forged = Value::map([
            ("request", bytes.as_slice().into()),
            ("signatures", Value::Array(vec![handshake.into()])),
        ])
        .encode();
        assert_eq!(Request::verify(&forged), Err(MessageError::BadSignature));
    }

    #[test]
    fn requests_ignore_unknown_fields_but_envelopes_dont() {
        let key = SigningKey::generate();
        let request = Request::new(SERVER, 1, key.public_key(), Body::Reauth);
        let mut value = Value::decode(&request.encode()).unwrap().into_owned();
        value
            .as_map_mut()
            .unwrap()
            .push(("future".into(), 1u64.into()));
        let bytes = value.encode();
        let signature = key.sign(REQUEST_CONTEXT, &bytes);
        let signed = |extra: bool| {
            let mut fields = vec![
                ("request", Value::from(bytes.as_slice())),
                (
                    "signatures",
                    Value::Array(vec![signature.as_slice().into()]),
                ),
            ];
            if extra {
                fields.push(("future", 1u64.into()));
            }
            Value::map(fields).encode()
        };
        assert_eq!(Request::verify(&signed(false)), Ok(request));
        assert_eq!(Request::verify(&signed(true)), Err(MessageError::Malformed));
    }

    #[test]
    fn requests_of_other_versions_are_rejected() {
        let key = SigningKey::generate();
        let request = Value::map([("version", 2u64.into())]).encode();
        let signed = Value::map([
            ("request", request.as_slice().into()),
            (
                "signatures",
                Value::Array(vec![key.sign(REQUEST_CONTEXT, &request).into()]),
            ),
        ])
        .encode();
        assert_eq!(Request::verify(&signed), Err(MessageError::UnknownVersion));
    }

    #[test]
    fn answers_roundtrip() {
        let answers = [
            Answer::Ok { bundle: vec![1, 2] },
            Answer::Unchanged,
            Answer::Pending {
                enrollment: vec![3; 16],
                url: Some(format!("{SERVER}/e/abc")),
            },
            Answer::Pending {
                enrollment: vec![3; 16],
                url: None,
            },
            Answer::Reauth {
                url: format!("{SERVER}/r"),
            },
            Answer::Removed { bundle: vec![4] },
            Answer::Error {
                error: ErrorCode::Time,
                message: Some("clock".into()),
                time: Some(77),
                retry_after: Some(5),
            },
            Answer::error(ErrorCode::Busy),
        ];
        for answer in answers {
            assert_eq!(Answer::decode(&answer.encode()), Ok(answer));
        }
        // unknown errors are internal ones
        let future = Value::map([
            ("version", 1u64.into()),
            ("status", "error".into()),
            ("error", "future".into()),
        ])
        .encode();
        assert_eq!(
            Answer::decode(&future),
            Ok(Answer::error(ErrorCode::Internal))
        );
    }

    #[test]
    fn bundles_roundtrip_and_check() {
        let (ca_key, anchor) = ca();
        let key = SigningKey::generate();
        let issued =
            SignedBundle::issue(bundle(&ca_key, &anchor, key.public_key(), 5), &ca_key).unwrap();
        let decoded = SignedBundle::decode(issued.as_bytes()).unwrap();
        let network = decoded.bundle().network.as_ref().unwrap();
        assert_eq!(network.hosts.len(), 1);
        assert_eq!(network.blocked[0].what, Blocked::Key([7; 32]));
        assert_eq!(decoded.bundle().notices[0].text, "New device joined");
        let cas = [anchor.clone()];
        let keys = [key.public_key()];
        assert_eq!(decoded.check(&expect(&cas, &keys)), Ok(()));

        // the certificate's expiry doesn't matter (it ended at 2000)
        let late = Expect {
            now: 1_000_000,
            ..expect(&cas, &keys)
        };
        assert_eq!(decoded.check(&late), Ok(()));
    }

    #[test]
    fn bundles_carry_split_dns() {
        let (ca_key, anchor) = ca();
        let key = SigningKey::generate();
        let mut b = bundle(&ca_key, &anchor, key.public_key(), 5);
        let forward = vec![
            Forward {
                zones: vec!["corp.example".into(), "internal".into()],
                servers: vec!["fd00::10".parse().unwrap(), "10.1.0.53".parse().unwrap()],
                fallback: true,
            },
            Forward {
                zones: vec!["lab".into()],
                servers: vec!["fd00::11".parse().unwrap()],
                fallback: false,
            },
        ];
        b.network.as_mut().unwrap().dns_forward = forward.clone();
        let issued = SignedBundle::issue(b, &ca_key).unwrap();
        let decoded = SignedBundle::decode(issued.as_bytes()).unwrap();
        // IPv4 travels IPv4-mapped, and comes back as IPv4
        assert_eq!(
            decoded.bundle().network.as_ref().unwrap().dns_forward,
            forward
        );
    }

    #[test]
    fn routes_travel() {
        let (ca_key, anchor) = ca();
        let key = SigningKey::generate();
        let mut b = bundle(&ca_key, &anchor, key.public_key(), 5);
        let routes = vec![
            Route {
                prefix: "192.168.1.0/24".parse().unwrap(),
                via: "fd00::1".parse().unwrap(),
                backups: Vec::new(),
            },
            Route {
                prefix: "2001:db8:1::/48".parse().unwrap(),
                via: "fd00::1".parse().unwrap(),
                backups: vec!["fd00::2".parse().unwrap(), "fd00::3".parse().unwrap()],
            },
        ];
        b.network.as_mut().unwrap().routes = routes.clone();
        let issued = SignedBundle::issue(b.clone(), &ca_key).unwrap();
        let decoded = SignedBundle::decode(issued.as_bytes()).unwrap();
        assert_eq!(decoded.bundle().network.as_ref().unwrap().routes, routes);
        // no gateway twice, nor too many
        for backups in [vec![1], vec![2, 2], (2..10).collect()] {
            let mut b = b.clone();
            b.network.as_mut().unwrap().routes[0].backups = backups
                .into_iter()
                .map(|n: u16| Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, n))
                .collect();
            assert!(SignedBundle::issue(b, &ca_key).is_err());
        }
        // a host in a network isn't a route: such a bundle is malformed,
        // and isn't issued
        b.network.as_mut().unwrap().routes[0].prefix =
            Prefix::new("192.168.1.7".parse().unwrap(), 24).unwrap();
        assert!(SignedBundle::issue(b, &ca_key).is_err());
    }

    #[test]
    fn segments_travel() {
        let (ca_key, anchor) = ca();
        let key = SigningKey::generate();
        let mut b = bundle(&ca_key, &anchor, key.public_key(), 5);
        let segment = |name: &str, forward: &[&str]| Segment {
            name: name.into(),
            forward: forward.iter().map(|f| f.parse().unwrap()).collect(),
        };
        let segments = vec![
            segment("friends", &["224.0.0.167:53317", "10.42.0.255"]),
            segment("printer", &["[ff02::fb]:5353"]),
            segment("empty", &[]),
        ];
        b.network.as_mut().unwrap().segments = segments.clone();
        let issued = SignedBundle::issue(b.clone(), &ca_key).unwrap();
        let decoded = SignedBundle::decode(issued.as_bytes()).unwrap();
        // IPv4 travels IPv4-mapped, and comes back as IPv4
        assert_eq!(
            decoded.bundle().network.as_ref().unwrap().segments,
            segments
        );
        for bad in [
            vec![segment("a", &["fd00::1"])],
            vec![segment("a", &[]), segment("a", &[])],
            vec![segment("a=b", &[])],
            (0..5).map(|i| segment(&format!("s{i}"), &[])).collect(),
        ] {
            b.network.as_mut().unwrap().segments = bad;
            assert!(SignedBundle::issue(b.clone(), &ca_key).is_err());
        }
    }

    /// A WebSocket URL travels in its own field, so that nodes that only
    /// know UDP endpoints (up to 0.2.0) still take the bundle.
    #[test]
    fn websocket_urls_travel_apart() {
        let (ca_key, anchor) = ca();
        let key = SigningKey::generate();
        let mut b = bundle(&ca_key, &anchor, key.public_key(), 5);
        let hosts = vec![(
            "fd00::1".parse().unwrap(),
            vec![
                "192.0.2.1:4242".to_string(),
                "wss://lh.example.org/weft".into(),
                "lh.example.org:4242".into(),
            ],
        )];
        b.network.as_mut().unwrap().hosts = hosts;
        let issued = SignedBundle::issue(b, &ca_key).unwrap();
        let network = issued.bundle().network.as_ref().unwrap();
        // the URL comes last
        assert_eq!(
            network.hosts[0].1,
            [
                "192.0.2.1:4242",
                "lh.example.org:4242",
                "wss://lh.example.org/weft"
            ]
        );
        let body = Value::decode(&issued.body).unwrap();
        let fields = body.fields().unwrap();
        let host = fields.get("hosts").unwrap().as_array().unwrap()[0]
            .fields()
            .unwrap();
        assert_eq!(host.get("endpoints").unwrap().as_array().unwrap().len(), 2);
        assert_eq!(
            host.get("websocket").unwrap().as_text(),
            Some("wss://lh.example.org/weft")
        );
    }

    #[test]
    fn bundles_are_bound_to_server_device_serial_and_key() {
        let (ca_key, anchor) = ca();
        let key = SigningKey::generate();
        let issued =
            SignedBundle::issue(bundle(&ca_key, &anchor, key.public_key(), 5), &ca_key).unwrap();
        let cas = [anchor.clone()];
        let keys = [key.public_key()];
        let check = |e: Expect| issued.check(&e);
        assert_eq!(
            check(Expect {
                server: "https://other.example.com",
                ..expect(&cas, &keys)
            }),
            Err(BundleError::WrongServer)
        );
        assert_eq!(
            check(Expect {
                device: Some(&[9]),
                ..expect(&cas, &keys)
            }),
            Err(BundleError::WrongDevice)
        );
        assert_eq!(
            check(Expect {
                serial: Some(5),
                ..expect(&cas, &keys)
            }),
            Err(BundleError::OldSerial)
        );
        let other = SigningKey::generate();
        let other_keys = [other.public_key()];
        assert_eq!(check(expect(&cas, &other_keys)), Err(BundleError::WrongKey));
    }

    /// The certificate's networks become the device's routes: private at
    /// enrollment, the same afterwards.
    #[test]
    fn bundles_keep_private_networks() {
        let (ca_key, anchor) = ca();
        let key = SigningKey::generate();
        let cas = [anchor.clone()];
        let keys = [key.public_key()];
        let with = |addresses: &[&str]| {
            let mut b = bundle(&ca_key, &anchor, key.public_key(), 5);
            let network = b.network.as_mut().unwrap();
            let mut tbs = network.certificate.tbs().clone();
            tbs.addresses = addresses.iter().map(|a| a.parse().unwrap()).collect();
            network.certificate = Certificate::issue(tbs, &ca_key);
            SignedBundle::issue(b, &ca_key).unwrap()
        };
        let check = |issued: &SignedBundle, networks| {
            issued.check(&Expect {
                networks,
                ..expect(&cas, &keys)
            })
        };
        let current = with(&["fd00::7/64", "10.42.0.7/24"]);
        let pinned = networks(current.bundle().network.as_ref().unwrap().certificate.tbs());
        assert_eq!(
            pinned,
            [
                "10.42.0.0/24".parse().unwrap(),
                "fd00::/64".parse().unwrap()
            ]
        );
        assert_eq!(check(&current, Networks::Private), Ok(()));
        // other addresses in the same networks, in another order
        let moved = with(&["10.42.0.9/24", "fd00::9/64"]);
        assert_eq!(check(&moved, Networks::Same(&pinned)), Ok(()));
        for other in [
            &["fd00::7/64"][..],
            &["fd00::7/64", "10.42.0.7/16"],
            &["fd00::7/64", "10.42.0.7/24", "10.43.0.7/24"],
            &["fd00::7/1", "10.42.0.7/24"],
        ] {
            assert_eq!(
                check(&with(other), Networks::Same(&pinned)),
                Err(BundleError::OtherNetworks),
                "{other:?}"
            );
        }
        for public in [
            &["fd00::7/64", "8.8.8.8/32"][..],
            &["fd00::7/6"],
            &["2001:db8::7/64"],
            &["10.0.0.7/7"],
            &["fd00::7/64", "128.0.0.7/1"],
        ] {
            let issued = with(public);
            assert_eq!(
                check(&issued, Networks::Private),
                Err(BundleError::PublicNetwork),
                "{public:?}"
            );
            assert_eq!(check(&issued, Networks::Any), Ok(()));
        }
        for private in [
            "fc00::/7",
            "fdff::1/128",
            "10.1.2.3/8",
            "172.31.0.1/12",
            "192.168.1.1/24",
            "100.127.0.1/10",
        ] {
            assert!(is_private(private.parse().unwrap()), "{private}");
        }
        for public in [
            "fe80::/10",
            "::/0",
            "172.32.0.1/16",
            "100.128.0.1/16",
            "11.0.0.0/8",
            "0.0.0.0/0",
        ] {
            assert!(
                !is_private(public.parse::<Prefix>().unwrap().network()),
                "{public}"
            );
        }
    }

    #[test]
    fn bundles_need_a_known_signer() {
        let (ca_key, anchor) = ca();
        let (other_key, other) = ca();
        let key = SigningKey::generate();
        let keys = [key.public_key()];
        let issued =
            SignedBundle::issue(bundle(&ca_key, &anchor, key.public_key(), 5), &ca_key).unwrap();
        let others = [other.clone()];
        assert_eq!(
            issued.check(&expect(&others, &keys)),
            Err(BundleError::UnknownIssuer)
        );
        // at enrollment: the invite's CA, which the bundle must contain
        let enroll = |cas| Expect {
            cas,
            device: None,
            serial: None,
            ..expect(&others, &keys)
        };
        assert_eq!(issued.check(&enroll(Signers::Own)), Ok(()));
        let fingerprint = anchor.public_key.fingerprint();
        assert_eq!(
            issued.check(&enroll(Signers::Fingerprint(fingerprint))),
            Ok(())
        );
        assert_eq!(
            issued.check(&enroll(Signers::Fingerprint(
                other.public_key.fingerprint()
            ))),
            Err(BundleError::UnknownIssuer)
        );
        // signed by a CA with the right fingerprint, but a forged signature
        let forged =
            SignedBundle::issue(bundle(&ca_key, &anchor, key.public_key(), 5), &other_key).unwrap();
        let mut value = Value::decode(forged.as_bytes()).unwrap().into_owned();
        let body = encode_bundle(forged.bundle(), &anchor.public_key.fingerprint());
        let signature = other_key.sign(BUNDLE_CONTEXT, &body);
        *value.as_map_mut().unwrap() = vec![
            ("bundle".into(), body.into()),
            ("signature".into(), signature.into()),
        ];
        let forged = SignedBundle::decode(&value.encode()).unwrap();
        let cas = [anchor.clone()];
        assert_eq!(
            forged.check(&expect(&cas, &keys)),
            Err(BundleError::BadSignature)
        );
        // a CA past its expiry signs no bundles
        let expired = [TrustAnchor {
            not_after: Some(999),
            ..anchor.clone()
        }];
        assert_eq!(
            issued.check(&expect(&expired, &keys)),
            Err(BundleError::UnknownIssuer)
        );
    }

    #[test]
    fn bundles_with_foreign_or_blocked_certificates_are_rejected() {
        let (ca_key, anchor) = ca();
        let (other_key, _) = ca();
        let key = SigningKey::generate();
        let keys = [key.public_key()];
        let cas = [anchor.clone()];
        let mut b = bundle(&ca_key, &anchor, key.public_key(), 5);
        b.network.as_mut().unwrap().certificate = certificate(&other_key, key.public_key());
        let issued = SignedBundle::issue(b, &ca_key).unwrap();
        assert_eq!(
            issued.check(&expect(&cas, &keys)),
            Err(BundleError::Certificate(CertError::UnknownIssuer))
        );
        let mut b = bundle(&ca_key, &anchor, key.public_key(), 5);
        b.network.as_mut().unwrap().blocked.push(BlockedEntry {
            what: Blocked::Key(key.public_key().fingerprint()),
            not_after: None,
        });
        let issued = SignedBundle::issue(b, &ca_key).unwrap();
        assert_eq!(
            issued.check(&expect(&cas, &keys)),
            Err(BundleError::Certificate(CertError::Blocked))
        );
    }

    #[test]
    fn removal_bundles() {
        let (ca_key, anchor) = ca();
        let key = SigningKey::generate();
        let mut b = bundle(&ca_key, &anchor, key.public_key(), 6);
        b.network = None;
        let issued = SignedBundle::issue(b, &ca_key).unwrap();
        assert!(issued.bundle().network.is_none());
        let cas = [anchor];
        let keys = [key.public_key()];
        assert_eq!(issued.check(&expect(&cas, &keys)), Ok(()));
    }

    #[test]
    fn malformed_bundles() {
        let (ca_key, anchor) = ca();
        let key = SigningKey::generate();
        let issued =
            SignedBundle::issue(bundle(&ca_key, &anchor, key.public_key(), 5), &ca_key).unwrap();
        type Pairs = Vec<(Value<'static>, Value<'static>)>;
        let resign = |edit: &dyn Fn(&mut Pairs)| {
            let mut value = Value::decode(&issued.body).unwrap().into_owned();
            edit(value.as_map_mut().unwrap());
            let body = value.encode();
            let signature = ca_key.sign(BUNDLE_CONTEXT, &body);
            let bytes =
                Value::map([("bundle", body.into()), ("signature", signature.into())]).encode();
            SignedBundle::decode(&bytes).map(|_| ())
        };
        let set = |name: &'static str, v: Value<'static>| {
            move |m: &mut Pairs| {
                m.retain(|(k, _)| k.as_text() != Some(name));
                m.push((name.into(), v.clone()));
            }
        };
        // unknown fields are fine
        assert_eq!(resign(&set("future", 1u64.into())), Ok(()));
        // removed, but with a certificate
        assert_eq!(
            resign(&set("removed", true.into())),
            Err(BundleError::Malformed)
        );
        assert_eq!(
            resign(&set("removed", false.into())),
            Err(BundleError::Malformed)
        );
        assert_eq!(
            resign(&set("cas", Value::Array(vec![]))),
            Err(BundleError::Malformed)
        );
        assert_eq!(
            resign(&set("version", 2u64.into())),
            Err(BundleError::UnknownVersion)
        );
        let blocked_both = Value::Array(vec![Value::map([
            ("certificate", vec![0u8; 32].into()),
            ("key", vec![0u8; 32].into()),
        ])]);
        assert_eq!(
            resign(&set("blocked", blocked_both)),
            Err(BundleError::Malformed)
        );
        let too_many = Value::Array(vec![Value::from(vec![0u8; 16]); 9]);
        assert_eq!(
            resign(&set("lighthouses", too_many)),
            Err(BundleError::Malformed)
        );
        // split DNS: in the configuration's form and limits, or the bundle
        // is malformed
        let dns = |zones: Vec<&'static str>, servers: Vec<[u8; 16]>| {
            let zones = Value::Array(zones.into_iter().map(Value::from).collect());
            let servers = Value::Array(servers.into_iter().map(|s| s.to_vec().into()).collect());
            Value::map([(
                "forward",
                Value::Array(vec![Value::map([("zones", zones), ("servers", servers)])]),
            )])
        };
        let server = "fd00::10".parse::<Ipv6Addr>().unwrap().octets();
        let resolver = zones::IPV4.to_ipv6_mapped().octets();
        assert_eq!(resign(&set("dns", dns(vec!["corp"], vec![server]))), Ok(()));
        for broken in [
            dns(vec![], vec![server]),
            dns(vec!["corp"], vec![]),
            dns(vec!["Corp"], vec![server]),
            dns(vec!["corp."], vec![server]),
            dns(vec!["corp", "corp"], vec![server]),
            dns(vec!["corp"], vec![server; 2]),
            dns(vec!["corp"], vec![server; 5]),
            dns(vec!["corp"], vec![resolver]),
            Value::map([("forward", 1u64.into())]),
            // a server that isn't 16 bytes
            Value::map([(
                "forward",
                Value::Array(vec![Value::map([
                    ("zones", Value::Array(vec!["corp".into()])),
                    ("servers", Value::Array(vec![vec![10u8, 0, 0, 1].into()])),
                ])]),
            )]),
            1u64.into(),
        ] {
            assert_eq!(resign(&set("dns", broken)), Err(BundleError::Malformed));
        }
        let bad_endpoint = Value::Array(vec![Value::map([
            ("address", vec![0u8; 16].into()),
            ("endpoints", Value::Array(vec!["not an endpoint".into()])),
        ])]);
        assert_eq!(
            resign(&set("hosts", bad_endpoint)),
            Err(BundleError::Malformed)
        );
    }

    #[test]
    fn rules() {
        let rule = |proto, ports, groups: &[&str], cidrs: &[&str], local: &[&str]| {
            let prefixes = |list: &[&str]| list.iter().map(|p| p.parse().unwrap()).collect();
            Rule {
                proto,
                ports,
                groups: groups.iter().map(|g| g.to_string()).collect(),
                cidrs: prefixes(cidrs),
                local_cidrs: prefixes(local),
            }
        };
        let good = vec![
            rule(Proto::Any, None, &[], &[], &[]),
            rule(Proto::Tcp, Some((22, 22)), &["admins"], &[], &[]),
            rule(Proto::Udp, Some((1, 65535)), &[], &["fd00::7/128"], &[]),
            rule(Proto::Any, None, &["a", "b"], &[], &["192.168.1.0/24"]),
        ];
        assert_eq!(decode_rules(&encode_rules(&good)), Some(good.clone()));
        for bad in [
            rule(Proto::Any, Some((22, 22)), &[], &[], &[]),
            rule(Proto::Icmp, Some((22, 22)), &[], &[], &[]),
            rule(Proto::Tcp, Some((23, 22)), &[], &[], &[]),
            rule(Proto::Tcp, None, &["a"], &["fd00::7/128"], &[]),
            rule(Proto::Tcp, None, &[""], &[], &[]),
        ] {
            assert!(bad.check().is_err(), "{bad:?}");
        }

        // in a bundle: those this version doesn't understand are left out,
        // not the whole bundle, and never read as something broader
        let (ca, anchor) = ca();
        let key = SigningKey::generate();
        let mut plain = bundle(&ca, &anchor, key.public_key(), 5);
        plain.network.as_mut().unwrap().machine = Some(Machine {
            inbound: good.clone(),
            left_out: 0,
        });
        let issuer = ca.public_key().fingerprint();
        let encoded = encode_bundle(&plain, &issuer);
        let (decoded, _) = decode_bundle(&encoded).unwrap();
        assert_eq!(decoded.network.unwrap().machine.unwrap().inbound, good);
        let mut value = Value::decode(&encoded).unwrap().into_owned();
        let tcp =
            |extra: (&'static str, Value<'static>)| Value::map([("proto", "tcp".into()), extra]);
        let strange = vec![
            Value::map([("proto", "sctp".into())]),
            tcp(("only_at_night", true.into())),
            tcp(("groups", Value::Array(vec![]))),
            tcp(("cidrs", Value::Array(vec![]))),
            tcp(("ports", Value::Array(vec![22u64.into()]))),
            tcp(("ports", Value::Array(vec![22u64.into(), 65536u64.into()]))),
            Value::map([("proto", "icmp".into())]),
        ];
        for (name, field) in value.as_map_mut().unwrap() {
            if name.as_text() == Some("machine") {
                *field = Value::map([("inbound", Value::Array(strange.clone()))]);
            }
        }
        let (decoded, _) = decode_bundle(&value.encode()).unwrap();
        let machine = decoded.network.unwrap().machine.unwrap();
        assert_eq!(machine.left_out, 6);
        assert_eq!(machine.inbound, [rule(Proto::Icmp, None, &[], &[], &[])]);
    }

    #[test]
    fn machine_invites() {
        let mut invite = Invite {
            server: SERVER.into(),
            ca: None,
            code: Some("abc".into()),
            machine: true,
        };
        let text = invite.encode();
        assert!(text.ends_with("&machine=1"));
        assert_eq!(Invite::parse(&text), Ok(invite.clone()));
        assert!(Invite::parse(&text.replace("machine=1", "machine=0")).is_err());
        invite.machine = false;
        assert_eq!(Invite::parse(&invite.encode()), Ok(invite));
    }

    #[test]
    fn invites() {
        let invite = Invite {
            server: "https://weft.example.com/net".into(),
            ca: Some([0xab; 32]),
            code: Some("x y&z".into()),
            machine: false,
        };
        let text = invite.encode();
        assert!(text.starts_with("weft://enroll?server=https%3A%2F%2Fweft.example.com%2Fnet"));
        assert_eq!(Invite::parse(&text), Ok(invite));
        assert!(Invite::parse("weft://enroll?server=http%3A%2F%2Fweft.example.com").is_err());
        assert!(Invite::parse("weft://enroll?server=http%3A%2F%2F127.0.0.1%3A8080").is_ok());
        assert!(Invite::parse("weft://enroll?ca=sha256:00").is_err());
        // a join page's link holds the same fields
        let join = text.replace("weft://enroll?", "https://weft.example.com/net/join#");
        assert_eq!(Invite::parse(&join), Invite::parse(&text));
        assert!(Invite::parse(&text.replace("weft://enroll?", "https://a/other#")).is_err());
        assert!(Invite::parse(&text.replace("weft://enroll?", "ftp://a/join#")).is_err());
        // only at the server it names
        let elsewhere = text.replace("weft://enroll?", "https://trusted.example/join#");
        assert!(
            Invite::parse(&elsewhere)
                .unwrap_err()
                .contains("another server")
        );
        let root = Invite::parse(&text.replace("weft://enroll?", "https://WEFT.example.com/join#"));
        assert_eq!(root, Invite::parse(&text));
        let port = text.replace("weft://enroll?", "https://weft.example.com:8443/net/join#");
        assert!(Invite::parse(&port).is_err());
        assert!(
            Invite::parse("weft://enroll?server=https%3A%2F%2Fa&server=https%3A%2F%2Fb").is_err()
        );
        assert!(Invite::parse("https://weft.example.com").is_err());
        // unknown parameters are ignored
        assert!(Invite::parse("weft://enroll?server=https%3A%2F%2Fa.example&x=1").is_ok());
    }

    #[test]
    fn urls() {
        assert!(valid_server("https://weft.example.com"));
        assert!(valid_server("https://weft.example.com:8443/weft"));
        assert!(valid_server("http://localhost:8080"));
        assert!(valid_server("http://[::1]:8080"));
        assert!(!valid_server("http://weft.example.com"));
        assert!(!valid_server("https://user@weft.example.com"));
        assert!(!valid_server("https://weft.example.com/?x"));
        assert!(!valid_server("ftp://weft.example.com"));
        assert_eq!(
            request_url("https://a.example/weft/", "enroll"),
            "https://a.example/weft/v1/enroll"
        );
        assert!(same_origin(
            "https://Weft.example.com",
            "https://weft.example.com:443/sign-in?e=1"
        ));
        assert!(!same_origin(
            "https://weft.example.com",
            "https://weft.example.com.evil.example/"
        ));
        assert!(!same_origin(
            "https://weft.example.com",
            "https://evil.example@weft.example.com/"
        ));
        assert!(!same_origin(
            "https://weft.example.com",
            "http://weft.example.com/"
        ));
        assert!(!same_origin(
            "https://weft.example.com",
            "https://weft.example.com:8443/"
        ));
        // nothing that would end a header, or move a terminal's cursor
        for bad in [
            "https://idp.example/auth\r\nSet-Cookie: x=y",
            "https://idp.example/auth\n",
            "https://idp.example/a b",
            "https://idp.example/?q=\x1b[2J",
            "https://idp.example/\x7f",
        ] {
            assert!(!valid_https(bad), "{bad:?}");
            assert!(!same_origin("https://idp.example", bad), "{bad:?}");
        }
        assert!(valid_https("https://idp.example/auth?tenant=x&a=%20"));
    }

    #[test]
    fn handback_codes() {
        for _ in 0..100 {
            let code = new_handback_code();
            assert_eq!(normalize_handback_code(&code), Some(code));
        }
        assert_eq!(normalize_handback_code(" acd-efh "), Some("ACDEFH".into()));
        assert_eq!(normalize_handback_code("ACDEF"), None);
        // O and 0 aren't in the alphabet
        assert_eq!(normalize_handback_code("ACDEFO"), None);
    }
}
