//! The server side of the enrollment protocol (see docs/enrollment.md),
//! without HTTP: devices, enrollments, renewals, conflicts and bundles.
//!
//! `Server` is a plain state machine, owned by one thread: requests go in
//! as bytes and answers come out as bytes. Signing users in is up to whoever
//! runs it (the reference server, with OIDC): it calls `signed_in` once a
//! user signed in for a pending enrollment, and shows the hand-back code
//! that returns. Checking a user again at renewal goes through `Directory`.

use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use aws_lc_rs::rand;

use crate::{
    controlplane::{
        cert::{Certificate, MAX_CERTIFICATE_LEN, Tbs, TrustAnchor, valid_addresses},
        sign::{Fingerprint, PublicKey, SigningKey},
    },
    enroll::message::{
        Answer, Blocked, BlockedEntry, Body, Bundle, ErrorCode, MAX_ADDRESSES, MAX_BLOCKED,
        MAX_BUNDLE, MAX_CAS, MAX_CLOCK_SKEW, MAX_ENDPOINTS, MAX_HOSTS, Network, Notice, Request,
        SignedBundle, hex, new_handback_code,
    },
    util::{cbor::Value, prefix::Prefix},
};

/// How long a nonce is remembered (and so, a request can't be replayed),
/// in seconds: longer than the clock skew allowed in either direction.
const NONCE_LIFETIME: u64 = 2 * MAX_CLOCK_SKEW;
/// How long a pending enrollment lasts.
const PENDING_LIFETIME: u64 = 30 * 60;
/// Pending enrollments of new devices at most (Enroll needs no account,
/// only a fresh key), and from one address: beyond, the answer is `busy`.
const MAX_PENDING: usize = 4096;
const MAX_PENDING_PER_IP: usize = 64;
/// Nonces remembered per key at most (within `NONCE_LIFETIME`): beyond,
/// that key's requests get `busy`. Only those of keys the server knows (a
/// device's, or a pending enrollment's) are remembered, so requests from
/// fresh keys take no memory. The limit is per key, not overall: anyone can
/// start a pending enrollment, and a table shared by all keys would let
/// them get `busy` answers for everyone. Honest clients send a few requests
/// a minute at most (a poll, or a collect, and their retries).
const MAX_NONCES_PER_KEY: usize = 64;
/// How long a client waits after `busy` for too many requests.
const BUSY_RETRY: u64 = 60;
/// How long a hand-back code is valid, and how many tries it gets.
const HANDBACK_LIFETIME: u64 = 10 * 60;
const HANDBACK_TRIES: u32 = 5;
/// Notices a bundle carries at most.
const MAX_NOTICES: usize = 16;
/// Longest device name taken from a request.
const MAX_NAME: usize = 64;

/// What the server hands out, and how.
pub struct Settings {
    /// The server's URL, exactly as in invites.
    pub url: String,
    /// The CAs every bundle lists; the signing CA must be among them.
    pub cas: Vec<TrustAnchor>,
    /// Networks to allocate addresses from: every device gets one address
    /// in each, the first one identifying it.
    pub networks: Vec<Prefix>,
    /// Addresses never allocated (e.g. nodes configured outside the
    /// server); the lighthouses', relays' and hosts' are skipped anyway.
    pub reserved: Vec<Prefix>,
    pub certificate_lifetime: u64,
    pub bundle_lifetime: u64,
    pub poll_interval: u64,
    pub lighthouses: Vec<Ipv6Addr>,
    pub relays: Vec<Ipv6Addr>,
    pub hosts: Vec<(Ipv6Addr, Vec<String>)>,
    /// Blocklist entries besides those of removed devices.
    pub blocked: Vec<BlockedEntry>,
    /// Split DNS for the devices (see `Network::dns_forward`).
    pub dns_forward: Vec<crate::node::resolver::zones::Forward>,
}

impl Settings {
    /// Whether the lists fit into bundles (devices reject longer ones).
    /// Their total size is only known per bundle: the server refuses to
    /// issue bundles beyond `MAX_BUNDLE`.
    pub fn check(&self) -> Result<(), String> {
        let lists = [
            ("cas", self.cas.len(), MAX_CAS),
            ("lighthouses", self.lighthouses.len(), MAX_ADDRESSES),
            ("relays", self.relays.len(), MAX_ADDRESSES),
            ("hosts", self.hosts.len(), MAX_HOSTS),
            ("blocked", self.blocked.len(), MAX_BLOCKED),
        ];
        let endpoints = self.hosts.iter().map(|(_, e)| e.len()).max().unwrap_or(0);
        let lists = lists
            .into_iter()
            .chain([("endpoints of a host", endpoints, MAX_ENDPOINTS)]);
        for (name, len, max) in lists {
            if len > max {
                return Err(format!("{name}: {len} entries, at most {max}"));
            }
        }
        // what devices take (the resolver's addresses aren't servers)
        use crate::node::resolver::{IPV4, IPV6, zones};
        zones::validate(&self.dns_forward, &[IPV6.into(), IPV4.into()])
            .map_err(|e| format!("[[dns.forward]]: {e}"))
    }
}

/// A user, as the sign-in found them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    /// Stable: e.g. OIDC's subject (one issuer per server, see
    /// `Users::new`).
    pub id: String,
    /// For people: e.g. the email address.
    pub display: String,
    pub groups: Vec<String>,
}

/// Whether a user may still renew.
pub enum Check {
    /// Yes, with these groups now.
    Allowed { groups: Vec<String> },
    /// Only after signing in again.
    Reauth,
}

/// Checks users again, e.g. with the identity provider.
pub trait Directory {
    fn check(&mut self, user: &str) -> Check;
}

/// What an enrollment code gives a device.
#[derive(Clone, Debug)]
pub struct Grant {
    pub name: String,
    pub groups: Vec<String>,
    /// Fixed addresses; None: allocated.
    pub addresses: Option<Vec<Prefix>>,
    /// Unix seconds.
    pub expires: u64,
}

/// Where a request came from.
pub struct Context {
    pub now: u64,
    pub ip: Option<IpAddr>,
}

/// What the sign-in page shows about a pending enrollment.
#[derive(Clone, Debug)]
pub struct PendingInfo {
    pub name: String,
    pub platform: String,
    pub started: u64,
    pub ip: Option<IpAddr>,
    /// Signing in again, for this device's user.
    pub reauth_of: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignInError {
    /// No such enrollment, or it expired.
    Unknown,
    /// Signing in again as another user than the device's.
    WrongUser,
}

pub type DeviceId = [u8; 16];

struct Device {
    name: String,
    platform: String,
    user: Option<String>,
    addresses: Vec<Prefix>,
    groups: Vec<String>,
    key: PublicKey,
    certificate: Certificate,
    /// Every key the device had, and until when its certificate was valid.
    keys: Vec<(Fingerprint, u64)>,
    /// The last renewal: the replaced key, and the new one.
    renewal: Option<(Fingerprint, Fingerprint)>,
    /// When it was (unknown in a state from before this was kept).
    renewed_at: Option<u64>,
    bundle: Option<SignedBundle>,
    /// The network generation of its bundle.
    generation: u64,
    /// The bundle needs to be issued again (e.g. a new notice).
    dirty: bool,
    notices: Vec<Notice>,
    next_notice: u64,
    removed: bool,
    reauth: bool,
    /// The server's own node (its lighthouse): the server issues its
    /// certificates itself, and refuses the protocol's requests with its
    /// keys (see `create_managed`).
    managed: bool,
}

enum Kind {
    New { name: String, platform: String },
    Reauth(DeviceId),
}

struct Pending {
    kind: Kind,
    key: PublicKey,
    started: u64,
    ip: Option<IpAddr>,
    sign_in: Option<SignIn>,
    tries: u32,
}

struct SignIn {
    user: User,
    code: String,
    expires: u64,
}

/// Who a key belongs to.
#[derive(Clone, Copy)]
enum KeyUse {
    Current(DeviceId),
    Replaced(DeviceId),
}

pub struct Server<D> {
    settings: Settings,
    ca: SigningKey,
    directory: D,
    devices: BTreeMap<DeviceId, Device>,
    keys: HashMap<Fingerprint, KeyUse>,
    pending: HashMap<Vec<u8>, Pending>,
    codes: HashMap<String, Grant>,
    /// Per key: nonces seen, and when.
    nonces: HashMap<Fingerprint, Vec<([u8; 16], u64)>>,
    /// When expired nonces and pending enrollments were last dropped (at
    /// most once a second, not on every request).
    cleaned: u64,
    /// Increases whenever every device needs a new bundle.
    generation: u64,
    audit: Vec<(u64, String)>,
    /// The last bundle couldn't be issued (beyond the limits): logged.
    too_large: bool,
    challenges: Challenges,
}

/// How long a challenge proves freshness (see `Challenges`).
const CHALLENGE_LIFETIME: u64 = 5 * 60;

/// Challenges for freshness: every answer carries one, the client puts
/// the latest into its next request, and a removal (an old key used, see
/// `current`) needs one that's at most `CHALLENGE_LIFETIME` old. A
/// request's own time can't prove that: the client takes the server's
/// time from unauthenticated `time` errors, so a TLS interceptor could
/// have it sign requests dated weeks ahead, and replay one after the next
/// renewal. Stateless: the server's time and a MAC over it, with a key
/// that lives as long as the process (after a restart, clients just get
/// a new one).
struct Challenges {
    key: aws_lc_rs::hmac::Key,
}

impl Challenges {
    const MAC_LEN: usize = 16;

    fn new() -> Challenges {
        Challenges {
            key: aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &random::<32>()),
        }
    }

    fn mac(&self, time: u64) -> [u8; Self::MAC_LEN] {
        let tag = aws_lc_rs::hmac::sign(&self.key, &time.to_be_bytes());
        tag.as_ref()[..Self::MAC_LEN].try_into().unwrap()
    }

    fn issue(&self, now: u64) -> Vec<u8> {
        let mut challenge = now.to_be_bytes().to_vec();
        challenge.extend_from_slice(&self.mac(now));
        challenge
    }

    /// Whether `challenge` is one of ours, issued at most
    /// `CHALLENGE_LIFETIME` ago, and after `after`.
    fn fresh(&self, challenge: Option<&[u8]>, now: u64, after: u64) -> bool {
        let Some((time, mac)) = challenge
            .filter(|c| c.len() == 8 + Self::MAC_LEN)
            .map(|c| c.split_at(8))
        else {
            return false;
        };
        let time = u64::from_be_bytes(time.try_into().unwrap());
        // compared in constant time
        let ours = aws_lc_rs::constant_time::verify_slices_are_equal(&self.mac(time), mac).is_ok();
        ours && time > after && time <= now && now - time <= CHALLENGE_LIFETIME
    }
}

/// `busy`, for too much at once.
fn busy(message: &str) -> Answer {
    Answer::Error {
        error: ErrorCode::Busy,
        message: Some(message.into()),
        time: None,
        retry_after: Some(BUSY_RETRY),
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    rand::fill(&mut out).expect("system randomness unavailable");
    out
}

impl<D: Directory> Server<D> {
    pub fn new(settings: Settings, ca: SigningKey, directory: D) -> Server<D> {
        let fingerprint = ca.public_key().fingerprint();
        assert!(
            settings
                .cas
                .iter()
                .any(|c| c.public_key.fingerprint() == fingerprint),
            "the signing CA must be among the CAs"
        );
        Server {
            settings,
            ca,
            directory,
            devices: BTreeMap::new(),
            keys: HashMap::new(),
            pending: HashMap::new(),
            codes: HashMap::new(),
            nonces: HashMap::new(),
            cleaned: 0,
            generation: 0,
            audit: Vec::new(),
            too_large: false,
            challenges: Challenges::new(),
        }
    }

    /// The audit log: when, and what.
    #[cfg(test)]
    pub fn audit(&self) -> &[(u64, String)] {
        &self.audit
    }

    /// The audit log's entries since the last call, e.g. to append to a
    /// file.
    pub fn take_audit(&mut self) -> Vec<(u64, String)> {
        std::mem::take(&mut self.audit)
    }

    /// What has to survive a restart: devices, enrollment codes and the
    /// network generation. Pending enrollments and nonces don't: an
    /// enrollment can be started again, and a request replayed after a
    /// restart can only repeat what it asked for.
    pub fn save(&self) -> Vec<u8> {
        fn prefixes(list: &[Prefix]) -> Value<'static> {
            Value::Array(
                list.iter()
                    .map(|p| Value::from(p.to_wire().to_vec()))
                    .collect(),
            )
        }
        fn texts(list: &[String]) -> Value<'_> {
            Value::Array(list.iter().map(|t| Value::from(t.as_str())).collect())
        }
        let devices = self.devices.iter().map(|(id, d)| {
            let mut fields = vec![
                ("id", Value::from(id.as_slice())),
                ("name", d.name.as_str().into()),
                ("platform", d.platform.as_str().into()),
                ("addresses", prefixes(&d.addresses)),
                ("groups", texts(&d.groups)),
                ("certificate", d.certificate.as_bytes().into()),
                (
                    "keys",
                    Value::Array(
                        d.keys
                            .iter()
                            .map(|(f, t)| Value::Array(vec![f.as_slice().into(), (*t).into()]))
                            .collect(),
                    ),
                ),
                ("generation", d.generation.into()),
                ("dirty", d.dirty.into()),
                (
                    "notices",
                    Value::Array(
                        d.notices
                            .iter()
                            .map(|n| {
                                Value::Array(vec![
                                    n.id.into(),
                                    n.time.into(),
                                    n.text.as_str().into(),
                                ])
                            })
                            .collect(),
                    ),
                ),
                ("next_notice", d.next_notice.into()),
                ("removed", d.removed.into()),
                // what a v0.2.2 server reads (and ignores); this one reads
                // `device_reauth` only (see `restore`)
                ("reauth", d.reauth.into()),
                ("device_reauth", d.reauth.into()),
            ];
            if let Some(user) = &d.user {
                fields.push(("user", user.as_str().into()));
            }
            if let Some((old, new)) = &d.renewal {
                fields.push((
                    "renewal",
                    Value::Array(vec![old.as_slice().into(), new.as_slice().into()]),
                ));
            }
            if let Some(at) = d.renewed_at {
                fields.push(("renewed_at", at.into()));
            }
            if let Some(bundle) = &d.bundle {
                fields.push(("bundle", bundle.as_bytes().into()));
            }
            if d.managed {
                fields.push(("managed", true.into()));
            }
            Value::map(fields)
        });
        let codes = self.codes.iter().map(|(code, g)| {
            let mut fields = vec![
                ("code", Value::from(code.as_str())),
                ("name", g.name.as_str().into()),
                ("groups", texts(&g.groups)),
                ("expires", g.expires.into()),
            ];
            if let Some(addresses) = &g.addresses {
                fields.push(("addresses", prefixes(addresses)));
            }
            Value::map(fields)
        });
        Value::map([
            ("version", 1u64.into()),
            ("generation", self.generation.into()),
            ("devices", Value::Array(devices.collect())),
            ("codes", Value::Array(codes.collect())),
        ])
        .encode()
    }

    /// Restore what `save` wrote, into a server without devices.
    pub fn restore(&mut self, bytes: &[u8]) -> Result<(), String> {
        let malformed = || "the server's state is malformed".to_owned();
        let value = Value::decode(bytes).ok_or_else(malformed)?;
        let f = value.fields().ok_or_else(malformed)?;
        if f.get("version").and_then(Value::as_uint::<u64>) != Some(1) {
            return Err("the server's state has an unknown version".into());
        }
        let prefixes = |v: &Value| -> Option<Vec<Prefix>> {
            v.as_array()?
                .iter()
                .map(|p| Prefix::from_wire(p.as_bytes()?))
                .collect()
        };
        let texts = |v: &Value| -> Option<Vec<String>> {
            v.as_array()?
                .iter()
                .map(|t| t.as_text().map(str::to_owned))
                .collect()
        };
        let fingerprint = |v: &Value| -> Option<Fingerprint> { v.as_bytes()?.try_into().ok() };
        let mut read = || -> Option<()> {
            self.generation = f.get("generation")?.as_uint()?;
            for device in f.get("devices")?.as_array()? {
                let d = device.fields()?;
                let id: DeviceId = d.get("id")?.as_bytes()?.try_into().ok()?;
                let certificate = Certificate::decode(d.get("certificate")?.as_bytes()?).ok()?;
                let keys = d
                    .get("keys")?
                    .as_array()?
                    .iter()
                    .map(|k| {
                        let k = k.as_array()?;
                        Some((fingerprint(k.first()?)?, k.get(1)?.as_uint()?))
                    })
                    .collect::<Option<Vec<_>>>()?;
                let renewal = match d.get("renewal") {
                    None => None,
                    Some(r) => {
                        let r = r.as_array()?;
                        Some((fingerprint(r.first()?)?, fingerprint(r.get(1)?)?))
                    }
                };
                let bundle = match d.get("bundle") {
                    None => None,
                    Some(b) => Some(SignedBundle::decode(b.as_bytes()?).ok()?),
                };
                let notices = d
                    .get("notices")?
                    .as_array()?
                    .iter()
                    .map(|n| {
                        let n = n.as_array()?;
                        Some(Notice {
                            id: n.first()?.as_uint()?,
                            time: n.get(1)?.as_uint()?,
                            text: n.get(2)?.as_text()?.to_owned(),
                        })
                    })
                    .collect::<Option<Vec<_>>>()?;
                let key = certificate.tbs().public_key.clone();
                for (f, _) in &keys {
                    self.keys.insert(*f, KeyUse::Replaced(id));
                }
                self.keys.insert(key.fingerprint(), KeyUse::Current(id));
                self.devices.insert(
                    id,
                    Device {
                        name: d.get("name")?.as_text()?.to_owned(),
                        platform: d.get("platform")?.as_text()?.to_owned(),
                        user: match d.get("user") {
                            None => None,
                            Some(u) => Some(u.as_text()?.to_owned()),
                        },
                        addresses: prefixes(d.get("addresses")?)?,
                        groups: texts(d.get("groups")?)?,
                        key,
                        certificate,
                        keys,
                        renewal,
                        renewed_at: match d.get("renewed_at") {
                            Some(at) => Some(at.as_uint()?),
                            None => None,
                        },
                        bundle,
                        generation: d.get("generation")?.as_uint()?,
                        dirty: d.get("dirty")?.as_bool()?,
                        notices,
                        next_notice: d.get("next_notice")?.as_uint()?,
                        removed: d.get("removed")?.as_bool()?,
                        // v0.2.2 set `reauth` on a device that asked while
                        // its user had to sign in, and cleared it only by
                        // the device's own Reauth, but never read it: the
                        // user's record decided. Devices whose user signed
                        // in again elsewhere still have it set, so a state
                        // without `device_reauth` starts without the flag
                        // (the user's record sets it again where it still
                        // applies, see `check_user`).
                        reauth: match d.get("device_reauth") {
                            Some(r) => r.as_bool()?,
                            None => false,
                        },
                        managed: match d.get("managed") {
                            Some(m) => m.as_bool()?,
                            None => false,
                        },
                    },
                );
            }
            for code in f.get("codes")?.as_array()? {
                let c = code.fields()?;
                self.codes.insert(
                    c.get("code")?.as_text()?.to_owned(),
                    Grant {
                        name: c.get("name")?.as_text()?.to_owned(),
                        groups: texts(c.get("groups")?)?,
                        addresses: match c.get("addresses") {
                            None => None,
                            Some(a) => Some(prefixes(a)?),
                        },
                        expires: c.get("expires")?.as_uint()?,
                    },
                );
            }
            Some(())
        };
        read().ok_or_else(malformed)
    }

    pub fn directory(&self) -> &D {
        &self.directory
    }

    pub fn directory_mut(&mut self) -> &mut D {
        &mut self.directory
    }

    /// Log `text`, and put it into the audit log.
    pub fn note(&mut self, now: u64, text: String) {
        self.log(now, text);
    }

    fn log(&mut self, now: u64, text: String) {
        log::info!(event = text.as_str(); "enrollment server");
        self.audit.push((now, text));
    }

    /// A new enrollment code for `grant`.
    pub fn create_code(&mut self, grant: Grant) -> String {
        let code = hex(&random::<12>());
        self.codes.insert(code.clone(), grant);
        code
    }

    /// Answer a SignedRequest.
    pub fn handle(&mut self, bytes: &[u8], ctx: &Context) -> Vec<u8> {
        let answer = self.answer(bytes, ctx);
        answer.encode_with(Some(&self.challenges.issue(ctx.now)))
    }

    fn answer(&mut self, bytes: &[u8], ctx: &Context) -> Answer {
        let Ok(request) = Request::verify(bytes) else {
            return Answer::error(ErrorCode::Malformed);
        };
        if request.server != self.settings.url {
            return Answer::error(ErrorCode::Malformed);
        }
        if request.time.abs_diff(ctx.now) > MAX_CLOCK_SKEW {
            return Answer::Error {
                error: ErrorCode::Time,
                message: None,
                time: Some(ctx.now),
                retry_after: None,
            };
        }
        if ctx.now != self.cleaned {
            self.cleaned = ctx.now;
            self.nonces.retain(|_, seen| {
                seen.retain(|&(_, at)| ctx.now.saturating_sub(at) <= NONCE_LIFETIME);
                !seen.is_empty()
            });
            self.pending
                .retain(|_, p| ctx.now.saturating_sub(p.started) <= PENDING_LIFETIME);
        }
        let fingerprint = request.key.fingerprint();
        if let Some(seen) = self.nonces.get(&fingerprint) {
            if seen.iter().any(|(nonce, _)| *nonce == request.nonce) {
                return Answer::error(ErrorCode::Replayed);
            }
            if seen.len() >= MAX_NONCES_PER_KEY {
                return busy("too many requests");
            }
        }
        let answer = self.dispatch(&request, ctx);
        // remembered once the key is known (a device's, or a pending
        // enrollment's, possibly this one's): requests from keys that stay
        // unknown take no memory, and replaying them does nothing
        if self.keys.contains_key(&fingerprint)
            || self.pending.values().any(|p| p.key == request.key)
        {
            self.nonces
                .entry(fingerprint)
                .or_default()
                .push((request.nonce, ctx.now));
        }
        answer
    }

    fn dispatch(&mut self, request: &Request, ctx: &Context) -> Answer {
        match &request.body {
            Body::Enroll {
                name,
                platform,
                code,
            } => self.enroll(request, name, platform, code.as_deref(), ctx),
            Body::Collect { enrollment, code } => {
                self.collect(request, enrollment, code.as_deref(), ctx)
            }
            Body::Config { serial } => self.config(request, *serial, ctx),
            Body::Renew { new_key } => self.renew(request, new_key, ctx),
            Body::Reauth => self.reauth(request, ctx),
        }
    }

    fn enroll(
        &mut self,
        request: &Request,
        name: &str,
        platform: &str,
        code: Option<&str>,
        ctx: &Context,
    ) -> Answer {
        // a key is only ever used for one device
        if self.keys.contains_key(&request.key.fingerprint()) {
            return Answer::error(ErrorCode::Malformed);
        }
        // the device chose them, and they end up in certificates, on
        // terminals and in the audit log: no control or invisible
        // formatting characters (newlines could forge audit lines)
        let printable = |text: &str| -> String {
            text.chars()
                .filter(|&c| !crate::util::text::escaped(c))
                .take(MAX_NAME)
                .collect()
        };
        let (name, platform) = (printable(name), printable(platform));
        if let Some(code) = code {
            let grant = match self.codes.get(code) {
                Some(grant) if ctx.now <= grant.expires => grant.clone(),
                _ => return Answer::error(ErrorCode::Code),
            };
            let id = self.create_device(
                grant.name.clone(),
                platform,
                None,
                grant.groups,
                grant.addresses,
                request.key.clone(),
                ctx.now,
            );
            // used up only once it worked
            return match id {
                Some(id) => {
                    self.codes.remove(code);
                    self.log(
                        ctx.now,
                        format!("{} enrolled with an enrollment code", grant.name),
                    );
                    self.ok(id, ctx.now)
                }
                None => Answer::error(ErrorCode::Internal),
            };
        }
        // one pending enrollment per key: a new one replaces the last,
        // which could otherwise make a second device with the same key
        self.pending.retain(|_, p| p.key != request.key);
        // anyone can start one: so many at once, and from one address
        let from_ip = || {
            self.pending
                .values()
                .filter(|p| matches!(p.kind, Kind::New { .. }) && p.ip == ctx.ip)
                .count()
        };
        let new = || {
            self.pending
                .values()
                .filter(|p| matches!(p.kind, Kind::New { .. }))
                .count()
        };
        if (ctx.ip.is_some() && from_ip() >= MAX_PENDING_PER_IP) || new() >= MAX_PENDING {
            crate::limited!(
                log::Level::Warn,
                ip:? = ctx.ip;
                "too many pending enrollments: answering busy"
            );
            return busy("too many enrollments in progress");
        }
        let id = random::<16>().to_vec();
        let url = self.sign_in_url(&id);
        self.pending.insert(
            id.clone(),
            Pending {
                kind: Kind::New { name, platform },
                key: request.key.clone(),
                started: ctx.now,
                ip: ctx.ip,
                sign_in: None,
                tries: 0,
            },
        );
        Answer::Pending {
            enrollment: id,
            url: Some(url),
        }
    }

    fn sign_in_url(&self, enrollment: &[u8]) -> String {
        format!(
            "{}/sign-in/{}",
            self.settings.url.trim_end_matches('/'),
            hex(enrollment)
        )
    }

    /// What the sign-in page shows about a pending enrollment.
    pub fn pending_info(&self, enrollment: &[u8], now: u64) -> Option<PendingInfo> {
        let pending = self
            .pending
            .get(enrollment)
            .filter(|p| now.saturating_sub(p.started) <= PENDING_LIFETIME)?;
        let (name, platform, reauth_of) = match &pending.kind {
            Kind::New { name, platform } => (name.clone(), platform.clone(), None),
            Kind::Reauth(id) => {
                let device = &self.devices[id];
                (
                    device.name.clone(),
                    device.platform.clone(),
                    device.user.clone(),
                )
            }
        };
        Some(PendingInfo {
            name,
            platform,
            started: pending.started,
            ip: pending.ip,
            reauth_of,
        })
    }

    /// A user signed in for a pending enrollment (whoever runs the server
    /// checked that they may enroll): the hand-back code to show them.
    pub fn signed_in(
        &mut self,
        enrollment: &[u8],
        user: User,
        now: u64,
    ) -> Result<String, SignInError> {
        let pending = self
            .pending
            .get_mut(enrollment)
            .filter(|p| now.saturating_sub(p.started) <= PENDING_LIFETIME)
            .ok_or(SignInError::Unknown)?;
        if let Kind::Reauth(id) = &pending.kind
            && self.devices[id].user.as_ref() != Some(&user.id)
        {
            return Err(SignInError::WrongUser);
        }
        let code = new_handback_code();
        pending.sign_in = Some(SignIn {
            user,
            code: code.clone(),
            expires: now + HANDBACK_LIFETIME,
        });
        Ok(code)
    }

    fn collect(
        &mut self,
        request: &Request,
        enrollment: &[u8],
        code: Option<&str>,
        ctx: &Context,
    ) -> Answer {
        let Some(pending) = self
            .pending
            .get_mut(enrollment)
            .filter(|p| p.key == request.key)
        else {
            return Answer::error(ErrorCode::Expired);
        };
        let matches = match (&pending.sign_in, code) {
            (Some(sign_in), Some(code)) => sign_in.code == code && ctx.now <= sign_in.expires,
            _ => false,
        };
        if !matches {
            pending.tries += 1;
            if pending.tries >= HANDBACK_TRIES {
                self.pending.remove(enrollment);
                return Answer::error(ErrorCode::Expired);
            }
            let left = HANDBACK_TRIES - pending.tries;
            return Answer::Error {
                error: ErrorCode::Code,
                message: Some(format!(
                    "Wrong code: {left} {} left.",
                    if left == 1 { "try" } else { "tries" }
                )),
                time: None,
                retry_after: None,
            };
        }
        let pending = self.pending.remove(enrollment).unwrap();
        let user = pending.sign_in.unwrap().user;
        match pending.kind {
            // a key is only ever used for one device
            Kind::New { .. } if self.keys.contains_key(&pending.key.fingerprint()) => {
                Answer::error(ErrorCode::Malformed)
            }
            Kind::New { name, platform } => {
                let user_id = user.id.clone();
                // one user can't take all of the network's addresses
                let devices = self
                    .devices
                    .values()
                    .filter(|d| !d.removed && d.user.as_ref() == Some(&user_id))
                    .count();
                if devices >= MAX_DEVICES_PER_USER {
                    self.log(
                        ctx.now,
                        format!(
                            "{} can't enroll {name}: already {devices} devices",
                            user.display
                        ),
                    );
                    return Answer::Error {
                        error: ErrorCode::Denied,
                        message: Some(format!(
                            "You have {devices} devices already, the most allowed: remove one \
                             first."
                        )),
                        time: None,
                        retry_after: None,
                    };
                }
                let groups = user.groups.clone();
                let Some(id) = self.create_device(
                    name.clone(),
                    platform.clone(),
                    Some(user_id.clone()),
                    groups,
                    None,
                    pending.key,
                    ctx.now,
                ) else {
                    return Answer::error(ErrorCode::Internal);
                };
                self.log(
                    ctx.now,
                    format!("{} enrolled {name} ({platform})", user.display),
                );
                self.notify_user(
                    &user_id,
                    id,
                    format!("New device {name} ({platform}) joined your account"),
                    ctx.now,
                );
                self.ok(id, ctx.now)
            }
            Kind::Reauth(id) => {
                let device = self.devices.get_mut(&id).unwrap();
                if device.removed || device.key != request.key {
                    return Answer::error(ErrorCode::Expired);
                }
                device.reauth = false;
                device.groups = user.groups;
                device.dirty = true;
                let name = device.name.clone();
                self.log(
                    ctx.now,
                    format!("{} signed in again for {name}", user.display),
                );
                self.ok(id, ctx.now)
            }
        }
    }

    /// Tell a user's other devices, through their bundles.
    fn notify_user(&mut self, user: &str, except: DeviceId, text: String, now: u64) {
        for (id, device) in &mut self.devices {
            if *id == except || device.removed || device.user.as_deref() != Some(user) {
                continue;
            }
            device.next_notice += 1;
            device.notices.push(Notice {
                id: device.next_notice,
                time: now,
                text: text.clone(),
            });
            let excess = device.notices.len().saturating_sub(MAX_NOTICES);
            device.notices.drain(..excess);
            device.dirty = true;
        }
    }

    /// The device a request's key belongs to, if it's its current key.
    /// Otherwise the answer: unknown, or removed (a replaced key).
    fn current(&mut self, request: &Request, ctx: &Context) -> Result<DeviceId, Answer> {
        // the server's own node never asks: its keys are only in its
        // process (and the server's state directory), so a request with
        // one comes from wherever they leaked to, e.g. the lighthouse's
        // sandboxed node; it must not get certificates for keys of its own
        if let Some(KeyUse::Current(id) | KeyUse::Replaced(id)) =
            self.keys.get(&request.key.fingerprint()).copied()
            && self.devices[&id].managed
        {
            crate::limited!(
                log::Level::Warn,
                device = self.devices[&id].name.as_str();
                "a request with a key of the server's own node: refused"
            );
            return Err(Answer::error(ErrorCode::Denied));
        }
        match self.keys.get(&request.key.fingerprint()).copied() {
            None => Err(Answer::error(ErrorCode::Unknown)),
            Some(KeyUse::Current(id)) if self.devices[&id].removed => Err(self.removed(id, ctx)),
            Some(KeyUse::Current(id)) => Ok(id),
            Some(KeyUse::Replaced(id)) => {
                // a retry of the renewal that replaced it is fine
                let device = &self.devices[&id];
                if let (Body::Renew { new_key }, Some((old, new))) = (&request.body, device.renewal)
                    && old == request.key.fingerprint()
                    && new == new_key.fingerprint()
                    && device.key == *new_key
                    && !device.removed
                {
                    return Err(self.ok(id, ctx.now));
                }
                // a removal needs a fresh request: one kept from before (or
                // dated ahead by an interceptor's forged `time` error, see
                // `Challenges`) only gets a challenge, and a real thief, who
                // has the key, then answers it. Fresh means since the last
                // renewal, too: an interceptor could hold back a request
                // signed just before it, with a challenge minutes old.
                let after = device.renewed_at.unwrap_or(0);
                if !device.removed
                    && !self
                        .challenges
                        .fresh(request.challenge.as_deref(), ctx.now, after)
                {
                    let name = device.name.clone();
                    self.log(
                        ctx.now,
                        format!(
                            "an old key of {name} was used without a fresh challenge: asked for one"
                        ),
                    );
                    return Err(Answer::error(ErrorCode::Challenge));
                }
                if !device.removed {
                    let name = device.name.clone();
                    let user = device.user.clone();
                    self.log(
                        ctx.now,
                        format!(
                            "an old key of {name} was used (key {}, from {}): a restored \
                             backup, or a stolen key; removed {name}",
                            hex(&request.key.fingerprint()),
                            ctx.ip.map_or("?".into(), |ip| ip.to_string())
                        ),
                    );
                    self.remove(id, ctx.now);
                    // the user's other devices tell them: it may be theft
                    if let Some(user) = user {
                        self.notify_user(
                            &user,
                            id,
                            format!(
                                "{name} was removed from the network: one of its old keys was \
                                 used, from a restored backup or a stolen key. Enroll it again \
                                 if it was yours"
                            ),
                            ctx.now,
                        );
                    }
                }
                Err(self.removed(id, ctx))
            }
        }
    }

    /// Whether the device's user may still be in the network (Config and
    /// Renew ask): the answer if not. Takes the user's current groups.
    ///
    /// Signing in again is per device: once the user has to, each of their
    /// devices does, and only its own Reauth clears that. Signing in for
    /// anything else (another device, say, or a link someone sent) admits
    /// the user again, but no device that was told to sign in: a stolen
    /// one stays out.
    fn check_user(&mut self, id: DeviceId, ctx: &Context) -> Option<Answer> {
        let user = self.devices[&id].user.clone()?;
        match self.directory.check(&user) {
            Check::Allowed { groups } if !self.devices[&id].reauth => {
                self.devices.get_mut(&id).unwrap().groups = groups;
                None
            }
            Check::Allowed { .. } => Some(Answer::Reauth {
                url: self.settings.url.clone(),
            }),
            Check::Reauth => {
                self.require_reauth(&user, ctx.now);
                Some(Answer::Reauth {
                    url: self.settings.url.clone(),
                })
            }
        }
    }

    /// `user` has to sign in again (the directory says so): on each of
    /// their devices, now, not only on those that ask while it does.
    pub fn require_reauth(&mut self, user: &str, now: u64) {
        let mut names = Vec::new();
        for device in self.devices.values_mut() {
            if device.user.as_deref() == Some(user) && !device.removed && !device.reauth {
                device.reauth = true;
                names.push(device.name.clone());
            }
        }
        for name in names {
            self.log(now, format!("{name} has to sign in again"));
        }
    }

    fn config(&mut self, request: &Request, serial: u64, ctx: &Context) -> Answer {
        let id = match self.current(request, ctx) {
            Ok(id) => id,
            Err(answer) => return answer,
        };
        if let Some(answer) = self.check_user(id, ctx) {
            return answer;
        }
        let device = &self.devices[&id];
        let current = device.bundle.as_ref().map_or(0, |b| b.bundle().serial);
        let stale = device.dirty
            || device.generation != self.generation
            || device.bundle.as_ref().is_none_or(|b| {
                let b = b.bundle();
                ctx.now >= b.issued_at + (b.expires - b.issued_at) / 2
            });
        if serial == current && !stale {
            return Answer::Unchanged;
        }
        self.ok(id, ctx.now)
    }

    fn renew(&mut self, request: &Request, new_key: &PublicKey, ctx: &Context) -> Answer {
        let id = match self.current(request, ctx) {
            Ok(id) => id,
            Err(answer) => return answer,
        };
        if self.keys.contains_key(&new_key.fingerprint()) {
            return Answer::error(ErrorCode::Malformed);
        }
        // not before `renew_after` (allowing for the device's clock), as
        // devices do: otherwise one device could renew in a loop, and as
        // each removed device's keys go on the blocklist, grow everyone's
        // bundles beyond what devices accept
        let renew_after = renew_after(&self.devices[&id].certificate);
        if ctx.now.saturating_add(MAX_CLOCK_SKEW) < renew_after {
            return Answer::Error {
                error: ErrorCode::Busy,
                message: Some("not time to renew yet".into()),
                time: None,
                retry_after: Some(renew_after - ctx.now),
            };
        }
        if let Some(answer) = self.check_user(id, ctx) {
            return answer;
        }
        if !self.replace_key(id, new_key, ctx.now) {
            return Answer::error(ErrorCode::Internal);
        }
        self.ok(id, ctx.now)
    }

    /// Give device `id` a certificate for `new_key`, replacing its key;
    /// false if the certificate can't be issued (logged).
    fn replace_key(&mut self, id: DeviceId, new_key: &PublicKey, now: u64) -> bool {
        let device = &self.devices[&id];
        let Some(certificate) = issue(
            &self.ca,
            &self.settings,
            &device.name,
            &device.addresses,
            &device.groups,
            new_key,
            now,
        ) else {
            let message = too_large(&device.name);
            self.log(now, message);
            return false;
        };
        let device = self.devices.get_mut(&id).unwrap();
        let old = device.key.fingerprint();
        device
            .keys
            .push((new_key.fingerprint(), certificate.tbs().not_after));
        // renewals are half a lifetime apart: older keys' certificates have
        // expired long ago, and need no blocklist entries anymore
        let excess = device.keys.len().saturating_sub(MAX_KEYS_PER_DEVICE);
        device.keys.drain(..excess);
        device.key = new_key.clone();
        device.certificate = certificate;
        device.renewal = Some((old, new_key.fingerprint()));
        device.renewed_at = Some(now);
        device.dirty = true;
        self.keys.insert(old, KeyUse::Replaced(id));
        self.keys.insert(new_key.fingerprint(), KeyUse::Current(id));
        true
    }

    /// A device for the server's own node (its lighthouse), with `key`,
    /// the first free addresses, and no groups. It's managed: the server
    /// renews it itself (`renew_managed`), and refuses requests with its
    /// keys. Every device gets a new bundle (with the node in it, once
    /// it's in the settings, see `add_lighthouse`). None if there's no
    /// free address, or the certificate can't be issued (logged).
    pub fn create_managed(
        &mut self,
        name: &str,
        platform: &str,
        key: PublicKey,
        now: u64,
    ) -> Option<DeviceId> {
        let id = self.create_device(
            name.into(),
            platform.into(),
            None,
            Vec::new(),
            None,
            key,
            now,
        )?;
        self.devices.get_mut(&id).unwrap().managed = true;
        self.generation += 1;
        Some(id)
    }

    /// The server's own node (see `create_managed`), unless removed.
    pub fn managed(&self) -> Option<DeviceId> {
        self.devices
            .iter()
            .find(|(_, d)| d.managed && !d.removed)
            .map(|(id, _)| *id)
    }

    /// Whether `id` is the server's own node.
    pub fn is_managed(&self, id: &DeviceId) -> bool {
        self.devices.get(id).is_some_and(|d| d.managed)
    }

    /// A managed device's current certificate.
    pub fn certificate(&self, id: &DeviceId) -> Option<&Certificate> {
        self.devices.get(id).map(|d| &d.certificate)
    }

    /// A new certificate for a managed device's `new_key`, whenever the
    /// server likes (no `renew_after`): false if it can't be issued.
    pub fn renew_managed(&mut self, id: DeviceId, new_key: &PublicKey, now: u64) -> bool {
        if !self.is_managed(&id) || self.keys.contains_key(&new_key.fingerprint()) {
            return false;
        }
        let renewed = self.replace_key(id, new_key, now);
        if renewed {
            let name = self.devices[&id].name.clone();
            self.log(
                now,
                format!(
                    "renewed {name} (the server's own), key {}",
                    hex(&new_key.fingerprint())
                ),
            );
        }
        renewed
    }

    /// Add a lighthouse at `address` (and a relay, with `relay`), reached
    /// at `endpoint`, to what bundles list: the server's own node.
    pub fn add_lighthouse(
        &mut self,
        address: Ipv6Addr,
        endpoint: String,
        relay: bool,
    ) -> Result<(), String> {
        let settings = &mut self.settings;
        if settings.hosts.iter().any(|(a, _)| *a == address) {
            return Err(format!(
                "hosts: the lighthouse's address {} is there already",
                address.to_canonical()
            ));
        }
        if !settings.lighthouses.contains(&address) {
            settings.lighthouses.push(address);
        }
        if relay && !settings.relays.contains(&address) {
            settings.relays.push(address);
        }
        settings.hosts.push((address, vec![endpoint]));
        settings.check()
    }

    /// The CAs every bundle lists.
    pub fn cas(&self) -> &[TrustAnchor] {
        &self.settings.cas
    }

    fn reauth(&mut self, request: &Request, ctx: &Context) -> Answer {
        let id = match self.current(request, ctx) {
            Ok(id) => id,
            Err(answer) => return answer,
        };
        if self.devices[&id].user.is_none() {
            return Answer::error(ErrorCode::Denied);
        }
        let enrollment = random::<16>().to_vec();
        let url = self.sign_in_url(&enrollment);
        self.pending.retain(|_, p| p.key != request.key);
        self.pending.insert(
            enrollment.clone(),
            Pending {
                kind: Kind::Reauth(id),
                key: request.key.clone(),
                started: ctx.now,
                ip: ctx.ip,
                sign_in: None,
                tries: 0,
            },
        );
        Answer::Pending {
            enrollment,
            url: Some(url),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn create_device(
        &mut self,
        name: String,
        platform: String,
        user: Option<String>,
        groups: Vec<String>,
        addresses: Option<Vec<Prefix>>,
        key: PublicKey,
        now: u64,
    ) -> Option<DeviceId> {
        let addresses = match addresses {
            // fixed by an enrollment code: unless a device has one already
            Some(addresses) => {
                if let Some(addr) = self.in_use(&addresses, now, false) {
                    self.log(
                        now,
                        format!("{name} can't enroll: its address {addr} is taken"),
                    );
                    return None;
                }
                addresses
            }
            None => {
                let Some(addresses) = self.allocate(now) else {
                    self.log(now, format!("no free address for {name}"));
                    return None;
                };
                addresses
            }
        };
        if !valid_addresses(&addresses) {
            return None;
        }
        let Some(certificate) = issue(
            &self.ca,
            &self.settings,
            &name,
            &addresses,
            &groups,
            &key,
            now,
        ) else {
            self.log(now, too_large(&name));
            return None;
        };
        let id = random::<16>();
        self.keys.insert(key.fingerprint(), KeyUse::Current(id));
        // what an audit needs to match the device to the network
        let listed: Vec<String> = addresses.iter().map(ToString::to_string).collect();
        self.log(
            now,
            format!(
                "new device {name}: ID {}, key {}, addresses {}",
                hex(&id),
                hex(&key.fingerprint()),
                listed.join(",")
            ),
        );
        self.devices.insert(
            id,
            Device {
                name,
                platform,
                user,
                addresses,
                groups,
                keys: vec![(key.fingerprint(), certificate.tbs().not_after)],
                key,
                certificate,
                renewal: None,
                renewed_at: None,
                bundle: None,
                generation: self.generation,
                dirty: true,
                notices: Vec::new(),
                next_notice: 0,
                removed: false,
                reauth: false,
                managed: false,
            },
        );
        Some(id)
    }

    /// The addresses devices have, and with `codes`, those unexpired
    /// enrollment codes fix. A removed device's addresses become free once
    /// its last certificate expired: nobody accepts them anymore.
    fn taken(&self, now: u64, codes: bool) -> std::collections::HashSet<IpAddr> {
        let devices = self
            .devices
            .values()
            .filter(|d| !d.removed || d.keys.iter().any(|&(_, until)| until >= now))
            .flat_map(|d| d.addresses.iter().map(|a| a.addr()));
        let codes = self
            .codes
            .values()
            .filter(|g| codes && now <= g.expires)
            .flat_map(|g| g.addresses.iter().flatten().map(|a| a.addr()));
        devices.chain(codes).collect()
    }

    /// The first of `addresses` that's taken (see `taken`), if any.
    pub fn in_use(&self, addresses: &[Prefix], now: u64, codes: bool) -> Option<IpAddr> {
        let taken = self.taken(now, codes);
        addresses
            .iter()
            .map(|a| a.addr())
            .find(|a| taken.contains(a))
    }

    /// One free address in each network: none a device has or an
    /// enrollment code fixes (see `taken`), nor one the settings name.
    fn allocate(&self, now: u64) -> Option<Vec<Prefix>> {
        let taken = self.taken(now, true);
        self.settings
            .networks
            .iter()
            .map(|network| {
                let settings = &self.settings;
                let known = |addr: IpAddr| {
                    let mapped = crate::util::prefix::to_mapped(addr);
                    settings.lighthouses.contains(&mapped)
                        || settings.relays.contains(&mapped)
                        || settings.hosts.iter().any(|(a, _)| *a == mapped)
                        || settings.reserved.iter().any(|r| r.contains(addr))
                };
                let addr = hosts(*network).find(|&addr| !known(addr) && !taken.contains(&addr))?;
                Prefix::new(addr, network.len())
            })
            .collect::<Option<Vec<_>>>()
            .filter(|a| !a.is_empty())
    }

    /// Remove a device: no more renewals, its keys on everyone's blocklist.
    pub fn remove(&mut self, id: DeviceId, now: u64) {
        if let Some(device) = self.devices.get_mut(&id)
            && !device.removed
        {
            device.removed = true;
            self.generation += 1;
            let name = device.name.clone();
            self.log(now, format!("removed {name}"));
        }
    }

    /// The devices, for the admin: ID, name, user, removed.
    pub fn devices(&self) -> impl Iterator<Item = (&DeviceId, &str, Option<&str>, bool)> {
        self.devices
            .iter()
            .map(|(id, d)| (id, d.name.as_str(), d.user.as_deref(), d.removed))
    }

    fn removed(&mut self, id: DeviceId, ctx: &Context) -> Answer {
        match self.bundle(id, ctx.now) {
            Some(bundle) => Answer::Removed {
                bundle: bundle.as_bytes().to_vec(),
            },
            None => Answer::error(ErrorCode::Internal),
        }
    }

    /// An answer with the device's bundle, Internal if it can't be issued.
    fn ok(&mut self, id: DeviceId, now: u64) -> Answer {
        match self.bundle(id, now) {
            Some(bundle) => Answer::Ok {
                bundle: bundle.as_bytes().to_vec(),
            },
            None => Answer::error(ErrorCode::Internal),
        }
    }

    /// The device's bundle: the current one if it's up to date, otherwise
    /// a new one. None if it would be beyond the limits devices accept
    /// (logged once until a bundle can be issued again).
    fn bundle(&mut self, id: DeviceId, now: u64) -> Option<SignedBundle> {
        let blocked = self.blocklist(now);
        let generation = self.generation;
        let device = self.devices.get_mut(&id).unwrap();
        if let Some(bundle) = &device.bundle {
            let b = bundle.bundle();
            let fresh = now < b.issued_at + (b.expires - b.issued_at) / 2;
            let removal_sent = device.removed && b.network.is_none();
            if (fresh && !device.dirty && device.generation == generation && !device.removed)
                || removal_sent
            {
                return Some(bundle.clone());
            }
        }
        let serial = device.bundle.as_ref().map_or(1, |b| b.bundle().serial + 1);
        let network = (!device.removed).then(|| Network {
            certificate: device.certificate.clone(),
            cas: self.settings.cas.clone(),
            blocked,
            lighthouses: self.settings.lighthouses.clone(),
            relays: self.settings.relays.clone(),
            hosts: self.settings.hosts.clone(),
            dns_forward: self.settings.dns_forward.clone(),
            renew_after: renew_after(&device.certificate),
            poll_interval: self.settings.poll_interval,
        });
        let bundle = SignedBundle::issue(
            Bundle {
                server: self.settings.url.clone(),
                device: id.to_vec(),
                serial,
                issued_at: now,
                expires: now + self.settings.bundle_lifetime,
                network,
                notices: device.notices.clone(),
            },
            &self.ca,
        );
        let bundle = match bundle {
            Ok(bundle) => bundle,
            Err(_) => {
                if !self.too_large {
                    self.too_large = true;
                    let blocked = self.blocklist(now).len();
                    self.log(
                        now,
                        format!(
                            "bundles can't be issued: larger than {} KiB or beyond the \
                             limits ({blocked} blocklist entries)",
                            MAX_BUNDLE >> 10
                        ),
                    );
                }
                return None;
            }
        };
        self.too_large = false;
        let device = self.devices.get_mut(&id).unwrap();
        device.bundle = Some(bundle.clone());
        device.generation = generation;
        device.dirty = false;
        Some(bundle)
    }

    /// The configured entries, and the keys of removed devices whose
    /// certificates haven't expired yet.
    pub fn blocklist(&self, now: u64) -> Vec<BlockedEntry> {
        let mut entries = self.settings.blocked.clone();
        for device in self.devices.values().filter(|d| d.removed) {
            for &(fingerprint, not_after) in &device.keys {
                if not_after >= now {
                    entries.push(BlockedEntry {
                        what: Blocked::Key(fingerprint),
                        not_after: Some(not_after),
                    });
                }
            }
        }
        entries
    }
}

/// When a device may renew `certificate`: halfway through its lifetime.
pub fn renew_after(certificate: &Certificate) -> u64 {
    let tbs = certificate.tbs();
    tbs.issued_at + (tbs.not_after - tbs.issued_at) / 2
}

/// The keys a device's record keeps (for the blocklist once it's
/// removed), newest first.
const MAX_KEYS_PER_DEVICE: usize = 4;

/// Devices a user may have at once (removed ones don't count).
const MAX_DEVICES_PER_USER: usize = 16;

/// A certificate, unless it would be too large (`MAX_CERTIFICATE_LEN`):
/// with too many groups, say.
fn issue(
    ca: &SigningKey,
    settings: &Settings,
    name: &str,
    addresses: &[Prefix],
    groups: &[String],
    key: &PublicKey,
    now: u64,
) -> Option<Certificate> {
    let tbs = Tbs {
        name: name.to_owned(),
        addresses: addresses.to_vec(),
        groups: groups.to_vec(),
        segments: Vec::new(),
        issued_at: now,
        not_after: now + settings.certificate_lifetime,
        public_key: key.clone(),
    };
    Certificate::fits(&tbs, Some(ca.public_key())).then(|| Certificate::issue(tbs, ca))
}

fn too_large(name: &str) -> String {
    format!(
        "no certificate for {name}: it would be larger than {} KiB (too many groups?)",
        MAX_CERTIFICATE_LEN >> 10
    )
}

/// The host addresses of a network, in order: neither the network's own
/// address nor (in IPv4) its broadcast address.
fn hosts(network: Prefix) -> Box<dyn Iterator<Item = IpAddr>> {
    let network = network.network();
    match network.addr() {
        IpAddr::V4(a) => {
            let base = a.to_bits();
            let size = 1u64 << (32 - network.len());
            Box::new(
                (1..size.saturating_sub(1))
                    .map(move |i| IpAddr::V4(Ipv4Addr::from_bits(base + i as u32))),
            )
        }
        IpAddr::V6(a) => {
            let base = a.to_bits();
            let size = 1u128.checked_shl(128 - u32::from(network.len()));
            let last = size.map_or(u128::MAX, |s| s - 1);
            Box::new((1..=last).map(move |i| IpAddr::V6(Ipv6Addr::from_bits(base + i))))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        enroll::message::{Expect, Networks, Signers},
        util::prefix::to_mapped,
    };

    const URL: &str = "https://weft.example.com";

    /// A directory that answers what the test says.
    struct Fake(bool);

    impl Directory for Fake {
        fn check(&mut self, _user: &str) -> Check {
            if self.0 {
                Check::Allowed {
                    groups: vec!["staff".into()],
                }
            } else {
                Check::Reauth
            }
        }
    }

    fn server() -> (Server<Fake>, TrustAnchor) {
        server_with(SigningKey::generate())
    }

    impl Server<Fake> {
        fn ca_copy(&self) -> SigningKey {
            SigningKey::from_seeds(self.ca.public_key().algorithm(), self.ca.seeds()).unwrap()
        }
    }

    fn server_with(ca: SigningKey) -> (Server<Fake>, TrustAnchor) {
        let anchor = TrustAnchor {
            public_key: ca.public_key().clone(),
            name: Some("net".into()),
            not_after: None,
        };
        let settings = Settings {
            url: URL.into(),
            cas: vec![anchor.clone()],
            networks: vec!["fd00::/64".parse().unwrap(), "10.0.0.0/24".parse().unwrap()],
            reserved: vec![],
            // short, so that renewals are due right away (see `renew`)
            certificate_lifetime: 400,
            bundle_lifetime: 3 * 86400,
            poll_interval: 3600,
            lighthouses: vec!["fd00::1".parse().unwrap()],
            relays: vec![],
            hosts: vec![("fd00::1".parse().unwrap(), vec!["192.0.2.1:4242".into()])],
            blocked: vec![],
            dns_forward: Vec::new(),
        };
        (Server::new(settings, ca, Fake(true)), anchor)
    }

    fn ctx(now: u64) -> Context {
        Context {
            now,
            ip: Some("192.0.2.9".parse().unwrap()),
        }
    }

    fn send(
        server: &mut Server<Fake>,
        key: &SigningKey,
        new_key: Option<&SigningKey>,
        body: Body,
        now: u64,
    ) -> Answer {
        let mut request = Request::new(URL, now, key.public_key(), body);
        let bytes = server.handle(&request.sign(key, new_key), &ctx(now));
        match Answer::decode_with(&bytes).unwrap() {
            // as a client does: once more, with the challenge
            (
                Answer::Error {
                    error: ErrorCode::Challenge,
                    ..
                },
                challenge,
            ) => {
                request.challenge = challenge;
                request.nonce = random();
                Answer::decode(&server.handle(&request.sign(key, new_key), &ctx(now))).unwrap()
            }
            (answer, _) => answer,
        }
    }

    fn user(id: &str) -> User {
        User {
            id: id.into(),
            display: format!("{id}@example.com"),
            groups: vec!["staff".into()],
        }
    }

    fn enroll_body() -> Body {
        Body::Enroll {
            name: "laptop".into(),
            platform: "linux".into(),
            code: None,
        }
    }

    /// Enroll by signing in as `user`; the device's first bundle.
    fn enroll(server: &mut Server<Fake>, key: &SigningKey, user_id: &str) -> SignedBundle {
        let answer = enroll_at(server, key, user_id, 100);
        let Answer::Ok { bundle } = answer else {
            panic!("{answer:?}")
        };
        SignedBundle::decode(&bundle).unwrap()
    }

    /// Enroll by signing in as `user`, starting at `t`: the last answer.
    fn enroll_at(server: &mut Server<Fake>, key: &SigningKey, user_id: &str, t: u64) -> Answer {
        let Answer::Pending {
            enrollment,
            url: Some(url),
        } = send(server, key, None, enroll_body(), t)
        else {
            panic!()
        };
        assert!(url.starts_with(URL));
        let code = server
            .signed_in(&enrollment, user(user_id), t + 10)
            .unwrap();
        send(
            server,
            key,
            None,
            Body::Collect {
                enrollment,
                code: Some(code),
            },
            t + 20,
        )
    }

    /// A key has one pending enrollment at a time, and makes one device.
    #[test]
    fn one_key_one_pending_enrollment() {
        let (mut server, _) = server();
        let key = SigningKey::generate();
        let start = |server: &mut Server<Fake>, t| {
            let Answer::Pending { enrollment, .. } = send(server, &key, None, enroll_body(), t)
            else {
                panic!()
            };
            enrollment
        };
        let first = start(&mut server, 100);
        let second = start(&mut server, 101);
        assert!(server.pending_info(&first, 102).is_none());
        let code = server.signed_in(&second, user("alice"), 103).unwrap();
        let answer = send(
            &mut server,
            &key,
            None,
            Body::Collect {
                enrollment: second,
                code: Some(code),
            },
            104,
        );
        assert!(matches!(answer, Answer::Ok { .. }), "{answer:?}");
    }

    #[test]
    fn users_have_a_limited_number_of_devices() {
        let (mut server, _) = server();
        for _ in 0..MAX_DEVICES_PER_USER {
            enroll(&mut server, &SigningKey::generate(), "alice");
        }
        let answer = enroll_at(&mut server, &SigningKey::generate(), "alice", 100);
        assert!(
            matches!(
                answer,
                Answer::Error {
                    error: ErrorCode::Denied,
                    ..
                }
            ),
            "{answer:?}"
        );
        // others still can, and alice once she removed one
        enroll(&mut server, &SigningKey::generate(), "bob");
        let id = *server
            .devices()
            .find(|(_, _, user, _)| *user == Some("alice"))
            .unwrap()
            .0;
        server.remove(id, 130);
        enroll(&mut server, &SigningKey::generate(), "alice");
    }

    /// A removed device's addresses are free again once its certificate
    /// expired, and not before.
    #[test]
    fn removed_devices_free_their_addresses_once_expired() {
        let (mut server, _) = server();
        let address = |bundle: &SignedBundle| {
            bundle
                .bundle()
                .network
                .as_ref()
                .unwrap()
                .certificate
                .tbs()
                .address()
        };
        let first = enroll(&mut server, &SigningKey::generate(), "alice");
        let id = *server.devices().next().unwrap().0;
        server.remove(id, 130);
        // still valid (certificates live 400 s here): another address
        let Answer::Ok { bundle } = enroll_at(&mut server, &SigningKey::generate(), "bob", 200)
        else {
            panic!()
        };
        let second = SignedBundle::decode(&bundle).unwrap();
        assert_ne!(address(&second), address(&first));
        // expired: the same one
        let Answer::Ok { bundle } = enroll_at(&mut server, &SigningKey::generate(), "carol", 1000)
        else {
            panic!()
        };
        let third = SignedBundle::decode(&bundle).unwrap();
        assert_eq!(address(&third), address(&first));
    }

    fn check(bundle: &SignedBundle, anchor: &TrustAnchor, key: &SigningKey, serial: Option<u64>) {
        let cas = [anchor.clone()];
        let keys = [key.public_key()];
        bundle
            .check(&Expect {
                cas: Signers::These(&cas),
                server: URL,
                device: None,
                serial,
                keys: &keys,
                now: 100,
                networks: Networks::Private,
            })
            .unwrap();
    }

    #[test]
    fn enrolls_by_signing_in() {
        let (mut server, anchor) = server();
        let key = SigningKey::generate();
        let bundle = enroll(&mut server, &key, "alice");
        check(&bundle, &anchor, &key, None);
        let network = bundle.bundle().network.as_ref().unwrap();
        let tbs = network.certificate.tbs();
        // fd00::1 is the lighthouse's
        assert_eq!(tbs.addresses[0].to_string(), "fd00::2/64");
        assert_eq!(tbs.addresses[1].to_string(), "10.0.0.1/24");
        assert_eq!(tbs.groups, ["staff"]);
        assert_eq!(network.lighthouses.len(), 1);

        // the second device gets the next addresses, and the first one a
        // notice
        let second = SigningKey::generate();
        let bundle2 = enroll(&mut server, &second, "alice");
        let tbs2 = bundle2.bundle().network.as_ref().unwrap().certificate.tbs();
        assert_eq!(tbs2.addresses[0].to_string(), "fd00::3/64");
        let Answer::Ok { bundle: update } =
            send(&mut server, &key, None, Body::Config { serial: 1 }, 130)
        else {
            panic!()
        };
        let update = SignedBundle::decode(&update).unwrap();
        assert_eq!(update.bundle().serial, 2);
        assert!(update.bundle().notices[0].text.contains("laptop (linux)"));
        // then nothing changes
        assert_eq!(
            send(&mut server, &key, None, Body::Config { serial: 2 }, 140),
            Answer::Unchanged
        );
    }

    #[test]
    fn wrong_handback_codes() {
        let (mut server, _) = server();
        let key = SigningKey::generate();
        let Answer::Pending { enrollment, .. } = send(&mut server, &key, None, enroll_body(), 100)
        else {
            panic!()
        };
        // before signing in, any code is wrong
        let collect = |server: &mut Server<Fake>, code: &str, now| {
            send(
                server,
                &key,
                None,
                Body::Collect {
                    enrollment: enrollment.clone(),
                    code: Some(code.into()),
                },
                now,
            )
        };
        assert!(matches!(
            collect(&mut server, "AAAAAA", 101),
            Answer::Error {
                error: ErrorCode::Code,
                ..
            }
        ));
        let code = server.signed_in(&enrollment, user("bob"), 102).unwrap();
        // another key can't use the code
        let thief = SigningKey::generate();
        let stolen = send(
            &mut server,
            &thief,
            None,
            Body::Collect {
                enrollment: enrollment.clone(),
                code: Some(code.clone()),
            },
            103,
        );
        assert_eq!(stolen, Answer::error(ErrorCode::Expired));
        for now in 104..107 {
            assert!(matches!(
                collect(&mut server, "AAAAAA", now),
                Answer::Error {
                    error: ErrorCode::Code,
                    ..
                }
            ));
        }
        // the fifth wrong code cancels the enrollment
        assert_eq!(
            collect(&mut server, "AAAAAA", 107),
            Answer::error(ErrorCode::Expired)
        );
        assert_eq!(
            collect(&mut server, &code, 108),
            Answer::error(ErrorCode::Expired)
        );
    }

    #[test]
    fn enrolls_with_a_code() {
        let (mut server, anchor) = server();
        let code = server.create_code(Grant {
            name: "printer".into(),
            groups: vec!["devices".into()],
            addresses: Some(vec!["fd00::99/64".parse().unwrap()]),
            expires: 1000,
        });
        let key = SigningKey::generate();
        let body = |code: &str| Body::Enroll {
            name: "x".into(),
            platform: "linux".into(),
            code: Some(code.into()),
        };
        let Answer::Ok { bundle } = send(&mut server, &key, None, body(&code), 100) else {
            panic!()
        };
        let bundle = SignedBundle::decode(&bundle).unwrap();
        check(&bundle, &anchor, &key, None);
        let tbs = bundle.bundle().network.as_ref().unwrap().certificate.tbs();
        assert_eq!(tbs.name, "printer");
        assert_eq!(tbs.addresses[0].to_string(), "fd00::99/64");
        // used up
        let other = SigningKey::generate();
        assert_eq!(
            send(&mut server, &other, None, body(&code), 101),
            Answer::error(ErrorCode::Code)
        );
    }

    /// The server's own node: the first free addresses (fd00::1 is a
    /// configured lighthouse), no groups, in every bundle once added,
    /// renewed by the server alone, and kept over a restart.
    #[test]
    fn managed_node() {
        let (mut server, _) = server();
        let device = SigningKey::generate();
        let before = enroll(&mut server, &device, "u1");
        let key = SigningKey::generate();
        let id = server
            .create_managed("lighthouse", "own", key.public_key().clone(), 200)
            .unwrap();
        assert_eq!(server.managed(), Some(id));
        let tbs = server.certificate(&id).unwrap().tbs().clone();
        assert_eq!(tbs.addresses[0].to_string(), "fd00::3/64");
        assert_eq!(tbs.addresses[1].to_string(), "10.0.0.2/24");
        assert!(tbs.groups.is_empty());
        let address = to_mapped(tbs.addresses[0].addr());
        server
            .add_lighthouse(address, "weft.example.com:4242".into(), true)
            .unwrap();
        // once more: the hosts entry is there
        assert!(server.add_lighthouse(address, "x:1".into(), false).is_err());
        // the devices' next poll gets it (a new generation)
        let serial = before.bundle().serial;
        let Answer::Ok { bundle } = send(&mut server, &device, None, Body::Config { serial }, 300)
        else {
            panic!()
        };
        let bundle = SignedBundle::decode(&bundle).unwrap();
        let network = bundle.bundle().network.as_ref().unwrap();
        assert!(network.lighthouses.contains(&address));
        assert_eq!(network.relays, vec![address]);
        assert!(
            network
                .hosts
                .iter()
                .any(|(a, e)| *a == address && e == &["weft.example.com:4242".to_string()])
        );
        // its keys get nothing over the protocol, not even a renewal
        let new = SigningKey::generate();
        assert_eq!(
            send(
                &mut server,
                &key,
                Some(&new),
                Body::Renew {
                    new_key: new.public_key().clone()
                },
                400
            ),
            Answer::error(ErrorCode::Denied)
        );
        assert_eq!(
            send(&mut server, &key, None, Body::Config { serial: 0 }, 400),
            Answer::error(ErrorCode::Denied)
        );
        // the server renews it whenever it likes, never to a known key
        assert!(!server.renew_managed(id, device.public_key(), 400));
        assert!(server.renew_managed(id, new.public_key(), 400));
        assert_eq!(
            server.certificate(&id).unwrap().tbs().public_key,
            *new.public_key()
        );
        assert_eq!(
            server.certificate(&id).unwrap().tbs().addresses,
            tbs.addresses
        );
        // the old key is refused too, and removes nothing
        assert_eq!(
            send(&mut server, &key, None, Body::Config { serial: 0 }, 401),
            Answer::error(ErrorCode::Denied)
        );
        assert_eq!(server.managed(), Some(id));
        // not for other devices
        let device_id = *server.devices().find(|(i, ..)| **i != id).unwrap().0;
        assert!(!server.is_managed(&device_id));
        assert!(!server.renew_managed(device_id, SigningKey::generate().public_key(), 400));

        let (mut restored, _) = server_with(server.ca_copy());
        restored.restore(&server.save()).unwrap();
        assert_eq!(restored.managed(), Some(id));
        assert_eq!(
            send(&mut restored, &new, None, Body::Config { serial: 0 }, 402),
            Answer::error(ErrorCode::Denied)
        );
        // removed: no longer the server's node, its keys blocked
        restored.remove(id, 403);
        assert_eq!(restored.managed(), None);
        let blocked = restored.blocklist(403);
        assert!(
            blocked
                .iter()
                .any(|b| b.what == Blocked::Key(new.public_key().fingerprint()))
        );
    }

    /// Groups that make the certificate too large: no certificate, and the
    /// audit log says why.
    #[test]
    fn too_large_certificates_are_refused() {
        let (mut server, _) = server();
        let code = server.create_code(Grant {
            name: "printer".into(),
            groups: (0..3000).map(|i| format!("group-{i:04}")).collect(),
            addresses: None,
            expires: 1000,
        });
        let body = Body::Enroll {
            name: "x".into(),
            platform: "linux".into(),
            code: Some(code),
        };
        let key = SigningKey::generate();
        assert_eq!(
            send(&mut server, &key, None, body, 100),
            Answer::error(ErrorCode::Internal)
        );
        let (_, last) = server.audit().last().unwrap();
        assert!(last.contains("larger than 32 KiB"), "{last}");
    }

    /// Dec 14 review #8: addresses an enrollment code fixes aren't handed
    /// out to others, and a code whose address a device has enrolls
    /// nothing, and isn't used up by that.
    #[test]
    fn fixed_addresses_dont_collide() {
        let (mut server, _) = server();
        enroll(&mut server, &SigningKey::generate(), "alice");
        let alice: Vec<Prefix> = server.devices.values().next().unwrap().addresses.clone();
        assert_eq!(alice[0].to_string(), "fd00::2/64");
        let fixed: Vec<Prefix> = vec![
            "fd00::3/64".parse().unwrap(),
            "10.0.0.2/24".parse().unwrap(),
        ];
        server.create_code(Grant {
            name: "printer".into(),
            groups: vec![],
            addresses: Some(fixed.clone()),
            expires: 1000,
        });
        assert_eq!(server.in_use(&fixed, 100, true), Some(fixed[0].addr()));
        assert_eq!(server.in_use(&fixed, 100, false), None);
        assert_eq!(server.in_use(&alice, 100, false), Some(alice[0].addr()));
        // the next allocation skips the code's addresses
        enroll(&mut server, &SigningKey::generate(), "bob");
        let bob = server
            .devices
            .values()
            .find(|d| d.user.as_deref() == Some("bob"))
            .unwrap();
        assert!(
            bob.addresses
                .iter()
                .all(|a| !fixed.iter().any(|f| f.addr() == a.addr()))
        );
        // a code fixing alice's address: nothing enrolls, the code stays
        let code = server.create_code(Grant {
            name: "clash".into(),
            groups: vec![],
            addresses: Some(alice.clone()),
            expires: 1000,
        });
        let body = || Body::Enroll {
            name: "x".into(),
            platform: "linux".into(),
            code: Some(code.clone()),
        };
        for at in [200, 201] {
            assert_eq!(
                send(&mut server, &SigningKey::generate(), None, body(), at),
                Answer::error(ErrorCode::Internal)
            );
        }
        let (_, last) = server.audit().last().unwrap();
        assert!(last.contains("is taken"), "{last}");
    }

    /// Dec 14 review #6: a device's name and platform lose control and
    /// invisible formatting characters.
    #[test]
    fn names_are_printable() {
        let (mut server, _) = server();
        let body = Body::Enroll {
            name: "lap\ntop\u{202e}\u{1b}[2J".into(),
            platform: "li\rnux".into(),
            code: None,
        };
        assert!(matches!(
            send(&mut server, &SigningKey::generate(), None, body, 100),
            Answer::Pending { .. }
        ));
        let Kind::New { name, platform } = &server.pending.values().next().unwrap().kind else {
            panic!()
        };
        assert_eq!((name.as_str(), platform.as_str()), ("laptop[2J", "linux"));
    }

    /// Dec 14 review #5: anyone can start enrollments, but not unboundedly
    /// many from one address, and fresh keys' nonces aren't kept.
    #[test]
    fn enrollments_and_nonces_are_bounded() {
        let (mut server, _) = server();
        for _ in 0..MAX_PENDING_PER_IP {
            assert!(matches!(
                send(
                    &mut server,
                    &SigningKey::generate(),
                    None,
                    enroll_body(),
                    100
                ),
                Answer::Pending { .. }
            ));
        }
        let answer = send(
            &mut server,
            &SigningKey::generate(),
            None,
            enroll_body(),
            100,
        );
        assert!(
            matches!(
                answer,
                Answer::Error {
                    error: ErrorCode::Busy,
                    retry_after: Some(BUSY_RETRY),
                    ..
                }
            ),
            "{answer:?}"
        );
        // only the pending ones' nonces are kept
        let kept = |server: &Server<_>| server.nonces.values().map(Vec::len).sum::<usize>();
        assert_eq!(kept(&server), MAX_PENDING_PER_IP);
        send(
            &mut server,
            &SigningKey::generate(),
            None,
            Body::Config { serial: 1 },
            100,
        );
        assert_eq!(kept(&server), MAX_PENDING_PER_IP);
        // from another address it works, and once they expired, again
        let other = Context {
            now: 100,
            ip: Some("192.0.2.10".parse().unwrap()),
        };
        let key = SigningKey::generate();
        let request = Request::new(URL, 100, key.public_key(), enroll_body()).sign(&key, None);
        assert!(matches!(
            Answer::decode(&server.handle(&request, &other)).unwrap(),
            Answer::Pending { .. }
        ));
        let later = 101 + PENDING_LIFETIME;
        assert!(matches!(
            send(
                &mut server,
                &SigningKey::generate(),
                None,
                enroll_body(),
                later
            ),
            Answer::Pending { .. }
        ));
    }

    /// Dec 18 review: a pending enrollment's key (anyone can make one) can
    /// fill only its own share of the nonces, not everyone's.
    #[test]
    fn nonces_are_limited_per_key() {
        let (mut server, _) = server();
        let device = SigningKey::generate();
        enroll(&mut server, &device, "alice");
        let attacker = SigningKey::generate();
        assert!(matches!(
            send(&mut server, &attacker, None, enroll_body(), 130),
            Answer::Pending { .. }
        ));
        let busy = |answer: &Answer| {
            matches!(
                answer,
                Answer::Error {
                    error: ErrorCode::Busy,
                    ..
                }
            )
        };
        let config = Body::Config { serial: 1 };
        for _ in 1..MAX_NONCES_PER_KEY {
            let answer = send(&mut server, &attacker, None, config.clone(), 130);
            assert!(!busy(&answer), "{answer:?}");
        }
        let answer = send(&mut server, &attacker, None, config.clone(), 130);
        assert!(busy(&answer), "{answer:?}");
        // the device isn't affected
        let answer = send(&mut server, &device, None, config.clone(), 130);
        assert!(!busy(&answer), "{answer:?}");
        // and the attacker's own limit ends with its nonces' lifetime
        let later = 131 + NONCE_LIFETIME;
        let answer = send(&mut server, &attacker, None, config, later);
        assert!(!busy(&answer), "{answer:?}");
    }

    #[test]
    fn settings_beyond_the_list_limits_are_refused() {
        let (mut server, _) = server();
        assert_eq!(server.settings.check(), Ok(()));
        server.settings.lighthouses = vec!["fd00::1".parse().unwrap(); MAX_ADDRESSES + 1];
        assert_eq!(
            server.settings.check(),
            Err("lighthouses: 9 entries, at most 8".into())
        );
        server.settings.lighthouses.clear();
        server.settings.hosts[0].1 = vec!["192.0.2.1:4242".into(); MAX_ENDPOINTS + 1];
        assert!(
            server
                .settings
                .check()
                .unwrap_err()
                .starts_with("endpoints of a host")
        );
    }

    /// A blocklist beyond what bundles can carry (the keys of removed
    /// devices, say) makes the server answer Internal, logged once, and
    /// never panic; bundles come back once it shrinks.
    #[test]
    fn bundles_beyond_the_limits_are_refused() {
        let (mut server, _) = server();
        let key = SigningKey::generate();
        enroll(&mut server, &key, "alice");
        let entries = (0..30_000u32).map(|i| {
            let mut fingerprint = [0; 32];
            fingerprint[..4].copy_from_slice(&i.to_be_bytes());
            BlockedEntry {
                what: Blocked::Key(fingerprint),
                not_after: Some(u64::MAX / 2),
            }
        });
        server.settings.blocked.extend(entries);
        server.generation += 1;
        let logged = server.audit().len();
        for serial in [1, 1] {
            assert_eq!(
                send(&mut server, &key, None, Body::Config { serial }, 130),
                Answer::error(ErrorCode::Internal)
            );
        }
        assert_eq!(server.audit().len(), logged + 1);
        let (_, last) = server.audit().last().unwrap();
        assert!(last.contains("30000 blocklist entries"), "{last}");
        server.settings.blocked.truncate(10);
        let answer = send(&mut server, &key, None, Body::Config { serial: 1 }, 140);
        assert!(matches!(answer, Answer::Ok { .. }), "{answer:?}");
    }

    /// Renew only from `renew_after` on (allowing for the device's clock):
    /// earlier ones are told when to come back.
    #[test]
    fn renewals_wait_for_renew_after() {
        let (mut server, _) = server();
        server.settings.certificate_lifetime = 30 * 86400;
        let key = SigningKey::generate();
        let bundle = enroll(&mut server, &key, "alice");
        let renew_after = bundle.bundle().network.as_ref().unwrap().renew_after;
        let new_key = SigningKey::generate();
        let renew = Body::Renew {
            new_key: new_key.public_key().clone(),
        };
        let early = renew_after - MAX_CLOCK_SKEW - 10;
        let answer = send(&mut server, &key, Some(&new_key), renew.clone(), early);
        let Answer::Error {
            error: ErrorCode::Busy,
            retry_after: Some(after),
            ..
        } = answer
        else {
            panic!("{answer:?}")
        };
        assert_eq!(early + after, renew_after);
        // within the clock skew, it's time
        let answer = send(&mut server, &key, Some(&new_key), renew, early + 20);
        assert!(matches!(answer, Answer::Ok { .. }), "{answer:?}");
    }

    /// A device's record keeps its newest keys only, so a removed device
    /// adds at most that many entries to the blocklist.
    #[test]
    fn removed_devices_block_their_newest_keys() {
        let (mut server, _) = server();
        let mut key = SigningKey::generate();
        enroll(&mut server, &key, "alice");
        for i in 0..6 {
            let new_key = SigningKey::generate();
            let renew = Body::Renew {
                new_key: new_key.public_key().clone(),
            };
            let answer = send(&mut server, &key, Some(&new_key), renew, 200 + i);
            assert!(matches!(answer, Answer::Ok { .. }), "{answer:?}");
            key = new_key;
        }
        let id = *server.devices().next().unwrap().0;
        server.remove(id, 210);
        let blocked = server.blocklist(210);
        assert_eq!(blocked.len(), MAX_KEYS_PER_DEVICE);
        let newest = Blocked::Key(key.public_key().fingerprint());
        assert!(blocked.iter().any(|b| b.what == newest));
    }

    #[test]
    fn renews_with_a_new_key_and_detects_old_keys() {
        let (mut server, anchor) = server();
        let key = SigningKey::generate();
        enroll(&mut server, &key, "alice");
        // another of alice's devices
        enroll(&mut server, &SigningKey::generate(), "alice");
        let new_key = SigningKey::generate();
        let renew = Body::Renew {
            new_key: new_key.public_key().clone(),
        };
        let Answer::Ok { bundle } = send(&mut server, &key, Some(&new_key), renew.clone(), 200)
        else {
            panic!()
        };
        let bundle = SignedBundle::decode(&bundle).unwrap();
        check(&bundle, &anchor, &new_key, Some(1));
        // a retry (the answer got lost) gets the same certificate
        let Answer::Ok { bundle: again } = send(&mut server, &key, Some(&new_key), renew, 201)
        else {
            panic!()
        };
        let again = SignedBundle::decode(&again).unwrap();
        assert_eq!(
            again.bundle().network.as_ref().unwrap().certificate,
            bundle.bundle().network.as_ref().unwrap().certificate
        );
        // the new key works
        assert_eq!(
            send(
                &mut server,
                &new_key,
                None,
                Body::Config {
                    serial: bundle.bundle().serial
                },
                202
            ),
            Answer::Unchanged
        );
        // the old key, used for anything else, removes the device
        let answer = send(&mut server, &key, None, Body::Config { serial: 1 }, 203);
        let Answer::Removed { bundle: removal } = answer else {
            panic!("{answer:?}")
        };
        let removal = SignedBundle::decode(&removal).unwrap();
        assert!(removal.bundle().network.is_none());
        assert!(matches!(
            send(&mut server, &new_key, None, Body::Config { serial: 2 }, 204),
            Answer::Removed { .. }
        ));
        assert!(server.audit().iter().any(|(_, t)| t.contains("old key")));
        // alice hears of it on her other device
        assert!(server.devices.values().any(|d| {
            !d.removed
                && d.notices
                    .iter()
                    .any(|n| n.text.contains("old keys was used"))
        }));
        // and both keys are blocked for everyone else
        let other = SigningKey::generate();
        let bundle = enroll(&mut server, &other, "bob");
        let blocklist = bundle.bundle().network.as_ref().unwrap().blocklist();
        assert!(blocklist.keys.contains(&key.public_key().fingerprint()));
        assert!(blocklist.keys.contains(&new_key.public_key().fingerprint()));
    }

    /// Dec 16 review #7: an interceptor forges a `time` error weeks ahead,
    /// keeps the request the device signs with that time, and replays it
    /// once the device renewed. The request's challenge is stale by then:
    /// the server asks for a fresh one instead of removing the device.
    #[test]
    fn a_replayed_old_key_request_doesnt_remove_the_device() {
        let (mut server, _) = server();
        let key = SigningKey::generate();
        enroll(&mut server, &key, "alice");
        let later = 100 + 14 * 24 * 3600;
        // the device's latest challenge, from a genuine answer
        let request = Request::new(URL, 100, key.public_key(), Body::Config { serial: 1 });
        let (_, challenge) =
            Answer::decode_with(&server.handle(&request.sign(&key, None), &ctx(100))).unwrap();
        let mut kept = Request::new(URL, later, key.public_key(), Body::Config { serial: 1 });
        kept.challenge = challenge;
        let kept = kept.sign(&key, None);
        // the device renews (at renew_after)
        let new_key = SigningKey::generate();
        let renew = Body::Renew {
            new_key: new_key.public_key().clone(),
        };
        let at = later - 3600;
        assert!(matches!(
            send(&mut server, &key, Some(&new_key), renew, at),
            Answer::Ok { .. }
        ));
        let answer = Answer::decode(&server.handle(&kept, &ctx(later))).unwrap();
        assert!(
            matches!(
                answer,
                Answer::Error {
                    error: ErrorCode::Challenge,
                    ..
                }
            ),
            "{answer:?}"
        );
        assert!(matches!(
            send(
                &mut server,
                &new_key,
                None,
                Body::Config { serial: 2 },
                later
            ),
            Answer::Ok { .. } | Answer::Unchanged
        ));
        // a thief with the old key answers the challenge, and is caught
        assert!(matches!(
            send(
                &mut server,
                &key,
                None,
                Body::Config { serial: 1 },
                later + 1
            ),
            Answer::Removed { .. }
        ));
    }

    /// Dec 14 review #3, with challenges: an interceptor holds back a
    /// request signed with the old key and a challenge from just before
    /// the renewal, and delivers it right after: no removal.
    #[test]
    fn a_request_from_before_the_renewal_doesnt_remove_the_device() {
        let (mut server, _) = server();
        let key = SigningKey::generate();
        enroll(&mut server, &key, "alice");
        let at = 100 + 86400;
        let request = Request::new(URL, at, key.public_key(), Body::Config { serial: 1 });
        let (_, challenge) =
            Answer::decode_with(&server.handle(&request.sign(&key, None), &ctx(at))).unwrap();
        let mut kept = Request::new(URL, at + 1, key.public_key(), Body::Config { serial: 1 });
        kept.challenge = challenge;
        let kept = kept.sign(&key, None);
        let new_key = SigningKey::generate();
        let renew = Body::Renew {
            new_key: new_key.public_key().clone(),
        };
        assert!(matches!(
            send(&mut server, &key, Some(&new_key), renew, at + 1),
            Answer::Ok { .. }
        ));
        let answer = Answer::decode(&server.handle(&kept, &ctx(at + 2))).unwrap();
        assert!(
            matches!(
                answer,
                Answer::Error {
                    error: ErrorCode::Challenge,
                    ..
                }
            ),
            "{answer:?}"
        );
        assert!(!server.devices.values().next().unwrap().removed);
    }

    #[test]
    fn challenges_are_ours_and_short_lived() {
        let challenges = Challenges::new();
        let challenge = challenges.issue(1000);
        assert!(challenges.fresh(Some(&challenge), 1000, 0));
        assert!(challenges.fresh(Some(&challenge), 1000 + CHALLENGE_LIFETIME, 0));
        assert!(!challenges.fresh(Some(&challenge), 1001 + CHALLENGE_LIFETIME, 0));
        // not from the future, nor anyone else's
        assert!(!challenges.fresh(Some(&challenge), 999, 0));
        assert!(!Challenges::new().fresh(Some(&challenge), 1000, 0));
        let mut forged = challenge.clone();
        forged[7] ^= 1;
        assert!(!challenges.fresh(Some(&forged), 1000, 0));
        assert!(!challenges.fresh(Some(&challenge[..20]), 1000, 0));
        assert!(!challenges.fresh(None, 1000, 0));
        // issued before a renewal at 1000, or in its second
        assert!(!challenges.fresh(Some(&challenge), 1000, 1000));
        assert!(challenges.fresh(Some(&challenge), 1000, 999));
    }

    #[test]
    fn a_second_new_key_from_the_old_key_is_a_conflict() {
        let (mut server, _) = server();
        let key = SigningKey::generate();
        enroll(&mut server, &key, "alice");
        let first = SigningKey::generate();
        let second = SigningKey::generate();
        let renew = |k: &SigningKey| Body::Renew {
            new_key: k.public_key().clone(),
        };
        assert!(matches!(
            send(&mut server, &key, Some(&first), renew(&first), 200),
            Answer::Ok { .. }
        ));
        assert!(matches!(
            send(&mut server, &key, Some(&second), renew(&second), 201),
            Answer::Removed { .. }
        ));
    }

    #[test]
    fn reauth() {
        let (mut server, anchor) = server();
        let key = SigningKey::generate();
        enroll(&mut server, &key, "alice");
        server.directory.0 = false;
        let new_key = SigningKey::generate();
        let renew = Body::Renew {
            new_key: new_key.public_key().clone(),
        };
        assert_eq!(
            send(&mut server, &key, Some(&new_key), renew.clone(), 200),
            Answer::Reauth { url: URL.into() }
        );
        // polls are asked too
        assert_eq!(
            send(&mut server, &key, None, Body::Config { serial: 1 }, 200),
            Answer::Reauth { url: URL.into() }
        );
        let Answer::Pending { enrollment, .. } = send(&mut server, &key, None, Body::Reauth, 201)
        else {
            panic!()
        };
        assert_eq!(
            server.signed_in(&enrollment, user("mallory"), 202),
            Err(SignInError::WrongUser)
        );
        let code = server.signed_in(&enrollment, user("alice"), 203).unwrap();
        let Answer::Ok { bundle } = send(
            &mut server,
            &key,
            None,
            Body::Collect {
                enrollment,
                code: Some(code),
            },
            204,
        ) else {
            panic!()
        };
        check(
            &SignedBundle::decode(&bundle).unwrap(),
            &anchor,
            &key,
            Some(1),
        );
        server.directory.0 = true;
        assert!(matches!(
            send(&mut server, &key, Some(&new_key), renew, 205),
            Answer::Ok { .. }
        ));
    }

    /// Signing in again is per device: signing in for anything else
    /// (another device) admits the user, but doesn't let a device back in
    /// that has to sign in; each one does that itself, including those
    /// that didn't ask while the user had to.
    #[test]
    fn reauth_is_per_device() {
        let (mut server, _) = server();
        let laptop = SigningKey::generate();
        let phone = SigningKey::generate();
        enroll(&mut server, &laptop, "alice");
        enroll(&mut server, &phone, "alice");
        let config = || Body::Config { serial: 1 };
        let reauth = Answer::Reauth { url: URL.into() };
        server.directory.0 = false;
        assert_eq!(send(&mut server, &laptop, None, config(), 200), reauth);
        // alice signs in for something else: the directory admits her
        server.directory.0 = true;
        assert_eq!(send(&mut server, &laptop, None, config(), 210), reauth);
        // the phone didn't ask while she had to, and has to all the same
        assert_eq!(send(&mut server, &phone, None, config(), 210), reauth);
        // the laptop signs in again: only the laptop is back
        let Answer::Pending { enrollment, .. } =
            send(&mut server, &laptop, None, Body::Reauth, 220)
        else {
            panic!()
        };
        let code = server.signed_in(&enrollment, user("alice"), 221).unwrap();
        let collect = Body::Collect {
            enrollment,
            code: Some(code),
        };
        assert!(matches!(
            send(&mut server, &laptop, None, collect, 222),
            Answer::Ok { .. }
        ));
        assert!(!matches!(
            send(&mut server, &laptop, None, config(), 230),
            Answer::Reauth { .. }
        ));
        assert_eq!(send(&mut server, &phone, None, config(), 230), reauth);
    }

    #[test]
    fn replays_clocks_and_servers() {
        let (mut server, _) = server();
        let key = SigningKey::generate();
        let request = Request::new(URL, 100, key.public_key(), enroll_body());
        let signed = request.sign(&key, None);
        assert!(matches!(
            Answer::decode(&server.handle(&signed, &ctx(100))).unwrap(),
            Answer::Pending { .. }
        ));
        assert_eq!(
            Answer::decode(&server.handle(&signed, &ctx(101))).unwrap(),
            Answer::error(ErrorCode::Replayed)
        );
        let late = Request::new(URL, 100, key.public_key(), enroll_body()).sign(&key, None);
        assert!(matches!(
            Answer::decode(&server.handle(&late, &ctx(1000))).unwrap(),
            Answer::Error {
                error: ErrorCode::Time,
                time: Some(1000),
                ..
            }
        ));
        let elsewhere = Request::new(
            "https://other.example",
            100,
            key.public_key(),
            enroll_body(),
        )
        .sign(&key, None);
        assert_eq!(
            Answer::decode(&server.handle(&elsewhere, &ctx(100))).unwrap(),
            Answer::error(ErrorCode::Malformed)
        );
        let unknown = SigningKey::generate();
        assert_eq!(
            send(&mut server, &unknown, None, Body::Config { serial: 1 }, 100),
            Answer::error(ErrorCode::Unknown)
        );
    }

    #[test]
    fn bundles_are_reissued_before_half_their_lifetime() {
        let (mut server, _) = server();
        let key = SigningKey::generate();
        let first = enroll(&mut server, &key, "alice");
        let later = 120 + 3 * 86400 / 2;
        let Answer::Ok { bundle } =
            send(&mut server, &key, None, Body::Config { serial: 1 }, later)
        else {
            panic!()
        };
        let bundle = SignedBundle::decode(&bundle).unwrap();
        assert_eq!(bundle.bundle().serial, first.bundle().serial + 1);
    }

    #[test]
    fn host_addresses() {
        let v4: Vec<_> = hosts("10.0.0.0/30".parse().unwrap()).collect();
        assert_eq!(
            v4,
            [
                "10.0.0.1".parse::<IpAddr>().unwrap(),
                "10.0.0.2".parse().unwrap()
            ]
        );
        let v6: Vec<_> = hosts("fd00::/127".parse().unwrap()).collect();
        assert_eq!(v6, ["fd00::1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn save_and_restore() {
        let (mut server, _) = server();
        let key = SigningKey::generate();
        enroll(&mut server, &key, "alice");
        let new_key = SigningKey::generate();
        let renew = Body::Renew {
            new_key: new_key.public_key().clone(),
        };
        assert!(matches!(
            send(&mut server, &key, Some(&new_key), renew.clone(), 200),
            Answer::Ok { .. }
        ));
        server.create_code(Grant {
            name: "printer".into(),
            groups: vec![],
            addresses: Some(vec!["fd00::99/64".parse().unwrap()]),
            expires: 1000,
        });
        let saved = server.save();
        let (mut restored, _) = server_with(server.ca_copy());
        restored.restore(&saved).unwrap();
        assert_eq!(restored.save(), saved);
        // a device's own reauth flag survives a restart
        server.devices.values_mut().next().unwrap().reauth = true;
        let (mut again, _) = server_with(server.ca_copy());
        again.restore(&server.save()).unwrap();
        assert!(again.devices.values().next().unwrap().reauth);
        // a v0.2.2 state (`reauth` only) starts without it
        let mut legacy = Value::decode(&server.save()).unwrap().into_owned();
        let Value::Map(top) = &mut legacy else {
            panic!()
        };
        for (k, v) in top.iter_mut() {
            if *k != Value::from("devices") {
                continue;
            }
            let Value::Array(devices) = v else { panic!() };
            for device in devices {
                let Value::Map(fields) = device else { panic!() };
                fields.retain(|(k, _)| *k != Value::from("device_reauth"));
            }
        }
        let (mut old, _) = server_with(server.ca_copy());
        old.restore(&legacy.encode()).unwrap();
        assert!(!old.devices.values().next().unwrap().reauth);
        // the retry still works, and the old key is still recognized
        assert!(matches!(
            send(&mut restored, &key, Some(&new_key), renew, 201),
            Answer::Ok { .. }
        ));
        assert!(matches!(
            send(&mut restored, &key, None, Body::Config { serial: 1 }, 202),
            Answer::Removed { .. }
        ));
    }
}
