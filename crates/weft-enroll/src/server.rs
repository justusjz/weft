//! The server side of the enrollment protocol (see docs/enrollment.md),
//! without HTTP: devices, enrollments, renewals, conflicts and bundles.
//!
//! `Server` is a state machine on a database (see `store`): requests go in
//! as bytes and answers come out as bytes, each one in a transaction of
//! its own, so that any number of servers (replicas) can share the
//! database. Signing users in is up to whoever runs it (the reference
//! server, with OIDC): it calls `signed_in` once a user signed in for a
//! pending enrollment, and shows the hand-back code that returns. Checking
//! a user again at renewal goes through `Directory`.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use aws_lc_rs::{digest, rand};

use super::{
    cert::{
        Certificate, MAX_CERTIFICATE_LEN, MAX_HOSTNAMES, MAX_SEGMENTS, Tbs, TrustAnchor,
        valid_addresses, valid_hostname, valid_hostnames, valid_segments,
    },
    log_limit::limited,
    message::{
        Answer, Blocked, BlockedEntry, Body, Bundle, ErrorCode, Invite, MAX_ADDRESSES, MAX_BLOCKED,
        MAX_BUNDLE, MAX_CAS, MAX_CLOCK_SKEW, MAX_ENDPOINTS, MAX_GATEWAYS, MAX_HOSTS, MAX_ROUTES,
        MAX_RULES, Machine, Network, Notice, Proto, Request, Route, Rule, SignedBundle, hex,
        new_handback_code,
    },
    prefix::{Prefix, to_mapped},
    segments::{self, Segment},
    sign::{PublicKey, SigningKey},
    storage::{
        BundleInputs, Device, KeyUse, Kind, Pending, Result, SignIn, Storage, StoreError,
        Transaction,
    },
    text::escaped,
    zones,
};

/// How long a nonce is remembered (and so, a request can't be replayed),
/// in seconds: longer than the clock skew allowed in either direction.
const NONCE_LIFETIME: u64 = 2 * MAX_CLOCK_SKEW;
/// How long a pending enrollment lasts.
const PENDING_LIFETIME: u64 = 30 * 60;
/// Pending enrollments of new devices at most (Enroll needs no account,
/// only a fresh key), and from one client (see `client_network`). Beyond
/// the latter, the answer is `busy`; beyond the former, one that nobody
/// signed in for makes room (see `Op::make_room`), so that whoever fills
/// the table doesn't keep everyone else out.
const MAX_PENDING: usize = 4096;
const MAX_PENDING_PER_IP: usize = 64;
/// Nonces remembered per key at most (within `NONCE_LIFETIME`): beyond,
/// that key's requests get `busy`. Only those of keys the server knows (a
/// device's, or a pending enrollment's) are remembered, so requests from
/// fresh keys take no space. The limit is per key, not overall: anyone can
/// start a pending enrollment, and a table shared by all keys would let
/// them get `busy` answers for everyone. Honest clients send a few requests
/// a minute at most (a poll, or a collect, and their retries).
const MAX_NONCES_PER_KEY: usize = 64;
/// How long a client waits after `busy` for too many requests.
const BUSY_RETRY: u64 = 60;
/// How often a transaction runs at most, if it conflicts with others (see
/// `Server::op`), and how long a client waits if it still does.
const ATTEMPTS: u64 = 4;
const CONFLICT_RETRY: u64 = 2;
/// How long a hand-back code is valid, and how many tries it gets.
const HANDBACK_LIFETIME: u64 = 10 * 60;
const HANDBACK_TRIES: u32 = 5;
/// Notices a bundle carries at most.
const MAX_NOTICES: usize = 16;
/// Longest device name taken from a request.
const MAX_NAME: usize = 64;
/// Firewall rules an admin gives a machine at most: a bundle has room for
/// one per route besides.
pub const MAX_MACHINE_RULES: usize = MAX_RULES - MAX_ROUTES;

/// What the server hands out, and how.
#[derive(Clone, Debug)]
pub struct Settings {
    /// The server's URL, exactly as in invites.
    pub url: String,
    /// The CAs every bundle lists; the signing CA must be among them.
    pub cas: Vec<TrustAnchor>,
    /// Networks to allocate addresses from: every device gets one address
    /// in each, the first one identifying it.
    pub networks: Vec<AddressRange>,
    /// Addresses never allocated (e.g. nodes configured outside the
    /// server); the lighthouses', relays' and hosts' are skipped anyway.
    /// Ranges are skipped at once, however large.
    pub reserved: Vec<Prefix>,
    pub certificate_lifetime: u64,
    pub bundle_lifetime: u64,
    pub poll_interval: u64,
    /// Devices a user may enroll by signing in, at once (removed ones
    /// don't count, those enrolled with codes do): so that one user can't
    /// take all of the network's addresses. Enrollment codes for a user
    /// aren't limited (the admin made them).
    pub max_devices_per_user: usize,
    pub lighthouses: Vec<Ipv6Addr>,
    pub relays: Vec<Ipv6Addr>,
    pub hosts: Vec<(Ipv6Addr, Vec<String>)>,
    /// Blocklist entries besides those of removed devices.
    pub blocked: Vec<BlockedEntry>,
    /// Split DNS for the devices (see `Network::dns_forward`).
    pub dns_forward: Vec<zones::Forward>,
    /// The zone of the devices' names (e.g. `internal`), for DNS: each
    /// device's certificate has its hostnames (see `Device::hostnames`),
    /// which the managed nodes answer for (as lighthouses with
    /// `[dns.serve]`), and bundles send the zone's queries there. None:
    /// certificates have no hostnames.
    pub hostname_zone: Option<String>,
    /// Networks behind gateways: devices get those of them their groups
    /// allow (see `Network::routes`), and the gateways the firewall rules
    /// to serve them.
    pub routes: Vec<ServedRoute>,
    /// The segments devices can be in (see `Server::set_segments`), and
    /// what each one carries: a device's bundle has those it's in.
    pub segments: Vec<Segment>,
    /// `poll_interval` for machines: shorter, so that changes to their
    /// firewall rules take effect soon.
    pub machine_poll_interval: u64,
}

/// A network behind a gateway, for devices in one of `groups` (every
/// device, if empty).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServedRoute {
    /// No host bits set.
    pub prefix: Prefix,
    pub groups: Vec<String>,
    /// The machines that serve it (see `Grant::machine`); none: the
    /// managed nodes (the replicas' own lighthouses). Devices route it
    /// through the first one that works. Nobody gets the route while
    /// there's no such device.
    pub gateways: Vec<DeviceId>,
}

impl ServedRoute {
    /// Whether a device with `groups` gets it.
    pub fn allows(&self, groups: &[String]) -> bool {
        self.groups.is_empty() || self.groups.iter().any(|g| groups.contains(g))
    }
}

/// A network devices get addresses in, and where in it they're allocated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressRange {
    /// The network: certificates have its prefix length (an address in
    /// fd00::/48 is e.g. fd00::2:0:0:1/48).
    pub network: Prefix,
    /// Where in it addresses are allocated from (e.g. fd00:0:0:2::/64),
    /// leaving the rest to others (or to fixed addresses); None: anywhere.
    pub pool: Option<Prefix>,
}

impl AddressRange {
    /// A network allocated from anywhere.
    pub fn new(network: Prefix) -> AddressRange {
        AddressRange {
            network,
            pool: None,
        }
    }
}

impl Settings {
    /// Whether the lists fit into bundles (devices reject longer ones),
    /// and the networks' pools are in them. The bundles' total size is
    /// only known per bundle: the server refuses to issue bundles beyond
    /// `MAX_BUNDLE`.
    pub fn check(&self) -> std::result::Result<(), String> {
        if self.networks.is_empty() {
            return Err("networks: at least one is needed".into());
        }
        for range in &self.networks {
            if let Some(pool) = range.pool
                && !range.network.network().covers(pool)
            {
                return Err(format!(
                    "networks: the pool {pool} isn't in the network {}",
                    range.network
                ));
            }
        }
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
        if self.routes.len() > MAX_ROUTES {
            return Err(format!(
                "routes: {} entries, at most {MAX_ROUTES}",
                self.routes.len()
            ));
        }
        for route in &self.routes {
            if route.prefix.network() != route.prefix {
                return Err(format!(
                    "routes: {} has host bits set ({} is the network)",
                    route.prefix,
                    route.prefix.network()
                ));
            }
            if route.gateways.len() > MAX_GATEWAYS {
                return Err(format!(
                    "routes: {} has {} gateways, at most {MAX_GATEWAYS}",
                    route.prefix,
                    route.gateways.len()
                ));
            }
            let mut before = HashSet::new();
            if !route.gateways.iter().all(|g| before.insert(g)) {
                return Err(format!("routes: {} has a gateway twice", route.prefix));
            }
            // overlay addresses belong to certificates, never to a gateway;
            // a route may cover them (e.g. a default route): devices send
            // them to the certificates' owners all the same
            if self
                .networks
                .iter()
                .any(|range| range.network.network().covers(route.prefix))
            {
                return Err(format!(
                    "routes: {} is within the network's own addresses",
                    route.prefix
                ));
            }
        }
        if self.segments.len() > segments::MAX_DEFINED {
            return Err(format!(
                "segments: {} entries, at most {}",
                self.segments.len(),
                segments::MAX_DEFINED
            ));
        }
        segments::validate(&self.segments)?;
        let networks: Vec<Prefix> = self.networks.iter().map(|range| range.network).collect();
        for segment in &self.segments {
            if let Some(f) = segment.forward.iter().find(|f| !f.is_possible(&networks)) {
                return Err(format!(
                    "segment {:?}: {f} is neither a multicast address nor a broadcast address of \
                     the network's",
                    segment.name
                ));
            }
        }
        if let Some(zone) = &self.hostname_zone
            && !zones::is_valid(zone)
        {
            return Err(format!(
                "dns: {zone:?} is not a zone name (lowercase, without a trailing dot)"
            ));
        }
        // what devices take (the resolver's addresses aren't servers)
        zones::validate(&self.dns_forward, &[zones::IPV6.into(), zones::IPV4.into()])
            .map_err(|e| format!("[[dns.forward]]: {e}"))
    }

    fn signed_by(&self, ca: &SigningKey) -> bool {
        let fingerprint = ca.public_key().fingerprint();
        self.cas
            .iter()
            .any(|c| c.public_key.fingerprint() == fingerprint)
    }

    /// Whether bundles made with `self` and `other` would differ (the
    /// lifetimes aside: they change at the next bundle anyway).
    fn same_bundles(&self, other: &Settings) -> bool {
        self.url == other.url
            && self.cas == other.cas
            && self.poll_interval == other.poll_interval
            && self.lighthouses == other.lighthouses
            && self.relays == other.relays
            && self.hosts == other.hosts
            && self.blocked == other.blocked
            && self.dns_forward == other.dns_forward
            && self.hostname_zone == other.hostname_zone
            && self.routes == other.routes
            && self.segments == other.segments
            && self.machine_poll_interval == other.machine_poll_interval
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

/// Checks users again, e.g. with the identity provider (in the request's
/// transaction `tx`, of the server's `Storage`). A request whose
/// transaction conflicts runs again (see `StoreError::conflict`), and asks
/// again: what the directory keeps belongs into `tx`.
pub trait Directory<T> {
    fn check(&mut self, tx: &T, user: &str) -> Result<Check>;
}

/// What an enrollment code gives a device.
#[derive(Clone, Debug)]
pub struct Grant {
    pub name: String,
    /// Its groups, unless it has a `user`.
    pub groups: Vec<String>,
    /// The user it belongs to (`User::id`), as if they had signed in for
    /// it: its groups are the user's, from the `Directory` (asked when it
    /// enrolls, and at each renewal), it renews only while the directory
    /// allows the user, and the user can sign in again for it. The code
    /// enrolls nothing while the directory doesn't allow the user. None:
    /// the device belongs to nobody, and has `groups`.
    pub user: Option<String>,
    /// Fixed addresses; None: allocated.
    pub addresses: Option<Vec<Prefix>>,
    /// The device enrolls as a machine: the server manages its firewall
    /// rules (`Server::set_rules`) and the networks it serves
    /// (`ServedRoute::gateway`). Its user has to agree to that when it
    /// enrolls, and it stays so: only enrolling again changes it. Not with
    /// a `user`.
    pub machine: bool,
    /// Unix seconds.
    pub expires: u64,
}

/// What counts as one client in limits for each: an IPv4 address, or the
/// /64 network of an IPv6 one, whose addresses are all at the disposal of
/// whoever has one of them.
pub fn client_network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64)).into(),
        v4 => v4,
    }
}

/// What a device says it runs on, if that's a platform there are clients
/// for, and `other` if not: a device can say anything, and what the
/// server takes from it is shown to users and admins, and is in the names
/// of devices that sign in (see `Op::device_name`).
pub fn known_platform(platform: &str) -> &'static str {
    const KNOWN: [&str; 6] = ["linux", "macos", "windows", "freebsd", "android", "ios"];
    KNOWN
        .into_iter()
        .find(|known| *known == platform)
        .unwrap_or(OTHER_PLATFORM)
}

const OTHER_PLATFORM: &str = "other";

/// Whose pending enrollments are counted together when one has to make
/// room (see `Op::make_room`): an IPv4 address's, or those of the /48
/// network of an IPv6 one. That's wider than `client_network`: a site
/// often has a /48, and then 65536 clients to fill the table from.
fn pending_origin(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 80)).into(),
        v4 => v4,
    }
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignInError {
    /// No such enrollment, or it expired.
    Unknown,
    /// Signing in again as another user than the device's.
    WrongUser,
    /// The database failed.
    Store(String),
}

impl From<StoreError> for SignInError {
    fn from(e: StoreError) -> SignInError {
        SignInError::Store(e.message().into())
    }
}

pub type DeviceId = [u8; 16];

/// A replica's own node (its lighthouse, see `Server::create_managed`).
#[derive(Clone, Debug)]
pub struct ManagedNode {
    /// The replica that runs it.
    pub replica: String,
    /// Where devices reach it, as in `[hosts]`.
    pub endpoint: String,
    /// Whether it relays for the devices.
    pub relay: bool,
}

/// A device, as the admin sees it.
#[derive(Clone, Debug)]
pub struct DeviceSummary {
    pub id: DeviceId,
    pub name: String,
    pub platform: String,
    pub user: Option<String>,
    pub addresses: Vec<Prefix>,
    pub groups: Vec<String>,
    /// Its names in DNS (see `Device::hostnames`).
    pub hostnames: Vec<String>,
    /// The segments it's in (see `Device::segments`).
    pub segments: Vec<String>,
    /// Its certificate's end, and its last renewal (if known).
    pub not_after: u64,
    pub renewed_at: Option<u64>,
    pub removed: bool,
    pub managed: bool,
    /// It's a machine, with these firewall rules (see `Device::rules`).
    pub machine: bool,
    pub rules: Vec<Rule>,
    /// For a machine: it has everything the server configured (it asked
    /// again with the newest bundle).
    pub up_to_date: bool,
}

pub struct Server<D, S> {
    settings: Settings,
    ca: SigningKey,
    directory: D,
    store: S,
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
/// renewal. Stateless: the server's time and a MAC over it, with a key in
/// the database (made by the first server), so that every replica accepts
/// every other's challenges.
struct Challenges {
    key: aws_lc_rs::hmac::Key,
}

impl Challenges {
    const MAC_LEN: usize = 16;

    #[cfg(test)]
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

/// One transaction's view of the server (see `Server::op`). What it
/// changes outside the database (`too_large`, the log) takes
/// effect once the transaction commits.
struct Op<'a, D, T> {
    settings: &'a Settings,
    ca: &'a SigningKey,
    directory: &'a mut D,
    tx: &'a T,
    too_large: bool,
    /// Lines for the log, written once committed (a transaction that
    /// conflicted didn't do what they say).
    log: Vec<String>,
    challenges: &'a Challenges,
    /// The network generation, once read (see `Op::generation`).
    generation: Option<u64>,
    /// The request's key's use when it came (see `KeyState`), and the
    /// device it belongs to, until `current` takes it.
    key_use: Option<KeyUse>,
    key_device: Option<Device>,
    /// The request's key belongs to a device: it did when the request
    /// came, or the request enrolled one with it.
    key_known: bool,
}

impl<D, S> Server<D, S>
where
    S: Storage,
    D: for<'a> Directory<S::Tx<'a>>,
{
    pub fn new(
        settings: Settings,
        ca: SigningKey,
        directory: D,
        mut store: S,
    ) -> Result<Server<D, S>> {
        assert!(
            settings.signed_by(&ca),
            "the signing CA must be among the CAs"
        );
        let tx = store.begin()?;
        let key = match tx.meta("challenge_key")? {
            Some(key) => key,
            None => {
                let key = random::<32>().to_vec();
                tx.set_meta("challenge_key", &key)?;
                key
            }
        };
        tx.commit()?;
        let mut server = Server {
            settings,
            ca,
            directory,
            store,
            too_large: false,
            challenges: Challenges {
                key: aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &key),
            },
        };
        server.op(|op| op.assign_hostnames())?;
        Ok(server)
    }

    /// Run `f` in a transaction: committed if it returns Ok, otherwise
    /// rolled back. On a conflict (`StoreError::is_conflict`), `f` runs
    /// again in a new transaction, up to `ATTEMPTS` times in all: the
    /// failed one stored nothing.
    fn op<T>(&mut self, mut f: impl FnMut(&mut Op<'_, D, S::Tx<'_>>) -> Result<T>) -> Result<T> {
        let mut attempt = 1;
        loop {
            match self.attempt(&mut f) {
                Err(e) if e.is_conflict() && attempt < ATTEMPTS => {
                    // apart, so that the same requests don't meet again
                    let wait = 1 + u64::from(random::<1>()[0] % 4);
                    std::thread::sleep(std::time::Duration::from_millis(wait * attempt));
                    attempt += 1;
                }
                result => return result,
            }
        }
    }

    fn attempt<T>(
        &mut self,
        f: &mut impl FnMut(&mut Op<'_, D, S::Tx<'_>>) -> Result<T>,
    ) -> Result<T> {
        let tx = self.store.begin()?;
        let mut op = Op {
            settings: &self.settings,
            ca: &self.ca,
            directory: &mut self.directory,
            tx: &tx,
            too_large: self.too_large,
            log: Vec::new(),
            challenges: &self.challenges,
            generation: None,
            key_use: None,
            key_device: None,
            key_known: false,
        };
        let result = f(&mut op)?;
        let (too_large, log) = (op.too_large, op.log);
        tx.commit()?;
        self.too_large = too_large;
        for text in log {
            log::info!(event = text.as_str(); "enrollment server");
        }
        Ok(result)
    }

    /// The settings, from now on (e.g. edited, or reloaded). If what
    /// bundles carry changed (the URL, CAs, lighthouses, relays, hosts,
    /// blocklist entries, split DNS, routes, segments, poll intervals), every device gets a
    /// new bundle at its next poll (see `settings_changed`). Err with
    /// what's wrong with them (`Settings::check`, or the signing CA isn't
    /// among the CAs), and nothing changes.
    ///
    /// With several servers (replicas), each calls it once it has the new
    /// settings. Until the last one has, devices may get bundles from old
    /// ones; but each call makes every bundle stale again, so the last
    /// one's comes once every replica has the new settings, and no bundle
    /// made from old ones stays.
    pub fn set_settings(&mut self, settings: Settings) -> Result<std::result::Result<(), String>> {
        if let Err(e) = settings.check() {
            return Ok(Err(e));
        }
        if !settings.signed_by(&self.ca) {
            return Ok(Err("the signing CA must be among the CAs".into()));
        }
        let same = settings.same_bundles(&self.settings);
        if !same {
            self.settings_changed()?;
        }
        let named = settings.hostname_zone.is_some() && self.settings.hostname_zone.is_none();
        self.settings = settings;
        if named {
            self.op(|op| op.assign_hostnames())?;
        }
        Ok(Ok(()))
    }

    /// Every device gets a new bundle at its next poll. Settings changed
    /// while no server ran (a restart with others): `Server::new` doesn't
    /// know the last ones, so whoever does calls this. `set_settings`
    /// calls it itself.
    pub fn settings_changed(&mut self) -> Result<()> {
        self.op(|op| op.bump_generation())
    }

    /// The audit log's last `limit` entries, oldest first.
    pub fn audit_log(&mut self, limit: usize) -> Result<Vec<(u64, String)>> {
        self.op(|op| op.tx.audit_log(limit))
    }

    /// The whole audit log (tests).
    #[cfg(any(test, feature = "testing"))]
    pub fn audit(&mut self) -> Vec<(u64, String)> {
        self.audit_log(usize::MAX >> 1).unwrap()
    }

    /// Run `f` with the directory in a transaction of the database:
    /// committed if it returns Ok. Like every transaction of the server,
    /// it runs again on a conflict (see `StoreError::conflict`).
    pub fn transaction<T>(
        &mut self,
        mut f: impl FnMut(&mut D, &S::Tx<'_>) -> Result<T>,
    ) -> Result<T> {
        self.op(|op| f(op.directory, op.tx))
    }

    /// Log `text`, and put it into the audit log.
    pub fn note(&mut self, now: u64, text: String) -> Result<()> {
        self.op(|op| op.log(now, text.clone()))
    }

    /// A new enrollment code for `grant`. Err with what's wrong with its
    /// fixed addresses, if any (see `Op::check_fixed`), or with its name:
    /// with a `hostname_zone`, it has to be a free hostname.
    pub fn create_code(
        &mut self,
        grant: Grant,
        now: u64,
    ) -> Result<std::result::Result<String, String>> {
        let code = hex(&random::<12>());
        if grant.machine && grant.user.is_some() {
            return Ok(Err("a machine belongs to nobody: not for a user".into()));
        }
        self.op(|op| {
            if let Some(addresses) = &grant.addresses
                && let Err(e) = op.check_fixed(addresses, now)?
            {
                return Ok(Err(e));
            }
            if let Err(e) = op.check_name(&grant.name)? {
                return Ok(Err(e));
            }
            op.tx.put_code(&code_key(&code), &grant)?;
            Ok(Ok(code.clone()))
        })
    }

    /// Answer a SignedRequest. A failing database answers `internal`
    /// (logged), with nothing of the request stored; one that still
    /// conflicts after `ATTEMPTS` answers `busy`, with a short wait.
    pub fn handle(&mut self, bytes: &[u8], ctx: &Context) -> Vec<u8> {
        let answer = self.op(|op| op.answer(bytes, ctx)).unwrap_or_else(|e| {
            match e.is_conflict() {
                true => {
                    limited!(
                        log::Level::Warn,
                        error:% = e;
                        "enrollment server: a request conflicted {ATTEMPTS} times: answering busy"
                    );
                    Answer::Error {
                        error: ErrorCode::Busy,
                        message: Some("the server is busy".into()),
                        time: None,
                        retry_after: Some(CONFLICT_RETRY),
                    }
                }
                false => {
                    log::error!(error:% = e; "enrollment server: a request failed");
                    Answer::error(ErrorCode::Internal)
                }
            }
        });
        answer.encode_with(Some(&self.challenges.issue(ctx.now)))
    }

    /// What the sign-in page shows about a pending enrollment.
    pub fn pending_info(&mut self, enrollment: &[u8], now: u64) -> Result<Option<PendingInfo>> {
        self.op(|op| {
            let Some(pending) = op
                .tx
                .pending(enrollment)?
                .filter(|p| now.saturating_sub(p.started) <= PENDING_LIFETIME)
            else {
                return Ok(None);
            };
            let (name, platform, reauth_of) = match pending.kind {
                Kind::New { name, platform } => (name, platform, None),
                Kind::Reauth(id) => {
                    let device = op.device(&id)?;
                    (device.name, device.platform, device.user)
                }
            };
            Ok(Some(PendingInfo {
                name,
                // (devices from before platforms were checked have what
                // they sent)
                platform: known_platform(&platform).into(),
                started: pending.started,
                ip: pending.ip,
                reauth_of,
            }))
        })
    }

    /// A user signed in for a pending enrollment (whoever runs the server
    /// checked that they may enroll): the hand-back code to show them.
    pub fn signed_in(
        &mut self,
        enrollment: &[u8],
        user: User,
        now: u64,
    ) -> std::result::Result<String, SignInError> {
        self.op(|op| {
            let Some(mut pending) = op
                .tx
                .pending(enrollment)?
                .filter(|p| now.saturating_sub(p.started) <= PENDING_LIFETIME)
            else {
                return Ok(Err(SignInError::Unknown));
            };
            if let Kind::Reauth(id) = &pending.kind
                && op.device(id)?.user.as_ref() != Some(&user.id)
            {
                return Ok(Err(SignInError::WrongUser));
            }
            let code = new_handback_code();
            pending.sign_in = Some(SignIn {
                user: user.clone(),
                code: code.clone(),
                expires: now + HANDBACK_LIFETIME,
            });
            op.tx.put_pending(enrollment, &pending)?;
            Ok(Ok(code))
        })?
    }

    /// `user` has to sign in again (the directory says so): on each of
    /// their devices, now, not only on those that ask while it does.
    pub fn require_reauth(&mut self, user: &str, now: u64) -> Result<()> {
        self.op(|op| op.require_reauth(user, now))
    }

    /// The directory asked about `user` again, or they signed in: each of
    /// their devices gets the groups they have now, also those that don't
    /// ask (a device that keeps away from the server would otherwise keep
    /// its certificate with the old ones until it expires).
    pub fn apply_groups(&mut self, user: &str, now: u64) -> Result<()> {
        self.op(|op| op.apply_groups(user, now))
    }

    /// The first of `addresses` that's taken (see `taken`), if any.
    pub fn in_use(
        &mut self,
        addresses: &[Prefix],
        now: u64,
        codes: bool,
    ) -> Result<Option<IpAddr>> {
        self.op(|op| op.in_use(addresses, now, codes))
    }

    /// Remove a device: no more renewals, its keys on everyone's blocklist.
    pub fn remove(&mut self, id: DeviceId, now: u64) -> Result<()> {
        self.op(|op| op.remove(id, now))
    }

    /// Give the device `id` new groups (by `who`, for the audit log): see
    /// `change_groups`. Err with what's wrong, if it can't have them.
    pub fn set_groups(
        &mut self,
        id: DeviceId,
        groups: Vec<String>,
        who: &str,
        now: u64,
    ) -> Result<std::result::Result<(), String>> {
        self.op(|op| {
            let Some(mut device) = op.tx.device(&id)? else {
                return Ok(Err("no such device".into()));
            };
            if device.removed {
                return Ok(Err("it's removed".into()));
            }
            if device.managed {
                return Ok(Err(
                    "it's a server's own lighthouse, which has no groups".into()
                ));
            }
            if device.user.is_some() {
                return Ok(Err(
                    "it belongs to a user, whose groups it has (from the directory)".into(),
                ));
            }
            if device.groups == groups {
                return Ok(Ok(()));
            }
            let text = format!(
                "{who} changed {}'s groups: {} instead of {}",
                device.name,
                list(&groups),
                list(&device.groups)
            );
            op.change_groups(id, &mut device, groups.clone(), now)?;
            op.log(now, text)?;
            Ok(Ok(()))
        })
    }

    /// Give the device `id` the hostnames `names` (by `who`, for the audit
    /// log) besides its own name: for services, which several devices can
    /// share. It's asked to renew for them; if it lost any, its current key
    /// is blocked after a while, as for new groups (`change_groups`). Err
    /// with what's wrong, if it can't have them.
    pub fn set_hostnames(
        &mut self,
        id: DeviceId,
        names: Vec<String>,
        who: &str,
        now: u64,
    ) -> Result<std::result::Result<(), String>> {
        self.op(|op| {
            if op.settings.hostname_zone.is_none() {
                return Ok(Err("names are turned off for this network".into()));
            }
            let Some(mut device) = op.tx.device(&id)? else {
                return Ok(Err("no such device".into()));
            };
            if device.removed {
                return Ok(Err("it's removed".into()));
            }
            if device.managed {
                return Ok(Err("it's a server's own lighthouse".into()));
            }
            let own = device.name.to_ascii_lowercase();
            let mut hostnames: Vec<String> = device.hostnames.clone();
            hostnames.retain(|h| *h == own);
            for name in &names {
                if !valid_hostname(name) {
                    return Ok(Err(not_a_hostname(name)));
                }
                if *name != own {
                    hostnames.push(name.clone());
                } else if !hostnames.contains(name) {
                    // it had none: another device had the same name
                    hostnames.insert(0, name.clone());
                }
            }
            if !valid_hostnames(&hostnames) {
                return Ok(Err(format!(
                    "at most {MAX_HOSTNAMES} names, the device's own included, each once"
                )));
            }
            let devices = op.tx.devices()?;
            let owner = devices.iter().find(|(other, d)| {
                *other != id && !d.removed && names.contains(&d.name.to_ascii_lowercase())
            });
            if let Some((_, owner)) = owner {
                return Ok(Err(format!("{} is a device's own name", owner.name)));
            }
            if hostnames == device.hostnames {
                return Ok(Ok(()));
            }
            let lost = device.hostnames.iter().any(|h| !hostnames.contains(h));
            let text = format!(
                "{who} changed {}'s hostnames: {} instead of {}",
                device.name,
                list(&hostnames),
                list(&device.hostnames)
            );
            device.hostnames = hostnames;
            match lost {
                true => op.replace_certificate(id, &mut device, now)?,
                false => op.request_renewal(id, &mut device)?,
            }
            op.log(now, text)?;
            Ok(Ok(()))
        })
    }

    /// Put the device `id` into `segments` (by `who`, for the audit log),
    /// instead of those it was in. It's asked to renew for them; if it's
    /// no longer in one, its current key is blocked after a while, as for
    /// new groups (`change_groups`). Err with what's wrong, if it can't be
    /// in them: they have to be in `Settings::segments` (unless it's in
    /// them already).
    pub fn set_segments(
        &mut self,
        id: DeviceId,
        mut segments: Vec<String>,
        who: &str,
        now: u64,
    ) -> Result<std::result::Result<(), String>> {
        segments.sort();
        self.op(|op| {
            let Some(mut device) = op.tx.device(&id)? else {
                return Ok(Err("no such device".into()));
            };
            if device.removed {
                return Ok(Err("it's removed".into()));
            }
            if device.managed {
                return Ok(Err("it's a server's own lighthouse".into()));
            }
            let known = |name: &String| {
                op.settings.segments.iter().any(|s| s.name == *name)
                    || device.segments.contains(name)
            };
            if let Some(name) = segments.iter().find(|name| !known(name)) {
                return Ok(Err(format!("there's no segment {name:?}")));
            }
            if !valid_segments(&segments) {
                return Ok(Err(format!("at most {MAX_SEGMENTS} segments, each once")));
            }
            if segments == device.segments {
                return Ok(Ok(()));
            }
            let lost = device.segments.iter().any(|s| !segments.contains(s));
            let text = format!(
                "{who} changed {}'s segments: {} instead of {}",
                device.name,
                list(&segments),
                list(&device.segments)
            );
            device.segments.clone_from(&segments);
            match lost {
                true => op.replace_certificate(id, &mut device, now)?,
                false => op.request_renewal(id, &mut device)?,
            }
            op.log(now, text)?;
            Ok(Ok(()))
        })
    }

    /// Give the machine `id` the firewall rules `rules` (by `who`, for the
    /// audit log), instead of those it had: it gets them with its next
    /// bundle. Err with what's wrong, if it can't have them: only machines
    /// take rules, and the networks they serve come from
    /// `Settings::routes`.
    pub fn set_rules(
        &mut self,
        id: DeviceId,
        rules: Vec<Rule>,
        who: &str,
        now: u64,
    ) -> Result<std::result::Result<(), String>> {
        if rules.len() > MAX_MACHINE_RULES {
            return Ok(Err(format!("at most {MAX_MACHINE_RULES} rules")));
        }
        for (i, rule) in rules.iter().enumerate() {
            if let Err(e) = rule.check() {
                return Ok(Err(format!("rule {}: {e}", i + 1)));
            }
            if !rule.local_cidrs.is_empty() {
                return Ok(Err(format!(
                    "rule {}: the networks a machine serves are routes",
                    i + 1
                )));
            }
        }
        self.op(|op| {
            let Some(mut device) = op.tx.device(&id)? else {
                return Ok(Err("no such device".into()));
            };
            if device.removed {
                return Ok(Err("it's removed".into()));
            }
            if !device.machine {
                return Ok(Err(
                    "it didn't enroll as a machine: its firewall is its own".into(),
                ));
            }
            if device.rules == rules {
                return Ok(Ok(()));
            }
            let listed: Vec<String> = rules.iter().map(Rule::to_string).collect();
            let text = format!(
                "{who} set {}'s firewall rules: {}",
                device.name,
                match listed.is_empty() {
                    true => "none".into(),
                    false => listed.join("; "),
                }
            );
            device.rules.clone_from(&rules);
            device.dirty = true;
            op.tx.put_device(&id, &device)?;
            op.log(now, text)?;
            Ok(Ok(()))
        })
    }

    /// Upkeep: call it every minute or so (the reference server does).
    /// It forgets expired pending enrollments and nonces (requests don't,
    /// to keep their transactions small), and once revoked keys take
    /// effect (see `set_groups`), it makes every bundle stale: they're in
    /// the blocklist from then on. Without it, expired pending
    /// enrollments pile up until new ones get `busy`, and devices whose
    /// groups changed stay in the network with the old ones.
    pub fn maintain(&mut self, now: u64) -> Result<()> {
        self.op(|op| {
            op.tx.clean(
                now.saturating_sub(PENDING_LIFETIME),
                now.saturating_sub(NONCE_LIFETIME),
            )?;
            let applied = op
                .tx
                .meta("revocations_applied")?
                .and_then(|v| Some(u64::from_be_bytes(v.try_into().ok()?)))
                .unwrap_or(0);
            if op.tx.revocations_between(applied, now)? {
                op.bump_generation()?;
            }
            op.tx.set_meta("revocations_applied", &now.to_be_bytes())
        })
    }

    /// An invite to this server's network, with `code` or without one
    /// (for signing in).
    pub fn invite(&self, code: Option<String>) -> Invite {
        Invite {
            server: self.settings.url.clone(),
            ca: self
                .settings
                .cas
                .first()
                .map(|ca| ca.public_key.fingerprint()),
            code,
            machine: false,
        }
    }

    /// The devices, for the admin.
    pub fn devices(&mut self) -> Result<Vec<DeviceSummary>> {
        self.op(|op| {
            let generation = op.generation()?;
            Ok(op
                .tx
                .devices()?
                .into_iter()
                .map(|(id, d)| DeviceSummary {
                    id,
                    up_to_date: !d.dirty
                        && d.generation == generation
                        && d.bundle
                            .as_ref()
                            .is_some_and(|b| b.bundle().serial == d.confirmed),
                    machine: d.machine,
                    rules: d.rules,
                    not_after: d.certificate.tbs().not_after,
                    name: d.name,
                    platform: d.platform,
                    user: d.user,
                    addresses: d.addresses,
                    groups: d.groups,
                    hostnames: d.hostnames,
                    segments: d.segments,
                    renewed_at: d.renewed_at,
                    removed: d.removed,
                    managed: d.managed,
                })
                .collect())
        })
    }

    /// A device for a replica's own node (its lighthouse), with `key`,
    /// the first free addresses, and no groups. It's managed: the server
    /// renews it itself (`renew_managed`), and refuses requests with its
    /// keys. Every device gets a new bundle (with the node in it, once
    /// it's in the settings, see `add_lighthouse`). None if there's no
    /// free address, or the certificate can't be issued (logged).
    pub fn create_managed(
        &mut self,
        name: &str,
        platform: &str,
        node: &ManagedNode,
        key: PublicKey,
        now: u64,
    ) -> Result<Option<DeviceId>> {
        self.op(|op| {
            let Some(id) = op.create_device(
                name.into(),
                platform.into(),
                None,
                Vec::new(),
                None,
                key.clone(),
                DeviceKind {
                    managed: true,
                    machine: false,
                },
                now,
            )?
            else {
                return Ok(None);
            };
            let mut device = op.device(&id)?;
            device.replica = Some(node.replica.clone());
            device.endpoint = Some(node.endpoint.clone());
            device.relay = node.relay;
            op.tx.put_device(&id, &device)?;
            op.bump_generation()?;
            Ok(Some(id))
        })
    }

    /// `replica`'s own node (see `create_managed`), unless removed.
    pub fn managed(&mut self, replica: &str) -> Result<Option<DeviceId>> {
        self.op(|op| {
            Ok(op
                .tx
                .devices()?
                .into_iter()
                .find(|(_, d)| d.managed && !d.removed && d.replica.as_deref() == Some(replica))
                .map(|(id, _)| id))
        })
    }

    /// Where devices reach managed device `id`, and whether it relays:
    /// every device gets a new bundle if that changed.
    pub fn set_managed(&mut self, id: DeviceId, node: &ManagedNode) -> Result<()> {
        self.op(|op| {
            let mut device = op.device(&id)?;
            if device.endpoint.as_deref() != Some(node.endpoint.as_str())
                || device.relay != node.relay
            {
                device.endpoint = Some(node.endpoint.clone());
                device.relay = node.relay;
                op.tx.put_device(&id, &device)?;
                op.bump_generation()?;
            }
            Ok(())
        })
    }

    /// A device's current certificate.
    pub fn certificate(&mut self, id: &DeviceId) -> Result<Option<Certificate>> {
        self.op(|op| Ok(op.tx.device(id)?.map(|d| d.certificate)))
    }

    /// Whether device `id`'s certificate has other hostnames than it should:
    /// a managed one's needs a renewal (`renew_managed`).
    pub fn hostnames_outdated(&mut self, id: DeviceId) -> Result<bool> {
        self.op(|op| {
            let device = op.device(&id)?;
            Ok(op.settings.hostname_zone.is_some()
                && device.certificate.tbs().hostnames != device.hostnames)
        })
    }

    /// A new certificate for a managed device's `new_key`, whenever the
    /// server likes (no `renew_after`): false if it can't be issued.
    pub fn renew_managed(&mut self, id: DeviceId, new_key: &PublicKey, now: u64) -> Result<bool> {
        self.op(|op| {
            if !op.tx.device(&id)?.is_some_and(|d| d.managed)
                || op.tx.key_use(&new_key.fingerprint())?.is_some()
            {
                return Ok(false);
            }
            let mut device = op.device(&id)?;
            let renewed = op.replace_key(id, &mut device, new_key, now)?;
            if renewed {
                let name = device.name;
                op.log(
                    now,
                    format!(
                        "renewed {name} (the server's own), key {}",
                        hex(&new_key.fingerprint())
                    ),
                )?;
            }
            Ok(renewed)
        })
    }

    /// The settings (see `set_settings`).
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// The CAs every bundle lists.
    pub fn cas(&self) -> &[TrustAnchor] {
        &self.settings.cas
    }

    /// The configured entries, and the keys of removed devices whose
    /// certificates haven't expired yet.
    pub fn blocklist(&mut self, now: u64) -> Result<Vec<BlockedEntry>> {
        self.op(|op| op.blocklist(now))
    }

    /// The database, for whoever runs the server (e.g. its users).
    #[cfg(test)]
    pub fn settings_mut(&mut self) -> &mut Settings {
        &mut self.settings
    }

    /// Run `f` in a transaction of the server's database (tests).
    #[cfg(any(test, feature = "testing"))]
    pub fn with_tx<T>(&mut self, mut f: impl FnMut(&S::Tx<'_>) -> Result<T>) -> T {
        self.op(|op| f(op.tx)).unwrap()
    }
}

impl<D: Directory<T>, T: Transaction> Op<'_, D, T> {
    /// A device that has to be there (its ID came from the database).
    fn device(&self, id: &DeviceId) -> Result<Device> {
        self.tx
            .device(id)?
            .ok_or_else(|| StoreError::new(format!("device {} is gone", hex(id))))
    }

    /// The network generation, read once per transaction.
    fn generation(&mut self) -> Result<u64> {
        match self.generation {
            Some(generation) => Ok(generation),
            None => {
                let generation = self.tx.generation()?;
                self.generation = Some(generation);
                Ok(generation)
            }
        }
    }

    /// Every device needs a new bundle.
    fn bump_generation(&mut self) -> Result<()> {
        let generation = self.generation()? + 1;
        self.tx.set_generation(generation)?;
        self.generation = Some(generation);
        Ok(())
    }

    /// Put `text` into the audit log, and (once committed) the log.
    fn log(&mut self, now: u64, text: String) -> Result<()> {
        self.tx.audit(now, &text)?;
        self.log.push(text);
        Ok(())
    }

    fn answer(&mut self, bytes: &[u8], ctx: &Context) -> Result<Answer> {
        let Ok(request) = Request::verify(bytes) else {
            return Ok(Answer::error(ErrorCode::Malformed));
        };
        if request.server != self.settings.url {
            return Ok(Answer::error(ErrorCode::Malformed));
        }
        if request.time.abs_diff(ctx.now) > MAX_CLOCK_SKEW {
            return Ok(Answer::Error {
                error: ErrorCode::Time,
                message: None,
                time: Some(ctx.now),
                retry_after: None,
            });
        }
        let fingerprint = request.key.fingerprint();
        let state = self.tx.key_state(&fingerprint)?;
        self.generation = Some(state.generation);
        if state
            .nonces
            .iter()
            .any(|nonce| nonce[..] == request.nonce[..])
        {
            return Ok(Answer::error(ErrorCode::Replayed));
        }
        if state.nonces.len() >= MAX_NONCES_PER_KEY {
            return Ok(busy("too many requests"));
        }
        self.key_use = state.key_use;
        self.key_device = state.device;
        self.key_known = state.key_use.is_some();
        let answer = self.dispatch(&request, ctx)?;
        // remembered once the key is known (a device's, or a pending
        // enrollment's, possibly this one's): requests from keys that stay
        // unknown take no space, and replaying them does nothing
        if self.key_known || self.tx.has_pending(&request.key)? {
            self.tx.add_nonce(&fingerprint, &request.nonce, ctx.now)?;
        }
        Ok(answer)
    }

    fn dispatch(&mut self, request: &Request, ctx: &Context) -> Result<Answer> {
        match &request.body {
            Body::Enroll {
                name,
                platform,
                code,
                machine,
            } => self.enroll(request, name, platform, code.as_deref(), *machine, ctx),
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
        machine: bool,
        ctx: &Context,
    ) -> Result<Answer> {
        let denied = |message: &str| Answer::Error {
            error: ErrorCode::Denied,
            message: Some(message.into()),
            time: None,
            retry_after: None,
        };
        // a key is only ever used for one device
        if self.key_use.is_some() {
            return Ok(Answer::error(ErrorCode::Malformed));
        }
        // the device chose them, and they end up in certificates, on
        // terminals and in the audit log: no control or invisible
        // formatting characters (newlines could forge audit lines)
        let printable = |text: &str| -> String {
            text.chars()
                .filter(|&c| !escaped(c))
                .take(MAX_NAME)
                .collect()
        };
        // the platform ends up in names, notices and on the page where
        // users sign in, as if the server said it: only what's known
        let (name, platform) = (printable(name), known_platform(platform).to_owned());
        if let Some(code) = code {
            let (stored, grant) = match self.grant(code)? {
                Some((stored, grant)) if ctx.now <= grant.expires => (stored, grant),
                _ => return Ok(Answer::error(ErrorCode::Code)),
            };
            // both sides have to say so: the admin, and the device's user,
            // who sees it before enrolling. The code stays valid
            if grant.machine != machine {
                return Ok(denied(match grant.machine {
                    true => {
                        "This enrollment code is for a machine, whose firewall the server manages, \
                         but the device didn't agree to that: use the whole invite, with a \
                         version of Weft that knows machines."
                    }
                    false => "This enrollment code isn't for a machine.",
                }));
            }
            // a user's device has the user's groups now (otherwise its
            // first poll would change them, and renew)
            let groups = match &grant.user {
                None => grant.groups,
                Some(user) => match self.directory.check(self.tx, user)? {
                    Check::Allowed { groups } => groups,
                    Check::Reauth => {
                        self.log(
                            ctx.now,
                            format!(
                                "{} can't enroll with an enrollment code: its user {user} may \
                                 not, for now",
                                grant.name
                            ),
                        )?;
                        return Ok(Answer::Error {
                            error: ErrorCode::Denied,
                            message: Some(
                                "The user this enrollment code is for may not enroll devices \
                                 now."
                                    .into(),
                            ),
                            time: None,
                            retry_after: None,
                        });
                    }
                },
            };
            let id = self.create_device(
                grant.name.clone(),
                platform.clone(),
                grant.user.clone(),
                groups,
                grant.addresses,
                request.key.clone(),
                DeviceKind {
                    managed: false,
                    machine,
                },
                ctx.now,
            )?;
            // used up only once it worked
            return match id {
                Some(id) => {
                    self.key_known = true;
                    self.tx.delete_code(&stored)?;
                    let text = match &grant.user {
                        Some(user) => format!(
                            "{} enrolled with an enrollment code, for {user}",
                            grant.name
                        ),
                        None if machine => format!(
                            "{} enrolled with an enrollment code, as a machine",
                            grant.name
                        ),
                        None => format!("{} enrolled with an enrollment code", grant.name),
                    };
                    self.log(ctx.now, text)?;
                    if let Some(user) = &grant.user {
                        self.notify_user(
                            user,
                            id,
                            format!("New device {} ({platform}) joined your account", grant.name),
                            ctx.now,
                        )?;
                    }
                    self.ok(id, ctx.now)
                }
                None => Ok(Answer::error(ErrorCode::Internal)),
            };
        }
        if machine {
            return Ok(denied(
                "Machines enroll with an enrollment code, not by signing in.",
            ));
        }
        // one pending enrollment per key: a new one replaces the last,
        // which could otherwise make a second device with the same key
        self.tx.delete_pending_of(&request.key)?;
        // anyone can start one: so many at once, and from one address
        let (new, from_ip) = self.tx.count_new_pending(ctx.ip)?;
        if (ctx.ip.is_some() && from_ip >= MAX_PENDING_PER_IP)
            || (new >= MAX_PENDING && !self.make_room(ctx.ip)?)
        {
            limited!(
                log::Level::Warn,
                ip:? = ctx.ip;
                "too many pending enrollments: answering busy"
            );
            return Ok(busy("too many enrollments in progress"));
        }
        let id = random::<16>().to_vec();
        let url = self.sign_in_url(&id);
        self.tx.put_pending(
            &id,
            &Pending {
                kind: Kind::New { name, platform },
                key: request.key.clone(),
                started: ctx.now,
                ip: ctx.ip,
                sign_in: None,
                tries: 0,
            },
        )?;
        Ok(Answer::Pending {
            enrollment: id,
            url: Some(url),
        })
    }

    /// Drop a pending enrollment of a new device that nobody signed in for
    /// yet, for one from `ip`: the oldest of whoever has the most (see
    /// `pending_origin`), so someone who fills the table loses their own,
    /// and a few clients can't push out what others started. False if
    /// there's none: then users signed in for all of them.
    fn make_room(&mut self, ip: Option<IpAddr>) -> Result<bool> {
        let unsigned = self.tx.unsigned_pending()?;
        // per origin: how many, and its oldest (when started, and which)
        let mut count = HashMap::new();
        let mut oldest = HashMap::new();
        for (id, from, started) in &unsigned {
            let origin = from.map(pending_origin);
            *count.entry(origin).or_insert(0) += 1;
            let entry = (*started, id.as_slice());
            let oldest = oldest.entry(origin).or_insert(entry);
            *oldest = entry.min(*oldest);
        }
        let ours = ip.map(pending_origin);
        let most = oldest
            .iter()
            .max_by_key(|&(origin, oldest)| {
                (count[origin], *origin == ours, std::cmp::Reverse(*oldest))
            })
            .map(|(_, &(_, id))| id.to_vec());
        match most {
            Some(id) => {
                self.tx.delete_pending(&id)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    fn sign_in_url(&self, enrollment: &[u8]) -> String {
        format!(
            "{}/sign-in/{}",
            self.settings.url.trim_end_matches('/'),
            hex(enrollment)
        )
    }

    fn collect(
        &mut self,
        request: &Request,
        enrollment: &[u8],
        code: Option<&str>,
        ctx: &Context,
    ) -> Result<Answer> {
        // (expired ones stay until `maintain` drops them)
        let Some(mut pending) = self
            .tx
            .pending(enrollment)?
            .filter(|p| p.key == request.key)
            .filter(|p| ctx.now.saturating_sub(p.started) <= PENDING_LIFETIME)
        else {
            return Ok(Answer::error(ErrorCode::Expired));
        };
        let matches = match (&pending.sign_in, code) {
            (Some(sign_in), Some(code)) => sign_in.code == code && ctx.now <= sign_in.expires,
            _ => false,
        };
        if !matches {
            pending.tries += 1;
            if pending.tries >= HANDBACK_TRIES {
                self.tx.delete_pending(enrollment)?;
                return Ok(Answer::error(ErrorCode::Expired));
            }
            self.tx.put_pending(enrollment, &pending)?;
            let left = HANDBACK_TRIES - pending.tries;
            return Ok(Answer::Error {
                error: ErrorCode::Code,
                message: Some(format!(
                    "Wrong code: {left} {} left.",
                    if left == 1 { "try" } else { "tries" }
                )),
                time: None,
                retry_after: None,
            });
        }
        self.tx.delete_pending(enrollment)?;
        let user = pending.sign_in.unwrap().user;
        match pending.kind {
            // a key is only ever used for one device (the pending
            // enrollment's is the request's)
            Kind::New { .. } if self.key_use.is_some() => Ok(Answer::error(ErrorCode::Malformed)),
            // the name the device asked for is left out: the server names it
            Kind::New { platform, .. } => {
                // (started before platforms were checked, it has what the
                // device sent)
                let platform = known_platform(&platform).to_owned();
                let user_id = user.id.clone();
                let name = self.device_name(&user, &platform)?;
                // one user can't take all of the network's addresses
                let devices = self.tx.count_user_devices(&user_id)?;
                if devices >= self.settings.max_devices_per_user {
                    self.log(
                        ctx.now,
                        format!(
                            "{} can't enroll {name}: already {devices} devices",
                            user.display
                        ),
                    )?;
                    return Ok(Answer::Error {
                        error: ErrorCode::Denied,
                        message: Some(format!(
                            "You have {devices} devices already, the most allowed: remove one \
                             first."
                        )),
                        time: None,
                        retry_after: None,
                    });
                }
                let groups = user.groups.clone();
                let Some(id) = self.create_device(
                    name.clone(),
                    platform.clone(),
                    Some(user_id.clone()),
                    groups,
                    None,
                    pending.key,
                    DeviceKind::default(),
                    ctx.now,
                )?
                else {
                    return Ok(Answer::error(ErrorCode::Internal));
                };
                self.key_known = true;
                self.log(
                    ctx.now,
                    format!("{} enrolled {name} ({platform})", user.display),
                )?;
                self.notify_user(
                    &user_id,
                    id,
                    format!("New device {name} ({platform}) joined your account"),
                    ctx.now,
                )?;
                self.ok(id, ctx.now)
            }
            Kind::Reauth(id) => {
                let mut device = self.device(&id)?;
                if device.removed || device.key != request.key {
                    return Ok(Answer::error(ErrorCode::Expired));
                }
                device.reauth = false;
                device.dirty = true;
                let name = device.name.clone();
                self.tx.put_device(&id, &device)?;
                self.update_groups(id, &mut device, user.groups, ctx.now)?;
                self.log(
                    ctx.now,
                    format!("{} signed in again for {name}", user.display),
                )?;
                self.ok(id, ctx.now)
            }
        }
    }

    /// Tell a user's other devices, through their bundles.
    fn notify_user(&mut self, user: &str, except: DeviceId, text: String, now: u64) -> Result<()> {
        for (id, mut device) in self.tx.user_devices(user)? {
            if id == except {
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
            self.tx.put_device(&id, &device)?;
        }
        Ok(())
    }

    /// The device a request's key belongs to, if it's its current key.
    /// Otherwise the answer: unknown, or removed (a replaced key).
    fn current(
        &mut self,
        request: &Request,
        ctx: &Context,
    ) -> Result<std::result::Result<(DeviceId, Device), Answer>> {
        let key_use = self.key_use;
        let id = match key_use {
            None => return Ok(Err(Answer::error(ErrorCode::Unknown))),
            Some(KeyUse::Current(id) | KeyUse::Replaced(id)) => id,
        };
        let device = match self.key_device.take() {
            Some(device) => device,
            None => self.device(&id)?,
        };
        // a replica's own node never asks: its keys are only in the
        // replica's process (and its state directory), so a request with
        // one comes from wherever they leaked to, e.g. the lighthouse's
        // sandboxed node; it must not get certificates for keys of its own
        if device.managed {
            limited!(
                log::Level::Warn,
                device = device.name.as_str();
                "a request with a key of the server's own node: refused"
            );
            return Ok(Err(Answer::error(ErrorCode::Denied)));
        }
        match key_use.unwrap() {
            KeyUse::Current(id) if device.removed => Ok(Err(self.removed(id, device, ctx)?)),
            KeyUse::Current(id) => Ok(Ok((id, device))),
            KeyUse::Replaced(id) => {
                // a retry of the renewal that replaced it is fine
                if let (Body::Renew { new_key }, Some((old, new))) = (&request.body, device.renewal)
                    && old == request.key.fingerprint()
                    && new == new_key.fingerprint()
                    && device.key == *new_key
                    && !device.removed
                {
                    return Ok(Err(self.ok_with(id, device, ctx.now)?));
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
                    )?;
                    return Ok(Err(Answer::error(ErrorCode::Challenge)));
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
                    )?;
                    self.remove(id, ctx.now)?;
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
                        )?;
                    }
                }
                let device = self.device(&id)?;
                Ok(Err(self.removed(id, device, ctx)?))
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
    fn check_user(
        &mut self,
        id: DeviceId,
        device: &mut Device,
        ctx: &Context,
    ) -> Result<Option<Answer>> {
        let Some(user) = device.user.clone() else {
            return Ok(None);
        };
        match self.directory.check(self.tx, &user)? {
            Check::Allowed { groups } if !device.reauth => {
                self.update_groups(id, device, groups, ctx.now)?;
                Ok(None)
            }
            Check::Allowed { .. } => Ok(Some(Answer::Reauth {
                url: self.settings.url.clone(),
            })),
            Check::Reauth => {
                self.require_reauth(&user, ctx.now)?;
                Ok(Some(Answer::Reauth {
                    url: self.settings.url.clone(),
                }))
            }
        }
    }

    /// The device's user has `groups` now: a new certificate, and an end to
    /// the current one, if the device has others.
    fn update_groups(
        &mut self,
        id: DeviceId,
        device: &mut Device,
        groups: Vec<String>,
        now: u64,
    ) -> Result<()> {
        if device.groups == groups {
            return Ok(());
        }
        let text = format!(
            "{}'s groups changed at the provider: {} instead of {}",
            device.name,
            list(&groups),
            list(&device.groups)
        );
        self.change_groups(id, device, groups, now)?;
        self.log(now, text)
    }

    /// See `Server::apply_groups`.
    fn apply_groups(&mut self, user: &str, now: u64) -> Result<()> {
        let Check::Allowed { groups } = self.directory.check(self.tx, user)? else {
            return Ok(());
        };
        for (id, mut device) in self.tx.user_devices(user)? {
            self.update_groups(id, &mut device, groups.clone(), now)?;
        }
        Ok(())
    }

    fn require_reauth(&mut self, user: &str, now: u64) -> Result<()> {
        for (id, mut device) in self.tx.user_devices(user)? {
            if !device.reauth {
                device.reauth = true;
                self.tx.put_device(&id, &device)?;
                self.log(now, format!("{} has to sign in again", device.name))?;
            }
        }
        Ok(())
    }

    fn config(&mut self, request: &Request, serial: u64, ctx: &Context) -> Result<Answer> {
        let (id, mut device) = match self.current(request, ctx)? {
            Ok(current) => current,
            Err(answer) => return Ok(answer),
        };
        if let Some(answer) = self.check_user(id, &mut device, ctx)? {
            return Ok(answer);
        }
        let current = device.bundle.as_ref().map_or(0, |b| b.bundle().serial);
        let stale = device.dirty
            || device.generation != self.generation()?
            || device.bundle.as_ref().is_none_or(|b| {
                let b = b.bundle();
                ctx.now >= b.issued_at + (b.expires - b.issued_at) / 2
            });
        if serial == current && !stale {
            // it has this bundle: told the admin, for a machine
            if device.machine && device.confirmed != serial {
                device.confirmed = serial;
                self.tx.put_device(&id, &device)?;
            }
            return Ok(Answer::Unchanged);
        }
        self.ok_with(id, device, ctx.now)
    }

    /// The grant of the enrollment code `code`, and what it's stored under
    /// (see `code_key`).
    fn grant(&self, code: &str) -> Result<Option<(String, Grant)>> {
        let key = code_key(code);
        if let Some(grant) = self.tx.code(&key)? {
            return Ok(Some((key, grant)));
        }
        // a storage may still have codes from before they were hashed,
        // under the codes themselves. Nothing as long as a hash is looked
        // up like that: a hash read from the database isn't a code
        if code.len() != key.len()
            && let Some(grant) = self.tx.code(code)?
        {
            return Ok(Some((code.to_owned(), grant)));
        }
        Ok(None)
    }

    fn renew(&mut self, request: &Request, new_key: &PublicKey, ctx: &Context) -> Result<Answer> {
        let (id, mut device) = match self.current(request, ctx)? {
            Ok(current) => current,
            Err(answer) => return Ok(answer),
        };
        if self.tx.key_use(&new_key.fingerprint())?.is_some() {
            return Ok(Answer::error(ErrorCode::Malformed));
        }
        // not before `renew_after` (allowing for the device's clock), as
        // devices do: otherwise one device could renew in a loop, and as
        // each removed device's keys go on the blocklist, grow everyone's
        // bundles beyond what devices accept
        let renew_after = renew_after(&device.certificate);
        if !device.renew_requested && ctx.now.saturating_add(MAX_CLOCK_SKEW) < renew_after {
            return Ok(Answer::Error {
                error: ErrorCode::Busy,
                message: Some("not time to renew yet".into()),
                time: None,
                retry_after: Some(renew_after - ctx.now),
            });
        }
        if let Some(answer) = self.check_user(id, &mut device, ctx)? {
            return Ok(answer);
        }
        if !self.replace_key(id, &mut device, new_key, ctx.now)? {
            return Ok(Answer::error(ErrorCode::Internal));
        }
        self.ok_with(id, device, ctx.now)
    }

    /// Give device `id` a certificate for `new_key`, replacing its key;
    /// false if the certificate can't be issued (logged).
    fn replace_key(
        &mut self,
        id: DeviceId,
        device: &mut Device,
        new_key: &PublicKey,
        now: u64,
    ) -> Result<bool> {
        let Some(certificate) = issue(
            self.ca,
            self.settings,
            &device.name,
            &device.addresses,
            &device.groups,
            &device.hostnames,
            &device.segments,
            new_key,
            now,
        ) else {
            let message = too_large(&device.name);
            self.log(now, message)?;
            return Ok(false);
        };
        let old = device.key.fingerprint();
        device
            .keys
            .push((new_key.fingerprint(), certificate.tbs().not_after));
        // renewals are half a lifetime apart, so older keys' certificates
        // have mostly expired long ago, and need no blocklist entries
        // anymore. Not after renewals the server asked for, which can
        // follow each other closely: those are blocked now (the device is
        // several keys on), or they'd be forgotten when it's removed
        let excess = device.keys.len().saturating_sub(MAX_KEYS_PER_DEVICE);
        for (fingerprint, not_after) in device.keys.drain(..excess) {
            if not_after >= now {
                self.tx.revoke_key(&fingerprint, &id, now, not_after)?;
            }
        }
        device.key = new_key.clone();
        device.certificate = certificate;
        device.renewal = Some((old, new_key.fingerprint()));
        device.renewed_at = Some(now);
        device.renew_requested = false;
        device.dirty = true;
        self.tx.put_device(&id, device)?;
        self.tx.set_key_use(&old, KeyUse::Replaced(id))?;
        self.tx
            .set_key_use(&new_key.fingerprint(), KeyUse::Current(id))?;
        Ok(true)
    }

    /// Give the device `groups`, in a new certificate (see
    /// `replace_certificate`).
    fn change_groups(
        &mut self,
        id: DeviceId,
        device: &mut Device,
        groups: Vec<String>,
        now: u64,
    ) -> Result<()> {
        device.groups = groups;
        self.replace_certificate(id, device, now)
    }

    /// The device is asked to renew at its next poll, for a certificate
    /// with what changed.
    fn request_renewal(&mut self, id: DeviceId, device: &mut Device) -> Result<()> {
        device.renew_requested = true;
        device.dirty = true;
        self.tx.put_device(&id, device)
    }

    /// `request_renewal`, and its keys are blocked once it had a poll
    /// interval to do so: their certificates have what it shouldn't
    /// anymore. A device that can't renew by then is cut off until it does.
    fn replace_certificate(&mut self, id: DeviceId, device: &mut Device, now: u64) -> Result<()> {
        self.request_renewal(id, device)?;
        // its earlier keys too: a certificate is renewed halfway through
        // its time, and the one before has the same in it. A device that
        // kept that key would go on with it once peers forget the newer
        // certificate with its blocked key
        let effective = now.saturating_add(self.settings.poll_interval);
        for &(fingerprint, not_after) in &device.keys {
            if not_after >= now {
                self.tx
                    .revoke_key(&fingerprint, &id, effective, not_after)?;
            }
        }
        self.tx.revoke_key(
            &device.key.fingerprint(),
            &id,
            effective,
            device.certificate.tbs().not_after,
        )
    }

    fn reauth(&mut self, request: &Request, ctx: &Context) -> Result<Answer> {
        let (id, device) = match self.current(request, ctx)? {
            Ok(current) => current,
            Err(answer) => return Ok(answer),
        };
        if device.user.is_none() {
            return Ok(Answer::error(ErrorCode::Denied));
        }
        let enrollment = random::<16>().to_vec();
        let url = self.sign_in_url(&enrollment);
        self.tx.delete_pending_of(&request.key)?;
        self.tx.put_pending(
            &enrollment,
            &Pending {
                kind: Kind::Reauth(id),
                key: request.key.clone(),
                started: ctx.now,
                ip: ctx.ip,
                sign_in: None,
                tries: 0,
            },
        )?;
        Ok(Answer::Pending {
            enrollment,
            url: Some(url),
        })
    }

    /// A name for a new device of `user`: `<user>-<platform>-<n>`, with
    /// the user's part from their display name (an email address's local
    /// part), `device` for a platform that isn't known (see
    /// `known_platform`), and the first `n` from 1 no device has. Devices
    /// that sign in don't choose their names: they'd end up in
    /// certificates, and another user's device could claim one.
    fn device_name(&self, user: &User, platform: &str) -> Result<String> {
        fn part(text: &str, fallback: &str) -> String {
            let words: Vec<String> = text
                .split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|w| !w.is_empty())
                .map(str::to_ascii_lowercase)
                .collect();
            let mut part = words.join("-");
            part.truncate(24);
            let part = part.trim_end_matches('-');
            if part.is_empty() {
                fallback.to_owned()
            } else {
                part.to_owned()
            }
        }
        let who = part(user.display.split('@').next().unwrap_or_default(), "user");
        let platform = match known_platform(platform) {
            OTHER_PLATFORM => "device",
            known => known,
        };
        let taken = self.taken_names(false)?;
        Ok((1..)
            .map(|n| format!("{who}-{platform}-{n}"))
            .find(|name| !taken.contains(name))
            .unwrap_or_default())
    }

    /// The names (lowercase) that devices have: their own, and their
    /// hostnames. With `others`, without the managed nodes' own: those
    /// share theirs.
    fn taken_names(&self, others: bool) -> Result<HashSet<String>> {
        let mut taken = HashSet::new();
        for (_, device) in self.tx.devices()? {
            if !device.removed && !(others && device.managed) {
                taken.insert(device.name.to_ascii_lowercase());
                taken.extend(device.hostnames);
            }
        }
        Ok(taken)
    }

    /// Whether a new device can have `name`: with a `hostname_zone`, a
    /// hostname (but for its case) that's still free.
    fn check_name(&self, name: &str) -> Result<std::result::Result<(), String>> {
        if self.settings.hostname_zone.is_none() {
            return Ok(Ok(()));
        }
        let hostname = name.to_ascii_lowercase();
        if !valid_hostname(&hostname) {
            return Ok(Err(not_a_hostname(name)));
        }
        if self.taken_names(false)?.contains(&hostname) {
            return Ok(Err(format!("the name {name} is taken")));
        }
        Ok(Ok(()))
    }

    /// With a `hostname_zone`: give the devices that have none yet their
    /// own names as hostnames, if they are ones and no other device has the
    /// same (the managed nodes share theirs), and ask those whose
    /// certificates lack hostnames to renew. For devices from before the
    /// zone was set: new ones have theirs from the start.
    fn assign_hostnames(&mut self) -> Result<()> {
        if self.settings.hostname_zone.is_none() {
            return Ok(());
        }
        let mut devices = self.tx.devices()?;
        devices.retain(|(_, d)| !d.removed);
        // who has a name: how many devices as their own (the managed ones
        // count once), and who as a hostname
        let mut own: HashMap<String, usize> = HashMap::new();
        let mut managed: HashSet<String> = HashSet::new();
        let mut assigned: HashSet<String> = HashSet::new();
        for (_, device) in &devices {
            let name = device.name.to_ascii_lowercase();
            if !device.managed || managed.insert(name.clone()) {
                *own.entry(name).or_default() += 1;
            }
            if !device.managed {
                assigned.extend(device.hostnames.iter().cloned());
            }
        }
        let mut changed = 0;
        for (id, mut device) in devices {
            let name = device.name.to_ascii_lowercase();
            let named = valid_hostname(&name)
                && !device.hostnames.contains(&name)
                && device.hostnames.len() < MAX_HOSTNAMES
                && own.get(&name) == Some(&1)
                && !assigned.contains(&name);
            if named {
                device.hostnames.insert(0, name);
            }
            let outdated = device.certificate.tbs().hostnames != device.hostnames;
            // (a managed one's replica sees that itself)
            if !named && (!outdated || device.renew_requested || device.managed) {
                continue;
            }
            changed += 1;
            match device.managed {
                // renewed by its replica (see `Server::hostnames_outdated`)
                true => self.tx.put_device(&id, &device)?,
                false => self.request_renewal(id, &mut device)?,
            }
        }
        if changed > 0 {
            // everyone gets the zone
            self.bump_generation()?;
            self.log.push(format!(
                "{changed} devices get new certificates, with their names for DNS"
            ));
        }
        Ok(())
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
        kind: DeviceKind,
        now: u64,
    ) -> Result<Option<DeviceId>> {
        let DeviceKind { managed, machine } = kind;
        // its own name, unless another device has it by now
        let mut hostnames = Vec::new();
        if self.settings.hostname_zone.is_some() {
            let hostname = name.to_ascii_lowercase();
            if valid_hostname(&hostname) && !self.taken_names(managed)?.contains(&hostname) {
                hostnames.push(hostname);
            } else {
                self.log(
                    now,
                    format!("{name} gets no name in DNS: invalid, or taken"),
                )?;
            }
        }
        let addresses = match addresses {
            // fixed by an enrollment code: unless a device has one already
            Some(addresses) => {
                if let Some(addr) = self.in_use(&addresses, now, false)? {
                    self.log(
                        now,
                        format!("{name} can't enroll: its address {addr} is taken"),
                    )?;
                    return Ok(None);
                }
                addresses
            }
            None => {
                let Some(addresses) = self.allocate(now)? else {
                    self.log(now, format!("no free address for {name}"))?;
                    return Ok(None);
                };
                addresses
            }
        };
        if !valid_addresses(&addresses) {
            return Ok(None);
        }
        let Some(certificate) = issue(
            self.ca,
            self.settings,
            &name,
            &addresses,
            &groups,
            &hostnames,
            &[],
            &key,
            now,
        ) else {
            self.log(now, too_large(&name))?;
            return Ok(None);
        };
        let id = random::<16>();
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
        )?;
        let device = Device {
            name,
            platform,
            user,
            addresses,
            groups,
            hostnames,
            segments: Vec::new(),
            keys: vec![(key.fingerprint(), certificate.tbs().not_after)],
            key,
            certificate,
            renewal: None,
            renewed_at: None,
            bundle: None,
            generation: self.generation()?,
            dirty: true,
            notices: Vec::new(),
            next_notice: 0,
            removed: false,
            reauth: false,
            managed,
            replica: None,
            endpoint: None,
            relay: false,
            renew_requested: false,
            machine,
            rules: Vec::new(),
            confirmed: 0,
        };
        // the device first: its keys refer to it
        self.tx.put_device(&id, &device)?;
        self.tx
            .set_key_use(&device.key.fingerprint(), KeyUse::Current(id))?;
        Ok(Some(id))
    }

    /// The addresses devices have, and with `codes`, those unexpired
    /// enrollment codes fix. A removed device's addresses become free once
    /// its last certificate expired: nobody accepts them anymore.
    fn taken(&self, now: u64, codes: bool) -> Result<HashSet<IpAddr>> {
        let mut taken: HashSet<IpAddr> = self
            .tx
            .holders()?
            .into_iter()
            .filter(|d| !d.removed || d.keys.iter().any(|&(_, until)| until >= now))
            .flat_map(|d| d.addresses.into_iter().map(|a| a.addr()))
            .collect();
        if codes {
            taken.extend(self.tx.code_addresses(now)?.iter().map(|a| a.addr()));
        }
        Ok(taken)
    }

    fn in_use(&self, addresses: &[Prefix], now: u64, codes: bool) -> Result<Option<IpAddr>> {
        let taken = self.taken(now, codes)?;
        Ok(addresses
            .iter()
            .map(|a| a.addr())
            .find(|a| taken.contains(a)))
    }

    /// Whether `addresses` can be an enrollment code's: valid for a
    /// certificate, each in another network (in their order, not
    /// necessarily all of them) with its prefix length, and free (see
    /// `taken`, codes included). Reserved addresses (and those outside the
    /// pools) are fine: they're kept for such devices. Err with what's
    /// wrong.
    fn check_fixed(
        &self,
        addresses: &[Prefix],
        now: u64,
    ) -> Result<std::result::Result<(), String>> {
        if !valid_addresses(addresses) {
            return Ok(Err(format!("addresses: 1 to {MAX_ADDRESSES}, each once")));
        }
        let networks = &self.settings.networks;
        let mut next = 0;
        for address in addresses {
            let Some(i) = networks
                .iter()
                .position(|r| r.network.contains(address.addr()))
            else {
                return Ok(Err(format!("{address} is in none of the networks")));
            };
            let network = networks[i].network.network();
            if i < next {
                return Ok(Err(format!(
                    "{address}: one address per network, in the order of the networks"
                )));
            }
            if address.len() != network.len() {
                return Ok(Err(format!(
                    "{address}: its network {network} needs /{}",
                    network.len()
                )));
            }
            let (first, last) = span(network);
            let at = bits(address.addr());
            if at == first || (address.addr().is_ipv4() && at == last) {
                return Ok(Err(format!(
                    "{address} is the network's own address, not a host's"
                )));
            }
            next = i + 1;
        }
        if let Some(addr) = self.in_use(addresses, now, true)? {
            return Ok(Err(format!(
                "{addr} is taken: a device has it (or had it, with a certificate that's still \
                 valid), or another enrollment code fixes it"
            )));
        }
        Ok(Ok(()))
    }

    /// One free address in each network's pool: none a device has or an
    /// enrollment code fixes (see `taken`), nor one the settings name.
    fn allocate(&self, now: u64) -> Result<Option<Vec<Prefix>>> {
        let taken = self.taken(now, true)?;
        let settings = self.settings;
        let known = |addr: IpAddr| {
            let mapped = to_mapped(addr);
            settings.lighthouses.contains(&mapped)
                || settings.relays.contains(&mapped)
                || settings.hosts.iter().any(|(a, _)| *a == mapped)
        };
        Ok(settings
            .networks
            .iter()
            .map(|range| {
                let network = range.network.network();
                let v4 = network.addr().is_ipv4();
                let reserved: Vec<(u128, u128)> = settings
                    .reserved
                    .iter()
                    .filter(|r| r.addr().is_ipv4() == v4)
                    .map(|r| span(r.network()))
                    .collect();
                let (net_first, net_last) = span(network);
                let (mut at, last) = span(range.pool.map_or(network, |p| p.network()));
                loop {
                    // reserved ranges at once: they may be huge
                    if let Some(&(_, end)) = reserved.iter().find(|&&(s, e)| s <= at && at <= e) {
                        if end >= last {
                            return None;
                        }
                        at = end + 1;
                        continue;
                    }
                    let addr = from_bits(v4, at);
                    // neither the network's own address, nor (in IPv4) its
                    // broadcast address
                    let host = at != net_first && (!v4 || at != net_last);
                    if host && !known(addr) && !taken.contains(&addr) {
                        return Prefix::new(addr, network.len());
                    }
                    if at == last {
                        return None;
                    }
                    at += 1;
                }
            })
            .collect::<Option<Vec<_>>>()
            .filter(|a| !a.is_empty()))
    }

    fn remove(&mut self, id: DeviceId, now: u64) -> Result<()> {
        if let Some(mut device) = self.tx.device(&id)?
            && !device.removed
        {
            device.removed = true;
            self.tx.put_device(&id, &device)?;
            self.bump_generation()?;
            self.log(now, format!("removed {}", device.name))?;
        }
        Ok(())
    }

    fn removed(&mut self, id: DeviceId, device: Device, ctx: &Context) -> Result<Answer> {
        Ok(match self.bundle(id, device, ctx.now)? {
            Some(bundle) => Answer::Removed {
                bundle: bundle.as_bytes().to_vec(),
            },
            None => Answer::error(ErrorCode::Internal),
        })
    }

    /// An answer with the device's bundle, Internal if it can't be issued.
    fn ok(&mut self, id: DeviceId, now: u64) -> Result<Answer> {
        let device = self.device(&id)?;
        self.ok_with(id, device, now)
    }

    /// `ok`, with the device as it's stored.
    fn ok_with(&mut self, id: DeviceId, device: Device, now: u64) -> Result<Answer> {
        Ok(match self.bundle(id, device, now)? {
            Some(bundle) => Answer::Ok {
                bundle: bundle.as_bytes().to_vec(),
            },
            None => Answer::error(ErrorCode::Internal),
        })
    }

    /// The device's bundle: the current one if it's up to date, otherwise
    /// a new one. None if it would be beyond the limits devices accept
    /// (logged once until a bundle can be issued again).
    fn bundle(
        &mut self,
        id: DeviceId,
        mut device: Device,
        now: u64,
    ) -> Result<Option<SignedBundle>> {
        let generation = self.generation()?;
        if let Some(bundle) = &device.bundle {
            let b = bundle.bundle();
            let fresh = now < b.issued_at + (b.expires - b.issued_at) / 2;
            let removal_sent = device.removed && b.network.is_none();
            if (fresh && !device.dirty && device.generation == generation && !device.removed)
                || removal_sent
            {
                return Ok(Some(bundle.clone()));
            }
        }
        // not its own revoked keys: it renews, and has the new one
        let inputs = self.tx.bundle_inputs(now)?;
        let blocked = self.blocklist_for(&inputs, now, Some(id));
        // through the managed nodes, which all serve them
        let own: Vec<Ipv6Addr> = inputs
            .managed
            .iter()
            .map(|(_, node)| to_mapped(node.addresses[0].addr()))
            .collect();
        let routes = self.routes_for(id, &device, &own)?;
        let dns_forward = self.dns_forward(&device.addresses, &inputs.managed);
        let (lighthouses, relays, hosts) = self.lighthouses(inputs.managed);
        let serial = device.bundle.as_ref().map_or(1, |b| b.bundle().serial + 1);
        let network = (!device.removed).then(|| Network {
            certificate: device.certificate.clone(),
            cas: self.settings.cas.clone(),
            blocked,
            lighthouses,
            relays,
            hosts,
            dns_forward,
            routes,
            segments: self.segments_for(&device),
            machine: device.machine.then(|| {
                let mut inbound = device.rules.clone();
                inbound.extend(gateway_rules(&self.settings.routes, Some(id)));
                Machine {
                    inbound,
                    left_out: 0,
                }
            }),
            renew_after: if device.renew_requested {
                now
            } else {
                renew_after(&device.certificate)
            },
            poll_interval: match device.machine {
                true => self.settings.machine_poll_interval,
                false => self.settings.poll_interval,
            },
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
            self.ca,
        );
        let bundle = match bundle {
            Ok(bundle) => bundle,
            Err(_) => {
                if !self.too_large {
                    self.too_large = true;
                    let blocked = self.blocklist(now)?.len();
                    self.log(
                        now,
                        format!(
                            "bundles can't be issued: larger than {} KiB or beyond the \
                             limits ({blocked} blocklist entries)",
                            MAX_BUNDLE >> 10
                        ),
                    )?;
                }
                return Ok(None);
            }
        };
        self.too_large = false;
        device.bundle = Some(bundle.clone());
        device.generation = generation;
        device.dirty = false;
        self.tx.put_device(&id, &device)?;
        Ok(Some(bundle))
    }

    /// The segments `device` gets: those it's in, if they're defined and
    /// its certificate lists them already. Until it renewed, it isn't in
    /// the others for its peers either.
    fn segments_for(&self, device: &Device) -> Vec<Segment> {
        let listed = &device.certificate.tbs().segments;
        self.settings
            .segments
            .iter()
            .filter(|s| device.segments.contains(&s.name) && listed.contains(&s.name))
            .cloned()
            .collect()
    }

    /// The routes `device` (with ID `id`) gets: those its groups allow,
    /// through their gateways (`lighthouses`: the managed nodes), each
    /// network once. Not to networks it serves itself.
    fn routes_for(
        &self,
        id: DeviceId,
        device: &Device,
        lighthouses: &[Ipv6Addr],
    ) -> Result<Vec<Route>> {
        let groups = &device.certificate.tbs().groups;
        let served = |prefix: Prefix| {
            self.settings
                .routes
                .iter()
                .any(|r| r.prefix == prefix && r.gateways.contains(&id))
        };
        let mut gateways: HashMap<DeviceId, Option<Ipv6Addr>> = HashMap::new();
        let mut routes: Vec<Route> = Vec::new();
        for route in &self.settings.routes {
            if !route.allows(groups)
                || served(route.prefix)
                || routes.iter().any(|r| r.prefix == route.prefix)
            {
                continue;
            }
            let mut through = Vec::with_capacity(route.gateways.len());
            for &gateway in &route.gateways {
                let via = match gateways.get(&gateway) {
                    Some(via) => *via,
                    None => {
                        let via = self
                            .tx
                            .device(&gateway)?
                            .filter(|g| g.machine && !g.removed)
                            .map(|g| to_mapped(g.addresses[0].addr()));
                        gateways.insert(gateway, via);
                        via
                    }
                };
                through.extend(via);
            }
            if route.gateways.is_empty() {
                through.extend(lighthouses.iter().take(MAX_GATEWAYS));
            }
            let mut through = through.into_iter();
            if let Some(via) = through.next() {
                routes.push(Route {
                    prefix: route.prefix,
                    via,
                    backups: through.collect(),
                });
            }
        }
        Ok(routes)
    }

    /// The split-DNS zones for a device with `addresses`: the configured
    /// ones, and the zone of the devices' names, answered by the managed
    /// nodes, at addresses of the device's families. Without that one if
    /// it's configured, too (then that counts), or there's no room for it.
    fn dns_forward(
        &self,
        addresses: &[Prefix],
        managed: &[(DeviceId, Device)],
    ) -> Vec<zones::Forward> {
        let mut forwards = self.settings.dns_forward.clone();
        let Some(zone) = &self.settings.hostname_zone else {
            return forwards;
        };
        let servers: Vec<IpAddr> = managed
            .iter()
            .filter_map(|(_, node)| {
                node.addresses.iter().map(|a| a.addr()).find(|server| {
                    addresses
                        .iter()
                        .any(|a| a.addr().is_ipv4() == server.is_ipv4())
                })
            })
            .take(zones::MAX_SERVERS)
            .collect();
        let zones: Vec<&String> = forwards.iter().flat_map(|f| &f.zones).collect();
        let room = forwards.len() < zones::MAX_FORWARDS && zones.len() < zones::MAX_ZONES;
        if room && !zones.contains(&zone) && !servers.is_empty() {
            forwards.push(zones::Forward {
                zones: vec![zone.clone()],
                servers,
                fallback: true,
            });
        }
        forwards
    }

    /// The lighthouses, relays and hosts bundles list: the configured
    /// ones, and every replica's own node.
    #[allow(clippy::type_complexity)]
    fn lighthouses(
        &self,
        managed: Vec<(DeviceId, Device)>,
    ) -> (Vec<Ipv6Addr>, Vec<Ipv6Addr>, Vec<(Ipv6Addr, Vec<String>)>) {
        let mut lighthouses = self.settings.lighthouses.clone();
        let mut relays = self.settings.relays.clone();
        let mut hosts = self.settings.hosts.clone();
        for (_, node) in managed {
            let address = to_mapped(node.addresses[0].addr());
            lighthouses.push(address);
            if node.relay {
                relays.push(address);
            }
            if let Some(endpoint) = node.endpoint {
                hosts.retain(|(a, _)| *a != address);
                hosts.push((address, vec![endpoint]));
            }
        }
        (lighthouses, relays, hosts)
    }

    /// The configured entries, and the keys of removed devices whose
    /// certificates haven't expired yet.
    fn blocklist(&self, now: u64) -> Result<Vec<BlockedEntry>> {
        let inputs = self.tx.bundle_inputs(now)?;
        Ok(self.blocklist_for(&inputs, now, None))
    }

    /// The blocklist, for `device`'s bundle: without its own revoked keys.
    fn blocklist_for(
        &self,
        inputs: &BundleInputs,
        now: u64,
        device: Option<DeviceId>,
    ) -> Vec<BlockedEntry> {
        let mut entries = self.settings.blocked.clone();
        for &(fingerprint, owner, not_after) in &inputs.revoked {
            if Some(owner) != device {
                entries.push(BlockedEntry {
                    what: Blocked::Key(fingerprint),
                    not_after: Some(not_after),
                });
            }
        }
        for &(fingerprint, not_after) in &inputs.removed {
            if not_after >= now {
                entries.push(BlockedEntry {
                    what: Blocked::Key(fingerprint),
                    not_after: Some(not_after),
                });
            }
        }
        entries
    }
}

/// What the storage has the enrollment code `code` under: its SHA-256, in
/// hex. Whoever reads the database (a backup of it) doesn't learn codes
/// that still enroll devices; a code is random and long enough for a
/// plain hash.
pub fn code_key(code: &str) -> String {
    hex(digest::digest(&digest::SHA256, code.as_bytes()).as_ref())
}

/// What kind of device `Op::create_device` makes.
#[derive(Clone, Copy, Default)]
struct DeviceKind {
    managed: bool,
    machine: bool,
}

/// The firewall rules that make `gateway` (None: the managed nodes) serve
/// its `routes`, each to the groups it's for (everyone without any). The
/// most specific route decides, as in a routing table: a broader route's
/// rule leaves out the routes within it (also those through other
/// gateways), or a default route for everyone would open a LAN that's only
/// for admins (devices pick their own routes).
pub fn gateway_rules(routes: &[ServedRoute], gateway: Option<DeviceId>) -> Vec<Rule> {
    routes
        .iter()
        .filter(|route| match gateway {
            Some(id) => route.gateways.contains(&id),
            None => route.gateways.is_empty(),
        })
        .map(|route| {
            let within: Vec<Prefix> = routes
                .iter()
                .map(|r| r.prefix)
                .filter(|&p| p != route.prefix && route.prefix.covers(p))
                .collect();
            Rule {
                proto: Proto::Any,
                ports: None,
                groups: route.groups.clone(),
                cidrs: Vec::new(),
                local_cidrs: without(route.prefix, &within),
            }
        })
        .filter(|rule| !rule.local_cidrs.is_empty())
        .collect()
}

/// The prefixes that make up `prefix` without the `holes`.
fn without(prefix: Prefix, holes: &[Prefix]) -> Vec<Prefix> {
    if holes.iter().any(|h| h.covers(prefix)) {
        return Vec::new();
    }
    if !holes.iter().any(|h| prefix.covers(*h)) {
        return vec![prefix];
    }
    // some hole is within: split in halves (it's longer, so they exist)
    let len = prefix.len() + 1;
    let v4 = prefix.addr().is_ipv4();
    let low = bits(prefix.network().addr());
    let width = if v4 { 32 } else { 128 };
    [low, low | 1 << (width - u32::from(len))]
        .into_iter()
        .filter_map(|at| Prefix::new(from_bits(v4, at), len))
        .flat_map(|half| without(half, holes))
        .collect()
}

/// Groups, hostnames or segments, for the audit log.
fn list(groups: &[String]) -> String {
    if groups.is_empty() {
        "none".into()
    } else {
        groups.join(", ")
    }
}

fn not_a_hostname(name: &str) -> String {
    format!(
        "{name:?} can't be a name in DNS: only letters, digits and hyphens (not at the start or \
         end), at most 63"
    )
}

/// When a device may renew `certificate`: halfway through its lifetime.
pub fn renew_after(certificate: &Certificate) -> u64 {
    let tbs = certificate.tbs();
    tbs.issued_at + (tbs.not_after - tbs.issued_at) / 2
}

/// The keys a device's record keeps (for the blocklist once it's
/// removed), newest first.
const MAX_KEYS_PER_DEVICE: usize = 4;

/// A certificate, unless it would be too large (`MAX_CERTIFICATE_LEN`):
/// with too many groups, say.
#[allow(clippy::too_many_arguments)]
fn issue(
    ca: &SigningKey,
    settings: &Settings,
    name: &str,
    addresses: &[Prefix],
    groups: &[String],
    hostnames: &[String],
    segments: &[String],
    key: &PublicKey,
    now: u64,
) -> Option<Certificate> {
    let tbs = Tbs {
        name: name.to_owned(),
        addresses: addresses.to_vec(),
        groups: groups.to_vec(),
        segments: segments.to_vec(),
        hostnames: match settings.hostname_zone {
            Some(_) => hostnames.to_vec(),
            None => Vec::new(),
        },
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

/// An address as a number (IPv4 in the low 32 bits).
fn bits(addr: IpAddr) -> u128 {
    match addr {
        IpAddr::V4(a) => u128::from(a.to_bits()),
        IpAddr::V6(a) => a.to_bits(),
    }
}

fn from_bits(v4: bool, bits: u128) -> IpAddr {
    if v4 {
        IpAddr::V4(Ipv4Addr::from_bits(bits as u32))
    } else {
        IpAddr::V6(Ipv6Addr::from_bits(bits))
    }
}

/// A prefix's first and last address, as numbers (see `bits`).
fn span(prefix: Prefix) -> (u128, u128) {
    let width = if prefix.addr().is_ipv4() { 32 } else { 128 };
    let first = bits(prefix.network().addr());
    let hosts = u128::MAX
        .checked_shr(128 - width + u32::from(prefix.len()))
        .unwrap_or(0);
    (first, first | hosts)
}

/// Helpers for tests of servers, also on other storage (with the feature
/// `testing`): a server for `https://weft.example.com` with a fake
/// directory, and devices that enroll with it.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use super::*;
    use crate::storage::MemoryStorage;

    pub const URL: &str = "https://weft.example.com";

    /// A directory that answers what the test says: allowed (in group
    /// "staff"), or reauth.
    pub struct Fake(pub bool);

    impl<T> Directory<T> for Fake {
        fn check(&mut self, _: &T, _user: &str) -> Result<Check> {
            Ok(if self.0 {
                Check::Allowed {
                    groups: vec!["staff".into()],
                }
            } else {
                Check::Reauth
            })
        }
    }

    pub type TestServer<S = MemoryStorage> = Server<Fake, S>;

    /// A server on a new `MemoryStorage`, with a new CA.
    pub fn server() -> (TestServer, TrustAnchor) {
        server_on(SigningKey::generate(), MemoryStorage::new())
    }

    /// A server with `ca` on `storage`.
    pub fn server_on<S: Storage>(ca: SigningKey, storage: S) -> (TestServer<S>, TrustAnchor)
    where
        Fake: for<'a> Directory<S::Tx<'a>>,
    {
        let anchor = TrustAnchor {
            public_key: ca.public_key().clone(),
            name: Some("net".into()),
            not_after: None,
        };
        (
            Server::new(settings(&anchor), ca, Fake(true), storage).unwrap(),
            anchor,
        )
    }

    pub fn settings(anchor: &TrustAnchor) -> Settings {
        Settings {
            url: URL.into(),
            cas: vec![anchor.clone()],
            networks: vec![
                AddressRange::new("fd00::/64".parse().unwrap()),
                AddressRange::new("10.0.0.0/24".parse().unwrap()),
            ],
            reserved: vec![],
            // short, so that renewals are due right away (see `renew`)
            certificate_lifetime: 400,
            bundle_lifetime: 3 * 86400,
            poll_interval: 3600,
            max_devices_per_user: 16,
            lighthouses: vec!["fd00::1".parse().unwrap()],
            relays: vec![],
            hosts: vec![("fd00::1".parse().unwrap(), vec!["192.0.2.1:4242".into()])],
            blocked: vec![],
            dns_forward: Vec::new(),
            hostname_zone: None,
            routes: Vec::new(),
            segments: Vec::new(),
            machine_poll_interval: 60,
        }
    }

    pub fn ctx(now: u64) -> Context {
        Context {
            now,
            ip: Some("192.0.2.9".parse().unwrap()),
        }
    }

    pub fn send<S: Storage>(
        server: &mut TestServer<S>,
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

    pub fn user(id: &str) -> User {
        User {
            id: id.into(),
            display: format!("{id}@example.com"),
            groups: vec!["staff".into()],
        }
    }

    pub fn enroll_body() -> Body {
        Body::Enroll {
            name: "laptop".into(),
            platform: "linux".into(),
            code: None,
            machine: false,
        }
    }

    /// Enroll by signing in as `user`; the device's first bundle.
    pub fn enroll<S: Storage>(
        server: &mut TestServer<S>,
        key: &SigningKey,
        user_id: &str,
    ) -> SignedBundle {
        let answer = enroll_at(server, key, user_id, 100);
        let Answer::Ok { bundle } = answer else {
            panic!("{answer:?}")
        };
        SignedBundle::decode(&bundle).unwrap()
    }

    /// Enroll by signing in as `user`, starting at `t`: the last answer.
    pub fn enroll_at<S: Storage>(
        server: &mut TestServer<S>,
        key: &SigningKey,
        user_id: &str,
        t: u64,
    ) -> Answer {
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

    /// Everything is in the storage: another server on it (a restart, or
    /// another replica) carries on, with renewal retries and old keys.
    /// `open` opens the same storage each time.
    pub fn another_server_on_the_same_storage<S: Storage>(open: impl Fn() -> S)
    where
        Fake: for<'a> Directory<S::Tx<'a>>,
    {
        let ca = SigningKey::generate();
        let open = |ca: &SigningKey| {
            let ca = SigningKey::from_seeds(ca.public_key().algorithm(), ca.seeds()).unwrap();
            server_on(ca, open())
        };
        let (mut server, _) = open(&ca);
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
        server
            .create_code(
                Grant {
                    name: "printer".into(),
                    groups: vec![],
                    user: None,
                    addresses: Some(vec!["fd00::99/64".parse().unwrap()]),
                    machine: false,
                    expires: 1000,
                },
                100,
            )
            .unwrap()
            .unwrap();
        // a second server at the same time: it sees everything at once
        let (mut other, _) = open(&ca);
        assert_eq!(other.devices().unwrap().len(), 1);
        assert_eq!(
            other
                .in_use(&["fd00::99/64".parse().unwrap()], 300, true)
                .unwrap(),
            Some("fd00::99".parse().unwrap())
        );
        // the retry still works there, and the old key is still known
        assert!(matches!(
            send(&mut other, &key, Some(&new_key), renew, 201),
            Answer::Ok { .. }
        ));
        // challenges are the same everywhere: one from the first server
        // counts on the second
        assert!(matches!(
            send(&mut other, &key, None, Body::Config { serial: 1 }, 202),
            Answer::Removed { .. }
        ));
        drop((server, other));
        let (mut restarted, _) = open(&ca);
        assert!(restarted.devices().unwrap()[0].removed);
        assert!(restarted.audit().iter().any(|(_, t)| t.contains("old key")));
    }
}

// After every inherent impl: hax names those by their position (see
// verification/hax/README.md).
impl std::fmt::Display for SignInError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for SignInError {}

#[cfg(test)]
mod tests {
    use super::{testing::*, *};
    use crate::{
        message::{Expect, Networks, Signers},
        storage::MemoryStorage,
    };

    /// A key has one pending enrollment at a time, and makes one device.
    #[test]
    fn one_key_one_pending_enrollment() {
        let (mut server, _) = server();
        let key = SigningKey::generate();
        let start = |server: &mut TestServer, t| {
            let Answer::Pending { enrollment, .. } = send(server, &key, None, enroll_body(), t)
            else {
                panic!()
            };
            enrollment
        };
        let first = start(&mut server, 100);
        let second = start(&mut server, 101);
        assert!(server.pending_info(&first, 102).unwrap().is_none());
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
        for _ in 0..16 {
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
        let id = server
            .devices()
            .unwrap()
            .into_iter()
            .find(|d| d.user.as_deref() == Some("alice"))
            .unwrap()
            .id;
        server.remove(id, 130).unwrap();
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
        let id = server.devices().unwrap()[0].id;
        server.remove(id, 130).unwrap();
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
    fn names_devices_by_user_and_platform() {
        let (server, _) = server();
        let mut server = server;
        let name = |server: &mut Server<_, _>, display: &str, platform: &str| {
            server
                .op(|op| {
                    let user = User {
                        id: "x".into(),
                        display: display.into(),
                        groups: vec![],
                    };
                    op.device_name(&user, platform)
                })
                .unwrap()
        };
        assert_eq!(
            name(&mut server, "Alice.Smith@example.com", "android"),
            "alice-smith-android-1"
        );
        assert_eq!(name(&mut server, "@", "\u{202e}"), "user-device-1");
        // a platform isn't a way to another user's names
        assert_eq!(
            name(&mut server, "john@example.com", "smith-android"),
            "john-device-1"
        );
        assert_eq!(
            name(&mut server, "john@example.com", "Linux"),
            "john-device-1"
        );
        assert_eq!(
            name(&mut server, &"a".repeat(100), "linux"),
            format!("{}-linux-1", "a".repeat(24))
        );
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
        // named by the server, not by the device ("laptop")
        assert_eq!(tbs.name, "alice-linux-1");
        assert_eq!(network.lighthouses.len(), 1);

        // the second device gets the next addresses, and the first one a
        // notice
        let second = SigningKey::generate();
        let bundle2 = enroll(&mut server, &second, "alice");
        let tbs2 = bundle2.bundle().network.as_ref().unwrap().certificate.tbs();
        assert_eq!(tbs2.addresses[0].to_string(), "fd00::3/64");
        assert_eq!(tbs2.name, "alice-linux-2");
        let Answer::Ok { bundle: update } =
            send(&mut server, &key, None, Body::Config { serial: 1 }, 130)
        else {
            panic!()
        };
        let update = SignedBundle::decode(&update).unwrap();
        assert_eq!(update.bundle().serial, 2);
        assert!(
            update.bundle().notices[0]
                .text
                .contains("alice-linux-2 (linux)")
        );
        // then nothing changes
        assert_eq!(
            send(&mut server, &key, None, Body::Config { serial: 2 }, 140),
            Answer::Unchanged
        );
    }

    /// A device enrolled with a code for `name` (group staff) at `t`: its
    /// first bundle.
    fn enroll_with_code(
        server: &mut TestServer,
        key: &SigningKey,
        name: &str,
        t: u64,
    ) -> SignedBundle {
        let code = server
            .create_code(
                Grant {
                    name: name.into(),
                    groups: vec!["staff".into()],
                    user: None,
                    addresses: None,
                    machine: false,
                    expires: t + 1000,
                },
                t,
            )
            .unwrap()
            .unwrap();
        let body = Body::Enroll {
            name: name.into(),
            platform: "linux".into(),
            code: Some(code),
            machine: false,
        };
        let Answer::Ok { bundle } = send(server, key, None, body, t) else {
            panic!()
        };
        SignedBundle::decode(&bundle).unwrap()
    }

    /// The device's current bundle (serial 0: whatever it has).
    fn current_bundle(server: &mut TestServer, key: &SigningKey, t: u64) -> Bundle {
        let answer = send(server, key, None, Body::Config { serial: 0 }, t);
        let Answer::Ok { bundle } = answer else {
            panic!("{answer:?}")
        };
        SignedBundle::decode(&bundle).unwrap().bundle().clone()
    }

    fn blocks(bundle: &Bundle, key: &SigningKey) -> bool {
        let fingerprint = key.public_key().fingerprint();
        bundle
            .network
            .as_ref()
            .unwrap()
            .blocked
            .iter()
            .any(|e| e.what == Blocked::Key(fingerprint))
    }

    /// New groups: the device is asked to renew right away, gets them in
    /// its new certificate, and its old key is blocked for everyone else
    /// a poll interval later.
    #[test]
    fn group_changes_renew_and_revoke() {
        let (mut server, _) = server();
        server.settings.certificate_lifetime = 30 * 86400;
        let (key, other) = (SigningKey::generate(), SigningKey::generate());
        let phone = enroll_with_code(&mut server, &key, "phone", 100);
        enroll_with_code(&mut server, &other, "laptop", 100);
        let id: DeviceId = phone.bundle().device.as_slice().try_into().unwrap();
        let groups = vec!["admins".to_string()];
        assert_eq!(
            server.set_groups(id, groups.clone(), "root", 200).unwrap(),
            Ok(())
        );
        let audit = server.audit().pop().unwrap().1;
        assert_eq!(
            audit,
            "root changed phone's groups: admins instead of staff"
        );

        let bundle = current_bundle(&mut server, &key, 210);
        assert_eq!(bundle.network.as_ref().unwrap().renew_after, 210);
        let new_key = SigningKey::generate();
        let renew = Body::Renew {
            new_key: new_key.public_key().clone(),
        };
        let answer = send(&mut server, &key, Some(&new_key), renew, 220);
        let Answer::Ok { bundle } = answer else {
            panic!("{answer:?}")
        };
        let bundle = SignedBundle::decode(&bundle).unwrap();
        let network = bundle.bundle().network.as_ref().unwrap();
        assert_eq!(network.certificate.tbs().groups, groups);
        // and back to renewing halfway
        assert!(network.renew_after > 220 + 86400);

        // the old key: not blocked yet
        server.maintain(300).unwrap();
        assert!(!blocks(&current_bundle(&mut server, &other, 300), &key));
        // a poll interval after the change, for everyone but the device
        // itself
        server.maintain(200 + 3600).unwrap();
        assert!(blocks(&current_bundle(&mut server, &other, 3900), &key));
        assert!(!blocks(&current_bundle(&mut server, &new_key, 3900), &key));

        // what isn't allowed
        assert_eq!(
            server.set_groups(id, groups.clone(), "root", 4000).unwrap(),
            Ok(())
        );
        let signed_in = enroll(&mut server, &SigningKey::generate(), "alice");
        let user_device = signed_in.bundle().device.as_slice().try_into().unwrap();
        assert!(
            server
                .set_groups(user_device, vec![], "root", 4000)
                .unwrap()
                .is_err()
        );
    }

    /// A device that renewed has two certificates for a while. One that
    /// loses a group loses it in both: its earlier key is blocked along
    /// with its current one.
    #[test]
    fn group_changes_revoke_earlier_keys() {
        let (mut server, _) = server();
        server.settings.certificate_lifetime = 30 * 86400;
        let (key, other) = (SigningKey::generate(), SigningKey::generate());
        let phone = enroll_with_code(&mut server, &key, "phone", 100);
        enroll_with_code(&mut server, &other, "laptop", 100);
        let id: DeviceId = phone.bundle().device.as_slice().try_into().unwrap();
        let day = 86400;
        let renewed = SigningKey::generate();
        let renew = Body::Renew {
            new_key: renewed.public_key().clone(),
        };
        let answer = send(&mut server, &key, Some(&renewed), renew, 15 * day);
        assert!(matches!(answer, Answer::Ok { .. }), "{answer:?}");

        let changed = 16 * day;
        assert_eq!(
            server.set_groups(id, vec![], "root", changed).unwrap(),
            Ok(())
        );
        let later = changed + 3600;
        server.maintain(later).unwrap();
        let bundle = current_bundle(&mut server, &other, later);
        assert!(blocks(&bundle, &renewed));
        assert!(blocks(&bundle, &key));
    }

    /// The storage has an enrollment code's hash, which doesn't enroll
    /// anything; a code stored as it is, by an earlier version, still does,
    /// once.
    #[test]
    fn codes_are_stored_hashed() {
        let (mut server, _) = server();
        let grant = Grant {
            expires: 1000,
            ..grant("phone")
        };
        let code = server.create_code(grant.clone(), 100).unwrap().unwrap();
        let key = code_key(&code);
        assert_ne!(key, code);
        assert!(server.with_tx(|tx| tx.code(&code)).is_none());
        assert!(server.with_tx(|tx| tx.code(&key)).is_some());
        let body = |code: &str| Body::Enroll {
            name: "phone".into(),
            platform: "linux".into(),
            code: Some(code.into()),
            machine: false,
        };
        let answer = send(&mut server, &SigningKey::generate(), None, body(&key), 110);
        assert_eq!(answer, Answer::error(ErrorCode::Code));
        let answer = send(&mut server, &SigningKey::generate(), None, body(&code), 111);
        assert!(matches!(answer, Answer::Ok { .. }), "{answer:?}");
        assert!(server.with_tx(|tx| tx.code(&key)).is_none());

        // from before
        let grant = Grant {
            name: "laptop".into(),
            ..grant
        };
        server.with_tx(|tx| tx.put_code("0123456789abcdef01234567", &grant));
        let old = body("0123456789abcdef01234567");
        let answer = send(&mut server, &SigningKey::generate(), None, old.clone(), 120);
        assert!(matches!(answer, Answer::Ok { .. }), "{answer:?}");
        let answer = send(&mut server, &SigningKey::generate(), None, old, 121);
        assert_eq!(answer, Answer::error(ErrorCode::Code));
    }

    fn grant(name: &str) -> Grant {
        Grant {
            name: name.into(),
            groups: vec![],
            user: None,
            addresses: None,
            machine: false,
            expires: 1_000_000,
        }
    }

    /// Set the zone on a network that has devices: they get their own names
    /// where they can, and renew for them; without blocking anyone.
    #[test]
    fn devices_get_their_names_as_hostnames() {
        let (mut server, _) = server();
        server.settings.certificate_lifetime = 30 * 86400;
        let keys: Vec<SigningKey> = (0..4).map(|_| SigningKey::generate()).collect();
        // two can't have theirs: they'd be the same
        for (key, name) in keys.iter().zip(["Phone", "tv", "TV", "Justus' laptop"]) {
            enroll_with_code(&mut server, key, name, 100);
        }
        let node = |replica: &str| ManagedNode {
            replica: replica.into(),
            endpoint: "lh.example.com:4242".into(),
            relay: false,
        };
        let create = |server: &mut TestServer, replica| {
            let key = SigningKey::generate();
            server
                .create_managed(
                    "lighthouse",
                    "own",
                    &node(replica),
                    key.public_key().clone(),
                    100,
                )
                .unwrap()
                .unwrap()
        };
        let old_node = create(&mut server, "a");
        let mut settings = server.settings.clone();
        settings.hostname_zone = Some("internal".into());
        server.set_settings(settings.clone()).unwrap().unwrap();
        let new_node = create(&mut server, "b");

        // the replicas' nodes share theirs
        assert!(server.hostnames_outdated(old_node).unwrap());
        let new_key = SigningKey::generate();
        assert!(
            server
                .renew_managed(old_node, new_key.public_key(), 150)
                .unwrap()
        );
        for id in [old_node, new_node] {
            assert!(!server.hostnames_outdated(id).unwrap());
            let certificate = server.certificate(&id).unwrap().unwrap();
            assert_eq!(certificate.tbs().hostnames, ["lighthouse"]);
        }

        // the zone goes to both nodes, for everyone
        let bundle = current_bundle(&mut server, &keys[0], 200);
        let network = bundle.network.unwrap();
        let [forward] = &network.dns_forward[..] else {
            panic!("{:?}", network.dns_forward)
        };
        assert_eq!(forward.zones, ["internal"]);
        assert_eq!((forward.servers.len(), forward.fallback), (2, true));
        assert_eq!(network.renew_after, 200);
        let renewed = SigningKey::generate();
        let renew = Body::Renew {
            new_key: renewed.public_key().clone(),
        };
        let answer = send(&mut server, &keys[0], Some(&renewed), renew, 210);
        let Answer::Ok { bundle } = answer else {
            panic!("{answer:?}")
        };
        let bundle = SignedBundle::decode(&bundle).unwrap();
        let network = bundle.bundle().network.as_ref().unwrap();
        // the certificate's name stays as it was
        let tbs = network.certificate.tbs();
        assert_eq!(
            (tbs.name.as_str(), &tbs.hostnames[..]),
            ("Phone", &["phone".to_string()][..])
        );
        assert!(network.renew_after > 86400);
        for key in &keys[1..] {
            let network = current_bundle(&mut server, key, 220).network.unwrap();
            assert!(network.renew_after > 86400);
            assert_eq!(network.dns_forward.len(), 1);
        }
        server.maintain(100_000).unwrap();
        assert!(!blocks(
            &current_bundle(&mut server, &keys[1], 100_000),
            &keys[0]
        ));

        // the configuration's own zone counts, if it's the same
        settings.dns_forward = vec![zones::Forward {
            zones: vec!["internal".into()],
            servers: vec!["10.0.0.200".parse().unwrap()],
            fallback: false,
        }];
        server.set_settings(settings.clone()).unwrap().unwrap();
        let network = current_bundle(&mut server, &renewed, 100_010)
            .network
            .unwrap();
        assert_eq!(network.dns_forward, settings.dns_forward);
        settings.hostname_zone = Some("Internal".into());
        assert!(server.set_settings(settings).unwrap().is_err());
    }

    #[test]
    fn hostnames_for_services() {
        let (mut server, _) = server();
        server.settings.certificate_lifetime = 30 * 86400;
        server.settings.hostname_zone = Some("internal".into());
        let keys: Vec<SigningKey> = (0..2).map(|_| SigningKey::generate()).collect();
        let ids: Vec<DeviceId> = keys
            .iter()
            .zip(["web1", "web2"])
            .map(|(key, name)| {
                let bundle = enroll_with_code(&mut server, key, name, 100);
                let tbs = bundle.bundle().network.as_ref().unwrap().certificate.tbs();
                assert_eq!(tbs.hostnames, [name]);
                bundle.bundle().device.as_slice().try_into().unwrap()
            })
            .collect();
        let set = |server: &mut TestServer, i: usize, names: &[&str], t| {
            let names = names.iter().map(|n| n.to_string()).collect();
            server.set_hostnames(ids[i], names, "root", t).unwrap()
        };
        let hostnames = |server: &mut TestServer, i: usize| {
            let devices = server.devices().unwrap();
            devices
                .into_iter()
                .find(|d| d.id == ids[i])
                .unwrap()
                .hostnames
        };
        // both can have it
        assert_eq!(set(&mut server, 0, &["web", "db"], 200), Ok(()));
        assert_eq!(set(&mut server, 1, &["web"], 200), Ok(()));
        assert_eq!(hostnames(&mut server, 0), ["web1", "web", "db"]);
        assert_eq!(
            server.audit().pop().unwrap().1,
            "root changed web2's hostnames: web2, web instead of web2"
        );
        let bundle = current_bundle(&mut server, &keys[0], 210);
        assert_eq!(bundle.network.unwrap().renew_after, 210);
        // not another device's own, nor what isn't one, nor too many
        for bad in [&["web2"][..], &["a.b"], &["Web"], &["a", "a"]] {
            assert!(set(&mut server, 0, bad, 220).is_err(), "{bad:?}");
        }
        let eight = ["a", "b", "c", "d", "e", "f", "g", "h"];
        assert!(set(&mut server, 0, &eight, 220).is_err());
        assert_eq!(hostnames(&mut server, 0), ["web1", "web", "db"]);
        // no new device gets a name that's taken, or isn't one
        for bad in ["web", "WEB1", "db", "my phone", ""] {
            assert!(
                server.create_code(grant(bad), 230).unwrap().is_err(),
                "{bad}"
            );
        }
        assert!(server.create_code(grant("web3"), 230).unwrap().is_ok());
        // more names block nothing; fewer block the old certificate
        server.maintain(5000).unwrap();
        assert!(!blocks(
            &current_bundle(&mut server, &keys[1], 5000),
            &keys[0]
        ));
        assert_eq!(set(&mut server, 0, &["web"], 5000), Ok(()));
        assert_eq!(hostnames(&mut server, 0), ["web1", "web"]);
        server.maintain(5000 + 3600).unwrap();
        assert!(blocks(
            &current_bundle(&mut server, &keys[1], 8700),
            &keys[0]
        ));
        // without its own name (once another device's, say), it can get it
        server.with_tx(|tx| {
            let mut device = tx.device(&ids[1])?.unwrap();
            device.hostnames.clear();
            tx.put_device(&ids[1], &device)
        });
        assert_eq!(set(&mut server, 1, &["db", "web2"], 8800), Ok(()));
        assert_eq!(hostnames(&mut server, 1), ["web2", "db"]);
    }

    #[test]
    fn segments_per_device() {
        let (mut server, anchor) = server();
        let key = SigningKey::generate();
        let other = SigningKey::generate();
        let bundle = enroll_with_code(&mut server, &key, "phone", 100);
        let id: DeviceId = bundle.bundle().device.as_slice().try_into().unwrap();
        enroll_with_code(&mut server, &other, "laptop", 100);
        let set = |server: &mut TestServer, names: &[&str], t| {
            let names = names.iter().map(|n| n.to_string()).collect();
            server.set_segments(id, names, "root", t).unwrap()
        };
        assert!(set(&mut server, &["friends"], 110).is_err());

        let segment = |name: &str, forward: &[&str]| Segment {
            name: name.into(),
            forward: forward.iter().map(|f| f.parse().unwrap()).collect(),
        };
        let mut with = settings(&anchor);
        with.certificate_lifetime = 30 * 86400;
        with.segments = vec![
            segment("friends", &["224.0.0.167:53317"]),
            segment("tv", &["10.0.0.255"]),
        ];
        server.set_settings(with.clone()).unwrap().unwrap();
        for bad in ["10.0.1.255", "192.0.2.1", "fd00::1"] {
            let mut bad_settings = with.clone();
            bad_settings.segments[0] = segment("friends", &[bad]);
            assert!(server.set_settings(bad_settings).unwrap().is_err(), "{bad}");
        }
        assert!(set(&mut server, &["friends", "friends"], 120).is_err());
        assert_eq!(set(&mut server, &["tv", "friends"], 120), Ok(()));
        assert_eq!(
            server.audit().pop().unwrap().1,
            "root changed phone's segments: friends, tv instead of none"
        );

        // it's asked to renew, and gets the segments with the certificate
        // that lists them
        let network = current_bundle(&mut server, &key, 130).network.unwrap();
        assert_eq!((network.renew_after, network.segments), (130, vec![]));
        let renew = |server: &mut TestServer, key: &SigningKey, t| {
            let new = SigningKey::generate();
            let body = Body::Renew {
                new_key: new.public_key().clone(),
            };
            let Answer::Ok { bundle } = send(server, key, Some(&new), body, t) else {
                panic!("not renewed")
            };
            let bundle = SignedBundle::decode(&bundle).unwrap();
            (new, bundle.bundle().network.clone().unwrap())
        };
        let (key, network) = renew(&mut server, &key, 140);
        assert_eq!(network.certificate.tbs().segments, ["friends", "tv"]);
        assert_eq!(network.segments, with.segments);
        let network = current_bundle(&mut server, &other, 150).network.unwrap();
        assert_eq!(network.segments, []);

        // what a segment carries changes with the settings alone
        with.segments[1] = segment("tv", &["255.255.255.255"]);
        server.set_settings(with.clone()).unwrap().unwrap();
        let network = current_bundle(&mut server, &key, 160).network.unwrap();
        assert_eq!(network.segments, with.segments);

        // out of one: gone from the bundle at once, and the old key is
        // blocked later
        assert_eq!(set(&mut server, &["tv"], 200), Ok(()));
        let network = current_bundle(&mut server, &key, 210).network.unwrap();
        assert_eq!(network.segments, with.segments[1..]);
        server.maintain(200 + 3600).unwrap();
        assert!(blocks(&current_bundle(&mut server, &other, 3900), &key));
        let (_, network) = renew(&mut server, &key, 3910);
        assert_eq!(network.certificate.tbs().segments, ["tv"]);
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
        let collect = |server: &mut TestServer, code: &str, now| {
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

    /// Routes go through the managed nodes, to devices in their groups; without a managed node, there are none.
    #[test]
    fn routes_by_groups() {
        let (mut server, anchor) = server();
        let mut with_routes = settings(&anchor);
        let route = |prefix: &str, groups: &[&str]| ServedRoute {
            prefix: prefix.parse().unwrap(),
            groups: groups.iter().map(|g| g.to_string()).collect(),
            gateways: Vec::new(),
        };
        with_routes.routes = vec![
            route("192.168.1.0/24", &[]),
            route("192.168.2.0/24", &["admins"]),
            route("2001:db8::/48", &["staff"]),
        ];
        server.set_settings(with_routes.clone()).unwrap().unwrap();
        let staff = SigningKey::generate();
        let bundle = enroll_with_code(&mut server, &staff, "staff", 100);
        assert!(bundle.bundle().network.as_ref().unwrap().routes.is_empty());
        let key = SigningKey::generate();
        let id = server
            .create_managed(
                "lighthouse",
                "own",
                &ManagedNode {
                    replica: "a".into(),
                    endpoint: "lh.example.com:4242".into(),
                    relay: false,
                },
                key.public_key().clone(),
                200,
            )
            .unwrap()
            .unwrap();
        let via = to_mapped(server.certificate(&id).unwrap().unwrap().tbs().addresses[0].addr());
        let routes = current_bundle(&mut server, &staff, 300)
            .network
            .unwrap()
            .routes;
        let prefixes: Vec<String> = routes.iter().map(|r| r.prefix.to_string()).collect();
        assert_eq!(prefixes, ["192.168.1.0/24", "2001:db8::/48"]);
        assert!(routes.iter().all(|r| r.via == via));
        // checked: no host bits, nothing within the overlay
        for bad in [
            "192.168.1.1/24",
            "10.0.0.0/24",
            "10.0.0.128/25",
            "fd00::/80",
        ] {
            with_routes.routes = vec![route(bad, &[])];
            assert!(
                server.set_settings(with_routes.clone()).unwrap().is_err(),
                "{bad}"
            );
        }
        // covering it is fine: devices send the overlay's own addresses to
        // their certificates' owners first
        for good in ["10.0.0.0/16", "fd00::/48", "0.0.0.0/0", "::/0"] {
            with_routes.routes = vec![route(good, &[])];
            assert!(
                server.set_settings(with_routes.clone()).unwrap().is_ok(),
                "{good}"
            );
        }
    }

    /// `body` for `code`, as a machine or not.
    fn enroll_as(code: &str, machine: bool) -> Body {
        Body::Enroll {
            name: "x".into(),
            platform: "linux".into(),
            code: Some(code.into()),
            machine,
        }
    }

    fn enroll_machine(
        server: &mut TestServer,
        key: &SigningKey,
        name: &str,
        t: u64,
    ) -> (DeviceId, Bundle) {
        let grant = Grant {
            machine: true,
            ..grant(name)
        };
        let code = server.create_code(grant, t).unwrap().unwrap();
        let answer = send(server, key, None, enroll_as(&code, true), t);
        let Answer::Ok { bundle } = answer else {
            panic!("{answer:?}")
        };
        let bundle = SignedBundle::decode(&bundle).unwrap().bundle().clone();
        (bundle.device.as_slice().try_into().unwrap(), bundle)
    }

    /// Both the code and the device have to say that it's a machine; and it
    /// belongs to nobody.
    #[test]
    fn machines_agree_to_it() {
        let (mut server, _) = server();
        let mut code = |machine| {
            let grant = Grant {
                machine,
                ..grant("m")
            };
            server.create_code(grant, 100).unwrap().unwrap()
        };
        let (machine, other) = (code(true), code(false));
        let denied = |answer: &Answer| {
            matches!(
                answer,
                Answer::Error {
                    error: ErrorCode::Denied,
                    ..
                }
            )
        };
        let key = SigningKey::generate();
        let mut enroll =
            |code: &str, machine| send(&mut server, &key, None, enroll_as(code, machine), 110);
        assert!(denied(&enroll(&machine, false)));
        assert!(denied(&enroll(&other, true)));
        // the codes are still good
        assert!(matches!(enroll(&machine, true), Answer::Ok { .. }));
        let summary = &server.devices().unwrap()[0];
        assert!(summary.machine && summary.user.is_none());
        // not by signing in, nor for a user
        let body = Body::Enroll {
            name: "x".into(),
            platform: "linux".into(),
            code: None,
            machine: true,
        };
        assert!(denied(&send(
            &mut server,
            &SigningKey::generate(),
            None,
            body,
            120
        )));
        let owned = Grant {
            machine: true,
            user: Some("alice".into()),
            ..grant("m2")
        };
        assert!(server.create_code(owned, 100).unwrap().is_err());
    }

    #[test]
    fn machines_get_rules() {
        let (mut server, _) = server();
        let key = SigningKey::generate();
        let (id, first) = enroll_machine(&mut server, &key, "nas", 100);
        let network = first.network.unwrap();
        assert_eq!(network.machine, Some(Machine::default()));
        assert_eq!(network.poll_interval, 60);
        let rule = Rule {
            proto: Proto::Tcp,
            ports: Some((22, 22)),
            groups: vec!["admins".into()],
            cidrs: vec![],
            local_cidrs: vec![],
        };
        let up_to_date = |server: &mut TestServer| server.devices().unwrap()[0].up_to_date;
        let poll = |serial| Body::Config { serial };
        // it has its first bundle once it asked again with it
        assert!(!up_to_date(&mut server));
        assert_eq!(
            send(&mut server, &key, None, poll(first.serial), 160),
            Answer::Unchanged
        );
        assert!(up_to_date(&mut server));
        let set = |server: &mut TestServer, id, rules: &[Rule]| {
            server.set_rules(id, rules.to_vec(), "root", 170).unwrap()
        };
        set(&mut server, id, std::slice::from_ref(&rule)).unwrap();
        assert!(!up_to_date(&mut server));
        let next = current_bundle(&mut server, &key, 220);
        assert!(next.serial > first.serial);
        let machine = next.network.unwrap().machine.unwrap();
        assert_eq!(machine.inbound, std::slice::from_ref(&rule));
        assert!(!up_to_date(&mut server));
        send(&mut server, &key, None, poll(next.serial), 280);
        assert!(up_to_date(&mut server));
        assert!(
            server
                .audit()
                .iter()
                .any(|(_, text)| text == "root set nas's firewall rules: tcp 22 from admins")
        );
        // checked, and the networks it serves come from the routes
        let mut bad = rule.clone();
        bad.proto = Proto::Any;
        assert!(set(&mut server, id, &[bad]).is_err());
        let mut serves = rule.clone();
        serves.local_cidrs = vec!["192.168.1.0/24".parse().unwrap()];
        assert!(set(&mut server, id, &[serves]).is_err());
        let many = vec![rule.clone(); MAX_MACHINE_RULES + 1];
        assert!(set(&mut server, id, &many).is_err());

        // others take none, and their bundles say nothing about it
        let laptop = SigningKey::generate();
        let bundle = enroll_with_code(&mut server, &laptop, "laptop", 300);
        let network = bundle.bundle().network.as_ref().unwrap();
        assert_eq!((&network.machine, network.poll_interval), (&None, 3600));
        let laptop = bundle.bundle().device.as_slice().try_into().unwrap();
        assert!(set(&mut server, laptop, &[rule]).is_err());
    }

    /// A machine as a gateway: it gets the rules to serve its networks,
    /// and the others the routes through it, until it's removed.
    #[test]
    fn machines_serve_routes() {
        let (mut server, anchor) = server();
        let (key, laptop) = (SigningKey::generate(), SigningKey::generate());
        let second_key = SigningKey::generate();
        let (id, first) = enroll_machine(&mut server, &key, "nas", 100);
        let (backup, second) = enroll_machine(&mut server, &second_key, "nas2", 100);
        enroll_with_code(&mut server, &laptop, "laptop", 100);
        let mut with_routes = settings(&anchor);
        let route = |prefix: &str, groups: &[&str], gateways: &[DeviceId]| ServedRoute {
            prefix: prefix.parse().unwrap(),
            groups: groups.iter().map(|g| g.to_string()).collect(),
            gateways: gateways.to_vec(),
        };
        with_routes.routes = vec![
            route("192.168.0.0/16", &["staff"], &[id, backup]),
            route("192.168.0.0/16", &[], &[id]),
            // through nobody: there's no managed node, no such device
            route("192.168.1.0/24", &[], &[]),
            route("192.168.2.0/24", &[], &[[9; 16]]),
        ];
        server.set_settings(with_routes.clone()).unwrap().unwrap();
        let own = current_bundle(&mut server, &key, 200).network.unwrap();
        assert_eq!(own.routes, []);
        let inbound = own.machine.unwrap().inbound;
        assert_eq!(inbound.len(), 2);
        assert_eq!(inbound[0].groups, ["staff"]);
        // without the networks within that others serve
        let serves = |addr: &str| {
            let addr = addr.parse().unwrap();
            inbound[0].local_cidrs.iter().any(|p| p.contains(addr))
        };
        assert!(serves("192.168.0.1") && serves("192.168.3.1"));
        assert!(!serves("192.168.1.1") && !serves("192.168.2.1"));
        let routes =
            |server: &mut TestServer, t| current_bundle(server, &laptop, t).network.unwrap().routes;
        let address =
            |b: Bundle| to_mapped(b.network.unwrap().certificate.tbs().addresses[0].addr());
        let (via, other) = (address(first), address(second));
        let through = |via, backups| {
            [Route {
                prefix: "192.168.0.0/16".parse().unwrap(),
                via,
                backups,
            }]
        };
        assert_eq!(routes(&mut server, 200), through(via, vec![other]));
        // the second one serves it too, and isn't sent to the first
        let own = current_bundle(&mut server, &second_key, 200)
            .network
            .unwrap();
        assert_eq!(own.routes, []);
        assert_eq!(own.machine.unwrap().inbound.len(), 1);
        server.remove(id, 300).unwrap();
        assert_eq!(routes(&mut server, 310), through(other, vec![]));
        server.remove(backup, 320).unwrap();
        assert_eq!(routes(&mut server, 330), []);
        // none twice, nor too many
        for bad in [vec![id, id], (0..9).map(|i| [i; 16]).collect()] {
            with_routes.routes = vec![route("192.168.2.0/24", &[], &bad)];
            assert!(server.set_settings(with_routes.clone()).unwrap().is_err());
        }
    }

    #[test]
    fn enrolls_with_a_code() {
        let (mut server, anchor) = server();
        let code = server
            .create_code(
                Grant {
                    name: "printer".into(),
                    groups: vec!["devices".into()],
                    user: None,
                    addresses: Some(vec!["fd00::99/64".parse().unwrap()]),
                    machine: false,
                    expires: 1000,
                },
                100,
            )
            .unwrap()
            .unwrap();
        let key = SigningKey::generate();
        let body = |code: &str| Body::Enroll {
            name: "x".into(),
            platform: "linux".into(),
            code: Some(code.into()),
            machine: false,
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

    /// A code for a user: the device is theirs, with their groups from
    /// the directory, renewing only while it allows them; codes aren't
    /// limited by `max_devices_per_user`.
    #[test]
    fn codes_for_a_user() {
        let (mut server, _) = server();
        let laptop = SigningKey::generate();
        enroll(&mut server, &laptop, "alice");
        server.settings_mut().max_devices_per_user = 1;
        let code = |server: &mut TestServer| {
            let grant = Grant {
                name: "box".into(),
                groups: vec!["ignored".into()],
                user: Some("alice".into()),
                addresses: None,
                machine: false,
                expires: 1000,
            };
            server.create_code(grant, 100).unwrap().unwrap()
        };
        let body = |code: String| Body::Enroll {
            name: "x".into(),
            platform: "linux".into(),
            code: Some(code),
            machine: false,
        };
        // the directory doesn't allow alice: nothing enrolls, the code stays
        let allow = |server: &mut TestServer, allowed| {
            server
                .transaction(|d, _| {
                    d.0 = allowed;
                    Ok(())
                })
                .unwrap()
        };
        allow(&mut server, false);
        let first = code(&mut server);
        let key = SigningKey::generate();
        let answer = send(&mut server, &key, None, body(first.clone()), 110);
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
        allow(&mut server, true);
        let Answer::Ok { bundle } = send(&mut server, &key, None, body(first), 120) else {
            panic!()
        };
        let bundle = SignedBundle::decode(&bundle).unwrap();
        let tbs = bundle.bundle().network.as_ref().unwrap().certificate.tbs();
        assert_eq!(tbs.groups, ["staff"]);
        let id: DeviceId = bundle.bundle().device.clone().try_into().unwrap();
        let device = server.with_tx(|tx| tx.device(&id)).unwrap();
        assert_eq!(device.user.as_deref(), Some("alice"));
        // beyond the limit for signing in, with another code
        let second = code(&mut server);
        let answer = send(
            &mut server,
            &SigningKey::generate(),
            None,
            body(second),
            130,
        );
        assert!(matches!(answer, Answer::Ok { .. }), "{answer:?}");
        // alice's laptop hears of it
        let Answer::Ok { bundle } =
            send(&mut server, &laptop, None, Body::Config { serial: 1 }, 140)
        else {
            panic!()
        };
        let notices = SignedBundle::decode(&bundle)
            .unwrap()
            .bundle()
            .notices
            .clone();
        assert!(notices.iter().any(|n| n.text.contains("New device box")));
        // its groups follow the directory, not the admin
        let refused = server
            .set_groups(id, vec!["x".into()], "admin", 150)
            .unwrap();
        assert!(refused.unwrap_err().contains("belongs to a user"));
        // and it renews only while the directory allows alice
        allow(&mut server, false);
        assert!(matches!(
            send(&mut server, &key, None, Body::Config { serial: 1 }, 160),
            Answer::Reauth { .. }
        ));
    }

    /// A replica's own node: the first free addresses (fd00::1 is a
    /// configured lighthouse), no groups, in every bundle, renewed by the
    /// server alone; every replica's is listed.
    #[test]
    fn managed_nodes() {
        let (mut server, _) = server();
        let device = SigningKey::generate();
        let before = enroll(&mut server, &device, "u1");
        let key = SigningKey::generate();
        let node = |replica: &str, endpoint: &str, relay| ManagedNode {
            replica: replica.into(),
            endpoint: endpoint.into(),
            relay,
        };
        let id = server
            .create_managed(
                "lighthouse",
                "own",
                &node("a", "lh1.example.com:4242", true),
                key.public_key().clone(),
                200,
            )
            .unwrap()
            .unwrap();
        assert_eq!(server.managed("a").unwrap(), Some(id));
        assert_eq!(server.managed("b").unwrap(), None);
        let tbs = server.certificate(&id).unwrap().unwrap().tbs().clone();
        assert_eq!(tbs.addresses[0].to_string(), "fd00::3/64");
        assert_eq!(tbs.addresses[1].to_string(), "10.0.0.2/24");
        assert!(tbs.groups.is_empty());
        let address = to_mapped(tbs.addresses[0].addr());
        let other_key = SigningKey::generate();
        let other = server
            .create_managed(
                "lighthouse",
                "own",
                &node("b", "lh2.example.com:4242", false),
                other_key.public_key().clone(),
                200,
            )
            .unwrap()
            .unwrap();
        let other_address =
            to_mapped(server.certificate(&other).unwrap().unwrap().tbs().addresses[0].addr());
        // the devices' next poll gets both (a new generation)
        let config = |server: &mut TestServer, serial, t| {
            let Answer::Ok { bundle } = send(server, &device, None, Body::Config { serial }, t)
            else {
                panic!()
            };
            SignedBundle::decode(&bundle).unwrap()
        };
        let bundle = config(&mut server, before.bundle().serial, 300);
        let network = bundle.bundle().network.as_ref().unwrap();
        assert!(network.lighthouses.contains(&address));
        assert!(network.lighthouses.contains(&other_address));
        assert_eq!(network.relays, vec![address]);
        assert!(
            network
                .hosts
                .iter()
                .any(|(a, e)| *a == address && e == &["lh1.example.com:4242".to_string()])
        );
        // a changed endpoint: again a new bundle
        server
            .set_managed(other, &node("b", "lh3.example.com:4242", false))
            .unwrap();
        let bundle = config(&mut server, bundle.bundle().serial, 301);
        let network = bundle.bundle().network.as_ref().unwrap();
        assert!(
            network
                .hosts
                .iter()
                .any(|(a, e)| *a == other_address && e == &["lh3.example.com:4242".to_string()])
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
        assert!(!server.renew_managed(id, device.public_key(), 400).unwrap());
        assert!(server.renew_managed(id, new.public_key(), 400).unwrap());
        let renewed = server.certificate(&id).unwrap().unwrap();
        assert_eq!(renewed.tbs().public_key, *new.public_key());
        assert_eq!(renewed.tbs().addresses, tbs.addresses);
        // the old key is refused too, and removes nothing
        assert_eq!(
            send(&mut server, &key, None, Body::Config { serial: 0 }, 401),
            Answer::error(ErrorCode::Denied)
        );
        assert_eq!(server.managed("a").unwrap(), Some(id));
        // not for other devices
        let device_id = server
            .devices()
            .unwrap()
            .iter()
            .find(|d| !d.managed)
            .unwrap()
            .id;
        assert!(
            !server
                .renew_managed(device_id, SigningKey::generate().public_key(), 400)
                .unwrap()
        );
        // removed: no longer the replica's node, its keys blocked
        server.remove(id, 403).unwrap();
        assert_eq!(server.managed("a").unwrap(), None);
        let blocked = server.blocklist(403).unwrap();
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
        let code = server
            .create_code(
                Grant {
                    name: "printer".into(),
                    groups: (0..3000).map(|i| format!("group-{i:04}")).collect(),
                    user: None,
                    addresses: None,
                    machine: false,
                    expires: 1000,
                },
                100,
            )
            .unwrap()
            .unwrap();
        let body = Body::Enroll {
            name: "x".into(),
            platform: "linux".into(),
            code: Some(code),
            machine: false,
        };
        let key = SigningKey::generate();
        assert_eq!(
            send(&mut server, &key, None, body, 100),
            Answer::error(ErrorCode::Internal)
        );
        let (_, last) = server.audit().pop().unwrap();
        assert!(last.contains("larger than 32 KiB"), "{last}");
    }

    /// Dec 14 review #8: addresses an enrollment code fixes aren't handed
    /// out to others, and a code whose address a device has enrolls
    /// nothing, and isn't used up by that.
    #[test]
    fn fixed_addresses_dont_collide() {
        let (mut server, _) = server();
        enroll(&mut server, &SigningKey::generate(), "alice");
        let alice: Vec<Prefix> = server.with_tx(|tx| tx.devices())[0].1.addresses.clone();
        assert_eq!(alice[0].to_string(), "fd00::2/64");
        let fixed: Vec<Prefix> = vec![
            "fd00::3/64".parse().unwrap(),
            "10.0.0.2/24".parse().unwrap(),
        ];
        server
            .create_code(
                Grant {
                    name: "printer".into(),
                    groups: vec![],
                    user: None,
                    addresses: Some(fixed.clone()),
                    machine: false,
                    expires: 1000,
                },
                100,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            server.in_use(&fixed, 100, true).unwrap(),
            Some(fixed[0].addr())
        );
        assert_eq!(server.in_use(&fixed, 100, false).unwrap(), None);
        assert_eq!(
            server.in_use(&alice, 100, false).unwrap(),
            Some(alice[0].addr())
        );
        // the next allocation skips the code's addresses
        enroll(&mut server, &SigningKey::generate(), "bob");
        let bob = server
            .with_tx(|tx| tx.devices())
            .into_iter()
            .map(|(_, d)| d)
            .find(|d| d.user.as_deref() == Some("bob"))
            .unwrap();
        assert!(
            bob.addresses
                .iter()
                .all(|a| !fixed.iter().any(|f| f.addr() == a.addr()))
        );
        // a code can't fix alice's address
        let clash = Grant {
            name: "clash".into(),
            groups: vec![],
            user: None,
            addresses: Some(alice.clone()),
            machine: false,
            expires: 1000,
        };
        let refused = server.create_code(clash.clone(), 150).unwrap();
        assert!(refused.unwrap_err().contains("is taken"));
        // and if one does anyway: nothing enrolls, the code stays
        let code = "c0de".to_string();
        server.with_tx(|tx| tx.put_code(&code, &clash));
        let body = || Body::Enroll {
            name: "x".into(),
            platform: "linux".into(),
            code: Some(code.clone()),
            machine: false,
        };
        for at in [200, 201] {
            assert_eq!(
                send(&mut server, &SigningKey::generate(), None, body(), at),
                Answer::error(ErrorCode::Internal)
            );
        }
        let (_, last) = server.audit().pop().unwrap();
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
            machine: false,
        };
        assert!(matches!(
            send(&mut server, &SigningKey::generate(), None, body, 100),
            Answer::Pending { .. }
        ));
        let pending = server.with_tx(|tx| {
            let ids: Vec<Vec<u8>> = tx.pending_ids()?;
            tx.pending(&ids[0])
        });
        let Kind::New { name, platform } = &pending.unwrap().kind else {
            panic!()
        };
        assert_eq!((name.as_str(), platform.as_str()), ("laptop[2J", "other"));
    }

    /// A device says what it runs on, and users read it where they sign
    /// in, and in notices: the server passes on a platform it knows, and
    /// no other text. Also from an enrollment stored before it checked.
    #[test]
    fn platforms_are_known_ones() {
        assert_eq!(known_platform("android"), "android");
        assert_eq!(known_platform("Android"), "other");
        assert_eq!(known_platform("trusted company"), "other");
        let (mut server, _) = server();
        let key = SigningKey::generate();
        let body = Body::Enroll {
            name: "laptop".into(),
            platform: "trusted company".into(),
            code: None,
            machine: false,
        };
        let Answer::Pending { enrollment, .. } = send(&mut server, &key, None, body, 100) else {
            panic!()
        };
        let info = server.pending_info(&enrollment, 101).unwrap().unwrap();
        assert_eq!(info.platform, "other");
        server.with_tx(|tx| {
            let mut pending = tx.pending(&enrollment)?.unwrap();
            pending.kind = Kind::New {
                name: "laptop".into(),
                platform: "trusted company".into(),
            };
            tx.put_pending(&enrollment, &pending)
        });
        let info = server.pending_info(&enrollment, 102).unwrap().unwrap();
        assert_eq!(info.platform, "other");
        let code = server.signed_in(&enrollment, user("alice"), 103).unwrap();
        let collect = Body::Collect {
            enrollment,
            code: Some(code),
        };
        let Answer::Ok { bundle } = send(&mut server, &key, None, collect, 104) else {
            panic!()
        };
        let bundle = SignedBundle::decode(&bundle).unwrap();
        let network = bundle.bundle().network.as_ref().unwrap();
        assert_eq!(network.certificate.tbs().name, "alice-device-1");
        assert_eq!(server.devices().unwrap()[0].platform, "other");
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
        let kept = |server: &mut TestServer| server.with_tx(|tx| tx.count_nonces());
        assert_eq!(kept(&mut server), MAX_PENDING_PER_IP);
        send(
            &mut server,
            &SigningKey::generate(),
            None,
            Body::Config { serial: 1 },
            100,
        );
        assert_eq!(kept(&mut server), MAX_PENDING_PER_IP);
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
        server.maintain(later).unwrap();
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

    /// A few clients that fill the table of pending enrollments don't
    /// keep others out: a new one takes the place of one of theirs, not
    /// of someone's with fewer, or of one a user signed in for.
    #[test]
    fn full_pending_enrollments_make_room() {
        let (mut server, _) = server();
        let filler = SigningKey::generate().public_key().clone();
        let pending = |ip: &str, started| Pending {
            kind: Kind::New {
                name: "laptop".into(),
                platform: "linux".into(),
            },
            key: filler.clone(),
            started,
            ip: Some(ip.parse().unwrap()),
            sign_in: None,
            tries: 0,
        };
        let theirs = MAX_PENDING - 2;
        server.with_tx(|tx| {
            for i in 0..theirs {
                let ip = format!("198.51.100.{}", i / MAX_PENDING_PER_IP);
                tx.put_pending(
                    format!("their {i}").as_bytes(),
                    &pending(&ip, 100 + i as u64),
                )?;
            }
            // older than all of theirs
            tx.put_pending(b"someone's", &pending("203.0.113.1", 50))?;
            let mut signed_in = pending("198.51.100.0", 10);
            signed_in.sign_in = Some(SignIn {
                user: user("alice"),
                code: "ABCDEF".into(),
                expires: 1000,
            });
            tx.put_pending(b"signed in", &signed_in)
        });
        let from = |server: &mut TestServer, ip: &str| {
            let ctx = Context {
                now: 5000,
                ip: Some(ip.parse().unwrap()),
            };
            let key = SigningKey::generate();
            let request = Request::new(URL, 5000, key.public_key(), enroll_body()).sign(&key, None);
            Answer::decode(&server.handle(&request, &ctx)).unwrap()
        };
        let answer = from(&mut server, "203.0.113.2");
        assert!(matches!(answer, Answer::Pending { .. }), "{answer:?}");
        // whoever has as many as one client may gets nothing more
        let answer = from(&mut server, "198.51.100.1");
        assert!(
            matches!(
                answer,
                Answer::Error {
                    error: ErrorCode::Busy,
                    ..
                }
            ),
            "{answer:?}"
        );
        server.with_tx(|tx| {
            assert_eq!(tx.pending_ids()?.len(), MAX_PENDING);
            assert!(tx.pending(b"someone's")?.is_some());
            assert!(tx.pending(b"signed in")?.is_some());
            // the oldest of the first with the most
            assert!(tx.pending(b"their 0")?.is_none());
            assert!(tx.pending(b"their 1")?.is_some());
            Ok(())
        });
    }

    #[test]
    fn pending_enrollments_are_counted_per_site() {
        let origin = |ip: &str| pending_origin(ip.parse().unwrap()).to_string();
        assert_eq!(origin("192.0.2.7"), "192.0.2.7");
        assert_eq!(origin("::ffff:192.0.2.7"), "192.0.2.7");
        assert_eq!(origin("2001:db8:1:2:3:4:5:6"), "2001:db8:1::");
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
        server.maintain(later).unwrap();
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
        server.settings_mut().blocked.extend(entries);
        server.with_tx(|tx| tx.bump_generation());
        let logged = server.audit().len();
        for serial in [1, 1] {
            assert_eq!(
                send(&mut server, &key, None, Body::Config { serial }, 130),
                Answer::error(ErrorCode::Internal)
            );
        }
        assert_eq!(server.audit().len(), logged + 1);
        let (_, last) = server.audit().pop().unwrap();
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

    /// A device's record keeps its newest keys only. Older ones whose
    /// certificates are still valid are blocked when they're dropped, so
    /// removing the device leaves none of its certificates usable.
    #[test]
    fn dropped_keys_stay_blocked_while_valid() {
        let (mut server, _) = server();
        let mut keys = vec![SigningKey::generate()];
        enroll(&mut server, &keys[0], "alice");
        for i in 0..6 {
            let new_key = SigningKey::generate();
            let renew = Body::Renew {
                new_key: new_key.public_key().clone(),
            };
            let key = keys.last().unwrap();
            let answer = send(&mut server, key, Some(&new_key), renew, 200 + i);
            assert!(matches!(answer, Answer::Ok { .. }), "{answer:?}");
            keys.push(new_key);
        }
        let blocked = |server: &mut TestServer, now| -> Vec<Blocked> {
            let list = server.blocklist(now).unwrap();
            list.into_iter().map(|b| b.what).collect()
        };
        let fingerprint = |key: &SigningKey| Blocked::Key(key.public_key().fingerprint());
        // the keys that fell out of the record
        let dropped = keys.len() - MAX_KEYS_PER_DEVICE;
        let list = blocked(&mut server, 210);
        assert_eq!(list.len(), dropped);
        assert!(
            keys[..dropped]
                .iter()
                .all(|k| list.contains(&fingerprint(k)))
        );

        let (id, device) = server.with_tx(|tx| Ok(tx.user_devices("alice")?.remove(0)));
        assert_eq!(device.keys.len(), MAX_KEYS_PER_DEVICE);
        server.remove(id, 210).unwrap();
        let list = blocked(&mut server, 210);
        assert_eq!(list.len(), keys.len());
        assert!(keys.iter().all(|k| list.contains(&fingerprint(k))));
        // until their certificates expire (they live 400 s here)
        assert!(blocked(&mut server, 2000).is_empty());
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
        assert!(server.with_tx(|tx| tx.devices()).iter().any(|(_, d)| {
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
        assert!(!server.devices().unwrap()[0].removed);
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

    /// A device whose user lost groups gets a certificate without them, and
    /// its old one ends: when its user signs in again, and when the
    /// directory says so while the device keeps away.
    #[test]
    fn lost_groups_end_certificates() {
        // signing in again
        let (mut server, _) = server();
        server.settings.poll_interval = 60;
        let key = SigningKey::generate();
        enroll(&mut server, &key, "alice");
        let Answer::Pending { enrollment, .. } = send(&mut server, &key, None, Body::Reauth, 200)
        else {
            panic!()
        };
        let fewer = User {
            groups: vec![],
            ..user("alice")
        };
        let code = server.signed_in(&enrollment, fewer, 201).unwrap();
        let collect = Body::Collect {
            enrollment,
            code: Some(code),
        };
        assert!(matches!(
            send(&mut server, &key, None, collect, 202),
            Answer::Ok { .. }
        ));
        let blocked = |server: &mut TestServer, now| -> Vec<crate::sign::Fingerprint> {
            let list = server.blocklist(now).unwrap();
            let keys = list.iter().map(|b| match b.what {
                Blocked::Key(key) | Blocked::Certificate(key) => key,
            });
            keys.collect()
        };
        let old = key.public_key().fingerprint();
        let interval = 60;
        assert!(!blocked(&mut server, 202).contains(&old));
        assert!(blocked(&mut server, 203 + interval).contains(&old));

        // the directory
        let (mut server, _) = self::server();
        server.settings.poll_interval = 60;
        let key = SigningKey::generate();
        enroll(&mut server, &key, "alice");
        let old = key.public_key().fingerprint();
        server.apply_groups("alice", 200).unwrap();
        assert!(!blocked(&mut server, 201 + interval).contains(&old));
        // it has other groups than the directory says
        server.with_tx(|tx| {
            let (id, mut device) = tx.user_devices("alice")?.remove(0);
            device.groups = vec!["admins".into()];
            tx.put_device(&id, &device)
        });
        server.apply_groups("bob", 300).unwrap();
        assert!(!blocked(&mut server, 301 + interval).contains(&old));
        server.apply_groups("alice", 300).unwrap();
        assert!(blocked(&mut server, 301 + interval).contains(&old));
        // once: asking again doesn't put it off
        server.apply_groups("alice", 300 + interval).unwrap();
        assert!(blocked(&mut server, 301 + interval).contains(&old));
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

    /// A device's first address (sign-in enrollment, at `t`), or None.
    fn allocated(server: &mut TestServer, t: u64) -> Option<String> {
        let key = SigningKey::generate();
        match enroll_at(server, &key, &format!("user{t}"), t) {
            Answer::Ok { bundle } => {
                let bundle = SignedBundle::decode(&bundle).unwrap();
                let network = bundle.bundle().network.clone().unwrap();
                Some(network.certificate.tbs().addresses[0].to_string())
            }
            _ => None,
        }
    }

    #[test]
    fn allocation() {
        // the host addresses of a small network, then none
        let (mut server, _) = server();
        server.settings_mut().networks = vec![AddressRange::new("10.0.0.0/30".parse().unwrap())];
        server.settings_mut().lighthouses.clear();
        assert_eq!(allocated(&mut server, 100).unwrap(), "10.0.0.1/30");
        assert_eq!(allocated(&mut server, 200).unwrap(), "10.0.0.2/30");
        assert_eq!(allocated(&mut server, 300), None);
        // from a pool, with the network's prefix length; reserved ranges,
        // however large, are skipped at once
        let (mut server, _) = testing::server();
        let settings = server.settings_mut();
        settings.networks = vec![AddressRange {
            network: "fd3f::/48".parse().unwrap(),
            pool: Some("fd3f:0:0:2::/64".parse().unwrap()),
        }];
        settings.reserved = vec!["fd3f:0:0:2::/65".parse().unwrap()];
        settings.check().unwrap();
        assert_eq!(allocated(&mut server, 100).unwrap(), "fd3f:0:0:2:8000::/48");
        assert_eq!(
            allocated(&mut server, 200).unwrap(),
            "fd3f::2:8000:0:0:1/48"
        );
        // the whole pool reserved: none
        server.settings_mut().reserved = vec!["fd3f::/56".parse().unwrap()];
        assert_eq!(allocated(&mut server, 300), None);
        // a pool outside its network
        server.settings_mut().networks[0].pool = Some("fd3e::/64".parse().unwrap());
        assert!(server.settings_mut().check().is_err());
    }

    #[test]
    fn fixed_addresses_are_checked() {
        let (mut server, _) = server();
        server.settings_mut().reserved = vec!["fd00::100/120".parse().unwrap()];
        let mut check = |addresses: &[&str]| {
            let grant = Grant {
                name: "printer".into(),
                groups: vec![],
                user: None,
                addresses: Some(addresses.iter().map(|a| a.parse().unwrap()).collect()),
                machine: false,
                expires: 1000,
            };
            server.create_code(grant, 100).unwrap()
        };
        let refused = |result: std::result::Result<String, String>, what: &str| {
            assert!(result.as_ref().unwrap_err().contains(what), "{result:?}");
        };
        refused(check(&["fd01::5/64"]), "none of the networks");
        refused(check(&["fd00::5/128"]), "needs /64");
        refused(check(&["10.0.0.5/24", "fd00::5/64"]), "in the order");
        refused(check(&["fd00::5/64", "fd00::6/64"]), "in the order");
        refused(check(&["fd00::/64"]), "own address");
        refused(check(&["10.0.0.255/24"]), "own address");
        refused(check(&[]), "addresses: 1 to");
        // one network of two is fine, and so are reserved addresses
        check(&["10.0.0.5/24"]).unwrap();
        check(&["fd00::105/64", "10.0.0.6/24"]).unwrap();
        // but not twice
        refused(check(&["fd00::105/64"]), "is taken");
    }

    /// New settings make every bundle stale, if bundles carry what
    /// changed; with replicas, once each has them.
    #[test]
    fn settings_changes_reach_the_devices() {
        let storage = MemoryStorage::new();
        let ca = SigningKey::generate();
        let copy = || SigningKey::from_seeds(ca.public_key().algorithm(), ca.seeds()).unwrap();
        let (mut a, _) = server_on(copy(), storage.clone());
        let (mut b, _) = server_on(copy(), storage.clone());
        let key = SigningKey::generate();
        enroll(&mut a, &key, "alice");
        let mut serial = 1;
        let mut poll =
            |server: &mut TestServer, t| match send(server, &key, None, Body::Config { serial }, t)
            {
                Answer::Unchanged => None,
                Answer::Ok { bundle } => {
                    let bundle = SignedBundle::decode(&bundle).unwrap().bundle().clone();
                    serial = bundle.serial;
                    Some(bundle.network.unwrap().lighthouses)
                }
                answer => panic!("{answer:?}"),
            };
        // the lifetimes only: nothing to do
        let mut settings = a.settings().clone();
        settings.certificate_lifetime += 1;
        a.set_settings(settings).unwrap().unwrap();
        assert_eq!(poll(&mut a, 110), None);
        // a new lighthouse on replica a: b still has the old one
        let mut settings = a.settings().clone();
        settings.lighthouses.push("fd00::77".parse().unwrap());
        a.set_settings(settings.clone()).unwrap().unwrap();
        assert_eq!(poll(&mut b, 120).unwrap().len(), 1);
        assert_eq!(poll(&mut a, 130), None);
        // until b has it too
        b.set_settings(settings).unwrap().unwrap();
        assert_eq!(poll(&mut a, 140).unwrap().len(), 2);
        assert_eq!(poll(&mut b, 150), None);
        // settings without the signing CA are refused
        let mut settings = a.settings().clone();
        settings.cas.clear();
        assert!(a.set_settings(settings).unwrap().is_err());
    }

    #[test]
    fn another_server_on_the_same_storage() {
        let storage = MemoryStorage::new();
        super::testing::another_server_on_the_same_storage(|| storage.clone());
    }

    /// Calls of the storage per request (each a query, or a round trip
    /// to a remote database): they don't grow unnoticed.
    #[test]
    fn storage_calls_per_request() {
        let storage = MemoryStorage::new();
        let (mut server, _) = server_on(SigningKey::generate(), storage.clone());
        for user in ["alice", "bob"] {
            enroll(&mut server, &SigningKey::generate(), user);
        }
        let calls = |server: &mut TestServer, key: &SigningKey, new_key, body, t| {
            let before = storage.calls();
            let answer = send(server, key, new_key, body, t);
            (answer, storage.calls() - before)
        };
        let key = SigningKey::generate();
        let code = server
            .create_code(
                Grant {
                    name: "printer".into(),
                    groups: vec![],
                    user: None,
                    addresses: None,
                    machine: false,
                    expires: 1000,
                },
                100,
            )
            .unwrap()
            .unwrap();
        let body = Body::Enroll {
            name: "printer".into(),
            platform: "linux".into(),
            code: Some(code),
            machine: false,
        };
        let (answer, enroll) = calls(&mut server, &key, None, body, 200);
        assert!(matches!(answer, Answer::Ok { .. }));
        let config = Body::Config { serial: 1 };
        let (answer, unchanged) = calls(&mut server, &key, None, config.clone(), 201);
        assert_eq!(answer, Answer::Unchanged);
        server.with_tx(|tx| tx.bump_generation());
        let (answer, changed) = calls(&mut server, &key, None, config, 202);
        assert!(matches!(answer, Answer::Ok { .. }));
        let new_key = SigningKey::generate();
        let renew = Body::Renew {
            new_key: new_key.public_key().clone(),
        };
        let (answer, renewal) = calls(&mut server, &key, Some(&new_key), renew, 400);
        assert!(matches!(answer, Answer::Ok { .. }));
        assert_eq!((enroll, unchanged, changed, renewal), (13, 2, 4, 8));
    }

    /// A transaction that conflicts runs again, and the client only gets
    /// `busy` if it keeps conflicting; nothing of a failed one is stored
    /// or logged.
    #[test]
    fn conflicts_are_retried() {
        let storage = MemoryStorage::new();
        let (mut server, _) = server_on(SigningKey::generate(), storage.clone());
        let code = server
            .create_code(
                Grant {
                    name: "printer".into(),
                    groups: vec![],
                    user: None,
                    addresses: None,
                    machine: false,
                    expires: 1000,
                },
                100,
            )
            .unwrap()
            .unwrap();
        let body = Body::Enroll {
            name: "printer".into(),
            platform: "linux".into(),
            code: Some(code),
            machine: false,
        };
        let key = SigningKey::generate();
        storage.conflict_next(ATTEMPTS as usize);
        let answer = send(&mut server, &key, None, body.clone(), 100);
        assert_eq!(
            answer,
            Answer::Error {
                error: ErrorCode::Busy,
                message: Some("the server is busy".into()),
                time: None,
                retry_after: Some(CONFLICT_RETRY),
            }
        );
        assert!(server.devices().unwrap().is_empty());
        // the code is still there
        storage.conflict_next(ATTEMPTS as usize - 1);
        let answer = send(&mut server, &key, None, body, 101);
        assert!(matches!(answer, Answer::Ok { .. }), "{answer:?}");
        assert_eq!(server.devices().unwrap().len(), 1);
        let enrolled = server
            .audit()
            .into_iter()
            .filter(|(_, text)| text.contains("enrolled"))
            .count();
        assert_eq!(enrolled, 1);
    }
}
