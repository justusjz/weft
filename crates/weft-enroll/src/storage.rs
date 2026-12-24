//! What the enrollment server keeps (see `server::Server`): the records,
//! and the traits a database implements for it. Weft's reference server
//! keeps them in SQLite; `MemoryStorage` keeps them in memory, for tests
//! and as an example.
//!
//! Every request runs in a transaction of its own (`Storage::begin`), so
//! that any number of servers (replicas) can share one database. A
//! transaction has to be serializable: the server reads, decides, and
//! writes (e.g. checks that a key is unused and then stores it), and two
//! requests interleaving would e.g. let one key enroll two devices. SQLite
//! gets that with `BEGIN IMMEDIATE`, PostgreSQL with `SERIALIZABLE`: a
//! serialization failure is a `StoreError::conflict`, and the server runs
//! the request again in a new transaction. A transaction dropped without
//! `commit` must change nothing: the server returns early on errors. And
//! once `commit` returns, what it wrote must be durable: the answer that
//! goes out next may carry a certificate the client relies on.

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, btree_map::Entry},
    net::IpAddr,
    rc::Rc,
};

use super::{
    cert::Certificate,
    message::{Notice, Rule, SignedBundle},
    prefix::Prefix,
    server::{DeviceId, Grant, User, client_network},
    sign::{Fingerprint, PublicKey},
};

/// Something went wrong with the database (or a record in it is
/// malformed). With the feature `rusqlite`, rusqlite's errors convert into
/// it.
#[derive(Debug)]
pub struct StoreError {
    message: String,
    conflict: bool,
}

impl StoreError {
    pub fn new(error: impl std::fmt::Display) -> StoreError {
        StoreError {
            message: error.to_string(),
            conflict: false,
        }
    }

    /// The transaction conflicted with another one (e.g. PostgreSQL's
    /// serialization failure) and was rolled back: the server tries the
    /// request again (see `Server`). Only for errors where it's certain
    /// that the transaction stored nothing: not for a commit whose outcome
    /// is unknown (a lost connection, say).
    pub fn conflict(error: impl std::fmt::Display) -> StoreError {
        StoreError {
            message: error.to_string(),
            conflict: true,
        }
    }

    pub fn is_conflict(&self) -> bool {
        self.conflict
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "database: {}", self.message)
    }
}

impl std::error::Error for StoreError {}

#[cfg(feature = "rusqlite")]
impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> StoreError {
        StoreError::new(e)
    }
}

impl From<StoreError> for std::io::Error {
    fn from(e: StoreError) -> std::io::Error {
        std::io::Error::other(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// A device, as the server keeps it.
#[derive(Clone, Debug)]
pub struct Device {
    pub name: String,
    pub platform: String,
    /// Who it belongs to: the user that signed in for it (`User::id`),
    /// if one did.
    pub user: Option<String>,
    pub addresses: Vec<Prefix>,
    pub groups: Vec<String>,
    /// Its names in the network's DNS (see `Settings::hostname_zone`): its
    /// own name in lowercase, if it can be one and no other device has it,
    /// and others the admin gave it, for services. Kept while there's no
    /// zone, but only in certificates with one.
    pub hostnames: Vec<String>,
    /// The segments it's in (see `Settings::segments`), as the admin set
    /// them: at most `MAX_SEGMENTS`.
    pub segments: Vec<String>,
    pub key: PublicKey,
    pub certificate: Certificate,
    /// Every key the device had, and until when its certificate was valid.
    pub keys: Vec<(Fingerprint, u64)>,
    /// The last renewal: the replaced key, and the new one.
    pub renewal: Option<(Fingerprint, Fingerprint)>,
    /// When it was (unknown in a state from before this was kept).
    pub renewed_at: Option<u64>,
    pub bundle: Option<SignedBundle>,
    /// The network generation of its bundle.
    pub generation: u64,
    /// The bundle needs to be issued again (e.g. a new notice).
    pub dirty: bool,
    pub notices: Vec<Notice>,
    pub next_notice: u64,
    pub removed: bool,
    pub reauth: bool,
    /// The server's own node (a replica's lighthouse): the server issues
    /// its certificates itself, and refuses the protocol's requests with
    /// its keys (see `Server::create_managed`).
    pub managed: bool,
    /// For a managed device: the replica that runs it, where devices
    /// reach it (`[hosts]`), and whether it relays for them.
    pub replica: Option<String>,
    pub endpoint: Option<String>,
    pub relay: bool,
    /// Its groups, hostnames or segments changed: it's asked to renew now
    /// (see `renew_after` in its bundle), for a certificate with the new
    /// ones.
    pub renew_requested: bool,
    /// It enrolled as a machine (see `Grant::machine`): the server manages
    /// its firewall. Never changes.
    pub machine: bool,
    /// A machine's firewall rules (see `message::encode_rules`), besides
    /// those for the networks it serves.
    pub rules: Vec<Rule>,
    /// A machine's newest bundle it asked again with, by serial: it has
    /// that one (0: none yet).
    pub confirmed: u64,
}

/// What a pending enrollment is for.
#[derive(Clone, Debug)]
pub enum Kind {
    /// A new device.
    New { name: String, platform: String },
    /// A device whose user has to sign in again.
    Reauth(DeviceId),
}

/// An enrollment waiting for its user to sign in.
#[derive(Clone, Debug)]
pub struct Pending {
    pub kind: Kind,
    pub key: PublicKey,
    pub started: u64,
    pub ip: Option<IpAddr>,
    pub sign_in: Option<SignIn>,
    /// Wrong hand-back codes so far.
    pub tries: u32,
}

/// Who signed in for a pending enrollment, and the hand-back code they
/// got.
#[derive(Clone, Debug)]
pub struct SignIn {
    pub user: User,
    pub code: String,
    pub expires: u64,
}

/// Who a key belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyUse {
    Current(DeviceId),
    Replaced(DeviceId),
}

/// What allocating addresses needs of a device (see `Transaction::holders`).
#[derive(Clone, Debug)]
pub struct Holder {
    pub addresses: Vec<Prefix>,
    pub removed: bool,
    pub keys: Vec<(Fingerprint, u64)>,
}

/// What a request reads first, of its key (see `Transaction::key_state`).
#[derive(Clone, Debug)]
pub struct KeyState {
    /// The nonces seen with it (`Transaction::nonces`).
    pub nonces: Vec<Vec<u8>>,
    /// Its use (`Transaction::key_use`), and the device it belongs to.
    pub key_use: Option<KeyUse>,
    pub device: Option<Device>,
    /// The network generation (`Transaction::generation`).
    pub generation: u64,
}

/// What a new bundle needs besides its device (see
/// `Transaction::bundle_inputs`).
#[derive(Clone, Debug)]
pub struct BundleInputs {
    /// `Transaction::managed`.
    pub managed: Vec<(DeviceId, Device)>,
    /// `Transaction::revoked_keys`.
    pub revoked: Vec<(Fingerprint, DeviceId, u64)>,
    /// `Transaction::removed_keys`.
    pub removed: Vec<(Fingerprint, u64)>,
}

/// A database for the server.
pub trait Storage {
    type Tx<'a>: Transaction
    where
        Self: 'a;

    /// A transaction (see the module).
    fn begin(&mut self) -> Result<Self::Tx<'_>>;
}

/// A pending enrollment nobody signed in for yet (see
/// `Transaction::unsigned_pending`): its ID, `ip` and `started`.
pub type Unsigned = (Vec<u8>, Option<IpAddr>, u64);

/// One transaction of a `Storage` (see the module). The records are keyed
/// as noted: putting one with a key that's there replaces it. Lists come
/// in a fixed order (devices by ID), so that the server's answers don't
/// depend on the database.
pub trait Transaction {
    /// Make everything the transaction did durable, at once.
    fn commit(self) -> Result<()>;

    // values by name: the server's own (e.g. the key of its challenges,
    // and the network generation)

    fn meta(&self, name: &str) -> Result<Option<Vec<u8>>>;
    fn set_meta(&self, name: &str, value: &[u8]) -> Result<()>;

    /// Increases whenever every device needs a new bundle (kept in the
    /// meta value "generation").
    fn generation(&self) -> Result<u64> {
        Ok(self
            .meta("generation")?
            .map(|v| v.try_into().map(u64::from_be_bytes))
            .transpose()
            .map_err(|_| StoreError::new("malformed generation"))?
            .unwrap_or(0))
    }

    fn set_generation(&self, generation: u64) -> Result<()> {
        self.set_meta("generation", &generation.to_be_bytes())
    }

    fn bump_generation(&self) -> Result<()> {
        self.set_generation(self.generation()? + 1)
    }

    // devices, by ID

    fn device(&self, id: &DeviceId) -> Result<Option<Device>>;
    fn put_device(&self, id: &DeviceId, device: &Device) -> Result<()>;
    /// Every device, in the order of their IDs.
    fn devices(&self) -> Result<Vec<(DeviceId, Device)>>;
    /// The devices of `user` (`Device::user`) that aren't removed, in the
    /// order of their IDs.
    fn user_devices(&self, user: &str) -> Result<Vec<(DeviceId, Device)>>;
    /// What allocating addresses needs of every device, removed ones too
    /// (in any order): a cheaper `devices`.
    fn holders(&self) -> Result<Vec<Holder>> {
        Ok(self
            .devices()?
            .into_iter()
            .map(|(_, d)| Holder {
                addresses: d.addresses,
                removed: d.removed,
                keys: d.keys,
            })
            .collect())
    }
    /// How many devices `user` has that aren't removed.
    fn count_user_devices(&self, user: &str) -> Result<usize>;
    /// The managed devices that aren't removed (every replica's node), in
    /// the order of their IDs.
    fn managed(&self) -> Result<Vec<(DeviceId, Device)>>;
    /// The keys (`Device::keys`) of removed devices, in the order of the
    /// devices' IDs.
    fn removed_keys(&self) -> Result<Vec<(Fingerprint, u64)>>;

    // revoked keys, by fingerprint

    /// Block `fingerprint` (a key of `device`, whose certificate is valid
    /// until `not_after`) from `effective` on. If it's revoked already,
    /// nothing changes.
    fn revoke_key(
        &self,
        fingerprint: &Fingerprint,
        device: &DeviceId,
        effective: u64,
        not_after: u64,
    ) -> Result<()>;
    /// The revoked keys in effect at `now` (`effective <= now`) whose
    /// certificates haven't expired (`not_after >= now`): key, device,
    /// `not_after`, in the order of the keys. Those with `not_after < now`
    /// are forgotten.
    fn revoked_keys(&self, now: u64) -> Result<Vec<(Fingerprint, DeviceId, u64)>>;
    /// Whether a revocation takes effect after `after`, up to `until`
    /// (`after < effective <= until`).
    fn revocations_between(&self, after: u64, until: u64) -> Result<bool>;

    // keys, by fingerprint

    fn key_use(&self, fingerprint: &Fingerprint) -> Result<Option<KeyUse>>;
    fn set_key_use(&self, fingerprint: &Fingerprint, key_use: KeyUse) -> Result<()>;

    // enrollment codes, by what the server has them under: their hashes
    // (`server::code_key`), not the codes

    fn code(&self, code: &str) -> Result<Option<Grant>>;
    fn put_code(&self, code: &str, grant: &Grant) -> Result<()>;
    fn delete_code(&self, code: &str) -> Result<()>;
    /// The addresses (`Grant::addresses`) of the codes that haven't
    /// expired (`expires >= now`).
    fn code_addresses(&self, now: u64) -> Result<Vec<Prefix>>;

    // pending enrollments, by ID

    fn pending(&self, id: &[u8]) -> Result<Option<Pending>>;
    fn put_pending(&self, id: &[u8], pending: &Pending) -> Result<()>;
    fn delete_pending(&self, id: &[u8]) -> Result<()>;
    /// Drop the pending enrollments of `key`.
    fn delete_pending_of(&self, key: &PublicKey) -> Result<()>;
    /// Whether `key` has a pending enrollment.
    fn has_pending(&self, key: &PublicKey) -> Result<bool>;
    /// How many pending enrollments are for new devices (`Kind::New`):
    /// all, and those from `ip`'s client (see `client_network`; 0 if None).
    fn count_new_pending(&self, ip: Option<IpAddr>) -> Result<(usize, usize)>;
    /// The pending enrollments for new devices (`Kind::New`) that nobody
    /// signed in for yet (`sign_in` is None): ID, `ip`, `started`. Only
    /// read when there are as many pending enrollments as the server
    /// allows: it drops one of these for a new one. With the default,
    /// none, it answers `busy` then.
    fn unsigned_pending(&self) -> Result<Vec<Unsigned>> {
        Ok(Vec::new())
    }

    // nonces, by key and nonce

    /// The nonces seen with `fingerprint`'s key.
    fn nonces(&self, fingerprint: &Fingerprint) -> Result<Vec<Vec<u8>>>;
    /// Remember `nonce` with `fingerprint`'s key, seen at `now`; if it's
    /// there already, it keeps its time.
    fn add_nonce(&self, fingerprint: &Fingerprint, nonce: &[u8], now: u64) -> Result<()>;

    /// Forget pending enrollments started before `started`, and nonces
    /// seen before `seen` (see `Server::maintain`).
    fn clean(&self, started: u64, seen: u64) -> Result<()>;

    // coarser reads: what the server reads together, for databases with
    // round trips (a remote one), which can get them in one query. The
    // defaults call the methods above.

    /// What every request reads first: `fingerprint`'s nonces, its use,
    /// the device it belongs to, and the generation.
    fn key_state(&self, fingerprint: &Fingerprint) -> Result<KeyState> {
        key_state(self, fingerprint)
    }

    /// What every new bundle needs besides its device: the managed
    /// devices, the revoked keys in effect at `now`, and removed devices'
    /// keys.
    fn bundle_inputs(&self, now: u64) -> Result<BundleInputs> {
        bundle_inputs(self, now)
    }

    // the audit log

    /// Append an entry.
    fn audit(&self, at: u64, text: &str) -> Result<()>;
    /// The last `limit` entries, oldest first.
    fn audit_log(&self, limit: usize) -> Result<Vec<(u64, String)>>;
}

/// `Transaction::key_state`, from the finer methods.
pub fn key_state<T: Transaction + ?Sized>(tx: &T, fingerprint: &Fingerprint) -> Result<KeyState> {
    let key_use = tx.key_use(fingerprint)?;
    let device = match key_use {
        Some(KeyUse::Current(id) | KeyUse::Replaced(id)) => tx.device(&id)?,
        None => None,
    };
    Ok(KeyState {
        nonces: tx.nonces(fingerprint)?,
        key_use,
        device,
        generation: tx.generation()?,
    })
}

/// `Transaction::bundle_inputs`, from the finer methods.
pub fn bundle_inputs<T: Transaction + ?Sized>(tx: &T, now: u64) -> Result<BundleInputs> {
    Ok(BundleInputs {
        managed: tx.managed()?,
        revoked: tx.revoked_keys(now)?,
        removed: tx.removed_keys()?,
    })
}

/// A `Storage` in memory: for tests, and as an example. A transaction
/// works on a copy of everything, which `commit` puts back, so it's slow
/// with many devices. Clones share their contents, like servers sharing a
/// database.
#[derive(Clone, Default)]
pub struct MemoryStorage {
    contents: Rc<RefCell<Contents>>,
    /// Calls of `Transaction` methods (but `commit`) so far.
    calls: Rc<Cell<usize>>,
    /// Commits that are to conflict (see `conflict_next`).
    conflicts: Rc<Cell<usize>>,
}

#[derive(Clone, Default)]
struct Contents {
    meta: BTreeMap<String, Vec<u8>>,
    devices: BTreeMap<DeviceId, Device>,
    keys: BTreeMap<Fingerprint, KeyUse>,
    /// Device, effective, not_after.
    revoked: BTreeMap<Fingerprint, (DeviceId, u64, u64)>,
    codes: BTreeMap<String, Grant>,
    pending: BTreeMap<Vec<u8>, Pending>,
    /// Seen.
    nonces: BTreeMap<(Fingerprint, Vec<u8>), u64>,
    audit: Vec<(u64, String)>,
}

impl MemoryStorage {
    pub fn new() -> MemoryStorage {
        MemoryStorage::default()
    }

    /// How many calls of `Transaction` methods (but `commit`) its
    /// transactions had so far: what a database would get as queries (its
    /// own `key_state` and `bundle_inputs` count as one each).
    pub fn calls(&self) -> usize {
        self.calls.get()
    }

    /// The next `commits` commits fail with a conflict, storing nothing
    /// (for tests).
    pub fn conflict_next(&self, commits: usize) {
        self.conflicts.set(commits);
    }
}

impl Storage for MemoryStorage {
    type Tx<'a> = MemoryTx<'a>;

    fn begin(&mut self) -> Result<MemoryTx<'_>> {
        let copy = self.contents.borrow().clone();
        Ok(MemoryTx {
            storage: self,
            contents: RefCell::new(copy),
        })
    }
}

/// A transaction of a `MemoryStorage`.
pub struct MemoryTx<'a> {
    storage: &'a MemoryStorage,
    contents: RefCell<Contents>,
}

impl MemoryTx<'_> {
    /// The IDs of the pending enrollments (for tests).
    pub fn pending_ids(&self) -> Result<Vec<Vec<u8>>> {
        Ok(self.contents.borrow().pending.keys().cloned().collect())
    }

    /// How many nonces there are (for tests).
    pub fn count_nonces(&self) -> Result<usize> {
        Ok(self.contents.borrow().nonces.len())
    }

    /// `f`, counted as one call (as a database does it in one query).
    fn one_call<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let calls = self.storage.calls.get();
        let result = f();
        self.storage.calls.set(calls + 1);
        result
    }

    fn with<T>(&self, f: impl FnOnce(&mut Contents) -> T) -> Result<T> {
        self.storage.calls.set(self.storage.calls.get() + 1);
        Ok(f(&mut self.contents.borrow_mut()))
    }

    fn devices_where(&self, keep: impl Fn(&Device) -> bool) -> Result<Vec<(DeviceId, Device)>> {
        self.with(|c| {
            c.devices
                .iter()
                .filter(|(_, d)| keep(d))
                .map(|(id, d)| (*id, d.clone()))
                .collect()
        })
    }
}

impl Transaction for MemoryTx<'_> {
    fn commit(self) -> Result<()> {
        if self.storage.conflicts.get() > 0 {
            self.storage.conflicts.set(self.storage.conflicts.get() - 1);
            return Err(StoreError::conflict("a test's conflict"));
        }
        *self.storage.contents.borrow_mut() = self.contents.into_inner();
        Ok(())
    }

    fn meta(&self, name: &str) -> Result<Option<Vec<u8>>> {
        self.with(|c| c.meta.get(name).cloned())
    }

    fn set_meta(&self, name: &str, value: &[u8]) -> Result<()> {
        self.with(|c| {
            c.meta.insert(name.into(), value.to_vec());
        })
    }

    fn device(&self, id: &DeviceId) -> Result<Option<Device>> {
        self.with(|c| c.devices.get(id).cloned())
    }

    fn put_device(&self, id: &DeviceId, device: &Device) -> Result<()> {
        self.with(|c| {
            c.devices.insert(*id, device.clone());
        })
    }

    fn devices(&self) -> Result<Vec<(DeviceId, Device)>> {
        self.devices_where(|_| true)
    }

    fn user_devices(&self, user: &str) -> Result<Vec<(DeviceId, Device)>> {
        self.devices_where(|d| d.user.as_deref() == Some(user) && !d.removed)
    }

    fn count_user_devices(&self, user: &str) -> Result<usize> {
        Ok(self.user_devices(user)?.len())
    }

    fn managed(&self) -> Result<Vec<(DeviceId, Device)>> {
        self.devices_where(|d| d.managed && !d.removed)
    }

    fn removed_keys(&self) -> Result<Vec<(Fingerprint, u64)>> {
        Ok(self
            .devices_where(|d| d.removed)?
            .into_iter()
            .flat_map(|(_, d)| d.keys)
            .collect())
    }

    fn revoke_key(
        &self,
        fingerprint: &Fingerprint,
        device: &DeviceId,
        effective: u64,
        not_after: u64,
    ) -> Result<()> {
        self.with(|c| {
            if let Entry::Vacant(entry) = c.revoked.entry(*fingerprint) {
                entry.insert((*device, effective, not_after));
            }
        })
    }

    fn revoked_keys(&self, now: u64) -> Result<Vec<(Fingerprint, DeviceId, u64)>> {
        self.with(|c| {
            c.revoked.retain(|_, (_, _, not_after)| *not_after >= now);
            c.revoked
                .iter()
                .filter(|(_, (_, effective, _))| *effective <= now)
                .map(|(key, (device, _, not_after))| (*key, *device, *not_after))
                .collect()
        })
    }

    fn revocations_between(&self, after: u64, until: u64) -> Result<bool> {
        self.with(|c| {
            c.revoked
                .values()
                .any(|(_, effective, _)| after < *effective && *effective <= until)
        })
    }

    fn key_use(&self, fingerprint: &Fingerprint) -> Result<Option<KeyUse>> {
        self.with(|c| c.keys.get(fingerprint).copied())
    }

    fn set_key_use(&self, fingerprint: &Fingerprint, key_use: KeyUse) -> Result<()> {
        self.with(|c| {
            c.keys.insert(*fingerprint, key_use);
        })
    }

    fn code(&self, code: &str) -> Result<Option<Grant>> {
        self.with(|c| c.codes.get(code).cloned())
    }

    fn put_code(&self, code: &str, grant: &Grant) -> Result<()> {
        self.with(|c| {
            c.codes.insert(code.into(), grant.clone());
        })
    }

    fn delete_code(&self, code: &str) -> Result<()> {
        self.with(|c| {
            c.codes.remove(code);
        })
    }

    fn code_addresses(&self, now: u64) -> Result<Vec<Prefix>> {
        self.with(|c| {
            c.codes
                .values()
                .filter(|g| g.expires >= now)
                .filter_map(|g| g.addresses.clone())
                .flatten()
                .collect()
        })
    }

    fn pending(&self, id: &[u8]) -> Result<Option<Pending>> {
        self.with(|c| c.pending.get(id).cloned())
    }

    fn put_pending(&self, id: &[u8], pending: &Pending) -> Result<()> {
        self.with(|c| {
            c.pending.insert(id.to_vec(), pending.clone());
        })
    }

    fn delete_pending(&self, id: &[u8]) -> Result<()> {
        self.with(|c| {
            c.pending.remove(id);
        })
    }

    fn delete_pending_of(&self, key: &PublicKey) -> Result<()> {
        let fingerprint = key.fingerprint();
        self.with(|c| c.pending.retain(|_, p| p.key.fingerprint() != fingerprint))
    }

    fn has_pending(&self, key: &PublicKey) -> Result<bool> {
        let fingerprint = key.fingerprint();
        self.with(|c| {
            c.pending
                .values()
                .any(|p| p.key.fingerprint() == fingerprint)
        })
    }

    fn count_new_pending(&self, ip: Option<IpAddr>) -> Result<(usize, usize)> {
        self.with(|c| {
            let new = || {
                c.pending
                    .values()
                    .filter(|p| matches!(p.kind, Kind::New { .. }))
            };
            let from = match ip {
                None => 0,
                Some(ip) => {
                    let client = client_network(ip);
                    new()
                        .filter(|p| p.ip.map(client_network) == Some(client))
                        .count()
                }
            };
            (new().count(), from)
        })
    }

    fn unsigned_pending(&self) -> Result<Vec<Unsigned>> {
        self.with(|c| {
            c.pending
                .iter()
                .filter(|(_, p)| matches!(p.kind, Kind::New { .. }) && p.sign_in.is_none())
                .map(|(id, p)| (id.clone(), p.ip, p.started))
                .collect()
        })
    }

    fn nonces(&self, fingerprint: &Fingerprint) -> Result<Vec<Vec<u8>>> {
        self.with(|c| {
            c.nonces
                .keys()
                .filter(|(key, _)| key == fingerprint)
                .map(|(_, nonce)| nonce.clone())
                .collect()
        })
    }

    // in one call, like a database with round trips: so that
    // `MemoryStorage::calls` counts those

    fn key_state(&self, fingerprint: &Fingerprint) -> Result<KeyState> {
        self.one_call(|| key_state(self, fingerprint))
    }

    fn bundle_inputs(&self, now: u64) -> Result<BundleInputs> {
        self.one_call(|| bundle_inputs(self, now))
    }

    fn add_nonce(&self, fingerprint: &Fingerprint, nonce: &[u8], now: u64) -> Result<()> {
        self.with(|c| {
            c.nonces
                .entry((*fingerprint, nonce.to_vec()))
                .or_insert(now);
        })
    }

    fn clean(&self, started: u64, seen: u64) -> Result<()> {
        self.with(|c| {
            c.pending.retain(|_, p| p.started >= started);
            c.nonces.retain(|_, s| *s >= seen);
        })
    }

    fn audit(&self, at: u64, text: &str) -> Result<()> {
        self.with(|c| c.audit.push((at, text.into())))
    }

    fn audit_log(&self, limit: usize) -> Result<Vec<(u64, String)>> {
        self.with(|c| c.audit[c.audit.len().saturating_sub(limit)..].to_vec())
    }
}

/// A check of a `Storage` against what the server expects of one (see
/// `Transaction`), for tests (with the feature `testing`): `open` gives
/// a new, empty one. Panics where it differs.
#[cfg(any(test, feature = "testing"))]
pub fn conformance<S: Storage>(mut open: impl FnMut() -> S) {
    use crate::{
        cert::Tbs,
        message::Proto,
        sign::{Fingerprint, SigningKey},
    };

    let ca = SigningKey::generate();
    let device = |name: &str, user: Option<&str>, address: &str| {
        let key = SigningKey::generate().public_key().clone();
        let addresses = vec![address.parse::<Prefix>().unwrap()];
        let tbs = Tbs {
            name: name.into(),
            addresses: addresses.clone(),
            groups: vec!["staff".into()],
            segments: Vec::new(),
            hostnames: Vec::new(),
            issued_at: 100,
            not_after: 500,
            public_key: key.clone(),
        };
        Device {
            name: name.into(),
            platform: "linux".into(),
            user: user.map(Into::into),
            addresses,
            groups: vec!["staff".into(), "ssh".into()],
            hostnames: vec![],
            segments: vec![],
            certificate: Certificate::issue(tbs, &ca),
            keys: vec![(key.fingerprint(), 500)],
            key,
            renewal: Some(([1; 32], [2; 32])),
            renewed_at: Some(90),
            bundle: None,
            generation: 3,
            dirty: true,
            notices: vec![Notice {
                id: 1,
                time: 80,
                text: "hello".into(),
            }],
            next_notice: 2,
            removed: false,
            reauth: false,
            managed: false,
            replica: None,
            endpoint: None,
            relay: false,
            renew_requested: false,
            machine: true,
            rules: vec![Rule {
                proto: Proto::Tcp,
                ports: Some((22, 23)),
                groups: vec!["admins".into()],
                cidrs: vec![],
                local_cidrs: vec![],
            }],
            confirmed: 7,
        }
    };
    let same = |a: &Device, b: &Device| format!("{a:?}") == format!("{b:?}");
    let ids =
        |list: Vec<(DeviceId, Device)>| list.into_iter().map(|(id, _)| id).collect::<Vec<_>>();
    let (a, b, c): (DeviceId, DeviceId, DeviceId) = ([3; 16], [1; 16], [2; 16]);

    // commit makes it stay, dropping the transaction doesn't
    let mut storage = open();
    let tx = storage.begin().unwrap();
    assert_eq!(tx.meta("x").unwrap(), None);
    tx.set_meta("x", b"1").unwrap();
    tx.commit().unwrap();
    let tx = storage.begin().unwrap();
    assert_eq!(tx.meta("x").unwrap().as_deref(), Some(b"1".as_slice()));
    tx.set_meta("x", b"2").unwrap();
    tx.put_device(&a, &device("a", None, "fd00::1/64")).unwrap();
    drop(tx);
    let tx = storage.begin().unwrap();
    assert_eq!(tx.meta("x").unwrap().as_deref(), Some(b"1".as_slice()));
    assert!(tx.device(&a).unwrap().is_none());
    assert_eq!(tx.generation().unwrap(), 0);
    tx.bump_generation().unwrap();
    tx.bump_generation().unwrap();
    assert_eq!(tx.generation().unwrap(), 2);
    drop(tx);

    // devices: all fields, replaced by ID, in the order of the IDs
    let tx = storage.begin().unwrap();
    let mut alice = device("a", Some("alice"), "fd00::1/64");
    tx.put_device(&a, &alice).unwrap();
    assert!(same(&tx.device(&a).unwrap().unwrap(), &alice));
    alice.name = "a2".into();
    alice.renewal = None;
    alice.renewed_at = None;
    alice.user = Some("alice".into());
    alice.managed = true;
    alice.replica = Some("r1".into());
    alice.endpoint = Some("192.0.2.1:4242".into());
    alice.relay = true;
    alice.renew_requested = true;
    alice.hostnames = vec!["a".into(), "web".into()];
    alice.segments = vec!["friends".into()];
    alice.reauth = true;
    tx.put_device(&a, &alice).unwrap();
    assert!(same(&tx.device(&a).unwrap().unwrap(), &alice));
    let mut removed = device("b", Some("alice"), "fd00::2/64");
    removed.removed = true;
    removed.keys.push(([9; 32], 700));
    tx.put_device(&b, &removed).unwrap();
    tx.put_device(&c, &device("c", Some("bob"), "fd00::3/64"))
        .unwrap();
    assert_eq!(ids(tx.devices().unwrap()), [b, c, a]);
    assert_eq!(ids(tx.user_devices("alice").unwrap()), [a]);
    assert_eq!(tx.count_user_devices("alice").unwrap(), 1);
    assert_eq!(tx.count_user_devices("carol").unwrap(), 0);
    assert_eq!(ids(tx.managed().unwrap()), [a]);
    assert_eq!(tx.removed_keys().unwrap(), removed.keys);
    let mut holders: Vec<_> = tx
        .holders()
        .unwrap()
        .into_iter()
        .map(|h| (h.addresses, h.removed, h.keys))
        .collect();
    holders.sort_by_key(|h| h.0[0].addr());
    assert_eq!(holders.len(), 3);
    assert_eq!(
        holders[1],
        (removed.addresses.clone(), true, removed.keys.clone())
    );

    // keys
    let key: Fingerprint = [5; 32];
    assert_eq!(tx.key_use(&key).unwrap(), None);
    tx.set_key_use(&key, KeyUse::Current(a)).unwrap();
    tx.set_key_use(&key, KeyUse::Replaced(a)).unwrap();
    assert_eq!(tx.key_use(&key).unwrap(), Some(KeyUse::Replaced(a)));

    // revoked keys: the first revocation stays; in effect from
    // `effective`, forgotten after `not_after`
    tx.revoke_key(&[7; 32], &a, 200, 300).unwrap();
    tx.revoke_key(&[7; 32], &a, 100, 900).unwrap();
    tx.revoke_key(&[6; 32], &b, 250, 600).unwrap();
    assert_eq!(tx.revoked_keys(199).unwrap(), []);
    assert_eq!(tx.revoked_keys(200).unwrap(), [([7; 32], a, 300)]);
    assert_eq!(
        tx.revoked_keys(250).unwrap(),
        [([6; 32], b, 600), ([7; 32], a, 300)]
    );
    assert!(tx.revocations_between(199, 200).unwrap());
    assert!(!tx.revocations_between(200, 249).unwrap());
    assert_eq!(tx.revoked_keys(301).unwrap(), [([6; 32], b, 600)]);
    assert_eq!(tx.revoked_keys(250).unwrap(), [([6; 32], b, 600)]);

    // enrollment codes
    let grant = |expires, addresses: Option<&str>| Grant {
        name: "printer".into(),
        groups: vec!["devices".into()],
        user: None,
        addresses: addresses.map(|a| vec![a.parse().unwrap()]),
        machine: false,
        expires,
    };
    tx.put_code("c1", &grant(100, Some("fd00::9/64"))).unwrap();
    tx.put_code("c2", &grant(200, None)).unwrap();
    let got = tx.code("c1").unwrap().unwrap();
    assert_eq!(
        (got.name, got.groups, got.addresses, got.expires),
        (
            "printer".into(),
            vec!["devices".into()],
            Some(vec!["fd00::9/64".parse().unwrap()]),
            100
        )
    );
    assert_eq!(tx.code("c2").unwrap().unwrap().addresses, None);
    assert_eq!(tx.code("c2").unwrap().unwrap().user, None);
    let owned = Grant {
        user: Some("alice".into()),
        ..grant(300, None)
    };
    tx.put_code("c3", &owned).unwrap();
    assert_eq!(
        tx.code("c3").unwrap().unwrap().user.as_deref(),
        Some("alice")
    );
    assert!(!tx.code("c3").unwrap().unwrap().machine);
    let machine = Grant {
        machine: true,
        ..grant(300, None)
    };
    tx.put_code("c3", &machine).unwrap();
    assert!(tx.code("c3").unwrap().unwrap().machine);
    tx.delete_code("c3").unwrap();
    assert_eq!(
        tx.code_addresses(100).unwrap(),
        ["fd00::9/64".parse().unwrap()]
    );
    assert_eq!(tx.code_addresses(101).unwrap(), []);
    tx.delete_code("c1").unwrap();
    assert!(tx.code("c1").unwrap().is_none());

    // pending enrollments
    let key1 = SigningKey::generate().public_key().clone();
    let key2 = SigningKey::generate().public_key().clone();
    let ip: IpAddr = "192.0.2.9".parse().unwrap();
    let new = |key: &PublicKey, started, ip| Pending {
        kind: Kind::New {
            name: "laptop".into(),
            platform: "linux".into(),
        },
        key: key.clone(),
        started,
        ip,
        sign_in: None,
        tries: 0,
    };
    let mut reauth = new(&key2, 110, None);
    reauth.kind = Kind::Reauth(a);
    reauth.sign_in = Some(SignIn {
        user: User {
            id: "alice".into(),
            display: "alice@example.com".into(),
            groups: vec!["staff".into()],
        },
        code: "ABCD-EFGH".into(),
        expires: 400,
    });
    reauth.tries = 2;
    tx.put_pending(b"p1", &new(&key1, 100, Some(ip))).unwrap();
    tx.put_pending(b"p2", &new(&key1, 105, None)).unwrap();
    tx.put_pending(b"p3", &reauth).unwrap();
    let got = tx.pending(b"p3").unwrap().unwrap();
    assert_eq!(format!("{got:?}"), format!("{reauth:?}"));
    let got = tx.pending(b"p1").unwrap().unwrap();
    assert_eq!(
        format!("{got:?}"),
        format!("{:?}", new(&key1, 100, Some(ip)))
    );
    assert_eq!(tx.count_new_pending(Some(ip)).unwrap(), (2, 1));
    assert_eq!(tx.count_new_pending(None).unwrap(), (2, 0));
    // an IPv6 client has a whole /64
    let v6 = |text: &str| Some(text.parse::<IpAddr>().unwrap());
    tx.put_pending(b"p4", &new(&key1, 105, v6("2001:db8:0:1::1")))
        .unwrap();
    for (ip, count) in [
        ("2001:db8:0:1:ffff::2", 1),
        ("2001:db8:0:2::1", 0),
        ("::ffff:192.0.2.77", 0),
    ] {
        assert_eq!(tx.count_new_pending(v6(ip)).unwrap(), (3, count), "{ip}");
    }
    // of those, the ones nobody signed in for
    let mut signed_in = new(&key2, 106, Some(ip));
    signed_in.sign_in = reauth.sign_in.clone();
    tx.put_pending(b"p5", &signed_in).unwrap();
    let mut unsigned = tx.unsigned_pending().unwrap();
    unsigned.sort();
    assert_eq!(
        unsigned,
        [
            (b"p1".to_vec(), Some(ip), 100),
            (b"p2".to_vec(), None, 105),
            (b"p4".to_vec(), v6("2001:db8:0:1::1"), 105),
        ]
    );
    tx.delete_pending(b"p5").unwrap();
    assert!(tx.has_pending(&key2).unwrap());
    tx.delete_pending_of(&key1).unwrap();
    assert!(!tx.has_pending(&key1).unwrap());
    assert!(tx.pending(b"p2").unwrap().is_none());
    tx.delete_pending(b"p3").unwrap();
    assert!(!tx.has_pending(&key2).unwrap());

    // nonces, and cleaning up
    tx.add_nonce(&key1.fingerprint(), b"n1", 100).unwrap();
    tx.add_nonce(&key1.fingerprint(), b"n1", 300).unwrap();
    tx.add_nonce(&key1.fingerprint(), b"n2", 200).unwrap();
    tx.add_nonce(&key2.fingerprint(), b"n1", 200).unwrap();
    let mut nonces = tx.nonces(&key1.fingerprint()).unwrap();
    nonces.sort();
    assert_eq!(nonces, [b"n1".to_vec(), b"n2".to_vec()]);
    tx.put_pending(b"p4", &new(&key1, 100, None)).unwrap();
    tx.put_pending(b"p5", &new(&key2, 150, None)).unwrap();
    tx.clean(150, 200).unwrap();
    // n1 kept its first time (100)
    assert_eq!(tx.nonces(&key1.fingerprint()).unwrap(), [b"n2".to_vec()]);
    assert_eq!(tx.nonces(&key2.fingerprint()).unwrap(), [b"n1".to_vec()]);
    assert!(tx.pending(b"p4").unwrap().is_none());
    assert!(tx.pending(b"p5").unwrap().is_some());

    // the coarser reads: what the finer ones say
    tx.add_nonce(&key, b"n3", 300).unwrap();
    let state = tx.key_state(&key).unwrap();
    assert_eq!(state.key_use, Some(KeyUse::Replaced(a)));
    assert!(same(
        &state.device.unwrap(),
        &tx.device(&a).unwrap().unwrap()
    ));
    assert_eq!(state.nonces, tx.nonces(&key).unwrap());
    assert_eq!(state.generation, tx.generation().unwrap());
    let unknown = tx.key_state(&[9; 32]).unwrap();
    assert!(unknown.key_use.is_none() && unknown.device.is_none() && unknown.nonces.is_empty());
    let inputs = tx.bundle_inputs(250).unwrap();
    assert_eq!(ids(inputs.managed), ids(tx.managed().unwrap()));
    assert_eq!(inputs.revoked, tx.revoked_keys(250).unwrap());
    assert_eq!(inputs.removed, tx.removed_keys().unwrap());

    // the audit log: the last ones, oldest first
    for (at, text) in [(1, "one"), (2, "two"), (2, "three")] {
        tx.audit(at, text).unwrap();
    }
    assert_eq!(
        tx.audit_log(2).unwrap(),
        [(2, "two".to_string()), (2, "three".to_string())]
    );
    assert_eq!(tx.audit_log(10).unwrap().len(), 3);
    tx.commit().unwrap();

    // all of it stays
    let tx = storage.begin().unwrap();
    assert!(same(&tx.device(&a).unwrap().unwrap(), &alice));
    assert_eq!(tx.audit_log(10).unwrap().len(), 3);
    assert_eq!(tx.key_use(&key).unwrap(), Some(KeyUse::Replaced(a)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_storage_conforms() {
        conformance(MemoryStorage::new);
    }
}
