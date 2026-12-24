//! The enrollment server's storage: a relational database, the one source
//! of truth for every replica of the server (see "High Availability" in
//! docs/enrollment-server.md). For now SQLite; the SQL keeps to what
//! PostgreSQL understands too (no reserved words as names, BLOB as the
//! only SQLite-specific type), so that another backend needs another
//! `Store`, not another schema.
//!
//! Every request runs in one transaction (`Store::begin`), which SQLite
//! serializes (`BEGIN IMMEDIATE`): as if one thread did everything, like
//! the server's owner thread did before, also across processes.
//!
//! Lists inside a row (addresses, groups, a device's keys, its notices)
//! are CBOR, as they were in the state file; whatever is looked up by is
//! a column of its own.

use std::{net::IpAddr, path::Path, time::Duration};

use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use zeroize::Zeroizing;

pub use crate::weft_enroll::storage::{
    Device, Holder, KeyUse, Kind, Pending, Result, SignIn, Storage, StoreError, Transaction,
    Unsigned,
};
use crate::{
    controlplane::{
        cert::Certificate,
        sign::{Fingerprint, PublicKey},
    },
    enroll::{
        message::{Notice, SignedBundle, decode_rules, encode_rules},
        seal::Sealer,
        server::{DeviceId, Grant, User, client_network, code_key},
    },
    util::{cbor::Value, prefix::Prefix},
};

/// The enrollment server (weft-enroll's), on this database.
pub type Server<D> = crate::weft_enroll::server::Server<D, Store>;

/// A `Directory` for it: one that checks users in this database's
/// transactions.
pub trait Directory: for<'a> crate::weft_enroll::server::Directory<Tx<'a>> {}
impl<D: for<'a> crate::weft_enroll::server::Directory<Tx<'a>>> Directory for D {}

fn malformed(what: &str) -> StoreError {
    StoreError::new(format!("malformed {what}"))
}

/// The schema, one migration per version: the database's version is the
/// number of migrations applied. Never change one that shipped; add one.
const MIGRATIONS: &[&str] = &[
    // 1: what the state file held, and what only lived in memory before
    "
    CREATE TABLE meta (
        name TEXT PRIMARY KEY,
        value BLOB NOT NULL
    );
    CREATE TABLE devices (
        id BLOB PRIMARY KEY,
        name TEXT NOT NULL,
        platform TEXT NOT NULL,
        owner TEXT,
        address_list BLOB NOT NULL,
        group_list BLOB NOT NULL,
        certificate BLOB NOT NULL,
        key_history BLOB NOT NULL,
        renewal BLOB,
        renewed_at BIGINT,
        bundle BLOB,
        generation BIGINT NOT NULL,
        dirty BOOLEAN NOT NULL,
        notices BLOB NOT NULL,
        next_notice BIGINT NOT NULL,
        removed BOOLEAN NOT NULL,
        reauth BOOLEAN NOT NULL,
        managed BOOLEAN NOT NULL,
        replica TEXT,
        endpoint TEXT,
        relay BOOLEAN NOT NULL
    );
    CREATE INDEX devices_owner ON devices (owner);
    CREATE TABLE device_keys (
        fingerprint BLOB PRIMARY KEY,
        device BLOB NOT NULL REFERENCES devices (id),
        is_current BOOLEAN NOT NULL
    );
    CREATE TABLE codes (
        code TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        group_list BLOB NOT NULL,
        address_list BLOB,
        expires BIGINT NOT NULL
    );
    CREATE TABLE pending (
        id BLOB PRIMARY KEY,
        device BLOB,
        name TEXT,
        platform TEXT,
        key_algorithm INTEGER NOT NULL,
        public_key BLOB NOT NULL,
        key_fingerprint BLOB NOT NULL,
        started BIGINT NOT NULL,
        ip TEXT,
        sign_in_user TEXT,
        sign_in_display TEXT,
        sign_in_groups BLOB,
        sign_in_code TEXT,
        sign_in_expires BIGINT,
        tries INTEGER NOT NULL
    );
    CREATE INDEX pending_key ON pending (key_fingerprint);
    CREATE TABLE nonces (
        fingerprint BLOB NOT NULL,
        nonce BLOB NOT NULL,
        seen BIGINT NOT NULL,
        PRIMARY KEY (fingerprint, nonce)
    );
    CREATE INDEX nonces_seen ON nonces (seen);
    CREATE TABLE audit (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        at BIGINT NOT NULL,
        text TEXT NOT NULL
    );
    CREATE TABLE users (
        id TEXT PRIMARY KEY,
        group_list BLOB NOT NULL,
        refresh_token BLOB,
        checked BIGINT NOT NULL,
        reauth BOOLEAN NOT NULL,
        claim BIGINT,
        claimed_until BIGINT
    );
    CREATE TABLE oidc_sign_ins (
        state TEXT PRIMARY KEY,
        enrollment BLOB NOT NULL,
        verifier TEXT NOT NULL,
        started BIGINT NOT NULL
    );
    ",
    // 2: signing in to the web interface (see `web`), by SHA-256 hashes
    // of the links' and sessions' tokens
    "
    CREATE TABLE admin_links (
        hash BLOB PRIMARY KEY,
        name TEXT NOT NULL,
        expires BIGINT NOT NULL
    );
    CREATE TABLE admin_sessions (
        hash BLOB PRIMARY KEY,
        name TEXT NOT NULL,
        csrf BLOB NOT NULL,
        created BIGINT NOT NULL,
        seen BIGINT NOT NULL
    );
    ",
    // 3: changing a device's groups (see `Server::set_groups`): it's asked
    // to renew, and its old key is blocked a while later
    "
    ALTER TABLE devices ADD COLUMN renew_requested BOOLEAN NOT NULL DEFAULT FALSE;
    CREATE TABLE revoked_keys (
        fingerprint BLOB PRIMARY KEY,
        device BLOB NOT NULL REFERENCES devices (id),
        effective BIGINT NOT NULL,
        not_after BIGINT NOT NULL
    );
    CREATE INDEX revoked_keys_effective ON revoked_keys (effective);
    ",
    // 4: enrollment codes for a user (see `Grant::user`)
    "
    ALTER TABLE codes ADD COLUMN owner TEXT;
    ",
    // 5: passkeys for the web interface (see `web`): the admins' passkeys
    // (webauthn-rs's, as JSON: public key, counter), and the ceremonies in
    // progress (their state, between the two requests)
    "
    CREATE TABLE admin_passkeys (
        id BLOB PRIMARY KEY,
        name TEXT NOT NULL,
        label TEXT NOT NULL,
        passkey TEXT NOT NULL,
        created BIGINT NOT NULL,
        used BIGINT
    );
    CREATE TABLE passkey_ceremonies (
        id BLOB PRIMARY KEY,
        name TEXT,
        state TEXT NOT NULL,
        started BIGINT NOT NULL
    );
    ",
    // 6: the devices' hostnames (see `Device::hostnames`); NULL: none
    "
    ALTER TABLE devices ADD COLUMN hostname_list BLOB;
    ",
    // 7: machines (see `Device::machine`), their firewall rules (NULL:
    // none), and the bundle they have
    "
    ALTER TABLE devices ADD COLUMN machine BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE devices ADD COLUMN rule_list BLOB;
    ALTER TABLE devices ADD COLUMN confirmed BIGINT NOT NULL DEFAULT 0;
    ALTER TABLE codes ADD COLUMN machine BOOLEAN NOT NULL DEFAULT FALSE;
    ",
    // 8: the devices' segments (see `Device::segments`); NULL: none
    "
    ALTER TABLE devices ADD COLUMN segment_list BLOB;
    ",
    // 9: enrollment codes are stored as their hashes (see
    // `server::code_key`); `hash_codes` does it for those there are
    "",
];

/// The version in which enrollment codes became their hashes.
const HASHED_CODES: usize = 9;

/// Replace the enrollment codes in the database with their hashes.
fn hash_codes(conn: &Connection) -> Result<()> {
    let codes: Vec<String> = conn
        .prepare("SELECT code FROM codes")?
        .query_map([], |row| row.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    for code in codes {
        conn.execute(
            "UPDATE codes SET code = ?1 WHERE code = ?2",
            params![code_key(&code), code],
        )?;
    }
    Ok(())
}

/// How long a transaction waits for another process's (another replica's
/// on the same machine) before it fails.
const BUSY_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Store {
    conn: Connection,
    /// Seals and opens the secrets in it (see `seal`): the refresh tokens.
    sealer: Option<Sealer>,
}

impl Store {
    /// The database at `path` (created if it's not there), migrated to the
    /// current schema.
    ///
    /// A new one is for us alone (users' addresses, sealed secrets and
    /// sessions are in there), wherever it is; SQLite gives its other files
    /// the same permissions.
    pub fn open(path: &Path) -> Result<Store> {
        let failed =
            |e: &dyn std::fmt::Display| StoreError::new(format!("{}: {e}", path.display()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(path)
                .map_err(|e| failed(&e))?;
            let mode = file
                .metadata()
                .map_err(|e| failed(&e))?
                .permissions()
                .mode();
            // in a directory of ours, the usual case, nobody gets to it
            let reachable = path
                .parent()
                .and_then(|dir| std::fs::metadata(dir).ok())
                .is_none_or(|dir| dir.permissions().mode() & 0o001 != 0);
            if mode & 0o007 != 0 && reachable {
                log::warn!(
                    path:% = path.display();
                    "others may read the database (users' addresses, the audit log): chmod o-rwx"
                );
            }
        }
        let conn = Connection::open(path).map_err(|e| failed(&e))?;
        // WAL: readers don't wait for writers; FULL: a commit is on disk
        // before an answer goes out (see `Server`)
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        Store::setup(conn)
    }

    /// A database in memory, for tests.
    #[cfg(test)]
    pub fn memory() -> Store {
        let mut store = Store::setup(Connection::open_in_memory().unwrap()).unwrap();
        store.set_sealer(Sealer::random());
        store
    }

    /// The data key, for the secrets in the database (see `seal`).
    pub fn set_sealer(&mut self, sealer: Sealer) {
        self.sealer = Some(sealer);
    }

    fn setup(mut conn: Connection) -> Result<Store> {
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let has_meta: bool = tx.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'meta'",
            [],
            |row| row.get::<_, i64>(0).map(|n| n > 0),
        )?;
        let version = if has_meta {
            get_meta(&tx, "schema_version")?
                .and_then(|v| u64::from_be_bytes(v.try_into().ok()?).into())
                .ok_or_else(|| malformed("schema version"))?
        } else {
            0
        };
        let known = MIGRATIONS.len() as u64;
        if version > known {
            return Err(StoreError::new(format!(
                "its schema (version {version}) is newer than this server's ({known}): \
                 run a newer weft"
            )));
        }
        for (i, migration) in MIGRATIONS.iter().enumerate().skip(version as usize) {
            tx.execute_batch(migration)?;
            if i + 1 == HASHED_CODES {
                hash_codes(&tx)?;
            }
        }
        if version < known {
            set_meta(&tx, "schema_version", &known.to_be_bytes())?;
        }
        tx.commit()?;
        Ok(Store { conn, sealer: None })
    }
}

impl Store {
    /// A transaction: everything in it happens at once, or (dropped
    /// without `commit`) not at all.
    pub fn begin(&mut self) -> Result<Tx<'_>> {
        Ok(Tx(
            self.conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?,
            self.sealer.as_ref(),
        ))
    }
}

impl Storage for Store {
    type Tx<'a> = Tx<'a>;

    fn begin(&mut self) -> Result<Tx<'_>> {
        Store::begin(self)
    }
}

fn get_meta(conn: &Connection, name: &str) -> Result<Option<Vec<u8>>> {
    Ok(conn
        .query_row("SELECT value FROM meta WHERE name = ?1", [name], |row| {
            row.get(0)
        })
        .optional()?)
}

fn set_meta(conn: &Connection, name: &str, value: &[u8]) -> Result<()> {
    conn.execute(
        "INSERT INTO meta (name, value) VALUES (?1, ?2)
         ON CONFLICT (name) DO UPDATE SET value = excluded.value",
        params![name, value],
    )?;
    Ok(())
}

/// A user signed in with OIDC (see `users`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserRecord {
    pub groups: Vec<String>,
    pub refresh: Option<Zeroizing<String>>,
    /// When the provider last answered about the user.
    pub checked: u64,
    /// The user has to sign in again.
    pub reauth: bool,
    /// The check in progress, if any, and until when it's claimed: only
    /// its outcome counts, not one of a check from before the user signed
    /// in again (whose refresh token is stale).
    pub claim: Option<(u64, u64)>,
}

fn int(value: u64) -> i64 {
    // times and counters: far below 2^63
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn uint(row: &Row, index: usize) -> rusqlite::Result<u64> {
    Ok(row.get::<_, i64>(index)?.max(0) as u64)
}

pub fn encode_prefixes(list: &[Prefix]) -> Vec<u8> {
    Value::Array(
        list.iter()
            .map(|p| Value::from(p.to_wire().to_vec()))
            .collect(),
    )
    .encode()
}

fn decode_prefixes(bytes: &[u8]) -> Option<Vec<Prefix>> {
    Value::decode(bytes)?
        .as_array()?
        .iter()
        .map(|p| Prefix::from_wire(p.as_bytes()?))
        .collect()
}

pub fn encode_texts(list: &[String]) -> Vec<u8> {
    Value::Array(list.iter().map(|t| Value::from(t.as_str())).collect()).encode()
}

fn decode_texts(bytes: &[u8]) -> Option<Vec<String>> {
    Value::decode(bytes)?
        .as_array()?
        .iter()
        .map(|t| t.as_text().map(str::to_owned))
        .collect()
}

fn encode_keys(keys: &[(Fingerprint, u64)]) -> Vec<u8> {
    Value::Array(
        keys.iter()
            .map(|(f, t)| Value::Array(vec![f.as_slice().into(), (*t).into()]))
            .collect(),
    )
    .encode()
}

fn decode_keys(bytes: &[u8]) -> Option<Vec<(Fingerprint, u64)>> {
    Value::decode(bytes)?
        .as_array()?
        .iter()
        .map(|k| {
            let k = k.as_array()?;
            Some((
                k.first()?.as_bytes()?.try_into().ok()?,
                k.get(1)?.as_uint()?,
            ))
        })
        .collect()
}

fn encode_notices(notices: &[Notice]) -> Vec<u8> {
    Value::Array(
        notices
            .iter()
            .map(|n| Value::Array(vec![n.id.into(), n.time.into(), n.text.as_str().into()]))
            .collect(),
    )
    .encode()
}

fn decode_notices(bytes: &[u8]) -> Option<Vec<Notice>> {
    Value::decode(bytes)?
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
        .collect()
}

fn device_id(bytes: Vec<u8>) -> Result<DeviceId> {
    bytes.try_into().map_err(|_| malformed("device ID"))
}

const DEVICE_COLUMNS: &str = "name, platform, owner, address_list, group_list, certificate, \
                              key_history, renewal, renewed_at, bundle, generation, dirty, \
                              notices, next_notice, removed, reauth, managed, replica, \
                              endpoint, relay, renew_requested, hostname_list, \
                              machine, rule_list, confirmed, segment_list";

/// A device from a row of `DEVICE_COLUMNS` (after `skip` others).
fn device_row(row: &Row, skip: usize) -> rusqlite::Result<Result<Device>> {
    let blob = |i: usize| row.get::<_, Vec<u8>>(skip + i);
    let certificate = blob(5)?;
    let renewal: Option<Vec<u8>> = row.get(skip + 7)?;
    let bundle: Option<Vec<u8>> = row.get(skip + 9)?;
    let renewed_at: Option<i64> = row.get(skip + 8)?;
    let (addresses, groups, keys, notices) = (blob(3)?, blob(4)?, blob(6)?, blob(12)?);
    let hostnames: Option<Vec<u8>> = row.get(skip + 21)?;
    let machine: bool = row.get(skip + 22)?;
    let rules: Option<Vec<u8>> = row.get(skip + 23)?;
    let confirmed = uint(row, skip + 24)?;
    let segments: Option<Vec<u8>> = row.get(skip + 25)?;
    let fields = (
        row.get::<_, String>(skip)?,
        row.get::<_, String>(skip + 1)?,
        row.get::<_, Option<String>>(skip + 2)?,
        uint(row, skip + 10)?,
        row.get::<_, bool>(skip + 11)?,
        uint(row, skip + 13)?,
        row.get::<_, bool>(skip + 14)?,
        row.get::<_, bool>(skip + 15)?,
        row.get::<_, bool>(skip + 16)?,
        row.get::<_, Option<String>>(skip + 17)?,
        row.get::<_, Option<String>>(skip + 18)?,
        row.get::<_, bool>(skip + 19)?,
        row.get::<_, bool>(skip + 20)?,
    );
    let (
        name,
        platform,
        user,
        generation,
        dirty,
        next_notice,
        removed,
        reauth,
        managed,
        replica,
        endpoint,
        relay,
        renew_requested,
    ) = fields;
    Ok((|| {
        let certificate =
            Certificate::decode(&certificate).map_err(|_| malformed("certificate"))?;
        let renewal = match renewal {
            None => None,
            Some(r) if r.len() == 64 => {
                Some((r[..32].try_into().unwrap(), r[32..].try_into().unwrap()))
            }
            Some(_) => return Err(malformed("renewal")),
        };
        let bundle = match bundle {
            None => None,
            Some(b) => Some(SignedBundle::decode(&b).map_err(|_| malformed("bundle"))?),
        };
        Ok(Device {
            name,
            platform,
            user,
            addresses: decode_prefixes(&addresses).ok_or_else(|| malformed("addresses"))?,
            groups: decode_texts(&groups).ok_or_else(|| malformed("groups"))?,
            hostnames: match hostnames {
                None => Vec::new(),
                Some(list) => decode_texts(&list).ok_or_else(|| malformed("hostnames"))?,
            },
            segments: match segments {
                None => Vec::new(),
                Some(list) => decode_texts(&list).ok_or_else(|| malformed("segments"))?,
            },
            key: certificate.tbs().public_key.clone(),
            certificate,
            keys: decode_keys(&keys).ok_or_else(|| malformed("keys"))?,
            renewal,
            renewed_at: renewed_at.map(|t| t.max(0) as u64),
            bundle,
            generation,
            dirty,
            notices: decode_notices(&notices).ok_or_else(|| malformed("notices"))?,
            next_notice,
            removed,
            reauth,
            managed,
            replica,
            endpoint,
            relay,
            renew_requested,
            machine,
            rules: match rules {
                None => Vec::new(),
                Some(list) => decode_rules(&list).ok_or_else(|| malformed("rules"))?,
            },
            confirmed,
        })
    })())
}

/// A transaction (see `Store::begin`).
pub struct Tx<'c>(rusqlite::Transaction<'c>, Option<&'c Sealer>);

impl Tx<'_> {
    /// The data key (see `Store::set_sealer`).
    pub fn sealer(&self) -> Result<&Sealer> {
        self.1
            .ok_or_else(|| StoreError::new("the database's data key isn't open"))
    }

    fn refresh_purpose(id: &str) -> Vec<u8> {
        [b"oidc refresh token\0".as_slice(), id.as_bytes()].concat()
    }
}

impl Transaction for Tx<'_> {
    fn commit(self) -> Result<()> {
        Ok(self.0.commit()?)
    }

    fn meta(&self, name: &str) -> Result<Option<Vec<u8>>> {
        get_meta(&self.0, name)
    }

    fn set_meta(&self, name: &str, value: &[u8]) -> Result<()> {
        set_meta(&self.0, name, value)
    }

    // devices

    fn device(&self, id: &DeviceId) -> Result<Option<Device>> {
        self.0
            .query_row(
                &format!("SELECT {DEVICE_COLUMNS} FROM devices WHERE id = ?1"),
                [id.as_slice()],
                |row| device_row(row, 0),
            )
            .optional()?
            .transpose()
    }

    /// Insert or replace a device.
    fn put_device(&self, id: &DeviceId, d: &Device) -> Result<()> {
        let renewal = d.renewal.map(|(old, new)| [old, new].concat());
        self.0.execute(
            &format!(
                "INSERT OR REPLACE INTO devices (id, {DEVICE_COLUMNS})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                         ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27)"
            ),
            params![
                id.as_slice(),
                d.name,
                d.platform,
                d.user,
                encode_prefixes(&d.addresses),
                encode_texts(&d.groups),
                d.certificate.as_bytes(),
                encode_keys(&d.keys),
                renewal,
                d.renewed_at.map(int),
                d.bundle.as_ref().map(SignedBundle::as_bytes),
                int(d.generation),
                d.dirty,
                encode_notices(&d.notices),
                int(d.next_notice),
                d.removed,
                d.reauth,
                d.managed,
                d.replica,
                d.endpoint,
                d.relay,
                d.renew_requested,
                encode_texts(&d.hostnames),
                d.machine,
                encode_rules(&d.rules),
                int(d.confirmed),
                encode_texts(&d.segments),
            ],
        )?;
        Ok(())
    }

    /// Every device, in the order of their IDs.
    fn devices(&self) -> Result<Vec<(DeviceId, Device)>> {
        let mut statement = self.0.prepare(&format!(
            "SELECT id, {DEVICE_COLUMNS} FROM devices ORDER BY id"
        ))?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, device_row(row, 1)?))
        })?;
        let mut devices = Vec::new();
        for row in rows {
            let (id, device) = row?;
            devices.push((device_id(id)?, device?));
        }
        Ok(devices)
    }

    /// The devices of `user` that aren't removed.
    fn user_devices(&self, user: &str) -> Result<Vec<(DeviceId, Device)>> {
        let mut statement = self.0.prepare(&format!(
            "SELECT id, {DEVICE_COLUMNS} FROM devices
             WHERE owner = ?1 AND NOT removed ORDER BY id"
        ))?;
        let rows = statement.query_map([user], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, device_row(row, 1)?))
        })?;
        let mut devices = Vec::new();
        for row in rows {
            let (id, device) = row?;
            devices.push((device_id(id)?, device?));
        }
        Ok(devices)
    }

    /// The managed devices that aren't removed (every replica's node).
    fn managed(&self) -> Result<Vec<(DeviceId, Device)>> {
        let mut statement = self.0.prepare(&format!(
            "SELECT id, {DEVICE_COLUMNS} FROM devices WHERE managed AND NOT removed ORDER BY id"
        ))?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, device_row(row, 1)?))
        })?;
        let mut devices = Vec::new();
        for row in rows {
            let (id, device) = row?;
            devices.push((device_id(id)?, device?));
        }
        Ok(devices)
    }

    /// What allocating addresses needs of every device.
    fn holders(&self) -> Result<Vec<Holder>> {
        let mut statement = self
            .0
            .prepare("SELECT address_list, removed, key_history FROM devices")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, bool>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut holders = Vec::new();
        for row in rows {
            let (addresses, removed, keys) = row?;
            holders.push(Holder {
                addresses: decode_prefixes(&addresses).ok_or_else(|| malformed("addresses"))?,
                removed,
                keys: decode_keys(&keys).ok_or_else(|| malformed("keys"))?,
            });
        }
        Ok(holders)
    }

    /// The keys of removed devices, and until when they were valid.
    fn removed_keys(&self) -> Result<Vec<(Fingerprint, u64)>> {
        let mut statement = self
            .0
            .prepare("SELECT key_history FROM devices WHERE removed ORDER BY id")?;
        let rows = statement.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
        let mut keys = Vec::new();
        for row in rows {
            keys.extend(decode_keys(&row?).ok_or_else(|| malformed("keys"))?);
        }
        Ok(keys)
    }

    /// Block `fingerprint` (a key of `device`, whose certificate is valid
    /// until `not_after`) from `effective` on; an earlier time stays.
    fn revoke_key(
        &self,
        fingerprint: &Fingerprint,
        device: &DeviceId,
        effective: u64,
        not_after: u64,
    ) -> Result<()> {
        self.0.execute(
            "INSERT OR IGNORE INTO revoked_keys (fingerprint, device, effective, not_after)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                fingerprint.as_slice(),
                device.as_slice(),
                int(effective),
                int(not_after)
            ],
        )?;
        Ok(())
    }

    /// The revoked keys in effect at `now` whose certificates haven't
    /// expired: key, device, until when. Expired ones are forgotten.
    fn revoked_keys(&self, now: u64) -> Result<Vec<(Fingerprint, DeviceId, u64)>> {
        self.0
            .execute("DELETE FROM revoked_keys WHERE not_after < ?1", [int(now)])?;
        let mut statement = self.0.prepare(
            "SELECT fingerprint, device, not_after FROM revoked_keys
             WHERE effective <= ?1 ORDER BY fingerprint",
        )?;
        let rows = statement.query_map([int(now)], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                uint(row, 2)?,
            ))
        })?;
        let mut keys = Vec::new();
        for row in rows {
            let (fingerprint, device, not_after) = row?;
            let fingerprint = fingerprint
                .try_into()
                .map_err(|_| malformed("revoked key"))?;
            keys.push((fingerprint, device_id(device)?, not_after));
        }
        Ok(keys)
    }

    /// Whether a revocation takes effect after `after`, up to `until`.
    fn revocations_between(&self, after: u64, until: u64) -> Result<bool> {
        Ok(self.0.query_row(
            "SELECT count(*) FROM revoked_keys WHERE effective > ?1 AND effective <= ?2",
            params![int(after), int(until)],
            |row| row.get::<_, i64>(0),
        )? > 0)
    }

    /// How many devices `user` has that aren't removed.
    fn count_user_devices(&self, user: &str) -> Result<usize> {
        Ok(self.0.query_row(
            "SELECT count(*) FROM devices WHERE owner = ?1 AND NOT removed",
            [user],
            |row| row.get::<_, i64>(0),
        )? as usize)
    }

    // keys

    fn key_use(&self, fingerprint: &Fingerprint) -> Result<Option<KeyUse>> {
        let row = self
            .0
            .query_row(
                "SELECT device, is_current FROM device_keys WHERE fingerprint = ?1",
                [fingerprint.as_slice()],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, bool>(1)?)),
            )
            .optional()?;
        Ok(match row {
            None => None,
            Some((id, true)) => Some(KeyUse::Current(device_id(id)?)),
            Some((id, false)) => Some(KeyUse::Replaced(device_id(id)?)),
        })
    }

    fn set_key_use(&self, fingerprint: &Fingerprint, key_use: KeyUse) -> Result<()> {
        let (id, current) = match key_use {
            KeyUse::Current(id) => (id, true),
            KeyUse::Replaced(id) => (id, false),
        };
        self.0.execute(
            "INSERT OR REPLACE INTO device_keys (fingerprint, device, is_current)
             VALUES (?1, ?2, ?3)",
            params![fingerprint.as_slice(), id.as_slice(), current],
        )?;
        Ok(())
    }

    // enrollment codes

    fn code(&self, code: &str) -> Result<Option<Grant>> {
        self.0
            .query_row(
                "SELECT name, group_list, address_list, expires, owner, machine
                 FROM codes WHERE code = ?1",
                [code],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Option<Vec<u8>>>(2)?,
                        uint(row, 3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, bool>(5)?,
                    ))
                },
            )
            .optional()?
            .map(|(name, groups, addresses, expires, user, machine)| {
                Ok(Grant {
                    name,
                    groups: decode_texts(&groups).ok_or_else(|| malformed("groups"))?,
                    user,
                    addresses: match addresses {
                        None => None,
                        Some(a) => Some(decode_prefixes(&a).ok_or_else(|| malformed("addresses"))?),
                    },
                    machine,
                    expires,
                })
            })
            .transpose()
    }

    fn put_code(&self, code: &str, grant: &Grant) -> Result<()> {
        self.0.execute(
            "INSERT OR REPLACE INTO codes
                 (code, name, group_list, address_list, expires, owner, machine)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                code,
                grant.name,
                encode_texts(&grant.groups),
                grant.addresses.as_deref().map(encode_prefixes),
                int(grant.expires),
                grant.user,
                grant.machine,
            ],
        )?;
        Ok(())
    }

    fn delete_code(&self, code: &str) -> Result<()> {
        self.0
            .execute("DELETE FROM codes WHERE code = ?1", [code])?;
        Ok(())
    }

    /// The addresses unexpired enrollment codes fix.
    fn code_addresses(&self, now: u64) -> Result<Vec<Prefix>> {
        let mut statement = self.0.prepare(
            "SELECT address_list FROM codes WHERE address_list IS NOT NULL AND expires >= ?1",
        )?;
        let rows = statement.query_map([int(now)], |row| row.get::<_, Vec<u8>>(0))?;
        let mut addresses = Vec::new();
        for row in rows {
            addresses.extend(decode_prefixes(&row?).ok_or_else(|| malformed("addresses"))?);
        }
        Ok(addresses)
    }

    // pending enrollments

    fn pending(&self, id: &[u8]) -> Result<Option<Pending>> {
        self.0
            .query_row(
                "SELECT device, name, platform, key_algorithm, public_key, started, ip,
                        sign_in_user, sign_in_display, sign_in_groups, sign_in_code,
                        sign_in_expires, tries
                 FROM pending WHERE id = ?1",
                [id],
                |row| {
                    Ok((
                        row.get::<_, Option<Vec<u8>>>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, u16>(3)?,
                        row.get::<_, Vec<u8>>(4)?,
                        uint(row, 5)?,
                        row.get::<_, Option<String>>(6)?,
                        (
                            row.get::<_, Option<String>>(7)?,
                            row.get::<_, Option<String>>(8)?,
                            row.get::<_, Option<Vec<u8>>>(9)?,
                            row.get::<_, Option<String>>(10)?,
                            row.get::<_, Option<i64>>(11)?,
                        ),
                        row.get::<_, u32>(12)?,
                    ))
                },
            )
            .optional()?
            .map(
                |(device, name, platform, algorithm, key, started, ip, sign_in, tries)| {
                    let kind = match (device, name, platform) {
                        (Some(id), None, None) => Kind::Reauth(device_id(id)?),
                        (None, Some(name), Some(platform)) => Kind::New { name, platform },
                        _ => return Err(malformed("pending enrollment")),
                    };
                    let sign_in = match sign_in {
                        (None, None, None, None, None) => None,
                        (Some(id), Some(display), Some(groups), Some(code), Some(expires)) => {
                            Some(SignIn {
                                user: User {
                                    id,
                                    display,
                                    groups: decode_texts(&groups)
                                        .ok_or_else(|| malformed("groups"))?,
                                },
                                code,
                                expires: expires.max(0) as u64,
                            })
                        }
                        _ => return Err(malformed("sign-in")),
                    };
                    Ok(Pending {
                        kind,
                        key: PublicKey::new(algorithm, key).map_err(|_| malformed("key"))?,
                        started,
                        ip: match ip {
                            None => None,
                            Some(ip) => Some(ip.parse().map_err(|_| malformed("address"))?),
                        },
                        sign_in,
                        tries,
                    })
                },
            )
            .transpose()
    }

    fn put_pending(&self, id: &[u8], p: &Pending) -> Result<()> {
        let (device, name, platform) = match &p.kind {
            Kind::New { name, platform } => (None, Some(name.as_str()), Some(platform.as_str())),
            Kind::Reauth(id) => (Some(id.as_slice()), None, None),
        };
        let sign_in = p.sign_in.as_ref();
        self.0.execute(
            "INSERT OR REPLACE INTO pending (id, device, name, platform, key_algorithm,
                public_key, key_fingerprint, started, ip, sign_in_user, sign_in_display,
                sign_in_groups, sign_in_code, sign_in_expires, tries)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                id,
                device,
                name,
                platform,
                p.key.algorithm(),
                p.key.key(),
                p.key.fingerprint().as_slice(),
                int(p.started),
                p.ip.map(|ip| ip.to_string()),
                sign_in.map(|s| s.user.id.as_str()),
                sign_in.map(|s| s.user.display.as_str()),
                sign_in.map(|s| encode_texts(&s.user.groups)),
                sign_in.map(|s| s.code.as_str()),
                sign_in.map(|s| int(s.expires)),
                p.tries,
            ],
        )?;
        Ok(())
    }

    fn delete_pending(&self, id: &[u8]) -> Result<()> {
        self.0.execute("DELETE FROM pending WHERE id = ?1", [id])?;
        Ok(())
    }

    /// Drop the pending enrollments of `key`.
    fn delete_pending_of(&self, key: &PublicKey) -> Result<()> {
        self.0.execute(
            "DELETE FROM pending WHERE key_fingerprint = ?1",
            [key.fingerprint().as_slice()],
        )?;
        Ok(())
    }

    /// Whether `key` has a pending enrollment.
    fn has_pending(&self, key: &PublicKey) -> Result<bool> {
        Ok(self.0.query_row(
            "SELECT count(*) FROM pending WHERE key_fingerprint = ?1",
            [key.fingerprint().as_slice()],
            |row| row.get::<_, i64>(0),
        )? > 0)
    }

    /// Pending enrollments of new devices: all, and from `ip`'s client.
    fn count_new_pending(&self, ip: Option<IpAddr>) -> Result<(usize, usize)> {
        let all: i64 = self.0.query_row(
            "SELECT count(*) FROM pending WHERE device IS NULL",
            [],
            |row| row.get(0),
        )?;
        let from = match ip {
            None => 0,
            Some(ip) => self.count_client(
                "SELECT ip FROM pending WHERE device IS NULL AND ip IS NOT NULL",
                ip,
            )?,
        };
        Ok((all as usize, from))
    }

    /// Pending enrollments of new devices nobody signed in for yet: ID,
    /// where from, when started.
    fn unsigned_pending(&self) -> Result<Vec<Unsigned>> {
        let mut statement = self.0.prepare(
            "SELECT id, ip, started FROM pending WHERE device IS NULL AND sign_in_user IS NULL",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Option<String>>(1)?,
                uint(row, 2)?,
            ))
        })?;
        let mut pending = Vec::new();
        for row in rows {
            let (id, ip, started) = row?;
            pending.push((id, ip.and_then(|ip| ip.parse().ok()), started));
        }
        Ok(pending)
    }

    /// Forget pending enrollments started before `started`, and nonces
    /// seen before `seen`.
    fn clean(&self, started: u64, seen: u64) -> Result<()> {
        self.0
            .execute("DELETE FROM pending WHERE started < ?1", [int(started)])?;
        self.0
            .execute("DELETE FROM nonces WHERE seen < ?1", [int(seen)])?;
        Ok(())
    }

    // nonces

    /// The nonces seen with `fingerprint`'s key.
    fn nonces(&self, fingerprint: &Fingerprint) -> Result<Vec<Vec<u8>>> {
        let mut statement = self
            .0
            .prepare("SELECT nonce FROM nonces WHERE fingerprint = ?1")?;
        let rows = statement.query_map([fingerprint.as_slice()], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn add_nonce(&self, fingerprint: &Fingerprint, nonce: &[u8], now: u64) -> Result<()> {
        self.0.execute(
            "INSERT OR IGNORE INTO nonces (fingerprint, nonce, seen) VALUES (?1, ?2, ?3)",
            params![fingerprint.as_slice(), nonce, int(now)],
        )?;
        Ok(())
    }

    // the audit log

    fn audit(&self, at: u64, text: &str) -> Result<()> {
        self.0.execute(
            "INSERT INTO audit (at, text) VALUES (?1, ?2)",
            params![int(at), text],
        )?;
        Ok(())
    }

    /// The audit log's last `limit` entries, oldest first.
    fn audit_log(&self, limit: usize) -> Result<Vec<(u64, String)>> {
        let mut statement = self
            .0
            .prepare("SELECT at, text FROM audit ORDER BY seq DESC LIMIT ?1")?;
        let rows = statement.query_map([int(limit as u64)], |row| {
            Ok((uint(row, 0)?, row.get::<_, String>(1)?))
        })?;
        let mut entries: Vec<_> = rows.collect::<rusqlite::Result<_>>()?;
        entries.reverse();
        Ok(entries)
    }
}

impl Tx<'_> {
    // users

    pub fn user(&self, id: &str) -> Result<Option<UserRecord>> {
        self.0
            .query_row(
                "SELECT group_list, refresh_token, checked, reauth, claim, claimed_until
                 FROM users WHERE id = ?1",
                [id],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Option<Vec<u8>>>(1)?,
                        uint(row, 2)?,
                        row.get::<_, bool>(3)?,
                        row.get::<_, Option<i64>>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                    ))
                },
            )
            .optional()?
            .map(|(groups, refresh, checked, reauth, claim, until)| {
                Ok(UserRecord {
                    groups: decode_texts(&groups).ok_or_else(|| malformed("groups"))?,
                    refresh: match refresh {
                        None => None,
                        Some(sealed) => {
                            let plain = self
                                .sealer()?
                                .open(&Tx::refresh_purpose(id), &sealed)
                                .ok_or_else(|| malformed("refresh token"))?;
                            Some(Zeroizing::new(
                                String::from_utf8(plain.to_vec())
                                    .map_err(|_| malformed("refresh token"))?,
                            ))
                        }
                    },
                    checked,
                    reauth,
                    claim: match (claim, until) {
                        (Some(claim), Some(until)) => Some((claim as u64, until.max(0) as u64)),
                        _ => None,
                    },
                })
            })
            .transpose()
    }

    pub fn put_user(&self, id: &str, user: &UserRecord) -> Result<()> {
        let refresh = match &user.refresh {
            None => None,
            Some(token) => Some(
                self.sealer()?
                    .seal(&Tx::refresh_purpose(id), token.as_bytes()),
            ),
        };
        self.0.execute(
            "INSERT OR REPLACE INTO users (id, group_list, refresh_token, checked, reauth, claim,
                claimed_until)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id,
                encode_texts(&user.groups),
                refresh,
                int(user.checked),
                user.reauth,
                // all 64 bits, as a signed number
                user.claim.map(|(claim, _)| claim as i64),
                user.claim.map(|(_, until)| int(until)),
            ],
        )?;
        Ok(())
    }

    /// The users with devices due for a check at `now` (last checked at
    /// `checked_before` or earlier), with a refresh token, not claimed by
    /// a check in progress.
    pub fn due_users(&self, now: u64, checked_before: u64) -> Result<Vec<String>> {
        let mut statement = self.0.prepare(
            "SELECT id FROM users
             WHERE NOT reauth AND refresh_token IS NOT NULL AND checked <= ?2
               AND (claimed_until IS NULL OR claimed_until < ?1)
               AND id IN (SELECT owner FROM devices WHERE owner IS NOT NULL AND NOT removed)
             ORDER BY id",
        )?;
        let rows = statement.query_map([int(now), int(checked_before)], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Forget users without devices last checked at `before` or earlier.
    pub fn forget_users(&self, before: u64) -> Result<()> {
        self.0.execute(
            "DELETE FROM users WHERE checked <= ?1
               AND id NOT IN (SELECT owner FROM devices WHERE owner IS NOT NULL AND NOT removed)",
            [int(before)],
        )?;
        Ok(())
    }

    // sign-ins at the OIDC provider in progress

    /// Drop those started before `before`; then how many there are, how
    /// many for `enrollment`, and how many for enrollments from `ip`'s
    /// client (0 if None).
    pub fn count_sign_ins(
        &self,
        before: u64,
        enrollment: &[u8],
        ip: Option<IpAddr>,
    ) -> Result<(usize, usize, usize)> {
        self.0.execute(
            "DELETE FROM oidc_sign_ins WHERE started < ?1",
            [int(before)],
        )?;
        let all: i64 = self
            .0
            .query_row("SELECT count(*) FROM oidc_sign_ins", [], |row| row.get(0))?;
        let for_it: i64 = self.0.query_row(
            "SELECT count(*) FROM oidc_sign_ins WHERE enrollment = ?1",
            [enrollment],
            |row| row.get(0),
        )?;
        let from = match ip {
            None => 0,
            Some(ip) => self.count_client(
                "SELECT pending.ip FROM oidc_sign_ins
                 JOIN pending ON pending.id = oidc_sign_ins.enrollment
                 WHERE pending.ip IS NOT NULL",
                ip,
            )?,
        };
        Ok((all as usize, for_it as usize, from))
    }

    /// How many of the addresses `query` gives are `ip`'s client's.
    fn count_client(&self, query: &str, ip: IpAddr) -> Result<usize> {
        let client = client_network(ip);
        let mut statement = self.0.prepare(query)?;
        let mut rows = statement.query([])?;
        let mut count = 0;
        while let Some(row) = rows.next()? {
            let ip = row.get::<_, String>(0)?.parse::<IpAddr>().ok();
            count += usize::from(ip.map(client_network) == Some(client));
        }
        Ok(count)
    }

    pub fn put_sign_in(
        &self,
        state: &str,
        enrollment: &[u8],
        verifier: &str,
        now: u64,
    ) -> Result<()> {
        self.0.execute(
            "INSERT OR REPLACE INTO oidc_sign_ins (state, enrollment, verifier, started)
             VALUES (?1, ?2, ?3, ?4)",
            params![state, enrollment, verifier, int(now)],
        )?;
        Ok(())
    }

    /// Take the sign-in with `state` (once), unless it started before
    /// `before`: its enrollment and PKCE verifier.
    pub fn take_sign_in(
        &self,
        state: &str,
        before: u64,
    ) -> Result<Option<(Vec<u8>, Zeroizing<String>)>> {
        let found = self
            .0
            .query_row(
                "SELECT enrollment, verifier, started FROM oidc_sign_ins WHERE state = ?1",
                [state],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        Zeroizing::new(row.get::<_, String>(1)?),
                        uint(row, 2)?,
                    ))
                },
            )
            .optional()?;
        self.0
            .execute("DELETE FROM oidc_sign_ins WHERE state = ?1", [state])?;
        Ok(found
            .filter(|(.., started)| *started >= before)
            .map(|(enrollment, verifier, _)| (enrollment, verifier)))
    }
}

/// A session of the web interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminSession {
    /// Who signed in (as `weft-server login --name` said).
    pub name: String,
    /// The token its forms carry.
    pub csrf: Vec<u8>,
    pub created: u64,
    /// When it was last used.
    pub seen: u64,
}

/// An admin's passkey, for the web interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminPasskey {
    /// The credential's ID.
    pub id: Vec<u8>,
    /// Whose (as `weft-server login --name` said).
    pub name: String,
    /// What the admin called it, e.g. "YubiKey".
    pub label: String,
    /// webauthn-rs's `Passkey`, as JSON.
    pub passkey: String,
    pub created: u64,
    pub used: Option<u64>,
}

impl Tx<'_> {
    // the web interface's sign-in

    pub fn put_admin_link(&self, hash: &[u8], name: &str, expires: u64) -> Result<()> {
        self.0.execute(
            "INSERT INTO admin_links (hash, name, expires) VALUES (?1, ?2, ?3)",
            params![hash, name, int(expires)],
        )?;
        Ok(())
    }

    /// The name of the link with `hash`, gone afterwards; None if there's
    /// none, or it expired before `now`.
    pub fn take_admin_link(&self, hash: &[u8], now: u64) -> Result<Option<String>> {
        let link = self
            .0
            .query_row(
                "SELECT name, expires FROM admin_links WHERE hash = ?1",
                [hash],
                |row| Ok((row.get::<_, String>(0)?, uint(row, 1)?)),
            )
            .optional()?;
        self.0
            .execute("DELETE FROM admin_links WHERE hash = ?1", [hash])?;
        Ok(link.and_then(|(name, expires)| (expires >= now).then_some(name)))
    }

    /// Remove the links of `name` that nobody used yet.
    pub fn delete_admin_links(&self, name: &str) -> Result<()> {
        self.0
            .execute("DELETE FROM admin_links WHERE name = ?1", [name])?;
        Ok(())
    }

    pub fn put_admin_session(&self, hash: &[u8], session: &AdminSession) -> Result<()> {
        self.0.execute(
            "INSERT OR REPLACE INTO admin_sessions (hash, name, csrf, created, seen)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                hash,
                session.name,
                session.csrf,
                int(session.created),
                int(session.seen)
            ],
        )?;
        Ok(())
    }

    pub fn admin_session(&self, hash: &[u8]) -> Result<Option<AdminSession>> {
        Ok(self
            .0
            .query_row(
                "SELECT name, csrf, created, seen FROM admin_sessions WHERE hash = ?1",
                [hash],
                |row| {
                    Ok(AdminSession {
                        name: row.get(0)?,
                        csrf: row.get(1)?,
                        created: uint(row, 2)?,
                        seen: uint(row, 3)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn delete_admin_session(&self, hash: &[u8]) -> Result<()> {
        self.0
            .execute("DELETE FROM admin_sessions WHERE hash = ?1", [hash])?;
        Ok(())
    }

    /// Remove the sessions of `name` (None: everyone's), but the one with
    /// the hash `except`: how many there were.
    pub fn delete_admin_sessions(
        &self,
        name: Option<&str>,
        except: Option<&[u8]>,
    ) -> Result<usize> {
        Ok(self.0.execute(
            "DELETE FROM admin_sessions
             WHERE (?1 IS NULL OR name = ?1) AND (?2 IS NULL OR hash != ?2)",
            params![name, except],
        )?)
    }

    /// Remove the links that nobody used yet, whoever they're for.
    pub fn delete_all_admin_links(&self) -> Result<()> {
        self.0.execute("DELETE FROM admin_links", [])?;
        Ok(())
    }

    // passkeys

    pub fn put_admin_passkey(&self, passkey: &AdminPasskey) -> Result<()> {
        self.0.execute(
            "INSERT OR REPLACE INTO admin_passkeys (id, name, label, passkey, created, used)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                passkey.id,
                passkey.name,
                passkey.label,
                passkey.passkey,
                int(passkey.created),
                passkey.used.map(int)
            ],
        )?;
        Ok(())
    }

    /// Every admin's passkeys, oldest first.
    pub fn admin_passkeys(&self) -> Result<Vec<AdminPasskey>> {
        let mut statement = self.0.prepare(
            "SELECT id, name, label, passkey, created, used FROM admin_passkeys ORDER BY created",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(AdminPasskey {
                id: row.get(0)?,
                name: row.get(1)?,
                label: row.get(2)?,
                passkey: row.get(3)?,
                created: uint(row, 4)?,
                used: row.get::<_, Option<i64>>(5)?.map(|t| t.max(0) as u64),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Whether there was one.
    pub fn delete_admin_passkey(&self, id: &[u8]) -> Result<bool> {
        Ok(self
            .0
            .execute("DELETE FROM admin_passkeys WHERE id = ?1", [id])?
            > 0)
    }

    /// Forget the ceremonies started before `before`.
    pub fn clean_passkey_ceremonies(&self, before: u64) -> Result<()> {
        self.0.execute(
            "DELETE FROM passkey_ceremonies WHERE started < ?1",
            [int(before)],
        )?;
        Ok(())
    }

    pub fn put_passkey_ceremony(
        &self,
        id: &[u8],
        name: Option<&str>,
        state: &str,
        now: u64,
    ) -> Result<()> {
        self.0.execute(
            "INSERT INTO passkey_ceremonies (id, name, state, started) VALUES (?1, ?2, ?3, ?4)",
            params![id, name, state, int(now)],
        )?;
        Ok(())
    }

    /// Ceremonies started at or after `after`: registrations (an admin's)
    /// or sign-ins.
    pub fn count_passkey_ceremonies(&self, after: u64, registrations: bool) -> Result<u64> {
        Ok(self.0.query_row(
            "SELECT count(*) FROM passkey_ceremonies WHERE started >= ?1 AND (name IS NULL) = ?2",
            params![int(after), !registrations],
            |row| uint(row, 0),
        )?)
    }

    /// The sign-ins whose IDs end with `client` (after 16 other bytes, see
    /// `passkeys`).
    pub fn count_passkey_sign_ins(&self, client: &[u8]) -> Result<u64> {
        Ok(self.0.query_row(
            "SELECT count(*) FROM passkey_ceremonies WHERE name IS NULL AND substr(id, 17) = ?1",
            [client],
            |row| uint(row, 0),
        )?)
    }

    /// Forget the sign-in that started first.
    pub fn drop_oldest_passkey_sign_in(&self) -> Result<()> {
        self.0.execute(
            "DELETE FROM passkey_ceremonies WHERE rowid =
                (SELECT rowid FROM passkey_ceremonies WHERE name IS NULL
                 ORDER BY started, rowid LIMIT 1)",
            [],
        )?;
        Ok(())
    }

    /// The ceremony `id` (its admin, for a registration, and its state),
    /// gone afterwards; None if there's none, or it started before
    /// `after`.
    pub fn take_passkey_ceremony(
        &self,
        id: &[u8],
        after: u64,
    ) -> Result<Option<(Option<String>, String)>> {
        let ceremony = self
            .0
            .query_row(
                "SELECT name, state, started FROM passkey_ceremonies WHERE id = ?1",
                [id],
                |row| {
                    Ok((
                        row.get::<_, Option<String>>(0)?,
                        row.get::<_, String>(1)?,
                        uint(row, 2)?,
                    ))
                },
            )
            .optional()?;
        self.0
            .execute("DELETE FROM passkey_ceremonies WHERE id = ?1", [id])?;
        Ok(ceremony.and_then(|(name, state, started)| (started >= after).then_some((name, state))))
    }

    /// Forget links that expired before `now`, and sessions created before
    /// `created_before` or last used before `seen_before`.
    pub fn clean_admin(&self, now: u64, created_before: u64, seen_before: u64) -> Result<()> {
        self.0
            .execute("DELETE FROM admin_links WHERE expires < ?1", [int(now)])?;
        self.0.execute(
            "DELETE FROM admin_sessions WHERE created < ?1 OR seen < ?2",
            params![int(created_before), int(seen_before)],
        )?;
        // ceremonies take minutes at most
        self.0.execute(
            "DELETE FROM passkey_ceremonies WHERE started < ?1",
            [int(now.saturating_sub(3600))],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conforms() {
        crate::weft_enroll::storage::conformance(Store::memory);
    }

    /// Everything is in the database: another server on it (a restart,
    /// or another replica) carries on.
    #[test]
    fn another_server_on_the_same_database() {
        let dir = std::env::temp_dir().join(format!("weft-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("server.db");
        crate::weft_enroll::server::testing::another_server_on_the_same_storage(|| {
            Store::open(&path).unwrap()
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A database from before enrollment codes were hashed: its codes
    /// are, once, and still enroll.
    #[test]
    fn hashes_the_codes_of_older_databases() {
        let dir = std::env::temp_dir().join(format!("weft-store-codes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("server.db");
        let grant = Grant {
            name: "phone".into(),
            groups: vec!["staff".into()],
            user: None,
            addresses: None,
            machine: false,
            expires: 1000,
        };
        let code = "0123456789abcdef01234567";
        let mut store = Store::open(&path).unwrap();
        let tx = store.begin().unwrap();
        tx.put_code(code, &grant).unwrap();
        let before = (HASHED_CODES as u64 - 1).to_be_bytes();
        set_meta(&tx.0, "schema_version", &before).unwrap();
        tx.commit().unwrap();
        drop(store);

        for _ in 0..2 {
            let mut store = Store::open(&path).unwrap();
            let tx = store.begin().unwrap();
            assert!(tx.code(code).unwrap().is_none());
            let hashed = tx.code(&code_key(code)).unwrap().unwrap();
            assert_eq!(hashed.name, "phone");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_new_database_is_ours_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("weft-store-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir.join("server.db")).unwrap();
        for file in std::fs::read_dir(&dir).unwrap() {
            let file = file.unwrap();
            let mode = file.metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "{:?}", file.file_name());
        }
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sign_ins_count_by_client() {
        use crate::weft_enroll::{sign::SigningKey, storage::Kind};
        let pending = |ip| Pending {
            kind: Kind::New {
                name: "n".into(),
                platform: "linux".into(),
            },
            key: SigningKey::generate().public_key().clone(),
            started: 100,
            ip,
            sign_in: None,
            tries: 0,
        };
        let mut store = Store::memory();
        let tx = store.begin().unwrap();
        let ip = |text: &str| Some(text.parse::<IpAddr>().unwrap());
        for (id, from) in [
            (b"a", ip("2001:db8::1")),
            (b"b", ip("2001:db8::2")),
            (b"c", ip("192.0.2.1")),
            (b"d", None),
        ] {
            tx.put_pending(id, &pending(from)).unwrap();
            tx.put_sign_in(&format!("{id:?}"), id, "v", 100).unwrap();
        }
        let count = |ip| tx.count_sign_ins(50, b"a", ip).unwrap();
        assert_eq!(count(ip("2001:db8::ffff")), (4, 1, 2));
        assert_eq!(count(ip("::ffff:192.0.2.1")), (4, 1, 1));
        assert_eq!(count(None), (4, 1, 0));
    }

    #[test]
    fn sign_ins_and_registrations_count_apart() {
        let mut store = Store::memory();
        let tx = store.begin().unwrap();
        tx.put_passkey_ceremony(b"a", None, "{}", 100).unwrap();
        tx.put_passkey_ceremony(b"b", None, "{}", 200).unwrap();
        tx.put_passkey_ceremony(b"c", Some("admin"), "{}", 200)
            .unwrap();
        assert_eq!(tx.count_passkey_ceremonies(0, false).unwrap(), 2);
        assert_eq!(tx.count_passkey_ceremonies(150, false).unwrap(), 1);
        assert_eq!(tx.count_passkey_ceremonies(0, true).unwrap(), 1);
    }

    #[test]
    fn refresh_tokens_are_sealed() {
        let mut store = Store::memory();
        let tx = store.begin().unwrap();
        let record = |refresh: &str| UserRecord {
            groups: vec!["staff".into()],
            refresh: Some(Zeroizing::new(refresh.into())),
            checked: 1,
            reauth: false,
            claim: None,
        };
        tx.put_user("alice", &record("token-a")).unwrap();
        tx.put_user("bob", &record("token-b")).unwrap();
        let raw = |id: &str| -> Vec<u8> {
            tx.0.query_row(
                "SELECT refresh_token FROM users WHERE id = ?1",
                [id],
                |row| row.get(0),
            )
            .unwrap()
        };
        let alice = raw("alice");
        assert!(!alice.windows(7).any(|w| w == b"token-a"));
        assert_eq!(
            tx.user("alice")
                .unwrap()
                .unwrap()
                .refresh
                .as_deref()
                .map(String::as_str),
            Some("token-a")
        );
        // bound to its user: alice's token isn't bob's
        tx.0.execute(
            "UPDATE users SET refresh_token = ?1 WHERE id = 'bob'",
            [&alice],
        )
        .unwrap();
        assert!(tx.user("bob").is_err());
    }
}
