//! The state of servers from before the database (v0.2.x): `server.state`
//! (devices and enrollment codes), `users.state` (users signed in with
//! OIDC) and `audit.log` in the old state directory, for `weft-server
//! import` to take into a new database once. Nothing else reads them.

use std::{io, path::Path};

use zeroize::Zeroizing;

use crate::enroll::store::Transaction as _;
use crate::{
    controlplane::{cert::Certificate, sign::Fingerprint},
    enroll::{
        message::{Notice, SignedBundle},
        server::{DeviceId, Grant, code_key},
        store::{Device, KeyUse, Tx, UserRecord},
        users::Users,
    },
    util::{cbor::Value, prefix::Prefix},
};

pub const STATE_FILE: &str = "server.state";
pub const USERS_FILE: &str = "users.state";
pub const AUDIT_FILE: &str = "audit.log";

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Read a file of `dir`, if it's there.
fn read(dir: &Path, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    match std::fs::read(dir.join(name)) {
        Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!("{}: {e}", dir.join(name).display()),
        )),
    }
}

/// What `import` took.
#[derive(Debug, Default, PartialEq)]
pub struct Imported {
    pub devices: usize,
    pub codes: usize,
    pub users: usize,
    pub audit: usize,
}

/// Take the old state of `dir` into the database. `issuer` is the
/// configured OIDC issuer, if any.
pub fn import(tx: &Tx, dir: &Path, issuer: Option<&str>) -> io::Result<Imported> {
    let mut imported = Imported::default();
    if let Some(bytes) = read(dir, AUDIT_FILE)? {
        imported.audit = import_audit(tx, &bytes)?;
    }
    if let Some(bytes) = read(dir, STATE_FILE)? {
        (imported.devices, imported.codes) = import_server(tx, &bytes)?;
    }
    if let Some(bytes) = read(dir, USERS_FILE)? {
        imported.users = import_users(tx, &bytes, issuer)?;
    }
    Ok(imported)
}

/// `server.state`: the devices and codes it had.
fn import_server(tx: &Tx, bytes: &[u8]) -> io::Result<(usize, usize)> {
    let malformed = || invalid(format!("{STATE_FILE} is malformed"));
    let value = Value::decode(bytes).ok_or_else(malformed)?;
    let f = value.fields().ok_or_else(malformed)?;
    if f.get("version").and_then(Value::as_uint::<u64>) != Some(1) {
        return Err(invalid(format!("{STATE_FILE} has an unknown version")));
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
    let device = |device: &Value| -> Option<(DeviceId, Device)> {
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
        Some((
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
                // v0.2.2 set `reauth` without ever reading it (the user's
                // record decided); only `device_reauth` counts
                reauth: match d.get("device_reauth") {
                    Some(r) => r.as_bool()?,
                    None => false,
                },
                managed: false,
                replica: None,
                endpoint: None,
                relay: false,
                renew_requested: false,
                hostnames: Vec::new(),
                segments: Vec::new(),
                machine: false,
                rules: Vec::new(),
                confirmed: 0,
            },
        ))
    };
    let generation = f
        .get("generation")
        .and_then(Value::as_uint::<u64>)
        .ok_or_else(malformed)?;
    tx.set_generation(generation)?;
    let mut devices = 0;
    for value in f
        .get("devices")
        .and_then(Value::as_array)
        .ok_or_else(malformed)?
    {
        // the lighthouse of a development version between v0.2.4 and the
        // database: the server makes its own again
        if value
            .fields()
            .and_then(|d| d.get("managed")?.as_bool())
            .unwrap_or(false)
        {
            continue;
        }
        let (id, d) = device(value).ok_or_else(malformed)?;
        tx.put_device(&id, &d)?;
        for (fingerprint, _) in &d.keys {
            tx.set_key_use(fingerprint, KeyUse::Replaced(id))?;
        }
        tx.set_key_use(&d.key.fingerprint(), KeyUse::Current(id))?;
        devices += 1;
    }
    let mut codes = 0;
    for value in f
        .get("codes")
        .and_then(Value::as_array)
        .ok_or_else(malformed)?
    {
        let (code, grant) = (|| {
            let c = value.fields()?;
            Some((
                c.get("code")?.as_text()?.to_owned(),
                Grant {
                    name: c.get("name")?.as_text()?.to_owned(),
                    groups: texts(c.get("groups")?)?,
                    user: None,
                    addresses: match c.get("addresses") {
                        None => None,
                        Some(a) => Some(prefixes(a)?),
                    },
                    machine: false,
                    expires: c.get("expires")?.as_uint()?,
                },
            ))
        })()
        .ok_or_else(malformed)?;
        tx.put_code(&code_key(&code), &grant)?;
        codes += 1;
    }
    Ok((devices, codes))
}

/// `users.state`: the users signed in with OIDC, and their issuer.
fn import_users(tx: &Tx, bytes: &[u8], issuer: Option<&str>) -> io::Result<usize> {
    let malformed = || invalid(format!("{USERS_FILE} is malformed"));
    let value = Value::decode(bytes).ok_or_else(malformed)?;
    let top = value.fields().ok_or_else(malformed)?;
    let users = top
        .get("users")
        .and_then(Value::as_array)
        .ok_or_else(malformed)?;
    // without one, from before the issuer was kept: the configured one
    if let Some(stored) = top.get("issuer") {
        let stored = stored.as_text().ok_or_else(malformed)?;
        tx.set_meta("oidc_issuer", stored.as_bytes())?;
    }
    if let Err(e) = Users::check_issuer(tx, issuer)? {
        return Err(invalid(format!(
            "{e}: configure that issuer again, or move {USERS_FILE} away (then every user \
             signs in again)"
        )));
    }
    for user in users {
        let (id, record) = (|| {
            let f = user.fields()?;
            Some((
                f.get("id")?.as_text()?.to_owned(),
                UserRecord {
                    groups: f
                        .get("groups")?
                        .as_array()?
                        .iter()
                        .map(|g| g.as_text().map(str::to_owned))
                        .collect::<Option<_>>()?,
                    refresh: match f.get("refresh")? {
                        Value::Null => None,
                        text => Some(Zeroizing::new(text.as_text()?.to_owned())),
                    },
                    checked: f.get("checked")?.as_uint()?,
                    reauth: f.get("reauth")?.as_bool()?,
                    claim: None,
                },
            ))
        })()
        .ok_or_else(malformed)?;
        tx.put_user(&id, &record)?;
    }
    Ok(users.len())
}

/// `audit.log`: lines of a time (as `files::format_time` writes it), a tab
/// and the text.
fn import_audit(tx: &Tx, bytes: &[u8]) -> io::Result<usize> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| invalid(format!("{AUDIT_FILE}: not UTF-8")))?;
    let mut count = 0;
    for (number, line) in text.lines().enumerate() {
        let malformed = || invalid(format!("{AUDIT_FILE}, line {}: malformed", number + 1));
        let (time, text) = line.split_once('\t').ok_or_else(malformed)?;
        let at = parse_time(time).ok_or_else(malformed)?;
        tx.audit(at, text)?;
        count += 1;
    }
    Ok(count)
}

/// The inverse of `files::format_time`: "2026-12-20 10:19:00 UTC".
fn parse_time(text: &str) -> Option<u64> {
    let text = text.strip_suffix(" UTC")?;
    let (date, time) = text.split_once(' ')?;
    let mut date = date.splitn(3, '-').map(str::parse::<i64>);
    let (year, month, day) = (date.next()?.ok()?, date.next()?.ok()?, date.next()?.ok()?);
    let mut time = time.splitn(3, ':').map(str::parse::<u64>);
    let (h, m, s) = (time.next()?.ok()?, time.next()?.ok()?, time.next()?.ok()?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || h > 23 || m > 59 || s > 59 {
        return None;
    }
    // days since 1970-01-01 from a civil date (Howard Hinnant's algorithm)
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let days = u64::try_from(days).ok()?;
    Some(days * 86_400 + h * 3600 + m * 60 + s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::files;

    #[test]
    fn times() {
        for t in [0, 951_782_400, 1_766_225_940, 4_102_444_799] {
            assert_eq!(parse_time(&files::format_time(t)), Some(t));
        }
        assert_eq!(parse_time("2026-13-01 00:00:00 UTC"), None);
        assert_eq!(parse_time("2026-12-01 00:00:00"), None);
        assert_eq!(parse_time("1969-12-31 23:59:59 UTC"), None);
    }
}
