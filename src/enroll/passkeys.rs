//! Passkeys for the web interface (`web`), with webauthn-rs: an admin
//! who signed in (with a link from `weft-server login`) adds passkeys, and
//! signs in with one of them later, without a link.
//!
//! Each ceremony takes two requests: the first one's state (webauthn-rs's,
//! with the challenge) goes into the database, under a random ID the page
//! sends back with the second, so that any replica can take it; it's
//! valid for `CEREMONY_LIFETIME`, and used once. Anyone can start a
//! sign-in: each client only a few at a time, and when there are too many,
//! the oldest one makes way (see `put_ceremony`). The relying party is the
//! server's URL: its host is the RP ID, its origin the only one allowed
//! (so passkeys need a domain name; browsers refuse IP addresses).
//!
//! Signing in doesn't ask who: the page gets every admin's credential IDs,
//! and the passkey the authenticator picks says who it is. Passkeys need
//! user verification (a PIN or biometrics), as webauthn-rs asks for.

use aws_lc_rs::{digest, rand};
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Url, Uuid, Webauthn, WebauthnBuilder,
};

use std::net::IpAddr;

use crate::enroll::{http::Request, http::Response, server::client_network};
use crate::enroll::{
    message::{hex, parse_hex_bytes},
    store::{AdminPasskey, AdminSession, Result, StoreError},
    web::{Db, Site, api_error, json, start_session},
};

/// How long a ceremony may take, between its two requests.
const CEREMONY_LIFETIME: u64 = 300;
/// Registrations started within `CEREMONY_LIFETIME` at most: signing in
/// starts ceremonies without a session (counted apart, so that those don't
/// keep admins from adding passkeys).
const MAX_CEREMONIES: u64 = 64;
/// Sign-ins in progress at most, and of one client (see `client_network`).
const MAX_SIGN_INS: u64 = 256;
const MAX_SIGN_INS_PER_CLIENT: u64 = 8;
/// Passkeys per admin at most, and the longest label.
const MAX_PASSKEYS: usize = 16;
const MAX_LABEL: usize = 64;

/// The relying party: the server at its URL. None without a URL (before
/// the setup) or with one webauthn-rs refuses.
fn relying_party(site: &Site) -> Option<Webauthn> {
    let url = Url::parse(site.url?).ok()?;
    let host = url.host_str()?.to_owned();
    let origin = Url::parse(&url.origin().ascii_serialization()).ok()?;
    WebauthnBuilder::new(&host, &origin)
        .ok()?
        .rp_name("Weft")
        .build()
        .ok()
}

fn unavailable() -> Response {
    api_error(
        409,
        "passkeys need the server's URL with a domain name (not an IP address), over HTTPS",
    )
}

/// A stable user handle for an admin's name (not secret, and not the name
/// itself, which authenticators may show elsewhere).
fn user_handle(name: &str) -> Uuid {
    let digest = digest::digest(&digest::SHA256, format!("weft admin {name}").as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.as_ref()[..16]);
    Uuid::from_bytes(bytes)
}

fn ceremony_id() -> Vec<u8> {
    let mut id = [0u8; 16];
    rand::fill(&mut id).expect("system randomness unavailable");
    id.to_vec()
}

fn failed(e: impl std::fmt::Display) -> StoreError {
    StoreError::new(e.to_string())
}

/// Who starts a ceremony: an admin a registration, anyone a sign-in.
enum By<'a> {
    Admin(&'a str),
    Client(IpAddr),
}

/// A client in a sign-in's ID, after its 16 random bytes: what counts the
/// client's sign-ins, with the table as it is.
fn client_id(ip: IpAddr) -> [u8; 16] {
    match client_network(ip) {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// Start a ceremony: Err (an answer) if too many are going on.
///
/// Sign-ins aren't refused for those of other clients: anyone can start
/// them, and could keep the admins from signing in that way, with a
/// request every few seconds. One client only has a few at a time, and
/// when all clients' are too many, the oldest one is dropped: to push out
/// an admin's, in the seconds it takes, takes many requests from many
/// addresses, all the time.
fn put_ceremony(
    db: &mut impl Db,
    by: &By,
    state: &str,
    now: u64,
) -> Result<std::result::Result<Vec<u8>, Response>> {
    let mut id = ceremony_id();
    if let By::Client(ip) = by {
        id.extend_from_slice(&client_id(*ip));
    }
    db.tx(|tx| {
        let started = now.saturating_sub(CEREMONY_LIFETIME);
        // anyone can start one: only those of the last minutes are kept
        tx.clean_passkey_ceremonies(started)?;
        let too_many = match by {
            By::Admin(_) => tx.count_passkey_ceremonies(started, true)? >= MAX_CEREMONIES,
            By::Client(ip) => {
                tx.count_passkey_sign_ins(&client_id(*ip))? >= MAX_SIGN_INS_PER_CLIENT
            }
        };
        if too_many {
            return Ok(Err(api_error(
                429,
                "too many passkey requests: try again in a while",
            )));
        }
        let name = match by {
            By::Admin(name) => Some(*name),
            By::Client(_) => {
                while tx.count_passkey_ceremonies(started, false)? >= MAX_SIGN_INS {
                    tx.drop_oldest_passkey_sign_in()?;
                }
                None
            }
        };
        tx.put_passkey_ceremony(&id, name, state, now)?;
        Ok(Ok(id.clone()))
    })
}

/// The ceremony the page sends back (`"ceremony"`), gone afterwards.
fn take_ceremony(db: &mut impl Db, id: &str, now: u64) -> Result<Option<(Option<String>, String)>> {
    let Some(id) = parse_hex_bytes(id) else {
        return Ok(None);
    };
    db.tx(|tx| tx.take_passkey_ceremony(&id, now.saturating_sub(CEREMONY_LIFETIME)))
}

fn passkey_of(stored: &AdminPasskey) -> Result<Passkey> {
    serde_json::from_str(&stored.passkey).map_err(failed)
}

/// `passkeys`: every admin's passkeys (all admins manage all of them).
pub fn list(db: &mut impl Db, site: &Site, session: &AdminSession) -> Result<Response> {
    let passkeys: Vec<_> = db
        .tx(|tx| tx.admin_passkeys())?
        .into_iter()
        .map(|p| {
            serde_json::json!({
                "id": hex(&p.id),
                "name": p.name,
                "label": p.label,
                "created": p.created,
                "used": p.used,
                "mine": p.name == session.name,
            })
        })
        .collect();
    Ok(json(
        200,
        &serde_json::json!({
            "passkeys": passkeys,
            "available": relying_party(site).is_some(),
        }),
    ))
}

/// `passkeys/register/begin` (`{"label": ...}`): the options for
/// `navigator.credentials.create`, and the ceremony's ID.
pub fn register_begin(
    db: &mut impl Db,
    site: &Site,
    session: &AdminSession,
    request: &Request,
    now: u64,
) -> Result<Response> {
    #[derive(serde::Deserialize)]
    struct Begin {
        label: String,
    }
    let Ok(begin) = serde_json::from_slice::<Begin>(&request.body) else {
        return Ok(api_error(400, "malformed request"));
    };
    let label = begin.label.trim();
    if label.is_empty() || label.len() > MAX_LABEL || label.chars().any(char::is_control) {
        return Ok(api_error(
            400,
            "the passkey's name: at most 64 characters, not empty, no control characters",
        ));
    }
    let Some(rp) = relying_party(site) else {
        return Ok(unavailable());
    };
    let mine: Vec<AdminPasskey> = db
        .tx(|tx| tx.admin_passkeys())?
        .into_iter()
        .filter(|p| p.name == session.name)
        .collect();
    if mine.len() >= MAX_PASSKEYS {
        return Ok(api_error(
            409,
            "you have 16 passkeys already: remove one first",
        ));
    }
    // not the same authenticator twice
    let exclude = mine.iter().map(|p| p.id.clone()).collect();
    let (options, state) = rp
        .start_passkey_registration(
            user_handle(&session.name),
            &session.name,
            &session.name,
            Some(exclude),
        )
        .map_err(failed)?;
    let state = serde_json::json!({
        "label": label,
        "state": serde_json::to_value(&state).map_err(failed)?,
    });
    let id = match put_ceremony(db, &By::Admin(&session.name), &state.to_string(), now)? {
        Ok(id) => id,
        Err(response) => return Ok(response),
    };
    Ok(json(
        200,
        &serde_json::json!({ "ceremony": hex(&id), "options": options }),
    ))
}

/// `passkeys/register/finish` (`{"ceremony": ..., "credential": ...}`):
/// the new passkey, stored.
pub fn register_finish(
    db: &mut impl Db,
    site: &Site,
    session: &AdminSession,
    request: &Request,
    now: u64,
) -> Result<Response> {
    #[derive(serde::Deserialize)]
    struct Finish {
        ceremony: String,
        credential: RegisterPublicKeyCredential,
    }
    let Ok(finish) = serde_json::from_slice::<Finish>(&request.body) else {
        return Ok(api_error(400, "malformed request"));
    };
    let Some(rp) = relying_party(site) else {
        return Ok(unavailable());
    };
    let Some((Some(name), state)) = take_ceremony(db, &finish.ceremony, now)? else {
        return Ok(api_error(409, "this request expired: try again"));
    };
    // only the admin who started it
    if name != session.name {
        return Ok(api_error(409, "this request expired: try again"));
    }
    #[derive(serde::Deserialize)]
    struct State {
        label: String,
        state: PasskeyRegistration,
    }
    let state: State = serde_json::from_str(&state).map_err(failed)?;
    let passkey = match rp.finish_passkey_registration(&finish.credential, &state.state) {
        Ok(passkey) => passkey,
        Err(e) => {
            log::info!(error:% = e; "web interface: a passkey registration failed");
            return Ok(api_error(400, "the passkey wasn't accepted"));
        }
    };
    let stored = AdminPasskey {
        id: passkey.cred_id().clone(),
        name: session.name.clone(),
        label: state.label.clone(),
        passkey: serde_json::to_string(&passkey).map_err(failed)?,
        created: now,
        used: None,
    };
    // a credential ID is one admin's
    let added = db.tx(|tx| {
        if tx.admin_passkeys()?.iter().any(|p| p.id == stored.id) {
            return Ok(false);
        }
        tx.put_admin_passkey(&stored)?;
        Ok(true)
    })?;
    if !added {
        return Ok(api_error(409, "this passkey is registered already"));
    }
    db.note(
        now,
        format!("{} added a passkey, {:?}", session.name, state.label),
    )?;
    Ok(json(200, &serde_json::json!({})))
}

/// `passkeys/remove` (`{"id": ...}`): any admin's passkey, and with it
/// the sessions of whose it was, but this one (with the hash `current`):
/// who removes a lost or stolen passkey wants whoever has it out, and one
/// who signed in with it would add another one otherwise.
pub fn remove(
    db: &mut impl Db,
    session: &AdminSession,
    current: &[u8],
    request: &Request,
    now: u64,
) -> Result<Response> {
    #[derive(serde::Deserialize)]
    struct Remove {
        id: String,
    }
    let Some(id) = serde_json::from_slice::<Remove>(&request.body)
        .ok()
        .and_then(|r| parse_hex_bytes(&r.id))
    else {
        return Ok(api_error(400, "malformed request"));
    };
    let removed = db.tx(|tx| {
        let Some(found) = tx.admin_passkeys()?.into_iter().find(|p| p.id == id) else {
            return Ok(None);
        };
        tx.delete_admin_passkey(&id)?;
        let ended = tx.delete_admin_sessions(Some(&found.name), Some(current))?;
        Ok(Some((found, ended)))
    })?;
    let Some((removed, ended)) = removed else {
        return Ok(api_error(404, "no such passkey"));
    };
    db.note(
        now,
        format!(
            "{} removed {}'s passkey {:?}, which ended {ended} of their sessions",
            session.name, removed.name, removed.label
        ),
    )?;
    Ok(json(200, &serde_json::json!({})))
}

/// `passkey-login/begin`, without a session: the options for
/// `navigator.credentials.get` with every admin's passkeys, and the
/// ceremony's ID.
pub fn login_begin(db: &mut impl Db, site: &Site, request: &Request, now: u64) -> Result<Response> {
    let Some(rp) = relying_party(site) else {
        return Ok(unavailable());
    };
    let passkeys = db
        .tx(|tx| tx.admin_passkeys())?
        .iter()
        .map(passkey_of)
        .collect::<Result<Vec<_>>>()?;
    if passkeys.is_empty() {
        return Ok(api_error(
            404,
            "no one has added a passkey yet: sign in with a link, then add one",
        ));
    }
    let (options, state) = rp.start_passkey_authentication(&passkeys).map_err(failed)?;
    let state = serde_json::to_string(&state).map_err(failed)?;
    let id = match put_ceremony(db, &By::Client(request.ip), &state, now)? {
        Ok(id) => id,
        Err(response) => return Ok(response),
    };
    Ok(json(
        200,
        &serde_json::json!({ "ceremony": hex(&id), "options": options }),
    ))
}

/// `passkey-login/finish` (`{"ceremony": ..., "credential": ...}`): a
/// session for the passkey's admin.
pub fn login_finish(
    db: &mut impl Db,
    site: &Site,
    request: &Request,
    now: u64,
) -> Result<Response> {
    #[derive(serde::Deserialize)]
    struct Finish {
        ceremony: String,
        credential: PublicKeyCredential,
    }
    let Ok(finish) = serde_json::from_slice::<Finish>(&request.body) else {
        return Ok(api_error(400, "malformed request"));
    };
    let Some(rp) = relying_party(site) else {
        return Ok(unavailable());
    };
    let Some((None, state)) = take_ceremony(db, &finish.ceremony, now)? else {
        return Ok(api_error(403, "this request expired: try again"));
    };
    let state: PasskeyAuthentication = serde_json::from_str(&state).map_err(failed)?;
    let result = match rp.finish_passkey_authentication(&finish.credential, &state) {
        Ok(result) => result,
        Err(e) => {
            log::info!(error:% = e; "web interface: a passkey sign-in failed");
            return Ok(api_error(403, "the passkey wasn't accepted"));
        }
    };
    // the passkey it was (still there: it may have been removed since),
    // with its counter updated
    let found = db.tx(|tx| {
        let Some(mut stored) = tx
            .admin_passkeys()?
            .into_iter()
            .find(|p| &p.id == result.cred_id())
        else {
            return Ok(None);
        };
        let mut passkey = passkey_of(&stored)?;
        passkey.update_credential(&result);
        stored.passkey = serde_json::to_string(&passkey).map_err(failed)?;
        stored.used = Some(now);
        tx.put_admin_passkey(&stored)?;
        Ok(Some(stored))
    })?;
    let Some(stored) = found else {
        return Ok(api_error(403, "the passkey wasn't accepted"));
    };
    start_session(
        db,
        site,
        &stored.name,
        &format!("a passkey ({:?}, from {})", stored.label, request.ip),
        now,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enroll::store::Store;

    /// Review of Dec 23: 64 requests every five minutes, from anyone, kept
    /// every admin from signing in with a passkey.
    #[test]
    fn sign_ins_of_others_dont_keep_one_out() {
        let mut store = Store::memory();
        let mut begin = |ip: &str, now: u64| {
            put_ceremony(&mut store, &By::Client(ip.parse().unwrap()), "{}", now)
                .unwrap()
                .map_err(|response| response.status)
        };
        // one client has a few at a time, in all of its /64
        let mine: Vec<Vec<u8>> = (0..MAX_SIGN_INS_PER_CLIENT)
            .map(|i| begin(&format!("2001:db8::{i:x}"), 1000).unwrap())
            .collect();
        assert_eq!(begin("2001:db8::ffff", 1000), Err(429));
        assert!(begin("2001:db8:0:1::1", 1000).is_ok());
        let admin = begin("192.0.2.1", 1001).unwrap();
        assert_eq!(begin("2001:db8::ffff", 1001), Err(429));
        // and again once they're over
        assert!(begin("2001:db8::ffff", 1001 + CEREMONY_LIFETIME).is_ok());
        // many clients: the oldest one makes way for the newest
        let oldest = begin("192.0.2.1", 2000).unwrap();
        let second = begin("192.0.2.2", 2000).unwrap();
        for i in 0..MAX_SIGN_INS - 2 {
            assert!(begin(&format!("2001:db8:1:{i:x}::1"), 2001).is_ok(), "{i}");
        }
        let newest = begin("192.0.2.3", 2002).unwrap();
        let mut take = |id: &[u8], now| take_ceremony(&mut store, &hex(id), now).unwrap();
        assert!(take(&oldest, 2003).is_none());
        assert!(take(&second, 2003).is_some());
        assert!(take(&second, 2003).is_none());
        assert!(take(&newest, 2003).is_some());
        assert!(take(&admin, 2003).is_none());
        assert!(take(&mine[0], 2003).is_none());
    }

    /// Sign-ins don't keep admins from adding passkeys, nor do an admin's
    /// registrations make way for them.
    #[test]
    fn registrations_count_apart() {
        let mut store = Store::memory();
        let registration = put_ceremony(&mut store, &By::Admin("alice"), "{}", 1000)
            .unwrap()
            .unwrap();
        for i in 0..MAX_SIGN_INS + 1 {
            let ip = format!("2001:db8:1:{i:x}::1").parse().unwrap();
            assert!(
                put_ceremony(&mut store, &By::Client(ip), "{}", 1001)
                    .unwrap()
                    .is_ok()
            );
        }
        let taken = take_ceremony(&mut store, &hex(&registration), 1002).unwrap();
        assert_eq!(taken, Some((Some("alice".into()), "{}".into())));
        for _ in 0..MAX_CEREMONIES {
            assert!(
                put_ceremony(&mut store, &By::Admin("alice"), "{}", 1003)
                    .unwrap()
                    .is_ok()
            );
        }
        let refused = put_ceremony(&mut store, &By::Admin("alice"), "{}", 1003).unwrap();
        assert_eq!(refused.map_err(|response| response.status), Err(429));
    }
}
