//! Passkeys for the web interface (`web`), with webauthn-rs: an admin
//! who signed in (with a link from `weft-server login`) adds passkeys, and
//! signs in with one of them later, without a link.
//!
//! Each ceremony takes two requests: the first one's state (webauthn-rs's,
//! with the challenge) goes into the database, under a random ID the page
//! sends back with the second, so that any replica can take it; it's
//! valid for `CEREMONY_LIFETIME`, and used once. The relying party is the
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

use crate::enroll::{http::Request, http::Response};
use crate::enroll::{
    message::{hex, parse_hex_bytes},
    store::{AdminPasskey, AdminSession, Result, StoreError},
    web::{Db, Site, api_error, json, start_session},
};

/// How long a ceremony may take, between its two requests.
const CEREMONY_LIFETIME: u64 = 300;
/// Ceremonies of each kind started within `CEREMONY_LIFETIME` at most:
/// signing in starts them without a session (counted apart, so that those
/// don't keep admins from adding passkeys).
const MAX_CEREMONIES: u64 = 64;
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

/// Start a ceremony: Err (an answer) if too many are going on.
fn put_ceremony(
    db: &mut impl Db,
    name: Option<&str>,
    state: &str,
    now: u64,
) -> Result<std::result::Result<Vec<u8>, Response>> {
    let id = ceremony_id();
    db.tx(|tx| {
        let started = now.saturating_sub(CEREMONY_LIFETIME);
        // anyone can start one: only those of the last minutes are kept
        tx.clean_passkey_ceremonies(started)?;
        if tx.count_passkey_ceremonies(started, name.is_some())? >= MAX_CEREMONIES {
            return Ok(Err(api_error(
                429,
                "too many passkey requests: try again in a while",
            )));
        }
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
    let id = match put_ceremony(db, Some(&session.name), &state.to_string(), now)? {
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

/// `passkeys/remove` (`{"id": ...}`): any admin's passkey.
pub fn remove(
    db: &mut impl Db,
    session: &AdminSession,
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
        let found = tx.admin_passkeys()?.into_iter().find(|p| p.id == id);
        if found.is_some() {
            tx.delete_admin_passkey(&id)?;
        }
        Ok(found)
    })?;
    let Some(removed) = removed else {
        return Ok(api_error(404, "no such passkey"));
    };
    db.note(
        now,
        format!(
            "{} removed {}'s passkey {:?}",
            session.name, removed.name, removed.label
        ),
    )?;
    Ok(json(200, &serde_json::json!({})))
}

/// `passkey-login/begin`, without a session: the options for
/// `navigator.credentials.get` with every admin's passkeys, and the
/// ceremony's ID.
pub fn login_begin(db: &mut impl Db, site: &Site, now: u64) -> Result<Response> {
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
    let id = match put_ceremony(db, None, &state, now)? {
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
