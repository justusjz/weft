//! The reference server's web interface (`/admin`): the app in `web/`
//! (built and embedded by `build.rs`), its JSON API (`/admin/api/`), and
//! signing in with a one-time link.
//!
//! `weft-server login --name <who>` (over the admin socket, so only root
//! on the server's machine) makes a link, `<url>/admin/login#<token>`:
//! valid once, for `LINK_LIFETIME`. The token is in the fragment, which
//! browsers don't send, so it's in no proxy's log; the app's sign-in page
//! sends it (`/admin/api/login`) with a button, which link previews don't
//! press. A
//! sign-in makes a session: a cookie (HttpOnly, SameSite=Strict, Secure
//! over HTTPS) that ends after `SESSION_IDLE` unused, or `SESSION_LIFETIME`
//! at most, or when `weft-server logout` ends it (`sign_out`). The
//! database keeps only SHA-256 hashes of the tokens (so that a copy of it
//! signs no one in), and the sessions' CSRF tokens, which
//! the app sends back with every API request that changes something
//! (`X-CSRF-Token`); a POST also has to come from the server's own origin.

use aws_lc_rs::{constant_time, digest, rand};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

use crate::enroll::store::Transaction as _;
use crate::util::prefix::Prefix;

use crate::enroll::{
    http::{Request, Response},
    message::{Proto, Rule, hex},
    passkeys,
    reference::page,
    server::{DeviceId, DeviceSummary, Grant},
    settings,
    store::{AdminSession, Directory, Result, Server, Store, StoreError, Tx},
};

/// The database, with or without the server around it: before the network
/// is set up, there's only the store.
pub trait Db {
    /// Run `f` in a transaction, committed if it succeeds.
    fn tx<T>(&mut self, f: impl FnMut(&Tx) -> Result<T>) -> Result<T>;
    /// Log `text`, and put it into the audit log.
    fn note(&mut self, now: u64, text: String) -> Result<()>;
    /// The network, to manage; None before it's set up.
    fn network(&mut self) -> Option<&mut dyn Network> {
        None
    }
}

impl<D: Directory> Db for Server<D> {
    fn tx<T>(&mut self, mut f: impl FnMut(&Tx) -> Result<T>) -> Result<T> {
        self.transaction(|_, tx| f(tx))
    }

    fn note(&mut self, now: u64, text: String) -> Result<()> {
        Server::note(self, now, text)
    }

    fn network(&mut self) -> Option<&mut dyn Network> {
        Some(self)
    }
}

/// What the web interface (and the admin socket) manage: the server's
/// network.
pub trait Network {
    fn devices(&mut self) -> Result<Vec<DeviceSummary>>;
    fn remove(&mut self, id: DeviceId, now: u64) -> Result<()>;
    /// An invite with a new enrollment code; Err with what's wrong.
    fn create_code(
        &mut self,
        code: NewCode,
        now: u64,
    ) -> Result<std::result::Result<String, String>>;
    fn audit_log(&mut self, limit: usize) -> Result<Vec<(u64, String)>>;
    /// Give a device new groups (by `who`); Err with what's wrong.
    fn set_groups(
        &mut self,
        id: DeviceId,
        groups: Vec<String>,
        who: &str,
        now: u64,
    ) -> Result<std::result::Result<(), String>>;
    /// The zone of the devices' hostnames, if they have any.
    fn hostname_zone(&self) -> Option<String>;
    /// Give a device `names` in DNS besides its own (by `who`); Err with
    /// what's wrong.
    fn set_hostnames(
        &mut self,
        id: DeviceId,
        names: Vec<String>,
        who: &str,
        now: u64,
    ) -> Result<std::result::Result<(), String>>;
    /// Put a device into `segments` (by `who`); Err with what's wrong.
    fn set_segments(
        &mut self,
        id: DeviceId,
        segments: Vec<String>,
        who: &str,
        now: u64,
    ) -> Result<std::result::Result<(), String>>;
    /// Give a machine the firewall rules `rules` (by `who`); Err with
    /// what's wrong.
    fn set_rules(
        &mut self,
        id: DeviceId,
        rules: Vec<RuleSetting>,
        who: &str,
        now: u64,
    ) -> Result<std::result::Result<(), String>>;
    /// Log `text`, and put it into the audit log.
    fn note(&mut self, now: u64, text: String) -> Result<()>;
}

/// A machine's firewall rule, as the web interface has it.
#[derive(Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSetting {
    /// "any", "icmp", "tcp" or "udp".
    proto: String,
    /// "22" or "8000-8100" (TCP and UDP); null: all.
    #[serde(default)]
    ports: Option<String>,
    /// From devices in one of these groups, or with one of these addresses
    /// (or networks); from all without either.
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    cidrs: Vec<String>,
}

impl RuleSetting {
    fn new(rule: &Rule) -> RuleSetting {
        RuleSetting {
            proto: rule.proto.name().into(),
            ports: rule.ports.map(|(first, last)| match first == last {
                true => first.to_string(),
                false => format!("{first}-{last}"),
            }),
            groups: rule.groups.clone(),
            cidrs: rule.cidrs.iter().map(ToString::to_string).collect(),
        }
    }

    fn rule(&self) -> std::result::Result<Rule, String> {
        let proto = [Proto::Any, Proto::Icmp, Proto::Tcp, Proto::Udp]
            .into_iter()
            .find(|p| p.name() == self.proto)
            .ok_or_else(|| format!("{:?} is no protocol", self.proto))?;
        let ports = match self.ports.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(text) => {
                let (first, last) = text.split_once('-').unwrap_or((text, text));
                match (first.trim().parse(), last.trim().parse()) {
                    (Ok(first), Ok(last)) => Some((first, last)),
                    _ => return Err(format!("{text:?} is no port, or range like 8000-8100")),
                }
            }
        };
        let cidrs = self
            .cidrs
            .iter()
            .map(|c| c.trim())
            .filter(|c| !c.is_empty())
            .map(|c| {
                c.parse::<Prefix>()
                    .or_else(|_| c.parse::<std::net::IpAddr>().map(Prefix::host))
                    .map_err(|_| format!("{c:?} is no address or prefix"))
            })
            .collect::<std::result::Result<_, _>>()?;
        Ok(Rule {
            proto,
            ports,
            groups: clean_groups(&self.groups)?,
            cidrs,
            local_cidrs: Vec::new(),
        })
    }
}

/// An enrollment code to make.
#[derive(Debug, serde::Deserialize)]
pub struct NewCode {
    /// The device's name.
    pub name: String,
    #[serde(default)]
    pub groups: Vec<String>,
    /// Fixed addresses; none: allocated.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Seconds.
    pub valid_for: u64,
    /// The device enrolls as a machine (see `Grant::machine`).
    #[serde(default)]
    pub machine: bool,
}

/// How long an enrollment code may be valid at most.
const MAX_CODE_VALIDITY: u64 = 30 * 86400;

impl<D: Directory> Network for Server<D> {
    fn devices(&mut self) -> Result<Vec<DeviceSummary>> {
        Server::devices(self)
    }

    fn remove(&mut self, id: DeviceId, now: u64) -> Result<()> {
        Server::remove(self, id, now)
    }

    fn create_code(
        &mut self,
        code: NewCode,
        now: u64,
    ) -> Result<std::result::Result<String, String>> {
        let name = code.name.trim();
        if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
            return Ok(Err(
                "the name: at most 64 characters, not empty, no control characters".into(),
            ));
        }
        if code.valid_for == 0 || code.valid_for > MAX_CODE_VALIDITY {
            return Ok(Err("a code is valid for up to 30 days".into()));
        }
        let groups = match clean_groups(&code.groups) {
            Ok(groups) => groups,
            Err(e) => return Ok(Err(e)),
        };
        let addresses = if code.addresses.is_empty() {
            None
        } else {
            match code
                .addresses
                .iter()
                .map(|a| a.trim().parse::<Prefix>())
                .collect::<std::result::Result<Vec<_>, _>>()
            {
                Ok(list) => Some(list),
                Err(e) => return Ok(Err(format!("addresses: {e}"))),
            }
        };
        // the server checks the addresses
        let grant = Grant {
            name: name.to_owned(),
            groups,
            user: None,
            addresses,
            machine: code.machine,
            expires: now.saturating_add(code.valid_for),
        };
        let machine = code.machine;
        Ok(Server::create_code(self, grant, now)?.map(|code| {
            let mut invite = self.invite(Some(code));
            invite.machine = machine;
            invite.encode()
        }))
    }

    fn audit_log(&mut self, limit: usize) -> Result<Vec<(u64, String)>> {
        Server::audit_log(self, limit)
    }

    fn note(&mut self, now: u64, text: String) -> Result<()> {
        Server::note(self, now, text)
    }

    fn set_groups(
        &mut self,
        id: DeviceId,
        groups: Vec<String>,
        who: &str,
        now: u64,
    ) -> Result<std::result::Result<(), String>> {
        match clean_groups(&groups) {
            Ok(groups) => Server::set_groups(self, id, groups, who, now),
            Err(e) => Ok(Err(e)),
        }
    }

    fn hostname_zone(&self) -> Option<String> {
        self.settings().hostname_zone.clone()
    }

    fn set_hostnames(
        &mut self,
        id: DeviceId,
        names: Vec<String>,
        who: &str,
        now: u64,
    ) -> Result<std::result::Result<(), String>> {
        // DNS doesn't tell upper from lower case
        let mut names: Vec<String> = names
            .iter()
            .map(|n| n.trim().to_ascii_lowercase())
            .filter(|n| !n.is_empty())
            .collect();
        names.sort();
        names.dedup();
        Server::set_hostnames(self, id, names, who, now)
    }

    fn set_segments(
        &mut self,
        id: DeviceId,
        segments: Vec<String>,
        who: &str,
        now: u64,
    ) -> Result<std::result::Result<(), String>> {
        Server::set_segments(self, id, segments, who, now)
    }

    fn set_rules(
        &mut self,
        id: DeviceId,
        rules: Vec<RuleSetting>,
        who: &str,
        now: u64,
    ) -> Result<std::result::Result<(), String>> {
        let mut parsed = Vec::with_capacity(rules.len());
        for (i, rule) in rules.iter().enumerate() {
            match rule.rule() {
                Ok(rule) => parsed.push(rule),
                Err(e) => return Ok(Err(format!("rule {}: {e}", i + 1))),
            }
        }
        Server::set_rules(self, id, parsed, who, now)
    }
}

/// Groups as given (trimmed, without empty ones, sorted, each once), if
/// they'll do.
pub fn clean_groups(groups: &[String]) -> std::result::Result<Vec<String>, String> {
    let mut groups: Vec<String> = groups
        .iter()
        .map(|g| g.trim().to_owned())
        .filter(|g| !g.is_empty())
        .collect();
    if groups
        .iter()
        .any(|g| g.len() > 64 || g.chars().any(|c| c.is_control() || c == ','))
    {
        return Err("groups: at most 64 characters each, no commas or control characters".into());
    }
    if groups.len() > MAX_GROUPS {
        return Err(format!("at most {MAX_GROUPS} groups"));
    }
    groups.sort();
    groups.dedup();
    Ok(groups)
}

/// Groups a device may have at most here (its certificate has to stay
/// small).
const MAX_GROUPS: usize = 32;

impl Db for Store {
    fn tx<T>(&mut self, f: impl FnOnce(&Tx) -> Result<T>) -> Result<T> {
        let tx = self.begin()?;
        let value = f(&tx)?;
        tx.commit()?;
        Ok(value)
    }

    fn note(&mut self, now: u64, text: String) -> Result<()> {
        log::info!(event = text.as_str(); "enrollment server");
        self.tx(|tx| tx.audit(now, &text))
    }
}

/// How long a sign-in link is valid.
pub const LINK_LIFETIME: u64 = 15 * 60;
/// How long a session lasts unused, and at most.
const SESSION_IDLE: u64 = 2 * 60 * 60;
const SESSION_LIFETIME: u64 = 12 * 60 * 60;
/// A session's last use is stored again only after this long.
const SEEN_GRANULARITY: u64 = 60;
/// Longest name of who signs in.
pub const MAX_NAME: usize = 64;

/// A new random token, as text.
fn token() -> String {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes).expect("system randomness unavailable");
    URL_SAFE_NO_PAD.encode(bytes)
}

fn hash(token: &str) -> Vec<u8> {
    digest::digest(&digest::SHA256, token.as_bytes())
        .as_ref()
        .to_vec()
}

/// Whether `name` will do as who signs in.
pub fn valid_name(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= MAX_NAME && !name.chars().any(char::is_control)
}

/// Who signs in with the link the server logs while it waits for the
/// setup, in the audit log.
pub const SETUP_NAME: &str = "setup";

/// A sign-in link for `name`: below `url`, or (before the network is set
/// up, without one) only its path.
pub fn create_link(db: &mut impl Db, url: &str, name: &str, now: u64) -> Result<String> {
    let token = token();
    db.tx(|tx| {
        tx.clean_admin(
            now,
            now.saturating_sub(SESSION_LIFETIME),
            now.saturating_sub(SESSION_IDLE),
        )?;
        tx.put_admin_link(&hash(&token), name, now + LINK_LIFETIME)
    })?;
    db.note(now, format!("a sign-in link for {name} was made"))?;
    Ok(format!("{}/admin/login#{token}", url.trim_end_matches('/')))
}

/// End the sessions of `name` (None: everyone's), and their links that
/// nobody used yet (`weft-server logout`): how many sessions there were.
/// Passkeys stay: the web interface removes those.
pub fn sign_out(db: &mut impl Db, name: Option<&str>, now: u64) -> Result<usize> {
    let ended = db.tx(|tx| {
        match name {
            Some(name) => tx.delete_admin_links(name)?,
            None => tx.delete_all_admin_links()?,
        }
        tx.delete_admin_sessions(name, None)
    })?;
    let whose = name.map_or_else(|| "everyone".to_owned(), |name| format!("{name:?}"));
    db.note(
        now,
        format!(
            "the web interface's sessions of {whose} were ended ({ended}), with their unused sign-in links"
        ),
    )?;
    Ok(ended)
}

/// The cookie's name: with `__Host-` (only over HTTPS, for this host and
/// all paths).
fn cookie_name(secure: bool) -> &'static str {
    if secure {
        "__Host-weft-admin"
    } else {
        "weft-admin"
    }
}

/// What the web interface knows about where it is.
pub struct Site<'a> {
    /// The network's URL; None before it's set up.
    pub url: Option<&'a str>,
    /// Whether browsers reach it over HTTPS (see `secure`): for the
    /// cookie's `Secure` and `__Host-`.
    pub secure: bool,
    /// The server's and its lighthouse's state, for the status page (only
    /// made for its requests).
    pub status: Option<&'a serde_json::Value>,
    /// Whether the OIDC provider is ready, for the sign-in page (see
    /// `reference::SignIn::state`).
    pub sign_in: Option<&'a serde_json::Value>,
}

/// Whether browsers reach the web interface over HTTPS: as the server's
/// URL says, which they open. Before there is one, `otherwise`: with TLS
/// here, or behind a reverse proxy, which does it. (Not that alone: a
/// server behind a proxy that isn't told so would send its cookie without
/// `Secure`, for anyone on the way to take over plain HTTP.)
pub fn secure(url: Option<&str>, otherwise: bool) -> bool {
    url.map_or(otherwise, |url| url.starts_with("https://"))
}

/// The scheme, host and port of `url`, as browsers send in `Origin`.
fn origin(url: &str) -> &str {
    let rest = url.split_once("://").map_or("", |(_, rest)| rest);
    let host = rest.split('/').next().unwrap_or_default();
    &url[..url.len() - rest.len() + host.len()]
}

impl Site<'_> {
    fn secure(&self) -> bool {
        self.secure
    }

    fn session_cookie(&self, token: &str) -> String {
        let secure = if self.secure() { "; Secure" } else { "" };
        format!(
            "{}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_LIFETIME}{secure}",
            cookie_name(self.secure())
        )
    }

    fn clear_cookie(&self) -> String {
        let secure = if self.secure() { "; Secure" } else { "" };
        format!(
            "{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}",
            cookie_name(self.secure())
        )
    }

    /// The session token from the request's cookie.
    fn cookie<'r>(&self, request: &'r Request) -> Option<&'r str> {
        let name = cookie_name(self.secure());
        request
            .cookie
            .as_deref()?
            .split(';')
            .filter_map(|pair| pair.trim().split_once('='))
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value)
    }

    /// Whether a POST comes from our own pages: from the network's URL, or
    /// before there is one, from the host it was sent to.
    fn same_origin(&self, request: &Request) -> bool {
        let Some(sender) = request.origin.as_deref() else {
            return false;
        };
        match self.url {
            Some(url) => sender == origin(url),
            None => {
                let sender = sender.split_once("://").map(|(_, host)| host);
                sender.is_some() && sender == request.host.as_deref()
            }
        }
    }
}

/// The session of `request`, if it has a valid one (and so, it was used).
fn session(
    db: &mut impl Db,
    site: &Site,
    request: &Request,
    now: u64,
) -> Result<Option<(Vec<u8>, AdminSession)>> {
    let Some(token) = site.cookie(request) else {
        return Ok(None);
    };
    let hash = hash(token);
    db.tx(|tx| {
        let Some(mut session) = tx.admin_session(&hash)? else {
            return Ok(None);
        };
        if now.saturating_sub(session.created) > SESSION_LIFETIME
            || now.saturating_sub(session.seen) > SESSION_IDLE
        {
            tx.delete_admin_session(&hash)?;
            return Ok(None);
        }
        if now.saturating_sub(session.seen) >= SEEN_GRANULARITY {
            session.seen = now;
            tx.put_admin_session(&hash, &session)?;
        }
        Ok(Some((hash.clone(), session)))
    })
}

/// Whether `request` comes with a valid session: worth the work of what
/// only admins see (the status).
pub fn signed_in(db: &mut impl Db, site: &Site, request: &Request, now: u64) -> Result<bool> {
    Ok(session(db, site, request, now)?.is_some())
}

/// Answer a request for `/admin` or below.
pub fn handle(db: &mut impl Db, site: &Site, request: &Request, now: u64) -> Response {
    match answer(db, site, request, now) {
        Ok(response) => response,
        Err(e) => {
            log::warn!(error:% = e; "web interface: the database failed");
            page(
                500,
                "Error",
                "<p>The server's database failed. Try again.</p>",
            )
        }
    }
}

fn answer(db: &mut impl Db, site: &Site, request: &Request, now: u64) -> Result<Response> {
    let path = request.target.split('?').next().unwrap_or_default();
    let post = request.method == "POST";
    if !post && request.method != "GET" {
        return Ok(Response::text(405, "use GET or POST"));
    }
    Ok(match (path, post) {
        _ if path.starts_with("/admin/api/") => {
            return api(db, site, request, &path["/admin/api/".len()..], now);
        }
        (_, false) => match path.strip_prefix("/admin/assets/") {
            Some(name) => asset(&format!("assets/{name}")),
            // the app's own paths
            None => match asset("index.html") {
                response if response.status == 200 => response,
                _ => page(
                    404,
                    "No web interface",
                    "<p>This server was built without its web interface.</p>",
                ),
            },
        },
        _ => api_error(404, "not found"),
    })
}

/// A file of the built web interface (see `build.rs`).
fn asset(name: &str) -> Response {
    let Some((_, content)) = ASSETS.iter().find(|(n, _)| *n == name) else {
        return Response::text(404, "not found");
    };
    let content_type = match name.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    };
    let mut response = Response::new(200, content_type, *content);
    // hashed names: the same name is the same file
    if name.starts_with("assets/") {
        response.cache = Some("public, max-age=31536000, immutable");
    }
    response
}

include!(concat!(env!("OUT_DIR"), "/web_assets.rs"));

pub(super) fn json(status: u16, value: &serde_json::Value) -> Response {
    Response::new(status, "application/json", value.to_string())
}

pub(super) fn api_error(status: u16, message: &str) -> Response {
    json(status, &serde_json::json!({ "error": message }))
}

/// Sign in with the token of a link (`{"token": ...}`): a session.
fn login(db: &mut impl Db, site: &Site, request: &Request, now: u64) -> Result<Response> {
    #[derive(serde::Deserialize)]
    struct Login {
        token: String,
    }
    let Ok(login) = serde_json::from_slice::<Login>(&request.body) else {
        return Ok(api_error(400, "malformed request"));
    };
    let name = db.tx(|tx| tx.take_admin_link(&hash(&login.token), now))?;
    let Some(name) = name else {
        return Ok(api_error(
            403,
            "this link was used already, or it expired, or it's incomplete: run weft-server \
             login --name <your name> on the server again for a new one",
        ));
    };
    start_session(
        db,
        site,
        &name,
        &format!("a link (from {})", request.ip),
        now,
    )
}

/// A new session for `name`, who signed in with `how`: the answer, with
/// its cookie.
pub(super) fn start_session(
    db: &mut impl Db,
    site: &Site,
    name: &str,
    how: &str,
    now: u64,
) -> Result<Response> {
    let token = token();
    let mut csrf = [0u8; 32];
    rand::fill(&mut csrf).expect("system randomness unavailable");
    let session = AdminSession {
        name: name.to_owned(),
        csrf: csrf.to_vec(),
        created: now,
        seen: now,
    };
    db.tx(|tx| {
        tx.put_admin_session(&hash(&token), &session)?;
        tx.set_meta("admin_signed_in", &[1])
    })?;
    db.note(
        now,
        format!("{name} signed in to the web interface with {how}"),
    )?;
    let mut response = json(200, &serde_json::json!({}));
    response.cookies.push(site.session_cookie(&token));
    Ok(response)
}

/// Answer a request of the JSON API (`/admin/api/<path>`): all of them for
/// a session only, and those that change something with its CSRF token in
/// `X-CSRF-Token` too.
fn api(db: &mut impl Db, site: &Site, request: &Request, path: &str, now: u64) -> Result<Response> {
    let post = request.method == "POST";
    // from our own pages only: the app's requests always say where from
    if post && !site.same_origin(request) {
        return Ok(api_error(
            403,
            "the request didn't come from this server's page",
        ));
    }
    match (path, post) {
        ("login", true) => return login(db, site, request, now),
        ("passkey-login/begin", true) => {
            return passkeys::login_begin(db, site, request, now);
        }
        ("passkey-login/finish", true) => return passkeys::login_finish(db, site, request, now),
        _ => {}
    }
    let Some((hash, session)) = session(db, site, request, now)? else {
        return Ok(api_error(401, "not signed in"));
    };
    if post {
        let csrf = request
            .csrf
            .as_deref()
            .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
            .unwrap_or_default();
        if constant_time::verify_slices_are_equal(&csrf, &session.csrf).is_err() {
            return Ok(api_error(403, "the request has no valid CSRF token"));
        }
    }
    Ok(match (path, post) {
        ("session", false) => {
            let configured = db.tx(|tx| Ok(tx.meta("settings")?.is_some()))?;
            json(
                200,
                &serde_json::json!({
                    "name": session.name,
                    "csrf": URL_SAFE_NO_PAD.encode(&session.csrf),
                    "configured": configured,
                }),
            )
        }
        // `url` only if --url gives it: then the setup takes that one
        ("setup", false) => json(
            200,
            &serde_json::json!({ "networks": settings::suggested_networks(), "url": site.url }),
        ),
        ("setup", true) => {
            #[derive(serde::Deserialize)]
            struct Setup {
                name: String,
                #[serde(default)]
                url: String,
                networks: Vec<String>,
            }
            let Ok(setup) = serde_json::from_slice::<Setup>(&request.body) else {
                return Ok(api_error(400, "malformed request"));
            };
            let url = site.url.unwrap_or(&setup.url);
            let (network, ca, key) = match settings::new_network(&setup.name, url, setup.networks) {
                Ok(new) => new,
                Err(e) => return Ok(api_error(400, &e.to_string())),
            };
            let done = db.tx(|tx| {
                if tx.meta("settings")?.is_some() {
                    return Ok(false);
                }
                let failed = |e: std::io::Error| StoreError::new(e);
                settings::store_settings(tx, &network, &ca).map_err(failed)?;
                settings::store_ca(tx, &ca, &key).map_err(failed)?;
                // the other links the log shows (restarts, other replicas)
                // would sign in as admins from now on
                tx.delete_admin_links(SETUP_NAME)?;
                Ok(true)
            })?;
            if !done {
                return Ok(api_error(409, "the network is set up already"));
            }
            db.note(
                now,
                format!(
                    "{} set the network up: CA {:?} (fingerprint {}), URL {}, networks {}",
                    session.name,
                    ca.name.as_deref().unwrap_or_default(),
                    crate::enroll::message::hex(&ca.public_key.fingerprint()),
                    network.url,
                    network.networks.join(", ")
                ),
            )?;
            json(200, &serde_json::json!({}))
        }
        ("status", false) => match site.status {
            Some(status) => json(200, status),
            None => api_error(503, "no status yet"),
        },
        ("logout", true) => {
            db.tx(|tx| tx.delete_admin_session(&hash))?;
            db.note(
                now,
                format!("{} signed out of the web interface", session.name),
            )?;
            let mut response = json(200, &serde_json::json!({}));
            response.cookies.push(site.clear_cookie());
            response
        }
        ("passkeys", false) => passkeys::list(db, site, &session)?,
        ("passkeys/register/begin", true) => {
            passkeys::register_begin(db, site, &session, request, now)?
        }
        ("passkeys/register/finish", true) => {
            passkeys::register_finish(db, site, &session, request, now)?
        }
        ("passkeys/remove", true) => passkeys::remove(db, &session, &hash, request, now)?,
        ("sign-in", false) => sign_in_settings(db, site)?,
        ("sign-in", true) => set_sign_in(db, &session, request, now)?,
        ("routes", false) => routes(db)?,
        ("routes", true) => set_routes(db, &session, request, now)?,
        ("segments", false) => segments(db)?,
        ("segments", true) => set_segments(db, &session, request, now)?,
        ("names", false) => names(db)?,
        ("names", true) => set_names(db, &session, request, now)?,
        _ => match db.network() {
            None => api_error(409, "the network isn't set up yet"),
            Some(network) => manage(network, &session, request, path, post, now)?,
        },
    })
}

/// Signing users in with OpenID Connect: the settings (without the client
/// secret), what to register at the provider, the invite without a code,
/// and whether the provider is ready.
fn sign_in_settings(db: &mut impl Db, site: &Site) -> Result<Response> {
    let Some((network, ca, _)) = db.tx(|tx| settings::load(tx).map_err(StoreError::new))? else {
        return Ok(api_error(409, "the network isn't set up yet"));
    };
    let url = site.url.unwrap_or(&network.url).trim_end_matches('/');
    let oidc = network.oidc.as_ref().map(|oidc| {
        serde_json::json!({
            "issuer": oidc.issuer,
            "client_id": oidc.client_id,
            "allowed_domains": oidc.allowed_domains,
            "allowed_groups": oidc.allowed_groups,
            "groups": oidc.groups,
            "groups_claim": oidc.groups_claim,
            "check_interval": oidc.check_interval,
        })
    });
    let invite = network.oidc.as_ref().map(|_| {
        crate::enroll::message::Invite {
            server: url.to_owned(),
            ca: Some(ca.public_key.fingerprint()),
            code: None,
            machine: false,
        }
        .encode()
    });
    Ok(json(
        200,
        &serde_json::json!({
            "oidc": oidc,
            "redirect_uri": format!("{url}/oidc/callback"),
            "invite": invite,
            "state": site.sign_in,
        }),
    ))
}

/// Set signing in up, change it, or turn it off (`{"off": true}`).
fn set_sign_in(
    db: &mut impl Db,
    session: &AdminSession,
    request: &Request,
    now: u64,
) -> Result<Response> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SignIn {
        #[serde(default)]
        off: bool,
        #[serde(default)]
        issuer: String,
        #[serde(default)]
        client_id: String,
        /// Empty: the one stored.
        #[serde(default)]
        client_secret: String,
        #[serde(default)]
        allowed_domains: Vec<String>,
        #[serde(default)]
        allowed_groups: Vec<String>,
        #[serde(default)]
        groups: Vec<String>,
        #[serde(default)]
        groups_claim: String,
        #[serde(default)]
        check_interval: String,
    }
    let Ok(new) = serde_json::from_slice::<SignIn>(&request.body) else {
        return Ok(api_error(400, "malformed request"));
    };
    let list = |items: Vec<String>| -> Vec<String> {
        items
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    };
    let oidc = if new.off {
        None
    } else {
        let defaults = crate::enroll::oidc::OidcConfig::default();
        let config = crate::enroll::oidc::OidcConfig {
            // exactly as in the discovery document (some end with /)
            issuer: new.issuer.trim().to_owned(),
            client_id: new.client_id.trim().to_owned(),
            client_secret: Some(new.client_secret.trim().to_owned()).filter(|s| !s.is_empty()),
            client_secret_file: None,
            scopes: defaults.scopes,
            groups_claim: Some(new.groups_claim.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or(defaults.groups_claim),
            allowed_groups: list(new.allowed_groups),
            allowed_domains: list(new.allowed_domains)
                .into_iter()
                .map(|d| d.to_ascii_lowercase())
                .collect(),
            groups: list(new.groups),
            check_interval: Some(new.check_interval.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or(defaults.check_interval),
        };
        if let Err(e) = config.check() {
            return Ok(api_error(400, &e));
        }
        Some(config)
    };
    let done = db.tx(|tx| {
        let Some((mut network, ca, _)) = settings::load(tx).map_err(StoreError::new)? else {
            return Ok(Err("the network isn't set up yet".to_owned()));
        };
        let mut oidc = oidc.clone();
        if let Some(config) = &mut oidc {
            // the stored secret, unless there's a new one; not for another
            // issuer, which would get to see it
            if config.client_secret.is_none() {
                config.client_secret = network
                    .oidc
                    .as_ref()
                    .filter(|o| o.issuer == config.issuer)
                    .and_then(|o| o.client_secret.clone());
            }
            if config.client_secret.is_none() {
                return Ok(Err(
                    "the client secret is missing (another issuer needs it again)".to_owned(),
                ));
            }
            // users are the provider's: another one's could have the same IDs
            if let Some(stored) = tx.meta("oidc_issuer")?
                && stored != config.issuer.as_bytes()
            {
                let users = tx
                    .devices()?
                    .iter()
                    .any(|(_, d)| d.user.is_some() && !d.removed);
                if users {
                    return Ok(Err(format!(
                        "devices of users who signed in with {:?} are enrolled: they'd be \
                         another provider's users. Remove them first, or keep the issuer",
                        String::from_utf8_lossy(&stored)
                    )));
                }
            }
            tx.set_meta("oidc_issuer", config.issuer.as_bytes())?;
        } else {
            tx.set_meta("oidc_client_secret", b"")?;
        }
        network.oidc = oidc;
        settings::store_settings(tx, &network, &ca).map_err(StoreError::new)?;
        Ok(Ok(()))
    })?;
    if let Err(e) = done {
        return Ok(api_error(409, &e));
    }
    let text = match &oidc {
        Some(config) => format!(
            "{} set signing in up with {} (client {})",
            session.name, config.issuer, config.client_id
        ),
        None => format!("{} turned signing in off", session.name),
    };
    db.note(now, text)?;
    Ok(json(200, &serde_json::json!({})))
}

/// The network's routes (`[[routes]]`), each with the machines that serve
/// it (none: the server's lighthouses), and whether it's a default route or
/// public: devices point that out.
fn routes(db: &mut impl Db) -> Result<Response> {
    let Some((network, _, _)) = db.tx(|tx| settings::load(tx).map_err(StoreError::new))? else {
        return Ok(api_error(409, "the network isn't set up yet"));
    };
    let routes: Vec<_> = network
        .routes
        .iter()
        .map(|r| {
            let prefix = r.prefix.parse::<Prefix>().ok();
            serde_json::json!({
                "prefix": r.prefix,
                "groups": r.groups,
                "gateways": r.gateways,
                "default": prefix.is_some_and(|p| p.len() == 0),
                "public": prefix.is_some_and(|p| !crate::enroll::message::is_private(p)),
            })
        })
        .collect();
    Ok(json(200, &serde_json::json!({ "routes": routes })))
}

/// Replace the network's routes. The server takes them at once (see
/// `reference::run`): devices get them with their next bundle, as do the
/// machines that serve them, and the lighthouse reloads (or restarts, for
/// its first route or after its last one).
fn set_routes(
    db: &mut impl Db,
    session: &AdminSession,
    request: &Request,
    now: u64,
) -> Result<Response> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Routes {
        routes: Vec<settings::RouteSetting>,
    }
    let Ok(new) = serde_json::from_slice::<Routes>(&request.body) else {
        return Ok(api_error(400, "malformed request"));
    };
    let mut routes = Vec::with_capacity(new.routes.len());
    for route in new.routes {
        let prefix = route.prefix.trim();
        if prefix.parse::<Prefix>().is_err() {
            return Ok(api_error(
                400,
                &format!("{prefix:?} isn't a prefix, e.g. 192.168.1.0/24"),
            ));
        }
        let groups = match clean_groups(&route.groups) {
            Ok(groups) => groups,
            Err(e) => return Ok(api_error(400, &format!("{prefix}: {e}"))),
        };
        routes.push(settings::RouteSetting {
            prefix: prefix.to_owned(),
            groups,
            gateways: route.gateways,
        });
    }
    let names = match gateways(db, &routes)? {
        Ok(names) => names,
        Err(e) => return Ok(api_error(400, &e)),
    };
    if let Err(e) = change_settings(db, |network| network.routes.clone_from(&routes))? {
        return Ok(api_error(400, &e));
    }
    let list: Vec<String> = routes
        .iter()
        .zip(&names)
        .map(|(r, gateways)| {
            let through = match gateways.is_empty() {
                true => String::new(),
                false => format!(" through {}", gateways.join(", then ")),
            };
            match r.groups.is_empty() {
                true => format!("{}{through}", r.prefix),
                false => format!("{} ({}){through}", r.prefix, r.groups.join(", ")),
            }
        })
        .collect();
    let text = match list.is_empty() {
        true => format!("{} removed the routes", session.name),
        false => format!("{} set the routes: {}", session.name, list.join("; ")),
    };
    db.note(now, text)?;
    Ok(json(200, &serde_json::json!({})))
}

/// The names of the machines the `routes` go through, for each route (none:
/// the server's lighthouses). A new one has to be a machine that can serve
/// a network; Err if it can't. Those that routes went through before are
/// left alone: removing a device doesn't stand in the way of other changes.
fn gateways(
    db: &mut impl Db,
    routes: &[settings::RouteSetting],
) -> Result<std::result::Result<Vec<Vec<String>>, String>> {
    if routes.iter().all(|r| r.gateways.is_empty()) {
        return Ok(Ok(vec![Vec::new(); routes.len()]));
    }
    db.tx(|tx| {
        let before: Vec<DeviceId> = settings::load(tx)
            .map_err(StoreError::new)?
            .map(|(network, _, _)| network.routes)
            .unwrap_or_default()
            .iter()
            .flat_map(|r| r.gateways().unwrap_or_default())
            .collect();
        let mut names = Vec::with_capacity(routes.len());
        for route in routes {
            let ids = match route.gateways() {
                Ok(ids) => ids,
                Err(e) => return Ok(Err(format!("{}: {e}", route.prefix))),
            };
            let mut through = Vec::with_capacity(ids.len());
            for id in ids {
                let device = tx.device(&id)?;
                let name = device.as_ref().map_or_else(|| hex(&id), |d| d.name.clone());
                if !before.contains(&id) {
                    let wrong = match &device {
                        None => Some("there's no such device"),
                        Some(d) if d.removed => Some("it's removed"),
                        Some(d) if !d.machine => Some("only machines can serve networks"),
                        // the proxy that needs nothing set up on the machine
                        // is there on Linux only (see `node::gateway`)
                        Some(d) if d.platform != "linux" => Some("only machines on Linux can"),
                        Some(_) => None,
                    };
                    if let Some(wrong) = wrong {
                        return Ok(Err(format!("{}: through {name}: {wrong}", route.prefix)));
                    }
                }
                through.push(name);
            }
            names.push(through);
        }
        Ok(Ok(names))
    })
}

/// Store the network's settings with `change` applied, if they'll do:
/// checked as the server will. Err with what's wrong. The server takes them
/// once the request is answered (see `reference::run`).
fn change_settings(
    db: &mut impl Db,
    change: impl Fn(&mut settings::NetworkSettings),
) -> Result<std::result::Result<(), String>> {
    db.tx(|tx| {
        let Some((mut network, ca, _)) = settings::load(tx).map_err(StoreError::new)? else {
            return Ok(Err("the network isn't set up yet".to_owned()));
        };
        change(&mut network);
        if let Err(e) = network.settings(ca.clone()) {
            return Ok(Err(e.to_string()));
        }
        settings::store_settings(tx, &network, &ca).map_err(StoreError::new)?;
        Ok(Ok(()))
    })
}

/// The network's segments (`[[segments]]`).
fn segments(db: &mut impl Db) -> Result<Response> {
    let Some((network, _, _)) = db.tx(|tx| settings::load(tx).map_err(StoreError::new))? else {
        return Ok(api_error(409, "the network isn't set up yet"));
    };
    let max_nodes = crate::enroll::segments::MAX_NODES;
    Ok(json(
        200,
        &serde_json::json!({ "segments": network.segments, "max_nodes": max_nodes }),
    ))
}

/// Replace the network's segments. The server takes them at once (see
/// `reference::run`): devices in them get what they carry with their next
/// bundle. One that devices are in can't be removed (nor renamed, which
/// is the same): their certificates list it.
fn set_segments(
    db: &mut impl Db,
    session: &AdminSession,
    request: &Request,
    now: u64,
) -> Result<Response> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Segments {
        segments: Vec<settings::SegmentSetting>,
    }
    let Ok(new) = serde_json::from_slice::<Segments>(&request.body) else {
        return Ok(api_error(400, "malformed request"));
    };
    let segments: Vec<settings::SegmentSetting> = new
        .segments
        .into_iter()
        .map(|s| settings::SegmentSetting {
            name: s.name.trim().to_owned(),
            forward: s.forward.iter().map(|f| f.trim().to_owned()).collect(),
        })
        .collect();
    let used = db.tx(|tx| {
        let devices = tx.devices()?.into_iter().filter(|(_, d)| !d.removed);
        Ok(devices
            .flat_map(|(_, d)| d.segments)
            .find(|name| !segments.iter().any(|s| s.name == *name)))
    })?;
    if let Some(name) = used {
        return Ok(api_error(
            409,
            &format!("segment {name:?}: take its devices out first"),
        ));
    }
    if let Err(e) = change_settings(db, |network| network.segments.clone_from(&segments))? {
        return Ok(api_error(400, &e));
    }
    let list: Vec<String> = segments
        .iter()
        .map(|s| format!("{} ({})", s.name, s.forward.join(", ")))
        .collect();
    let text = match list.is_empty() {
        true => format!("{} removed the segments", session.name),
        false => format!("{} set the segments: {}", session.name, list.join("; ")),
    };
    db.note(now, text)?;
    Ok(json(200, &serde_json::json!({})))
}

/// The zone of the devices' names in DNS (`[dns] zone`): null if they have
/// none.
fn names(db: &mut impl Db) -> Result<Response> {
    let Some((network, _, _)) = db.tx(|tx| settings::load(tx).map_err(StoreError::new))? else {
        return Ok(api_error(409, "the network isn't set up yet"));
    };
    let zone = Some(network.dns.zone).filter(|z| !z.is_empty());
    Ok(json(200, &serde_json::json!({ "zone": zone })))
}

/// Set the zone of the devices' names; null turns names off.
fn set_names(
    db: &mut impl Db,
    session: &AdminSession,
    request: &Request,
    now: u64,
) -> Result<Response> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Names {
        zone: Option<String>,
    }
    let Ok(new) = serde_json::from_slice::<Names>(&request.body) else {
        return Ok(api_error(400, "malformed request"));
    };
    let zone = match new.zone {
        None => String::new(),
        Some(zone) => {
            let zone = zone.trim().trim_matches('.').to_ascii_lowercase();
            if zone.is_empty() {
                return Ok(api_error(400, "the zone is missing"));
            }
            zone
        }
    };
    if let Err(e) = change_settings(db, |network| network.dns.zone.clone_from(&zone))? {
        return Ok(api_error(400, &e));
    }
    let text = match zone.is_empty() {
        true => format!("{} turned the devices' names in DNS off", session.name),
        false => format!(
            "{} set the zone of the devices' names: {zone}",
            session.name
        ),
    };
    db.note(now, text)?;
    Ok(json(200, &serde_json::json!({})))
}

/// The API to manage the network, once it's set up.
fn manage(
    network: &mut dyn Network,
    session: &AdminSession,
    request: &Request,
    path: &str,
    post: bool,
    now: u64,
) -> Result<Response> {
    Ok(match (path, post) {
        ("devices", false) => {
            let devices: Vec<_> = network
                .devices()?
                .into_iter()
                .map(|d| {
                    serde_json::json!({
                        "id": hex(&d.id),
                        "name": d.name,
                        "platform": d.platform,
                        "user": d.user,
                        "addresses": d.addresses.iter().map(ToString::to_string).collect::<Vec<_>>(),
                        "groups": d.groups,
                        "hostnames": d.hostnames,
                        "segments": d.segments,
                        "not_after": d.not_after,
                        "renewed_at": d.renewed_at,
                        "removed": d.removed,
                        "managed": d.managed,
                        "machine": d.machine,
                        "rules": d.rules.iter().map(RuleSetting::new).collect::<Vec<_>>(),
                        "up_to_date": d.up_to_date,
                    })
                })
                .collect();
            let zone = network.hostname_zone();
            json(
                200,
                &serde_json::json!({ "devices": devices, "now": now, "zone": zone }),
            )
        }
        ("devices/remove", true) => {
            #[derive(serde::Deserialize)]
            struct Remove {
                id: String,
            }
            let Some(id) = serde_json::from_slice::<Remove>(&request.body)
                .ok()
                .and_then(|r| crate::enroll::message::parse_hex_bytes(&r.id))
                .and_then(|id| DeviceId::try_from(id.as_slice()).ok())
            else {
                return Ok(api_error(400, "malformed request"));
            };
            let Some(device) = network.devices()?.into_iter().find(|d| d.id == id) else {
                return Ok(api_error(404, "no such device"));
            };
            if device.removed {
                return Ok(api_error(409, "removed already"));
            }
            if device.managed {
                return Ok(api_error(
                    409,
                    "it's a server's own lighthouse: start that server without --lighthouse",
                ));
            }
            network.remove(id, now)?;
            network.note(now, format!("{} removed {}", session.name, device.name))?;
            json(200, &serde_json::json!({}))
        }
        ("devices/groups", true) => {
            #[derive(serde::Deserialize)]
            struct Groups {
                id: String,
                groups: Vec<String>,
            }
            let Some((id, groups)) = serde_json::from_slice::<Groups>(&request.body)
                .ok()
                .and_then(|g| {
                    let id = crate::enroll::message::parse_hex_bytes(&g.id)?;
                    Some((DeviceId::try_from(id.as_slice()).ok()?, g.groups))
                })
            else {
                return Ok(api_error(400, "malformed request"));
            };
            match network.set_groups(id, groups, &session.name, now)? {
                Ok(()) => json(200, &serde_json::json!({})),
                Err(e) => api_error(409, &e),
            }
        }
        ("devices/hostnames", true) => {
            #[derive(serde::Deserialize)]
            struct Hostnames {
                id: String,
                /// Besides the device's own name.
                hostnames: Vec<String>,
            }
            let Some((id, hostnames)) = serde_json::from_slice::<Hostnames>(&request.body)
                .ok()
                .and_then(|h| {
                    let id = crate::enroll::message::parse_hex_bytes(&h.id)?;
                    Some((DeviceId::try_from(id.as_slice()).ok()?, h.hostnames))
                })
            else {
                return Ok(api_error(400, "malformed request"));
            };
            match network.set_hostnames(id, hostnames, &session.name, now)? {
                Ok(()) => json(200, &serde_json::json!({})),
                Err(e) => api_error(409, &e),
            }
        }
        ("devices/segments", true) => {
            #[derive(serde::Deserialize)]
            struct Segments {
                id: String,
                segments: Vec<String>,
            }
            let Some((id, segments)) = serde_json::from_slice::<Segments>(&request.body)
                .ok()
                .and_then(|s| {
                    let id = crate::enroll::message::parse_hex_bytes(&s.id)?;
                    Some((DeviceId::try_from(id.as_slice()).ok()?, s.segments))
                })
            else {
                return Ok(api_error(400, "malformed request"));
            };
            match network.set_segments(id, segments, &session.name, now)? {
                Ok(()) => json(200, &serde_json::json!({})),
                Err(e) => api_error(409, &e),
            }
        }
        ("devices/rules", true) => {
            #[derive(serde::Deserialize)]
            struct Rules {
                id: String,
                rules: Vec<RuleSetting>,
            }
            let Some((id, rules)) = serde_json::from_slice::<Rules>(&request.body)
                .ok()
                .and_then(|r| {
                    let id = crate::enroll::message::parse_hex_bytes(&r.id)?;
                    Some((DeviceId::try_from(id.as_slice()).ok()?, r.rules))
                })
            else {
                return Ok(api_error(400, "malformed request"));
            };
            match network.set_rules(id, rules, &session.name, now)? {
                Ok(()) => json(200, &serde_json::json!({})),
                Err(e) => api_error(409, &e),
            }
        }
        ("codes", true) => {
            let Ok(code) = serde_json::from_slice::<NewCode>(&request.body) else {
                return Ok(api_error(400, "malformed request"));
            };
            let name = code.name.trim().to_owned();
            let what = if code.machine { "machine " } else { "" };
            match network.create_code(code, now)? {
                Ok(invite) => {
                    network.note(
                        now,
                        format!("{} made an enrollment code for {what}{name}", session.name),
                    )?;
                    json(200, &serde_json::json!({ "invite": invite }))
                }
                Err(e) => api_error(400, &e),
            }
        }
        ("audit", false) => {
            let entries: Vec<_> = network
                .audit_log(MAX_AUDIT)?
                .into_iter()
                .rev()
                .map(|(at, text)| serde_json::json!({ "at": at, "text": text }))
                .collect();
            json(200, &serde_json::json!({ "entries": entries }))
        }
        _ => api_error(404, "no such API"),
    })
}

/// Audit log entries the web interface shows at most.
const MAX_AUDIT: usize = 500;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::weft_enroll::{
        cert::TrustAnchor,
        message::{Answer, Body},
        server::testing::{self, Fake},
        sign::SigningKey,
    };

    /// weft-enroll's test server, on this database.
    fn test_server() -> (Server<Fake>, TrustAnchor) {
        crate::weft_enroll::server::testing::server_on(SigningKey::generate(), Store::memory())
    }

    #[test]
    fn origins() {
        for (url, origin) in [
            ("https://weft.example.com", "https://weft.example.com"),
            ("https://weft.example.com/", "https://weft.example.com"),
            (
                "https://weft.example.com:8443/x/y",
                "https://weft.example.com:8443",
            ),
            ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
        ] {
            assert_eq!(super::origin(url), origin);
        }
    }

    /// Review of Dec 23: behind a reverse proxy without --forwarded, the
    /// session's cookie had no `Secure`, and not the `__Host-` name.
    #[test]
    fn cookies_are_secure_as_the_url_says() {
        for (url, otherwise, secure) in [
            (Some("https://weft.example.com"), false, true),
            (Some("https://weft.example.com"), true, true),
            // (for tests: browsers send no `Secure` cookie there)
            (Some("http://127.0.0.1:8080"), true, false),
            (None, true, true),
            (None, false, false),
        ] {
            assert_eq!(super::secure(url, otherwise), secure, "{url:?}");
            let site = Site {
                url,
                secure: super::secure(url, otherwise),
                status: None,
                sign_in: None,
            };
            let cookie = site.session_cookie("t");
            assert_eq!(cookie.contains("; Secure"), secure, "{cookie}");
            assert_eq!(cookie.starts_with("__Host-weft-admin=t;"), secure);
        }
    }

    #[test]
    fn origins_before_the_setup() {
        let site = Site {
            url: None,
            secure: true,
            status: None,
            sign_in: None,
        };
        let mut request = request("POST", "/admin/api/login", "", None);
        request.host = Some("weft.example.com:8443".into());
        for (origin, same) in [
            (Some("https://weft.example.com:8443"), true),
            (Some("https://evil.example"), false),
            (Some("https://weft.example.com"), false),
            (None, false),
        ] {
            request.origin = origin.map(str::to_owned);
            assert_eq!(site.same_origin(&request), same, "{origin:?}");
        }
        request.origin = Some("https://weft.example.com:8443".into());
        request.host = None;
        assert!(!site.same_origin(&request));
    }

    #[test]
    fn names() {
        assert!(valid_name("alice"));
        assert!(!valid_name(" "));
        assert!(!valid_name("a\nb"));
        assert!(!valid_name(&"a".repeat(MAX_NAME + 1)));
    }

    fn request(method: &str, target: &str, body: &str, cookie: Option<&str>) -> Request {
        Request {
            method: method.into(),
            target: target.into(),
            body: body.as_bytes().to_vec(),
            ip: "192.0.2.9".parse().unwrap(),
            cookie: cookie.map(str::to_owned),
            origin: Some(URL.into()),
            host: Some("weft.example.com".into()),
            csrf: None,
        }
    }

    const URL: &str = "https://weft.example.com";

    /// The session cookie a response sets, as a browser sends it back.
    fn session_cookie(response: &Response) -> String {
        response.cookies[0].split(';').next().unwrap().to_owned()
    }

    fn csrf(session: &Response) -> String {
        let value: serde_json::Value = serde_json::from_slice(&session.body).unwrap();
        value["csrf"].as_str().unwrap().to_owned()
    }

    #[test]
    fn sign_in_and_out() {
        let (mut server, _) = test_server();
        let site = Site {
            url: Some(URL),
            secure: true,
            status: None,
            sign_in: None,
        };
        let link = create_link(&mut server, URL, "alice", 1000).unwrap();
        let token = link
            .strip_prefix("https://weft.example.com/admin/login#")
            .unwrap();
        // the app's page
        let page = handle(
            &mut server,
            &site,
            &request("GET", "/admin/login", "", None),
            1000,
        );
        assert_eq!(page.content_type, "text/html; charset=utf-8");

        // from elsewhere: refused, and the link still works
        let mut foreign = request(
            "POST",
            "/admin/api/login",
            &format!(r#"{{"token": "{token}"}}"#),
            None,
        );
        foreign.origin = Some("https://evil.example".into());
        assert_eq!(handle(&mut server, &site, &foreign, 1000).status, 403);
        foreign.origin = None;
        assert_eq!(handle(&mut server, &site, &foreign, 1000).status, 403);

        let login = request(
            "POST",
            "/admin/api/login",
            &format!(r#"{{"token": "{token}"}}"#),
            None,
        );
        let response = handle(&mut server, &site, &login, 1001);
        assert_eq!(response.status, 200);
        let cookie = session_cookie(&response);
        assert!(cookie.starts_with("__Host-weft-admin="));
        assert!(response.cookies[0].contains("HttpOnly; SameSite=Strict"));
        assert!(response.cookies[0].ends_with("; Secure"));
        // once only
        assert_eq!(handle(&mut server, &site, &login, 1002).status, 403);

        let page = handle(
            &mut server,
            &site,
            &request("GET", "/admin/api/session", "", Some(&cookie)),
            1003,
        );
        assert_eq!(page.status, 200);
        assert!(String::from_utf8_lossy(&page.body).contains("\"name\":\"alice\""));
        assert_eq!(
            handle(
                &mut server,
                &site,
                &request("GET", "/admin/api/session", "", None),
                1003
            )
            .status,
            401
        );

        // signing out takes the session's CSRF token
        let out = |csrf: &str| {
            let mut r = request("POST", "/admin/api/logout", "{}", Some(&cookie));
            r.csrf = Some(csrf.into());
            r
        };
        assert_eq!(handle(&mut server, &site, &out("AAAA"), 1004).status, 403);
        let response = handle(&mut server, &site, &out(&csrf(&page)), 1004);
        assert_eq!(response.status, 200);
        assert!(response.cookies[0].contains("Max-Age=0"));
        assert_eq!(
            handle(
                &mut server,
                &site,
                &request("GET", "/admin/api/session", "", Some(&cookie)),
                1005
            )
            .status,
            401
        );
        let audit = server.audit_log(10).unwrap();
        assert!(
            audit
                .iter()
                .any(|(_, t)| t == "alice signed out of the web interface")
        );
    }

    #[test]
    fn serves_the_app() {
        let (mut server, _) = test_server();
        let site = Site {
            url: Some(URL),
            secure: true,
            status: None,
            sign_in: None,
        };
        let get = |server: &mut Server<_>, path: &str| {
            handle(server, &site, &request("GET", path, "", None), 1000)
        };
        // index.html for the app's own paths, uncached
        let index = get(&mut server, "/admin/devices");
        assert_eq!(index.status, 200);
        assert_eq!(index.content_type, "text/html; charset=utf-8");
        assert_eq!(index.cache, None);
        let html = String::from_utf8(index.body).unwrap();
        let script = html
            .split("src=\"/admin/")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let asset = get(&mut server, &format!("/admin/{script}"));
        assert_eq!(asset.status, 200);
        assert_eq!(asset.content_type, "text/javascript; charset=utf-8");
        assert!(asset.cache.unwrap().contains("immutable"));
        assert_eq!(get(&mut server, "/admin/assets/nothing.js").status, 404);
        assert_eq!(get(&mut server, "/admin/api/nothing").status, 401);
    }

    /// Sign in at `db`: the session's cookie and CSRF token.
    fn sign_in(db: &mut impl Db, site: &Site, now: u64) -> (String, String) {
        let link = create_link(db, "", "alice", now).unwrap();
        let token = link.rsplit('#').next().unwrap();
        let login = request(
            "POST",
            "/admin/api/login",
            &format!(r#"{{"token": "{token}"}}"#),
            None,
        );
        let cookie = session_cookie(&handle(db, site, &login, now));
        let session = handle(
            db,
            site,
            &request("GET", "/admin/api/session", "", Some(&cookie)),
            now,
        );
        (cookie, csrf(&session))
    }

    fn api_post(path: &str, body: &str, cookie: &str, csrf: &str) -> Request {
        let mut r = request("POST", &format!("/admin/api/{path}"), body, Some(cookie));
        r.csrf = Some(csrf.into());
        r
    }

    fn body(response: &Response) -> serde_json::Value {
        serde_json::from_slice(&response.body).unwrap()
    }

    #[test]
    fn sets_the_network_up() {
        let mut store = Store::memory();
        let site = Site {
            url: None,
            secure: true,
            status: None,
            sign_in: None,
        };
        let (cookie, csrf) = sign_in(&mut store, &site, 1000);
        let get = |store: &mut Store, path: &str| {
            handle(
                store,
                &site,
                &request("GET", &format!("/admin/api/{path}"), "", Some(&cookie)),
                1001,
            )
        };
        assert_eq!(body(&get(&mut store, "session"))["configured"], false);
        let networks = body(&get(&mut store, "setup"))["networks"].clone();
        assert_eq!(networks.as_array().unwrap().len(), 2);
        // nothing to manage yet
        assert_eq!(get(&mut store, "devices").status, 409);
        let setup = |name: &str, url: &str| {
            serde_json::json!({ "name": name, "url": url, "networks": networks }).to_string()
        };
        // checked: an http URL that isn't loopback
        let bad = handle(
            &mut store,
            &site,
            &api_post(
                "setup",
                &setup("net", "http://weft.example.com"),
                &cookie,
                &csrf,
            ),
            1001,
        );
        assert_eq!(bad.status, 400, "{}", String::from_utf8_lossy(&bad.body));
        let ok = handle(
            &mut store,
            &site,
            &api_post("setup", &setup("net", URL), &cookie, &csrf),
            1002,
        );
        assert_eq!(ok.status, 200, "{}", String::from_utf8_lossy(&ok.body));
        assert_eq!(body(&get(&mut store, "session"))["configured"], true);
        // once only
        let again = handle(
            &mut store,
            &site,
            &api_post("setup", &setup("other", URL), &cookie, &csrf),
            1003,
        );
        assert_eq!(again.status, 409);
        let tx = store.begin().unwrap();
        let (settings, ca, _) = settings::load(&tx).unwrap().unwrap();
        assert_eq!(settings.url, URL);
        assert_eq!(ca.name.as_deref(), Some("net"));
    }

    #[test]
    fn sets_the_routes() {
        let mut store = Store::memory();
        let site = Site {
            url: Some(URL),
            secure: true,
            status: None,
            sign_in: None,
        };
        let (cookie, csrf) = sign_in(&mut store, &site, 1000);
        let post = |store: &mut Store, path: &str, body: serde_json::Value| {
            handle(
                store,
                &site,
                &api_post(path, &body.to_string(), &cookie, &csrf),
                1002,
            )
        };
        let get = |store: &mut Store| {
            body(&handle(
                store,
                &site,
                &request("GET", "/admin/api/routes", "", Some(&cookie)),
                1003,
            ))
        };
        let routes = |list: serde_json::Value| serde_json::json!({ "routes": list });
        let setup = serde_json::json!({ "name": "net", "networks": ["fd00::/64", "10.42.0.0/24"] });
        assert_eq!(
            post(&mut store, "routes", routes(serde_json::json!([]))).status,
            400
        );
        // a setup link another replica logged
        let link = create_link(&mut store, URL, SETUP_NAME, 1001).unwrap();
        let token = link.rsplit('#').next().unwrap().to_owned();
        assert_eq!(post(&mut store, "setup", setup).status, 200);
        // works no more: setting up was what it was for
        let link = store.begin().unwrap().take_admin_link(&hash(&token), 1002);
        assert_eq!(link.unwrap(), None);
        assert_eq!(get(&mut store)["routes"], serde_json::json!([]));
        // checked as the server does
        for bad in [
            serde_json::json!([{ "prefix": "nonsense" }]),
            serde_json::json!([{ "prefix": "192.168.1.1/24" }]),
            serde_json::json!([{ "prefix": "10.42.0.128/25" }]),
            serde_json::json!([{ "prefix": "192.168.1.0/24", "groups": ["a,b"] }]),
            serde_json::json!([{ "prefix": "192.168.1.0/24", "via": "x" }]),
        ] {
            let response = post(&mut store, "routes", routes(bad.clone()));
            assert_eq!(response.status, 400, "{bad}");
        }
        let ok = post(
            &mut store,
            "routes",
            routes(serde_json::json!([
                { "prefix": " 192.168.1.0/24 ", "groups": ["staff", " ", "admins", "staff"] },
                { "prefix": "0.0.0.0/0" },
                { "prefix": "203.0.113.0/24" },
            ])),
        );
        assert_eq!(ok.status, 200, "{}", String::from_utf8_lossy(&ok.body));
        assert_eq!(
            get(&mut store)["routes"],
            serde_json::json!([
                { "prefix": "192.168.1.0/24", "groups": ["admins", "staff"], "gateways": [], "default": false, "public": false },
                { "prefix": "0.0.0.0/0", "groups": [], "gateways": [], "default": true, "public": true },
                { "prefix": "203.0.113.0/24", "groups": [], "gateways": [], "default": false, "public": true },
            ])
        );
        let tx = store.begin().unwrap();
        let (network, ca, _) = settings::load(&tx).unwrap().unwrap();
        assert_eq!(network.settings(ca).unwrap().routes.len(), 3);
        assert!(
            tx.audit_log(10)
                .unwrap()
                .iter()
                .any(|(_, text)| text.ends_with(
                    "set the routes: 192.168.1.0/24 (admins, staff); 0.0.0.0/0; 203.0.113.0/24"
                ))
        );
        drop(tx);
        assert_eq!(
            post(&mut store, "routes", routes(serde_json::json!([]))).status,
            200
        );
        assert_eq!(get(&mut store)["routes"], serde_json::json!([]));
    }

    #[test]
    fn sets_the_segments() {
        let (mut server, _) = test_server();
        let site = Site {
            url: Some(URL),
            secure: true,
            status: None,
            sign_in: None,
        };
        let (cookie, csrf) = sign_in(&mut server, &site, 1000);
        let post = |server: &mut Server<_>, path: &str, body: serde_json::Value| {
            handle(
                server,
                &site,
                &api_post(path, &body.to_string(), &cookie, &csrf),
                1001,
            )
            .status
        };
        let get = |server: &mut Server<_>, path: &str| {
            let request = request("GET", &format!("/admin/api/{path}"), "", Some(&cookie));
            body(&handle(server, &site, &request, 1002))
        };
        let define = |server: &mut Server<_>, list: serde_json::Value| {
            post(server, "segments", serde_json::json!({ "segments": list }))
        };
        let friends = serde_json::json!([
            { "name": "friends", "forward": ["224.0.0.167:53317", "10.42.0.255"] },
        ]);
        assert_eq!(define(&mut server, friends.clone()), 400);
        let code = serde_json::json!({ "name": "phone", "valid_for": 600 });
        let code: NewCode = serde_json::from_value(code).unwrap();
        let invite = Network::create_code(&mut server, code, 1000)
            .unwrap()
            .unwrap();
        let invite = crate::enroll::message::Invite::parse(&invite).unwrap();
        let enroll = Body::Enroll {
            name: "phone".into(),
            platform: "linux".into(),
            code: invite.code,
            machine: false,
        };
        let answer = testing::send(&mut server, &SigningKey::generate(), None, enroll, 1001);
        assert!(matches!(answer, Answer::Ok { .. }), "{answer:?}");
        let id = get(&mut server, "devices")["devices"][0]["id"].clone();
        let setup = serde_json::json!({ "name": "net", "networks": ["fd00::/64", "10.42.0.0/24"] });
        assert_eq!(post(&mut server, "setup", setup), 200);
        assert_eq!(
            get(&mut server, "segments")["segments"],
            serde_json::json!([])
        );
        for bad in [
            serde_json::json!([{ "name": "" }]),
            serde_json::json!([{ "name": "a/b" }]),
            serde_json::json!([{ "name": "a", "forward": ["192.0.2.1"] }]),
            serde_json::json!([{ "name": "a", "forward": ["nonsense"] }]),
            serde_json::json!([{ "name": "a" }, { "name": " a " }]),
            serde_json::json!([{ "name": "a", "groups": [] }]),
        ] {
            assert_eq!(define(&mut server, bad.clone()), 400, "{bad}");
        }
        assert_eq!(define(&mut server, friends.clone()), 200);
        assert_eq!(get(&mut server, "segments")["segments"], friends);

        // as `reference::run` does once the request is answered
        let mut settings = server.settings().clone();
        settings.segments = vec![crate::enroll::segments::Segment {
            name: "friends".into(),
            forward: vec!["224.0.0.167:53317".parse().unwrap()],
        }];
        server.set_settings(settings).unwrap().unwrap();
        let join = |server: &mut Server<_>, segments: &[&str]| {
            let request = serde_json::json!({ "id": id, "segments": segments });
            post(server, "devices/segments", request)
        };
        assert_eq!(join(&mut server, &["others"]), 409);
        assert_eq!(join(&mut server, &["friends"]), 200);
        let devices = get(&mut server, "devices")["devices"].clone();
        assert_eq!(devices[0]["segments"], serde_json::json!(["friends"]));
        // it can't go while a device is in it
        assert_eq!(define(&mut server, serde_json::json!([])), 409);
        assert_eq!(join(&mut server, &[]), 200);
        assert_eq!(define(&mut server, serde_json::json!([])), 200);
        assert_eq!(
            get(&mut server, "segments")["segments"],
            serde_json::json!([])
        );
    }

    #[test]
    fn sets_signing_in_up() {
        let mut store = Store::memory();
        let state = serde_json::json!({ "state": "off" });
        let site = Site {
            url: Some(URL),
            secure: true,
            status: None,
            sign_in: Some(&state),
        };
        let (cookie, csrf) = sign_in(&mut store, &site, 1000);
        let networks = settings::suggested_networks();
        let setup = serde_json::json!({ "name": "net", "networks": networks });
        let post = |store: &mut Store, path: &str, body: serde_json::Value| {
            handle(
                store,
                &site,
                &api_post(path, &body.to_string(), &cookie, &csrf),
                1002,
            )
        };
        let get = |store: &mut Store| {
            body(&handle(
                store,
                &site,
                &request("GET", "/admin/api/sign-in", "", Some(&cookie)),
                1003,
            ))
        };
        assert_eq!(post(&mut store, "setup", setup).status, 200);
        let off = get(&mut store);
        assert_eq!(off["oidc"], serde_json::Value::Null);
        assert_eq!(off["invite"], serde_json::Value::Null);
        assert_eq!(off["redirect_uri"], format!("{URL}/oidc/callback"));
        assert_eq!(off["state"]["state"], "off");
        let config = |issuer: &str, secret: &str| {
            serde_json::json!({
                "issuer": issuer,
                "client_id": "weft",
                "client_secret": secret,
                "allowed_domains": ["Example.com", " "],
            })
        };
        // checked; the first time with a secret
        let bad = post(&mut store, "sign-in", config("http://idp.example.com", "s"));
        assert_eq!(bad.status, 400);
        assert_eq!(
            post(
                &mut store,
                "sign-in",
                config("https://idp.example.com/", "")
            )
            .status,
            409
        );
        let ok = post(
            &mut store,
            "sign-in",
            config("https://idp.example.com/", "s3cret"),
        );
        assert_eq!(ok.status, 200, "{}", String::from_utf8_lossy(&ok.body));
        let on = get(&mut store);
        assert_eq!(on["oidc"]["issuer"], "https://idp.example.com/");
        assert_eq!(
            on["oidc"]["allowed_domains"],
            serde_json::json!(["example.com"])
        );
        assert_eq!(on["oidc"]["check_interval"], "1h");
        assert!(on["oidc"].get("client_secret").is_none());
        assert!(on["invite"].as_str().unwrap().starts_with("weft://enroll?"));
        assert!(!on["invite"].as_str().unwrap().contains("code="));
        // the secret kept when none is sent, but not for another issuer
        let secret = |store: &mut Store| {
            let tx = store.begin().unwrap();
            let (network, _, _) = settings::load(&tx).unwrap().unwrap();
            network.oidc.unwrap().client_secret
        };
        for (issuer, status) in [
            ("https://idp.example.com/", 200),
            ("https://other.example.com", 409),
        ] {
            let answer = post(&mut store, "sign-in", config(issuer, ""));
            assert_eq!(answer.status, status, "{issuer}");
            assert_eq!(secret(&mut store).as_deref(), Some("s3cret"));
        }
        // another issuer, without users
        let ok = post(
            &mut store,
            "sign-in",
            config("https://other.example.com", "other"),
        );
        assert_eq!(ok.status, 200, "{}", String::from_utf8_lossy(&ok.body));
        {
            let tx = store.begin().unwrap();
            let (network, _, _) = settings::load(&tx).unwrap().unwrap();
            let oidc = network.oidc.unwrap();
            assert_eq!(oidc.client_secret.as_deref(), Some("other"));
            assert_eq!(
                tx.meta("oidc_issuer").unwrap().unwrap(),
                b"https://other.example.com"
            );
        }
        assert_eq!(
            post(&mut store, "sign-in", serde_json::json!({ "off": true })).status,
            200
        );
        assert_eq!(get(&mut store)["oidc"], serde_json::Value::Null);
        // on again: the secret is gone with it
        assert_eq!(
            post(
                &mut store,
                "sign-in",
                config("https://other.example.com", "")
            )
            .status,
            409
        );
        let audit: Vec<_> = {
            let tx = store.begin().unwrap();
            tx.audit_log(10)
                .unwrap()
                .into_iter()
                .map(|(_, text)| text)
                .collect()
        };
        assert!(
            audit.iter().any(|t| t == "alice turned signing in off"),
            "{audit:?}"
        );
    }

    #[test]
    fn passkey_ceremonies() {
        let mut store = Store::memory();
        let site = Site {
            url: Some(URL),
            secure: true,
            status: None,
            sign_in: None,
        };
        let (cookie, csrf) = sign_in(&mut store, &site, 1000);
        let post = |store: &mut Store, path: &str, body: serde_json::Value, now: u64| {
            handle(
                store,
                &site,
                &api_post(path, &body.to_string(), &cookie, &csrf),
                now,
            )
        };
        // none to sign in with yet (no session needed, only our origin)
        let mut begin = request("POST", "/admin/api/passkey-login/begin", "{}", None);
        assert_eq!(handle(&mut store, &site, &begin, 1001).status, 404);
        begin.origin = Some("https://evil.example.com".into());
        assert_eq!(handle(&mut store, &site, &begin, 1001).status, 403);
        // a registration: the options, for the server's RP ID
        assert_eq!(
            post(
                &mut store,
                "passkeys/register/begin",
                serde_json::json!({ "label": "" }),
                1001
            )
            .status,
            400
        );
        let begun = body(&post(
            &mut store,
            "passkeys/register/begin",
            serde_json::json!({ "label": "key" }),
            1001,
        ));
        assert_eq!(
            begun["options"]["publicKey"]["rp"]["id"],
            "weft.example.com"
        );
        assert_eq!(begun["options"]["publicKey"]["user"]["name"], "alice");
        let ceremony = begun["ceremony"].as_str().unwrap().to_owned();
        // a credential that isn't one: refused, and the ceremony is used up
        let finish = |ceremony: &str| {
            serde_json::json!({
                "ceremony": ceremony,
                "credential": {
                    "id": "AAAA", "rawId": "AAAA", "type": "public-key",
                    "response": { "attestationObject": "AAAA", "clientDataJSON": "AAAA" },
                    "extensions": {},
                },
            })
        };
        assert_eq!(
            post(
                &mut store,
                "passkeys/register/finish",
                finish(&ceremony),
                1002
            )
            .status,
            400
        );
        assert_eq!(
            post(
                &mut store,
                "passkeys/register/finish",
                finish(&ceremony),
                1002
            )
            .status,
            409
        );
        // expired after five minutes
        let late = body(&post(
            &mut store,
            "passkeys/register/begin",
            serde_json::json!({ "label": "key" }),
            1003,
        ));
        let late = late["ceremony"].as_str().unwrap();
        assert_eq!(
            post(&mut store, "passkeys/register/finish", finish(late), 1304).status,
            409
        );
        let list = body(&handle(
            &mut store,
            &site,
            &request("GET", "/admin/api/passkeys", "", Some(&cookie)),
            1005,
        ));
        assert_eq!(list["passkeys"], serde_json::json!([]));
        assert_eq!(list["available"], true);
        // an IP address can't be a relying party
        let ip = Site {
            url: Some("https://192.0.2.1"),
            secure: true,
            status: None,
            sign_in: None,
        };
        let mut begin = request("POST", "/admin/api/passkey-login/begin", "{}", None);
        begin.origin = Some("https://192.0.2.1".into());
        assert_eq!(handle(&mut store, &ip, &begin, 1006).status, 409);
    }

    /// Review of Dec 23: a session outlived the passkey it was started
    /// with, and nothing but its own sign-out ended it.
    #[test]
    fn sessions_end_with_passkeys_and_logout() {
        let mut store = Store::memory();
        let site = Site {
            url: Some(URL),
            secure: true,
            status: None,
            sign_in: None,
        };
        let sign_in_as = |store: &mut Store, name: &str| {
            let link = create_link(store, "", name, 1000).unwrap();
            let token = link.rsplit('#').next().unwrap();
            let body = format!(r#"{{"token": "{token}"}}"#);
            let login = request("POST", "/admin/api/login", &body, None);
            session_cookie(&handle(store, &site, &login, 1000))
        };
        let signed_in = |store: &mut Store, cookie: &str| {
            let session = request("GET", "/admin/api/session", "", Some(cookie));
            handle(store, &site, &session, 1001).status == 200
        };
        let (mine, csrf) = sign_in(&mut store, &site, 1000);
        let other = sign_in_as(&mut store, "alice");
        let bob = sign_in_as(&mut store, "bob");
        let carol = sign_in_as(&mut store, "carol");
        store
            .tx(|tx| {
                tx.put_admin_passkey(&crate::enroll::store::AdminPasskey {
                    id: vec![1, 2],
                    name: "alice".into(),
                    label: "lost key".into(),
                    passkey: "{}".into(),
                    created: 1000,
                    used: None,
                })
            })
            .unwrap();
        // alice removes her passkey: whoever else is signed in as her is out
        let removed = handle(
            &mut store,
            &site,
            &api_post("passkeys/remove", r#"{"id": "0102"}"#, &mine, &csrf),
            1001,
        );
        assert_eq!(removed.status, 200);
        assert!(signed_in(&mut store, &mine));
        assert!(!signed_in(&mut store, &other));
        assert!(signed_in(&mut store, &bob));
        // weft-server logout --name bob: his sessions, and his unused link
        let link = create_link(&mut store, "", "bob", 1001).unwrap();
        assert_eq!(sign_out(&mut store, Some("bob"), 1002).unwrap(), 1);
        assert!(!signed_in(&mut store, &bob));
        let body = format!(r#"{{"token": "{}"}}"#, link.rsplit('#').next().unwrap());
        let login = request("POST", "/admin/api/login", &body, None);
        assert_eq!(handle(&mut store, &site, &login, 1002).status, 403);
        assert!(signed_in(&mut store, &mine) && signed_in(&mut store, &carol));
        // --all: everyone's
        assert_eq!(sign_out(&mut store, None, 1003).unwrap(), 2);
        assert!(!signed_in(&mut store, &mine) && !signed_in(&mut store, &carol));
        let audit: Vec<String> = store
            .tx(|tx| tx.audit_log(4))
            .unwrap()
            .into_iter()
            .map(|(_, text)| text)
            .filter(|text| !text.starts_with("a sign-in link"))
            .collect();
        assert_eq!(
            audit,
            [
                "alice removed alice's passkey \"lost key\", which ended 1 of their sessions",
                "the web interface's sessions of \"bob\" were ended (1), with their unused sign-in links",
                "the web interface's sessions of everyone were ended (2), with their unused sign-in links",
            ]
        );
    }

    #[test]
    fn setup_takes_the_url_of_the_options() {
        let mut store = Store::memory();
        let site = Site {
            url: Some(URL),
            secure: true,
            status: None,
            sign_in: None,
        };
        let (cookie, csrf) = sign_in(&mut store, &site, 1000);
        let suggestion = body(&handle(
            &mut store,
            &site,
            &request("GET", "/admin/api/setup", "", Some(&cookie)),
            1001,
        ));
        assert_eq!(suggestion["url"], URL);
        // the page sends none
        let setup = serde_json::json!({ "name": "net", "networks": suggestion["networks"] });
        let ok = handle(
            &mut store,
            &site,
            &api_post("setup", &setup.to_string(), &cookie, &csrf),
            1002,
        );
        assert_eq!(ok.status, 200, "{}", String::from_utf8_lossy(&ok.body));
        let tx = store.begin().unwrap();
        assert_eq!(settings::load(&tx).unwrap().unwrap().0.url, URL);
    }

    #[test]
    fn manages_the_network() {
        let (mut server, _) = test_server();
        let site = Site {
            url: Some(URL),
            secure: true,
            status: None,
            sign_in: None,
        };
        let (cookie, csrf) = sign_in(&mut server, &site, 1000);
        let code = |name: &str, valid_for: u64| {
            serde_json::json!({ "name": name, "groups": ["staff", " "], "valid_for": valid_for })
                .to_string()
        };
        let made = handle(
            &mut server,
            &site,
            &api_post("codes", &code("phone", 86400), &cookie, &csrf),
            1001,
        );
        assert_eq!(made.status, 200);
        let invite = body(&made)["invite"].as_str().unwrap().to_owned();
        let invite = crate::enroll::message::Invite::parse(&invite).unwrap();
        let code = invite.code.unwrap();
        let grant = server
            .with_tx(|tx| tx.code(&crate::enroll::server::code_key(&code)))
            .unwrap();
        assert_eq!(grant.name, "phone");
        assert_eq!(grant.groups, ["staff"]);
        assert_eq!(grant.expires, 1001 + 86400);
        // too long, and without the CSRF token
        let long = handle(
            &mut server,
            &site,
            &api_post("codes", &code_json("x", 31 * 86400), &cookie, &csrf),
            1001,
        );
        assert_eq!(long.status, 400);
        let no_csrf = handle(
            &mut server,
            &site,
            &api_post("codes", &code_json("x", 60), &cookie, "AAAA"),
            1001,
        );
        assert_eq!(no_csrf.status, 403);

        let devices = handle(
            &mut server,
            &site,
            &request("GET", "/admin/api/devices", "", Some(&cookie)),
            1002,
        );
        assert_eq!(body(&devices)["devices"], serde_json::json!([]));
        let removed = handle(
            &mut server,
            &site,
            &api_post("devices/remove", r#"{"id": "00"}"#, &cookie, &csrf),
            1002,
        );
        assert_eq!(removed.status, 400);
        let audit = handle(
            &mut server,
            &site,
            &request("GET", "/admin/api/audit", "", Some(&cookie)),
            1003,
        );
        let entries = body(&audit)["entries"].clone();
        // newest first
        assert_eq!(
            entries[0]["text"],
            "alice made an enrollment code for phone"
        );
    }

    /// A machine from its code to its firewall rules.
    #[test]
    fn manages_machines() {
        let (mut server, _) = test_server();
        let site = Site {
            url: Some(URL),
            secure: true,
            status: None,
            sign_in: None,
        };
        let (cookie, csrf) = sign_in(&mut server, &site, 1000);
        let post = |server: &mut Server<_>, path: &str, body: serde_json::Value| {
            handle(
                server,
                &site,
                &api_post(path, &body.to_string(), &cookie, &csrf),
                1001,
            )
        };
        let mut enroll = |name: &str, machine: bool| {
            let made = post(
                &mut server,
                "codes",
                serde_json::json!({ "name": name, "valid_for": 600, "machine": machine }),
            );
            let invite = body(&made)["invite"].as_str().unwrap().to_owned();
            let invite = crate::enroll::message::Invite::parse(&invite).unwrap();
            assert_eq!(invite.machine, machine);
            let key = SigningKey::generate();
            let enroll = Body::Enroll {
                name: name.into(),
                platform: "linux".into(),
                code: invite.code,
                machine: invite.machine,
            };
            let answer = testing::send(&mut server, &key, None, enroll, 1002);
            assert!(matches!(answer, Answer::Ok { .. }), "{answer:?}");
        };
        enroll("nas", true);
        enroll("laptop", false);
        let devices = |server: &mut Server<_>| {
            let request = request("GET", "/admin/api/devices", "", Some(&cookie));
            let list = body(&handle(server, &site, &request, 1003))["devices"].clone();
            let find = |name: &str| {
                let mut all = list.as_array().unwrap().iter();
                all.find(|d| d["name"] == name).unwrap().clone()
            };
            (find("nas"), find("laptop"))
        };
        let (nas, laptop) = devices(&mut server);
        assert_eq!(
            (&nas["machine"], &laptop["machine"]),
            (&true.into(), &false.into())
        );
        let rules = serde_json::json!([
            { "proto": "tcp", "ports": "22", "groups": ["admins"], "cidrs": [] },
            { "proto": "udp", "ports": "8000-8100", "groups": [], "cidrs": ["fd00::7/128"] },
            { "proto": "icmp", "ports": null, "groups": [], "cidrs": [] },
        ]);
        let set = |server: &mut Server<_>, id: &serde_json::Value, rules: serde_json::Value| {
            let request = serde_json::json!({ "id": id, "rules": rules });
            post(server, "devices/rules", request).status
        };
        assert_eq!(set(&mut server, &nas["id"], rules.clone()), 200);
        let (nas, laptop) = devices(&mut server);
        assert_eq!(nas["rules"], rules);
        assert_eq!(nas["up_to_date"], false);
        assert_eq!(set(&mut server, &laptop["id"], rules.clone()), 409);
        for (bad, status) in [
            (serde_json::json!([{ "proto": "sctp" }]), 409),
            (serde_json::json!([{ "proto": "any", "ports": "22" }]), 409),
            (serde_json::json!([{ "proto": "tcp", "ports": "ssh" }]), 409),
            (serde_json::json!([{ "proto": "tcp", "ports": "22-" }]), 409),
            (serde_json::json!([{ "proto": "tcp", "cidrs": ["x"] }]), 409),
            (
                serde_json::json!([{ "proto": "tcp", "local_cidrs": ["10.0.0.0/8"] }]),
                400,
            ),
        ] {
            assert_eq!(set(&mut server, &nas["id"], bad.clone()), status, "{bad}");
        }
        assert_eq!(devices(&mut server).0["rules"], rules);

        // routes through it, but not through the laptop
        let through = |id: &serde_json::Value| {
            let id = id.as_str().unwrap().to_owned();
            [settings::RouteSetting {
                prefix: "192.168.1.0/24".into(),
                groups: vec![],
                gateways: vec![id],
            }]
        };
        assert_eq!(
            gateways(&mut server, &through(&nas["id"])).unwrap(),
            Ok(vec![vec!["nas".to_owned()]])
        );
        for other in [laptop["id"].clone(), "00".repeat(16).into(), "x".into()] {
            assert!(gateways(&mut server, &through(&other)).unwrap().is_err());
        }
    }

    #[test]
    fn sets_the_zone_of_the_names() {
        let mut store = Store::memory();
        let site = Site {
            url: Some(URL),
            secure: true,
            status: None,
            sign_in: None,
        };
        let (cookie, csrf) = sign_in(&mut store, &site, 1000);
        let post = |store: &mut Store, path: &str, body: serde_json::Value| {
            handle(
                store,
                &site,
                &api_post(path, &body.to_string(), &cookie, &csrf),
                1002,
            )
            .status
        };
        let zone = |store: &mut Store| {
            let request = request("GET", "/admin/api/names", "", Some(&cookie));
            body(&handle(store, &site, &request, 1003))["zone"].clone()
        };
        let setup = serde_json::json!({ "name": "net", "networks": ["fd00::/64"] });
        assert_eq!(post(&mut store, "setup", setup), 200);
        assert_eq!(zone(&mut store), "internal");
        for bad in [
            serde_json::json!({ "zone": " . " }),
            serde_json::json!({ "zone": "my home" }),
            serde_json::json!({ "zone": 1 }),
            serde_json::json!({ "zone": "home", "x": 1 }),
        ] {
            assert_eq!(post(&mut store, "names", bad.clone()), 400, "{bad}");
        }
        assert_eq!(zone(&mut store), "internal");
        for (new, stored) in [
            (
                serde_json::json!(" Home.Arpa. "),
                serde_json::json!("home.arpa"),
            ),
            (serde_json::Value::Null, serde_json::Value::Null),
            (serde_json::json!("internal"), serde_json::json!("internal")),
        ] {
            let request = serde_json::json!({ "zone": new });
            assert_eq!(post(&mut store, "names", request), 200);
            assert_eq!(zone(&mut store), stored);
        }
    }

    fn code_json(name: &str, valid_for: u64) -> String {
        serde_json::json!({ "name": name, "valid_for": valid_for }).to_string()
    }

    #[test]
    fn links_and_sessions_expire() {
        let (mut server, _) = test_server();
        let site = Site {
            url: Some(URL),
            secure: true,
            status: None,
            sign_in: None,
        };
        let token = |link: String| link.rsplit('#').next().unwrap().to_owned();
        let old = token(create_link(&mut server, URL, "alice", 1000).unwrap());
        let login = |t: &str| {
            request(
                "POST",
                "/admin/api/login",
                &format!(r#"{{"token": "{t}"}}"#),
                None,
            )
        };
        assert_eq!(
            handle(&mut server, &site, &login(&old), 1000 + LINK_LIFETIME + 1).status,
            403
        );

        let t = token(create_link(&mut server, URL, "alice", 1000).unwrap());
        let cookie = session_cookie(&handle(&mut server, &site, &login(&t), 1000));
        let admin = request("GET", "/admin/api/session", "", Some(&cookie));
        // used now and then: lasts until its lifetime ends
        let mut now = 1000;
        while now + SESSION_IDLE / 2 < 1000 + SESSION_LIFETIME {
            now += SESSION_IDLE / 2;
            assert_eq!(handle(&mut server, &site, &admin, now).status, 200, "{now}");
        }
        assert_eq!(
            handle(&mut server, &site, &admin, 1000 + SESSION_LIFETIME + 1).status,
            401
        );

        // unused for too long
        let t = token(create_link(&mut server, URL, "bob", 2000).unwrap());
        let cookie = session_cookie(&handle(&mut server, &site, &login(&t), 2000));
        let admin = request("GET", "/admin/api/session", "", Some(&cookie));
        assert_eq!(
            handle(&mut server, &site, &admin, 2000 + SESSION_IDLE + 1).status,
            401
        );
    }
}
