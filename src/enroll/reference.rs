//! The reference server (`weft server`): the protocol's server side for
//! one network, with its online CA, its state in one file, HTTP(S), and
//! admin commands over a local socket (enrollment codes, devices,
//! removal). Signing users in comes with OIDC (see `oidc`); without it,
//! devices enroll with enrollment codes only.
//!
//! One thread owns the state (`Server`); HTTP connections and admin
//! clients send it their requests and wait for its answers.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    io::{self, Write},
    net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener},
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};

use crossbeam_channel::{Sender, bounded, never, select, tick, unbounded};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    controlplane::sign::{Fingerprint, SigningKey},
    enroll::{
        http::{self, Job, Response},
        lighthouse::{Lighthouse, LighthouseConfig},
        message::{Blocked, BlockedEntry, Invite, hex, parse_hex},
        oidc::{OidcConfig, Provider, pkce, query_param},
        server::{Context, Grant, PendingInfo, Server, Settings, SignInError, User},
        users::{self, Users},
    },
    node::{
        cli::{load_ca_key, parse_duration},
        config::HostAddr,
        files, now,
    },
    sys::{
        api::{Client, Listener},
        signals::{Signal, Signals},
    },
    util::prefix::{Prefix, to_mapped},
};

pub const DEFAULT_ADMIN: &str = if cfg!(windows) {
    r"\\.\pipe\weft-server"
} else if cfg!(target_os = "macos") {
    "/var/run/weft/server.sock"
} else {
    "/run/weft/server.sock"
};

const STATE_FILE: &str = "server.state";
/// The users signed in with OIDC, with their refresh tokens.
const USERS_FILE: &str = "users.state";
/// Sign-ins in progress at the OIDC provider: at most this many, each for
/// at most this long (seconds).
const MAX_SIGN_INS: usize = 1024;
/// Sign-ins in progress for one enrollment at most (each visit of its
/// page starts one): one pending enrollment can't take all of them.
const MAX_SIGN_INS_PER_ENROLLMENT: usize = 8;
const SIGN_IN_LIFETIME: u64 = 600;
/// How often the server looks for users to check with the provider.
const CHECK_TICK: Duration = Duration::from_secs(60);
const AUDIT_FILE: &str = "audit.log";

/// The reference server's configuration file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// The server's URL, exactly as in invites.
    pub url: String,
    pub listen: SocketAddr,
    /// TLS certificate chain and key (PEM files); without them, plain HTTP
    /// (behind a reverse proxy that does TLS).
    pub tls_certificate: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// Take the client's address from `X-Forwarded-For` (only behind a
    /// reverse proxy that sets it).
    #[serde(default)]
    pub forwarded: bool,
    /// The CA (its `weft ca` .crt file) and its key, which sign
    /// certificates and bundles.
    pub ca: PathBuf,
    pub ca_key: PathBuf,
    /// For an encrypted CA key: a file with the passphrase (first line).
    pub passphrase_file: Option<PathBuf>,
    /// Further CAs that devices trust (e.g. an offline one for servers).
    #[serde(default)]
    pub extra_cas: Vec<PathBuf>,
    /// Where the server keeps its state and audit log.
    pub state: PathBuf,
    /// The admin socket (named pipe on Windows).
    #[serde(default = "default_admin")]
    pub admin: String,
    /// Networks to allocate addresses from, e.g. ["fd00::/64",
    /// "10.42.0.0/24"]: each device gets one address in each.
    pub networks: Vec<String>,
    /// Addresses or prefixes never allocated, e.g. nodes configured
    /// outside the server (lighthouses, relays and hosts are skipped
    /// anyway).
    #[serde(default)]
    pub reserved: Vec<String>,
    #[serde(default = "default_certificate_lifetime")]
    pub certificate_lifetime: String,
    #[serde(default = "default_bundle_lifetime")]
    pub bundle_lifetime: String,
    #[serde(default = "default_poll_interval")]
    pub poll_interval: String,
    #[serde(default)]
    pub lighthouses: Vec<String>,
    #[serde(default)]
    pub relays: Vec<String>,
    /// Underlay addresses of hosts (lighthouses, relays), as in a node's
    /// `[hosts]`.
    #[serde(default)]
    pub hosts: BTreeMap<String, Vec<String>>,
    /// Blocked certificates and keys, as in a node's `[[blocked]]`.
    #[serde(default)]
    pub blocked: Vec<crate::node::config::Blocked>,
    /// Split DNS for the devices: `[[dns.forward]]`, as in a node's.
    #[serde(default)]
    pub dns: ServerDns,
    /// Signing users in with OpenID Connect (see `oidc`); without it,
    /// devices enroll with enrollment codes only.
    #[serde(default)]
    pub oidc: Option<OidcConfig>,
    /// The server's own lighthouse, run as a child process (see
    /// `lighthouse`); without it, none.
    #[serde(default)]
    pub lighthouse: Option<LighthouseConfig>,
}

/// The server's `[dns]`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerDns {
    #[serde(default)]
    pub forward: Vec<crate::node::resolver::zones::Forward>,
}

fn default_admin() -> String {
    DEFAULT_ADMIN.into()
}
fn default_certificate_lifetime() -> String {
    "30d".into()
}
fn default_bundle_lifetime() -> String {
    "3d".into()
}
fn default_poll_interval() -> String {
    "1h".into()
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn overlay_address(text: &str) -> io::Result<Ipv6Addr> {
    text.parse::<IpAddr>()
        .map(to_mapped)
        .map_err(|_| invalid(format!("{text:?} is not an IP address")))
}

impl ServerConfig {
    pub fn load(path: &Path) -> io::Result<ServerConfig> {
        let text = files::read(path)?;
        toml::from_str(&text).map_err(|e| {
            let e = crate::util::text::toml_error(&text, &e);
            invalid(format!("{}: {e}", path.display()))
        })
    }

    /// The settings for `Server`, and the signing CA's key.
    fn settings(&self) -> io::Result<(Settings, SigningKey)> {
        if !crate::enroll::message::valid_server(&self.url) {
            return Err(invalid(format!(
                "url {:?}: must be an https URL (http only for loopback addresses)",
                self.url
            )));
        }
        let ca = files::decode_ca(&files::read(&self.ca)?)?;
        files::warn_if_exposed_path(&self.ca_key);
        if let Some(path) = &self.passphrase_file {
            files::warn_if_exposed_path(path);
        }
        let key = load_ca_key(&self.ca_key, self.passphrase_file.as_deref())?;
        if key.public_key() != &ca.public_key {
            return Err(invalid(format!(
                "{} isn't the key of {}",
                self.ca_key.display(),
                self.ca.display()
            )));
        }
        let mut cas = vec![ca];
        for path in &self.extra_cas {
            cas.push(files::decode_ca(&files::read(path)?)?);
        }
        let networks = self
            .networks
            .iter()
            .map(|n| {
                n.parse::<Prefix>()
                    .map_err(|e| invalid(format!("networks: {n:?}: {e}")))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let reserved = self
            .reserved
            .iter()
            .map(|n| {
                n.parse::<Prefix>()
                    .or_else(|_| n.parse::<IpAddr>().map(Prefix::host))
                    .map_err(|_| invalid(format!("reserved: {n:?} is no address or prefix")))
            })
            .collect::<io::Result<Vec<_>>>()?;
        if networks.is_empty() {
            return Err(invalid("networks: at least one is needed"));
        }
        let duration = |name: &str, text: &str| {
            parse_duration(text).map_err(|e| invalid(format!("{name}: {e}")))
        };
        let hosts = self
            .hosts
            .iter()
            .map(|(address, endpoints)| {
                let mut urls = 0;
                for endpoint in endpoints {
                    let entry =
                        HostAddr::parse(endpoint).map_err(|e| invalid(format!("hosts: {e}")))?;
                    urls += usize::from(matches!(entry, HostAddr::WebSocket(_)));
                }
                if urls > 1 {
                    return Err(invalid(format!(
                        "hosts: more than one WebSocket URL for {address}"
                    )));
                }
                Ok((overlay_address(address)?, endpoints.clone()))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let blocked = self
            .blocked
            .iter()
            .map(|b| {
                let hash = |text: &str| {
                    parse_hex(text)
                        .ok_or_else(|| invalid(format!("blocked: {text:?} isn't 64 hex digits")))
                };
                let what = match (&b.certificate, &b.key) {
                    (Some(id), None) => Blocked::Certificate(hash(id)?),
                    (None, Some(key)) => Blocked::Key(hash(key)?),
                    _ => return Err(invalid("blocked: each entry has certificate or key")),
                };
                Ok(BlockedEntry {
                    what,
                    not_after: None,
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        let settings = Settings {
            url: self.url.clone(),
            cas,
            networks,
            reserved,
            certificate_lifetime: duration("certificate_lifetime", &self.certificate_lifetime)?,
            bundle_lifetime: duration("bundle_lifetime", &self.bundle_lifetime)?,
            poll_interval: duration("poll_interval", &self.poll_interval)?.max(60),
            lighthouses: self
                .lighthouses
                .iter()
                .map(|a| overlay_address(a))
                .collect::<io::Result<_>>()?,
            relays: self
                .relays
                .iter()
                .map(|a| overlay_address(a))
                .collect::<io::Result<_>>()?,
            hosts,
            blocked,
            dns_forward: self.dns.forward.clone(),
        };
        settings.check().map_err(invalid)?;
        Ok((settings, key))
    }
}

/// An admin command, as a line of JSON.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum AdminRequest {
    /// Create an enrollment code.
    Code {
        name: String,
        #[serde(default)]
        groups: Vec<String>,
        #[serde(default)]
        addresses: Vec<String>,
        /// Seconds.
        valid_for: u64,
    },
    /// The invite without a code, for users who sign in (with OIDC).
    Invite,
    Devices,
    /// Remove a device, by name or ID.
    Remove {
        device: String,
    },
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct AdminResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<DeviceInfo>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    pub removed: bool,
}

impl AdminResponse {
    fn error(message: impl Into<String>) -> AdminResponse {
        AdminResponse {
            error: Some(message.into()),
            ..AdminResponse::default()
        }
    }
}

/// Send an admin command to the running server.
pub fn admin(name: &str, request: &AdminRequest) -> io::Result<AdminResponse> {
    let line = serde_json::to_vec(request).map_err(io::Error::other)?;
    let answer = Client::connect(name)?.request(&line)?;
    let response: AdminResponse = serde_json::from_slice(&answer)
        .map_err(|e| invalid(format!("the server's answer is invalid: {e}")))?;
    match (&response.ok, &response.error) {
        (false, error) => Err(io::Error::other(error.clone().unwrap_or_default())),
        _ => Ok(response),
    }
}

type AdminJob = (AdminRequest, Sender<AdminResponse>);

/// Run the server until it fails.
pub fn run(path: &Path) -> io::Result<()> {
    crate::node::logging::init();
    let mut config = ServerConfig::load(path)?;
    let (settings, key) = config.settings()?;
    let ca_fingerprint = key.public_key().fingerprint();
    let url = settings.url.clone();
    let check_interval = match &config.oidc {
        Some(oidc) => parse_duration(&oidc.check_interval)
            .map_err(|e| invalid(format!("oidc.check_interval: {e}")))?,
        None => 3600,
    };
    create_state_dir(&config.state)?;
    let issuer = config.oidc.as_ref().map(|oidc| oidc.issuer.clone());
    let mut server = Server::new(settings, key, Users::new(check_interval, issuer));
    let state_path = config.state.join(STATE_FILE);
    let users_path = config.state.join(USERS_FILE);
    let restored = read_optional(&state_path)?;
    if let Some(bytes) = &restored {
        server
            .restore(bytes)
            .map_err(|e| invalid(format!("{}: {e}", state_path.display())))?;
    }
    if let Some(bytes) = read_optional(&users_path)? {
        server
            .directory_mut()
            .restore(&bytes)
            .map_err(|e| invalid(format!("{}: {e}", users_path.display())))?;
    }
    let mut signals = Signals::new()?;
    let mut lighthouse = match config.lighthouse.take() {
        Some(lighthouse) => Some(Lighthouse::new(
            lighthouse,
            &config.state,
            &mut server,
            &url,
            now(),
        )?),
        None => {
            // without [lighthouse] anymore: its keys on everyone's
            // blocklist, its addresses free once its certificate expired
            if let Some(id) = server.managed() {
                server.remove(id, now());
            }
            None
        }
    };
    if let Some(lighthouse) = &mut lighthouse {
        lighthouse.update(&mut server, now())?;
    }
    // what the lighthouse's start changed (a new device, a renewal, a
    // removal), stored before anything is answered
    let audit = server.take_audit();
    if !audit.is_empty() {
        append_audit(&config.state, &audit)?;
    }
    if restored.as_deref() != Some(server.save().as_slice()) {
        write_state(&state_path, &server.save())?;
    }
    if let Some(oidc) = &config.oidc
        && oidc.allowed_groups.is_empty()
        && oidc.allowed_domains.is_empty()
    {
        log::warn!(
            issuer = oidc.issuer.as_str();
            "anyone the provider signs in can enroll devices (no allowed_groups or \
             allowed_domains)"
        );
    }
    let provider = match &config.oidc {
        Some(oidc) => Some(Arc::new(Provider::discover(
            oidc,
            &crate::enroll::https::system_roots()?,
        )?)),
        None => None,
    };
    let tls = match (&config.tls_certificate, &config.tls_key) {
        (Some(certificate), Some(key)) => Some(http::tls_config(&files::read(certificate)?, &{
            files::warn_if_exposed_path(key);
            files::read_secret(key)?
        })?),
        (None, None) => None,
        _ => return Err(invalid("tls_certificate and tls_key go together")),
    };
    let listener = TcpListener::bind(config.listen)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", config.listen)))?;
    let admin_listener = Listener::bind(&config.admin)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", config.admin)))?;
    log::info!(
        url = url.as_str(),
        listen:% = config.listen,
        tls = tls.is_some(),
        oidc = provider.is_some();
        "enrollment server running"
    );

    if let Some(lighthouse) = &mut lighthouse {
        lighthouse.start()?;
    }
    let (stop, stops) = bounded::<&'static str>(1);
    let signals_handle = signals.handle();
    thread::spawn(move || {
        for signal in signals.forever() {
            if let Signal::Stop(name) = signal {
                let _ = stop.try_send(name);
            }
        }
    });

    let (jobs, http_jobs) = unbounded::<Job>();
    let (sign_in_jobs, sign_in_requests) = unbounded::<SignInJob>();
    let web = Web {
        redirect: format!("{}/oidc/callback", url.trim_end_matches('/')),
        provider: provider.clone(),
        jobs,
        sign_ins: sign_in_jobs,
    };
    let forwarded = config.forwarded;
    thread::spawn(move || http::serve(listener, tls, forwarded, Arc::new(move |r| web.handle(r))));
    let (admin_jobs, admin_requests) = unbounded::<AdminJob>();
    thread::spawn(move || serve_admin(&admin_listener, &admin_jobs));
    let signs_in = provider.is_some();
    let (checks, check_jobs) = unbounded();
    let (results, check_results) = unbounded();
    let ticks = match provider {
        Some(provider) => {
            thread::spawn(move || users::checker(&provider, &check_jobs, &results));
            tick(CHECK_TICK)
        }
        None => never(),
    };

    let lighthouse_ticks = match lighthouse {
        Some(_) => tick(CHECK_TICK),
        None => never(),
    };
    let mut sign_ins = SignIns::default();
    let mut saved = (server.save(), server.directory().save());
    loop {
        // answers go out once what they say is stored: a server that
        // crashed after answering a Renew, say, would otherwise come back
        // without the new key, and take the device for removed
        let mut answer: Option<Box<dyn FnOnce()>> = None;
        select! {
            recv(http_jobs) -> job => {
                let Ok((request, reply)) = job else { break };
                let response = route(&mut server, &request);
                answer = Some(Box::new(move || { let _ = reply.send(response); }));
            }
            recv(admin_requests) -> job => {
                let Ok((request, reply)) = job else { break };
                let response = administer(&mut server, request, &url, ca_fingerprint, signs_in);
                answer = Some(Box::new(move || { let _ = reply.send(response); }));
            }
            recv(sign_in_requests) -> job => {
                let Ok(job) = job else { break };
                answer = Some(sign_ins.handle(&mut server, job, now()));
            }
            recv(check_results) -> result => {
                let Ok((user, number, outcome)) = result else { break };
                let now = now();
                // a refused user: every device of theirs signs in again
                if let Some(text) = server.directory_mut().checked(&user, number, outcome, now) {
                    server.note(now, text);
                    server.require_reauth(&user, now);
                }
            }
            recv(stops) -> name => {
                log::info!(signal = name.unwrap_or("?"); "the enrollment server is stopping");
                signals_handle.close();
                // the lighthouse stops when it's dropped
                return Ok(());
            }
            recv(lighthouse_ticks) -> _ => {}
            recv(ticks) -> _ => {
                let active: BTreeSet<String> = server
                    .devices()
                    .filter(|(.., removed)| !removed)
                    .filter_map(|(_, _, user, _)| user.map(str::to_owned))
                    .collect();
                for job in server.directory_mut().due(&active, now()) {
                    let _ = checks.send(job);
                }
            }
        }
        // renewed, or with a new blocklist (e.g. a device removed), before
        // the state that says so is stored
        if let Some(lighthouse) = &mut lighthouse {
            lighthouse.update(&mut server, now())?;
        }
        let audit = server.take_audit();
        if !audit.is_empty() {
            append_audit(&config.state, &audit)?;
        }
        let state = (server.save(), server.directory().save());
        if state.0 != saved.0 {
            write_state(&state_path, &state.0)?;
        }
        if state.1 != saved.1 {
            write_state(&users_path, &state.1)?;
        }
        saved = state;
        if let Some(answer) = answer {
            answer();
        }
    }
    Err(io::Error::other("the enrollment server stopped"))
}

fn read_optional(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
    }
}

/// What a connection's thread asks the server's thread while signing a
/// user in with OIDC.
enum SignInJob {
    /// The browser goes to the provider for this enrollment, with this
    /// `state` and PKCE verifier: false if the enrollment is unknown.
    Begin {
        enrollment: Vec<u8>,
        state: String,
        verifier: Zeroizing<String>,
        reply: Sender<Begun>,
    },
    /// The browser came back with `state`: its enrollment and verifier.
    Take {
        state: String,
        reply: Sender<Option<(Vec<u8>, Zeroizing<String>)>>,
    },
    /// The provider says who signed in: the hand-back code, and what the
    /// page says about the enrollment.
    Done {
        enrollment: Vec<u8>,
        user: User,
        refresh: Option<Zeroizing<String>>,
        reply: Sender<Result<(String, PendingInfo), SignInError>>,
    },
}

/// Whether a sign-in started.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Begun {
    Started,
    /// No such pending enrollment.
    Unknown,
    /// Too many sign-ins in progress.
    Busy,
}

/// Sign-ins at the provider, by their `state`: the enrollment, the PKCE
/// verifier, and when they started.
#[derive(Default)]
struct SignIns(HashMap<String, (Vec<u8>, Zeroizing<String>, u64)>);

impl SignIns {
    /// Handle `job`: its answer, to send once the state is stored.
    fn handle(
        &mut self,
        server: &mut Server<Users>,
        job: SignInJob,
        now: u64,
    ) -> Box<dyn FnOnce()> {
        self.0
            .retain(|_, (.., started)| now.saturating_sub(*started) <= SIGN_IN_LIFETIME);
        match job {
            SignInJob::Begin {
                enrollment,
                state,
                verifier,
                reply,
            } => {
                let for_it = || self.0.values().filter(|(e, ..)| *e == enrollment).count();
                let begun = if server.pending_info(&enrollment, now).is_none() {
                    Begun::Unknown
                } else if self.0.len() >= MAX_SIGN_INS || for_it() >= MAX_SIGN_INS_PER_ENROLLMENT {
                    Begun::Busy
                } else {
                    self.0.insert(state, (enrollment, verifier, now));
                    Begun::Started
                };
                Box::new(move || {
                    let _ = reply.send(begun);
                })
            }
            SignInJob::Take { state, reply } => {
                let taken = self
                    .0
                    .remove(&state)
                    .map(|(enrollment, verifier, _)| (enrollment, verifier));
                Box::new(move || {
                    let _ = reply.send(taken);
                })
            }
            SignInJob::Done {
                enrollment,
                user,
                refresh,
                reply,
            } => {
                let result = server
                    .pending_info(&enrollment, now)
                    .ok_or(SignInError::Unknown)
                    .and_then(|info| {
                        let code = server.signed_in(&enrollment, user.clone(), now)?;
                        server.directory_mut().signed_in(&user, refresh, now);
                        Ok((code, info))
                    });
                Box::new(move || {
                    let _ = reply.send(result);
                })
            }
        }
    }
}

/// The HTTP side, in the connections' threads: signing in with OIDC talks
/// to the provider from there; everything else goes to the server's
/// thread.
struct Web {
    /// Where the provider sends the browser back.
    redirect: String,
    provider: Option<Arc<Provider>>,
    jobs: Sender<Job>,
    sign_ins: Sender<SignInJob>,
}

/// Ask the server's thread, and wait for its answer.
fn ask_owner<T>(jobs: &Sender<SignInJob>, job: impl FnOnce(Sender<T>) -> SignInJob) -> Option<T> {
    let (reply, answer) = bounded(1);
    jobs.send(job(reply)).ok()?;
    answer.recv().ok()
}

fn unknown_enrollment() -> Response {
    page(
        404,
        "Unknown enrollment",
        "<p>This enrollment doesn't exist, or it expired. Start again on your device.</p>",
    )
}

impl Web {
    fn handle(&self, request: http::Request) -> Response {
        let path = request.target.split('?').next().unwrap_or_default();
        // signatures are checked here first, in the connection's thread:
        // requests that fail never reach the server's thread, which does
        // everything else one after another (it checks again)
        if path.starts_with("/v1/")
            && request.method == "POST"
            && crate::enroll::message::Request::verify(&request.body).is_err()
        {
            let answer =
                crate::enroll::message::Answer::error(crate::enroll::message::ErrorCode::Malformed);
            return Response::new(200, "application/cbor", answer.encode_with(None));
        }
        let Some(provider) = &self.provider else {
            return http::ask(&self.jobs, request);
        };
        if request.method != "GET" {
            return http::ask(&self.jobs, request);
        }
        if let Some(id) = path.strip_prefix("/sign-in/") {
            return self.begin(provider, id);
        }
        if path == "/oidc/callback" {
            return self.callback(provider, &request.target);
        }
        http::ask(&self.jobs, request)
    }

    /// Send the browser to the provider.
    fn begin(&self, provider: &Provider, id: &str) -> Response {
        let Some(enrollment) = crate::enroll::message::parse_hex_bytes(id) else {
            return unknown_enrollment();
        };
        let mut random = [0; 32];
        aws_lc_rs::rand::fill(&mut random).expect("system randomness unavailable");
        let state = hex(&random);
        let (verifier, challenge) = pkce();
        let begun = ask_owner(&self.sign_ins, |reply| SignInJob::Begin {
            enrollment,
            state: state.clone(),
            verifier,
            reply,
        });
        match begun {
            Some(Begun::Started) => {}
            Some(Begun::Busy) => {
                return page(
                    503,
                    "Try again later",
                    "<p>Too many sign-ins are in progress. Try again in a few minutes.</p>",
                );
            }
            _ => return unknown_enrollment(),
        }
        Response::redirect(provider.authorize_url(&self.redirect, &state, &challenge))
    }

    /// The browser is back from the provider: show the hand-back code.
    fn callback(&self, provider: &Provider, target: &str) -> Response {
        let failed = |status, text: &str| {
            page(
                status,
                "Signing in failed",
                &format!("<p>{}</p>", escape(text)),
            )
        };
        if let Some(error) = query_param(target, "error") {
            let description = query_param(target, "error_description").unwrap_or(error);
            return failed(400, &format!("The sign-in provider says: {description}"));
        }
        let (Some(state), Some(code)) = (query_param(target, "state"), query_param(target, "code"))
        else {
            return failed(400, "The sign-in provider sent no code.");
        };
        let Some(Some((enrollment, verifier))) =
            ask_owner(&self.sign_ins, |reply| SignInJob::Take { state, reply })
        else {
            return failed(
                400,
                "This sign-in is unknown or expired. Start again on your device.",
            );
        };
        let user = provider
            .exchange(&code, &verifier, &self.redirect)
            .and_then(|tokens| Ok((provider.userinfo(&tokens.access)?, tokens.refresh)));
        let (info, refresh) = match user {
            Ok(user) => user,
            Err(e) => {
                log::warn!(error = e.as_str(); "OIDC sign-in failed");
                return failed(502, "The sign-in provider didn't answer as expected.");
            }
        };
        let user = match provider.admit(&info) {
            Ok(user) => user,
            Err(reason) => return failed(403, &format!("You can't join this network: {reason}.")),
        };
        let done = ask_owner(&self.sign_ins, |reply| SignInJob::Done {
            enrollment,
            user,
            refresh,
            reply,
        });
        match done {
            Some(Ok((code, info))) => code_page(&code, &info),
            Some(Err(SignInError::WrongUser)) => failed(
                403,
                "You signed in as another user than the one this device belongs to.",
            ),
            _ => unknown_enrollment(),
        }
    }
}

/// The hand-back code, with what it is for.
fn code_page(code: &str, info: &PendingInfo) -> Response {
    let what = if info.reauth_of.is_some() {
        "signing in again"
    } else {
        "setting up Weft"
    };
    let ip = info
        .ip
        .map_or_else(|| "an unknown address".into(), |ip| ip.to_string());
    page(
        200,
        "Your code",
        &format!(
            "<p>Enter this code on your device:</p><p class=\"code\">{code}</p>\
             <p><strong>Only enter it if you just started {what} yourself</strong>, on \
             <strong>{name}</strong> ({platform}), at {time} from {ip}. If you didn't, close \
             this page: someone may be trying to get into the network as you.</p>\
             <p>The code is valid for 10 minutes.</p>",
            code = escape(code),
            name = escape(&info.name),
            platform = escape(&info.platform),
            time = escape(&files::format_time(info.started)),
            ip = escape(&ip),
        ),
    )
}

pub(super) fn write_state(path: &Path, state: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension("tmp");
    // a fresh file, never one that is there already: on Windows, one
    // someone else created would stay theirs (owner rights), and on Unix, a
    // link there would be followed
    let _ = fs::remove_file(&temporary);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    crate::sys::system::restrict(&mut options, true);
    let mut file = options.open(&temporary)?;
    crate::sys::system::protect(&file, true)?;
    file.write_all(state)?;
    file.sync_all()?;
    fs::rename(&temporary, path)?;
    // the rename itself is durable only once the directory is
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// The state directory, created for us alone (users' email addresses and
/// IP addresses are in there, and the state decides who gets
/// certificates). Unix: an existing one is used as it is, with a warning
/// if others may read it. Windows: it gets access rights for SYSTEM and
/// Administrators only, and it and the files in it must be theirs, as the
/// client's state (see `sys::system::secure_state`): a directory in e.g.
/// ProgramData lets users create files and folders, so someone could have
/// put one there first.
fn create_state_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        if fs::metadata(dir)?.permissions().mode() & 0o007 != 0 {
            log::warn!(
                dir:% = dir.display();
                "others may read the state directory (users' addresses, the audit log): chmod o-rwx"
            );
        }
        Ok(())
    }
    #[cfg(not(unix))]
    crate::sys::system::secure_state(
        dir,
        &[
            STATE_FILE,
            USERS_FILE,
            AUDIT_FILE,
            super::lighthouse::KEY_FILE,
            super::lighthouse::CONFIG_FILE,
        ],
    )
}

fn append_audit(dir: &Path, entries: &[(u64, String)]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.append(true).create(true);
    // users' email addresses and IP addresses
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(dir.join(AUDIT_FILE))?;
    for (time, text) in entries {
        // one line each, whatever a name or a provider's user name holds
        let text = text.replace('\n', "\\n").replace('\t', "\\t");
        let text = crate::util::text::for_terminal(&text);
        writeln!(file, "{}\t{text}", files::format_time(*time))?;
    }
    file.sync_all()
}

fn serve_admin(listener: &Listener, jobs: &Sender<AdminJob>) {
    loop {
        let mut connection = match listener.accept() {
            Ok(Some(connection)) => connection,
            Ok(None) => return,
            Err(e) => {
                log::warn!(error:% = e; "admin socket: can't accept a connection");
                thread::sleep(std::time::Duration::from_secs(1));
                continue;
            }
        };
        let answered = connection.read_line(64 * 1024).and_then(|line| {
            let response = match serde_json::from_slice::<AdminRequest>(&line) {
                Ok(request) => {
                    let (reply, response) = bounded(1);
                    let _ = jobs.send((request, reply));
                    response
                        .recv()
                        .unwrap_or_else(|_| AdminResponse::error("the server stopped"))
                }
                Err(e) => AdminResponse::error(format!("invalid request: {e}")),
            };
            connection.finish(&serde_json::to_vec(&response).map_err(io::Error::other)?)
        });
        if let Err(e) = answered {
            log::debug!(error:% = e; "admin socket: no answer");
        }
    }
}

fn administer(
    server: &mut Server<Users>,
    request: AdminRequest,
    url: &str,
    ca: Fingerprint,
    signs_in: bool,
) -> AdminResponse {
    match request {
        AdminRequest::Code {
            name,
            groups,
            addresses,
            valid_for,
        } => {
            let addresses = if addresses.is_empty() {
                None
            } else {
                match addresses
                    .iter()
                    .map(|a| a.parse::<Prefix>())
                    .collect::<Result<Vec<_>, _>>()
                {
                    Ok(list) if crate::controlplane::cert::valid_addresses(&list) => Some(list),
                    _ => return AdminResponse::error("invalid addresses"),
                }
            };
            if let Some(addr) = addresses
                .as_deref()
                .and_then(|list| server.in_use(list, now(), true))
            {
                return AdminResponse::error(format!(
                    "{addr} is taken: a device has it (or had it, with a certificate that's still \
                     valid), or another enrollment code fixes it"
                ));
            }
            let code = server.create_code(Grant {
                name,
                groups,
                addresses,
                expires: now().saturating_add(valid_for),
            });
            let invite = Invite {
                server: url.to_owned(),
                ca: Some(ca),
                code: Some(code),
            };
            AdminResponse {
                ok: true,
                invite: Some(invite.encode()),
                ..AdminResponse::default()
            }
        }
        AdminRequest::Invite => {
            if !signs_in {
                return AdminResponse::error(
                    "without [oidc], devices enroll with codes only: use weft server code",
                );
            }
            let invite = Invite {
                server: url.to_owned(),
                ca: Some(ca),
                code: None,
            };
            AdminResponse {
                ok: true,
                invite: Some(invite.encode()),
                ..AdminResponse::default()
            }
        }
        AdminRequest::Devices => AdminResponse {
            ok: true,
            devices: server
                .devices()
                .map(|(id, name, user, removed)| DeviceInfo {
                    id: hex(id),
                    name: name.to_owned(),
                    user: user.map(str::to_owned),
                    removed,
                })
                .collect(),
            ..AdminResponse::default()
        },
        AdminRequest::Remove { device } => {
            // an ID first: a device may call itself like another's ID
            let by_id: Vec<_> = server
                .devices()
                .filter(|(id, _, _, removed)| !removed && hex(*id) == device)
                .map(|(id, ..)| *id)
                .collect();
            let matches: Vec<_> = if by_id.is_empty() {
                server
                    .devices()
                    .filter(|(_, name, _, removed)| !removed && *name == device)
                    .map(|(id, ..)| *id)
                    .collect()
            } else {
                by_id
            };
            match matches[..] {
                [id] if server.is_managed(&id) => AdminResponse::error(format!(
                    "{device:?} is the server's own lighthouse: remove [lighthouse] from the \
                     configuration instead"
                )),
                [id] => {
                    server.remove(id, now());
                    AdminResponse {
                        ok: true,
                        ..AdminResponse::default()
                    }
                }
                [] => AdminResponse::error(format!("no device {device:?}")),
                _ => AdminResponse::error(format!(
                    "several devices are called {device:?}: give the ID"
                )),
            }
        }
    }
}

/// Answer an HTTP request.
fn route(server: &mut Server<Users>, request: &http::Request) -> Response {
    let path = request.target.split('?').next().unwrap_or_default();
    if let Some(name) = path.strip_prefix("/v1/") {
        if request.method != "POST" {
            return Response::text(405, "use POST");
        }
        if !matches!(name, "enroll" | "collect" | "config" | "renew" | "reauth") {
            return Response::text(404, "not found");
        }
        let context = Context {
            now: now(),
            ip: Some(request.ip),
        };
        let answer = server.handle(&request.body, &context);
        return Response::new(200, "application/cbor", answer);
    }
    if let Some(id) = path.strip_prefix("/sign-in/") {
        let info = crate::enroll::message::parse_hex_bytes(id)
            .and_then(|id| server.pending_info(&id, now()));
        return match info {
            Some(_) => page(
                403,
                "Signing in isn't set up",
                "<p>This server doesn't sign users in. Ask your administrator for an \
                 invite with an enrollment code.</p>",
            ),
            None => unknown_enrollment(),
        };
    }
    Response::text(404, "not found")
}

/// Escape text for HTML.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// A page; `body` must be escaped already.
pub fn page(status: u16, title: &str, body: &str) -> Response {
    let html = format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{title}</title><style>body{{font-family:system-ui,sans-serif;max-width:32em;\
         margin:3em auto;padding:0 1em;line-height:1.5}}.code{{font-size:2.5em;\
         letter-spacing:.2em;font-family:ui-monospace,monospace;font-weight:bold}}</style>\
         </head><body><h1>{title}</h1>{body}</body></html>\n",
        title = escape(title)
    );
    Response::new(status, "text/html; charset=utf-8", html)
}
