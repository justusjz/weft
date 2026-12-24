//! The reference server (`weft-server`): the protocol's server side for
//! one network, with its online CA, its state in one file, HTTP(S), and
//! admin commands over a local socket (enrollment codes, devices,
//! removal). Signing users in comes with OIDC (see `oidc`); without it,
//! devices enroll with enrollment codes only.
//!
//! One thread owns the state (`Server`); HTTP connections and admin
//! clients send it their requests and wait for its answers.

use std::{
    fs,
    io::{self, Write},
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use crossbeam_channel::{Sender, bounded, never, select, tick, unbounded};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::enroll::store::Transaction as _;
use crate::{
    controlplane::sign::Fingerprint,
    enroll::{
        http::{self, Job, Response},
        legacy,
        lighthouse::{self, Lighthouse, LighthouseConfig},
        message::{Invite, hex},
        oidc::{OidcConfig, Provider, pkce, query_param},
        server::{Context, PendingInfo, SignInError, User},
        settings,
        store::{Server, Store},
        users::{self, Users},
        web,
    },
    node::{files, now},
    sys::{
        api::{Client, Listener},
        signals::{Signal, Signals},
    },
};

pub const DEFAULT_ADMIN: &str = if cfg!(windows) {
    r"\\.\pipe\weft-server"
} else if cfg!(target_os = "macos") {
    "/var/run/weft/server.sock"
} else {
    "/run/weft/server.sock"
};

/// The database, unless another one is configured.
const DATABASE_FILE: &str = "server.db";
/// Sign-ins in progress at the OIDC provider: at most this many, each for
/// at most this long (seconds).
const MAX_SIGN_INS: usize = 8192;
/// Sign-ins in progress for one client's enrollments at most (see
/// `client_network`), so that it can't take all of them either.
const MAX_SIGN_INS_PER_CLIENT: usize = 64;
/// Sign-ins in progress for one enrollment at most (each visit of its
/// page starts one): one pending enrollment can't take all of them.
const MAX_SIGN_INS_PER_ENROLLMENT: usize = 8;
const SIGN_IN_LIFETIME: u64 = 600;
/// How often the server looks for users to check with the provider.
const CHECK_TICK: Duration = Duration::from_secs(60);

/// How `weft-server run` runs (its command-line options): what only
/// matters to this replica. The network's settings are in the database.
pub struct RunOptions {
    /// The replica's own directory: the database (unless `database`),
    /// the lighthouse's files and the replica's ID.
    pub state: PathBuf,
    pub database: Option<PathBuf>,
    /// The secret that encrypts the CA key in the database.
    pub secret_file: PathBuf,
    pub listen: SocketAddr,
    /// TLS certificate chain and key (PEM files); without them, plain HTTP
    /// (behind a reverse proxy that does TLS).
    pub tls_certificate: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// Take the client's address from `X-Forwarded-For` (only behind a
    /// reverse proxy that sets it).
    pub forwarded: bool,
    /// The admin socket (named pipe on Windows).
    pub admin: String,
    /// This replica's lighthouse, if it runs one.
    pub lighthouse: Option<LighthouseConfig>,
    /// The server's URL (`--url`): the setup doesn't ask for it, and it
    /// takes the place of the one the network was set up with.
    pub url: Option<String>,
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// The database: `database`, or `server.db` in `state`.
fn open_store(state: &Path, database: Option<&Path>) -> io::Result<Store> {
    create_state_dir(state)?;
    let path = database.map_or_else(|| state.join(DATABASE_FILE), Path::to_owned);
    Ok(Store::open(&path)?)
}

/// Take a configuration file of the old form (`server.toml`) into a new
/// database, the CA key encrypted with the secret in `secret_file`. What
/// are command-line options now, it prints.
pub fn import(
    config: &Path,
    state: &Path,
    database: Option<&Path>,
    secret_file: &Path,
) -> io::Result<()> {
    let secret = settings::read_secret(secret_file)?;
    let file = settings::ConfigFile::load(config)?;
    let options = settings::local_options(&file);
    let old_state = file.state.clone();
    let (network, ca, key) = file.read()?;
    let mut store = open_store(state, database)?;
    settings::open_data_key(&mut store, &secret)?;
    let tx = store.begin()?;
    if settings::configured(&tx)? {
        return Err(invalid(
            "the database has a configuration already: import only into a new one",
        ));
    }
    settings::store_settings(&tx, &network, &ca)?;
    settings::store_ca(&tx, &ca, &key)?;
    let issuer = network.oidc.as_ref().map(|oidc| oidc.issuer.as_str());
    let imported = match &old_state {
        Some(dir) => Some(legacy::import(&tx, dir, issuer)?),
        None => None,
    };
    tx.audit(
        now(),
        &format!("imported the configuration from {}", config.display()),
    )?;
    tx.commit()?;
    crate::util::text::safe_println!("imported {}", config.display());
    if let (Some(dir), Some(i)) = (&old_state, imported) {
        crate::util::text::safe_println!(
            "and from {}: {} devices, {} enrollment codes, {} users, {} audit log entries \
             (its files aren't read anymore)",
            dir.display(),
            i.devices,
            i.codes,
            i.users,
            i.audit
        );
    }
    if !options.is_empty() {
        crate::util::text::safe_println!(
            "these are options of weft-server run now: {}",
            options.join(" ")
        );
    }
    Ok(())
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
        /// The device enrolls as a machine (see `Grant::machine`).
        #[serde(default)]
        machine: bool,
    },
    /// The invite without a code, for users who sign in (with OIDC).
    Invite,
    Devices,
    /// Remove a device, by name or ID.
    Remove {
        device: String,
    },
    /// The audit log's `last` entries.
    Audit {
        last: usize,
    },
    /// A link that signs `name` in to the web interface.
    Login {
        name: String,
    },
    /// End the web interface's sessions of `name` (None: everyone's), and
    /// their links that nobody used yet.
    Logout {
        #[serde(default)]
        name: Option<String>,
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
    /// The audit log's entries: when, and what.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audit: Vec<(u64, String)>,
    /// A sign-in link for the web interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    /// How many sessions of the web interface were ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<usize>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default)]
    pub machine: bool,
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

/// Run the server until it fails, or is told to stop.
pub fn run(mut config: RunOptions) -> io::Result<()> {
    crate::node::logging::init();
    let started = now();
    if let Some(url) = &mut config.url {
        *url = url.trim().trim_end_matches('/').to_owned();
        if !crate::enroll::message::valid_server(url) {
            return Err(invalid(format!(
                "--url {url:?}: must be an https URL (http only for loopback addresses)"
            )));
        }
    }
    let secret = settings::read_secret(&config.secret_file)?;
    let mut store = open_store(&config.state, config.database.as_deref())?;
    settings::open_data_key(&mut store, &secret)?;
    drop(secret);
    let tls = match (&config.tls_certificate, &config.tls_key) {
        (Some(certificate), Some(key)) => Some(http::tls_config(&files::read(certificate)?, &{
            files::warn_if_exposed_path(key);
            files::read_secret(key)?
        })?),
        (None, None) => None,
        _ => return Err(invalid("--tls-certificate and --tls-key go together")),
    };
    // browsers come over HTTPS: to us, or to the reverse proxy (while
    // there's no URL that says so, see `web::secure`)
    let secure = tls.is_some() || config.forwarded;
    let listener = TcpListener::bind(config.listen)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", config.listen)))?;
    let admin_listener = Listener::bind(&config.admin)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", config.admin)))?;
    let mut signals = Signals::new()?;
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
        jobs,
        sign_ins: sign_in_jobs,
    };
    let forwarded = config.forwarded;
    let tls_on = tls.is_some();
    thread::spawn(move || http::serve(listener, tls, forwarded, Arc::new(move |r| web.handle(r))));
    let (admin_jobs, admin_requests) = unbounded::<AdminJob>();
    thread::spawn(move || serve_admin(&admin_listener, &admin_jobs));
    log::info!(listen:% = config.listen, tls = tls_on; "enrollment server running");

    let waiting = Waiting {
        http_jobs: &http_jobs,
        admin_requests: &admin_requests,
        sign_in_requests: &sign_in_requests,
        stops: &stops,
        secure,
        url: config.url.as_deref(),
    };
    if !waiting.wait_for_setup(&mut store)? {
        signals_handle.close();
        return Ok(());
    }

    let tx = store.begin()?;
    let (mut network, ca, key) = settings::load(&tx)?.ok_or_else(|| invalid("no configuration"))?;
    tx.commit()?;
    if let Some(url) = &config.url
        && *url != network.url
    {
        log::info!(
            url = url.as_str(), set_up_with = network.url.as_str();
            "the server's URL comes from --url (WEFT_SERVER_URL), not from the setup; devices \
             enrolled before still use the old one"
        );
        network.url.clone_from(url);
    }
    let settings = network.settings(ca)?;
    let ca_fingerprint = key.public_key().fingerprint();
    let url = settings.url.clone();
    let secure = web::secure(Some(&url), secure);
    let check_interval = network.check_interval()?;
    let issuer = network.oidc.as_ref().map(|oidc| oidc.issuer.clone());
    let mut server = Server::new(settings, key, Users::new(check_interval), store)?;
    server
        .transaction(|_, tx| Users::check_issuer(tx, issuer.as_deref()))?
        .map_err(invalid)?;
    let mut lighthouse = match config.lighthouse.take() {
        Some(lighthouse) => Some(Lighthouse::new(
            lighthouse,
            &config.state,
            &mut server,
            now(),
        )?),
        None => {
            // without --lighthouse anymore: its keys on everyone's
            // blocklist, its addresses free once its certificate expired
            if let Some(id) = server.managed(&lighthouse::replica_id(&config.state)?)? {
                server.remove(id, now())?;
            }
            None
        }
    };
    if let Some(lighthouse) = &mut lighthouse {
        lighthouse.update(&mut server, now())?;
    }
    let (results, check_results) = unbounded();
    let (discovered, discoveries) = unbounded();
    let mut sign_in = SignIn {
        config: None,
        provider: None,
        failed: None,
        checking: false,
        generation: 0,
        // not needed without OIDC (or with a provider at http://), and the
        // image has none of its own: missing ones only fail discoveries
        roots: match crate::enroll::https::system_roots() {
            Ok(roots) => Ok(Arc::new(roots)),
            Err(e) => Err(e.to_string()),
        },
        discovered,
        checks: None,
        results,
    };
    sign_in.configure(network.oidc.take(), true);
    let redirect = format!("{}/oidc/callback", url.trim_end_matches('/'));
    log::info!(
        url = url.as_str(),
        oidc = sign_in.config.is_some();
        "the enrollment server is serving its network"
    );
    if server
        .transaction(|_, tx| tx.meta("admin_signed_in"))?
        .is_none()
    {
        log::info!(
            "no one has signed in to the web interface yet: weft-server login --name <you> \
             prints a link"
        );
    }
    if let Some(lighthouse) = &mut lighthouse {
        lighthouse.start()?;
    }
    let ticks = tick(CHECK_TICK);

    // revoked keys taking effect (see `Server::set_groups`), and the
    // lighthouse's renewal (after the loop's step)
    let maintenance_ticks = tick(CHECK_TICK);
    let no_events = never();
    loop {
        // answers go out once what they say is stored: a server that
        // crashed after answering a Renew, say, would otherwise come back
        // without the new key, and take the device for removed
        let mut answer: Option<Box<dyn FnOnce()>> = None;
        select! {
            recv(http_jobs) -> job => {
                let Ok((request, reply)) = job else { break };
                let path = request.target.split('?').next().unwrap_or_default();
                let issuer = sign_in.config.as_ref().map(|c| c.issuer.as_str());
                let sign_in_state = sign_in.state();
                // built for admins only: anyone may ask
                let wanted = path == "/admin/api/status" && {
                    let site = web::Site {
                        url: Some(&url),
                        secure,
                        status: None,
                        sign_in: Some(&sign_in_state),
                    };
                    web::signed_in(&mut server, &site, &request, now())?
                };
                let status = wanted
                    .then(|| status(&mut server, &url, issuer, started, lighthouse.as_ref()))
                    .transpose()?;
                let site = web::Site {
                    url: Some(&url),
                    secure,
                    status: status.as_ref(),
                    sign_in: Some(&sign_in_state),
                };
                let response = route(&mut server, &site, &request);
                // new settings: the provider again, from them
                if path == "/admin/api/sign-in" && request.method == "POST" && response.status == 200 {
                    let tx_settings = server.transaction(|_, tx| {
                        settings::load(tx).map_err(crate::enroll::store::StoreError::new)
                    })?;
                    let oidc = tx_settings.and_then(|(network, _, _)| network.oidc);
                    let interval = match &oidc {
                        Some(oidc) => crate::node::cli::parse_duration(&oidc.check_interval)
                            .unwrap_or(3600),
                        None => 3600,
                    };
                    server.transaction(|users, _| {
                        users.set_interval(interval);
                        Ok(())
                    })?;
                    sign_in.configure(oidc, false);
                }
                // new routes or segments, or another zone for the names: in
                // bundles from now on, and the lighthouse serves the routes
                // and the zone (it's updated below)
                if ["/admin/api/routes", "/admin/api/names", "/admin/api/segments"].contains(&path)
                    && request.method == "POST"
                    && response.status == 200
                {
                    let stored = server.transaction(|_, tx| {
                        settings::load(tx).map_err(crate::enroll::store::StoreError::new)
                    })?;
                    if let Some((mut network, ca, _)) = stored {
                        network.url.clone_from(&url);
                        match server.set_settings(network.settings(ca)?)? {
                            Ok(()) => {}
                            Err(e) => log::warn!(error = e.as_str(); "the new settings can't be used"),
                        }
                    }
                }
                answer = Some(Box::new(move || { let _ = reply.send(response); }));
            }
            recv(admin_requests) -> job => {
                let Ok((request, reply)) = job else { break };
                let signs_in = sign_in.config.is_some();
                let response = administer(&mut server, request, &url, ca_fingerprint, signs_in);
                answer = Some(Box::new(move || { let _ = reply.send(response); }));
            }
            recv(sign_in_requests) -> job => {
                let Ok(job) = job else { break };
                answer = match job {
                    SignInJob::Provider { reply } => {
                        let found = sign_in.provider.clone().map(|p| (p, redirect.clone()));
                        Some(Box::new(move || { let _ = reply.send(found); }))
                    }
                    job => Some(handle_sign_in(&mut server, job, now())),
                };
            }
            recv(check_results) -> result => {
                let Ok((user, claim, outcome)) = result else { break };
                let now = now();
                let text = server.transaction(|users, tx| users.checked(tx, &user, claim, outcome.clone(), now))?;
                // a refused user: every device of theirs signs in again
                if let Some(text) = text {
                    server.note(now, text)?;
                    server.require_reauth(&user, now)?;
                }
                if matches!(outcome, users::Outcome::Allowed { .. }) {
                    server.apply_groups(&user, now)?;
                }
            }
            recv(stops) -> name => {
                log::info!(signal = name.unwrap_or("?"); "the enrollment server is stopping");
                signals_handle.close();
                // the lighthouse stops when it's dropped
                return Ok(());
            }
            recv(maintenance_ticks) -> _ => server.maintain(now())?,
            recv(lighthouse.as_ref().map_or(&no_events, |l| l.events())) -> event => {
                if let (Ok(event), Some(lighthouse)) = (event, &mut lighthouse) {
                    lighthouse.apply(event, now());
                }
            }
            recv(ticks) -> _ => {
                sign_in.retry();
                if let Some(checks) = &sign_in.checks {
                    for job in server.transaction(|users, tx| users.due(tx, now()))? {
                        let _ = checks.send(job);
                    }
                }
            }
            recv(discoveries) -> found => {
                let Ok((generation, found)) = found else { break };
                sign_in.discovered(generation, found);
            }
        }
        // renewed, or with a new blocklist (e.g. a device removed), before
        // the state that says so is stored
        if let Some(lighthouse) = &mut lighthouse {
            lighthouse.update(&mut server, now())?;
        }
        if let Some(answer) = answer {
            answer();
        }
    }
    Err(io::Error::other("the enrollment server stopped"))
}

/// How long after a failed discovery the provider is asked again.
const DISCOVERY_RETRY: Duration = Duration::from_secs(60);

/// Signing users in: the provider the settings name, found (its
/// discovery document) in a thread of its own, so that a provider that
/// can't be reached, or a typo in the web interface, doesn't stop the
/// server; and the thread that checks users with it.
struct SignIn {
    config: Option<OidcConfig>,
    provider: Option<Arc<Provider>>,
    /// Why the last discovery failed, and when it's tried again.
    failed: Option<(String, Instant)>,
    checking: bool,
    /// Discoveries for older settings are ignored.
    generation: u64,
    /// The system's root certificates, or why there are none.
    roots: Result<Arc<Vec<Vec<u8>>>, String>,
    discovered: Sender<(u64, Result<Provider, String>)>,
    /// The checker thread of the current provider (which ends once this
    /// is dropped).
    checks: Option<Sender<users::CheckJob>>,
    results: Sender<(String, u64, users::Outcome)>,
}

/// Asks the provider for its settings; without root certificates, only
/// a provider at http:// can answer.
fn discover(
    config: &OidcConfig,
    roots: &Result<Arc<Vec<Vec<u8>>>, String>,
) -> Result<Provider, String> {
    let none = Vec::new();
    let found = Provider::discover(config, roots.as_deref().unwrap_or(&none));
    found.map_err(|e| match roots {
        Err(why) => format!("{e} ({why})"),
        Ok(_) => e.to_string(),
    })
}

impl SignIn {
    /// New settings (None: signing in is off). At the start, the provider
    /// is asked right away (`now`), as before; later, in a thread.
    fn configure(&mut self, config: Option<OidcConfig>, now: bool) {
        self.generation += 1;
        self.provider = None;
        self.checks = None;
        self.failed = None;
        self.checking = false;
        if let Some(oidc) = &config
            && oidc.allowed_groups.is_empty()
            && oidc.allowed_domains.is_empty()
        {
            log::warn!(
                issuer = oidc.issuer.as_str();
                "anyone the provider signs in can enroll devices (no allowed_groups or \
                 allowed_domains)"
            );
        }
        self.config = config;
        if now && let Some(oidc) = &self.config {
            let found = discover(oidc, &self.roots);
            self.discovered(self.generation, found);
        } else {
            self.discover();
        }
    }

    fn discover(&mut self) {
        let Some(config) = self.config.clone() else {
            return;
        };
        self.checking = true;
        let (generation, roots, discovered) =
            (self.generation, self.roots.clone(), self.discovered.clone());
        thread::spawn(move || {
            let found = discover(&config, &roots);
            let _ = discovered.send((generation, found));
        });
    }

    fn discovered(&mut self, generation: u64, found: Result<Provider, String>) {
        if generation != self.generation {
            return;
        }
        self.checking = false;
        let issuer = self.config.as_ref().map_or("", |c| c.issuer.as_str());
        match found {
            Ok(provider) => {
                let provider = Arc::new(provider);
                let (checks, jobs) = unbounded();
                let results = self.results.clone();
                let checker = provider.clone();
                thread::spawn(move || users::checker(&checker, &jobs, &results));
                self.provider = Some(provider);
                self.checks = Some(checks);
                self.failed = None;
                log::info!(issuer; "signing in: the provider is ready");
            }
            Err(e) => {
                log::warn!(
                    issuer, error = e.as_str(), retry_in:? = DISCOVERY_RETRY;
                    "signing in: can't use the provider"
                );
                self.failed = Some((e, Instant::now() + DISCOVERY_RETRY));
            }
        }
    }

    /// Ask a provider that failed again, once it's time.
    fn retry(&mut self) {
        if let Some((_, at)) = &self.failed
            && Instant::now() >= *at
            && !self.checking
        {
            self.failed = None;
            self.discover();
        }
    }

    /// For the web interface: off, checking, ready, or failed (and why).
    fn state(&self) -> serde_json::Value {
        let state = match (&self.config, &self.provider, &self.failed) {
            (None, _, _) => "off",
            (Some(_), Some(_), _) => "ready",
            (Some(_), None, Some(_)) => "failed",
            (Some(_), None, None) => "checking",
        };
        serde_json::json!({
            "state": state,
            "error": self.failed.as_ref().map(|(e, _)| e),
        })
    }
}

/// The server's state, for the web interface's status page.
fn status(
    server: &mut Server<Users>,
    url: &str,
    issuer: Option<&str>,
    started: u64,
    lighthouse: Option<&Lighthouse>,
) -> io::Result<serde_json::Value> {
    Ok(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "now": now(),
        "started": started,
        "url": url,
        "oidc": issuer,
        "lighthouse": lighthouse.map(|l| l.status(server)).transpose()?,
    }))
}

/// The server's channels while it waits for the network to be set up.
struct Waiting<'a> {
    http_jobs: &'a crossbeam_channel::Receiver<Job>,
    admin_requests: &'a crossbeam_channel::Receiver<AdminJob>,
    sign_in_requests: &'a crossbeam_channel::Receiver<SignInJob>,
    stops: &'a crossbeam_channel::Receiver<&'static str>,
    secure: bool,
    /// The server's URL, if `--url` gives it.
    url: Option<&'a str>,
}

/// The page everything but the web interface shows before the setup.
const NOT_SET_UP: &str = "<p>This server's network isn't set up yet. The server's log has a \
    link that sets it up (in Docker: <code>docker compose logs weft</code>). To make another \
    one, run <code>weft-server login --name &lt;you&gt;</code> on the server (in Docker: \
    <code>docker compose exec weft /weft-server login --name &lt;you&gt;</code>).</p>";

/// How often a server that waits for the setup looks whether another
/// replica did it.
const SETUP_TICK: Duration = Duration::from_secs(5);

impl Waiting<'_> {
    /// Until the network is set up (in the web interface, here or at
    /// another replica), answer only the web interface's sign-in and setup:
    /// true once it's set up, false if told to stop.
    fn wait_for_setup(&self, store: &mut Store) -> io::Result<bool> {
        let configured = |store: &mut Store| -> io::Result<bool> {
            let tx = store.begin()?;
            settings::configured(&tx)
        };
        if configured(store)? {
            return Ok(true);
        }
        // a link right away, so that the log is all it takes
        match web::create_link(store, self.url.unwrap_or_default(), web::SETUP_NAME, now()) {
            Ok(link) if self.url.is_some() => log::info!(
                link = link.as_str();
                "the network isn't set up yet: open the link to set it up (once, within 15 \
                 minutes; weft-server login --name <you> makes another)"
            ),
            Ok(link) => log::info!(
                link = link.as_str();
                "the network isn't set up yet: open the link at this server's address to set it \
                 up (once, within 15 minutes; weft-server login --name <you> makes another)"
            ),
            Err(e) => log::warn!(
                error:% = e;
                "the network isn't set up yet, and no link for it could be made: weft-server \
                 login --name <you> makes one"
            ),
        }
        let site = web::Site {
            url: self.url,
            secure: web::secure(self.url, self.secure),
            status: None,
            sign_in: None,
        };
        let ticks = tick(SETUP_TICK);
        loop {
            select! {
                recv(self.http_jobs) -> job => {
                    let Ok((request, reply)) = job else { break };
                    let path = request.target.split('?').next().unwrap_or_default();
                    let response = if path == "/admin" || path.starts_with("/admin/") {
                        web::handle(store, &site, &request, now())
                    } else if path.starts_with("/v1/") {
                        let answer = crate::enroll::message::Answer::error(
                            crate::enroll::message::ErrorCode::Internal,
                        );
                        Response::new(200, "application/cbor", answer.encode_with(None))
                    } else {
                        page(503, "Not set up yet", NOT_SET_UP)
                    };
                    let _ = reply.send(response);
                }
                recv(self.admin_requests) -> job => {
                    let Ok((request, reply)) = job else { break };
                    let response = match request {
                        AdminRequest::Login { name } => {
                            login(store, self.url.unwrap_or_default(), &name)
                        }
                        AdminRequest::Logout { name } => logout(store, name.as_deref()),
                        _ => AdminResponse::error(
                            "the network isn't set up yet: weft-server login --name <you> prints \
                             a link to the web interface, which sets it up",
                        ),
                    };
                    let _ = reply.send(response);
                }
                recv(self.sign_in_requests) -> job => {
                    // only asks for the provider: there's none yet
                    if let Ok(SignInJob::Provider { reply }) = job {
                        let _ = reply.send(None);
                    }
                }
                recv(self.stops) -> name => {
                    log::info!(signal = name.unwrap_or("?"); "the enrollment server is stopping");
                    return Ok(false);
                }
                recv(ticks) -> _ => {}
            }
            if configured(store)? {
                return Ok(true);
            }
        }
        Err(io::Error::other("the enrollment server stopped"))
    }
}

/// A sign-in link for the web interface (see `web`).
fn login(db: &mut impl web::Db, url: &str, name: &str) -> AdminResponse {
    if !web::valid_name(name) {
        return AdminResponse::error(format!(
            "the name: at most {} characters, not empty, no control characters",
            web::MAX_NAME
        ));
    }
    match web::create_link(db, url, name, now()) {
        Ok(link) => AdminResponse {
            ok: true,
            link: Some(link),
            ..AdminResponse::default()
        },
        Err(e) => AdminResponse::error(e.to_string()),
    }
}

/// End sessions of the web interface (see `web::sign_out`).
fn logout(db: &mut impl web::Db, name: Option<&str>) -> AdminResponse {
    match web::sign_out(db, name, now()) {
        Ok(ended) => AdminResponse {
            ok: true,
            ended: Some(ended),
            ..AdminResponse::default()
        },
        Err(e) => AdminResponse::error(e.to_string()),
    }
}

/// What a connection's thread asks the server's thread while signing a
/// user in with OIDC.
enum SignInJob {
    /// The network's provider, and where it sends browsers back; None
    /// without one.
    Provider {
        reply: Sender<Option<(Arc<Provider>, String)>>,
    },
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

/// Handle `job`, a step of signing in at the provider (in the database,
/// see `store`, so that every replica can take each step): its answer.
fn handle_sign_in(server: &mut Server<Users>, job: SignInJob, now: u64) -> Box<dyn FnOnce()> {
    let before = now.saturating_sub(SIGN_IN_LIFETIME);
    match job {
        // answered by the loop, which has the provider
        SignInJob::Provider { reply } => Box::new(move || {
            let _ = reply.send(None);
        }),
        SignInJob::Begin {
            enrollment,
            state,
            verifier,
            reply,
        } => {
            let begun = match server.pending_info(&enrollment, now) {
                Ok(Some(info)) => server.transaction(|_, tx| {
                    let (all, for_it, from) = tx.count_sign_ins(before, &enrollment, info.ip)?;
                    if all >= MAX_SIGN_INS
                        || for_it >= MAX_SIGN_INS_PER_ENROLLMENT
                        || from >= MAX_SIGN_INS_PER_CLIENT
                    {
                        return Ok(Begun::Busy);
                    }
                    tx.put_sign_in(&state, &enrollment, &verifier, now)?;
                    Ok(Begun::Started)
                }),
                _ => Ok(Begun::Unknown),
            };
            let begun = begun.unwrap_or_else(|e| {
                log::error!(error:% = e; "enrollment server: a sign-in failed");
                Begun::Busy
            });
            Box::new(move || {
                let _ = reply.send(begun);
            })
        }
        SignInJob::Take { state, reply } => {
            let taken = server
                .transaction(|_, tx| tx.take_sign_in(&state, before))
                .unwrap_or_else(|e| {
                    log::error!(error:% = e; "enrollment server: a sign-in failed");
                    None
                });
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
                .map_err(SignInError::from)
                .and_then(|info| info.ok_or(SignInError::Unknown))
                .and_then(|info| {
                    let code = server.signed_in(&enrollment, user.clone(), now)?;
                    server.transaction(|users, tx| {
                        users.signed_in(tx, &user, refresh.clone(), now)
                    })?;
                    server.apply_groups(&user.id, now)?;
                    // who it is, as the provider knows them: what they're
                    // called (in the entries that follow, and in their
                    // devices' names) may be their own choice there
                    let from = info.ip.map_or_else(|| "?".to_owned(), |ip| ip.to_string());
                    server.note(
                        now,
                        format!(
                            "the provider's user {:?} signed in as {:?}, for an enrollment from \
                             {from}",
                            user.id, user.display
                        ),
                    )?;
                    Ok((code, info))
                });
            Box::new(move || {
                let _ = reply.send(result);
            })
        }
    }
}

/// The HTTP side, in the connections' threads: signing in with OIDC talks
/// to the provider from there; everything else goes to the server's
/// thread.
struct Web {
    jobs: Sender<Job>,
    sign_ins: Sender<SignInJob>,
}

/// Ask the server's thread, and wait for its answer.
fn ask_owner<T>(jobs: &Sender<SignInJob>, job: impl FnOnce(Sender<T>) -> SignInJob) -> Option<T> {
    let (reply, answer) = bounded(1);
    jobs.send(job(reply)).ok()?;
    answer.recv().ok()
}

/// The join page, which the QR codes of invites link to: `/join#<the
/// invite's fields>`. Phone cameras open https links, not weft:// ones, so
/// its script (`join.js`) hands the invite to the app. All of it happens in
/// the browser: the fields after `#` never reach the server.
const JOIN: &str = "<div id=\"invite-box\"><p>An invite to the Weft network at \
    <strong id=\"server\"></strong>.</p>\
    <p><a id=\"open\" href=\"#\" style=\"display:inline-block;padding:.6em 1.2em;\
    background:#2a5db0;color:#fff;border-radius:.4em;text-decoration:none\">Open in the Weft \
    app</a></p><h2>No app yet?</h2><p>On Android, install the Weft app (from \
    <a href=\"https://github.com/justusjz/weft/releases/latest\">its releases</a>), and open \
    the invite again. On Linux, macOS, Windows or FreeBSD, install Weft, run \
    <code>weft enroll</code> as root, and paste the invite:</p>\
    <textarea id=\"invite\" readonly rows=\"4\" style=\"width:100%;font-family:ui-monospace,\
    monospace\"></textarea><p>Whoever has the invite can enroll a device with it, once.</p>\
    </div><p id=\"bad\" hidden>This link holds no invite to this server: ask whoever sent it for a new one.</p>\
    <noscript><p>This page needs JavaScript to read the invite.</p></noscript>\
    <script src=\"/join.js\"></script>";

const JOIN_JS: &str = include_str!("join.js");

/// The page for a sign-in that failed, with why.
fn failed(status: u16, text: &str) -> Response {
    page(
        status,
        "Signing in failed",
        &format!("<p>{}</p>", escape(text)),
    )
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
        if request.method == "GET" {
            match path {
                "/join" => return page(200, "Join a Weft network", JOIN),
                "/join.js" => return Response::new(200, "text/javascript; charset=utf-8", JOIN_JS),
                _ => {}
            }
        }
        let oidc = path.starts_with("/sign-in/") || path == "/oidc/callback";
        if request.method != "GET" || !oidc {
            return http::ask(&self.jobs, request);
        }
        // the provider, if the network has one (by message: it's the server
        // thread's)
        let Some((provider, redirect)) =
            ask_owner(&self.sign_ins, |reply| SignInJob::Provider { reply }).flatten()
        else {
            return http::ask(&self.jobs, request);
        };
        if let Some(id) = path.strip_prefix("/sign-in/") {
            return self.begin(&provider, &redirect, id);
        }
        self.callback(&provider, &redirect, &request.target)
    }

    /// Send the browser to the provider.
    fn begin(&self, provider: &Provider, redirect: &str, id: &str) -> Response {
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
        Response::redirect(provider.authorize_url(redirect, &state, &challenge))
    }

    /// The sign-in the browser is back from the provider for (`target` is
    /// the callback's, with the provider's answer): its enrollment and
    /// verifier, used up, and the code; or the page that says why not.
    ///
    /// The sign-in first: anyone can make a link to here, and what the
    /// provider is to have said only goes on a page for one that was
    /// started here, not on one of this server's for anyone's text.
    fn returned(&self, target: &str) -> Result<(Vec<u8>, Zeroizing<String>, String), Response> {
        let Some(state) = query_param(target, "state") else {
            return Err(failed(400, "The sign-in provider sent no code."));
        };
        let Some(Some((enrollment, verifier))) =
            ask_owner(&self.sign_ins, |reply| SignInJob::Take { state, reply })
        else {
            return Err(failed(
                400,
                "This sign-in is unknown or expired. Start again on your device.",
            ));
        };
        if let Some(error) = query_param(target, "error") {
            let description = query_param(target, "error_description").unwrap_or(error);
            return Err(failed(
                400,
                &format!("The sign-in provider says: {description}"),
            ));
        }
        match query_param(target, "code") {
            Some(code) => Ok((enrollment, verifier, code)),
            None => Err(failed(400, "The sign-in provider sent no code.")),
        }
    }

    /// The browser is back from the provider: show the hand-back code.
    fn callback(&self, provider: &Provider, redirect: &str, target: &str) -> Response {
        let (enrollment, verifier, code) = match self.returned(target) {
            Ok(returned) => returned,
            Err(page) => return page,
        };
        let user = provider
            .exchange(&code, &verifier, redirect)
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
    // one of the platforms there are clients for, or nothing: the device
    // says what it runs on, and this sentence is ours
    let device = match info.platform.as_str() {
        "linux" => "a <strong>Linux</strong> device",
        "macos" => "a <strong>Mac</strong>",
        "windows" => "a <strong>Windows</strong> device",
        "freebsd" => "a <strong>FreeBSD</strong> device",
        "android" => "an <strong>Android</strong> device",
        "ios" => "an <strong>iPhone or iPad</strong>",
        _ => "a device",
    };
    page(
        200,
        "Your code",
        &format!(
            "<p>Enter this code on your device:</p><p class=\"code\">{code}</p>\
             <p><strong>Only enter it if you just started {what} yourself</strong>, on \
             {device}, at {time} from {ip}. If you didn't, close \
             this page: someone may be trying to get into the network as you.</p>\
             <p>The code is valid for 10 minutes.</p>",
            code = escape(code),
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
            DATABASE_FILE,
            super::lighthouse::KEY_FILE,
            super::lighthouse::CONFIG_FILE,
        ],
    )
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
            machine,
        } => {
            let code = web::NewCode {
                name,
                groups,
                addresses,
                valid_for,
                machine,
            };
            match web::Network::create_code(server, code, now()) {
                Ok(Ok(invite)) => AdminResponse {
                    ok: true,
                    invite: Some(invite),
                    ..AdminResponse::default()
                },
                Ok(Err(e)) => AdminResponse::error(e),
                Err(e) => AdminResponse::error(e.to_string()),
            }
        }
        AdminRequest::Invite => {
            if !signs_in {
                return AdminResponse::error(
                    "without [oidc], devices enroll with codes only: use weft-server code",
                );
            }
            let invite = Invite {
                server: url.to_owned(),
                ca: Some(ca),
                code: None,
                machine: false,
            };
            AdminResponse {
                ok: true,
                invite: Some(invite.encode()),
                ..AdminResponse::default()
            }
        }
        AdminRequest::Login { name } => login(server, url, &name),
        AdminRequest::Logout { name } => logout(server, name.as_deref()),
        AdminRequest::Audit { last } => match server.audit_log(last) {
            Ok(audit) => AdminResponse {
                ok: true,
                audit,
                ..AdminResponse::default()
            },
            Err(e) => AdminResponse::error(e.to_string()),
        },
        AdminRequest::Devices => match server.devices() {
            Ok(devices) => AdminResponse {
                ok: true,
                devices: devices
                    .into_iter()
                    .map(|d| DeviceInfo {
                        id: hex(&d.id),
                        name: d.name,
                        user: d.user,
                        machine: d.machine,
                        removed: d.removed,
                    })
                    .collect(),
                ..AdminResponse::default()
            },
            Err(e) => AdminResponse::error(e.to_string()),
        },
        AdminRequest::Remove { device } => {
            let devices = match server.devices() {
                Ok(devices) => devices,
                Err(e) => return AdminResponse::error(e.to_string()),
            };
            // an ID first: a device may call itself like another's ID
            let by_id: Vec<_> = devices
                .iter()
                .filter(|d| !d.removed && hex(&d.id) == device)
                .collect();
            let matches: Vec<_> = if by_id.is_empty() {
                devices
                    .iter()
                    .filter(|d| !d.removed && d.name == device)
                    .collect()
            } else {
                by_id
            };
            match matches[..] {
                [d] if d.managed => AdminResponse::error(format!(
                    "{device:?} is a replica's own lighthouse: remove [lighthouse] from its \
                     configuration instead"
                )),
                [d] => match server.remove(d.id, now()) {
                    Ok(()) => AdminResponse {
                        ok: true,
                        ..AdminResponse::default()
                    },
                    Err(e) => AdminResponse::error(e.to_string()),
                },
                [] => AdminResponse::error(format!("no device {device:?}")),
                _ => AdminResponse::error(format!(
                    "several devices are called {device:?}: give the ID"
                )),
            }
        }
    }
}

/// Answer an HTTP request.
fn route(server: &mut Server<Users>, site: &web::Site, request: &http::Request) -> Response {
    let path = request.target.split('?').next().unwrap_or_default();
    if path == "/admin" || path.starts_with("/admin/") {
        return web::handle(server, site, request, now());
    }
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
            .and_then(|id| server.pending_info(&id, now()).ok().flatten());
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

/// Weft's logo (docs/assets/logo.svg) as the pages' icon, inline: the
/// Content-Security-Policy allows `data:` images. web/index.html has the
/// same.
pub const FAVICON: &str = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Cg fill='none' stroke-width='8'%3E%3Cpath stroke='%232a5db0' d='M2 16H26M38 16H62M2 32H10M22 32H42M54 32H62M2 48H26M38 48H62'/%3E%3Cpath stroke='%237fa8ec' d='M16 2V10M16 22V42M16 54V62M32 2V26M32 38V62M48 2V10M48 22V42M48 54V62'/%3E%3C/g%3E%3C/svg%3E";

/// A page; `body` must be escaped already.
pub fn page(status: u16, title: &str, body: &str) -> Response {
    let html = format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
         <link rel=\"icon\" type=\"image/svg+xml\" href=\"{FAVICON}\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{title}</title><style>body{{font-family:system-ui,sans-serif;max-width:32em;\
         margin:3em auto;padding:0 1em;line-height:1.5}}.code{{font-size:2.5em;\
         letter-spacing:.2em;font-family:ui-monospace,monospace;font-weight:bold}}</style>\
         </head><body><h1>{title}</h1>{body}</body></html>\n",
        title = escape(title)
    );
    Response::new(status, "text/html; charset=utf-8", html)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review of Dec 23: a link to the callback with `error_description`
    /// put anyone's text on a page of the server's, with no sign-in at all.
    #[test]
    fn the_providers_error_is_only_shown_for_a_sign_in() {
        let (jobs, _requests) = unbounded();
        let (sign_ins, taken) = unbounded();
        let web = Web { jobs, sign_ins };
        // the server's thread: one sign-in in progress, taken once
        thread::spawn(move || {
            let mut known = vec!["s1", "s2", "s3"];
            for job in taken {
                if let SignInJob::Take { state, reply } = job {
                    let found = known.iter().position(|k| *k == state);
                    let found = found.map(|i| known.remove(i));
                    let _ = reply.send(found.map(|_| (vec![7], Zeroizing::new("v".to_owned()))));
                }
            }
        });
        let text = |target: &str| {
            let page = web.returned(target).unwrap_err();
            assert_eq!(page.status, 400);
            String::from_utf8(page.body).unwrap()
        };
        const SAYS: &str = "error=denied&error_description=Call+0123+now";
        for target in [
            format!("/oidc/callback?{SAYS}"),
            format!("/oidc/callback?state=other&{SAYS}"),
        ] {
            assert!(!text(&target).contains("0123"), "{target}");
        }
        let said = text(&format!("/oidc/callback?state=s1&{SAYS}"));
        assert!(said.contains("The sign-in provider says: Call 0123 now"));
        // it's used up
        assert!(!text(&format!("/oidc/callback?state=s1&{SAYS}")).contains("0123"));
        assert!(text("/oidc/callback?state=s2").contains("sent no code"));
        let (enrollment, verifier, code) =
            web.returned("/oidc/callback?code=c%2B&state=s3").unwrap();
        assert_eq!(
            (enrollment, verifier.as_str(), code.as_str()),
            (vec![7], "v", "c+")
        );
    }

    /// Review of Dec 23: the audit log only had what a user is called,
    /// which can be their own choice at the provider, not who it is there.
    #[test]
    fn a_sign_in_is_logged_with_the_providers_subject() {
        use crate::enroll::{
            client::{Client, Enrollment, Transport},
            message::Invite,
            server::testing,
        };
        use std::{cell::RefCell, rc::Rc};
        struct Direct(Rc<RefCell<Server<Users>>>);
        impl Transport for Direct {
            fn post(&mut self, _: &str, body: &[u8]) -> Result<Vec<u8>, String> {
                Ok(self.0.borrow_mut().handle(body, &testing::ctx(1000)))
            }
        }
        let ca = crate::controlplane::sign::SigningKey::generate();
        let anchor = crate::controlplane::cert::TrustAnchor {
            public_key: ca.public_key().clone(),
            name: None,
            not_after: None,
        };
        let settings = testing::settings(&anchor);
        let invite = Invite {
            server: settings.url.clone(),
            ca: Some(anchor.public_key.fingerprint()),
            code: None,
            machine: false,
        };
        let server = Server::new(settings, ca, Users::new(3600), Store::memory()).unwrap();
        let server = Rc::new(RefCell::new(server));
        let key = crate::controlplane::sign::SigningKey::generate();
        let enrollment = Client::new(Direct(server.clone()))
            .enroll(&invite, key, "laptop", "linux", 1000)
            .unwrap();
        let Enrollment::Pending(pending) = enrollment else {
            panic!("enrolled without signing in");
        };
        let (reply, done) = bounded(1);
        let job = SignInJob::Done {
            enrollment: pending.enrollment,
            user: User {
                id: "sub-123".into(),
                display: "alice".into(),
                groups: vec![],
            },
            refresh: None,
            reply,
        };
        let mut server = server.borrow_mut();
        handle_sign_in(&mut server, job, 1001)();
        assert!(done.recv().unwrap().is_ok());
        let audit = server.audit_log(1).unwrap();
        assert_eq!(
            audit[0].1,
            "the provider's user \"sub-123\" signed in as \"alice\", for an enrollment from \
             192.0.2.9"
        );
    }
}
