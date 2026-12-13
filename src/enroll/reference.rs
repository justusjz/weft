//! The reference server (`weft server`): the protocol's server side for
//! one network, with its online CA, its state in one file, HTTP(S), and
//! admin commands over a local socket (enrollment codes, devices,
//! removal). Signing users in comes with OIDC (see `oidc`); without it,
//! devices enroll with enrollment codes only.
//!
//! One thread owns the state (`Server`); HTTP connections and admin
//! clients send it their requests and wait for its answers.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener},
    path::{Path, PathBuf},
    thread,
};

use crossbeam_channel::{Sender, bounded, select, unbounded};
use serde::{Deserialize, Serialize};

use crate::{
    controlplane::sign::{Fingerprint, SigningKey},
    enroll::{
        http::{self, Job, Response},
        message::{Blocked, BlockedEntry, Invite, hex, parse_hex},
        server::{Check, Context, Directory, Grant, Server, Settings},
    },
    node::{
        cli::{load_ca_key, parse_duration},
        config::HostAddr,
        files, now,
    },
    sys::api::{Client, Listener},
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
        toml::from_str(&text).map_err(|e| invalid(format!("{}: {e}", path.display())))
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
                for endpoint in endpoints {
                    HostAddr::parse(endpoint).map_err(|e| invalid(format!("hosts: {e}")))?;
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
        };
        Ok((settings, key))
    }
}

/// Without OIDC: devices enroll with codes only, so they have no users,
/// and nobody is ever checked.
struct NoUsers;

impl Directory for NoUsers {
    fn check(&mut self, _user: &str) -> Check {
        Check::Reauth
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
    let config = ServerConfig::load(path)?;
    let (settings, key) = config.settings()?;
    let ca_fingerprint = key.public_key().fingerprint();
    let url = settings.url.clone();
    fs::create_dir_all(&config.state)?;
    let mut server = Server::new(settings, key, NoUsers);
    let state_path = config.state.join(STATE_FILE);
    match fs::read(&state_path) {
        Ok(bytes) => server
            .restore(&bytes)
            .map_err(|e| invalid(format!("{}: {e}", state_path.display())))?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let tls = match (&config.tls_certificate, &config.tls_key) {
        (Some(certificate), Some(key)) => Some(http::tls_config(
            &files::read(certificate)?,
            &files::read_secret(key)?,
        )?),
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
        tls = tls.is_some();
        "enrollment server running"
    );

    let (jobs, http_jobs) = unbounded::<Job>();
    let forwarded = config.forwarded;
    thread::spawn(move || http::serve(listener, tls, forwarded, jobs));
    let (admin_jobs, admin_requests) = unbounded::<AdminJob>();
    thread::spawn(move || serve_admin(&admin_listener, &admin_jobs));

    let mut saved = server.save();
    loop {
        select! {
            recv(http_jobs) -> job => {
                let Ok((request, reply)) = job else { break };
                let _ = reply.send(route(&mut server, &request));
            }
            recv(admin_requests) -> job => {
                let Ok((request, reply)) = job else { break };
                let _ = reply.send(administer(&mut server, request, &url, ca_fingerprint));
            }
        }
        let audit = server.take_audit();
        if !audit.is_empty() {
            append_audit(&config.state, &audit)?;
        }
        let state = server.save();
        if state != saved {
            write_state(&state_path, &state)?;
            saved = state;
        }
    }
    Err(io::Error::other("the enrollment server stopped"))
}

fn write_state(path: &Path, state: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension("tmp");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    crate::sys::system::restrict(&mut options, true);
    let mut file = options.open(&temporary)?;
    file.write_all(state)?;
    file.sync_all()?;
    fs::rename(&temporary, path)
}

fn append_audit(dir: &Path, entries: &[(u64, String)]) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(dir.join(AUDIT_FILE))?;
    for (time, text) in entries {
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

fn administer<D: Directory>(
    server: &mut Server<D>,
    request: AdminRequest,
    url: &str,
    ca: Fingerprint,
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
            let matches: Vec<_> = server
                .devices()
                .filter(|(id, name, _, removed)| {
                    !removed && (hex(*id) == device || *name == device)
                })
                .map(|(id, ..)| *id)
                .collect();
            match matches[..] {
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
fn route<D: Directory>(server: &mut Server<D>, request: &http::Request) -> Response {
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
            None => page(
                404,
                "Unknown enrollment",
                "<p>This enrollment doesn't exist, or it expired. Start again on your \
                 device.</p>",
            ),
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
