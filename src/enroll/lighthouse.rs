//! A replica's own lighthouse (`[lighthouse]`): a node the reference
//! server runs as a child process (`weft run`, with its own sandboxed node), with a
//! configuration the server writes itself. The server issues the
//! lighthouse's certificates from its CA, without the protocol: it makes
//! a new key about halfway through each certificate's lifetime, and keeps
//! the lighthouse's CAs and blocklist up to date, then asks it to reload
//! through its local API.
//!
//! The CA key stays in the server's process: the lighthouse's node, which
//! parses what comes in over UDP, only ever has its own key (see "The
//! Server's Own Lighthouse" in docs/enrollment-server.md).
//!
//! The lighthouse is a device of the server's (managed, see
//! `Server::create_managed`), one per replica: devices get every replica's
//! in their bundles, and their addresses are never allocated to others.

use std::{
    collections::VecDeque,
    io::{self, BufRead, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use crossbeam_channel::{Receiver, Sender, select, unbounded};
use serde::Serialize;

use crate::{
    Prefix,
    controlplane::sign::{MLDSA65_P384, SigningKey},
    enroll::{
        message::{Blocked, BlockedEntry, hex},
        server::{DeviceId, ManagedNode, renew_after},
        store::{Directory, Server},
    },
    node::{
        api,
        files::{self, LABEL_PRIVATE_KEY},
    },
};

/// The lighthouse's files in the server's state directory.
pub const KEY_FILE: &str = "lighthouse.key";
pub const CONFIG_FILE: &str = "lighthouse.toml";
/// The replica's ID, which tells its own lighthouse from the others'.
pub const REPLICA_FILE: &str = "replica";
/// Its name, in its certificate and the device list.
const NAME: &str = "lighthouse";
const PLATFORM: &str = "the server's own lighthouse";
/// Restarts after it stopped: first after this long, doubling up to
/// `MAX_BACKOFF`, and back to the first once it ran for `STABLE`.
const FIRST_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const STABLE: Duration = Duration::from_secs(60);
/// How often the supervisor asks the running lighthouse for its status
/// and hostmap (for the web interface's status page).
const CHECK_INTERVAL: Duration = Duration::from_secs(15);
/// The lighthouse's last log lines the status page shows.
const LOG_LINES: usize = 200;
/// Longer log lines are cut there.
const LOG_LINE_MAX: usize = 2000;
/// How long it gets to stop after SIGTERM, before it's killed.
#[cfg(unix)]
const STOP_TIMEOUT: Duration = Duration::from_secs(10);

pub const DEFAULT_LOCAL_API: &str = if cfg!(windows) {
    r"\\.\pipe\weft-server-lighthouse"
} else if cfg!(target_os = "macos") {
    "/var/run/weft/server-lighthouse.sock"
} else {
    "/run/weft/server-lighthouse.sock"
};

/// A replica's lighthouse (`weft-server run --lighthouse ...`).
#[derive(Debug)]
pub struct LighthouseConfig {
    /// UDP address and port to listen on.
    pub listen: SocketAddr,
    /// Where devices reach it, as in a node's `[hosts]` (a host name or IP
    /// address, and a port): every device gets every replica's.
    pub endpoint: String,
    /// Also relay for the devices (all of them use it).
    pub relay: bool,
    /// As a node's `lock_memory`.
    pub lock_memory: bool,
    /// The lighthouse's local API (each node on a machine needs its own).
    pub local_api: String,
}

/// The lighthouse's configuration file, as the server writes it.
#[derive(Serialize)]
struct NodeConfig<'a> {
    listen: String,
    key: String,
    certificate: String,
    ca: Vec<String>,
    am_lighthouse: bool,
    am_relay: bool,
    lock_memory: bool,
    local_api: &'a str,
    /// The network's routes go through the lighthouse: it serves them
    /// through its own proxy (see `node::gateway`), on Linux.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    gateway_proxy: bool,
    /// It answers for the devices' names.
    #[serde(skip_serializing_if = "Option::is_none")]
    dns: Option<NodeDns>,
    blocked: Vec<NodeBlocked>,
    /// A rule per route, for the groups it's for.
    inbound: Vec<NodeRule>,
}

#[derive(Serialize)]
struct NodeDns {
    serve: NodeServe,
}

#[derive(Serialize)]
struct NodeServe {
    zone: String,
}

#[derive(Serialize)]
struct NodeRule {
    proto: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    groups: Option<Vec<String>>,
    local_cidrs: Vec<String>,
}

#[derive(Serialize)]
struct NodeBlocked {
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
}

/// The lighthouse, as the server's main thread keeps it.
pub struct Lighthouse {
    config: LighthouseConfig,
    dir: PathBuf,
    id: DeviceId,
    /// Its current key, once written.
    key: Option<SigningKey>,
    /// What its configuration file holds, to see when it's out of date.
    written: Option<Vec<u8>>,
    /// Asks the supervisor to reload the lighthouse (false) or restart it
    /// (true).
    supervisor: Option<(Sender<bool>, JoinHandle<()>)>,
    /// What the supervisor tells about the running lighthouse.
    events: Receiver<Event>,
    event_sender: Option<Sender<Event>>,
    status: Status,
}

/// What the supervisor thread tells the server's main thread, which keeps
/// the lighthouse's `Status`.
pub enum Event {
    Started,
    /// It stopped (or didn't start), and starts again after `restart_in`.
    Stopped {
        reason: String,
        restart_in: Duration,
    },
    /// A line it logged (also passed on to the server's own standard error).
    Log(String),
    /// What it said about itself through its local API.
    Checked(Box<Checked>),
}

/// The running lighthouse's own view, from its local API.
pub struct Checked {
    status: crate::controlplane::status::Status,
    hostmap: crate::controlplane::status::Hostmap,
}

/// The firewall rules that make the lighthouse serve the network's routes,
/// each to the groups it's for (everyone without any). The most specific
/// route decides, as in a routing table: a broader route's rule leaves out
/// the routes within it, or a default route for everyone would open a LAN
/// that's only for admins (devices pick their own routes).
fn gateway_rules(routes: &[crate::weft_enroll::server::ServedRoute]) -> Vec<NodeRule> {
    routes
        .iter()
        .map(|route| {
            let within: Vec<Prefix> = routes
                .iter()
                .map(|r| r.prefix)
                .filter(|&p| p != route.prefix && route.prefix.covers(p))
                .collect();
            NodeRule {
                proto: "any",
                groups: (!route.groups.is_empty()).then(|| route.groups.clone()),
                local_cidrs: without(route.prefix, &within)
                    .iter()
                    .map(Prefix::to_string)
                    .collect(),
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
    let (low, high) = match prefix.network().addr() {
        IpAddr::V4(a) => (
            IpAddr::V4(a),
            IpAddr::V4(Ipv4Addr::from_bits(
                a.to_bits() | 1 << (32 - u32::from(len)),
            )),
        ),
        IpAddr::V6(a) => (
            IpAddr::V6(a),
            IpAddr::V6(Ipv6Addr::from_bits(
                a.to_bits() | 1 << (128 - u32::from(len)),
            )),
        ),
    };
    [low, high]
        .into_iter()
        .filter_map(|addr| Prefix::new(addr, len))
        .flat_map(|half| without(half, holes))
        .collect()
}

/// The lighthouse's state, for the web interface's status page.
#[derive(Default)]
struct Status {
    running: bool,
    /// Unix seconds: since when it's running or stopped.
    since: Option<u64>,
    /// How often it stopped since the server started.
    stops: u32,
    /// Why it stopped last (an exit status, or an error starting it).
    last_stop: Option<String>,
    /// While stopped: when it starts again (Unix seconds).
    restart_at: Option<u64>,
    log: VecDeque<String>,
    /// Its last answer, and when.
    checked: Option<(u64, Box<Checked>)>,
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// This replica's ID, in the state directory: made at its first start.
pub fn replica_id(dir: &Path) -> io::Result<String> {
    let path = dir.join(REPLICA_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            let id = text.trim();
            if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid(format!("{}: not a replica ID", path.display())));
            }
            Ok(id.to_owned())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut bytes = [0u8; 16];
            aws_lc_rs::rand::fill(&mut bytes).expect("system randomness unavailable");
            let id = hex(&bytes);
            super::reference::write_state(&path, format!("{id}\n").as_bytes())?;
            Ok(id)
        }
        Err(e) => Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
    }
}

impl Lighthouse {
    /// This replica's lighthouse: the device it had, or a new one, with
    /// its endpoint and relay setting (in every bundle). Not running yet
    /// (see `start`).
    pub fn new<D: Directory>(
        config: LighthouseConfig,
        dir: &Path,
        server: &mut Server<D>,
        now: u64,
    ) -> io::Result<Lighthouse> {
        crate::node::config::HostAddr::parse(&config.endpoint)
            .map_err(|e| invalid(format!("lighthouse endpoint: {e}")))?;
        let node = ManagedNode {
            replica: replica_id(dir)?,
            endpoint: config.endpoint.clone(),
            relay: config.relay,
        };
        // the key on disk, if it's the device's: otherwise (e.g. a crash
        // after a renewal, before the new key was written) the next
        // `update` makes a new one
        let key = match files::read_secret(&dir.join(KEY_FILE)) {
            Ok(text) => Some(files::decode_key(LABEL_PRIVATE_KEY, &text)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let (id, key) = match server.managed(&node.replica)? {
            Some(id) => {
                server.set_managed(id, &node)?;
                (id, key)
            }
            None => {
                let key = SigningKey::generate_for(MLDSA65_P384).expect("known algorithm");
                // written first: a device without its key gets a new one
                write_key(dir, &key)?;
                let id = server
                    .create_managed(NAME, PLATFORM, &node, key.public_key().clone(), now)?
                    .ok_or_else(|| invalid("no certificate for the lighthouse (see the log)"))?;
                (id, Some(key))
            }
        };
        let certificate = server.certificate(&id)?.expect("the managed device");
        let key = key.filter(|k| *k.public_key() == certificate.tbs().public_key);
        log::info!(
            address:% = certificate.tbs().addresses[0].addr(),
            endpoint = node.endpoint.as_str(),
            relay = node.relay;
            "this replica's lighthouse"
        );
        let (event_sender, events) = unbounded();
        Ok(Lighthouse {
            config,
            dir: dir.to_owned(),
            id,
            key,
            written: None,
            supervisor: None,
            events,
            event_sender: Some(event_sender),
            status: Status::default(),
        })
    }

    /// Renew the lighthouse's certificate if it's time (or its key is
    /// missing, or its hostnames changed), and write its configuration if
    /// anything in it changed. A crash between the renewal and writing its key leaves a key that
    /// isn't the device's: the next start makes a new one. A running
    /// lighthouse reloads.
    pub fn update<D: Directory>(&mut self, server: &mut Server<D>, now: u64) -> io::Result<()> {
        let certificate = server.certificate(&self.id)?.expect("the managed device");
        if self.key.is_none()
            || now >= renew_after(&certificate)
            || server.hostnames_outdated(self.id)?
        {
            let key = SigningKey::generate_for(MLDSA65_P384).expect("known algorithm");
            if server.renew_managed(self.id, key.public_key(), now)? {
                write_key(&self.dir, &key)?;
                self.key = Some(key);
            } else if self.key.is_none() {
                return Err(invalid("no certificate for the lighthouse (see the log)"));
            }
            // otherwise logged, and tried again with the next update
        }
        let text = self.config_text(server, now)?;
        if self.written.as_deref() == Some(text.as_bytes()) {
            return Ok(());
        }
        let restart = self.needs_restart(&text);
        super::reference::write_state(&self.dir.join(CONFIG_FILE), text.as_bytes())?;
        self.written = Some(text.into_bytes());
        if let Some((reload, _)) = &self.supervisor {
            let _ = reload.send(restart);
        }
        Ok(())
    }

    fn config_text<D: Directory>(&self, server: &mut Server<D>, now: u64) -> io::Result<String> {
        let certificate = server.certificate(&self.id)?.expect("the managed device");
        let blocked = server
            .blocklist(now)?
            .into_iter()
            .map(|BlockedEntry { what, .. }| match what {
                Blocked::Certificate(id) => NodeBlocked {
                    certificate: Some(hex(&id)),
                    key: None,
                },
                Blocked::Key(key) => NodeBlocked {
                    certificate: None,
                    key: Some(hex(&key)),
                },
            })
            .collect();
        let config = NodeConfig {
            listen: self.config.listen.to_string(),
            key: self.dir.join(KEY_FILE).display().to_string(),
            certificate: files::encode_certificate(&certificate),
            ca: server.cas().iter().map(files::encode_ca).collect(),
            am_lighthouse: true,
            am_relay: self.config.relay,
            lock_memory: self.config.lock_memory,
            local_api: &self.config.local_api,
            gateway_proxy: cfg!(target_os = "linux") && !server.settings().routes.is_empty(),
            dns: server.settings().hostname_zone.clone().map(|zone| NodeDns {
                serve: NodeServe { zone },
            }),
            blocked,
            inbound: gateway_rules(&server.settings().routes),
        };
        let text = toml::to_string(&config).map_err(io::Error::other)?;
        Ok(format!(
            "# Written by the enrollment server (weft-server run): changes are overwritten.\n{text}"
        ))
    }

    /// Restart the lighthouse if `gateway_proxy` or `[dns.serve]` came or
    /// went (which only takes effect on a restart); otherwise a reload
    /// (`update`) is enough.
    fn needs_restart(&self, text: &str) -> bool {
        let fixed = |text: &str| {
            ["gateway_proxy = true", "[dns.serve]"].map(|line| text.lines().any(|l| l == line))
        };
        self.written
            .as_deref()
            .is_some_and(|old| fixed(&String::from_utf8_lossy(old)) != fixed(text))
    }

    /// Start the lighthouse (after the first `update`), and keep it
    /// running: restarted after it stopped, with a growing delay.
    pub fn start(&mut self) -> io::Result<()> {
        let exe = std::env::current_exe()?;
        let config = self.dir.join(CONFIG_FILE);
        let local_api = self.config.local_api.clone();
        let (reload, reloads) = unbounded();
        let events = self
            .event_sender
            .take()
            .ok_or_else(|| io::Error::other("the lighthouse runs already"))?;
        let handle = thread::Builder::new()
            .name("lighthouse".into())
            .spawn(move || supervise(&exe, &config, &local_api, &reloads, &events))?;
        self.supervisor = Some((reload, handle));
        Ok(())
    }

    /// What the supervisor tells: for the main thread's `select!` (never
    /// anything before `start`).
    pub fn events(&self) -> &Receiver<Event> {
        &self.events
    }

    /// Keep what the supervisor told.
    pub fn apply(&mut self, event: Event, now: u64) {
        let status = &mut self.status;
        match event {
            Event::Started => {
                status.running = true;
                status.since = Some(now);
                status.restart_at = None;
            }
            Event::Stopped { reason, restart_in } => {
                status.running = false;
                status.since = Some(now);
                status.stops += 1;
                status.last_stop = Some(reason);
                status.restart_at = Some(now + restart_in.as_secs());
                status.checked = None;
            }
            Event::Log(line) => {
                if status.log.len() == LOG_LINES {
                    status.log.pop_front();
                }
                status.log.push_back(line);
            }
            Event::Checked(checked) => status.checked = Some((now, checked)),
        }
    }

    /// The lighthouse's state, as the web interface's status page shows it.
    pub fn status<D: Directory>(&self, server: &mut Server<D>) -> io::Result<serde_json::Value> {
        let certificate = server.certificate(&self.id)?.expect("the managed device");
        let tbs = certificate.tbs();
        let status = &self.status;
        let checked = status.checked.as_ref().map(|(at, checked)| {
            let nodes: Vec<_> = checked
                .hostmap
                .nodes
                .iter()
                .map(|node| {
                    serde_json::json!({
                        "address": node.address,
                        "name": node.name,
                        "addresses": node.addresses,
                        "relays": node.relays,
                    })
                })
                .collect();
            let tunnels = checked
                .status
                .peers
                .iter()
                .filter(|peer| peer.state == crate::controlplane::status::PeerState::Up)
                .count();
            serde_json::json!({
                "at": at,
                "uptime": checked.status.uptime,
                "tunnels": tunnels,
                "nodes": nodes,
            })
        });
        Ok(serde_json::json!({
            "name": tbs.name,
            "address": tbs.addresses[0].addr().to_string(),
            "endpoint": self.config.endpoint,
            "listen": self.config.listen.to_string(),
            "relay": self.config.relay,
            "certificate_expires": tbs.not_after,
            "running": status.running,
            "since": status.since,
            "stops": status.stops,
            "last_stop": status.last_stop,
            "restart_at": status.restart_at,
            "checked": checked,
            "log": status.log,
        }))
    }
}

/// Pass the lighthouse's standard error on to ours, line by line, and to
/// the main thread, until it closes.
fn forward_log(stderr: impl io::Read, events: &Sender<Event>) {
    let mut reader = io::BufReader::new(stderr);
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let _ = io::stderr().lock().write_all(&line);
        let text = String::from_utf8_lossy(&line);
        let mut text = text.trim_end().to_owned();
        if text.len() > LOG_LINE_MAX {
            let mut end = LOG_LINE_MAX;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
            text.push('…');
        }
        let _ = events.send(Event::Log(text));
    }
}

fn write_key(dir: &Path, key: &SigningKey) -> io::Result<()> {
    super::reference::write_state(
        &dir.join(KEY_FILE),
        files::encode_key(LABEL_PRIVATE_KEY, key).as_bytes(),
    )
}

impl Drop for Lighthouse {
    /// Stops the lighthouse, and waits for it.
    fn drop(&mut self) {
        if let Some((reload, handle)) = self.supervisor.take() {
            drop(reload);
            let _ = handle.join();
        }
    }
}

/// Run the lighthouse until `reloads` is disconnected, then stop it. Each
/// message on `reloads` asks it to reload, through its local API (again
/// each second until it answers: it may still be starting).
fn supervise(
    exe: &Path,
    config: &Path,
    local_api: &str,
    reloads: &Receiver<bool>,
    events: &Sender<Event>,
) {
    let mut child: Option<(Child, Instant)> = None;
    let mut backoff = FIRST_BACKOFF;
    let mut next_start = Instant::now();
    let mut next_check = Instant::now();
    let mut reload = false;
    loop {
        if child.is_none() && Instant::now() >= next_start {
            match Command::new(exe)
                .arg("lighthouse")
                .arg("--config")
                .arg(config)
                .stderr(Stdio::piped())
                .spawn()
            {
                Ok(mut started) => {
                    if let Some(stderr) = started.stderr.take() {
                        let events = events.clone();
                        let _ = thread::Builder::new()
                            .name("lighthouse-log".into())
                            .spawn(move || forward_log(stderr, &events));
                    }
                    child = Some((started, Instant::now()));
                    let _ = events.send(Event::Started);
                    // it reads the configuration as it is now
                    reload = false;
                    // once it had a moment to start
                    next_check = Instant::now() + Duration::from_secs(2);
                }
                Err(e) => {
                    log::warn!(error:% = e; "can't start the lighthouse");
                    let _ = events.send(Event::Stopped {
                        reason: format!("can't start it: {e}"),
                        restart_in: backoff,
                    });
                    next_start = Instant::now() + backoff;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
            }
        }
        select! {
            recv(reloads) -> message => match message {
                Ok(false) => reload = true,
                Ok(true) => {
                    if let Some((running, _)) = child.take() {
                        stop(running);
                        let _ = events.send(Event::Stopped {
                            reason: "restarting it: its gateway proxy was turned on or off".into(),
                            restart_in: Duration::ZERO,
                        });
                    }
                    // the new one reads the configuration as it is now
                    reload = false;
                    next_start = Instant::now();
                    continue;
                }
                Err(_) => {
                    if let Some((running, _)) = child {
                        stop(running);
                    }
                    return;
                }
            },
            default(Duration::from_secs(1)) => {}
        }
        if let Some((running, started)) = &mut child {
            match running.try_wait() {
                Ok(None) => {}
                Ok(Some(status)) => {
                    if started.elapsed() >= STABLE {
                        backoff = FIRST_BACKOFF;
                    }
                    log::warn!(
                        status:% = status,
                        restart_in:? = backoff;
                        "the lighthouse stopped"
                    );
                    let _ = events.send(Event::Stopped {
                        reason: status.to_string(),
                        restart_in: backoff,
                    });
                    next_start = Instant::now() + backoff;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    child = None;
                }
                Err(e) => log::warn!(error:% = e; "can't check on the lighthouse"),
            }
        }
        if reload && child.is_some() {
            match api::request(local_api, &api::Request::Reload) {
                Ok(response) => {
                    reload = false;
                    match response.error {
                        None if response.ok => log::debug!("the lighthouse reloaded"),
                        error => log::warn!(
                            error = error.as_deref().unwrap_or("?");
                            "the lighthouse didn't reload"
                        ),
                    }
                }
                // not listening yet: again in a second
                Err(e) => log::debug!(error:% = e; "can't reach the lighthouse's local API"),
            }
        }
        if child.is_some() && Instant::now() >= next_check {
            next_check = Instant::now() + CHECK_INTERVAL;
            if let Some(checked) = check(local_api) {
                let _ = events.send(Event::Checked(Box::new(checked)));
            }
        }
    }
}

/// Ask the lighthouse about itself; None if it doesn't answer (yet).
fn check(local_api: &str) -> Option<Checked> {
    let ask = |request: &api::Request| match api::request(local_api, request) {
        Ok(response) if response.ok => Some(response),
        Ok(response) => {
            log::debug!(error = response.error.as_deref().unwrap_or("?"); "the lighthouse didn't answer");
            None
        }
        Err(e) => {
            log::debug!(error:% = e; "can't reach the lighthouse's local API");
            None
        }
    };
    let status = *ask(&api::Request::Status)?.status?;
    let hostmap = *ask(&api::Request::Hostmap)?.hostmap?;
    Some(Checked { status, hostmap })
}

/// Stop the lighthouse: SIGTERM, so that it closes its tunnels, and
/// SIGKILL if it takes too long. On Windows, it's ended right away.
fn stop(mut child: Child) {
    #[cfg(unix)]
    {
        use nix::{
            sys::signal::{Signal, kill},
            unistd::Pid,
        };
        if let Ok(pid) = i32::try_from(child.id())
            && kill(Pid::from_raw(pid), Signal::SIGTERM).is_ok()
        {
            let deadline = Instant::now() + STOP_TIMEOUT;
            while Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }
            log::warn!("the lighthouse didn't stop in time: killing it");
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::weft_enroll::server::ServedRoute;

    fn route(prefix: &str, groups: &[&str]) -> ServedRoute {
        ServedRoute {
            prefix: prefix.parse().unwrap(),
            groups: groups.iter().map(|g| g.to_string()).collect(),
        }
    }

    #[test]
    fn the_most_specific_route_decides() {
        let rules = gateway_rules(&[
            route("0.0.0.0/0", &["staff"]),
            route("192.168.1.0/24", &["admins"]),
            route("192.168.1.0/24", &["admins"]),
            route("::/0", &[]),
            route("fd00::/8", &["admins"]),
        ]);
        let staff = &rules[0];
        assert_eq!(staff.groups, Some(vec!["staff".to_string()]));
        assert_eq!(staff.local_cidrs.len(), 24);
        let set: Vec<Prefix> = staff
            .local_cidrs
            .iter()
            .map(|c| c.parse().unwrap())
            .collect();
        let reaches = |a: &str| set.iter().any(|p| p.contains(a.parse().unwrap()));
        assert!(!reaches("192.168.1.7"));
        assert!(reaches("192.168.0.255") && reaches("192.168.2.0"));
        assert!(reaches("8.8.8.8") && reaches("255.255.255.255") && reaches("0.0.0.1"));
        assert_eq!(rules[1].local_cidrs, vec!["192.168.1.0/24"]);
        // the same prefix twice: neither leaves out the other
        assert_eq!(rules[2].local_cidrs, vec!["192.168.1.0/24"]);
        assert_eq!(rules[3].groups, None);
        assert_eq!(rules[3].local_cidrs.len(), 8);
        assert!(!rules[3].local_cidrs.contains(&"fd00::/8".to_string()));
        assert!(rules[3].local_cidrs.contains(&"fe00::/7".to_string()));
        assert!(rules[3].local_cidrs.contains(&"fc00::/8".to_string()));
        assert_eq!(rules[4].local_cidrs, vec!["fd00::/8"]);
        // a route all covered by narrower ones needs no rule
        let rules = gateway_rules(&[
            route("10.0.0.0/23", &[]),
            route("10.0.0.0/24", &["a"]),
            route("10.0.1.0/24", &["b"]),
        ]);
        assert_eq!(rules.len(), 2);
    }
}
