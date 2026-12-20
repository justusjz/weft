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
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use crossbeam_channel::{Receiver, Sender, select, unbounded};
use serde::{Deserialize, Serialize};

use crate::{
    controlplane::sign::{MLDSA65_P384, SigningKey},
    enroll::{
        message::{Blocked, BlockedEntry, hex},
        server::{DeviceId, Directory, ManagedNode, Server, renew_after},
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

/// The server configuration's `[lighthouse]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LighthouseConfig {
    /// UDP address and port to listen on.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Where devices reach it, as in a node's `[hosts]` (a host name or IP
    /// address, and a port): every device gets every replica's.
    pub endpoint: String,
    /// Also relay for the devices (all of them use it).
    #[serde(default)]
    pub relay: bool,
    /// As a node's `lock_memory`.
    #[serde(default = "default_true")]
    pub lock_memory: bool,
    /// The lighthouse's local API (each node on a machine needs its own).
    #[serde(default = "default_local_api")]
    pub local_api: String,
}

fn default_listen() -> SocketAddr {
    "[::]:4242".parse().unwrap()
}
fn default_true() -> bool {
    true
}
fn default_local_api() -> String {
    DEFAULT_LOCAL_API.into()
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
    blocked: Vec<NodeBlocked>,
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
    supervisor: Option<(Sender<()>, JoinHandle<()>)>,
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
        Ok(Lighthouse {
            config,
            dir: dir.to_owned(),
            id,
            key,
            written: None,
            supervisor: None,
        })
    }

    /// Renew the lighthouse's certificate if it's time (or its key is
    /// missing), and write its configuration if anything in it changed. A
    /// crash between the renewal and writing its key leaves a key that
    /// isn't the device's: the next start makes a new one. A running
    /// lighthouse reloads.
    pub fn update<D: Directory>(&mut self, server: &mut Server<D>, now: u64) -> io::Result<()> {
        let certificate = server.certificate(&self.id)?.expect("the managed device");
        if self.key.is_none() || now >= renew_after(&certificate) {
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
        super::reference::write_state(&self.dir.join(CONFIG_FILE), text.as_bytes())?;
        self.written = Some(text.into_bytes());
        if let Some((reload, _)) = &self.supervisor {
            let _ = reload.send(());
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
            blocked,
        };
        let text = toml::to_string(&config).map_err(io::Error::other)?;
        Ok(format!(
            "# Written by the enrollment server (weft server run): changes are overwritten.\n{text}"
        ))
    }

    /// Start the lighthouse (after the first `update`), and keep it
    /// running: restarted after it stopped, with a growing delay.
    pub fn start(&mut self) -> io::Result<()> {
        let exe = std::env::current_exe()?;
        let config = self.dir.join(CONFIG_FILE);
        let local_api = self.config.local_api.clone();
        let (reload, reloads) = unbounded();
        let handle = thread::Builder::new()
            .name("lighthouse".into())
            .spawn(move || supervise(&exe, &config, &local_api, &reloads))?;
        self.supervisor = Some((reload, handle));
        Ok(())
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
fn supervise(exe: &Path, config: &Path, local_api: &str, reloads: &Receiver<()>) {
    let mut child: Option<(Child, Instant)> = None;
    let mut backoff = FIRST_BACKOFF;
    let mut next_start = Instant::now();
    let mut reload = false;
    loop {
        if child.is_none() && Instant::now() >= next_start {
            match Command::new(exe)
                .arg("run")
                .arg("--config")
                .arg(config)
                .spawn()
            {
                Ok(started) => {
                    child = Some((started, Instant::now()));
                    // it reads the configuration as it is now
                    reload = false;
                }
                Err(e) => {
                    log::warn!(error:% = e; "can't start the lighthouse");
                    next_start = Instant::now() + backoff;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
            }
        }
        select! {
            recv(reloads) -> message => match message {
                Ok(()) => reload = true,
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
    }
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
