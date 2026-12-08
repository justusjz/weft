//! Running the node from the command line (`weft run`): reads the
//! configuration file (again on `weft reload` through the local API, and
//! on Linux and macOS on SIGHUP), protects the process's memory, and runs
//! the node until told to stop: SIGINT or SIGTERM, on Windows Ctrl-C,
//! Ctrl-Break or closing the console.
//!
//! With the sandbox (Linux), the node runs in a process of its own, started
//! by a privileged parent (see `privsep`); otherwise in this one.

use std::{io, path::Path, sync::Mutex, thread};

#[cfg(target_os = "linux")]
use super::privsep;
use super::{
    SystemInfo,
    api::{self, Request, Response},
    config::Config,
    files,
    instance::{Prepared, Tun},
    invalid, logging,
};
use crate::sys::{
    self,
    signals::{Signal, Signals},
};

/// Warn if the configuration holds a secret but others may read it. Only
/// a warning, since Weft never checked this before.
#[cfg(unix)]
pub(super) fn warn_if_readable(path: &Path, config: &Config) {
    use std::os::unix::fs::PermissionsExt;
    if !config.has_inline_secrets() {
        return;
    }
    if let Ok(meta) = std::fs::metadata(path)
        && meta.permissions().mode() & 0o077 != 0
    {
        log::warn!(
            file:% = path.display(),
            mode = format!("{:o}", meta.permissions().mode() & 0o777).as_str();
            "the configuration holds an inline key or PSK, but others can read it: chmod 600 it"
        );
    }
}

/// Not on Windows yet, whose access rights are lists (ACLs).
#[cfg(not(unix))]
pub(super) fn warn_if_readable(_path: &Path, _config: &Config) {}

/// Settings that promise more than this system can do yet must be turned
/// off explicitly, so that a configuration never claims what doesn't
/// happen.
#[cfg(not(target_os = "linux"))]
fn check_supported(config: &Config) -> io::Result<()> {
    #[cfg(windows)]
    const NO_LOCK: &str = "lock_memory = true isn't supported on Windows yet: Weft can't keep its \
                           keys out of the page file here. Only if that's acceptable on this \
                           machine (no page file, or an encrypted disk), set lock_memory = false.";
    #[cfg(target_os = "macos")]
    const NO_LOCK: &str = "lock_memory = true isn't supported on macOS yet: Weft can't keep its \
                           keys out of swap here. macOS encrypts its swap, so they aren't \
                           readable from the disk: set lock_memory = false.";
    #[cfg(windows)]
    const NO_SANDBOX: &str = "the sandbox isn't supported on Windows yet: set sandbox = false";
    #[cfg(target_os = "macos")]
    const NO_SANDBOX: &str = "the sandbox isn't supported on macOS yet: set sandbox = false";
    if config.lock_memory {
        return Err(invalid(NO_LOCK));
    }
    if config.sandbox.enabled() {
        return Err(invalid(NO_SANDBOX));
    }
    Ok(())
}

/// Keep secrets out of swap and core dumps, warning if they may be
/// swapped out (unless `quiet`: the parent warned already). Runs before any
/// secret is loaded.
pub(super) fn protect_memory(lock: bool, quiet: bool) -> io::Result<()> {
    sys::memory::no_dumps()?;
    if !lock {
        if !quiet {
            log::warn!("memory isn't locked (lock_memory = false): keys may be swapped out");
        }
        return Ok(());
    }
    sys::memory::lock_all().map_err(|reason| {
        invalid(format!(
            "can't lock memory ({reason}). Weft locks its memory so that keys can't end up in swap. \
             {} Only if swapping is acceptable on this machine (no swap, or encrypted swap), set \
             lock_memory = false.",
            sys::memory::LOCK_HINT
        ))
    })
}

/// The MTU of the TUN device we created, which a reload may change: set by
/// whoever reloads (the node may not be able to, see `privsep`).
pub(super) struct DeviceMtu {
    name: String,
    current: Mutex<u16>,
}

impl DeviceMtu {
    pub(super) fn new(name: String, mtu: u16) -> DeviceMtu {
        DeviceMtu {
            name,
            current: Mutex::new(mtu),
        }
    }

    /// Once the node took a reloaded configuration (and so the MTU for its
    /// tunnels), set the device's MTU, if it changed.
    pub(super) fn apply(&self, mtu: u16) -> io::Result<()> {
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        if *current == mtu {
            return Ok(());
        }
        sys::tun::set_mtu(&self.name, mtu).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("the node took the new configuration, but the TUN device's MTU couldn't be set: {e}"),
            )
        })?;
        *current = mtu;
        Ok(())
    }
}

/// Run a node with the given configuration file, until told to stop.
/// Errors are logged, and end the process.
pub fn run(config_path: &Path) -> io::Result<()> {
    logging::init();
    if let Err(e) = run_node(config_path) {
        log::error!("{e}");
        std::process::exit(1);
    }
    Ok(())
}

/// The command line's node: reads the configuration file (again on
/// SIGHUP or `weft reload`), protects its memory, and runs the node: with
/// the sandbox in a process of its own.
fn run_node(config_path: &Path) -> io::Result<()> {
    let mut config = Config::load(config_path).map_err(invalid)?;
    #[cfg(target_os = "linux")]
    if config.sandbox.enabled() {
        return privsep::parent::run(config_path);
    }
    logging::set_level(config.log_level);
    #[cfg(not(target_os = "linux"))]
    check_supported(&config)?;
    warn_if_readable(config_path, &config);
    protect_memory(config.lock_memory, false)?;
    #[cfg(target_os = "linux")]
    log::warn!("no sandbox (sandbox = false): only for debugging");
    let mut signals = Signals::new()?;
    // before the TUN device: a node already listening there fails the
    // start
    let api = sys::api::Listener::bind(&config.local_api)?;
    // everything from the file system the node needs, now
    config.read_files(files::read_secret)?;
    let system = SystemInfo::read(&config)?;
    let start_mtu = config.mtu;
    let prepared = Prepared::new(config, &system, Tun::Create)?;
    let device_mtu = DeviceMtu::new(prepared.tun_name().into(), start_mtu);
    let node = prepared.start()?;
    let signals_handle = signals.handle();
    let api_handle = api.handle();
    // one at a time, whether by signal or the local API
    let reloading = Mutex::new(());
    let reload_now = || {
        let _one = reloading.lock().unwrap_or_else(|e| e.into_inner());
        let reloaded = reload(config_path).and_then(|config| {
            let (level, mtu) = (config.log_level, config.mtu);
            node.reload(config)?;
            device_mtu.apply(mtu)?;
            Ok(level)
        });
        match reloaded {
            Ok(level) => {
                logging::set_level(level);
                Ok(())
            }
            Err(e) => {
                log::error!(error:% = e; "reload failed, keeping the current configuration");
                Err(e)
            }
        }
    };
    thread::scope(|scope| {
        let reload_now = &reload_now;
        let node = &node;
        let spawned = thread::Builder::new()
            .name("signals".into())
            .spawn_scoped(scope, move || {
                for signal in signals.forever() {
                    match signal {
                        Signal::Stop(name) => {
                            log::info!(signal = name; "stopping");
                            node.stop();
                            return;
                        }
                        Signal::Reload => {
                            let _ = reload_now();
                        }
                    }
                }
            })
            .and_then(|_| {
                thread::Builder::new()
                    .name("api".into())
                    .spawn_scoped(scope, move || {
                        api::serve(&api, |request| match request {
                            Request::Reload => match reload_now() {
                                Ok(()) => Response::ok(),
                                Err(e) => Response::error(e.to_string()),
                            },
                        })
                    })
            });
        // stopped by a signal, or by an error; either way (or if a thread
        // didn't start), the signal and API threads are done
        let result = spawned.and_then(|_| node.wait());
        signals_handle.close();
        api_handle.close();
        result
    })
}

/// Read the configuration file again (on SIGHUP or `weft reload`), for
/// `Node::reload`.
fn reload(path: &Path) -> io::Result<Config> {
    let config = Config::load(path).map_err(invalid)?;
    warn_if_readable(path, &config);
    Ok(config)
}
