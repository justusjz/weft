//! Running the node from the command line (`weft run`): reads the
//! configuration file (on Linux and macOS again on SIGHUP), protects the
//! process's
//! memory, and runs the node (on Linux in the sandbox) until told to stop:
//! SIGINT or SIGTERM, on Windows Ctrl-C, Ctrl-Break or closing the console.
//! On macOS too, SIGHUP reloads.

use std::{io, path::Path, thread};

use super::{
    config::Config,
    instance::{Prepared, Tun},
    invalid, logging,
};
#[cfg(target_os = "linux")]
use super::{config::Sandbox, sandbox};
use crate::sys::{
    self,
    signals::{Signal, Signals},
};

/// Warn if the configuration holds a secret but others may read it. Only
/// a warning, since Weft never checked this before.
#[cfg(unix)]
fn warn_if_readable(path: &Path, config: &Config) {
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
fn warn_if_readable(_path: &Path, _config: &Config) {}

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

/// Keep secrets out of swap and core dumps. Runs before any secret is loaded.
fn protect_memory(lock: bool) -> io::Result<()> {
    sys::memory::no_dumps()?;
    if !lock {
        log::warn!("memory isn't locked (lock_memory = false): keys may be swapped out");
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

/// What a reloaded configuration is checked against: on Linux, that the
/// sandbox can read its files.
struct Checks {
    #[cfg(target_os = "linux")]
    sandbox: Sandbox,
    #[cfg(target_os = "linux")]
    config_dir: std::path::PathBuf,
}

impl Checks {
    fn check(&self, _config: &Config) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if self.sandbox.enabled() {
            sandbox::check_files(_config, &self.config_dir)?;
        }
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
/// SIGHUP), protects its memory, and runs the node in the sandbox.
fn run_node(config_path: &Path) -> io::Result<()> {
    let config = Config::load(config_path).map_err(invalid)?;
    logging::set_level(config.log_level);
    #[cfg(not(target_os = "linux"))]
    check_supported(&config)?;
    warn_if_readable(config_path, &config);
    protect_memory(config.lock_memory)?;
    let checks = Checks {
        #[cfg(target_os = "linux")]
        sandbox: config.sandbox,
        #[cfg(target_os = "linux")]
        config_dir: sandbox::config_dir(config_path)?,
    };
    checks.check(&config)?;
    #[cfg(target_os = "linux")]
    let lock_memory = config.lock_memory;
    // before the sandbox: on Linux, this needs a socket pair and signal
    // handlers
    let mut signals = Signals::new()?;
    let prepared = Prepared::new(config, Tun::Create)?;
    // before any thread starts, so that they all inherit it
    #[cfg(target_os = "linux")]
    {
        match checks.sandbox {
            Sandbox::On => sandbox::enter(&checks.config_dir, lock_memory, false)?,
            Sandbox::Log => {
                sandbox::enter(&checks.config_dir, lock_memory, true)?;
                log::warn!(
                    "seccomp only logs system calls outside the allowlist (sandbox = \"log\"), \
                     instead of ending Weft"
                );
            }
            Sandbox::Off => log::warn!("no sandbox (sandbox = false): only for debugging"),
        }
        if checks.sandbox.enabled() {
            sandbox::check_readable(config_path, prepared.config())?;
        }
    }
    // only now: a failed check above would make "started" misleading
    let node = prepared.start()?;
    let signals_handle = signals.handle();
    thread::scope(|scope| {
        let node = &node;
        let checks = &checks;
        thread::Builder::new()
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
                            let reloaded = reload(config_path, checks).and_then(|config| {
                                let level = config.log_level;
                                node.reload(config)?;
                                Ok(level)
                            });
                            match reloaded {
                                Ok(level) => logging::set_level(level),
                                Err(e) => log::error!(
                                    error:% = e;
                                    "reload failed, keeping the current configuration"
                                ),
                            }
                        }
                    }
                }
            })?;
        // stopped by a signal, or by an error; either way, the signal
        // thread is done
        let result = node.wait();
        signals_handle.close();
        result
    })
}

/// Read the configuration file again (on SIGHUP), for `Node::reload`.
fn reload(path: &Path, checks: &Checks) -> io::Result<Config> {
    let config = Config::load(path).map_err(invalid)?;
    warn_if_readable(path, &config);
    checks.check(&config)?;
    Ok(config)
}
