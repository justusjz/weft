//! Running the node from the command line (`weft run`): reads the
//! configuration file (again on SIGHUP), protects the process's memory,
//! and runs the node in the sandbox until SIGINT or SIGTERM.

use std::{io, path::Path, thread};

use signal_hook::{
    consts::{SIGHUP, SIGINT, SIGTERM},
    iterator::Signals,
};

use super::{
    config::{Config, Sandbox},
    instance::{Prepared, Tun},
    invalid, logging, memory, sandbox,
};

/// Warn if the configuration holds a secret but others may read it. Only
/// a warning, since Weft never checked this before.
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

/// Keep secrets out of swap and core dumps. Runs before any secret is loaded.
fn protect_memory(lock: bool) -> io::Result<()> {
    memory::no_dumps()?;
    if !lock {
        log::warn!("memory isn't locked (lock_memory = false): keys may be swapped out");
        return Ok(());
    }
    memory::lock_all().map_err(|reason| {
        invalid(format!(
            "can't lock memory ({reason}). Weft locks its memory so that keys can't end up in swap. \
             Run it as root or with CAP_IPC_LOCK (Docker: --cap-add IPC_LOCK), or raise the \
             memlock limit. Only if swapping is acceptable on this machine (no swap, or \
             encrypted swap), set lock_memory = false."
        ))
    })
}

/// Run a node with the given configuration file, until SIGINT or SIGTERM.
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
    warn_if_readable(config_path, &config);
    protect_memory(config.lock_memory)?;
    let config_dir = sandbox::config_dir(config_path)?;
    let sandboxed = config.sandbox;
    if sandboxed.enabled() {
        sandbox::check_files(&config, &config_dir)?;
    }
    let lock_memory = config.lock_memory;
    // before the sandbox: this needs a socket pair and signal handlers
    let mut signals = Signals::new([SIGINT, SIGTERM, SIGHUP])?;
    let prepared = Prepared::new(config, Tun::Create)?;
    // before any thread starts, so that they all inherit it
    match sandboxed {
        Sandbox::On => sandbox::enter(&config_dir, lock_memory, false)?,
        Sandbox::Log => {
            sandbox::enter(&config_dir, lock_memory, true)?;
            log::warn!(
                "seccomp only logs system calls outside the allowlist (sandbox = \"log\"), \
                 instead of ending Weft"
            );
        }
        Sandbox::Off => log::warn!("no sandbox (sandbox = false): only for debugging"),
    }
    if sandboxed.enabled() {
        sandbox::check_readable(config_path, prepared.config())?;
    }
    // only now: a failed check above would make "started" misleading
    let node = prepared.start()?;
    let signals_handle = signals.handle();
    thread::scope(|scope| {
        let node = &node;
        thread::Builder::new()
            .name("signals".into())
            .spawn_scoped(scope, move || {
                for signal in signals.forever() {
                    if signal != SIGHUP {
                        let name = match signal {
                            SIGINT => "SIGINT",
                            SIGTERM => "SIGTERM",
                            _ => "?",
                        };
                        log::info!(signal = name; "stopping");
                        node.stop();
                        return;
                    }
                    let reloaded = reload(config_path, &config_dir, sandboxed).and_then(|config| {
                        let level = config.log_level;
                        node.reload(config)?;
                        Ok(level)
                    });
                    match reloaded {
                        Ok(level) => logging::set_level(level),
                        Err(e) => {
                            log::error!(error:% = e; "reload failed, keeping the current configuration")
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
fn reload(path: &Path, config_dir: &Path, sandboxed: Sandbox) -> io::Result<Config> {
    let config = Config::load(path).map_err(invalid)?;
    warn_if_readable(path, &config);
    if sandboxed.enabled() {
        sandbox::check_files(&config, config_dir)?;
    }
    Ok(config)
}

