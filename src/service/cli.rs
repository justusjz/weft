//! `weft service`: the service itself, and who may use it.

use std::{io, sync::Arc};

use clap::Subcommand;

use super::{runner::Runner, server::Server, store};
use crate::{
    node::logging,
    sys::{
        service::{DEFAULT, Listener, user_id, user_name},
        signals::{Signal, Signals},
    },
    util::text::safe_println,
};

#[derive(Subcommand)]
pub enum ServiceCommand {
    /// Run the service (as root): it connects this computer's networks,
    /// and answers the desktop app
    Run {
        /// Started by Windows as a service
        #[cfg(windows)]
        #[arg(long, hide = true)]
        windows_service: bool,
    },
    /// Let a user manage this computer's networks with the desktop app:
    /// join and leave them, and decide on routes, DNS zones and firewall
    /// rules
    Allow {
        /// Default: who ran sudo
        user: Option<String>,
    },
    /// Take that back
    Deny { user: Option<String> },
    /// List the users who may
    Users,
    /// Have the system run the service, now and whenever it starts (on
    /// Linux, the packages do)
    #[cfg(any(windows, target_os = "macos"))]
    Install,
    /// Stop the service, and undo install
    #[cfg(any(windows, target_os = "macos"))]
    Uninstall,
}

pub fn run(command: ServiceCommand) -> io::Result<()> {
    match command {
        #[cfg(windows)]
        ServiceCommand::Run {
            windows_service: true,
        } => crate::sys::installed::run(|stopped| serve(Some(stopped))),
        ServiceCommand::Run { .. } => serve(None),
        ServiceCommand::Allow { user } => {
            let id = named(user)?;
            let mut operators = store::operators()?;
            if !operators.contains(&id) {
                operators.push(id.clone());
                store::set_operators(&operators)?;
            }
            safe_println!("{} may manage this computer's networks", shown(&id));
            Ok(())
        }
        ServiceCommand::Deny { user } => {
            let id = named(user)?;
            let mut operators = store::operators()?;
            operators.retain(|o| *o != id);
            store::set_operators(&operators)?;
            safe_println!(
                "{} may not manage this computer's networks anymore, except as an administrator",
                shown(&id)
            );
            Ok(())
        }
        ServiceCommand::Users => {
            for id in store::operators()? {
                safe_println!("{}", shown(&id));
            }
            Ok(())
        }
        #[cfg(any(windows, target_os = "macos"))]
        ServiceCommand::Install => {
            crate::sys::installed::install()?;
            safe_println!("the service runs, and starts with the computer");
            Ok(())
        }
        #[cfg(any(windows, target_os = "macos"))]
        ServiceCommand::Uninstall => {
            crate::sys::installed::uninstall()?;
            safe_println!("the service is gone");
            Ok(())
        }
    }
}

/// The ID of `user`, or of who ran `sudo` or `pkexec`.
fn named(user: Option<String>) -> io::Result<String> {
    let user = user
        .or_else(|| std::env::var("SUDO_UID").ok())
        .or_else(|| std::env::var("PKEXEC_UID").ok())
        .ok_or_else(|| io::Error::other("which user? weft service allow <user>"))?;
    user_id(&user)
}

fn shown(id: &str) -> String {
    match user_name(id) {
        Some(name) => format!("{name} ({id})"),
        None => format!("a user who's gone ({id})"),
    }
}

/// Serve until told to stop, by a signal or `stopped`.
fn serve(stopped: Option<crossbeam_channel::Receiver<()>>) -> io::Result<()> {
    logging::init();
    // a joining network's key is made here, and an imported configuration
    // may have one: none of it in a core dump (a panic aborts)
    crate::sys::memory::no_dumps()?;
    // before any thread starts
    let mut signals = match stopped {
        Some(_) => None,
        None => Some(Signals::new()?),
    };
    let listener = Listener::bind(DEFAULT)?;
    let server = Arc::new(Server::new(Runner::new()?));
    log::info!(version = env!("CARGO_PKG_VERSION"); "the service runs");
    std::thread::Builder::new().name("accept".into()).spawn({
        let server = server.clone();
        move || server.serve(&listener)
    })?;
    if let Some(stopped) = stopped {
        let _ = stopped.recv();
    }
    if let Some(signals) = &mut signals {
        for signal in signals.forever() {
            if let Signal::Stop(name) = signal {
                log::info!(signal = name; "stopping");
                break;
            }
        }
    }
    server.stop();
    if let Some(signals) = &signals {
        // Windows waits for this
        signals.handle().close();
    }
    Ok(())
}
