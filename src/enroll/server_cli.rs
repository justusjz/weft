//! The command line of the enrollment protocol's reference server,
//! `weft-server` (the feature `server`).

use std::{io, net::SocketAddr, path::PathBuf};

use clap::{ArgAction, Args, Parser, Subcommand, builder::FalseyValueParser};

use crate::{
    enroll::{
        lighthouse,
        reference::{self, AdminRequest, DEFAULT_ADMIN},
    },
    node::{cli::parse_duration, files},
    util::text::{for_terminal, safe_println},
};

/// Where a server replica keeps its database and files by default.
pub const DEFAULT_SERVER_STATE: &str = if cfg!(windows) {
    r"C:\ProgramData\weft-server"
} else {
    "/var/lib/weft-server"
};

#[derive(Parser)]
#[command(
    name = "weft-server",
    about = "Weft's enrollment server, with its web interface and a lighthouse",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: ServerCommand,
}

#[derive(Args)]
struct AdminArgs {
    /// The server's admin socket (named pipe on Windows), as given to
    /// weft-server run
    #[arg(long, env = "WEFT_SERVER_ADMIN", default_value = DEFAULT_ADMIN)]
    admin: String,
}

impl AdminArgs {
    fn admin(&self) -> io::Result<String> {
        Ok(self.admin.clone())
    }
}

/// Where a replica keeps its database and files.
#[derive(Args)]
struct StoreArgs {
    /// This replica's own directory: the database (unless --database), its
    /// lighthouse's files and its ID
    #[arg(long, env = "WEFT_SERVER_STATE", default_value = DEFAULT_SERVER_STATE)]
    state: PathBuf,
    /// The database (SQLite); default: server.db in --state
    #[arg(long, env = "WEFT_SERVER_DATABASE")]
    database: Option<PathBuf>,
    /// A file with the secret that encrypts the CA key in the database
    /// (its first line), e.g. mounted into the container
    #[arg(long, env = "WEFT_SERVER_SECRET_FILE")]
    secret_file: PathBuf,
}

/// The replica's lighthouse.
#[derive(Args)]
struct LighthouseArgs {
    /// Run a lighthouse of this replica's own
    #[arg(long, env = "WEFT_SERVER_LIGHTHOUSE", value_parser = FalseyValueParser::new())]
    lighthouse: bool,
    /// Where devices reach it, e.g. lh1.example.com:4242 (every device gets
    /// every replica's)
    #[arg(
        long,
        env = "WEFT_SERVER_LIGHTHOUSE_ENDPOINT",
        required_if_eq("lighthouse", "true")
    )]
    lighthouse_endpoint: Option<String>,
    /// The UDP address and port it listens on
    #[arg(
        long,
        env = "WEFT_SERVER_LIGHTHOUSE_LISTEN",
        default_value = "[::]:4242"
    )]
    lighthouse_listen: SocketAddr,
    /// Also relay for the devices
    #[arg(long, env = "WEFT_SERVER_LIGHTHOUSE_RELAY", value_parser = FalseyValueParser::new())]
    lighthouse_relay: bool,
    /// Its memory locked, as a node's lock_memory
    #[arg(long, env = "WEFT_SERVER_LIGHTHOUSE_LOCK_MEMORY", default_value_t = true, action = ArgAction::Set)]
    lighthouse_lock_memory: bool,
    /// Its local API (each node on a machine needs its own)
    #[arg(long, env = "WEFT_SERVER_LIGHTHOUSE_LOCAL_API", default_value = lighthouse::DEFAULT_LOCAL_API)]
    lighthouse_local_api: String,
}

#[derive(Subcommand)]
enum ServerCommand {
    /// Run the reference server (a replica of it)
    Run {
        #[command(flatten)]
        store: StoreArgs,
        /// The TCP address and port for HTTP(S)
        #[arg(long, env = "WEFT_SERVER_LISTEN", default_value = "[::]:8080")]
        listen: SocketAddr,
        /// The TLS certificate chain (PEM), e.g. from Let's Encrypt; without
        /// it, plain HTTP behind a reverse proxy that does TLS
        #[arg(long, env = "WEFT_SERVER_TLS_CERTIFICATE", requires = "tls_key")]
        tls_certificate: Option<PathBuf>,
        /// The TLS certificate's key (PEM)
        #[arg(long, env = "WEFT_SERVER_TLS_KEY", requires = "tls_certificate")]
        tls_key: Option<PathBuf>,
        /// Take the client's address from X-Forwarded-For (only behind a
        /// reverse proxy that sets it), for the audit log and the
        /// per-address limits. Listen only where the proxy alone reaches
        /// the server (e.g. 127.0.0.1:8080): anyone else could claim any
        /// address
        #[arg(long, env = "WEFT_SERVER_FORWARDED", value_parser = FalseyValueParser::new())]
        forwarded: bool,
        /// The admin socket (named pipe on Windows), for weft-server code,
        /// devices, ...
        #[arg(long, env = "WEFT_SERVER_ADMIN", default_value = DEFAULT_ADMIN)]
        admin: String,
        /// The server's URL, as devices and browsers reach it (e.g.
        /// https://vpn.example.org): in invites and sign-in links. Without
        /// it, setting the network up in the web interface asks for it
        #[arg(long, env = "WEFT_SERVER_URL")]
        url: Option<String>,
        #[command(flatten)]
        lighthouse: LighthouseArgs,
    },
    /// Take a configuration file of the old form (server.toml) into a new
    /// database
    Import {
        #[command(flatten)]
        store: StoreArgs,
        /// The configuration file
        #[arg(long)]
        config: PathBuf,
    },
    /// Create an enrollment code: prints an invite with it
    Code {
        #[command(flatten)]
        server: AdminArgs,
        /// The device's name
        #[arg(long)]
        name: String,
        /// Comma-separated groups
        #[arg(long, value_delimiter = ',')]
        groups: Vec<String>,
        /// Fixed addresses (comma-separated, with prefix lengths); default:
        /// allocated
        #[arg(long, value_delimiter = ',')]
        addresses: Vec<String>,
        /// How long the code can be used, e.g. 1d
        #[arg(long, default_value = "7d", value_parser = parse_duration)]
        valid_for: u64,
        /// The device is a machine: this server manages its firewall rules
        /// and the networks it serves. Whoever enrolls it has to agree, and
        /// it stays one until it's enrolled again
        #[arg(long)]
        machine: bool,
    },
    /// Print the invite without a code, for users who sign in (with
    /// [oidc]): the same for everyone
    Invite {
        #[command(flatten)]
        server: AdminArgs,
    },
    /// List the devices
    Devices {
        #[command(flatten)]
        server: AdminArgs,
    },
    /// Remove a device, by name or ID: its keys go on every other device's
    /// blocklist
    Remove {
        #[command(flatten)]
        server: AdminArgs,
        device: String,
    },
    /// Print a link that signs you in to the web interface: valid once,
    /// for 15 minutes
    Login {
        #[command(flatten)]
        server: AdminArgs,
        /// Who you are, for the audit log
        #[arg(long)]
        name: String,
    },
    /// End sessions of the web interface, and the sign-in links nobody
    /// used yet: of one name, or of everyone. Passkeys stay
    Logout {
        #[command(flatten)]
        server: AdminArgs,
        /// Whose, as given to weft-server login
        #[arg(long, required_unless_present = "all", conflicts_with = "all")]
        name: Option<String>,
        /// Everyone's
        #[arg(long)]
        all: bool,
    },
    /// Print the audit log's last entries
    Audit {
        #[command(flatten)]
        server: AdminArgs,
        /// How many
        #[arg(long, default_value_t = 100)]
        last: usize,
    },
    /// The replica's own lighthouse, a node like `weft run`: started by
    /// `run` (see enroll::lighthouse), not by hand
    #[command(hide = true)]
    Lighthouse {
        #[arg(long)]
        config: PathBuf,
    },
    /// The lighthouse node's sandboxed process, which it starts as
    /// `weft run` starts `weft node`: not for starting by hand
    #[command(hide = true)]
    Node,
}

/// Run the command line of `weft-server`.
pub fn main() -> io::Result<()> {
    match Cli::parse().command {
        ServerCommand::Run {
            store,
            listen,
            tls_certificate,
            tls_key,
            forwarded,
            admin,
            url,
            lighthouse: l,
        } => reference::run(reference::RunOptions {
            state: store.state,
            database: store.database,
            secret_file: store.secret_file,
            listen,
            tls_certificate,
            tls_key,
            forwarded,
            admin,
            url,
            lighthouse: l.lighthouse.then(|| lighthouse::LighthouseConfig {
                listen: l.lighthouse_listen,
                endpoint: l.lighthouse_endpoint.unwrap_or_default(),
                relay: l.lighthouse_relay,
                lock_memory: l.lighthouse_lock_memory,
                local_api: l.lighthouse_local_api,
            }),
        }),
        ServerCommand::Import { store, config } => reference::import(
            &config,
            &store.state,
            store.database.as_deref(),
            &store.secret_file,
        ),
        ServerCommand::Code {
            server,
            name,
            groups,
            addresses,
            valid_for,
            machine,
        } => {
            let response = reference::admin(
                &server.admin()?,
                &AdminRequest::Code {
                    name,
                    groups,
                    addresses,
                    valid_for,
                    machine,
                },
            )?;
            safe_println!("{}", response.invite.unwrap_or_default());
            Ok(())
        }
        ServerCommand::Invite { server } => {
            let response = reference::admin(&server.admin()?, &AdminRequest::Invite)?;
            safe_println!("{}", response.invite.unwrap_or_default());
            Ok(())
        }
        ServerCommand::Devices { server } => {
            let response = reference::admin(&server.admin()?, &AdminRequest::Devices)?;
            for device in response.devices {
                safe_println!(
                    "{}  {}{}{}{}",
                    device.id,
                    device.name,
                    device.user.map(|u| format!("  ({u})")).unwrap_or_default(),
                    if device.machine { "  machine" } else { "" },
                    if device.removed { "  removed" } else { "" }
                );
            }
            Ok(())
        }
        ServerCommand::Remove { server, device } => {
            reference::admin(&server.admin()?, &AdminRequest::Remove { device })?;
            safe_println!("removed");
            Ok(())
        }
        ServerCommand::Login { server, name } => {
            let response = reference::admin(&server.admin()?, &AdminRequest::Login { name })?;
            let link = response.link.unwrap_or_default();
            if link.starts_with('/') {
                // before the setup, the server doesn't know its URL yet
                eprintln!(
                    "open this path at the server's address, e.g. https://weft.example.com{link}"
                );
            }
            safe_println!("{link}");
            Ok(())
        }
        ServerCommand::Logout {
            server,
            name,
            all: _,
        } => {
            let response = reference::admin(&server.admin()?, &AdminRequest::Logout { name })?;
            safe_println!("ended {} sessions", response.ended.unwrap_or_default());
            Ok(())
        }
        ServerCommand::Audit { server, last } => {
            let response = reference::admin(&server.admin()?, &AdminRequest::Audit { last })?;
            for (time, text) in response.audit {
                safe_println!("{}\t{}", files::format_time(time), for_terminal(&text));
            }
            Ok(())
        }
        ServerCommand::Lighthouse { config } => crate::node::daemon::run(&config, false),
        ServerCommand::Node => crate::node::privsep::node::run(),
    }
}
