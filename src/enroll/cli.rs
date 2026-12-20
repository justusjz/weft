//! The command line of the enrollment protocol: `weft enroll` on devices,
//! `weft server` for the reference server.

use crate::util::text::{for_terminal, safe_print, safe_println};
use std::{
    io::{self, BufRead, IsTerminal, Write},
    net::SocketAddr,
    path::PathBuf,
    thread,
    time::Duration,
};

use clap::{ArgAction, Args, Subcommand, builder::FalseyValueParser};

use crate::{
    controlplane::sign::{self, SigningKey},
    enroll::{
        client::{Client, Enrollment, Error},
        https::{Https, system_roots},
        lighthouse,
        message::{ErrorCode, Invite, normalize_handback_code, same_origin},
        reference::{self, AdminRequest, DEFAULT_ADMIN},
        state,
    },
    node::{cli::parse_duration, files, now},
};

/// Where a server replica keeps its database and files by default.
pub const DEFAULT_SERVER_STATE: &str = if cfg!(windows) {
    r"C:\ProgramData\weft-server"
} else {
    "/var/lib/weft-server"
};

/// Where enrolled devices keep their key and bundle by default.
pub const DEFAULT_STATE: &str = if cfg!(windows) {
    r"C:\ProgramData\weft"
} else {
    "/var/lib/weft"
};

#[derive(Args)]
pub struct EnrollArgs {
    /// The invite: weft://enroll?server=... Better left out: then it's
    /// asked for (or read from the first line of standard input), and its
    /// one-time code stays out of the process list
    invite: Option<String>,
    /// Where to keep the key and the network's configuration
    #[arg(long, default_value = DEFAULT_STATE)]
    state: PathBuf,
    /// How this device would like to be called (the server decides);
    /// default: the host name
    #[arg(long)]
    name: Option<String>,
    /// Signature algorithm of the device's key
    #[arg(long, default_value = "mldsa65-p384", value_parser = parse_algorithm)]
    algorithm: u16,
    /// Don't ask before enrolling
    #[arg(long)]
    yes: bool,
    /// Accept networks that aren't private (other than unique local IPv6,
    /// private or shared IPv4). The certificate's networks are routed into
    /// the tunnel, so this lets the server route other traffic there
    #[arg(long)]
    allow_public_networks: bool,
}

fn parse_algorithm(name: &str) -> Result<u16, String> {
    sign::algorithm_from_name(name).ok_or_else(|| {
        let known: Vec<_> = sign::ALGORITHMS.iter().map(|(_, n)| *n).collect();
        format!("expected one of {}", known.join(", "))
    })
}

fn platform() -> &'static str {
    std::env::consts::OS
}

fn hostname() -> String {
    let name = if cfg!(target_os = "linux") {
        std::fs::read_to_string("/proc/sys/kernel/hostname").ok()
    } else {
        std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .ok()
    };
    name.map(|n| n.trim().to_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "device".into())
}

fn ask(prompt: &str) -> io::Result<String> {
    safe_print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line)? == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "no input"));
    }
    Ok(line.trim().to_owned())
}

fn host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split(['/', '?', '#']).next().unwrap_or(rest)
}

/// `weft reauth`: sign in again, for the running enrolled node behind the
/// local API `api`, which talks to the server. The sign-in page must be on
/// `server` if given (the bundle's in that state directory): the node,
/// which says where it is, may be compromised, and would send the user to
/// a page of its choice. Without it, the page's host is shown for the user
/// to check.
pub fn reauth(api: &str, server: Option<(PathBuf, String)>) -> io::Result<()> {
    use crate::node::api::{self, Request};
    if !io::stdin().is_terminal() {
        return Err(io::Error::other(
            "signing in needs a terminal, for the code",
        ));
    }
    let response = api::request(api, &Request::Reauth)?;
    let url = match (response.ok, response.url) {
        (true, Some(url)) => url,
        _ => {
            return Err(io::Error::other(format!(
                "can't sign in again: {}",
                response.error.unwrap_or_default()
            )));
        }
    };
    match &server {
        Some((dir, server)) if !same_origin(server, &url) => {
            return Err(io::Error::other(format!(
                "the node's sign-in page {} isn't on the enrollment server {} (from {}; \
                 --config names the node's own)",
                for_terminal(&url),
                for_terminal(server),
                dir.display()
            )));
        }
        Some(_) => safe_println!(
            "Sign in here, in a browser on this device or any other:\n\n  {url}\n\n\
             Then enter the code the page shows."
        ),
        None => safe_println!(
            "Sign in here, in a browser on this device or any other:\n\n  {url}\n\n\
             It must be your enrollment server, {}: if not, don't sign in.\n\
             Then enter the code the page shows.",
            host(&url)
        ),
    }
    loop {
        let input = ask("Code: ")?;
        let Some(code) = normalize_handback_code(&input) else {
            safe_println!("A code has 6 letters, e.g. ACDEFH.");
            continue;
        };
        let response = api::request(api, &Request::ReauthCode { code })?;
        if response.ok {
            safe_println!("Signed in again.");
            return Ok(());
        }
        let error = response.error.unwrap_or_default();
        if !response.again {
            return Err(io::Error::other(format!("signing in failed: {error}")));
        }
        safe_println!("{error}");
    }
}

/// The invite from standard input: asked for on a terminal, else the
/// first line.
fn read_invite() -> io::Result<String> {
    if io::stdin().is_terminal() {
        return ask("Invite: ");
    }
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line)? == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "no invite: give it on standard input",
        ));
    }
    Ok(line.trim().to_owned())
}

pub fn enroll(args: EnrollArgs) -> io::Result<()> {
    let text = match &args.invite {
        Some(text) => text.clone(),
        None => read_invite()?,
    };
    let invite = Invite::parse(&text).map_err(io::Error::other)?;
    if state::exists(&args.state) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "{} already holds an enrollment; remove it first, or use another --state",
                args.state.display()
            ),
        ));
    }
    if !args.yes {
        if !io::stdin().is_terminal() {
            return Err(io::Error::other(
                "not asking without a terminal: confirm with --yes",
            ));
        }
        let fingerprint = invite
            .ca
            .map_or_else(|| "not given".into(), |ca| crate::enroll::message::hex(&ca));
        safe_println!("Server: {}\nCA:     {fingerprint}", invite.server);
        let answer = ask(&format!(
            "Enroll this device in the network of {}? [y/N] ",
            host(&invite.server)
        ))?;
        if !answer.eq_ignore_ascii_case("y") && !answer.eq_ignore_ascii_case("yes") {
            return Err(io::Error::other("not enrolled"));
        }
    }
    let name = args.name.unwrap_or_else(hostname);
    let key =
        SigningKey::generate_for(args.algorithm).map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut client = Client::new(Https::new(&system_roots()?, None));
    client.public_networks = args.allow_public_networks;
    let failed = |e: Error| io::Error::other(format!("enrollment failed: {e}"));
    let mut progress = client
        .enroll(&invite, key, &name, platform(), now())
        .map_err(failed)?;
    loop {
        match progress {
            Enrollment::Done { key, bundle } => {
                state::store_enrollment(&args.state, &key, &bundle)?;
                let network = bundle.bundle().network.as_ref().expect("checked");
                let tbs = network.certificate.tbs();
                let addresses: Vec<_> = tbs.addresses.iter().map(ToString::to_string).collect();
                safe_println!(
                    "Enrolled as {} ({}), groups: {}.\nThese networks are routed into the \
                     tunnel, and stay the same: renewals with others are refused.\nIn the \
                     configuration: enrollment = \"{}\"",
                    tbs.name,
                    addresses.join(", "),
                    if tbs.groups.is_empty() {
                        "none".into()
                    } else {
                        tbs.groups.join(", ")
                    },
                    args.state.display()
                );
                return Ok(());
            }
            Enrollment::Pending(pending) => {
                let mut code = None;
                let mut waiting = false;
                if let Some(url) = &pending.url {
                    safe_println!(
                        "Sign in here, in a browser on this device or any other:\n\n  {url}\n\n\
                         Then enter the code the page shows."
                    );
                }
                let bundle = loop {
                    if pending.url.is_some() && code.is_none() && !waiting {
                        let input = ask("Code: ")?;
                        let Some(valid) = normalize_handback_code(&input) else {
                            safe_println!("A code has 6 letters, e.g. ACDEFH.");
                            continue;
                        };
                        code = Some(valid);
                    }
                    match client.collect(&pending, code.as_deref(), now()) {
                        Ok(Some(bundle)) => break bundle,
                        Ok(None) => {
                            // approval, by an admin or another device
                            safe_println!("Waiting for approval...");
                            waiting = true;
                            code = None;
                            thread::sleep(Duration::from_secs(60));
                        }
                        Err(Error::Server {
                            error: ErrorCode::Code,
                            message,
                            ..
                        }) => {
                            safe_println!("{}", message.unwrap_or_else(|| "Wrong code.".into()));
                            code = None;
                        }
                        Err(e) => return Err(failed(e)),
                    }
                };
                progress = Enrollment::Done {
                    key: pending.key,
                    bundle,
                };
            }
        }
    }
}

#[derive(Args)]
pub struct ServerArgs {
    #[command(subcommand)]
    command: ServerCommand,
}

#[derive(Args)]
struct AdminArgs {
    /// The server's admin socket (named pipe on Windows), as given to
    /// weft server run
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
        /// reverse proxy that sets it), for the audit log
        #[arg(long, env = "WEFT_SERVER_FORWARDED", value_parser = FalseyValueParser::new())]
        forwarded: bool,
        /// The admin socket (named pipe on Windows), for weft server code,
        /// devices, ...
        #[arg(long, env = "WEFT_SERVER_ADMIN", default_value = DEFAULT_ADMIN)]
        admin: String,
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
    /// Print the audit log's last entries
    Audit {
        #[command(flatten)]
        server: AdminArgs,
        /// How many
        #[arg(long, default_value_t = 100)]
        last: usize,
    },
}

pub fn server(args: ServerArgs) -> io::Result<()> {
    match args.command {
        ServerCommand::Run {
            store,
            listen,
            tls_certificate,
            tls_key,
            forwarded,
            admin,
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
        } => {
            let response = reference::admin(
                &server.admin()?,
                &AdminRequest::Code {
                    name,
                    groups,
                    addresses,
                    valid_for,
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
                    "{}  {}{}{}",
                    device.id,
                    device.name,
                    device.user.map(|u| format!("  ({u})")).unwrap_or_default(),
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
        ServerCommand::Audit { server, last } => {
            let response = reference::admin(&server.admin()?, &AdminRequest::Audit { last })?;
            for (time, text) in response.audit {
                safe_println!("{}\t{}", files::format_time(time), for_terminal(&text));
            }
            Ok(())
        }
    }
}

/// Show a stored bundle (for `weft print`).
pub fn describe_bundle(text: &str) -> io::Result<String> {
    let bundle = state::decode_bundle(text)?;
    let b = bundle.bundle();
    let mut out = format!(
        "bundle\n  server:     {}\n  device:     {}\n  serial:     {}\n  issued:     {}\n  expires:    {}\n",
        b.server,
        crate::enroll::message::hex(&b.device),
        b.serial,
        files::format_time(b.issued_at),
        files::format_time(b.expires),
    );
    match &b.network {
        None => out.push_str("  removed\n"),
        Some(n) => {
            out.push_str(&format!(
                "  certificate: {}\n  groups:     {}\n  CAs:        {}\n  blocked:    {}\n  lighthouses: {}\n  relays:     {}\n  renew at:   {}\n",
                n.certificate.tbs().name,
                for_terminal(&n.certificate.tbs().groups.join(", ")),
                n.cas.len(),
                n.blocked.len(),
                n.lighthouses.len(),
                n.relays.len(),
                files::format_time(n.renew_after),
            ));
        }
    }
    Ok(out)
}
