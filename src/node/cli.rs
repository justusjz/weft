//! Command line interface.
//!
//! Keys are generated where they're used and never travel: a node runs
//! `keygen`, takes its public key to the CA, which runs `sign`, and gets
//! the certificate back. Without a CA, the node runs `cert` itself, and its
//! peers pin the certificate's ID.

use crate::util::text::{safe_print, safe_println};
use std::{
    io::{self, Write as _},
    path::{Path, PathBuf},
};

use clap::{Args, Parser, Subcommand};

use crate::{
    controlplane::{
        cert::{
            Certificate, MAX_ADDRESSES, MAX_CERTIFICATE_LEN, MAX_HOSTNAME, MAX_HOSTNAMES,
            MAX_SEGMENT_NAME, MAX_SEGMENTS, NEVER, Tbs, TrustAnchor, valid_addresses,
            valid_hostnames, valid_segments,
        },
        psk::Psk,
        sign::{self, PublicKey, SigningKey},
    },
    node::{
        api::{self, Request, Response},
        config::Config,
        files::{
            self, KdfParams, LABEL_CA, LABEL_CA_PRIVATE_KEY, LABEL_CERTIFICATE, LABEL_PRIVATE_KEY,
            LABEL_PSK, LABEL_PUBLIC_KEY,
        },
        now, passphrase, status,
    },
    sys,
    util::prefix::Prefix,
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "weft", about = "A post-quantum overlay network", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Which running node a command talks to: without any of these, the one
/// node running (or the default local API).
#[derive(Args)]
struct NodeArgs {
    /// The node's network (its configuration in /var/lib/weft/<name>, as
    /// for `weft run --network`)
    #[arg(long, conflicts_with_all = ["config", "local_api"], global = true)]
    network: Option<String>,
    /// The node's configuration file, to find its local_api
    #[arg(long, conflicts_with = "local_api", global = true)]
    config: Option<PathBuf>,
    /// The node's local_api, if not the default
    #[arg(long, global = true)]
    local_api: Option<String>,
}

/// The node a command talks to: its local API, and its configuration
/// file, if known.
struct Node {
    api: String,
    config: Option<PathBuf>,
}

impl NodeArgs {
    fn node(self) -> io::Result<Node> {
        use crate::node::networks;
        let config = match (self.config, &self.network) {
            (Some(path), _) => Some(path),
            (None, Some(name)) => Some(networks::config(name)?),
            (None, None) => None,
        };
        if let Some(api) = self.local_api {
            return Ok(Node { api, config });
        }
        if let Some(path) = config {
            let api = Config::load(&path).map_err(io::Error::other)?.local_api;
            return Ok(Node {
                api,
                config: Some(path),
            });
        }
        // none named: the one running, if there's only one
        let mut running = networks::running();
        let api = match running.len() {
            0 => sys::api::DEFAULT.to_owned(),
            1 => running.remove(0),
            _ => {
                return Err(io::Error::other(format!(
                    "more than one node is running ({}): name one with --network or \
                     --local-api",
                    running.join(", ")
                )));
            }
        };
        // a network's own local API: its configuration says where its
        // enrollment is
        let config = networks::of_local_api(&api)
            .filter(|name| networks::exists(name))
            .and_then(|name| networks::config(&name).ok());
        Ok(Node { api, config })
    }
}

impl Node {
    /// The enrollment server, from the stored bundle: of the enrollment
    /// the configuration names, else of the default state directory if it
    /// holds one (where `weft enroll --state` put it before networks had
    /// directories of their own).
    fn enrollment_server(&self) -> io::Result<Option<(PathBuf, String)>> {
        let Some(dir) = self.enrollment()? else {
            return Ok(None);
        };
        let server = crate::enroll::state::server(&dir)?;
        Ok(Some((dir, server)))
    }

    /// The enrollment's directory, as for `enrollment_server`.
    fn enrollment(&self) -> io::Result<Option<PathBuf>> {
        use crate::enroll::{cli::DEFAULT_STATE, state};
        Ok(match &self.config {
            Some(path) => Config::load(path).map_err(io::Error::other)?.enrollment,
            None => state::exists(Path::new(DEFAULT_STATE)).then(|| DEFAULT_STATE.into()),
        })
    }

    /// Decide on what the network offers (see `enroll::cli::decide`).
    fn decide(&self, offers: &[String], accept: bool) -> io::Result<()> {
        let dir = |named: &str| match self.enrollment()? {
            // the default one might be another node's
            Some(dir) if self.config.is_some() || dir == Path::new(named) => Ok(dir),
            _ => Err(io::Error::other(
                "can't tell where the node's enrollment is: name its configuration with \
                 --config, or its network with --network",
            )),
        };
        crate::enroll::cli::decide(&self.api, dir, offers, accept)
    }
}

#[derive(Subcommand)]
enum StatusSection {
    /// Everything about one peer, by name or address
    Peer { peer: String },
    /// The data plane's counters (mostly drops and why), conntrack and
    /// handshakes
    Counters,
    /// The firewall rules, with what each let through since the last
    /// reload
    Firewall,
    /// A peer's connections in conntrack (by name or address), with the
    /// rule that allowed each
    Conntrack { peer: String },
    /// On a lighthouse: every node's report
    Hostmap,
    /// On a relay: the nodes registered with it, and who sends to whom
    /// through it
    Relay,
    /// With `[dns] resolver`: its zones, the bundle's zones left out, and
    /// its counters
    Dns,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new CA: writes <OUT>.key (secret) and <OUT>.crt (the trust
    /// anchor, for the nodes' `ca` setting)
    Ca {
        #[arg(long)]
        name: String,
        /// Optional expiry of the CA, as a duration from now, e.g. 3650d
        #[arg(long, value_parser = parse_duration)]
        valid_for: Option<u64>,
        /// Signature algorithm: mldsa65-p384, mldsa44-ed25519 (smaller), or
        /// slhdsa128s-p384 for the conservative one (small signatures, slow
        /// signing)
        #[arg(long, default_value = "mldsa65-p384", value_parser = parse_algorithm)]
        algorithm: u16,
        #[arg(long, default_value = "ca")]
        out: PathBuf,
        /// Read the passphrase for the key from this file (first line)
        /// instead of the terminal
        #[arg(long, conflicts_with = "unencrypted")]
        passphrase_file: Option<PathBuf>,
        /// Don't encrypt the key (not recommended: it's the network's most
        /// valuable secret)
        #[arg(long)]
        unencrypted: bool,
    },
    /// Encrypt an existing unencrypted CA key: writes OUT, and leaves the old
    /// file for you to delete
    EncryptKey {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Read the passphrase from this file (first line) instead of the
        /// terminal
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Create a node's key pair, on the node: writes <OUT>.key (secret, stays
    /// here) and <OUT>.pub (to take to the CA)
    Keygen {
        /// Signature algorithm: mldsa65-p384, mldsa44-ed25519 (smaller), or
        /// slhdsa128f-p384 for the conservative one (large signatures,
        /// slower handshakes)
        #[arg(long, default_value = "mldsa65-p384", value_parser = parse_algorithm)]
        algorithm: u16,
        #[arg(long, default_value = "host")]
        out: PathBuf,
    },
    /// Issue a certificate for a node's public key: writes <OUT>.crt
    Sign {
        #[arg(long)]
        ca_key: PathBuf,
        /// Read the CA key's passphrase from this file (first line) instead
        /// of the terminal
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[command(flatten)]
        certificate: CertificateArgs,
    },
    /// Create an unsigned certificate for a node's public key, without a
    /// CA: writes <OUT>.crt. Only valid on peers that pin its ID (their
    /// `trusted` setting)
    Cert {
        #[command(flatten)]
        certificate: CertificateArgs,
    },
    /// Create a pre-shared key for the network: writes <OUT>.psk (secret,
    /// for every node's `psk` setting)
    Psk {
        #[arg(long, default_value = "network")]
        out: PathBuf,
    },
    /// Show a certificate, CA, public key, encrypted CA key or pre-shared
    /// key file (only its ID)
    Print { file: PathBuf },
    /// Run a node
    Run {
        /// The configuration file
        #[arg(long, required_unless_present = "network", conflicts_with = "network")]
        config: Option<PathBuf>,
        /// The network: its configuration is /var/lib/weft/<name>/config.toml
        /// (on Windows in C:\ProgramData\weft), or one made by hand in
        /// /etc/weft/<name>/config.toml (not both)
        #[arg(long)]
        network: Option<String>,
        /// Stop at the end of standard input: for the service, which
        /// starts it
        #[arg(long, hide = true)]
        stop_with_stdin: bool,
    },
    /// The service behind the desktop app, and who may use it
    #[command(subcommand)]
    Service(crate::service::cli::ServiceCommand),
    /// Restore the system's DNS settings if a node that was killed left its
    /// own behind; those of a running node stay. A node does this when it
    /// starts, too
    RestoreDns,
    /// The node's process, which `run` starts with the sandbox: not for
    /// starting by hand
    #[command(hide = true)]
    Node,
    /// Make the running node read its configuration file again, like
    /// SIGHUP (and also on Windows), through its local API
    Reload {
        #[command(flatten)]
        node: NodeArgs,
    },
    /// Sign in again, for a running enrolled node (when its enrollment
    /// server asks for it), through its local API
    Reauth {
        #[command(flatten)]
        node: NodeArgs,
    },
    /// Ask the enrollment server of a running enrolled node for a new
    /// configuration now (e.g. a route just added), rather than at its
    /// next regular poll; at most once a minute
    Refresh {
        #[command(flatten)]
        node: NodeArgs,
    },
    /// Use routes and DNS zones the network of a running enrolled node
    /// offers, or take part in what its segments carry (all those not
    /// decided on yet without arguments, but nothing public), through its
    /// local API: traffic to the routes, and lookups of the zones' names, go
    /// through the network from now on, and the segments' multicast and
    /// broadcast to and from their members
    Accept {
        /// Routes' networks, DNS zones, segments, or
        /// <segment>=<destination>, as `weft status` lists them
        #[arg(value_name = "ROUTE|ZONE|SEGMENT")]
        offers: Vec<String>,
        #[command(flatten)]
        node: NodeArgs,
    },
    /// Don't use routes and DNS zones the network of a running enrolled node
    /// offers, or what its segments carry (all those not decided on yet without
    /// arguments), through its local API
    Reject {
        /// Routes' networks, DNS zones, segments, or
        /// <segment>=<destination>, as `weft status` lists them
        #[arg(value_name = "ROUTE|ZONE|SEGMENT")]
        offers: Vec<String>,
        #[command(flatten)]
        node: NodeArgs,
    },
    /// Show the running node and its peers, through its local API
    Status {
        #[command(flatten)]
        node: NodeArgs,
        /// The node's answer as JSON (not stable yet: fields may change)
        #[arg(long, global = true)]
        json: bool,
        /// Show the overview again every SECS seconds (default 2), with
        /// what each peer receives and sends per second
        #[arg(
            long,
            value_name = "SECS",
            num_args = 0..=1,
            default_missing_value = "2",
            value_parser = clap::value_parser!(u64).range(1..=3600),
            conflicts_with = "json"
        )]
        watch: Option<u64>,
        #[command(subcommand)]
        section: Option<StatusSection>,
    },
    /// Enroll this device in a network, with an invite from its server
    Enroll(crate::enroll::cli::EnrollArgs),
    /// Show the version and platform, with the logo on a terminal (for
    /// scripts: `weft --version`)
    Version,
    /// INSECURE static-key test mode for benchmarking the data plane
    #[cfg(all(feature = "insecure-test-mode", target_os = "linux"))]
    TestMode(crate::test_mode::Args),
}

/// The contents of a certificate, for `sign` and `cert`.
#[derive(clap::Args)]
struct CertificateArgs {
    /// The node's public key file, from `keygen`
    #[arg(long)]
    public_key: PathBuf,
    #[arg(long)]
    name: String,
    /// The node's addresses with the prefix lengths of their networks,
    /// comma-separated, e.g. fd00::2/64,10.42.0.2/24. The first one
    /// identifies it
    #[arg(long, value_delimiter = ',', required = true)]
    addresses: Vec<Prefix>,
    /// Comma-separated groups
    #[arg(long, value_delimiter = ',')]
    groups: Vec<String>,
    /// Comma-separated segments: broadcast domains, at most 4
    #[arg(long, value_delimiter = ',')]
    segments: Vec<String>,
    /// Comma-separated hostnames: the node's names in the network's DNS,
    /// without the zone, at most 8. Several nodes can share one
    #[arg(long, value_delimiter = ',')]
    hostnames: Vec<String>,
    /// Validity from now: a number with a unit (s, m, h or d), or
    /// several, e.g. 15m, 12h, 1h30m or 365d. For `cert` only, also `forever`
    #[arg(long, value_parser = parse_validity)]
    valid_for: Validity,
    /// Output file name without extension (default: the name)
    #[arg(long)]
    out: Option<PathBuf>,
}

/// How long a certificate is valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Validity {
    /// Seconds from now.
    For(u64),
    /// No expiry, only for unsigned certificates: their peers stop trusting
    /// them by removing the pin.
    Forever,
}

fn parse_validity(text: &str) -> Result<Validity, String> {
    if text == "forever" {
        return Ok(Validity::Forever);
    }
    parse_duration(text)
        .map(Validity::For)
        .map_err(|e| format!("{e}, or forever"))
}

impl CertificateArgs {
    /// Check the addresses, and read the public key.
    fn tbs(&self) -> io::Result<Tbs> {
        if !valid_addresses(&self.addresses) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("a certificate has 1 to {MAX_ADDRESSES} addresses, each address only once"),
            ));
        }
        let segments: Vec<String> = self
            .segments
            .iter()
            .filter(|s| !s.is_empty())
            .cloned()
            .collect();
        if !valid_segments(&segments) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "a certificate has at most {MAX_SEGMENTS} segments, each only once, \
                     with names of at most {MAX_SEGMENT_NAME} bytes"
                ),
            ));
        }
        let hostnames: Vec<String> = self
            .hostnames
            .iter()
            .filter(|h| !h.is_empty())
            .cloned()
            .collect();
        if !valid_hostnames(&hostnames) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "a certificate has at most {MAX_HOSTNAMES} hostnames, each only once, \
                     of at most {MAX_HOSTNAME} lowercase letters, digits and hyphens (not at \
                     the start or end), without dots"
                ),
            ));
        }
        let public_key = files::decode_public_key(&files::read(&self.public_key)?)?;
        let now = now();
        let not_after = match self.valid_for {
            Validity::Forever => NEVER,
            // forever by accident would be wrong, also for `sign`
            Validity::For(d) => now
                .checked_add(d)
                .filter(|&t| t != NEVER)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "duration too long"))?,
        };
        Ok(Tbs {
            name: self.name.clone(),
            addresses: self.addresses.clone(),
            groups: self
                .groups
                .iter()
                .filter(|g| !g.is_empty())
                .cloned()
                .collect(),
            segments,
            hostnames,
            issued_at: now,
            not_after,
            public_key,
        })
    }

    /// Write the certificate to <OUT>.crt.
    fn write(&self, certificate: &Certificate) -> io::Result<PathBuf> {
        let base = self
            .out
            .clone()
            .unwrap_or_else(|| PathBuf::from(&self.name));
        let crt_path = with_extension(&base, "crt");
        files::write_new(&crt_path, &files::encode_certificate(certificate), false)?;
        Ok(crt_path)
    }
}

fn with_extension(base: &Path, extension: &str) -> PathBuf {
    let mut path = base.as_os_str().to_owned();
    path.push(".");
    path.push(extension);
    PathBuf::from(path)
}

/// Parse a duration like `15m`, `1h30m` or `365d` into seconds: one or
/// more numbers, each with a unit (s, m, h, d). Zero isn't a validity.
pub fn parse_duration(text: &str) -> Result<u64, String> {
    let invalid = || format!("expected a duration like 900s, 15m, 1h30m or 365d, not {text:?}");
    let mut total: u64 = 0;
    let mut rest = text;
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !c.is_ascii_digit())
            .ok_or_else(invalid)?;
        let number: u64 = rest[..digits].parse().map_err(|_| invalid())?;
        let unit = match rest[digits..].chars().next() {
            Some('s') => 1,
            Some('m') => 60,
            Some('h') => 3_600,
            Some('d') => 86_400,
            _ => return Err(invalid()),
        };
        total = number
            .checked_mul(unit)
            .and_then(|n| total.checked_add(n))
            .ok_or("duration too long")?;
        rest = &rest[digits + 1..];
    }
    if total == 0 {
        return Err(invalid());
    }
    Ok(total)
}

fn parse_algorithm(name: &str) -> Result<u16, String> {
    sign::algorithm_from_name(name).ok_or_else(|| {
        let known: Vec<_> = sign::ALGORITHMS.iter().map(|(_, n)| *n).collect();
        format!("expected one of {}", known.join(", "))
    })
}

fn algorithm_name(algorithm: u16) -> String {
    sign::algorithm_name(algorithm).map_or_else(|| algorithm.to_string(), String::from)
}

/// Load a CA key: encrypted (asking for the passphrase), or unencrypted
/// with a warning.
pub fn load_ca_key(path: &Path, passphrase_file: Option<&Path>) -> io::Result<SigningKey> {
    let text = files::read_secret(path)?;
    if !files::is_encrypted_key(&text) {
        eprintln!(
            "warning: {} isn't encrypted; `weft encrypt-key --key {0} --out <new file>` encrypts it",
            path.display()
        );
    }
    files::decode_ca_key(&text, || passphrase::existing(passphrase_file))
}

/// Pretty-printed, with a final newline.
fn json_text(value: &impl serde::Serialize) -> io::Result<String> {
    let mut text = serde_json::to_string_pretty(value).map_err(io::Error::other)?;
    text.push('\n');
    Ok(text)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// For the commands that handle secret keys (`ca`, `keygen`, `sign`, `psk`,
/// `encrypt-key`): they usually run unprivileged and only briefly, so a
/// failure to lock memory is a warning, not an error. The CA key is
/// protected at rest by its encryption.
fn protect_memory() -> io::Result<()> {
    sys::memory::no_dumps()?;
    if let Err(reason) = sys::memory::lock_all() {
        eprintln!(
            "warning: can't lock memory ({reason}): keys may be swapped out while this runs. {}",
            sys::memory::SWAP_ADVICE
        );
    }
    Ok(())
}

pub fn main() -> io::Result<()> {
    // fails unless elevated: then nothing Weft trusts is created
    #[cfg(windows)]
    let _ = sys::system::own_as_administrators();
    match Cli::parse().command {
        Command::Ca {
            name,
            valid_for,
            algorithm,
            out,
            passphrase_file,
            unencrypted,
        } => {
            protect_memory()?;
            let passphrase = if unencrypted {
                None
            } else {
                Some(passphrase::new(passphrase_file.as_deref())?)
            };
            let key = SigningKey::generate_for(algorithm).expect("validated algorithm");
            let anchor = TrustAnchor {
                public_key: key.public_key().clone(),
                name: Some(name),
                not_after: valid_for.map(|d| now().saturating_add(d)),
            };
            let key_path = with_extension(&out, "key");
            let crt_path = with_extension(&out, "crt");
            let encoded = match &passphrase {
                Some(passphrase) => {
                    Zeroizing::new(files::encrypt_key(&key, passphrase, KdfParams::DEFAULT)?)
                }
                None => {
                    eprintln!("warning: the CA key isn't encrypted");
                    files::encode_key(LABEL_CA_PRIVATE_KEY, &key)
                }
            };
            files::write_new(&key_path, &encoded, true)?;
            files::write_new(&crt_path, &files::encode_ca(&anchor), false)?;
            safe_println!("wrote {} and {}", key_path.display(), crt_path.display());
            safe_println!("fingerprint: {}", hex(&anchor.public_key.fingerprint()));
            Ok(())
        }
        Command::Keygen { algorithm, out } => {
            protect_memory()?;
            let key = SigningKey::generate_for(algorithm).expect("validated algorithm");
            let key_path = with_extension(&out, "key");
            let pub_path = with_extension(&out, "pub");
            files::write_new(&key_path, &files::encode_key(LABEL_PRIVATE_KEY, &key), true)?;
            files::write_new(
                &pub_path,
                &files::encode_public_key(key.public_key()),
                false,
            )?;
            safe_println!("wrote {} and {}", key_path.display(), pub_path.display());
            safe_println!(
                "take {} to the CA; {} stays here",
                pub_path.display(),
                key_path.display()
            );
            safe_println!("fingerprint: {}", hex(&key.public_key().fingerprint()));
            Ok(())
        }
        Command::Sign {
            ca_key,
            passphrase_file,
            certificate: args,
        } => {
            if args.valid_for == Validity::Forever {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a CA-signed certificate must expire; only unsigned ones (`weft cert`) can be \
                     valid forever",
                ));
            }
            let tbs = args.tbs()?;
            protect_memory()?;
            let ca = load_ca_key(&ca_key, passphrase_file.as_deref())?;
            check_fits(&tbs, Some(ca.public_key()))?;
            let key = hex(&tbs.public_key.fingerprint());
            let crt_path = args.write(&Certificate::issue(tbs, &ca))?;
            safe_println!("wrote {} for key {key}", crt_path.display());
            Ok(())
        }
        Command::Cert { certificate: args } => {
            let tbs = args.tbs()?;
            check_fits(&tbs, None)?;
            let certificate = Certificate::unsigned(tbs);
            let crt_path = args.write(&certificate)?;
            safe_println!(
                "wrote {} for key {}",
                crt_path.display(),
                hex(&certificate.tbs().public_key.fingerprint())
            );
            safe_println!(
                "id: {} (for the peers' `trusted` setting)",
                hex(certificate.id())
            );
            Ok(())
        }
        Command::Psk { out } => {
            protect_memory()?;
            let psk = Psk::generate();
            let path = with_extension(&out, "psk");
            files::write_new(&path, &files::encode_psk(&psk), true)?;
            safe_println!("wrote {}", path.display());
            safe_println!("id: {}", hex(psk.id()));
            Ok(())
        }
        Command::Print { file } => {
            // may be a pre-shared key: read like a secret, so that it's wiped
            let text = files::read_secret(&file)?;
            if text.contains(&format!("BEGIN {LABEL_PSK}-")) {
                let psk = files::decode_psk(&text)?;
                safe_println!("pre-shared key");
                safe_println!("  id: {}", hex(psk.id()));
            } else if text.contains(&format!("BEGIN {LABEL_CERTIFICATE}-")) {
                let cert = files::decode_certificate(&text)?;
                let tbs = cert.tbs();
                safe_println!("certificate {}", tbs.name);
                let addresses: Vec<String> = tbs.addresses.iter().map(Prefix::to_string).collect();
                safe_println!("  addresses:   {}", addresses.join(", "));
                safe_println!("  groups:     {}", tbs.groups.join(", "));
                if !tbs.segments.is_empty() {
                    safe_println!("  segments:   {}", tbs.segments.join(", "));
                }
                if !tbs.hostnames.is_empty() {
                    safe_println!("  hostnames:  {}", tbs.hostnames.join(", "));
                }
                safe_println!("  issued at:  {}", files::format_time(tbs.issued_at));
                safe_println!("  not after:  {}", files::format_time(tbs.not_after));
                safe_println!(
                    "  algorithm:  {}",
                    algorithm_name(tbs.public_key.algorithm())
                );
                safe_println!("  key:        {}", hex(&tbs.public_key.fingerprint()));
                match cert.issuer() {
                    Some(issuer) => safe_println!("  issuer:     {}", hex(issuer)),
                    None => {
                        safe_println!(
                            "  issuer:     none (unsigned: valid where its id is trusted)"
                        )
                    }
                }
                safe_println!("  id:         {}", hex(cert.id()));
                // trusting the certificate by its id approves these too
                for (name, value) in cert.unknown_fields() {
                    safe_println!(
                        "  {name}: {} (not understood by this version)",
                        diagnostic(&value)
                    );
                }
            } else if text.contains(&format!("BEGIN {LABEL_CA}-")) {
                let ca = files::decode_ca(&text)?;
                safe_println!("CA {}", ca.name.as_deref().unwrap_or("(unnamed)"));
                if let Some(t) = ca.not_after {
                    safe_println!("  not after:   {}", files::format_time(t));
                }
                safe_println!(
                    "  algorithm:   {}",
                    algorithm_name(ca.public_key.algorithm())
                );
                safe_println!("  fingerprint: {}", hex(&ca.public_key.fingerprint()));
            } else if files::is_encrypted_key(&text) {
                let params = files::encrypted_key_params(&text)?;
                safe_println!("encrypted CA private key");
                safe_println!(
                    "  Argon2id: {} MiB, {} iterations, {} lanes",
                    params.memory_kib / 1024,
                    params.iterations,
                    params.parallelism
                );
            } else if text.contains(&format!("BEGIN {LABEL_PUBLIC_KEY}-")) {
                let key = files::decode_public_key(&text)?;
                safe_println!("public key");
                safe_println!("  algorithm:   {}", algorithm_name(key.algorithm()));
                safe_println!("  fingerprint: {}", hex(&key.fingerprint()));
            } else if text.contains(&format!("BEGIN {}-", crate::enroll::state::LABEL_BUNDLE)) {
                safe_print!("{}", crate::enroll::cli::describe_bundle(&text)?);
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "not a certificate, CA, public key, bundle or pre-shared key file",
                ));
            }
            Ok(())
        }
        Command::EncryptKey {
            key,
            out,
            passphrase_file,
        } => {
            protect_memory()?;
            let text = files::read_secret(&key)?;
            if files::is_encrypted_key(&text) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{} is encrypted already", key.display()),
                ));
            }
            let ca = files::decode_key(LABEL_CA_PRIVATE_KEY, &text)?;
            let passphrase = passphrase::new(passphrase_file.as_deref())?;
            let encrypted = files::encrypt_key(&ca, &passphrase, KdfParams::DEFAULT)?;
            files::write_new(&out, &encrypted, true)?;
            safe_println!(
                "wrote {}; delete {} once you've checked the new one with `weft sign`",
                out.display(),
                key.display()
            );
            Ok(())
        }
        Command::Service(command) => crate::service::cli::run(command),
        Command::Run {
            config,
            network,
            stop_with_stdin,
        } => {
            let config = match (config, network) {
                (Some(path), _) => path,
                (None, Some(name)) => crate::node::networks::config(&name)?,
                (None, None) => unreachable!("clap requires one"),
            };
            crate::node::daemon::run(&config, stop_with_stdin)
        }
        Command::Node => crate::node::privsep::node::run(),
        Command::RestoreDns => {
            println!(
                "{}",
                match crate::sys::dns::recover()? {
                    true => "restored the system's DNS settings",
                    false => "nothing to restore: no DNS settings of a node that's gone",
                }
            );
            Ok(())
        }
        Command::Reauth { node } => {
            let node = node.node()?;
            let server = node.enrollment_server()?;
            crate::enroll::cli::reauth(&node.api, server)
        }
        Command::Refresh { node } => crate::enroll::cli::refresh(&node.node()?.api),
        Command::Accept { offers, node } => node.node()?.decide(&offers, true),
        Command::Reject { offers, node } => node.node()?.decide(&offers, false),
        Command::Reload { node } => {
            let response = api::request(&node.node()?.api, &Request::Reload)?;
            if !response.ok {
                return Err(io::Error::other(format!(
                    "reload failed, the node keeps its configuration: {}",
                    response.error.unwrap_or_default()
                )));
            }
            safe_println!("reloaded");
            Ok(())
        }
        Command::Status {
            node,
            json,
            watch,
            section,
        } => {
            let api = node.node()?.api;
            let ask = |request: &Request| -> io::Result<Response> {
                match api::request(&api, request)? {
                    Response { error: Some(e), .. } => {
                        Err(io::Error::other(format!("no status: {e}")))
                    }
                    response => Ok(response),
                }
            };
            let missing = || io::Error::other("no status in the node's answer");
            match section {
                Some(StatusSection::Hostmap) => {
                    let hostmap = ask(&Request::Hostmap)?.hostmap.ok_or_else(missing)?;
                    let text = if json {
                        json_text(&*hostmap)?
                    } else {
                        status::hostmap(&hostmap)
                    };
                    safe_print!("{text}");
                    return Ok(());
                }
                Some(StatusSection::Conntrack { peer }) => {
                    // a name needs the status to find the address
                    let address = match peer.parse::<std::net::IpAddr>() {
                        Ok(address) => address,
                        Err(_) => {
                            let status = ask(&Request::Status)?.status.ok_or_else(missing)?;
                            let found = status::find(&status, &peer).ok_or_else(|| {
                                io::Error::new(io::ErrorKind::NotFound, format!("no peer {peer}"))
                            })?;
                            found.address.parse().map_err(io::Error::other)?
                        }
                    };
                    let conntrack = ask(&Request::Conntrack { peer: address })?
                        .conntrack
                        .ok_or_else(missing)?;
                    let text = if json {
                        json_text(&*conntrack)?
                    } else {
                        status::conntrack(&conntrack)
                    };
                    safe_print!("{text}");
                    return Ok(());
                }
                Some(StatusSection::Relay) => {
                    let relay = ask(&Request::Relay)?.relay.ok_or_else(missing)?;
                    let text = if json {
                        json_text(&*relay)?
                    } else {
                        status::relay(&relay)
                    };
                    safe_print!("{text}");
                    return Ok(());
                }
                _ => {}
            }
            let fetch = || ask(&Request::Status)?.status.ok_or_else(missing);
            if let Some(secs) = watch {
                if section.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--watch shows the overview only",
                    ));
                }
                let clear = crate::sys::terminal::escape_codes();
                let mut earlier =
                    None::<(Box<crate::controlplane::status::Status>, std::time::Instant)>;
                loop {
                    let status = fetch()?;
                    let taken = std::time::Instant::now();
                    let before = earlier.as_ref().map(|(then, at)| status::Earlier {
                        status: then,
                        secs: taken.duration_since(*at).as_secs_f64().max(1e-3),
                    });
                    let text = status::overview(&status, crate::node::now(), before.as_ref());
                    let mut out = io::stdout().lock();
                    if clear {
                        // To the top left, and clear the screen.
                        write!(out, "\x1b[H\x1b[2J")?;
                    } else if earlier.is_some() {
                        writeln!(out)?;
                    }
                    out.write_all(crate::util::text::for_terminal(&text).as_bytes())?;
                    out.flush()?;
                    drop(out);
                    earlier = Some((status, taken));
                    std::thread::sleep(std::time::Duration::from_secs(secs));
                }
            }
            let status = fetch()?;
            let now = crate::node::now();
            let text = match section {
                None if json => json_text(&*status)?,
                None => status::overview(&status, now, None),
                Some(StatusSection::Counters) if json => json_text(&status.counters)?,
                Some(StatusSection::Counters) => status::counters(&status),
                Some(StatusSection::Firewall) if json => json_text(&status.firewall)?,
                Some(StatusSection::Firewall) => status::firewall(&status),
                Some(StatusSection::Dns) if json => json_text(&status.dns)?,
                Some(StatusSection::Dns) => status::dns(&status),
                Some(
                    StatusSection::Hostmap | StatusSection::Relay | StatusSection::Conntrack { .. },
                ) => {
                    unreachable!("asked above")
                }
                Some(StatusSection::Peer { peer }) => {
                    let found = status::find(&status, &peer).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::NotFound, format!("no peer {peer}"))
                    })?;
                    if json {
                        json_text(found)?
                    } else {
                        status::peer(found, now)
                    }
                }
            };
            safe_print!("{text}");
            Ok(())
        }
        Command::Enroll(args) => crate::enroll::cli::enroll(args),
        Command::Version => {
            let style = if !io::IsTerminal::is_terminal(&io::stdout()) {
                Style::Plain
            } else if std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
                && sys::terminal::escape_codes()
            {
                Style::Color
            } else {
                Style::Logo
            };
            // escape codes of our own, for the colours
            print!("{}", version(style));
            Ok(())
        }
        #[cfg(all(feature = "insecure-test-mode", target_os = "linux"))]
        Command::TestMode(args) => crate::test_mode::run(args),
    }
}

/// How `weft version` looks.
#[derive(Clone, Copy, PartialEq)]
enum Style {
    /// Lines of text, for pipes and files.
    Plain,
    /// The logo beside the text, in two shades for terminals without
    /// colours (or with `NO_COLOR` set).
    Logo,
    /// The logo in its two blues (from the 256-colour palette, which more
    /// terminals know than 24-bit colours).
    Color,
}

/// What `weft version` prints: the logo is the one in docs/assets/logo.svg,
/// a plain weave of three weft threads (dark) and three warp threads
/// (light), each two characters wide so that it comes out square.
fn version(style: Style) -> String {
    let text = [
        format!("Weft {}", env!("CARGO_PKG_VERSION")),
        "A post-quantum overlay network".to_string(),
        String::new(),
        format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
        "https://weft.nefario.dev".to_string(),
    ];
    if style == Style::Plain {
        return text
            .iter()
            .filter(|l| !l.is_empty())
            .map(|l| format!("{l}\n"))
            .collect();
    }
    let (weft, warp, reset, bold) = match style {
        Style::Color => ("\x1b[38;5;25m██", "\x1b[38;5;111m██", "\x1b[0m", "\x1b[1m"),
        _ => ("██", "░░", "", ""),
    };
    let mut out = String::new();
    for row in 0..7usize {
        let mut line = String::new();
        let mut last = "";
        for column in 0..7usize {
            // Odd rows are weft threads, odd columns warp threads; where they
            // cross, the weft is on top when the thread numbers' sum is even.
            let cell = match (row % 2, column % 2) {
                (1, 1) if (row / 2 + column / 2) % 2 == 0 => weft,
                (1, 1) => warp,
                (1, 0) => weft,
                (0, 1) => warp,
                _ => "  ",
            };
            // the colour code only where it changes
            line.push_str(if style == Style::Color && cell == last {
                "██"
            } else {
                cell
            });
            last = cell;
        }
        let right = match row {
            1 => format!("{bold}{}{reset}", text[0]),
            2..=5 => text[row - 1].clone(),
            _ => String::new(),
        };
        if right.is_empty() {
            out.push_str(line.trim_end());
            out.push_str(reset);
        } else {
            out.push_str(&line);
            out.push_str(reset);
            out.push_str("    ");
            out.push_str(&right);
        }
        out.push('\n');
    }
    out
}

/// A CBOR value in diagnostic notation (RFC 8949, section 8), roughly: for
/// showing certificate fields this version doesn't know.
fn diagnostic(value: &crate::util::cbor::Value) -> String {
    use crate::util::cbor::Value;
    let list = |items: &mut dyn Iterator<Item = String>| items.collect::<Vec<_>>().join(", ");
    match value {
        Value::Uint(n) => n.to_string(),
        Value::Nint(n) => (-1 - i128::from(*n)).to_string(),
        Value::Bytes(b) => format!("h'{}'", hex(b)),
        Value::Text(t) => format!("{t:?}"),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".into(),
        Value::Array(items) => format!("[{}]", list(&mut items.iter().map(diagnostic))),
        Value::Map(entries) => format!(
            "{{{}}}",
            list(
                &mut entries
                    .iter()
                    .map(|(k, v)| format!("{}: {}", diagnostic(k), diagnostic(v)))
            )
        ),
    }
}

/// Refuse contents too large for a certificate (`MAX_CERTIFICATE_LEN`).
fn check_fits(tbs: &Tbs, ca: Option<&PublicKey>) -> io::Result<()> {
    if Certificate::fits(tbs, ca) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "the certificate would be larger than {} KiB: fewer or shorter groups, or a shorter \
             name",
            MAX_CERTIFICATE_LEN >> 10
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::{Style, Validity, diagnostic, parse_duration, parse_validity, version};

    #[test]
    fn version_styles() {
        let plain = version(Style::Plain);
        assert_eq!(plain.lines().count(), 4);
        assert!(plain.starts_with(&format!("Weft {}\n", env!("CARGO_PKG_VERSION"))));
        assert!(!plain.contains('█') && !plain.contains('\x1b'));
        let logo = version(Style::Logo);
        assert_eq!(logo.lines().count(), 7);
        assert!(!logo.contains('\x1b'));
        // the middle weft thread goes under the outer warp threads, over the middle one
        assert_eq!(logo.lines().nth(3).unwrap(), "██░░██████░░██");
        assert_eq!(
            logo.lines().nth(2).unwrap(),
            "  ░░  ░░  ░░      A post-quantum overlay network"
        );
        let color = version(Style::Color);
        assert_eq!(color.lines().count(), 7);
        assert!(color.contains("\x1b[38;5;25m"));
    }

    #[test]
    fn diagnostic_notation() {
        use crate::util::cbor::Value;
        let value = Value::Map(vec![
            (
                "routes".into(),
                Value::Array(vec![Value::from(vec![0xab, 1])]),
            ),
            (Value::Uint(3), Value::from("a\"b")),
            ("on".into(), Value::Bool(true)),
            ("none".into(), Value::Null),
            (
                "minus".into(),
                Value::Array(vec![Value::Nint(2), Value::Nint(u64::MAX)]),
            ),
        ]);
        assert_eq!(
            diagnostic(&value),
            r#"{"routes": [h'ab01'], 3: "a\"b", "on": true, "none": null, "minus": [-3, -18446744073709551616]}"#
        );
    }

    #[test]
    fn validities() {
        assert_eq!(parse_validity("forever"), Ok(Validity::Forever));
        assert_eq!(parse_validity("15m"), Ok(Validity::For(900)));
        for bad in ["", "Forever", "never", "0s"] {
            assert!(parse_validity(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("1s"), Ok(1));
        assert_eq!(parse_duration("15m"), Ok(900));
        assert_eq!(parse_duration("1h30m"), Ok(5_400));
        assert_eq!(parse_duration("365d"), Ok(365 * 86_400));
        assert_eq!(parse_duration("1d2h3m4s"), Ok(93_784));
        for bad in [
            "",
            "15",
            "m",
            "15x",
            "1.5h",
            "-1m",
            "0s",
            "0d0m",
            " 15m",
            "15m ",
            "99999999999999999999d",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad:?}");
        }
    }
}
