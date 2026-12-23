//! The command line of the enrollment protocol on devices: `weft enroll`
//! and `weft reauth` (the server's is in `server_cli`).

use crate::util::text::{for_terminal, safe_print, safe_println};
use std::{
    io::{self, BufRead, IsTerminal, Write},
    path::PathBuf,
    thread,
    time::Duration,
};

use clap::Args;

use crate::{
    controlplane::{
        sign::{self, SigningKey},
        status::{OfferedDestination, OfferedRoute, OfferedZone, RouteState},
    },
    enroll::{
        client::{Client, Enrollment, Error},
        https::{Https, system_roots},
        message::{self, ErrorCode, Invite, normalize_handback_code, same_origin},
        state,
    },
    node::{
        files, networks, now,
        resolver::{self, zones},
    },
    util::prefix::Prefix,
};

/// Where enrolled devices keep their key and bundle by default.
pub const DEFAULT_STATE: &str = if cfg!(windows) {
    r"C:\ProgramData\weft"
} else {
    "/var/lib/weft"
};

#[derive(Args)]
pub struct EnrollArgs {
    /// The invite: weft://enroll?server=... (or a join link,
    /// https://.../join#...). Better left out: then it's
    /// asked for (or read from the first line of standard input), and its
    /// one-time code stays out of the process list
    invite: Option<String>,
    /// The network's name on this device (lowercase letters, digits, - and
    /// _): its directory is /var/lib/weft/<name> (on Windows in
    /// C:\ProgramData\weft), with the key, the bundle and a config.toml,
    /// and it runs with `weft run --network <name>` (`weft@<name>`).
    /// Default: asked for, suggested from the network's own name
    #[arg(long, conflicts_with = "state")]
    network: Option<String>,
    /// Keep only the key and the bundle, in this directory, for a
    /// configuration of one's own (`enrollment = "<dir>"`) instead
    #[arg(long)]
    state: Option<PathBuf>,
    /// How this device would like to be called (the server decides);
    /// default: the host name
    #[arg(long)]
    name: Option<String>,
    /// Signature algorithm of the device's key
    #[arg(long, default_value = "mldsa65-p384", value_parser = parse_algorithm)]
    algorithm: u16,
    /// Don't ask before enrolling, and accept the private routes and DNS
    /// zones the network offers, and what the device's segments carry (see
    /// weft accept). For a machine's invite, --machine too
    #[arg(long)]
    yes: bool,
    /// Enroll as a machine: the enrollment server manages this device's
    /// inbound firewall rules, the networks it serves and its routes, until
    /// it's enrolled again. Only with a machine's invite; without --yes, it
    /// is asked for anyway
    #[arg(long)]
    machine: bool,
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

pub fn platform() -> &'static str {
    std::env::consts::OS
}

pub fn hostname() -> String {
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

/// A name the network can have: valid, and not taken (by a
/// configuration, or an enrollment in its directory).
fn check_network(name: &str) -> io::Result<()> {
    if !networks::valid_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "network {name:?}: at most {} lowercase letters, digits, - and _, not \
                 starting with -",
                networks::MAX_NAME
            ),
        ));
    }
    // its local API would be the one of /etc/weft/config.toml's node
    if name == "weft" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "network \"weft\": taken by Weft's own configuration, choose another name",
        ));
    }
    if networks::exists(name) || state::exists(&networks::dir(name)) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "there's a network {name:?} already ({}): choose another name",
                networks::dir(name).display()
            ),
        ));
    }
    Ok(())
}

/// The first free name for a network called `label`.
pub fn free_name(label: &str) -> Option<String> {
    let base = networks::suggest(label);
    std::iter::once(base.clone())
        .chain((2..100).map(|n| {
            let suffix = format!("-{n}");
            let mut name = base.clone();
            name.truncate(networks::MAX_NAME - suffix.len());
            format!("{}{suffix}", name.trim_end_matches('-'))
        }))
        .find(|name| check_network(name).is_ok())
}

/// The network's name on this device, after enrolling: suggested from
/// its own (the first one free), and asked for unless `yes`.
fn choose_network(label: &str, yes: bool) -> io::Result<String> {
    let suggestion = free_name(label);
    if yes || !io::stdin().is_terminal() {
        return suggestion.ok_or_else(|| {
            io::Error::other("no free name for the network: name one with --network")
        });
    }
    loop {
        let answer = match &suggestion {
            Some(s) => ask(&format!("Name of the network on this device [{s}]: "))?,
            None => ask("Name of the network on this device: ")?,
        };
        let name = match (answer.is_empty(), &suggestion) {
            (true, Some(s)) => s.clone(),
            (true, None) => continue,
            (false, _) => answer,
        };
        match check_network(&name) {
            Ok(()) => return Ok(name),
            Err(e) => safe_println!("{e}"),
        }
    }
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
    match (&args.state, &args.network) {
        (Some(dir), _) if state::exists(dir) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "{} already holds an enrollment; remove it first, or use another --state",
                    dir.display()
                ),
            ));
        }
        (None, Some(name)) => check_network(name)?,
        _ => {}
    }
    if args.machine && !invite.machine {
        return Err(io::Error::other(
            "this invite isn't for a machine: leave --machine out, or ask for another one",
        ));
    }
    if args.yes && invite.machine && !args.machine {
        return Err(io::Error::other(
            "this invite is for a machine, whose firewall the enrollment server manages: confirm \
             that with --machine (--yes alone doesn't)",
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
        if invite.machine {
            safe_println!("\n{MACHINE_WARNING}\n");
        }
        let answer = ask(&format!(
            "Enroll this device{} in the network of {}? [y/N] ",
            if invite.machine {
                " as a machine managed by that server"
            } else {
                ""
            },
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
                let network = bundle.bundle().network.as_ref().expect("checked");
                let tbs = network.certificate.tbs();
                let addresses: Vec<_> = tbs.addresses.iter().map(ToString::to_string).collect();
                safe_println!(
                    "Enrolled as {} ({}), groups: {}.\nThese networks are routed into the \
                     tunnel, and stay the same: renewals with others are refused.",
                    tbs.name,
                    addresses.join(", "),
                    if tbs.groups.is_empty() {
                        "none".into()
                    } else {
                        tbs.groups.join(", ")
                    },
                );
                let decisions = if invite.machine {
                    safe_println!(
                        "It's a machine: the enrollment server manages its firewall, routes and DNS zones."
                    );
                    Some(state::Decisions::machine())
                } else {
                    first_decisions(network, args.yes)?
                };
                if let Some(dir) = &args.state {
                    state::store_enrollment(dir, &key, &bundle, decisions.as_ref())?;
                    safe_println!("In the configuration: enrollment = \"{}\"", dir.display());
                    return Ok(());
                }
                let label = state::network_name(&bundle).unwrap_or_default();
                let name = match &args.network {
                    Some(name) => name.clone(),
                    None => choose_network(&label, args.yes)?,
                };
                let dir = networks::dir(&name);
                state::store_enrollment(&dir, &key, &bundle, decisions.as_ref())?;
                let text = networks::config_text(&name, &label, networks::free_port());
                let config = networks::create_config(&name, &text)?;
                safe_println!(
                    "The network's configuration is {}.\nStart it with:\n\n  {}\n",
                    config.display(),
                    if cfg!(target_os = "linux") {
                        format!("systemctl enable --now weft@{name}")
                    } else {
                        format!("weft run --network {name}")
                    }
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

/// What enrolling as a machine means, before asking for it.
const MACHINE_WARNING: &str = "\
This invite is for a machine that is managed remotely. Whoever controls the
server above can then, at any time and without asking on this device:
  - open any of its ports to the network's other devices
  - let them reach the networks this device is connected to
  - route traffic from this device through the network
  - answer this device's DNS lookups, of any name they choose
Only agree for a machine you want managed like that, not for a personal
device. To change it later, the device has to be enrolled again.";

/// The user's decisions at enrollment, on the network's routes, on what the
/// device's segments carry, and on the DNS zones (see `decide`). None if there's nothing to
/// decide on, or no terminal.
fn first_decisions(
    network: &crate::enroll::message::Network,
    yes: bool,
) -> io::Result<Option<state::Decisions>> {
    let routes = first_routes(network, yes)?;
    let decisions = first_segments(network, yes, routes)?;
    // where they can't be used, there's nothing to decide on
    match resolver::check() {
        Ok(()) => first_zones(network, yes, decisions),
        Err(_) => Ok(decisions),
    }
}

/// The DNS zones, as `first_routes` does the routes: added to `decisions`.
fn first_zones(
    network: &crate::enroll::message::Network,
    yes: bool,
    decisions: Option<state::Decisions>,
) -> io::Result<Option<state::Decisions>> {
    let offered: Vec<(&String, Vec<String>)> = network
        .dns_forward
        .iter()
        .flat_map(|f| {
            let servers: Vec<String> = f.servers.iter().map(|s| s.to_string()).collect();
            f.zones.iter().map(move |zone| (zone, servers.clone()))
        })
        .collect();
    if offered.is_empty() {
        return Ok(decisions);
    }
    safe_println!("The network has DNS servers of its own for the names in these zones:");
    for (zone, servers) in &offered {
        let note = match zones::is_private(zone) {
            true => "",
            false => " (public names: the network's servers answer for them, not the Internet's)",
        };
        safe_println!("  {zone} via {}{note}", servers.join(", "));
    }
    if !yes && !io::stdin().is_terminal() {
        safe_println!("Not decided: weft accept or weft reject, once the network runs.");
        return Ok(decisions);
    }
    let accept = yes || {
        let answer = ask("Look these names up through the network? [y/N] ")?;
        answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes")
    };
    let mut decisions = decisions.unwrap_or_default();
    let mut waiting = false;
    for (zone, _) in offered {
        // --yes doesn't let the network answer for public names: those
        // wait for weft accept, as public addresses do
        match yes && !zones::is_private(zone) {
            true => waiting = true,
            false => decisions.decide_zone(zone.parse().map_err(io::Error::other)?, accept),
        }
    }
    match (accept, waiting) {
        (true, false) => safe_println!("Accepted; weft reject undoes that."),
        (true, true) => safe_println!(
            "Accepted the private ones; the public ones wait: weft accept <zone>, once the \
             network runs."
        ),
        (false, _) => safe_println!("Rejected; weft accept undoes that."),
    }
    Ok(Some(decisions))
}

/// What the segments carry, as `first_routes` does the routes: added to
/// `decisions`.
fn first_segments(
    network: &crate::enroll::message::Network,
    yes: bool,
    decisions: Option<state::Decisions>,
) -> io::Result<Option<state::Decisions>> {
    let carried: Vec<state::Carried> = network
        .segments
        .iter()
        .flat_map(|s| {
            s.forward.iter().map(|&destination| state::Carried {
                segment: s.name.clone(),
                destination,
            })
        })
        .collect();
    if carried.is_empty() {
        return Ok(decisions);
    }
    safe_println!(
        "This device is in segments of the network, which carry multicast or broadcast between \
         their members:"
    );
    for c in &carried {
        safe_println!("  {}: UDP to {}", for_terminal(&c.segment), c.destination);
    }
    if !yes && !io::stdin().is_terminal() {
        safe_println!("Not decided: weft accept or weft reject, once the network runs.");
        return Ok(decisions);
    }
    let accept = yes || {
        let answer = ask("Send this to the members, and take it from them? [y/N] ")?;
        answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes")
    };
    let mut decisions = decisions.unwrap_or_default();
    for c in carried {
        decisions.decide_carried(c, accept);
    }
    match accept {
        true => safe_println!("Accepted; weft reject undoes that. {FIREWALL_NOTE}"),
        false => safe_println!("Rejected; weft accept undoes that."),
    }
    Ok(Some(decisions))
}

const FIREWALL_NOTE: &str = "The firewall lets these destinations in from the segment's members. \
     What else an application needs, e.g. TCP 53317 for LocalSend, takes [[inbound]] rules.";

/// The routes the network offers at enrollment (see `decide`):
/// shown, and accepted or rejected together, as the user answers (all
/// accepted with `yes`). None without routes; without a terminal, they
/// wait for `weft accept`.
fn first_routes(
    network: &crate::enroll::message::Network,
    yes: bool,
) -> io::Result<Option<state::Decisions>> {
    if network.routes.is_empty() {
        return Ok(None);
    }
    safe_println!("The network routes these networks through it:");
    for route in &network.routes {
        let note = if route.prefix.len() == 0 {
            " (a default route: all of this device's traffic goes through the network, not just \
             that to it)"
        } else if !crate::enroll::message::is_private(route.prefix) {
            " (public addresses: what this device sends there goes through the network, not \
             the Internet)"
        } else {
            ""
        };
        safe_println!("  {} via {}{note}", route.prefix, route.through());
    }
    if yes {
        // --yes confirms the enrollment, not traffic to public addresses
        // going through the network: those wait for weft accept
        let mut decisions = state::Decisions::default();
        let mut waiting = false;
        for route in &network.routes {
            match crate::enroll::message::is_private(route.prefix) {
                true => decisions.decide_route(route.prefix, true),
                false => waiting = true,
            }
        }
        match waiting {
            true => safe_println!(
                "Accepted the private ones; the public ones wait: weft accept <prefix>, once the \
                 network runs."
            ),
            false => safe_println!("Accepted; weft reject undoes that."),
        }
        return Ok(Some(decisions));
    }
    if !io::stdin().is_terminal() {
        safe_println!("Not decided: weft accept or weft reject, once the network runs.");
        return Ok(None);
    }
    let answer = ask("Route them through the network? [y/N] ")?;
    let accept = answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes");
    let mut decisions = state::Decisions::default();
    for route in &network.routes {
        decisions.decide_route(route.prefix, accept);
    }
    match accept {
        true => safe_println!("Accepted; weft reject undoes that."),
        false => safe_println!("Rejected; weft accept undoes that."),
    }
    Ok(Some(decisions))
}

/// `weft refresh`: make the running enrolled node ask its enrollment server
/// for a new configuration now, through its local API.
pub fn refresh(api: &str) -> io::Result<()> {
    use crate::node::api::{self, Request};
    let response = api::request(api, &Request::Refresh)?;
    if !response.ok {
        return Err(io::Error::other(format!(
            "no new configuration: {}",
            response.error.unwrap_or_default()
        )));
    }
    match response.refreshed.as_deref() {
        Some("updated") => safe_println!(
            "got a new configuration from the enrollment server; the node uses it now \
             (weft status shows it, with what waits for weft accept)"
        ),
        Some("too_soon") => safe_println!(
            "asked less than a minute ago: not again yet (the node also asks by itself, regularly)"
        ),
        _ => safe_println!("nothing new from the enrollment server"),
    }
    Ok(())
}

/// Something `weft accept` and `weft reject` decide on, as the running node
/// lists it.
enum Offer<'a> {
    Route(Prefix, &'a OfferedRoute),
    Carried(state::Carried, &'a OfferedDestination),
    Zone(state::Zone, &'a OfferedZone),
}

impl Offer<'_> {
    fn state(&self) -> RouteState {
        match self {
            Offer::Route(_, r) => r.state,
            Offer::Carried(_, d) => d.state,
            Offer::Zone(_, z) => z.state,
        }
    }

    /// A route to public addresses, or a zone with public names. Not what
    /// the node says about them: whoever took it over could have us accept
    /// them unasked.
    fn is_public(&self) -> bool {
        match self {
            Offer::Route(prefix, _) => !message::is_private(*prefix),
            Offer::Carried(..) => false,
            Offer::Zone(zone, _) => !zones::is_private(&zone.to_string()),
        }
    }

    /// Whether `text`, an argument, names it: a route's prefix, a zone, a
    /// segment (all it carries), or `<segment>=<destination>`.
    fn is_named(&self, text: &str) -> bool {
        match self {
            Offer::Route(prefix, _) => text.parse() == Ok(*prefix),
            Offer::Carried(c, _) => {
                c.segment == text || text.parse::<state::Carried>().as_ref() == Ok(c)
            }
            Offer::Zone(zone, _) => text.parse().as_ref() == Ok(zone),
        }
    }

    /// What was decided, for the user.
    fn decided(&self, accept: bool) -> String {
        let left_out = |what: &dyn std::fmt::Display, reason: &Option<String>| {
            let reason = for_terminal(reason.as_deref().unwrap_or("?"));
            format!("accepted {what}, but it's left out: {reason}")
        };
        match (self, accept, self.state()) {
            (Offer::Route(p, r), true, RouteState::LeftOut) => left_out(p, &r.reason),
            (Offer::Carried(c, d), true, RouteState::LeftOut) => left_out(c, &d.reason),
            (Offer::Zone(zone, z), true, RouteState::LeftOut) => left_out(zone, &z.reason),
            (Offer::Zone(zone, z), true, _) => {
                let servers = for_terminal(&z.servers.join(", ")).into_owned();
                let public = match self.is_public() {
                    true => ", which may exist on the Internet",
                    false => "",
                };
                format!(
                    "accepted {zone}: the network's DNS servers ({servers}) answer for its \
                     names{public}"
                )
            }
            (Offer::Zone(zone, _), false, _) => {
                format!("rejected {zone}: its names aren't looked up through the network")
            }
            (Offer::Route(prefix, r), true, _) => {
                let via = r.through();
                let via = for_terminal(&via);
                match self.is_public() {
                    true => format!(
                        "accepted {prefix}: traffic to these public addresses goes through the \
                         network (via {via}), not the Internet"
                    ),
                    false => format!("accepted {prefix}: through the network, via {via}"),
                }
            }
            (Offer::Route(prefix, _), false, _) => {
                format!("rejected {prefix}: not through the network")
            }
            (Offer::Carried(c, _), true, _) => format!(
                "accepted UDP to {}: to and from the members of {}",
                c.destination, c.segment
            ),
            (Offer::Carried(c, _), false, _) => format!(
                "rejected UDP to {}: not to or from the members of {}",
                c.destination, c.segment
            ),
        }
    }
}

/// `weft accept` (`accept`) and `weft reject`: decide on the routes the
/// running node's network offers, its DNS zones and what its segments carry, those
/// `named` (all undecided ones without any), through its local API: it
/// says which there are, and reloads once they're stored. `dir`: where its
/// enrollment keeps the decisions (see `state::Decisions`), from its
/// configuration. The node says so too, but this runs as root, and the node
/// is what the sandbox is there to contain: it mustn't choose where we
/// write.
pub fn decide(
    api: &str,
    dir: impl FnOnce(&str) -> io::Result<PathBuf>,
    named: &[String],
    accept: bool,
) -> io::Result<()> {
    use crate::node::api::{self, Request};
    let response = api::request(api, &Request::Status)?;
    let status = match (response.status, response.error) {
        (Some(status), _) => status,
        (None, error) => {
            return Err(io::Error::other(format!(
                "no answer from the node: {}",
                error.unwrap_or_default()
            )));
        }
    };
    let Some(enrollment) = status.enrollment.filter(|e| !e.dir.is_empty()) else {
        return Err(io::Error::other(
            "this node isn't enrolled: its routes, segments and DNS zones are in its \
             configuration ([[routes]], [segments.<name>], [[dns.forward]])",
        ));
    };
    let routes = enrollment
        .routes
        .iter()
        .filter_map(|r| Some(Offer::Route(r.prefix.parse().ok()?, r)));
    let carried = enrollment.segments.iter().filter_map(|d| {
        let carried = state::Carried {
            segment: d.segment.clone(),
            destination: d.destination.parse().ok()?,
        };
        Some(Offer::Carried(carried, d))
    });
    let zones = enrollment
        .zones
        .iter()
        .filter_map(|z| Some(Offer::Zone(z.zone.parse().ok()?, z)));
    let offers: Vec<Offer> = routes.chain(carried).chain(zones).collect();
    let chosen = choose(&offers, named, accept).map_err(io::Error::other)?;
    if chosen.is_empty() {
        return Ok(());
    }
    let dir = dir(&enrollment.dir)?;
    let mut decisions = state::Decisions::load(&dir)?;
    for offer in &chosen {
        match offer {
            Offer::Route(prefix, _) => decisions.decide_route(*prefix, accept),
            Offer::Carried(c, _) => decisions.decide_carried(c.clone(), accept),
            Offer::Zone(zone, _) => decisions.decide_zone(zone.clone(), accept),
        }
    }
    decisions.store(&dir)?;
    let reloaded = api::request(api, &Request::Reload)?;
    if !reloaded.ok {
        return Err(io::Error::other(format!(
            "stored, but the reload failed: {}",
            reloaded.error.unwrap_or_default()
        )));
    }
    for offer in &chosen {
        safe_println!("{}", offer.decided(accept));
    }
    let carried = |o: &&Offer| matches!(o, Offer::Carried(..)) && o.state() != RouteState::LeftOut;
    if accept && chosen.iter().any(carried) {
        safe_println!("{FIREWALL_NOTE}");
    }
    Ok(())
}

/// The offers `decide` decides on: those `named`, or all undecided ones.
/// Err: one isn't there, or nothing waits.
fn choose<'a, 'b>(
    offers: &'b [Offer<'a>],
    named: &[String],
    accept: bool,
) -> Result<Vec<&'b Offer<'a>>, String> {
    if !named.is_empty() {
        let mut chosen: Vec<&Offer> = Vec::new();
        for text in named {
            let named: Vec<&Offer> = offers.iter().filter(|o| o.is_named(text)).collect();
            if named.is_empty() {
                return Err(format!(
                    "the network offers no route, DNS zone or segment {text} (weft status lists \
                     them)"
                ));
            }
            // never one that wasn't meant
            let zones = named.iter().filter(|o| matches!(o, Offer::Zone(..)));
            if ![0, named.len()].contains(&zones.count()) {
                return Err(format!(
                    "{text} is both a DNS zone and a segment: {text}. (with a dot) is the zone, \
                     {text}=<destination> what the segment carries"
                ));
            }
            chosen.extend(named);
        }
        return Ok(chosen);
    }
    let undecided: Vec<&Offer> = offers
        .iter()
        .filter(|o| o.state() == RouteState::Undecided)
        .collect();
    if undecided.is_empty() {
        return Err(
            "nothing waits for a decision (weft status lists what the network offers): name one"
                .into(),
        );
    }
    // public addresses and names only when named: they leave the Internet
    // for the network, which a server mustn't slip in with the rest
    let (public, chosen): (Vec<&Offer>, Vec<&Offer>) =
        undecided.into_iter().partition(|o| accept && o.is_public());
    if !public.is_empty() {
        let public: Vec<String> = public
            .iter()
            .filter_map(|o| match o {
                Offer::Route(prefix, _) => Some(prefix.to_string()),
                Offer::Carried(..) => None,
                Offer::Zone(zone, _) => Some(zone.to_string()),
            })
            .collect();
        safe_println!(
            "not accepting public addresses or names without naming them: weft accept {}",
            public.join(" ")
        );
    }
    Ok(chosen)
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
            if !n.routes.is_empty() {
                let routes: Vec<String> = n
                    .routes
                    .iter()
                    .map(|r| format!("{} via {}", r.prefix, r.through()))
                    .collect();
                out.push_str(&format!("  routes:     {}\n", routes.join(", ")));
            }
            for s in &n.segments {
                let forward: Vec<String> = s.forward.iter().map(|f| f.to_string()).collect();
                out.push_str(&format!(
                    "  segment:    {}: {}\n",
                    s.name,
                    forward.join(", ")
                ));
            }
            if let Some(machine) = &n.machine {
                out.push_str(
                    "  machine:    the server manages its firewall, routes and DNS zones\n",
                );
                for rule in &machine.inbound {
                    out.push_str(&format!(
                        "  inbound:    {}\n",
                        for_terminal(&rule.to_string())
                    ));
                }
                if machine.left_out > 0 {
                    out.push_str(&format!(
                        "              {} more that this version doesn't know\n",
                        machine.left_out
                    ));
                }
            }
            for f in &n.dns_forward {
                let servers: Vec<String> = f.servers.iter().map(|s| s.to_string()).collect();
                out.push_str(&format!(
                    "  dns:        {} via {}\n",
                    f.zones.join(", "),
                    servers.join(", ")
                ));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chooses_offers() {
        use RouteState::{Accepted, Undecided};
        let route = |prefix: &str, state, public| OfferedRoute {
            prefix: prefix.into(),
            via: "fd00::1".into(),
            backups: Vec::new(),
            state,
            public,
            reason: None,
        };
        let destination = |destination: &str, state| OfferedDestination {
            segment: "friends".into(),
            destination: destination.into(),
            state,
            reason: None,
        };
        let routes = [
            route("192.168.1.0/24", Undecided, false),
            route("8.8.8.0/24", Undecided, true),
        ];
        let destinations = [
            destination("224.0.0.167:53317", Undecided),
            destination("[ff02::fb]:5353", Accepted),
        ];
        let zones = [
            ("internal", false),
            ("example.org", true),
            ("friends", false),
        ]
        .map(|(zone, public)| OfferedZone {
            zone: zone.into(),
            servers: vec!["fd00::1".into()],
            state: if zone == "friends" {
                Accepted
            } else {
                Undecided
            },
            public,
            reason: None,
        });
        let offers: Vec<Offer> = routes
            .iter()
            .map(|r| Offer::Route(r.prefix.parse().unwrap(), r))
            .chain(destinations.iter().map(|d| {
                let carried = format!("{}={}", d.segment, d.destination);
                Offer::Carried(carried.parse().unwrap(), d)
            }))
            .chain(
                zones
                    .iter()
                    .map(|z| Offer::Zone(z.zone.parse().unwrap(), z)),
            )
            .collect();
        let choose = |named: &[&str], accept| {
            let named: Vec<String> = named.iter().map(|n| n.to_string()).collect();
            let chosen = super::choose(&offers, &named, accept)?;
            Ok::<_, String>(
                chosen
                    .iter()
                    .map(|c| offers.iter().position(|o| std::ptr::eq(*c, o)).unwrap())
                    .collect::<Vec<_>>(),
            )
        };
        // what waits, but public addresses only when named
        assert_eq!(choose(&[], true), Ok(vec![0, 2, 4]));
        assert_eq!(choose(&[], false), Ok(vec![0, 1, 2, 4, 5]));
        assert_eq!(choose(&["8.8.8.0/24"], true), Ok(vec![1]));
        assert_eq!(choose(&["Example.org."], true), Ok(vec![5]));
        // a segment with all it carries, or one destination
        assert_eq!(
            super::choose(&offers[..6], &["friends".into()], true)
                .unwrap()
                .len(),
            2
        );
        // not when a zone has the same name
        assert!(choose(&["friends"], true).unwrap_err().contains("both"));
        assert_eq!(choose(&["friends."], true), Ok(vec![6]));
        assert_eq!(choose(&["friends=[ff02::fb]:5353"], false), Ok(vec![3]));
        for bad in [
            "tv",
            "10.0.0.0/8",
            "friends=224.0.0.167",
            "tv=[ff02::fb]:5353",
        ] {
            assert!(choose(&["internal", bad], true).is_err(), "{bad}");
        }
    }
}
