//! Enrollment for an app that keeps the state itself (the Android and
//! iOS apps):
//! the state is one text (`State`) the app stores where it likes
//! (encrypted), and hands back to start a node or the
//! enrollment thread. Like the sandboxed node's parent (see
//! `node::privsep`), the app learns of every change before it's used: the
//! enrollment thread sends it the new state as an `Event::Store`, and goes
//! on once the app answered that it stored it.
//!
//! A `State` holds the bundle, the key and, during a renewal, the new key:
//! the files of a state directory (see `enroll::state`), as PEM blocks in
//! that order. Changes keep the directory's order of writes (the new key
//! before the Renew, the new certificate's bundle and the key together),
//! but every change replaces the whole text, so there's nothing to finish
//! after a crash.

use std::{io, path::Path};

use crossbeam_channel::{Receiver, Sender, bounded};
use zeroize::Zeroizing;

use crate::{
    controlplane::sign::SigningKey,
    enroll::{
        agent::{self, Agent, Command, Store},
        client::{self, Client, Error, Pending},
        https::Https,
        message::{ErrorCode, Invite, Notice, SignedBundle, hex, normalize_handback_code},
        state,
    },
    node::{
        config::Config,
        files::{LABEL_PRIVATE_KEY, decode_key, encode_key},
        now,
    },
};

pub use crate::enroll::agent::Refreshed;

/// The enrolled device's state: an opaque text for the app (secret: it
/// holds the key).
pub struct State {
    text: Zeroizing<String>,
    bundle: SignedBundle,
}

impl State {
    /// Read a state the app stored.
    pub fn parse(text: &str) -> io::Result<State> {
        let invalid = |e: &str| io::Error::new(io::ErrorKind::InvalidData, format!("state: {e}"));
        let blocks = blocks(text);
        let bundle = blocks
            .first()
            .ok_or_else(|| invalid("no bundle"))
            .and_then(|b| state::decode_bundle(b))?;
        let keys = &blocks[1..];
        let removed = bundle.bundle().network.is_none();
        if keys.len() > 2 || (removed && !keys.is_empty()) || (!removed && keys.is_empty()) {
            return Err(invalid("unexpected keys"));
        }
        for key in keys {
            decode_key(LABEL_PRIVATE_KEY, key)?;
        }
        Ok(State {
            text: Zeroizing::new(text.to_owned()),
            bundle,
        })
    }

    fn new(bundle: &SignedBundle, key: Option<&str>, new_key: Option<&str>) -> State {
        let mut text = Zeroizing::new(state::encode_bundle(bundle));
        for key in key.into_iter().chain(new_key) {
            text.push_str(key);
        }
        State {
            text,
            bundle: bundle.clone(),
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    /// The key, and the new key during a renewal (PEM).
    fn keys(&self) -> (Option<Zeroizing<String>>, Option<Zeroizing<String>>) {
        let blocks = blocks(&self.text);
        let mut keys = blocks[1..].iter().map(|k| Zeroizing::new(k.to_string()));
        (keys.next(), keys.next())
    }

    /// The state after storing `bundle` (checked), as `state::store_bundle`
    /// would leave the directory: with the new key as the key once the
    /// certificate is for it, without keys after a removal.
    fn with_bundle(&self, bundle: &SignedBundle) -> State {
        let Some(network) = &bundle.bundle().network else {
            return State::new(bundle, None, None);
        };
        let (key, new_key) = self.keys();
        let certified = &network.certificate.tbs().public_key;
        match new_key {
            Some(new_key)
                if decode_key(LABEL_PRIVATE_KEY, &new_key)
                    .is_ok_and(|k| k.public_key() == certified) =>
            {
                State::new(bundle, Some(&new_key), None)
            }
            new_key => State::new(
                bundle,
                key.as_deref().map(|k| &**k),
                new_key.as_deref().map(|k| &**k),
            ),
        }
    }

    /// The state with a renewal's new key.
    fn with_new_key(&self, new_key: &SigningKey) -> State {
        let (key, _) = self.keys();
        State::new(
            &self.bundle,
            key.as_deref().map(|k| &**k),
            Some(&encode_key(LABEL_PRIVATE_KEY, new_key)),
        )
    }

    /// What the app shows about it.
    pub fn summary(&self) -> Summary {
        summary(&self.bundle)
    }

    /// Store a finished enrollment in the state directory `dir`, for the
    /// desktop's service (see `state::store_enrollment`).
    pub fn store(&self, dir: &Path, decisions: Option<&state::Decisions>) -> io::Result<()> {
        let (key, _) = self.keys();
        let key = key.ok_or_else(|| io::Error::other("the state has no key"))?;
        let key = decode_key(LABEL_PRIVATE_KEY, &key)?;
        state::store_enrollment(dir, &key, &self.bundle, decisions)
    }
}

/// What the app shows about an enrollment.
pub fn summary(signed: &SignedBundle) -> Summary {
    let bundle = signed.bundle();
    let network = bundle.network.as_ref();
    let tbs = network.map(|n| n.certificate.tbs());
    let network_name = state::network_name(signed);
    Summary {
        server: bundle.server.clone(),
        network: network_name.unwrap_or_default(),
        name: tbs.map(|t| t.name.clone()).unwrap_or_default(),
        addresses: tbs.map_or_else(Vec::new, |t| {
            t.addresses.iter().map(ToString::to_string).collect()
        }),
        groups: tbs.map_or_else(Vec::new, |t| t.groups.clone()),
        not_after: tbs.map_or(0, |t| t.not_after),
        valid: state::certificate_valid(signed, now()),
        removed: network.is_none(),
        machine: network.is_some_and(|n| n.machine.is_some()),
        notices: bundle.notices.clone(),
    }
}

impl Clone for State {
    fn clone(&self) -> State {
        State {
            text: self.text.clone(),
            bundle: self.bundle.clone(),
        }
    }
}

/// The PEM blocks of `text`, in order.
fn blocks(text: &str) -> Vec<&str> {
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN ") {
        let Some(end) = rest[start..].find("-----END ") else {
            break;
        };
        let end = start + end;
        let close = rest[end + 9..]
            .find("-----")
            .map_or(rest.len(), |i| end + 9 + i + 5);
        let close = rest[close..]
            .find('\n')
            .map_or(rest.len(), |i| close + i + 1);
        blocks.push(&rest[start..close]);
        rest = &rest[close..];
    }
    blocks
}

/// What the app shows about an enrollment.
pub struct Summary {
    pub server: String,
    /// The network's name: its CA's, as the server's setup names it
    /// (empty if the CA has none).
    pub network: String,
    /// The device's name, in its certificate.
    pub name: String,
    pub addresses: Vec<String>,
    pub groups: Vec<String>,
    /// When the certificate expires (Unix seconds).
    pub not_after: u64,
    /// Whether the certificate is valid now.
    pub valid: bool,
    /// The server removed the device.
    pub removed: bool,
    /// It's a machine: the server manages its firewall, routes and DNS
    /// zones.
    pub machine: bool,
    /// The bundle's notices (the newest).
    pub notices: Vec<Notice>,
}

/// What an invite says, for the user to confirm.
pub struct InviteInfo {
    pub server: String,
    /// The CA's fingerprint (hexadecimal), if the invite gives it.
    pub ca: Option<String>,
    /// Whether it has an enrollment code (otherwise the user signs in).
    pub code: bool,
    /// The device enrolls as a machine, whose firewall and routes the
    /// server manages: the user has to agree to that.
    pub machine: bool,
}

pub fn read_invite(text: &str) -> Result<InviteInfo, String> {
    let invite = Invite::parse(text)?;
    Ok(InviteInfo {
        server: invite.server,
        ca: invite.ca.map(|ca| hex(&ca)),
        code: invite.code.is_some(),
        machine: invite.machine,
    })
}

/// How an enrollment goes on.
// few of them, and short-lived
#[allow(clippy::large_enum_variant)]
pub enum Progress {
    Done(State),
    /// The user signs in there, and enters the code it shows.
    SignIn(String),
    /// Waiting for approval: collect again later (in a minute).
    Waiting,
}

/// Why `collect` failed: `again` if another code may be tried.
pub struct CollectError {
    pub message: String,
    pub again: bool,
}

/// An enrollment in progress (blocking calls: not on a UI thread).
pub struct Enrolling {
    client: Client<Https>,
    pending: Option<Pending>,
}

fn client() -> io::Result<Client<Https>> {
    Ok(Client::new(Https::system()?))
}

/// Start enrolling with `invite`, as `name` on `platform`, with a new key
/// of `weft enroll`'s default algorithm. `machine`: the user agreed to
/// enroll as a machine, which such an invite needs (and no other takes);
/// the app then keeps `machine_decisions` as the profile's decisions, from
/// the start.
pub fn enroll(
    invite: &str,
    name: &str,
    platform: &str,
    machine: bool,
) -> Result<(Enrolling, Progress), String> {
    let invite = Invite::parse(invite)?;
    if invite.machine != machine {
        return Err(match invite.machine {
            true => "this invite is for a machine managed by the server: that has to be confirmed",
            false => "this invite isn't for a machine",
        }
        .into());
    }
    let mut client = client().map_err(|e| e.to_string())?;
    // as `weft enroll`'s default
    let algorithm = crate::controlplane::sign::algorithm_from_name("mldsa65-p384").expect("known");
    let key = SigningKey::generate_for(algorithm).map_err(|e| format!("{e:?}"))?;
    let failed = |e: Error| format!("enrollment failed: {e}");
    match client
        .enroll(&invite, key, name, platform, now())
        .map_err(failed)?
    {
        client::Enrollment::Done { key, bundle } => {
            let key = encode_key(LABEL_PRIVATE_KEY, &key);
            let state = State::new(&bundle, Some(&key), None);
            let enrolling = Enrolling {
                client,
                pending: None,
            };
            Ok((enrolling, Progress::Done(state)))
        }
        client::Enrollment::Pending(pending) => {
            let progress = match &pending.url {
                Some(url) => Progress::SignIn(url.clone()),
                None => Progress::Waiting,
            };
            let enrolling = Enrolling {
                client,
                pending: Some(pending),
            };
            Ok((enrolling, progress))
        }
    }
}

impl Enrolling {
    /// Go on with the code the sign-in page showed (None: waiting for
    /// approval).
    pub fn collect(&mut self, code: Option<&str>) -> Result<Progress, CollectError> {
        let fail = |message: String, again| CollectError { message, again };
        let pending = self
            .pending
            .as_ref()
            .ok_or_else(|| fail("nothing to collect".into(), false))?;
        let code = match code {
            Some(code) => Some(
                normalize_handback_code(code)
                    .ok_or_else(|| fail("A code has 6 letters, e.g. ACDEFH.".into(), true))?,
            ),
            None => None,
        };
        match self.client.collect(pending, code.as_deref(), now()) {
            Ok(Some(bundle)) => {
                let key = encode_key(LABEL_PRIVATE_KEY, &pending.key);
                let state = State::new(&bundle, Some(&key), None);
                self.pending = None;
                Ok(Progress::Done(state))
            }
            Ok(None) => Ok(Progress::Waiting),
            Err(Error::Server {
                error: ErrorCode::Code,
                message,
                ..
            }) => Err(fail(message.unwrap_or_else(|| "Wrong code.".into()), true)),
            Err(e) => Err(fail(format!("enrollment failed: {e}"), false)),
        }
    }
}

/// The directory name an enrolled profile gives as `enrollment`: no
/// directory, the files come from the `State`.
const PLACEHOLDER: &str = "state";

/// A profile for an enrolled device: the local settings (no firewall
/// rules: everything outbound, inbound only replies and pings).
pub fn default_profile() -> String {
    format!("listen = \"[::]:0\"\nenrollment = \"{PLACEHOLDER}\"\n")
}

/// The configuration of `profile` (which says `enrollment = "state"`) with
/// `state`, and `routes`, the user's decisions on what the network offers
/// (the text of `accepted.toml`, see `decide`; none: none decided): as
/// `Config::read_files` reads a state directory. What the network offers,
/// and what became of it, is in `offers`.
pub fn config(profile: &str, state: &State, routes: Option<&str>) -> Result<Config, String> {
    let mut config = Config::parse(profile)?;
    if config.enrollment.as_deref() != Some(Path::new(PLACEHOLDER)) {
        return Err(format!(
            "an enrolled profile has enrollment = \"{PLACEHOLDER}\""
        ));
    }
    let (key, new_key) = state.keys();
    let bundle = Zeroizing::new(state::encode_bundle(&state.bundle));
    let dir = Path::new(PLACEHOLDER);
    config
        .read_files(|path| {
            let text = if path == dir.join(state::BUNDLE) {
                Some(bundle.clone())
            } else if path == dir.join(state::KEY) {
                key.clone()
            } else if path == dir.join(state::NEW_KEY) {
                new_key.clone()
            } else if path == dir.join(state::DECISIONS) {
                routes.map(|text| Zeroizing::new(text.to_owned()))
            } else {
                None
            };
            text.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, path.display().to_string()))
        })
        .map_err(|e| e.to_string())?;
    Ok(config)
}

/// The decisions of a device that just enrolled as a machine (`routes`, as
/// for `config`): only with these does it take the server's firewall rules.
pub fn machine_decisions() -> String {
    state::Decisions::machine().text()
}

/// What the network of `config` offers, and what became of it with the
/// user's decisions, for the app.
#[derive(serde::Serialize)]
pub struct Offers<'a> {
    routes: &'a [crate::controlplane::status::OfferedRoute],
    zones: &'a [crate::controlplane::status::OfferedZone],
    segments: &'a [crate::controlplane::status::OfferedDestination],
}

pub fn offers(config: &Config) -> Offers<'_> {
    Offers {
        routes: &config.offered_routes,
        zones: &config.offered_zones,
        segments: &config.offered_segments,
    }
}

/// The decisions on what the network offers (`routes`, as for `config`),
/// with `names` accepted (or rejected) from now on: routes' prefixes, DNS
/// zones, and what segments carry, as `<segment>=<destination>`. Prefixes
/// have a slash, zones never do.
pub fn decide(routes: Option<&str>, names: &[String], accept: bool) -> Result<String, String> {
    let mut decisions = match routes {
        Some(text) => state::Decisions::parse(text)?,
        None => state::Decisions::default(),
    };
    for name in names {
        if name.contains('=') {
            decisions.decide_carried(name.parse()?, accept);
        } else if name.contains('/') {
            let prefix: crate::util::prefix::Prefix =
                name.parse().map_err(|e| format!("{name}: {e}"))?;
            decisions.decide_route(prefix.network(), accept);
        } else {
            decisions.decide_zone(name.parse()?, accept);
        }
    }
    Ok(decisions.text())
}

/// What the enrollment thread tells the app.
// few of them, and short-lived
#[allow(clippy::large_enum_variant)]
pub enum Event {
    /// Store this state (replacing the old one), then answer: the thread
    /// waits for it.
    Store(State, Stored),
    /// A notice for the user.
    Notice(Notice),
    /// The user has to sign in again.
    Reauth,
}

/// The app's answer to `Event::Store`: whether it stored the state.
pub struct Stored(Sender<io::Result<()>>);

impl Stored {
    pub fn answer(self, result: io::Result<()>) {
        let _ = self.0.send(result);
    }
}

/// The enrollment thread of an enrolled profile, with or without a node:
/// polls and renews (see `agent`), until stopped or the device was removed.
pub struct Enrollment {
    commands: Sender<Command>,
    events: Receiver<Event>,
}

/// After a new state was stored: what the node (if any) does with it.
pub type Apply = Box<dyn FnMut(&State) -> io::Result<()> + Send>;

struct EventStore {
    state: State,
    events: Sender<Event>,
    apply: Apply,
}

impl EventStore {
    fn store(&mut self, state: State) -> io::Result<()> {
        let (answer, stored) = bounded(1);
        self.events
            .send(Event::Store(state.clone(), Stored(answer)))
            .map_err(|_| io::Error::other("the app doesn't take the state"))?;
        stored
            .recv()
            .map_err(|_| io::Error::other("the app didn't store the state"))??;
        self.state = state;
        Ok(())
    }
}

impl Store for EventStore {
    fn new_key(&mut self, key: &SigningKey) -> io::Result<()> {
        let state = self.state.with_new_key(key);
        self.store(state)
    }

    fn bundle(&mut self, bundle: &SignedBundle) -> io::Result<()> {
        let state = self.state.with_bundle(bundle);
        self.store(state)?;
        (self.apply)(&self.state)
    }

    fn notice(&mut self, notice: &Notice) {
        let _ = self.events.send(Event::Notice(notice.clone()));
    }

    fn reauth(&mut self) {
        let _ = self.events.send(Event::Reauth);
    }
}

impl Enrollment {
    /// Start the thread for `config` (from `config`, with `state`). `apply`
    /// gets every new state once the app stored it.
    pub fn start(config: &Config, state: &State, apply: Apply) -> io::Result<Enrollment> {
        let enrolled = config
            .enrolled
            .as_ref()
            .ok_or_else(|| io::Error::other("not an enrolled profile"))?;
        let agent = Agent::new(enrolled)?;
        let https = Https::system()?;
        let (commands, received) = bounded(4);
        // a few notices may wait while the app stores a state
        let (sender, events) = bounded(32);
        let store = EventStore {
            state: state.clone(),
            events: sender,
            apply,
        };
        std::thread::Builder::new()
            .name("enroll".into())
            .spawn(move || {
                if let Err(e) = agent::run(agent, https, store, &received) {
                    log::error!(error:% = e; "enrollment failed");
                }
            })?;
        Ok(Enrollment { commands, events })
    }

    /// The next event; None once the thread has ended.
    pub fn event(&self) -> Option<Event> {
        self.events.recv().ok()
    }

    /// Stop the thread (it ends after its current request).
    pub fn stop(&self) {
        let _ = self.commands.try_send(Command::Stop);
    }

    /// Start signing in again: where the user signs in.
    pub fn reauth(&self) -> Result<String, String> {
        agent::start_reauth(Some(&self.commands))
    }

    /// Ask the server for a new bundle now (see `agent::Refreshed`): a new
    /// one comes as an `Event::Store`, as at any poll. Blocks until the
    /// server answered.
    pub fn refresh(&self) -> Result<Refreshed, String> {
        agent::refresh(Some(&self.commands))
    }

    /// Finish signing in again with the code; the error says whether
    /// another code may be tried.
    pub fn reauth_code(&self, code: &str) -> Result<(), CollectError> {
        agent::finish_reauth(Some(&self.commands), code.to_owned())
            .map_err(|(message, again)| CollectError { message, again })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        controlplane::cert::{Certificate, Tbs, TrustAnchor},
        enroll::message::{Bundle, Network},
    };

    fn bundle(ca: &SigningKey, key: &SigningKey, removed: bool) -> SignedBundle {
        let anchor = TrustAnchor {
            public_key: ca.public_key().clone(),
            name: None,
            not_after: None,
        };
        let certificate = Certificate::issue(
            Tbs {
                name: "phone".into(),
                addresses: vec!["fd00::5/64".parse().unwrap()],
                groups: vec!["staff".into()],
                segments: vec![],
                hostnames: vec![],
                issued_at: 0,
                not_after: u64::MAX / 2,
                public_key: key.public_key().clone(),
            },
            ca,
        );
        SignedBundle::issue(
            Bundle {
                server: "https://enroll.example.com".into(),
                device: vec![1; 16],
                serial: 1,
                issued_at: 0,
                expires: u64::MAX / 2,
                network: (!removed).then(|| Network {
                    certificate,
                    cas: vec![anchor],
                    blocked: vec![],
                    lighthouses: vec!["fd00::1".parse().unwrap()],
                    relays: vec![],
                    hosts: vec![("fd00::1".parse().unwrap(), vec!["192.0.2.1:4242".into()])],
                    dns_forward: Vec::new(),
                    routes: vec![crate::enroll::message::Route {
                        prefix: "192.168.1.0/24".parse().unwrap(),
                        via: "fd00::1".parse().unwrap(),
                        backups: Vec::new(),
                    }],
                    segments: Vec::new(),
                    poll_interval: 3600,
                    machine: None,
                    renew_after: u64::MAX / 4,
                }),
                notices: vec![],
            },
            ca,
        )
        .unwrap()
    }

    #[test]
    fn routes_follow_the_decisions() {
        use crate::controlplane::status::RouteState;
        let ca = SigningKey::generate();
        let key = SigningKey::generate();
        let state = State::new(
            &bundle(&ca, &key, false),
            Some(&encode_key(LABEL_PRIVATE_KEY, &key)),
            None,
        );
        let routed = |routes: Option<&str>| {
            let config = config(&default_profile(), &state, routes).unwrap();
            let used: Vec<String> = config.routes.iter().map(|r| r.prefix.to_string()).collect();
            (used, config.offered_routes[0].state)
        };
        assert_eq!(routed(None), (vec![], RouteState::Undecided));
        let accepted = decide(None, &["192.168.1.0/24".into()], true).unwrap();
        assert_eq!(
            routed(Some(&accepted)),
            (vec!["192.168.1.0/24".into()], RouteState::Accepted)
        );
        // host bits are the network's
        let rejected = decide(Some(&accepted), &["192.168.1.7/24".into()], false).unwrap();
        assert_eq!(routed(Some(&rejected)), (vec![], RouteState::Rejected));
        let all: Vec<String> = ["10.0.0.0/8", "internal", "tv=224.0.0.1"]
            .map(String::from)
            .into();
        let decided = state::Decisions::parse(&decide(None, &all, true).unwrap()).unwrap();
        assert_eq!(
            (
                decided.accepted_routes.len(),
                decided.accepted_zones.len(),
                decided.accepted_segments.len()
            ),
            (1, 1, 1)
        );
        assert!(decide(None, &["no name".into()], true).is_err());
    }

    #[test]
    fn states_follow_renewals() {
        let ca = SigningKey::generate();
        let key = SigningKey::generate();
        let first = State::new(
            &bundle(&ca, &key, false),
            Some(&encode_key(LABEL_PRIVATE_KEY, &key)),
            None,
        );
        let parsed = State::parse(first.text()).unwrap();
        assert_eq!(parsed.text(), first.text());
        assert_eq!(parsed.summary().name, "phone");
        assert!(parsed.summary().valid);

        // a renewal: the new key, then the bundle for it
        let new_key = SigningKey::generate();
        let renewing = parsed.with_new_key(&new_key);
        let (old, pending) = State::parse(renewing.text()).unwrap().keys();
        assert_eq!(
            decode_key(LABEL_PRIVATE_KEY, &old.unwrap())
                .unwrap()
                .public_key(),
            key.public_key()
        );
        assert!(pending.is_some());
        // a bundle for the old key keeps both
        let same = renewing.with_bundle(&bundle(&ca, &key, false));
        assert!(same.keys().1.is_some());
        let renewed = renewing.with_bundle(&bundle(&ca, &new_key, false));
        let (current, pending) = State::parse(renewed.text()).unwrap().keys();
        assert_eq!(
            decode_key(LABEL_PRIVATE_KEY, &current.unwrap())
                .unwrap()
                .public_key(),
            new_key.public_key()
        );
        assert!(pending.is_none());

        // the configuration takes the certificate and network from it
        let config = config(&default_profile(), &renewed, None).unwrap();
        assert_eq!(
            config.lighthouses,
            ["fd00::1".parse::<std::net::Ipv6Addr>().unwrap()]
        );
        assert!(crate::node::instance::inspect(&config).is_ok());
        // who only shows the network gets the same from the bundle and the
        // decisions, and reads no key
        let mut shown = Config::parse(&default_profile()).unwrap();
        let text = Zeroizing::new(state::encode_bundle(&renewed.bundle));
        shown
            .read_without_secrets(|path| match path.file_name().and_then(|n| n.to_str()) {
                Some(state::BUNDLE) => Ok(text.clone()),
                Some(state::DECISIONS) => Err(io::ErrorKind::NotFound.into()),
                _ => panic!("read {}", path.display()),
            })
            .unwrap();
        assert_eq!(shown.lighthouses, config.lighthouses);
        assert_eq!(shown.offered_routes, config.offered_routes);
        assert!(shown.enrolled.is_none());

        // a removal drops the keys
        let removed = renewed.with_bundle(&bundle(&ca, &new_key, true));
        let parsed = State::parse(removed.text()).unwrap();
        assert!(parsed.summary().removed);
        assert_eq!(parsed.keys(), (None, None));
        assert!(config_err(&removed).contains("removed"));
    }

    fn config_err(state: &State) -> String {
        config(&default_profile(), state, None).err().unwrap()
    }

    #[test]
    fn rejects_broken_states() {
        assert!(State::parse("").is_err());
        assert!(
            State::parse("-----BEGIN WEFT PRIVATE KEY-----\n-----END WEFT PRIVATE KEY-----\n")
                .is_err()
        );
        let ca = SigningKey::generate();
        let key = SigningKey::generate();
        let no_key = State::new(&bundle(&ca, &key, false), None, None);
        assert!(State::parse(no_key.text()).is_err());
    }
}
