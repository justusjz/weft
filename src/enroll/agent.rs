//! The enrollment thread of an enrolled node: polls the server for new
//! bundles every `poll_interval`, renews the certificate with a new key at
//! `renew_after`, and hands what it gets to a `Store`, which stores it and
//! has the node apply it (with the sandbox, the parent does that; see
//! `node::privsep`). Everything it hands over has passed the client's
//! checks; the store may check again.
//!
//! Timing (see "Timing" in docs/enrollment.md): up to 10% random delay
//! on every poll and renewal; after an error, retries after a minute,
//! doubling up to the poll interval (at most an hour).

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use aws_lc_rs::rand;
use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, bounded};

use crate::{
    controlplane::{sign::SigningKey, status::Status},
    enroll::{
        client::{Client, Device, Error, Transport, Update},
        message::{ErrorCode, Notice, SignedBundle},
    },
    node::{config::Enrolled, files, now},
};

const MIN_POLL: u64 = 60;
/// The longest poll interval taken from a bundle: a huge value from the
/// server mustn't overflow the schedule (in release builds, into polling
/// all the time), nor stop polls for good.
const MAX_POLL: u64 = 86400;
const FIRST_RETRY: u64 = 60;
const MAX_RETRY: u64 = 3600;

/// Where the thread's results go.
pub trait Store: Send {
    /// Store a renewal's new key, before it's sent to the server.
    fn new_key(&mut self, key: &SigningKey) -> io::Result<()>;
    /// Store a new bundle (checked), and apply it. If its certificate is
    /// for the new key, that's the key from now on; if it's a removal,
    /// the node stops.
    fn bundle(&mut self, bundle: &SignedBundle) -> io::Result<()>;
    /// A notice the user hasn't seen yet, from a stored bundle.
    fn notice(&mut self, _notice: &Notice) {}
    /// The server wants the user to sign in again (said once, until they
    /// did).
    fn reauth(&mut self) {}
}

/// Stores in the enrollment's state directory (see `enroll::state`), then
/// calls `apply` with the stored bundle.
pub struct FileStore<F> {
    pub dir: std::path::PathBuf,
    pub apply: F,
}

impl<F: FnMut(&SignedBundle) -> io::Result<()> + Send> Store for FileStore<F> {
    fn new_key(&mut self, key: &SigningKey) -> io::Result<()> {
        crate::enroll::state::store_new_key(&self.dir, key)
    }

    fn bundle(&mut self, bundle: &SignedBundle) -> io::Result<()> {
        crate::enroll::state::store_bundle(&self.dir, bundle)?;
        (self.apply)(bundle)
    }
}

/// What the thread is told: to stop, or (from the local API, `weft reauth`)
/// to sign in again.
pub enum Command {
    Stop,
    /// Start signing in again: answers with where to sign in.
    Reauth(Sender<Result<String, String>>),
    /// Finish signing in again with the hand-back code. The error says
    /// whether another code may be tried.
    ReauthCode(String, Sender<Result<(), (String, bool)>>),
    /// Ask the server for a new bundle now, rather than at the next poll
    /// (see `Agent::refresh`): answers whether one came.
    Refresh(Sender<Result<Refreshed, String>>),
}

/// What asking the server now (`Command::Refresh`) brought.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refreshed {
    /// A new bundle, which the node takes (it's stored like any other).
    Updated,
    /// Nothing new.
    Unchanged,
    /// Asked less than `MIN_REFRESH` ago: not asked again.
    TooSoon,
}

/// How often the user may make the thread ask the server at most: tapping
/// again and again mustn't make a load for it.
const MIN_REFRESH: u64 = 60;

/// How long the local API waits for the thread's answer: its HTTPS
/// requests time out after 30 seconds, and so does the command line.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(25);

fn ask<T>(
    commands: Option<&Sender<Command>>,
    command: impl FnOnce(Sender<Result<T, String>>) -> Command,
) -> Result<T, String> {
    let commands = commands.ok_or("this node isn't enrolled")?;
    let (reply, answer) = bounded(1);
    commands
        .send_timeout(command(reply), ANSWER_TIMEOUT)
        .map_err(|_| "the enrollment thread doesn't answer")?;
    answer
        .recv_timeout(ANSWER_TIMEOUT)
        .map_err(|_| "no answer from the enrollment server in time".to_string())?
}

/// For the local API: start signing in again (see `Command::Reauth`).
pub fn start_reauth(commands: Option<&Sender<Command>>) -> Result<String, String> {
    ask(commands, Command::Reauth)
}

/// For the local API and the app: ask the server for a new bundle now (see
/// `Command::Refresh`).
pub fn refresh(commands: Option<&Sender<Command>>) -> Result<Refreshed, String> {
    ask(commands, Command::Refresh)
}

/// For the local API: finish signing in again with the code. The error
/// says whether another code may be tried.
pub fn finish_reauth(
    commands: Option<&Sender<Command>>,
    code: String,
) -> Result<(), (String, bool)> {
    let commands = commands.ok_or(("this node isn't enrolled".to_string(), false))?;
    let (reply, answer) = bounded(1);
    let gone = |_| ("the enrollment thread doesn't answer".to_string(), false);
    commands
        .send_timeout(Command::ReauthCode(code, reply), ANSWER_TIMEOUT)
        .map_err(gone)?;
    answer.recv_timeout(ANSWER_TIMEOUT).map_err(|_| {
        (
            "no answer from the enrollment server in time".to_string(),
            false,
        )
    })?
}

/// The local API's answer to the requests for the enrollment thread
/// (signing in again, refreshing), for every mode the node runs in (not on
/// Android and iOS, which have no local API).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn api_reauth(
    commands: Option<&Sender<Command>>,
    request: crate::node::api::Request,
) -> crate::node::api::Response {
    use crate::node::api::{Request, Response};
    match request {
        Request::Reauth => match start_reauth(commands) {
            Ok(url) => Response::url(url),
            Err(e) => Response::error(e),
        },
        Request::ReauthCode { code } => match finish_reauth(commands, code) {
            Ok(()) => Response::ok(),
            Err((e, again)) => Response {
                again,
                ..Response::error(e)
            },
        },
        Request::Refresh => match refresh(commands) {
            Ok(refreshed) => Response {
                refreshed: Some(
                    match refreshed {
                        Refreshed::Updated => "updated",
                        Refreshed::Unchanged => "unchanged",
                        Refreshed::TooSoon => "too_soon",
                    }
                    .into(),
                ),
                ..Response::ok()
            },
            Err(e) => Response::error(e),
        },
        _ => Response::error("not a request for the enrollment thread"),
    }
}

/// Whether the user has to sign in again, as the enrollment thread last
/// heard from the server.
#[derive(Clone, Default)]
pub struct SignIn(Arc<AtomicBool>);

impl SignIn {
    /// The node's `status`, which doesn't know, with the answer.
    pub fn fill(&self, status: &mut Status) {
        if let Some(enrollment) = &mut status.enrollment {
            enrollment.sign_in = self.0.load(Ordering::Relaxed);
        }
    }
}

/// The thread's state, from an enrolled node's configuration (made before
/// the node takes it).
pub struct Agent {
    dir: std::path::PathBuf,
    key: SigningKey,
    new_key: Option<SigningKey>,
    bundle: SignedBundle,
    /// When to poll next, and to renew (Unix seconds, with random delay).
    /// By our clock; the renewal for when the server's says it's time (see
    /// `offset`).
    poll_at: u64,
    renew_at: u64,
    /// Seconds the server's clock is ahead of ours, as the client learned
    /// (see `Client::offset`). The server says when to renew, by its
    /// clock, and refuses earlier renewals: with a clock ahead of it we'd
    /// make a new key too soon, and then ask for nothing but its
    /// certificate (see `step`), so no new configuration either.
    offset: i64,
    /// The server answered since we started, so `offset` is what it is,
    /// and not just unknown yet.
    answered: bool,
    /// After an error: seconds until the next try, doubled each time.
    retry: Option<u64>,
    /// Notices up to this ID were shown.
    shown: u64,
    /// The user has to sign in again (logged once).
    reauth: bool,
    /// The same, for `weft status` and the desktop app.
    sign_in: SignIn,
    /// The bundle's expiry was reported.
    expired: bool,
    /// Signing in again, started from the local API: the enrollment to
    /// finish with the code.
    signing_in: Option<Vec<u8>>,
    /// The device was removed (learned while signing in again).
    removed: bool,
    /// When the user last made us ask the server (`refresh`).
    refreshed_at: Option<u64>,
    /// Why the last request failed, until one succeeds.
    last_error: Option<String>,
}

/// What a renewal is spread over (it comes up to 10% of it after
/// `renew_after`): half the certificate's lifetime, so that a network's
/// devices don't all renew at once; but a renewal the server asked for
/// (the device's groups changed, say: `renew_after` isn't after the
/// bundle's `issued_at`) or that's overdue the poll interval, as the server
/// blocks the old key after one. Not by our clock alone: if it's behind the
/// server's, by a second even, `renew_after` is still to come.
fn renew_spread(renew_after: u64, issued_at: u64, now: u64, interval: u64, lifetime: u64) -> u64 {
    if renew_after <= now.max(issued_at) {
        interval
    } else {
        lifetime / 2
    }
}

/// Up to 10% of `seconds`, at random.
fn jitter(seconds: u64) -> u64 {
    let mut bytes = [0; 8];
    rand::fill(&mut bytes).expect("system randomness unavailable");
    u64::from_le_bytes(bytes) % (seconds / 10 + 1)
}

fn decode(text: &str) -> io::Result<SigningKey> {
    files::decode_key(files::LABEL_PRIVATE_KEY, text)
}

impl Agent {
    pub fn new(enrolled: &Enrolled) -> io::Result<Agent> {
        Agent::new_at(enrolled, now())
    }

    /// For the answers to `Request::Status` (see `SignIn`).
    pub fn sign_in(&self) -> SignIn {
        self.sign_in.clone()
    }

    fn set_reauth(&mut self, reauth: bool) {
        self.reauth = reauth;
        self.sign_in.0.store(reauth, Ordering::Relaxed);
    }

    /// The enrollment's state directory.
    pub fn dir(&self) -> &std::path::Path {
        &self.dir
    }

    fn new_at(enrolled: &Enrolled, now: u64) -> io::Result<Agent> {
        let mut state = Agent {
            dir: enrolled.dir.clone(),
            key: decode(&enrolled.key)?,
            new_key: enrolled.new_key.as_ref().map(|k| decode(k)).transpose()?,
            bundle: enrolled.bundle.clone(),
            poll_at: 0,
            renew_at: 0,
            offset: 0,
            answered: false,
            retry: None,
            shown: enrolled
                .bundle
                .bundle()
                .notices
                .iter()
                .map(|n| n.id)
                .max()
                .unwrap_or(0),
            reauth: false,
            sign_in: SignIn::default(),
            signing_in: None,
            removed: false,
            expired: false,
            refreshed_at: None,
            last_error: None,
        };
        state.schedule(now);
        // soon after starting, to catch up
        state.poll_at = now + jitter(10 * MIN_POLL);
        if state.new_key.is_some() {
            // a renewal from before a restart: finish it
            state.renew_at = state.poll_at;
        }
        Ok(state)
    }

    fn poll_interval(&self) -> u64 {
        self.bundle
            .bundle()
            .network
            .as_ref()
            .map_or(MAX_RETRY, |n| n.poll_interval)
            .clamp(MIN_POLL, MAX_POLL)
    }

    /// Plan the next poll and renewal from the current bundle.
    fn schedule(&mut self, now: u64) {
        let interval = self.poll_interval();
        self.poll_at = now.saturating_add(interval + jitter(interval));
        let network = self.bundle.bundle().network.as_ref();
        let renew_after = network.map_or(u64::MAX, |n| n.renew_after);
        let lifetime = network.map_or(0, |n| {
            let tbs = n.certificate.tbs();
            tbs.not_after.saturating_sub(tbs.issued_at)
        });
        let issued_at = self.bundle.bundle().issued_at;
        let spread = renew_spread(renew_after, issued_at, now, interval, lifetime);
        self.renew_at = renew_after
            .saturating_add(jitter(spread))
            .saturating_add_signed(self.offset.saturating_neg());
    }

    /// The server's clock is `offset` seconds ahead of ours (see
    /// `offset`): the renewal moves with it.
    fn set_offset(&mut self, offset: i64) {
        let moved = self.offset.saturating_sub(offset);
        self.renew_at = self.renew_at.saturating_add_signed(moved);
        self.offset = offset;
    }

    fn device(&self) -> Device<'_> {
        Device {
            key: &self.key,
            new_key: self.new_key.as_ref(),
            bundle: &self.bundle,
        }
    }

    /// When the next request is due.
    fn next(&self) -> u64 {
        if self.reauth {
            // no renewals until the user signed in again
            return self.poll_at;
        }
        self.poll_at.min(self.renew_at)
    }

    fn failed(&mut self, e: &Error, now: u64) {
        let retry = match e {
            Error::Server {
                error: ErrorCode::Busy,
                retry_after: Some(after),
                ..
            } => *after,
            _ => self.retry.map_or(FIRST_RETRY, |r| r * 2),
        }
        .min(self.poll_interval().min(MAX_RETRY));
        self.retry = Some(retry);
        self.last_error = Some(e.to_string());
        crate::limited!(log::Level::Warn, error:% = e, retry = retry; "enrollment server");
        let at = now + retry + jitter(retry);
        self.poll_at = self.poll_at.max(at);
        self.renew_at = self.renew_at.max(at);
    }

    /// A new bundle was stored: adopt it.
    fn adopt(&mut self, bundle: SignedBundle, store: &mut impl Store, now: u64) {
        let certified = bundle
            .bundle()
            .network
            .as_ref()
            .map(|n| n.certificate.tbs().public_key.clone());
        if let Some(new_key) = self.new_key.take() {
            if certified.as_ref() == Some(new_key.public_key()) {
                self.key = new_key;
                log::info!("renewed the certificate, with a new key");
            } else {
                self.new_key = Some(new_key);
            }
        }
        for notice in &bundle.bundle().notices {
            if notice.id > self.shown {
                log::warn!(text = notice.text.as_str(); "notice from the enrollment server");
                store.notice(notice);
                self.shown = notice.id;
            }
        }
        self.bundle = bundle;
        self.retry = None;
        self.expired = false;
        self.schedule(now);
    }
}

/// Run until told to stop, or the device was removed.
pub fn run(
    mut state: Agent,
    transport: impl Transport,
    mut store: impl Store,
    commands: &Receiver<Command>,
) -> io::Result<()> {
    let mut client = Client::new(transport);
    loop {
        let wait = state.next().saturating_sub(now());
        match commands.recv_timeout(Duration::from_secs(wait)) {
            Ok(Command::Stop) | Err(RecvTimeoutError::Disconnected) => return Ok(()),
            Ok(Command::Reauth(reply)) => {
                let result = state.start_reauth(&mut client, &mut store, now())?;
                let _ = reply.send(result);
                if state.removed {
                    return Ok(());
                }
                continue;
            }
            Ok(Command::ReauthCode(code, reply)) => {
                let result = state.finish_reauth(&mut client, &mut store, &code, now())?;
                let _ = reply.send(result);
                if state.removed {
                    return Ok(());
                }
                continue;
            }
            Ok(Command::Refresh(reply)) => {
                let (result, going_on) = state.refresh(&mut client, &mut store, now())?;
                let _ = reply.send(result);
                if !going_on {
                    return Ok(());
                }
                continue;
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
        if !state.step(&mut client, &mut store, now())? {
            return Ok(());
        }
    }
}

impl Agent {
    /// Ask the server now, as at a poll (or the renewal that's due): for
    /// the user, who expects something new (e.g. a route the admin just
    /// added). At most once per `MIN_REFRESH`, and not while backing off
    /// after errors (the server may be overloaded). Also whether to go on
    /// (false: the device was removed).
    fn refresh<T: Transport>(
        &mut self,
        client: &mut Client<T>,
        store: &mut impl Store,
        now: u64,
    ) -> io::Result<(Result<Refreshed, String>, bool)> {
        if self.refreshed_at.is_some_and(|at| now < at + MIN_REFRESH) {
            return Ok((Ok(Refreshed::TooSoon), true));
        }
        if self.retry.is_some() && self.poll_at > now {
            let error = self.last_error.as_deref().unwrap_or("an error");
            return Ok((
                Err(format!(
                    "the enrollment server failed recently ({error}): asking again in {} s",
                    self.poll_at - now
                )),
                true,
            ));
        }
        self.refreshed_at = Some(now);
        let serial = self.bundle.bundle().serial;
        self.poll_at = now;
        if !self.step(client, store, now)? {
            return Ok((
                Err("this device was removed from the network".into()),
                false,
            ));
        }
        let result = if self.retry.is_some() {
            Err(self.last_error.clone().unwrap_or_default())
        } else if self.bundle.bundle().serial != serial {
            Ok(Refreshed::Updated)
        } else {
            Ok(Refreshed::Unchanged)
        };
        Ok((result, true))
    }

    /// Start signing in again. The outer error: storing a removal failed.
    fn start_reauth<T: Transport>(
        &mut self,
        client: &mut Client<T>,
        store: &mut impl Store,
        now: u64,
    ) -> io::Result<Result<String, String>> {
        // a renewal under way goes first (see `step`): the server may have
        // renewed, and would take a request signed with the old key alone
        // for a stolen key
        if self.new_key.is_some() {
            match client.renew(&self.device(), now) {
                Ok(Update::Bundle(bundle)) => {
                    if let Err(e) = store.bundle(&bundle) {
                        return Ok(Err(format!("can't store the new configuration: {e}")));
                    }
                    self.set_reauth(false);
                    self.adopt(bundle, store, now);
                }
                Ok(Update::Unchanged | Update::Reauth) => {}
                Ok(Update::Removed(bundle)) => {
                    store.bundle(&bundle)?;
                    self.removed = true;
                    return Ok(Err("the enrollment server removed this device".into()));
                }
                Err(e) => return Ok(Err(e.to_string())),
            }
        }
        match client.reauth(&self.device(), now) {
            Ok((enrollment, url)) => {
                self.signing_in = Some(enrollment);
                Ok(Ok(url))
            }
            Err(e) => Ok(Err(e.to_string())),
        }
    }

    /// Finish signing in again. The outer error: storing a removal failed.
    fn finish_reauth<T: Transport>(
        &mut self,
        client: &mut Client<T>,
        store: &mut impl Store,
        code: &str,
        now: u64,
    ) -> io::Result<Result<(), (String, bool)>> {
        let Some(enrollment) = self.signing_in.clone() else {
            return Ok(Err(("start signing in first".into(), false)));
        };
        let Some(code) = crate::enroll::message::normalize_handback_code(code) else {
            return Ok(Err(("a code has 6 letters, e.g. ACDEFH".into(), true)));
        };
        match client.reauth_collect(&self.device(), &enrollment, &code, now) {
            Ok(Update::Bundle(bundle)) => {
                if let Err(e) = store.bundle(&bundle) {
                    let e = format!("can't store the new configuration: {e}");
                    return Ok(Err((e, false)));
                }
                self.signing_in = None;
                self.set_reauth(false);
                self.adopt(bundle, store, now);
                log::info!("signed in again");
                Ok(Ok(()))
            }
            Ok(Update::Removed(bundle)) => {
                store.bundle(&bundle)?;
                self.removed = true;
                let e = "the enrollment server removed this device".to_string();
                Ok(Err((e, false)))
            }
            Ok(Update::Unchanged | Update::Reauth) => {
                self.signing_in = None;
                let e = "the enrollment server didn't take the sign-in".to_string();
                Ok(Err((e, false)))
            }
            Err(
                e @ Error::Server {
                    error: ErrorCode::Code,
                    ..
                },
            ) => Ok(Err((e.to_string(), true))),
            Err(e) => {
                // e.g. expired or cancelled: start again
                self.signing_in = None;
                Ok(Err((e.to_string(), false)))
            }
        }
    }

    /// Do what's due at `now`. False once the device was removed.
    fn step<T: Transport>(
        &mut self,
        client: &mut Client<T>,
        store: &mut impl Store,
        now: u64,
    ) -> io::Result<bool> {
        if now > self.bundle.bundle().expires && !self.expired {
            self.expired = true;
            log::warn!(
                "the network's configuration expired: the enrollment server hasn't been reached \
                 for days, or someone keeps it from this device"
            );
        }
        if now < self.next() {
            return Ok(true);
        }
        // While a new key waits for its certificate, every request is the
        // renewal again: the server may have renewed already (and only the
        // answer got lost, or was replaced, e.g. by a "reauth" an
        // interceptor made up). A request signed with the old key alone
        // would then count as a stolen key and remove the device; the
        // renewal again gets the new certificate, or the same answer as
        // before if the server didn't renew.
        //
        // A renewal starts once the server answered something: until then
        // we don't know how far its clock is from ours, and a poll tells.
        let renew = now >= self.renew_at && !self.reauth && self.answered;
        let result = if self.new_key.is_some() || renew {
            if self.new_key.is_none() {
                let algorithm = self.key.public_key().algorithm();
                let key = SigningKey::generate_for(algorithm).expect("a known algorithm");
                if let Err(e) = store.new_key(&key) {
                    log::error!(error:% = e; "can't store the new key, not renewing");
                    self.failed(&Error::Transport(e.to_string()), now);
                    return Ok(true);
                }
                self.new_key = Some(key);
            }
            client.renew(&self.device(), now)
        } else {
            client.poll(&self.device(), now)
        };
        self.answered |= !matches!(result, Err(Error::Transport(_) | Error::Malformed));
        self.set_offset(client.offset());
        match result {
            Ok(Update::Unchanged) => {
                self.retry = None;
                // a server that wants the user to sign in again says so
                // to every poll: this one doesn't, or doesn't anymore.
                // Whoever made up a "reauth" on the way would otherwise
                // keep us from renewing until the next bundle
                if self.reauth {
                    self.set_reauth(false);
                }
                let interval = self.poll_interval();
                self.poll_at = now.saturating_add(interval + jitter(interval));
            }
            Ok(Update::Bundle(bundle)) => {
                if let Err(e) = store.bundle(&bundle) {
                    log::error!(error:% = e; "can't store the network's new configuration");
                    self.failed(&Error::Transport(e.to_string()), now);
                    return Ok(true);
                }
                self.set_reauth(false);
                self.adopt(bundle, store, now);
            }
            Ok(Update::Reauth) => {
                if !self.reauth {
                    self.set_reauth(true);
                    store.reauth();
                    log::warn!(
                        server = self.bundle.bundle().server.as_str();
                        "sign in again to stay in the network, with weft reauth (the current \
                         certificate stays valid until it expires)"
                    );
                }
                let interval = self.poll_interval();
                self.poll_at = now.saturating_add(interval + jitter(interval));
            }
            Ok(Update::Removed(bundle)) => {
                // the node stops with an error that says so
                store.bundle(&bundle)?;
                return Ok(false);
            }
            Err(e) => self.failed(&e, now),
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enroll::{
        client::{
            Enrollment,
            tests::{Direct, Shared, setup, user},
        },
        message::Invite,
    };
    use std::path::PathBuf;

    #[derive(Default)]
    struct Memory {
        new_keys: Vec<crate::controlplane::sign::PublicKey>,
        bundles: Vec<SignedBundle>,
    }

    impl Store for &mut Memory {
        fn new_key(&mut self, key: &SigningKey) -> io::Result<()> {
            self.new_keys.push(key.public_key().clone());
            Ok(())
        }

        fn bundle(&mut self, bundle: &SignedBundle) -> io::Result<()> {
            self.bundles.push(bundle.clone());
            Ok(())
        }
    }

    fn enroll(shared: &Shared, invite: &Invite, now: u64) -> Enrolled {
        let mut client = Client::new(Direct(shared.clone()));
        let Enrollment::Pending(pending) = client
            .enroll(invite, SigningKey::generate(), "laptop", "linux", now)
            .unwrap()
        else {
            panic!()
        };
        let code = {
            let (server, _) = &mut *shared.borrow_mut();
            server.signed_in(&pending.enrollment, user(), now).unwrap()
        };
        let bundle = client.collect(&pending, Some(&code), now).unwrap().unwrap();
        Enrolled {
            dir: PathBuf::new(),
            bundle,
            key: files::encode_key(files::LABEL_PRIVATE_KEY, &pending.key),
            new_key: None,
        }
    }

    /// Step through `[from, to)` in minutes, with the server's clock along.
    fn run_until(
        state: &mut Agent,
        client: &mut Client<Direct>,
        shared: &Shared,
        store: &mut Memory,
        from: u64,
        to: u64,
    ) -> bool {
        for now in (from..to).step_by(60) {
            shared.borrow_mut().1 = now;
            if !state.step(client, &mut &mut *store, now).unwrap() {
                return false;
            }
        }
        true
    }

    #[test]
    fn requested_renewals_come_soon() {
        let (day, hour) = (86400, 3600);
        // as usual: spread over half the lifetime (30 days)
        assert_eq!(
            renew_spread(1000 + 15 * day, 1000, 1000, hour, 30 * day),
            15 * day
        );
        // asked for: within the poll interval
        assert_eq!(renew_spread(1000, 1000, 1000, hour, 30 * day), hour);
        assert_eq!(renew_spread(900, 900, 1000, hour, 30 * day), hour);
        // also if our clock is behind the server's
        assert_eq!(renew_spread(1000, 1000, 999, hour, 30 * day), hour);
        // overdue, with a bundle from before
        assert_eq!(renew_spread(900, 100, 1000, hour, 30 * day), hour);
    }

    #[test]
    fn polls_and_renews() {
        let start = 1_000_000;
        let (shared, invite) = setup(start);
        let enrolled = enroll(&shared, &invite, start);
        let mut state = Agent::new_at(&enrolled, start).unwrap();
        let mut client = Client::new(Direct(shared.clone()));
        let mut store = Memory::default();

        // the certificate lives a day: renewed after half of it
        let day = 86400;
        assert!(run_until(
            &mut state,
            &mut client,
            &shared,
            &mut store,
            start,
            start + day
        ));
        assert_eq!(store.new_keys.len(), 1);
        assert!(!store.bundles.is_empty());
        let renewed = store.bundles.last().unwrap();
        let certificate = &renewed.bundle().network.as_ref().unwrap().certificate;
        assert_eq!(&certificate.tbs().public_key, &store.new_keys[0]);
        assert_eq!(state.key.public_key(), &store.new_keys[0]);
        assert!(state.new_key.is_none());

        // and keeps renewing
        assert!(run_until(
            &mut state,
            &mut client,
            &shared,
            &mut store,
            start + day,
            start + 3 * day
        ));
        assert!(store.new_keys.len() >= 3);
        assert!(!state.expired);

        // until removed
        {
            let (server, now) = &mut *shared.borrow_mut();
            let id = server.devices().unwrap()[0].id;
            server.remove(id, *now).unwrap();
        }
        assert!(!run_until(
            &mut state,
            &mut client,
            &shared,
            &mut store,
            start + 3 * day,
            start + 4 * day
        ));
        assert!(store.bundles.last().unwrap().bundle().network.is_none());
    }

    #[test]
    fn refreshes_when_asked() {
        let start = 1_000_000;
        let (shared, invite) = setup(start);
        let enrolled = enroll(&shared, &invite, start);
        let mut state = Agent::new_at(&enrolled, start).unwrap();
        let mut client = Client::new(Direct(shared.clone()));
        let mut store = Memory::default();
        let store = &mut &mut store;
        let mut refresh = |state: &mut Agent, now: u64| {
            shared.borrow_mut().1 = now;
            state.refresh(&mut client, store, now).unwrap()
        };
        assert_eq!(
            refresh(&mut state, start + 10),
            (Ok(Refreshed::Unchanged), true)
        );
        // not again within a minute, however often asked
        assert_eq!(
            refresh(&mut state, start + 30),
            (Ok(Refreshed::TooSoon), true)
        );
        // something new on the server: there at once
        shared.borrow_mut().0.settings_changed().unwrap();
        assert_eq!(
            refresh(&mut state, start + 71),
            (Ok(Refreshed::Updated), true)
        );
        assert_eq!(state.bundle.bundle().serial, 2);
        // the next regular poll comes an interval later, as after any
        assert!(state.poll_at >= start + 71 + state.poll_interval());
        // backing off after errors: not before the next try
        state.retry = Some(120);
        state.poll_at = start + 200;
        state.last_error = Some("busy".into());
        let (backing_off, going_on) = refresh(&mut state, start + 150);
        assert!(going_on && backing_off.unwrap_err().contains("in 50 s"));
        state.retry = None;
        state.poll_at = start + 10_000;
        // removed meanwhile: learned, and the thread ends
        {
            let (server, now) = &mut *shared.borrow_mut();
            let id = server.devices().unwrap()[0].id;
            server.remove(id, *now).unwrap();
        }
        let (removed, going_on) = refresh(&mut state, start + 300);
        assert!(removed.is_err() && !going_on);
    }

    #[test]
    fn signs_in_again() {
        let start = 1_000_000;
        let (shared, invite) = setup(start);
        let enrolled = enroll(&shared, &invite, start);
        let mut state = Agent::new_at(&enrolled, start).unwrap();
        let mut client = Client::new(Direct(shared.clone()));
        let mut store = Memory::default();
        let store = &mut &mut store;
        // a code before signing in
        let e = state
            .finish_reauth(&mut client, store, "ACDEFH", start)
            .unwrap();
        assert!(matches!(e, Err((_, false))), "{e:?}");

        state.reauth = true;
        let url = state
            .start_reauth(&mut client, store, start)
            .unwrap()
            .unwrap();
        assert!(url.starts_with(crate::enroll::client::tests::URL), "{url}");
        let code = {
            let (server, now) = &mut *shared.borrow_mut();
            let enrollment = state.signing_in.clone().unwrap();
            server.signed_in(&enrollment, user(), *now).unwrap()
        };
        let wrong = if code == "ACDEFH" { "ACDEFJ" } else { "ACDEFH" };
        let e = state
            .finish_reauth(&mut client, store, wrong, start)
            .unwrap();
        assert!(matches!(e, Err((_, true))), "{e:?}");
        assert!(store.bundles.is_empty());
        state
            .finish_reauth(&mut client, store, &code.to_lowercase(), start)
            .unwrap()
            .unwrap();
        assert_eq!(store.bundles.len(), 1);
        assert!(!state.reauth);
        assert!(state.signing_in.is_none());
        assert_eq!(
            state.bundle.bundle().serial,
            store.bundles[0].bundle().serial
        );
    }

    /// A device whose clock is ahead of the server's renews when the
    /// server says it's time, not hours before: the server would refuse,
    /// and the device, with a new key that waits for its certificate,
    /// would ask for nothing else until then, new configuration included.
    #[test]
    fn renews_by_the_servers_clock() {
        let start = 1_000_000;
        let (shared, invite) = setup(start);
        let enrolled = enroll(&shared, &invite, start);
        let renew_after = enrolled
            .bundle
            .bundle()
            .network
            .as_ref()
            .unwrap()
            .renew_after;
        // three hours ahead: more than the renewal's random delay
        let ahead = 3 * 3600;
        let mut state = Agent::new_at(&enrolled, start + ahead).unwrap();
        let mut client = Client::new(Direct(shared.clone()));
        let mut store = Memory::default();
        let mut started = None;
        for server_now in (start..start + 86400).step_by(60) {
            shared.borrow_mut().1 = server_now;
            let now = server_now + ahead;
            assert!(state.step(&mut client, &mut &mut store, now).unwrap());
            if started.is_none() && !store.new_keys.is_empty() {
                started = Some(server_now);
            }
        }
        assert_eq!(client.offset(), -(ahead as i64));
        assert!(started.unwrap() >= renew_after);
        // and it did
        assert_eq!(Some(state.key.public_key()), store.new_keys.last());
        assert!(state.new_key.is_none());
    }

    /// Someone who intercepts TLS answers a poll with a "reauth" the
    /// server never sent. That doesn't keep the device from renewing for
    /// long: the server's next answer says otherwise.
    #[test]
    fn a_made_up_reauth_doesnt_last() {
        struct Intercepted {
            direct: Direct,
            replaced: bool,
        }
        impl Transport for &mut Intercepted {
            fn post(&mut self, url: &str, body: &[u8]) -> Result<Vec<u8>, String> {
                let answer = self.direct.post(url, body)?;
                if url.ends_with("/config") && !self.replaced {
                    self.replaced = true;
                    let url = crate::enroll::client::tests::URL.into();
                    return Ok(crate::enroll::message::Answer::Reauth { url }.encode());
                }
                Ok(answer)
            }
        }
        let start = 1_000_000;
        let (shared, invite) = setup(start);
        let enrolled = enroll(&shared, &invite, start);
        let mut state = Agent::new_at(&enrolled, start).unwrap();
        let mut intercepted = Intercepted {
            direct: Direct(shared.clone()),
            replaced: false,
        };
        let mut client = Client::new(&mut intercepted);
        let mut store = Memory::default();
        let mut reauth_seen = false;
        // (the certificate lives a day: no renewal, and no new bundle, in
        // the first hours)
        for now in (start..start + 4 * 3600).step_by(60) {
            shared.borrow_mut().1 = now;
            assert!(state.step(&mut client, &mut &mut store, now).unwrap());
            reauth_seen |= state.reauth;
        }
        assert!(reauth_seen);
        assert!(store.bundles.is_empty());
        assert!(!state.reauth);
    }

    /// Dec 18 review: someone who intercepts TLS during a renewal passes
    /// the Renew on (the server renews) and replaces the answer with a
    /// "reauth". The device must not fall back to its old key, which the
    /// server would take for a stolen one: it renews again, and gets the
    /// certificate for its new key.
    #[test]
    fn a_lost_renewal_answer_doesnt_remove_the_device() {
        struct Intercepted {
            direct: Direct,
            replaced: bool,
        }
        impl Transport for &mut Intercepted {
            fn post(&mut self, url: &str, body: &[u8]) -> Result<Vec<u8>, String> {
                let answer = self.direct.post(url, body)?;
                if url.ends_with("/renew") && !self.replaced {
                    self.replaced = true;
                    let url = crate::enroll::client::tests::URL.into();
                    return Ok(crate::enroll::message::Answer::Reauth { url }.encode());
                }
                Ok(answer)
            }
        }
        let start = 1_000_000;
        let (shared, invite) = setup(start);
        let enrolled = enroll(&shared, &invite, start);
        let mut state = Agent::new_at(&enrolled, start).unwrap();
        let mut intercepted = Intercepted {
            direct: Direct(shared.clone()),
            replaced: false,
        };
        let mut client = Client::new(&mut intercepted);
        let mut store = Memory::default();
        let mut reauth_seen = false;
        for now in (start..start + 2 * 86400).step_by(60) {
            shared.borrow_mut().1 = now;
            assert!(state.step(&mut client, &mut &mut store, now).unwrap());
            reauth_seen |= state.reauth;
        }
        assert!(reauth_seen);
        assert!(!state.reauth);
        // renewed (twice: the certificate lives a day)
        assert!(store.new_keys.len() >= 2);
        assert_eq!(Some(state.key.public_key()), store.new_keys.last());
        let (server, _) = &mut *shared.borrow_mut();
        assert!(server.devices().unwrap().iter().all(|d| !d.removed));
    }

    /// The same, when the user signs in again before the next request:
    /// the renewal goes first, and signing in uses the new key.
    #[test]
    fn signing_in_again_finishes_a_renewal_first() {
        let start = 1_000_000;
        let (shared, invite) = setup(start);
        let enrolled = enroll(&shared, &invite, start);
        let mut state = Agent::new_at(&enrolled, start).unwrap();
        let mut client = Client::new(Direct(shared.clone()));
        let mut store = Memory::default();
        // the server renewed, but the device didn't get the answer
        let later = start + 86400 / 2 + 3600;
        shared.borrow_mut().1 = later;
        let new_key = SigningKey::generate();
        (&mut store).new_key(&new_key).unwrap();
        state.new_key = Some(new_key);
        assert!(matches!(
            client.renew(&state.device(), later),
            Ok(Update::Bundle(_))
        ));
        state.reauth = true;
        let url = state
            .start_reauth(&mut client, &mut &mut store, later)
            .unwrap()
            .unwrap();
        assert!(url.starts_with(crate::enroll::client::tests::URL), "{url}");
        assert!(state.new_key.is_none());
        assert_eq!(state.key.public_key(), &store.new_keys[0]);
        let (server, _) = &mut *shared.borrow_mut();
        assert!(server.devices().unwrap().iter().all(|d| !d.removed));
    }

    #[test]
    fn backs_off_and_reports_expiry() {
        let start = 1_000_000;
        let (shared, invite) = setup(start);
        let enrolled = enroll(&shared, &invite, start);
        let mut state = Agent::new_at(&enrolled, start).unwrap();
        // (after the first poll: a renewal waits for an answer, which
        // tells how the server's clock goes)
        struct Down(u32, Direct);
        impl Transport for &mut Down {
            fn post(&mut self, url: &str, body: &[u8]) -> Result<Vec<u8>, String> {
                self.0 += 1;
                if self.0 == 1 {
                    return self.1.post(url, body);
                }
                Err("down".into())
            }
        }
        let mut down = Down(0, Direct(shared.clone()));
        let mut client = Client::new(&mut down);
        let mut store = Memory::default();
        for now in (start..start + 4 * 86400).step_by(60) {
            assert!(state.step(&mut client, &mut &mut store, now).unwrap());
        }
        // 1, 2, 4, ... minutes, then hourly (the poll interval), each
        // up to 10 % later: 95 to 97 tries, mostly
        assert!((90..110).contains(&down.0), "{}", down.0);
        assert!(state.expired);
        // the renewal's key stays, for the next try
        assert_eq!(store.new_keys.len(), 1);
    }
}
