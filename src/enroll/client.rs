//! The device side of the enrollment protocol (see docs/enrollment.md):
//! enrolling, polling for bundles, renewing and signing in again. Requests
//! go through a `Transport` (HTTPS, or in tests the server itself), and
//! everything that comes back is checked before it's returned. Storing
//! anything is up to the caller (see `state`), in the order the protocol
//! needs: a new key before the Renew that announces it.

use crate::{
    controlplane::sign::{PublicKey, SigningKey},
    enroll::message::{
        Answer, Body, BundleError, ErrorCode, Expect, Invite, MessageError, Networks, Request,
        SignedBundle, Signers, networks, request_url, same_origin,
    },
};

/// Sends a request and returns the answer's body.
pub trait Transport {
    /// `POST` `body` to `url`; the body of an answer with status 200, or a
    /// description of what went wrong.
    fn post(&mut self, url: &str, body: &[u8]) -> Result<Vec<u8>, String>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The server couldn't be reached, or didn't answer with the protocol.
    Transport(String),
    /// The answer was malformed, or didn't fit the request.
    Malformed,
    /// The server answered with an error.
    Server {
        error: ErrorCode,
        message: Option<String>,
        retry_after: Option<u64>,
    },
    /// The bundle didn't pass the device's checks.
    Bundle(BundleError),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Transport(e) => write!(f, "{e}"),
            Error::Malformed => f.write_str("the server's answer is malformed"),
            Error::Server {
                error,
                message: Some(message),
                ..
            } => write!(f, "{message} ({})", error.name()),
            Error::Server { error, .. } => f.write_str(match error {
                ErrorCode::Malformed => "the server rejected the request as malformed",
                ErrorCode::Time => "this device's clock is too far off the server's",
                ErrorCode::Replayed => "the server saw this request before",
                ErrorCode::Unknown => "the server doesn't know this device",
                ErrorCode::Code => "the code is unknown, used up or expired",
                ErrorCode::Expired => "the enrollment expired; start again",
                ErrorCode::Denied => "the server doesn't allow it",
                ErrorCode::Busy => "the server is busy; try again later",
                ErrorCode::Challenge => "the server asked for a fresh request again",
                ErrorCode::Internal => "the server failed",
            }),
            Error::Bundle(BundleError::PublicNetwork) => f.write_str(
                "the certificate's networks aren't all private (unique local IPv6, private or \
                 shared IPv4), so other traffic would go into the tunnel; enrolling needs your \
                 permission for that (weft enroll --allow-public-networks)",
            ),
            Error::Bundle(BundleError::OtherNetworks) => f.write_str(
                "the server sent a certificate with other networks than this device's; to \
                 accept them, remove the enrollment and enroll again",
            ),
            Error::Bundle(e) => write!(f, "the server sent an invalid bundle: {e:?}"),
        }
    }
}

impl From<MessageError> for Error {
    fn from(_: MessageError) -> Error {
        Error::Malformed
    }
}

impl From<BundleError> for Error {
    fn from(e: BundleError) -> Error {
        Error::Bundle(e)
    }
}

/// An enrollment that waits for the user to sign in (or for approval).
pub struct Pending {
    pub invite: Invite,
    pub key: SigningKey,
    pub enrollment: Vec<u8>,
    /// Where to sign in; None: waiting for approval.
    pub url: Option<String>,
}

// few of them, and short-lived
#[allow(clippy::large_enum_variant)]
pub enum Enrollment {
    Done {
        key: SigningKey,
        bundle: SignedBundle,
    },
    Pending(Pending),
}

/// What a request to an enrolled device's server brought.
#[derive(Debug)]
pub enum Update {
    Unchanged,
    /// A new, checked bundle.
    Bundle(SignedBundle),
    /// The user has to sign in again.
    Reauth,
    /// The device was removed: a checked bundle that says so.
    Removed(SignedBundle),
}

/// An enrolled device, as far as the protocol is concerned.
pub struct Device<'a> {
    pub key: &'a SigningKey,
    /// The new key during a renewal.
    pub new_key: Option<&'a SigningKey>,
    pub bundle: &'a SignedBundle,
}

impl Device<'_> {
    fn server(&self) -> &str {
        &self.bundle.bundle().server
    }

    /// Check a bundle from the server against the current one.
    fn check(&self, bundle: &[u8], now: u64) -> Result<SignedBundle, Error> {
        let bundle = SignedBundle::decode(bundle)?;
        let current = self.bundle.bundle();
        let cas = current.network.as_ref().map_or(&[][..], |n| &n.cas);
        let mut keys: Vec<&PublicKey> = vec![self.key.public_key()];
        keys.extend(self.new_key.map(SigningKey::public_key));
        let pinned = current
            .network
            .as_ref()
            .map(|n| networks(n.certificate.tbs()));
        bundle.check(&Expect {
            cas: Signers::These(cas),
            server: &current.server,
            device: Some(&current.device),
            serial: Some(current.serial),
            keys: &keys,
            now,
            networks: pinned.as_deref().map_or(Networks::Any, Networks::Same),
        })?;
        Ok(bundle)
    }
}

pub struct Client<T> {
    transport: T,
    /// Seconds the server's clock is ahead of ours, learned from its `time`
    /// errors: a device with a wrong clock can still talk to it.
    offset: i64,
    /// The latest challenge from the server's answers, for the next
    /// request (see `Request::challenge`).
    challenge: Option<Vec<u8>>,
    /// At enrollment, accept a certificate with networks that aren't
    /// private (see `Networks`); the user has to allow that.
    pub public_networks: bool,
}

impl<T: Transport> Client<T> {
    pub fn new(transport: T) -> Client<T> {
        Client {
            transport,
            offset: 0,
            challenge: None,
            public_networks: false,
        }
    }

    /// Seconds the server's clock is ahead of ours, as far as its answers
    /// said so (see `offset`).
    pub fn offset(&self) -> i64 {
        self.offset
    }

    /// What the first certificate's networks may be.
    fn networks(&self) -> Networks<'static> {
        if self.public_networks {
            Networks::Any
        } else {
            Networks::Private
        }
    }

    /// Send a request, and decode the answer. A `time` error is retried
    /// once, with the server's time, and a `challenge` error once, with
    /// the challenge that came with it.
    fn send(
        &mut self,
        server: &str,
        key: &SigningKey,
        new_key: Option<&SigningKey>,
        body: Body,
        now: u64,
    ) -> Result<Answer, Error> {
        let url = request_url(server, body.type_name());
        let (mut time_fixed, mut challenged) = (false, false);
        loop {
            let time = now.saturating_add_signed(self.offset);
            let mut request = Request::new(server, time, key.public_key(), body.clone());
            request.challenge = self.challenge.clone();
            let bytes = self
                .transport
                .post(&url, &request.sign(key, new_key))
                .map_err(Error::Transport)?;
            let (answer, challenge) = Answer::decode_with(&bytes)?;
            if challenge.is_some() {
                self.challenge = challenge;
            }
            match answer {
                Answer::Error {
                    error: ErrorCode::Challenge,
                    ..
                } if !challenged && self.challenge.is_some() => challenged = true,
                Answer::Error {
                    error: ErrorCode::Time,
                    time: Some(server_time),
                    ..
                } if !time_fixed => {
                    time_fixed = true;
                    self.offset = i64::try_from(server_time)
                        .unwrap_or(i64::MAX)
                        .saturating_sub(i64::try_from(now).unwrap_or(i64::MAX));
                    log::warn!(offset = self.offset; "the clock differs from the enrollment server's");
                }
                Answer::Error {
                    error,
                    message,
                    retry_after,
                    ..
                } => {
                    return Err(Error::Server {
                        error,
                        message,
                        retry_after,
                    });
                }
                answer => return Ok(answer),
            }
        }
    }

    /// Start an enrollment from an invite, with a new key.
    pub fn enroll(
        &mut self,
        invite: &Invite,
        key: SigningKey,
        name: &str,
        platform: &str,
        now: u64,
    ) -> Result<Enrollment, Error> {
        let body = Body::Enroll {
            name: name.to_owned(),
            platform: platform.to_owned(),
            code: invite.code.clone(),
            machine: invite.machine,
        };
        let answer = self.send(&invite.server, &key, None, body, now)?;
        self.enrollment(invite.clone(), key, answer, now)
    }

    /// Continue an enrollment: with the hand-back code the user typed in,
    /// or without one when waiting for approval. The first bundle (for
    /// `pending.key`), or None while it still waits for approval.
    pub fn collect(
        &mut self,
        pending: &Pending,
        code: Option<&str>,
        now: u64,
    ) -> Result<Option<SignedBundle>, Error> {
        let body = Body::Collect {
            enrollment: pending.enrollment.clone(),
            code: code.map(str::to_owned),
        };
        match self.send(&pending.invite.server, &pending.key, None, body, now)? {
            Answer::Ok { bundle } => {
                first_bundle(&pending.invite, &pending.key, &bundle, self.networks(), now).map(Some)
            }
            Answer::Pending { url: None, .. } => Ok(None),
            _ => Err(Error::Malformed),
        }
    }

    fn enrollment(
        &mut self,
        invite: Invite,
        key: SigningKey,
        answer: Answer,
        now: u64,
    ) -> Result<Enrollment, Error> {
        match answer {
            Answer::Ok { bundle } => {
                let bundle = first_bundle(&invite, &key, &bundle, self.networks(), now)?;
                Ok(Enrollment::Done { key, bundle })
            }
            Answer::Pending { enrollment, url } => {
                if url
                    .as_ref()
                    .is_some_and(|u| !same_origin(&invite.server, u))
                {
                    return Err(Error::Malformed);
                }
                Ok(Enrollment::Pending(Pending {
                    invite,
                    key,
                    enrollment,
                    url,
                }))
            }
            _ => Err(Error::Malformed),
        }
    }

    /// Ask for a newer bundle.
    pub fn poll(&mut self, device: &Device, now: u64) -> Result<Update, Error> {
        let body = Body::Config {
            serial: device.bundle.bundle().serial,
        };
        let answer = self.send(device.server(), device.key, None, body, now)?;
        self.update(device, answer, now)
    }

    /// Renew the certificate for `device.new_key`, which the caller must
    /// have stored before.
    pub fn renew(&mut self, device: &Device, now: u64) -> Result<Update, Error> {
        let new_key = device.new_key.expect("a renewal needs a new key");
        let body = Body::Renew {
            new_key: new_key.public_key().clone(),
        };
        let answer = self.send(device.server(), device.key, Some(new_key), body, now)?;
        let update = self.update(device, answer, now)?;
        // the certificate must be the new key's
        if let Update::Bundle(bundle) = &update {
            let network = bundle.bundle().network.as_ref().ok_or(Error::Malformed)?;
            if network.certificate.tbs().public_key != *new_key.public_key() {
                return Err(Error::Bundle(BundleError::WrongKey));
            }
        }
        Ok(update)
    }

    /// Start signing in again: where the user signs in, and the enrollment
    /// to finish with `reauth_collect`.
    pub fn reauth(&mut self, device: &Device, now: u64) -> Result<(Vec<u8>, String), Error> {
        match self.send(device.server(), device.key, None, Body::Reauth, now)? {
            Answer::Pending {
                enrollment,
                url: Some(url),
            } if same_origin(device.server(), &url) => Ok((enrollment, url)),
            _ => Err(Error::Malformed),
        }
    }

    /// Finish signing in again with the hand-back code.
    pub fn reauth_collect(
        &mut self,
        device: &Device,
        enrollment: &[u8],
        code: &str,
        now: u64,
    ) -> Result<Update, Error> {
        let body = Body::Collect {
            enrollment: enrollment.to_vec(),
            code: Some(code.to_owned()),
        };
        let answer = self.send(device.server(), device.key, None, body, now)?;
        self.update(device, answer, now)
    }

    fn update(&mut self, device: &Device, answer: Answer, now: u64) -> Result<Update, Error> {
        match answer {
            Answer::Ok { bundle } => {
                let bundle = device.check(&bundle, now)?;
                if bundle.bundle().network.is_none() {
                    return Err(Error::Malformed);
                }
                Ok(Update::Bundle(bundle))
            }
            Answer::Unchanged => Ok(Update::Unchanged),
            Answer::Reauth { url } if same_origin(device.server(), &url) => Ok(Update::Reauth),
            Answer::Removed { bundle } => {
                let bundle = device.check(&bundle, now)?;
                if bundle.bundle().network.is_some() {
                    return Err(Error::Malformed);
                }
                Ok(Update::Removed(bundle))
            }
            _ => Err(Error::Malformed),
        }
    }
}

/// Check a device's first bundle, against the invite.
fn first_bundle(
    invite: &Invite,
    key: &SigningKey,
    bundle: &[u8],
    networks: Networks,
    now: u64,
) -> Result<SignedBundle, Error> {
    let bundle = SignedBundle::decode(bundle)?;
    if bundle.bundle().network.is_none() {
        return Err(Error::Malformed);
    }
    bundle.check(&Expect {
        cas: invite.ca.map_or(Signers::Own, Signers::Fingerprint),
        server: &invite.server,
        device: None,
        serial: None,
        keys: &[key.public_key()],
        now,
        networks,
    })?;
    Ok(bundle)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        controlplane::cert::TrustAnchor,
        weft_enroll::{
            server::{AddressRange, Check, Context, Directory, Settings, User},
            storage::MemoryStorage,
        },
    };
    use std::{cell::RefCell, rc::Rc};

    pub(crate) const URL: &str = "https://weft.example.com";

    pub(crate) struct Allow;

    impl<T> Directory<T> for Allow {
        fn check(&mut self, _: &T, _: &str) -> crate::weft_enroll::storage::Result<Check> {
            Ok(Check::Allowed { groups: vec![] })
        }
    }

    /// The server, in memory: the SQLite store is only in the server's
    /// builds (the feature `server`).
    pub(crate) type Server = crate::weft_enroll::server::Server<Allow, MemoryStorage>;

    pub(crate) type Shared = Rc<RefCell<(Server, u64)>>;

    /// The server itself, with its own clock.
    pub(crate) struct Direct(pub(crate) Shared);

    impl Transport for Direct {
        fn post(&mut self, url: &str, body: &[u8]) -> Result<Vec<u8>, String> {
            assert!(url.starts_with(&format!("{URL}/v1/")));
            let (server, now) = &mut *self.0.borrow_mut();
            Ok(server.handle(
                body,
                &Context {
                    now: *now,
                    ip: None,
                },
            ))
        }
    }

    pub(crate) fn setup(server_clock: u64) -> (Shared, Invite) {
        let ca = SigningKey::generate();
        let anchor = TrustAnchor {
            public_key: ca.public_key().clone(),
            name: None,
            not_after: None,
        };
        let invite = Invite {
            server: URL.into(),
            ca: Some(anchor.public_key.fingerprint()),
            code: None,
            machine: false,
        };
        let settings = Settings {
            url: URL.into(),
            cas: vec![anchor],
            networks: vec![AddressRange::new("fd00::/64".parse().unwrap())],
            reserved: vec![],
            certificate_lifetime: 86400,
            bundle_lifetime: 3 * 86400,
            poll_interval: 3600,
            machine_poll_interval: 60,
            max_devices_per_user: 16,
            lighthouses: vec![],
            relays: vec![],
            hosts: vec![],
            dns_forward: Vec::new(),
            hostname_zone: None,
            routes: Vec::new(),
            segments: Vec::new(),
            blocked: vec![],
        };
        let server = Server::new(settings, ca, Allow, MemoryStorage::new()).unwrap();
        (Rc::new(RefCell::new((server, server_clock))), invite)
    }

    pub(crate) fn user() -> User {
        User {
            id: "alice".into(),
            display: "alice".into(),
            groups: vec![],
        }
    }

    #[test]
    fn enroll_poll_and_renew() {
        let (shared, invite) = setup(1000);
        let mut client = Client::new(Direct(shared.clone()));
        let Enrollment::Pending(pending) = client
            .enroll(&invite, SigningKey::generate(), "laptop", "linux", 1000)
            .unwrap()
        else {
            panic!()
        };
        let code = {
            let (server, now) = &mut *shared.borrow_mut();
            server.signed_in(&pending.enrollment, user(), *now).unwrap()
        };
        let bundle = client
            .collect(&pending, Some(&code), 1000)
            .unwrap()
            .unwrap();
        let key = pending.key;
        let device = Device {
            key: &key,
            new_key: None,
            bundle: &bundle,
        };
        assert!(matches!(
            client.poll(&device, 1000).unwrap(),
            Update::Unchanged
        ));

        let new_key = SigningKey::generate();
        let renewing = Device {
            new_key: Some(&new_key),
            ..device
        };
        // not before renew_after
        assert!(matches!(
            client.renew(&renewing, 1000),
            Err(Error::Server {
                error: ErrorCode::Busy,
                retry_after: Some(_),
                ..
            })
        ));
        let at = bundle.bundle().network.as_ref().unwrap().renew_after;
        shared.borrow_mut().1 = at;
        let Update::Bundle(renewed) = client.renew(&renewing, at).unwrap() else {
            panic!()
        };
        let certificate = &renewed.bundle().network.as_ref().unwrap().certificate;
        assert_eq!(certificate.tbs().public_key, *new_key.public_key());
        let device = Device {
            key: &new_key,
            new_key: None,
            bundle: &renewed,
        };
        assert!(matches!(
            client.poll(&device, at).unwrap(),
            Update::Unchanged
        ));
    }

    #[test]
    fn a_wrong_clock_is_corrected() {
        let (shared, invite) = setup(1_000_000);
        let mut client = Client::new(Direct(shared));
        // ten hours behind
        assert!(matches!(
            client.enroll(&invite, SigningKey::generate(), "laptop", "linux", 964_000),
            Ok(Enrollment::Pending(_))
        ));
    }

    #[test]
    fn the_invites_ca_is_checked() {
        let (shared, mut invite) = setup(1000);
        let code = {
            let (server, _) = &mut *shared.borrow_mut();
            server
                .create_code(
                    crate::weft_enroll::server::Grant {
                        name: "printer".into(),
                        groups: vec![],
                        user: None,
                        addresses: None,
                        machine: false,
                        expires: 2000,
                    },
                    1000,
                )
                .unwrap()
                .unwrap()
        };
        invite.ca = Some([1; 32]);
        invite.code = Some(code);
        let mut client = Client::new(Direct(shared));
        assert!(matches!(
            client.enroll(&invite, SigningKey::generate(), "printer", "linux", 1000),
            Err(Error::Bundle(BundleError::UnknownIssuer))
        ));
    }

    /// An interceptor in front of the server.
    struct Tamper<F>(Shared, F);

    impl<F: FnMut(Vec<u8>) -> Vec<u8>> Transport for Tamper<F> {
        fn post(&mut self, url: &str, body: &[u8]) -> Result<Vec<u8>, String> {
            let answer = Direct(self.0.clone()).post(url, body)?;
            Ok((self.1)(answer))
        }
    }

    #[test]
    fn foreign_urls_are_rejected() {
        let (shared, invite) = setup(1000);
        let mut client = Client::new(Tamper(shared, |answer: Vec<u8>| {
            match Answer::decode(&answer).unwrap() {
                Answer::Pending { enrollment, .. } => Answer::Pending {
                    enrollment,
                    url: Some("https://evil.example/sign-in".into()),
                }
                .encode(),
                _ => answer,
            }
        }));
        assert!(matches!(
            client.enroll(&invite, SigningKey::generate(), "laptop", "linux", 1000),
            Err(Error::Malformed)
        ));
    }
}
