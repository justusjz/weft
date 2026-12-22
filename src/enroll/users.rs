//! The reference server's users, signed in with OIDC: its `Directory`,
//! in the database (see `store`). Each user has the groups the provider
//! last said, and a refresh token, with which the checker thread asks the
//! provider about the user every `check_interval` (see `oidc`). A refused
//! refresh, or a user the policy no longer admits, has to sign in again; a
//! provider that can't be reached changes nothing.
//!
//! A replica claims each check in the user's row before it asks: providers
//! that rotate refresh tokens refuse the second of two refreshes with the
//! same token, which would wrongly make the user sign in again.

use crossbeam_channel::{Receiver, Sender};
use zeroize::Zeroizing;

use crate::enroll::store::Transaction as _;
use crate::enroll::{
    oidc::{Provider, RefreshError},
    server::{Check, Directory, User},
    store::{Result, Tx, UserRecord},
};

/// Users without devices are forgotten after this long (seconds): those
/// who signed in, but never entered the code.
const FORGET_AFTER: u64 = 86400;
/// How long a replica's claim of a check lasts: longer than the checker
/// takes to ask the provider (its timeouts), so that only a replica that
/// went away loses its claims to others.
const CLAIM_LIFETIME: u64 = 10 * 60;

pub struct Users {
    /// Seconds between checks of a user.
    interval: u64,
}

/// A check for the checker thread: the user, their refresh token, and the
/// check's claim.
pub type CheckJob = (String, Zeroizing<String>, u64);

/// What a check found.
#[derive(Clone, Debug)]
pub enum Outcome {
    Allowed {
        groups: Vec<String>,
        /// A new refresh token, if the provider rotates them.
        refresh: Option<Zeroizing<String>>,
    },
    /// The user has to sign in again, for this reason.
    Refused(String),
    /// The provider couldn't be asked; or it refreshed, rotating the
    /// refresh token (kept: the old one may be spent), and then couldn't
    /// say who the user is.
    Unavailable {
        reason: String,
        refresh: Option<Zeroizing<String>>,
    },
}

impl<'a> Directory<Tx<'a>> for Users {
    fn check(&mut self, tx: &Tx<'a>, user: &str) -> Result<Check> {
        Ok(match tx.user(user)? {
            Some(record) if !record.reauth => Check::Allowed {
                groups: record.groups,
            },
            _ => Check::Reauth,
        })
    }
}

impl Users {
    pub fn new(interval: u64) -> Users {
        Users {
            interval: interval.max(60),
        }
    }

    /// The provider's issuer the users' IDs (its subjects) are from:
    /// another issuer's subjects could be the same, for other people. The
    /// first one configured is kept; another one is an error.
    /// New settings: seconds between checks of a user.
    pub fn set_interval(&mut self, interval: u64) {
        self.interval = interval;
    }

    pub fn check_issuer(tx: &Tx, issuer: Option<&str>) -> Result<std::result::Result<(), String>> {
        let Some(issuer) = issuer else {
            return Ok(Ok(()));
        };
        match tx.meta("oidc_issuer")? {
            Some(stored) if stored != issuer.as_bytes() => {
                let stored = String::from_utf8_lossy(&stored);
                Ok(Err(format!(
                    "the users signed in with issuer {stored:?}, not {issuer:?}: another \
                     provider's users could have the same IDs"
                )))
            }
            Some(_) => Ok(Ok(())),
            None => {
                tx.set_meta("oidc_issuer", issuer.as_bytes())?;
                Ok(Ok(()))
            }
        }
    }

    /// `user` signed in (at enrollment, or again).
    pub fn signed_in(
        &self,
        tx: &Tx,
        user: &User,
        refresh: Option<Zeroizing<String>>,
        now: u64,
    ) -> Result<()> {
        let mut record = tx.user(&user.id)?.unwrap_or(UserRecord {
            groups: Vec::new(),
            refresh: None,
            checked: now,
            reauth: false,
            claim: None,
        });
        record.groups = user.groups.clone();
        // keep the old one if the provider gave none this time
        if refresh.is_some() {
            record.refresh = refresh;
        }
        record.checked = now;
        record.reauth = false;
        // a check in progress has the old token: its outcome is stale
        record.claim = None;
        tx.put_user(&user.id, &record)
    }

    /// The users with devices due for a check, with their refresh tokens:
    /// claimed for this check. Forgets users without devices.
    pub fn due(&self, tx: &Tx, now: u64) -> Result<Vec<CheckJob>> {
        tx.forget_users(now.saturating_sub(FORGET_AFTER))?;
        let mut jobs = Vec::new();
        for id in tx.due_users(now, now.saturating_sub(self.interval))? {
            let Some(mut record) = tx.user(&id)? else {
                continue;
            };
            let Some(refresh) = record.refresh.clone() else {
                continue;
            };
            let mut claim = [0u8; 8];
            aws_lc_rs::rand::fill(&mut claim).expect("system randomness unavailable");
            let claim = u64::from_be_bytes(claim);
            record.claim = Some((claim, now + CLAIM_LIFETIME));
            tx.put_user(&id, &record)?;
            jobs.push((id, refresh, claim));
        }
        Ok(jobs)
    }

    /// The checker's answer about `id` (check `claim`): what to log, if
    /// anything.
    pub fn checked(
        &self,
        tx: &Tx,
        id: &str,
        claim: u64,
        outcome: Outcome,
        now: u64,
    ) -> Result<Option<String>> {
        let Some(mut record) = tx.user(id)? else {
            return Ok(None);
        };
        if record.claim.map(|(c, _)| c) != Some(claim) {
            return Ok(None);
        }
        record.claim = None;
        let text = match outcome {
            Outcome::Allowed { groups, refresh } => {
                record.groups = groups;
                if refresh.is_some() {
                    record.refresh = refresh;
                }
                record.checked = now;
                None
            }
            Outcome::Refused(reason) => {
                record.reauth = true;
                record.refresh = None;
                Some(format!("{id} has to sign in again: {reason}"))
            }
            Outcome::Unavailable { reason, refresh } => {
                if refresh.is_some() {
                    record.refresh = refresh;
                }
                // try again after the next interval
                record.checked = now;
                log::warn!(user = id, error = reason.as_str(); "can't check a user with the OIDC provider");
                None
            }
        };
        tx.put_user(id, &record)?;
        Ok(text)
    }
}

/// The checker thread: asks the provider about each user it's sent, one
/// after another, and sends back what it found.
pub fn checker(
    provider: &Provider,
    jobs: &Receiver<CheckJob>,
    results: &Sender<(String, u64, Outcome)>,
) {
    for (id, refresh, number) in jobs {
        let outcome = match provider.refresh(&refresh) {
            Ok(tokens) => match provider.userinfo(&tokens.access) {
                Ok(info) if info.sub != id => {
                    Outcome::Refused("the provider sent another user".into())
                }
                Ok(info) => match provider.admit(&info) {
                    Ok(user) => Outcome::Allowed {
                        groups: user.groups,
                        refresh: tokens.refresh,
                    },
                    Err(reason) => Outcome::Refused(reason),
                },
                Err(reason) => Outcome::Unavailable {
                    reason,
                    refresh: tokens.refresh,
                },
            },
            Err(RefreshError::Refused(reason)) => Outcome::Refused(reason),
            Err(RefreshError::Unavailable(reason)) => Outcome::Unavailable {
                reason,
                refresh: None,
            },
        };
        if results.send((id, number, outcome)).is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enroll::store::Store;

    fn user(id: &str) -> User {
        User {
            id: id.into(),
            display: id.into(),
            groups: vec!["staff".into()],
        }
    }

    /// A device for `owner`, so that the user is checked.
    fn device_of(tx: &Tx, owner: &str) {
        use crate::{
            controlplane::{
                cert::{Certificate, Tbs},
                sign::SigningKey,
            },
            enroll::store::Device,
        };
        let key = SigningKey::generate();
        let certificate = Certificate::issue(
            Tbs {
                name: owner.into(),
                addresses: vec!["fd00::2/64".parse().unwrap()],
                groups: vec![],
                segments: vec![],
                hostnames: vec![],
                issued_at: 0,
                not_after: 1,
                public_key: key.public_key().clone(),
            },
            &key,
        );
        let mut id = [0u8; 16];
        id[..owner.len()].copy_from_slice(owner.as_bytes());
        tx.put_device(
            &id,
            &Device {
                name: owner.into(),
                platform: "linux".into(),
                user: Some(owner.into()),
                addresses: vec![],
                groups: vec![],
                key: key.public_key().clone(),
                certificate,
                keys: vec![],
                renewal: None,
                renewed_at: None,
                bundle: None,
                generation: 0,
                dirty: false,
                notices: vec![],
                next_notice: 0,
                removed: false,
                reauth: false,
                managed: false,
                replica: None,
                endpoint: None,
                relay: false,
                renew_requested: false,
                hostnames: Vec::new(),
                segments: Vec::new(),
                machine: false,
                rules: Vec::new(),
                confirmed: 0,
            },
        )
        .unwrap();
    }

    #[test]
    fn checks_users_with_devices() {
        let mut store = Store::memory();
        let tx = store.begin().unwrap();
        let mut users = Users::new(3600);
        let token = |t: &str| Some(Zeroizing::new(t.to_owned()));
        let check = |users: &mut Users, id| users.check(&tx, id).unwrap();
        users
            .signed_in(&tx, &user("alice"), token("r1"), 1000)
            .unwrap();
        users
            .signed_in(&tx, &user("bob"), token("r2"), 1000)
            .unwrap();
        device_of(&tx, "alice");
        assert!(
            matches!(check(&mut users, "alice"), Check::Allowed { groups } if groups == ["staff"])
        );
        assert!(matches!(check(&mut users, "carol"), Check::Reauth));
        assert!(users.due(&tx, 2000).unwrap().is_empty());
        let due = users.due(&tx, 5000).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!((due[0].0.as_str(), due[0].1.as_str()), ("alice", "r1"));
        let claim = due[0].2;
        // not twice while it's claimed (by this replica or another)
        assert!(users.due(&tx, 5000).unwrap().is_empty());
        let allowed = Outcome::Allowed {
            groups: vec![],
            refresh: token("r3"),
        };
        assert_eq!(
            users.checked(&tx, "alice", claim, allowed, 5000).unwrap(),
            None
        );
        assert!(
            matches!(check(&mut users, "alice"), Check::Allowed { groups } if groups.is_empty())
        );
        assert_eq!(tx.user("alice").unwrap().unwrap().refresh, token("r3"));

        let claim = users.due(&tx, 9000).unwrap()[0].2;
        let refused = Outcome::Refused("revoked".into());
        assert!(
            users
                .checked(&tx, "alice", claim, refused, 9000)
                .unwrap()
                .unwrap()
                .contains("revoked")
        );
        assert!(matches!(check(&mut users, "alice"), Check::Reauth));
        // no checks until signed in again
        assert!(users.due(&tx, 20000).unwrap().is_empty());
        users
            .signed_in(&tx, &user("alice"), token("r3b"), 20000)
            .unwrap();
        assert!(matches!(check(&mut users, "alice"), Check::Allowed { .. }));
        // a check that started before alice signed in again is stale: its
        // refusal (of the old token) doesn't count
        let claim = users.due(&tx, 30000).unwrap()[0].2;
        users
            .signed_in(&tx, &user("alice"), token("r4"), 30001)
            .unwrap();
        let refused = Outcome::Refused("revoked".into());
        assert_eq!(
            users.checked(&tx, "alice", claim, refused, 30002).unwrap(),
            None
        );
        assert!(matches!(check(&mut users, "alice"), Check::Allowed { .. }));
        assert_eq!(tx.user("alice").unwrap().unwrap().refresh, token("r4"));
        // a rotated token is kept when the provider fails afterwards
        let claim = users.due(&tx, 40000).unwrap()[0].2;
        let unavailable = Outcome::Unavailable {
            reason: "userinfo failed".into(),
            refresh: token("r5"),
        };
        assert_eq!(
            users
                .checked(&tx, "alice", claim, unavailable, 40000)
                .unwrap(),
            None
        );
        assert_eq!(tx.user("alice").unwrap().unwrap().refresh, token("r5"));
        // a claim of a replica that went away runs out
        let _ = users.due(&tx, 50000).unwrap()[0].2;
        assert!(users.due(&tx, 50000 + CLAIM_LIFETIME).unwrap().is_empty());
        assert_eq!(users.due(&tx, 50001 + CLAIM_LIFETIME).unwrap().len(), 1);
        // users of one issuer aren't another's
        assert_eq!(
            Users::check_issuer(&tx, Some("https://idp.example")).unwrap(),
            Ok(())
        );
        assert_eq!(
            Users::check_issuer(&tx, Some("https://idp.example")).unwrap(),
            Ok(())
        );
        assert!(
            Users::check_issuer(&tx, Some("https://other.example"))
                .unwrap()
                .is_err()
        );
        // bob never got a device: forgotten after a day
        users.due(&tx, 1000 + FORGET_AFTER).unwrap();
        assert!(tx.user("bob").unwrap().is_none());
        assert!(tx.user("alice").unwrap().is_some());
    }
}
