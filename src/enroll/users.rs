//! The reference server's users, signed in with OIDC: its `Directory`,
//! owned by the server's thread like the rest of its state. Each user has
//! the groups the provider last said, and a refresh token, with which the
//! checker thread asks the provider about the user every `check_interval`
//! (see `oidc`). A refused refresh, or a user the policy no longer
//! admits, has to sign in again; a provider that can't be reached changes
//! nothing.

use std::collections::{BTreeMap, BTreeSet};

use crossbeam_channel::{Receiver, Sender};
use zeroize::Zeroizing;

use crate::{
    enroll::{
        oidc::{Provider, RefreshError},
        server::{Check, Directory, User},
    },
    util::cbor::Value,
};

/// Users without devices are forgotten after this long (seconds): those
/// who signed in, but never entered the code.
const FORGET_AFTER: u64 = 86400;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Record {
    groups: Vec<String>,
    refresh: Option<Zeroizing<String>>,
    /// When the provider last answered about the user (Unix seconds).
    checked: u64,
    /// The user has to sign in again.
    reauth: bool,
    /// The number of the check in progress, if any (not saved): only its
    /// outcome counts, not one of a check from before the user signed in
    /// again (whose refresh token is stale).
    checking: Option<u64>,
}

#[derive(Default)]
pub struct Users {
    records: BTreeMap<String, Record>,
    /// Seconds between checks of a user.
    interval: u64,
    /// The next check's number.
    next_check: u64,
    /// The provider's issuer the users' IDs (its subjects) are from:
    /// another issuer's subjects could be the same, for other people.
    issuer: Option<String>,
}

/// A check for the checker thread: the user, their refresh token, and the
/// check's number.
pub type CheckJob = (String, Zeroizing<String>, u64);

/// What a check found.
#[derive(Debug)]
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

impl Directory for Users {
    fn check(&mut self, user: &str) -> Check {
        match self.records.get(user) {
            Some(record) if !record.reauth => Check::Allowed {
                groups: record.groups.clone(),
            },
            _ => Check::Reauth,
        }
    }
}

impl Users {
    /// The users of `issuer`'s provider (none: no provider configured).
    pub fn new(interval: u64, issuer: Option<String>) -> Users {
        Users {
            records: BTreeMap::new(),
            interval: interval.max(60),
            next_check: 0,
            issuer,
        }
    }

    /// `user` signed in (at enrollment, or again).
    pub fn signed_in(&mut self, user: &User, refresh: Option<Zeroizing<String>>, now: u64) {
        let record = self.records.entry(user.id.clone()).or_insert(Record {
            groups: Vec::new(),
            refresh: None,
            checked: now,
            reauth: false,
            checking: None,
        });
        record.groups = user.groups.clone();
        // keep the old one if the provider gave none this time
        if refresh.is_some() {
            record.refresh = refresh;
        }
        record.checked = now;
        record.reauth = false;
        // a check in progress has the old token: its outcome is stale
        record.checking = None;
    }

    /// The users with devices (`active`) due for a check, with their refresh
    /// tokens: marked as being checked. Forgets users without devices.
    pub fn due(&mut self, active: &BTreeSet<String>, now: u64) -> Vec<CheckJob> {
        self.records.retain(|id, record| {
            active.contains(id.as_str()) || now.saturating_sub(record.checked) < FORGET_AFTER
        });
        let interval = self.interval;
        let next_check = &mut self.next_check;
        self.records
            .iter_mut()
            .filter(|(id, record)| {
                active.contains(id.as_str())
                    && !record.reauth
                    && record.checking.is_none()
                    && now.saturating_sub(record.checked) >= interval
            })
            .filter_map(|(id, record)| {
                let refresh = record.refresh.clone()?;
                let number = *next_check;
                *next_check += 1;
                record.checking = Some(number);
                Some((id.clone(), refresh, number))
            })
            .collect()
    }

    /// The checker's answer about `id` (check `number`): what to log, if
    /// anything.
    pub fn checked(&mut self, id: &str, number: u64, outcome: Outcome, now: u64) -> Option<String> {
        let record = self.records.get_mut(id)?;
        if record.checking != Some(number) {
            return None;
        }
        record.checking = None;
        match outcome {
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
        }
    }

    /// The users, with their refresh tokens: for the state directory only.
    pub fn save(&self) -> Zeroizing<Vec<u8>> {
        let users = self
            .records
            .iter()
            .map(|(id, record)| {
                Value::map([
                    ("id", id.as_str().into()),
                    (
                        "groups",
                        Value::Array(record.groups.iter().map(|g| g.as_str().into()).collect()),
                    ),
                    (
                        "refresh",
                        record
                            .refresh
                            .as_ref()
                            .map_or(Value::Null, |r| r.as_str().into()),
                    ),
                    ("checked", record.checked.into()),
                    ("reauth", record.reauth.into()),
                ])
            })
            .collect();
        let mut fields = vec![("users", Value::Array(users))];
        if let Some(issuer) = &self.issuer {
            fields.push(("issuer", issuer.as_str().into()));
        }
        Zeroizing::new(Value::map(fields).encode())
    }

    pub fn restore(&mut self, bytes: &[u8]) -> Result<(), String> {
        let malformed = || "the users' state is malformed".to_owned();
        let value = Value::decode(bytes).ok_or_else(malformed)?;
        let top = value.fields().ok_or_else(malformed)?;
        let users = top
            .get("users")
            .and_then(Value::as_array)
            .ok_or_else(malformed)?;
        // from before the issuer was kept: the configured one
        let stored = match top.get("issuer") {
            Some(issuer) => Some(issuer.as_text().ok_or_else(malformed)?.to_owned()),
            None => None,
        };
        match (&self.issuer, stored) {
            (Some(configured), Some(stored)) if *configured != stored => {
                return Err(format!(
                    "its users signed in with issuer {stored:?}, not {configured:?}: another \
                     provider's users could have the same IDs. Configure that issuer again, or \
                     move the users' state away (then every user signs in again)"
                ));
            }
            (None, stored) => self.issuer = stored,
            _ => {}
        }
        for user in users {
            let f = user.fields().ok_or_else(malformed)?;
            let record = (|| {
                Some((
                    f.get("id")?.as_text()?.to_owned(),
                    Record {
                        groups: f
                            .get("groups")?
                            .as_array()?
                            .iter()
                            .map(|g| g.as_text().map(str::to_owned))
                            .collect::<Option<_>>()?,
                        refresh: match f.get("refresh")? {
                            Value::Null => None,
                            text => Some(Zeroizing::new(text.as_text()?.to_owned())),
                        },
                        checked: f.get("checked")?.as_uint()?,
                        reauth: f.get("reauth")?.as_bool()?,
                        checking: None,
                    },
                ))
            })()
            .ok_or_else(malformed)?;
            self.records.insert(record.0, record.1);
        }
        Ok(())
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

    fn user(id: &str) -> User {
        User {
            id: id.into(),
            display: id.into(),
            groups: vec!["staff".into()],
        }
    }

    #[test]
    fn checks_users_with_devices() {
        let mut users = Users::new(3600, None);
        let token = |t: &str| Some(Zeroizing::new(t.to_owned()));
        users.signed_in(&user("alice"), token("r1"), 1000);
        users.signed_in(&user("bob"), token("r2"), 1000);
        assert!(matches!(users.check("alice"), Check::Allowed { groups } if groups == ["staff"]));
        assert!(matches!(users.check("carol"), Check::Reauth));
        let active: BTreeSet<String> = ["alice".to_string()].into();
        assert!(users.due(&active, 2000).is_empty());
        let due = users.due(&active, 5000);
        assert_eq!(due.len(), 1);
        assert_eq!((due[0].0.as_str(), due[0].1.as_str()), ("alice", "r1"));
        let number = due[0].2;
        // not twice while it's being checked
        assert!(users.due(&active, 5000).is_empty());
        let allowed = Outcome::Allowed {
            groups: vec![],
            refresh: token("r3"),
        };
        assert_eq!(users.checked("alice", number, allowed, 5000), None);
        assert!(matches!(users.check("alice"), Check::Allowed { groups } if groups.is_empty()));

        // saved and restored, with the new token
        let mut restored = Users::new(3600, None);
        restored.restore(&users.save()).unwrap();
        assert_eq!(restored.records, users.records);
        assert_eq!(restored.records["alice"].refresh, token("r3"));

        let number = users.due(&active, 9000)[0].2;
        let refused = Outcome::Refused("revoked".into());
        assert!(
            users
                .checked("alice", number, refused, 9000)
                .unwrap()
                .contains("revoked")
        );
        assert!(matches!(users.check("alice"), Check::Reauth));
        // no checks until signed in again
        assert!(users.due(&active, 20000).is_empty());
        users.signed_in(&user("alice"), token("r3b"), 20000);
        assert!(matches!(users.check("alice"), Check::Allowed { .. }));
        // a check that started before alice signed in again is stale: its
        // refusal (of the old token) doesn't count
        let number = users.due(&active, 30000)[0].2;
        users.signed_in(&user("alice"), token("r4"), 30001);
        let refused = Outcome::Refused("revoked".into());
        assert_eq!(users.checked("alice", number, refused, 30002), None);
        assert!(matches!(users.check("alice"), Check::Allowed { .. }));
        assert_eq!(users.records["alice"].refresh, token("r4"));
        // a rotated token is kept when the provider fails afterwards
        let number = users.due(&active, 40000)[0].2;
        let unavailable = Outcome::Unavailable {
            reason: "userinfo failed".into(),
            refresh: token("r5"),
        };
        assert_eq!(users.checked("alice", number, unavailable, 40000), None);
        assert_eq!(users.records["alice"].refresh, token("r5"));
        // users of one issuer aren't another's
        let mut other = Users::new(3600, Some("https://other.example".into()));
        let mut ours = Users::new(3600, Some("https://idp.example".into()));
        ours.restore(&users.save()).unwrap();
        assert!(other.restore(&ours.save()).is_err());
        let mut again = Users::new(3600, Some("https://idp.example".into()));
        again.restore(&ours.save()).unwrap();
        // bob never got a device: forgotten after a day
        users.due(&active, 1000 + FORGET_AFTER);
        assert!(!users.records.contains_key("bob"));
    }
}
