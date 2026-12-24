//! What the desktop app asks the service, and its answers. Both sides
//! ignore fields they don't know; the app and the service come from the
//! same package, but after an update, an old one of either may still run.

use std::{io, time::Duration};

use serde::{Deserialize, Serialize};

pub use crate::controlplane::status::{
    NoticeStatus, OfferedDestination, OfferedRoute, OfferedZone, PeerState, PeerStatus, RouteState,
    Status, Traffic,
};
/// For the pipe between the app's own starts.
#[cfg(windows)]
pub use crate::sys::owner::owned_like_ours;
use crate::sys::service::{DEFAULT, connect};

/// How long the app waits for an answer: with polkit, the user may have to
/// type a password first, and servers are slow, too.
const TIMEOUT: Duration = Duration::from_secs(300);

/// Longest request line: far more than any request needs, but an imported
/// configuration with its certificates and keys.
pub(super) const MAX_REQUEST: u64 = 1 << 20;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum Request {
    /// All networks, and what this user may do.
    Networks,
    /// A connected network's node and its peers.
    Status {
        network: String,
    },
    /// The end of a network's log.
    Log {
        network: String,
    },
    /// Connect to a network, now and whenever the computer starts.
    Connect {
        network: String,
    },
    /// Until it's connected again.
    Disconnect {
        network: String,
    },
    /// Ask the network's enrollment server for a new configuration now.
    Refresh {
        network: String,
    },
    /// Start signing in again: the answer has the URL.
    Reauth {
        network: String,
    },
    ReauthCode {
        network: String,
        code: String,
    },
    /// Let this user manage networks for a while, if they can prove they
    /// may (polkit asks for a password).
    Unlock,
    /// Join a network with an invite. `machine`: the user agreed that the
    /// server manages this computer's firewall.
    Join {
        invite: String,
        #[serde(default)]
        machine: bool,
    },
    /// Go on joining, with the code the sign-in page showed, or without
    /// one while waiting for approval.
    JoinCode {
        join: String,
        #[serde(default)]
        code: Option<String>,
    },
    JoinCancel {
        join: String,
    },
    /// Use (or don't) what the network offers: routes' prefixes, DNS
    /// zones, and what segments carry, as `<segment>=<destination>`.
    Decide {
        network: String,
        offers: Vec<String>,
        accept: bool,
    },
    /// Add an inbound firewall rule: `port` and `groups` as for the phone
    /// apps (see `node::inbound`).
    AddRule {
        network: String,
        proto: String,
        #[serde(default)]
        port: Option<String>,
        #[serde(default)]
        groups: Option<String>,
    },
    /// Remove the rule at `index`, if it's still `rule`.
    RemoveRule {
        network: String,
        index: usize,
        rule: Rule,
    },
    /// Show the network as `label` on this computer.
    Rename {
        network: String,
        label: String,
    },
    /// Disconnect, and delete the network with its key.
    Delete {
        network: String,
    },
    /// A configuration made elsewhere, with its certificate, key and CA
    /// inline.
    Import {
        label: String,
        text: String,
    },
}

/// An inbound firewall rule of the network's configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// `tcp`, `udp`, `icmp` or `any`.
    pub proto: String,
    /// `53317` or `8000-8999`; absent: every port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
    /// Who may: peers with one of these groups, or addresses in one of the
    /// `cidrs`. Both absent: everyone in the network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidrs: Option<Vec<String>>,
    /// To what, unless it's this computer itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_cidrs: Option<Vec<String>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Response {
    pub ok: bool,
    /// Why not, unless `ok`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Not `ok` because this user may not.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub denied: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub networks: Option<Networks>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<Box<Status>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log: Option<String>,
    /// `reauth`: where to sign in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// `reauth_code` and `join_code` failed, but another code may be tried.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub again: bool,
    /// `refresh`: "updated", "unchanged", or "too_soon".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refreshed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub join: Option<Join>,
}

impl Response {
    pub fn ok() -> Response {
        Response {
            ok: true,
            ..Response::default()
        }
    }

    pub fn error(message: impl Into<String>) -> Response {
        Response {
            error: Some(message.into()),
            ..Response::default()
        }
    }

    pub fn of<T>(result: io::Result<T>, ok: impl FnOnce(T) -> Response) -> Response {
        match result {
            Ok(value) => ok(value),
            Err(e) => Response::error(e.to_string()),
        }
    }
}

/// How joining a network goes on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum Join {
    /// Joined, not connected yet: the network's name.
    Done { network: String },
    /// Sign in at `url`, then `JoinCode` with the code it shows.
    SignIn { join: String, url: String },
    /// Wait for approval: `JoinCode` without a code in a minute.
    Waiting { join: String },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Networks {
    /// The service's version.
    pub version: String,
    /// Whether this user may manage networks (join, leave, decide) right
    /// now; if not, `Unlock` or `weft service allow` changes that.
    pub manage: bool,
    /// Whether `Unlock` can ask (polkit); else only `weft service allow`.
    pub unlock: bool,
    /// This user, for `weft service allow`.
    pub user: String,
    pub networks: Vec<Network>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    #[default]
    Stopped,
    Connecting,
    Connected,
    /// It ended with an error (`Network::error`), and is tried again.
    Failed,
}

/// A network this computer is in.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Network {
    /// Its name here, in requests.
    pub name: String,
    /// What it's called: the network's own name, or the user's for it.
    pub label: String,
    pub state: State,
    /// It connects when the computer starts.
    pub autostart: bool,
    /// Why it isn't connected, or its configuration can't be used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// It can be deleted here (not one whose configuration an administrator
    /// made in /etc/weft).
    pub removable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrollment: Option<Enrollment>,
    /// This device's addresses, with the networks' prefix lengths.
    pub addresses: Vec<String>,
    pub groups: Vec<String>,
    /// This device's name in the network.
    pub device: String,
    /// The certificate's end (Unix seconds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<u64>,
    /// The firewall's inbound rules in the configuration.
    pub inbound: Vec<Rule>,
}

/// With an enrollment server.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Enrollment {
    pub server: String,
    /// The server removed this device.
    pub removed: bool,
    pub machine: bool,
    /// The user has to sign in again to stay in the network.
    pub sign_in: bool,
    pub notices: Vec<NoticeStatus>,
    pub routes: Vec<OfferedRoute>,
    pub segments: Vec<OfferedDestination>,
    pub zones: Vec<OfferedZone>,
}

/// Send `request` to the service, and return the answer. Blocks, maybe for
/// long.
pub fn request(request: &Request) -> io::Result<Response> {
    request_to(DEFAULT, request)
}

/// The same, for the service at `name`.
pub fn request_to(name: &str, request: &Request) -> io::Result<Response> {
    let line = serde_json::to_vec(request).map_err(io::Error::other)?;
    let stream = connect(name).map_err(|e| {
        let hint = match e.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                "Weft's service isn't running on this computer"
            }
            _ => "can't reach Weft's service",
        };
        io::Error::new(e.kind(), format!("{hint} ({name}: {e})"))
    })?;
    stream.set_timeout(TIMEOUT)?;
    let answer = crate::sys::api::exchange(stream, &line)?;
    serde_json::from_slice(&answer).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the service's answer is invalid: {e}"),
        )
    })
}
