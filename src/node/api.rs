//! The local API: what the command line asks a running node, e.g. `weft
//! reload`, over a Unix socket or named pipe that only root can use (see
//! `sys::api`, and the `local_api` setting).
//!
//! One request per connection, each way a line of JSON: the client sends
//! e.g. `{"command":"reload"}`, the node answers `{"ok":true}` or
//! `{"ok":false,"error":"..."}` and closes the connection. Both sides
//! ignore fields they don't know, so that later versions can add some.

use std::{io, thread, time::Duration};

use serde::{Deserialize, Serialize};

use crate::{
    controlplane::status::{ConntrackStatus, Hostmap, RelayStatus, Status},
    sys::api::{Client, Listener},
};

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum Request {
    /// Read the configuration file again, like SIGHUP.
    Reload,
    /// The node and its peers, for `weft status`.
    Status,
    /// A lighthouse's records, for `weft status hostmap`.
    Hostmap,
    /// A relay's registrations and connections, for `weft status relay`.
    Relay,
    /// A peer's connections in conntrack, by any of its overlay addresses,
    /// for `weft status conntrack`.
    Conntrack { peer: std::net::IpAddr },
    /// An enrolled node: start signing in again, for `weft reauth`. The
    /// answer has the URL to sign in at.
    Reauth,
    /// Finish signing in again with the code the server's page showed.
    ReauthCode { code: String },
    /// An enrolled node: ask the enrollment server for a new configuration
    /// now, for `weft refresh`. The answer says what came (`refreshed`).
    Refresh,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub ok: bool,
    /// Why not, unless `ok`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The answer to `status`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Box<Status>>,
    /// The answer to `hostmap`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostmap: Option<Box<Hostmap>>,
    /// The answer to `relay`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<Box<RelayStatus>>,
    /// The answer to `conntrack`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conntrack: Option<Box<ConntrackStatus>>,
    /// The answer to `reauth`: where to sign in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The answer to `refresh`: "updated", "unchanged", or "too_soon"
    /// (asked less than a minute before, not again).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refreshed: Option<String>,
    /// After a failed `reauth_code`: another code may be tried (e.g. a
    /// typo), the sign-in still goes on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub again: bool,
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
            ok: false,
            error: Some(message.into()),
            ..Response::default()
        }
    }

    pub fn url(url: String) -> Response {
        Response {
            ok: true,
            url: Some(url),
            ..Response::default()
        }
    }

    pub fn status(status: Status) -> Response {
        Response {
            ok: true,
            status: Some(Box::new(status)),
            ..Response::default()
        }
    }

    /// The answer to a `status` request from `node`.
    pub fn status_of(status: std::io::Result<Status>) -> Response {
        match status {
            Ok(status) => Response::status(status),
            Err(e) => Response::error(e.to_string()),
        }
    }

    pub fn hostmap_of(hostmap: std::io::Result<Hostmap>) -> Response {
        match hostmap {
            Ok(hostmap) => Response {
                ok: true,
                hostmap: Some(Box::new(hostmap)),
                ..Response::default()
            },
            Err(e) => Response::error(e.to_string()),
        }
    }

    pub fn conntrack_of(conntrack: std::io::Result<ConntrackStatus>) -> Response {
        match conntrack {
            Ok(conntrack) => Response {
                ok: true,
                conntrack: Some(Box::new(conntrack)),
                ..Response::default()
            },
            Err(e) => Response::error(e.to_string()),
        }
    }

    pub fn relay_of(relay: std::io::Result<RelayStatus>) -> Response {
        match relay {
            Ok(relay) => Response {
                ok: true,
                relay: Some(Box::new(relay)),
                ..Response::default()
            },
            Err(e) => Response::error(e.to_string()),
        }
    }
}

/// Longest request line: far more than any request needs.
const MAX_REQUEST: usize = 64 * 1024;

/// Answer requests with `handle`, one client after another, until the
/// listener is closed.
pub fn serve(listener: &Listener, handle: impl Fn(Request) -> Response) {
    loop {
        let mut connection = match listener.accept() {
            Ok(Some(connection)) => connection,
            Ok(None) => return,
            Err(e) => {
                crate::limited!(
                    log::Level::Error,
                    error:% = e;
                    "local API: can't accept a connection"
                );
                // e.g. out of file descriptors: don't spin
                thread::sleep(Duration::from_secs(1));
                continue;
            }
        };
        let answered = connection.read_line(MAX_REQUEST).and_then(|line| {
            let response = match serde_json::from_slice::<Request>(&line) {
                Ok(request) => handle(request),
                Err(e) => Response::error(format!("invalid request: {e}")),
            };
            connection.finish(&serde_json::to_vec(&response).map_err(io::Error::other)?)
        });
        if let Err(e) = answered {
            log::debug!(error:% = e; "local API: no answer");
        }
    }
}

/// Send `request` to the node listening on `name` (its `local_api`), and
/// return the answer.
pub fn request(name: &str, request: &Request) -> io::Result<Response> {
    let line = serde_json::to_vec(request).map_err(io::Error::other)?;
    let answer = Client::connect(name)?.request(&line)?;
    serde_json::from_slice(&answer).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the node's answer is invalid: {e}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serves_one_node_per_name_until_closed() {
        #[cfg(unix)]
        let dir = std::env::temp_dir().join(format!("weft-api-{}", std::process::id()));
        #[cfg(unix)]
        let name = dir.join("api.sock").display().to_string();
        #[cfg(windows)]
        let name = format!(r"\\.\pipe\weft-test-{}", std::process::id());
        let listener = Listener::bind(&name).unwrap();
        let e = Listener::bind(&name).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::AddrInUse, "{e}");
        let handle = listener.handle();
        thread::scope(|s| {
            s.spawn(|| serve(&listener, |_| Response::error("test")));
            assert_eq!(
                request(&name, &Request::Reload).unwrap(),
                Response::error("test")
            );
            let answer = Client::connect(&name)
                .unwrap()
                .request(b"nonsense")
                .unwrap();
            let answer: Response = serde_json::from_slice(&answer).unwrap();
            assert!(answer.error.unwrap().starts_with("invalid request"));
            handle.close();
        });
        drop(listener);
        // left behind on Unix, and replaced
        Listener::bind(&name).unwrap();
        #[cfg(unix)]
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn requests_and_responses_as_json() {
        assert_eq!(
            serde_json::to_string(&Request::Reload).unwrap(),
            r#"{"command":"reload"}"#
        );
        // unknown fields are ignored, unknown commands aren't
        assert_eq!(
            serde_json::from_str::<Request>(r#"{"command":"reload","later":1}"#).unwrap(),
            Request::Reload
        );
        assert!(serde_json::from_str::<Request>(r#"{"command":"other"}"#).is_err());
        assert_eq!(
            serde_json::to_string(&Request::Status).unwrap(),
            r#"{"command":"status"}"#
        );
        let status = Status {
            version: "1.2.3".into(),
            ..Status::default()
        };
        let line = serde_json::to_string(&Response::status(status.clone())).unwrap();
        assert!(
            line.starts_with(r#"{"ok":true,"status":{"version":"1.2.3","#),
            "{line}"
        );
        assert_eq!(
            serde_json::from_str::<Response>(&line).unwrap(),
            Response::status(status)
        );
        assert_eq!(
            serde_json::to_string(&Response::ok()).unwrap(),
            r#"{"ok":true}"#
        );
        assert_eq!(
            serde_json::to_string(&Response::error("no")).unwrap(),
            r#"{"ok":false,"error":"no"}"#
        );
        assert_eq!(
            serde_json::from_str::<Response>(r#"{"ok":true,"later":[]}"#).unwrap(),
            Response::ok()
        );
    }
}
