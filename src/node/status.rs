//! `weft status`: the node's snapshot (`controlplane::status`) as text.

use std::fmt::Write;

use crate::{
    controlplane::status::{PeerState, PeerStatus, Status},
    node::files::format_time,
};

/// The overview: the node, then a table with a line per peer.
pub fn overview(status: &Status, now: u64) -> String {
    let mut out = String::new();
    let node = &status.node;
    let _ = writeln!(
        out,
        "weft {}, up {}",
        status.version,
        duration(status.uptime)
    );
    let _ = writeln!(
        out,
        "node:        {} ({})",
        node.name,
        node.addresses.join(", ")
    );
    if !node.groups.is_empty() {
        let _ = writeln!(out, "groups:      {}", node.groups.join(", "));
    }
    let _ = writeln!(out, "certificate: {}", node.certificate_id);
    let _ = writeln!(
        out,
        "expires:     {}",
        expiry(node.certificate_expires, now)
    );
    let roles: Vec<&str> = [("lighthouse", node.lighthouse), ("relay", node.relay)]
        .into_iter()
        .filter_map(|(name, on)| on.then_some(name))
        .collect();
    if !roles.is_empty() {
        let _ = writeln!(out, "serves as:   {}", roles.join(", "));
    }
    if status.peers.is_empty() {
        out.push_str("\nno peers\n");
        return out;
    }
    let mut rows =
        vec![["PEER", "NAME", "STATE", "PATH", "UP", "RECEIVED", "SENT"].map(String::from)];
    for peer in &status.peers {
        rows.push([
            peer.address.clone(),
            with_roles(peer.name.as_deref().unwrap_or("-"), peer),
            state(peer.state).into(),
            peer.path.clone().unwrap_or_else(|| "-".into()),
            peer.up_for.map_or("-".into(), duration),
            peer.received_ago.map_or("-".into(), ago),
            peer.sent_ago.map_or("-".into(), ago),
        ]);
    }
    out.push('\n');
    table(&mut out, &rows);
    out
}

/// Everything about one peer.
pub fn peer(peer: &PeerStatus, now: u64) -> String {
    let mut lines: Vec<(&str, String)> = vec![
        ("peer", peer.address.clone()),
        ("state", state(peer.state).into()),
    ];
    let mut add = |key, value: Option<String>| {
        if let Some(value) = value {
            lines.push((key, value));
        }
    };
    add("name", peer.name.clone());
    add("addresses", list(&peer.addresses));
    add("groups", list(&peer.groups));
    add("certificate", peer.certificate_id.clone());
    add("expires", peer.certificate_expires.map(|t| expiry(t, now)));
    add(
        "serves as",
        list(
            &[("lighthouse", peer.lighthouse), ("relay", peer.relay)]
                .into_iter()
                .filter_map(|(name, on)| on.then_some(name.to_string()))
                .collect::<Vec<_>>(),
        ),
    );
    add("path", peer.path.clone());
    add("probing", peer.probing.then(|| "for a direct path".into()));
    add("path MTU", peer.path_mtu.map(|m| format!("{m} bytes")));
    add("known at", list(&peer.known_addresses));
    add("its relays", list(&peer.known_relays));
    add("suite", peer.suite.clone());
    add("AEAD", peer.aead.clone());
    add("PSK", peer.psk.map(|p| if p { "yes" } else { "no" }.into()));
    add(
        "handshake",
        peer.handshake_ago.map(|t| {
            let by = match peer.initiator {
                Some(true) => ", by us",
                Some(false) => ", by the peer",
                None => "",
            };
            format!("{}{by}", ago(t))
        }),
    );
    add(
        "tunnels",
        (peer.tunnels > 1).then(|| format!("{} (rekeying)", peer.tunnels)),
    );
    add("up", peer.up_for.map(duration));
    add("received", peer.received_ago.map(ago));
    add("sent", peer.sent_ago.map(ago));
    let width = lines.iter().map(|(k, _)| k.len()).max().unwrap_or(0) + 1;
    let mut out = String::new();
    for (key, value) in lines {
        let _ = writeln!(out, "{:width$} {value}", format!("{key}:"));
    }
    out
}

/// The peer `wanted` names, by overlay address (any of its addresses) or
/// certificate name.
pub fn find<'s>(status: &'s Status, wanted: &str) -> Option<&'s PeerStatus> {
    let address = |a: &str| a.split('/').next().unwrap_or(a).to_string();
    let parsed: Option<std::net::IpAddr> = wanted.parse().ok();
    status
        .peers
        .iter()
        .find(|p| {
            let same = |a: &str| match (parsed, address(a).parse::<std::net::IpAddr>()) {
                (Some(w), Ok(a)) => w.to_canonical() == a.to_canonical(),
                _ => false,
            };
            same(&p.address) || p.addresses.iter().any(|a| same(a))
        })
        .or_else(|| {
            status
                .peers
                .iter()
                .find(|p| p.name.as_deref() == Some(wanted))
        })
}

fn state(state: PeerState) -> &'static str {
    match state {
        PeerState::Up => "up",
        PeerState::Connecting => "connecting",
        PeerState::Unreachable => "unreachable",
        PeerState::Down => "down",
    }
}

fn with_roles(name: &str, peer: &PeerStatus) -> String {
    match (peer.lighthouse, peer.relay) {
        (true, true) => format!("{name} (lighthouse, relay)"),
        (true, false) => format!("{name} (lighthouse)"),
        (false, true) => format!("{name} (relay)"),
        (false, false) => name.into(),
    }
}

fn list(items: &[String]) -> Option<String> {
    (!items.is_empty()).then(|| items.join(", "))
}

fn expiry(unix: u64, now: u64) -> String {
    let date = format_time(unix);
    if unix == crate::controlplane::cert::NEVER {
        date
    } else if unix <= now {
        format!("{date} (EXPIRED)")
    } else {
        format!("{date} (in {})", duration(unix - now))
    }
}

fn ago(secs: u64) -> String {
    format!("{} ago", duration(secs))
}

/// Seconds, roughly: the two largest units.
fn duration(secs: u64) -> String {
    let (d, h, m, s) = (secs / 86_400, secs / 3600 % 24, secs / 60 % 60, secs % 60);
    match () {
        _ if d > 0 => format!("{d}d {h}h"),
        _ if h > 0 => format!("{h}h {m}m"),
        _ if m > 0 => format!("{m}m {s}s"),
        _ => format!("{s}s"),
    }
}

/// Left-aligned columns, two spaces apart.
fn table<const N: usize>(out: &mut String, rows: &[[String; N]]) {
    let mut widths = [0; N];
    for row in rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    for row in rows {
        let mut line = String::new();
        for (i, (cell, w)) in row.iter().zip(widths).enumerate() {
            if i + 1 == N {
                line.push_str(cell);
            } else {
                let _ = write!(line, "{cell:w$}  ");
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controlplane::status::NodeInfo;

    fn status() -> Status {
        Status {
            version: "1.0.0".into(),
            uptime: 7_380,
            node: NodeInfo {
                name: "alice".into(),
                addresses: vec!["fd00::1/64".into()],
                certificate_id: "ab".repeat(32),
                certificate_expires: 86_400 * 10,
                lighthouse: true,
                ..NodeInfo::default()
            },
            peers: vec![
                PeerStatus {
                    address: "fd00::2".into(),
                    state: PeerState::Up,
                    name: Some("bob".into()),
                    addresses: vec!["fd00::2/64".into(), "10.0.0.2/24".into()],
                    path: Some("203.0.113.5:4242".into()),
                    up_for: Some(600),
                    received_ago: Some(1),
                    sent_ago: Some(0),
                    handshake_ago: Some(30),
                    initiator: Some(true),
                    tunnels: 1,
                    ..PeerStatus::default()
                },
                PeerStatus {
                    address: "fd00::9".into(),
                    relay: true,
                    ..PeerStatus::default()
                },
            ],
        }
    }

    #[test]
    fn overview() {
        assert_eq!(
            super::overview(&status(), 86_400 * 9),
            "\
weft 1.0.0, up 2h 3m
node:        alice (fd00::1/64)
certificate: abababababababababababababababababababababababababababababababab
expires:     1970-01-11 00:00:00 UTC (in 1d 0h)
serves as:   lighthouse

PEER     NAME       STATE  PATH              UP      RECEIVED  SENT
fd00::2  bob        up     203.0.113.5:4242  10m 0s  1s ago    0s ago
fd00::9  - (relay)  down   -                 -       -         -
"
        );
    }

    #[test]
    fn one_peer() {
        let status = status();
        let bob = find(&status, "bob").unwrap();
        assert_eq!(find(&status, "10.0.0.2").unwrap().address, "fd00::2");
        assert_eq!(find(&status, "fd00:0::2").unwrap().address, "fd00::2");
        assert!(find(&status, "carol").is_none());
        assert_eq!(
            super::peer(bob, 0),
            "\
peer:      fd00::2
state:     up
name:      bob
addresses: fd00::2/64, 10.0.0.2/24
path:      203.0.113.5:4242
handshake: 30s ago, by us
up:        10m 0s
received:  1s ago
sent:      0s ago
"
        );
    }

    #[test]
    fn durations() {
        assert_eq!(duration(0), "0s");
        assert_eq!(duration(61), "1m 1s");
        assert_eq!(duration(3 * 3600 + 120), "3h 2m");
        assert_eq!(duration(2 * 86_400 + 3600 * 5 + 7), "2d 5h");
    }
}
