//! Values as text for people.

use std::time::{SystemTime, UNIX_EPOCH};

use weft::desktop::{PeerState, PeerStatus, Rule};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Weft's errors are written to follow a colon: as a sentence.
pub fn sentence(text: &str) -> String {
    let text = text.trim();
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    // `tun_name: …` and paths stay as they are
    let word = text.split_whitespace().next().unwrap_or_default();
    let mut text = match word.contains(['_', '/', '=', '.', ':']) {
        true => text.to_owned(),
        false => first.to_uppercase().chain(chars).collect(),
    };
    if !text.ends_with(['.', '!', '?', ')']) {
        text.push('.');
    }
    text
}

pub fn duration(seconds: u64) -> String {
    let (count, unit) = match seconds {
        0..60 => (seconds, "second"),
        60..3600 => (seconds / 60, "minute"),
        3600..86400 => (seconds / 3600, "hour"),
        _ => (seconds / 86400, "day"),
    };
    let s = if count == 1 { "" } else { "s" };
    format!("{count} {unit}{s}")
}

pub fn bytes(bytes: u64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 999.5 && unit < units.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    match unit == 0 || value >= 99.95 {
        true => format!("{value:.0} {}", units[unit]),
        false => format!("{value:.1} {}", units[unit]),
    }
}

/// Unix seconds in the computer's time zone.
pub fn time(seconds: u64) -> String {
    i64::try_from(seconds)
        .ok()
        .and_then(|s| jiff::Timestamp::from_second(s).ok())
        .map_or_else(
            || "?".into(),
            |t| {
                t.to_zoned(jiff::tz::TimeZone::system())
                    .strftime("%-d %B %Y, %H:%M")
                    .to_string()
            },
        )
}

/// What a firewall rule lets in.
pub fn service(rule: &Rule) -> String {
    let proto = match rule.proto.as_str() {
        "any" => "Everything".into(),
        "icmp" => "Ping (ICMP)".into(),
        proto => proto.to_uppercase(),
    };
    let to = match &rule.local_cidrs {
        Some(cidrs) => format!(" to {}", cidrs.join(", ")),
        None => String::new(),
    };
    match &rule.port {
        Some(port) => format!("{proto} {port}{to}"),
        None if matches!(rule.proto.as_str(), "tcp" | "udp") => format!("{proto}, every port{to}"),
        None => format!("{proto}{to}"),
    }
}

/// And from whom.
pub fn who(rule: &Rule) -> String {
    match (&rule.groups, &rule.cidrs) {
        (None, None) => "from everyone in the network".into(),
        (Some(groups), None) => format!("from {}", groups.join(", ")),
        (None, Some(cidrs)) => format!("from {}", cidrs.join(", ")),
        (Some(groups), Some(cidrs)) => {
            format!("from {} at {}", groups.join(", "), cidrs.join(", "))
        }
    }
}

/// How packets get to a peer. Status texts say `relay <address>`.
pub fn path(peer: &PeerStatus, all: &[PeerStatus]) -> String {
    let path = match (peer.state, peer.path.as_deref()) {
        (PeerState::Connecting, _) => "Connecting…".into(),
        (PeerState::Unreachable, _) => "Unreachable".into(),
        (PeerState::Down, _) => "No tunnel".into(),
        (PeerState::Up, Some(path)) => match path.strip_prefix("relay ") {
            Some(relay) => {
                let named = all.iter().find(|p| p.addresses.iter().any(|a| a == relay));
                let name = named.and_then(|p| p.name.as_deref()).unwrap_or(relay);
                format!("Through {name}")
            }
            None => format!("Direct, {path}"),
        },
        (PeerState::Up, None) => "Connected".into(),
    };
    match (peer.lighthouse, peer.relay) {
        (true, _) => format!("{path} · lighthouse"),
        (_, true) => format!("{path} · relay"),
        _ => path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentences() {
        assert_eq!(sentence("wrong code."), "Wrong code.");
        assert_eq!(sentence("it isn't connected"), "It isn't connected.");
        assert_eq!(sentence("tun_name: taken"), "tun_name: taken.");
        assert_eq!(sentence(""), "");
    }

    #[test]
    fn amounts() {
        assert_eq!(bytes(0), "0 B");
        assert_eq!(bytes(999), "999 B");
        assert_eq!(bytes(1000), "1.0 KB");
        assert_eq!(bytes(999_999), "1.0 MB");
        assert_eq!(bytes(123_456_789), "123 MB");
        assert_eq!(duration(1), "1 second");
        assert_eq!(duration(7300), "2 hours");
        assert_eq!(duration(90_000), "1 day");
    }

    #[test]
    fn rules() {
        let mut rule = Rule {
            proto: "tcp".into(),
            port: None,
            groups: None,
            cidrs: None,
            local_cidrs: None,
        };
        assert_eq!(service(&rule), "TCP, every port");
        rule.port = Some("22".into());
        rule.groups = Some(vec!["a".into(), "b".into()]);
        assert_eq!(service(&rule), "TCP 22");
        assert_eq!(who(&rule), "from a, b");
    }
}
