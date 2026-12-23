//! `weft status`: the node's snapshot (`controlplane::status`) as text.

use std::{fmt::Write, net::SocketAddr};

use crate::{
    controlplane::status::{
        ConntrackStatus, GatewayState, Hostmap, PeerState, PeerStatus, RelayStatus, RouteStatus,
        RuleCounts, Status, Traffic,
    },
    node::files::format_time,
    util::prefix::Prefix,
    weft_enroll::zones,
};

/// One of the bundle's routes, for the overview.
fn route_line(route: &crate::controlplane::status::OfferedRoute) -> String {
    use crate::controlplane::status::RouteState;
    let prefix = printable(&route.prefix);
    let argument = route.prefix.parse::<Prefix>().ok().map(|p| p.to_string());
    let public = match route.public {
        true => ", public addresses",
        false => "",
    };
    let state = match route.state {
        RouteState::Accepted => "used".to_string(),
        RouteState::Rejected => format!("rejected{}", to_use(argument)),
        RouteState::Undecided => format!("not used until accepted{}", to_accept(argument)),
        RouteState::LeftOut => format!(
            "left out: {}",
            printable(route.reason.as_deref().unwrap_or("?"))
        ),
    };
    format!(
        "{prefix} via {}{public}: {state}",
        printable(&route.through())
    )
}

/// A route with several gateways, for the overview.
fn gateways_line(route: &RouteStatus) -> String {
    let gateways: Vec<String> = route
        .gateways
        .iter()
        .map(|g| {
            let state = match (g.active, g.state) {
                (true, GatewayState::Failed) => "used, not responding",
                (true, _) => "used",
                (false, GatewayState::Failed) => "not responding",
                (false, GatewayState::Recovering) => "responding again",
                (false, GatewayState::Up | GatewayState::Idle) => "standby",
            };
            format!("{} ({state})", printable(&g.address))
        })
        .collect();
    format!("{} via {}", printable(&route.prefix), gateways.join(", "))
}

/// What one of the bundle's segments carries, for the overview.
fn segment_line(s: &crate::controlplane::status::OfferedDestination) -> String {
    use crate::controlplane::status::RouteState;
    let (name, destination) = (printable(&s.segment), printable(&s.destination));
    // names have no quotes (see `segments::check_name`), but spaces
    let argument = format!("{}={}", s.segment, s.destination);
    let carried = argument.parse::<crate::enroll::state::Carried>().ok();
    let argument = carried.map(|c| match name.contains(' ') {
        true => format!("'{c}'"),
        false => c.to_string(),
    });
    let state = match s.state {
        RouteState::Accepted => "used".to_string(),
        RouteState::Rejected => format!("rejected{}", to_use(argument)),
        RouteState::Undecided => format!("not used until accepted{}", to_accept(argument)),
        RouteState::LeftOut => format!(
            "left out: {}",
            printable(s.reason.as_deref().unwrap_or("?"))
        ),
    };
    format!("{name}, {destination}: {state}")
}

/// One of the bundle's DNS zones, for the overview.
fn zone_line(z: &crate::controlplane::status::OfferedZone) -> String {
    use crate::controlplane::status::RouteState;
    let zone = printable(&z.zone);
    let argument = zones::is_valid(&z.zone).then(|| z.zone.clone());
    let public = match z.public {
        true => ", public names",
        false => "",
    };
    let state = match z.state {
        RouteState::Accepted => "used".to_string(),
        RouteState::Rejected => format!("rejected{}", to_use(argument)),
        RouteState::Undecided => format!("not used until accepted{}", to_accept(argument)),
        RouteState::LeftOut => format!(
            "left out: {}",
            printable(z.reason.as_deref().unwrap_or("?"))
        ),
    };
    format!(
        "{zone} via {}{public}: {state}",
        printable(&z.servers.join(", "))
    )
}

/// The command that accepts `argument`, for something undecided. Users copy
/// it into a root shell, and it comes from the node: None if it isn't what
/// it should be.
fn to_accept(argument: Option<String>) -> String {
    argument.map_or_else(String::new, |a| {
        format!(": weft accept {a} (or weft reject)")
    })
}

/// The same, for something rejected.
fn to_use(argument: Option<String>) -> String {
    argument.map_or_else(String::new, |a| format!(" (weft accept {a} to use it)"))
}

/// Text from elsewhere (the enrollment server), without control
/// characters, which could do things in a terminal.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// An earlier snapshot, for `weft status --watch`: rates are what grew
/// since then.
pub struct Earlier<'s> {
    pub status: &'s Status,
    /// Seconds between the two snapshots.
    pub secs: f64,
}

impl Earlier<'_> {
    /// Received and sent bits per second, from the counts then and now.
    /// `None` without an earlier count (a peer that was just added).
    fn rates(&self, then: Option<Traffic>, now: Traffic) -> Option<(String, String)> {
        let then = then?;
        let per_sec = |a: u64, b: u64| rate(b.saturating_sub(a) as f64 * 8.0 / self.secs);
        Some((
            per_sec(then.received_bytes, now.received_bytes),
            per_sec(then.sent_bytes, now.sent_bytes),
        ))
    }
}

/// The overview: the node, then a table with a line per peer. With an
/// earlier snapshot, the rates since then, too.
pub fn overview(status: &Status, now: u64, earlier: Option<&Earlier>) -> String {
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
    if let Some(listen) = &node.listen {
        let _ = writeln!(out, "listen:      {listen}");
    }
    if let Some(advertised) = list(&node.advertised) {
        let _ = writeln!(out, "advertised:  {advertised}");
    }
    if let Some(id) = &node.psk {
        // tunnels without it are allowed unless required (peers without a
        // PSK, e.g. enrolled devices), so they show here, not in the logs
        let up: Vec<bool> = status.peers.iter().filter_map(|p| p.psk).collect();
        let used = up.iter().filter(|&&u| u).count();
        let required = if node.require_psk { "required, " } else { "" };
        let _ = writeln!(
            out,
            "psk:         {id} ({required}used with {used} of {} peer{})",
            up.len(),
            if up.len() == 1 { "" } else { "s" }
        );
    }
    if let Some(line) = reports(status) {
        let _ = writeln!(out, "reports:     {line}");
    }
    if let Some(secs) = status.reloaded {
        let _ = writeln!(out, "reloaded:    {}", ago(secs));
    }
    if let Some(failed) = &status.reload_failed {
        // errors may span lines (TOML's point at the spot)
        let error = failed.error.trim_end().replace('\n', "\n             ");
        let _ = writeln!(out, "reload:      failed {}: {error}", ago(failed.ago));
    }
    if let Some(enrollment) = &status.enrollment {
        let _ = writeln!(out, "enrollment:  {}", printable(&enrollment.server));
        if enrollment.bundle_expires < now {
            let _ = writeln!(
                out,
                "             the network's configuration expired {}: the server hasn't been \
                 reached for days",
                format_time(enrollment.bundle_expires)
            );
        }
        if enrollment.sign_in {
            let _ = writeln!(
                out,
                "             wants you to sign in again to stay in the network: weft reauth"
            );
        }
        if enrollment.machine {
            let _ = writeln!(
                out,
                "             a machine: that server manages its firewall, routes and DNS zones"
            );
        }
        for (i, notice) in enrollment.notices.iter().enumerate() {
            let label = if i == 0 { "notices:" } else { "" };
            let _ = writeln!(
                out,
                "{label:<13}{}  {}",
                format_time(notice.time),
                printable(&notice.text)
            );
        }
        for (i, route) in enrollment.routes.iter().enumerate() {
            let label = if i == 0 { "routes:" } else { "" };
            let _ = writeln!(out, "{label:<13}{}", route_line(route));
        }
        for (i, destination) in enrollment.segments.iter().enumerate() {
            let label = if i == 0 { "segments:" } else { "" };
            let _ = writeln!(out, "{label:<13}{}", segment_line(destination));
        }
        for (i, zone) in enrollment.zones.iter().enumerate() {
            let label = if i == 0 { "dns zones:" } else { "" };
            let _ = writeln!(out, "{label:<13}{}", zone_line(zone));
        }
    }
    for (i, route) in status.routes.iter().enumerate() {
        let label = if i == 0 { "gateways:" } else { "" };
        let _ = writeln!(out, "{label:<13}{}", gateways_line(route));
    }
    let t = &status.traffic;
    let total = earlier.and_then(|e| e.rates(Some(e.status.traffic), *t));
    let (received_rate, sent_rate) = total
        .map(|(r, s)| (format!(" ({r})"), format!(" ({s})")))
        .unwrap_or_default();
    let _ = writeln!(
        out,
        "traffic:     received {}{received_rate}, sent {}{sent_rate}",
        bytes(t.received_bytes),
        bytes(t.sent_bytes)
    );
    let (received, sent) = dropped(status);
    if received + sent > 0 {
        let _ = writeln!(
            out,
            "dropped:     {received} received, {sent} sent packets (see `weft status counters`)"
        );
    }
    // without zones, an enrolled node's only waits for some
    let zones = status.dns.iter().flat_map(|dns| &dns.zones);
    let zones: usize = zones.map(|z| z.zones.len()).sum();
    if zones > 0 {
        let _ = writeln!(
            out,
            "dns:         resolver, {zones} zone{} (see `weft status dns`)",
            if zones == 1 { "" } else { "s" }
        );
    }
    let failed: u64 = status.counters.handshakes.failed.values().sum();
    if failed > 0 {
        let _ = writeln!(
            out,
            "handshakes:  {failed} failed (see `weft status counters`)"
        );
    }
    if status.peers.is_empty() {
        out.push_str("\nno peers\n");
        return out;
    }
    let mut header = vec!["PEER", "NAME", "STATE", "PATH", "UP", "RECEIVED", "SENT"];
    if earlier.is_some() {
        header.extend(["RX/S", "TX/S"]);
    }
    let mut rows = vec![header.into_iter().map(String::from).collect::<Vec<_>>()];
    for peer in &status.peers {
        let mut row = vec![
            peer.address.clone(),
            with_roles(peer.name.as_deref().unwrap_or("-"), peer),
            state(peer.state).into(),
            peer.path.clone().unwrap_or_else(|| "-".into()),
            peer.up_for.map_or("-".into(), duration),
            peer.traffic.map_or("-".into(), |t| bytes(t.received_bytes)),
            peer.traffic.map_or("-".into(), |t| bytes(t.sent_bytes)),
        ];
        if let Some(earlier) = earlier {
            let then = earlier
                .status
                .peers
                .iter()
                .find(|p| p.address == peer.address)
                .and_then(|p| p.traffic);
            let (received, sent) = peer
                .traffic
                .and_then(|now| earlier.rates(then, now))
                .unwrap_or_else(|| ("-".into(), "-".into()));
            row.extend([received, sent]);
        }
        rows.push(row);
    }
    out.push('\n');
    table(&mut out, &rows);
    out
}

/// How our lighthouses answer our Reports: how many acknowledged one
/// lately (within two intervals), and where they saw us. `None` if we send
/// none.
fn reports(status: &Status) -> Option<String> {
    let interval = status.node.report_interval?;
    let lighthouses: Vec<&PeerStatus> = status.peers.iter().filter(|p| p.lighthouse).collect();
    if lighthouses.is_empty() {
        return None;
    }
    let lately = lighthouses
        .iter()
        .filter(|p| p.report_acknowledged.is_some_and(|ago| ago <= 2 * interval))
        .count();
    let mut line = format!(
        "acknowledged by {lately} of {} lighthouse{}",
        lighthouses.len(),
        if lighthouses.len() == 1 { "" } else { "s" }
    );
    let mut seen: Vec<SocketAddr> = lighthouses
        .iter()
        .filter_map(|p| p.seen_as.as_deref()?.parse().ok())
        .collect();
    seen.sort();
    seen.dedup();
    if !seen.is_empty() {
        let addrs: Vec<String> = seen.iter().map(ToString::to_string).collect();
        let _ = write!(line, ", seen as {}", addrs.join(", "));
        // the same address with other ports: a NAT that maps each
        // destination on its own, which hole punching can't get through
        if seen.windows(2).any(|w| w[0].ip() == w[1].ip()) {
            line.push_str(" (the NAT changes our port per destination)");
        }
    }
    Some(line)
}

/// A peer's connections in conntrack, a line each.
pub fn conntrack(conntrack: &ConntrackStatus) -> String {
    let mut out = String::new();
    let n = conntrack.connections.len();
    let _ = writeln!(
        out,
        "{} connection{} with {}",
        n,
        if n == 1 { "" } else { "s" },
        conntrack.peer
    );
    if n == 0 {
        return out;
    }
    let mut rows = vec![
        [
            "PROTO",
            "LOCAL",
            "REMOTE",
            "OPENED BY",
            "STATE",
            "IDLE",
            "EXPIRES",
            "RULE",
        ]
        .map(String::from),
    ];
    for c in &conntrack.connections {
        let local = match c.id {
            Some(id) => format!("{} (id {id})", c.local),
            None => c.local.clone(),
        };
        rows.push([
            c.protocol.clone(),
            local,
            c.remote.clone(),
            c.opened_by.clone(),
            c.state.clone(),
            duration(c.idle),
            format!("in {}", duration(c.expires_in)),
            c.rule.clone(),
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
    add(
        "report",
        peer.report_acknowledged.map(|secs| {
            let seen = peer
                .seen_as
                .as_ref()
                .map_or(String::new(), |a| format!(", seen as {a}"));
            format!("acknowledged {}{seen}", ago(secs))
        }),
    );
    add("up", peer.up_for.map(duration));
    let traffic = peer.traffic.unwrap_or_default();
    let direction = |bytes_: u64, packets: u64, last: Option<u64>| {
        let last = last.map_or(String::new(), |t| format!(", the last {}", ago(t)));
        format!("{} in {packets} packets{last}", bytes(bytes_))
    };
    add(
        "received",
        peer.traffic.map(|_| {
            direction(
                traffic.received_bytes,
                traffic.received_packets,
                peer.received_ago,
            )
        }),
    );
    add(
        "sent",
        peer.traffic
            .map(|_| direction(traffic.sent_bytes, traffic.sent_packets, peer.sent_ago)),
    );
    let (dropped_in, dropped_out) = (
        traffic.firewall_dropped_received,
        traffic.firewall_dropped_sent,
    );
    add(
        "firewall",
        (dropped_in + dropped_out > 0)
            .then(|| format!("dropped {dropped_in} received, {dropped_out} outgoing packets")),
    );
    let width = lines.iter().map(|(k, _)| k.len()).max().unwrap_or(0) + 1;
    let mut out = String::new();
    for (key, value) in lines {
        let _ = writeln!(out, "{:width$} {value}", format!("{key}:"));
    }
    out
}

/// Counters that aren't drops (or only expected ones): left out of the
/// overview's sum.
const RECEIVE_NOT_DROPS: &[&str] = &[
    "delivered",
    "zone_replies",
    "coalesced",
    "early",
    "punches",
    "relayed",
    "rejected",
    "ce_marked",
    "relay_too_big",
    "reassembled",
];
/// Also left out: what the kernel sends on its own, from link-local
/// addresses (`bad_source`) and to multicast ones (`not_unicast`), e.g.
/// router solicitations, which no peer takes anyway.
const SEND_NOT_DROPS: &[&str] = &[
    "sent",
    "pending",
    "fragmented",
    "rejected",
    "bad_source",
    "not_unicast",
    "resolver",
];

/// A counter struct's fields (sorted by name), from its JSON.
fn fields(counters: &impl serde::Serialize) -> Vec<(String, u64)> {
    match serde_json::to_value(counters) {
        Ok(serde_json::Value::Object(map)) => map
            .into_iter()
            .filter_map(|(k, v)| Some((k, v.as_u64()?)))
            .collect(),
        _ => Vec::new(),
    }
}

/// Packets dropped on the way in and out (see `RECEIVE_NOT_DROPS`).
fn dropped(status: &Status) -> (u64, u64) {
    let sum = |counters: Vec<(String, u64)>, not: &[&str]| {
        counters
            .iter()
            .filter(|(k, _)| !not.contains(&k.as_str()))
            .map(|(_, v)| v)
            .sum::<u64>()
    };
    let c = &status.counters;
    let w = &c.websocket;
    (
        sum(fields(&c.receive), RECEIVE_NOT_DROPS) + c.tun_errors + w.receive_dropped,
        sum(fields(&c.send), SEND_NOT_DROPS) + c.udp_errors + w.send_dropped + w.queue_dropped,
    )
}

/// All counters that aren't 0, by section.
pub fn counters(status: &Status) -> String {
    let c = &status.counters;
    let h = &c.handshakes;
    let named = |pairs: &[(&str, u64)]| -> Vec<(String, u64)> {
        pairs.iter().map(|&(k, v)| (k.to_string(), v)).collect()
    };
    let sections = [
        ("receive", fields(&c.receive)),
        ("send", fields(&c.send)),
        (
            "UDP",
            named(&[("sent", c.udp_sent), ("errors", c.udp_errors)]),
        ),
        (
            "TUN",
            named(&[("written", c.tun_written), ("errors", c.tun_errors)]),
        ),
        ("WebSocket", fields(&c.websocket)),
        (
            "conntrack",
            named(&[
                ("entries", c.conntrack.entries),
                ("max", c.conntrack.max),
                ("full", c.conntrack.full),
            ]),
        ),
        (
            "handshakes",
            named(&[
                ("started", h.started),
                ("established", h.established),
                ("cookies_sent", h.cookies_sent),
            ]),
        ),
        (
            "handshakes failed",
            h.failed.iter().map(|(k, &v)| (k.clone(), v)).collect(),
        ),
        (
            "handshakes refused",
            h.refused.iter().map(|(k, &v)| (k.clone(), v)).collect(),
        ),
    ];
    let mut out = String::new();
    for (name, counters) in sections {
        let shown: Vec<_> = counters.into_iter().filter(|(_, v)| *v != 0).collect();
        if shown.is_empty() {
            continue;
        }
        let width = shown.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
        let _ = writeln!(out, "{name}:");
        for (k, v) in shown {
            let _ = writeln!(out, "  {k:width$}  {v}");
        }
    }
    out.push_str("(counters that are 0 are left out)\n");
    out
}

/// The resolver's zones (the bundle's accepted ones included), and its
/// counters.
pub fn dns(status: &Status) -> String {
    let Some(dns) = &status.dns else {
        return "no DNS resolver ([dns] resolver is off)\n".into();
    };
    let mut out = String::new();
    if dns.zones.is_empty() {
        out.push_str("no zones with servers of their own\n");
    } else {
        let mut rows = vec![vec![
            "ZONES".to_string(),
            "SERVERS".to_string(),
            "FALLBACK".to_string(),
        ]];
        for zone in &dns.zones {
            let servers: Vec<String> = zone
                .servers
                .iter()
                .map(|s| match s.overlay {
                    true => format!("{} (overlay)", s.address),
                    false => s.address.clone(),
                })
                .collect();
            rows.push(vec![
                printable(&zone.zones.join(", ")),
                servers.join(", "),
                if zone.fallback { "yes" } else { "no" }.into(),
            ]);
        }
        table(&mut out, &rows);
    }
    let shown: Vec<_> = fields(&dns.counters)
        .into_iter()
        .filter(|(_, v)| *v != 0)
        .collect();
    if !shown.is_empty() {
        out.push_str("\nqueries:\n");
        let width = shown.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
        for (k, v) in shown {
            let _ = writeln!(out, "  {k:width$}  {v}");
        }
    }
    out
}

/// The firewall rules with what they let through, each way, and what was
/// dropped.
pub fn firewall(status: &Status) -> String {
    let f = &status.firewall;
    let c = &status.counters;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "counted since the rules were loaded, {} ago; replies passed through conntrack",
        duration(f.since)
    );
    let row = |label: &str, counts: &RuleCounts| {
        [
            label.to_string(),
            counts.packets.to_string(),
            bytes(counts.bytes),
            counts.reply_packets.to_string(),
            bytes(counts.reply_bytes),
        ]
    };
    let section = |out: &mut String,
                   direction: &str,
                   rules: &[crate::controlplane::status::RuleStatus],
                   implicit: (&str, &RuleCounts),
                   earlier: &RuleCounts,
                   (dropped, rejected): (u64, u64)| {
        let mut rows =
            vec![[direction, "PACKETS", "BYTES", "REPLIES", "REPLY BYTES"].map(String::from)];
        rows.extend(rules.iter().map(|r| row(&r.rule, &r.counts)));
        rows.push(row(implicit.0, implicit.1));
        rows.push(row("(opened before the reload)", earlier));
        out.push('\n');
        table(out, &rows);
        let _ = write!(
            out,
            "not allowed: {dropped} packets dropped since the start"
        );
        if rejected > 0 {
            let _ = write!(out, ", {rejected} of them answered (rejected)");
        }
        out.push('\n');
    };
    section(
        &mut out,
        "INBOUND",
        &f.inbound,
        ("(no rule needed)", &f.implicit_inbound),
        &f.earlier_inbound,
        (c.receive.firewall, c.receive.rejected),
    );
    let implicit = if f.open_outbound {
        "(no rule needed: no outbound rules)"
    } else {
        "(no rule needed)"
    };
    section(
        &mut out,
        "OUTBOUND",
        &f.outbound,
        (implicit, &f.implicit_outbound),
        &f.earlier_outbound,
        (c.send.firewall, c.send.rejected),
    );
    if c.conntrack.full > 0 {
        let _ = writeln!(
            out,
            "\nconntrack was full for {} of the dropped packets",
            c.conntrack.full
        );
    }
    out
}

/// A lighthouse's records: a line per node.
pub fn hostmap(hostmap: &Hostmap) -> String {
    if !hostmap.lighthouse {
        return "not a lighthouse (am_lighthouse = false)\n".into();
    }
    if hostmap.nodes.is_empty() {
        return "no nodes have reported\n".into();
    }
    let mut rows = vec![["NODE", "NAME", "ADDRESSES", "RELAYS", "EXPIRES IN"].map(String::from)];
    for node in &hostmap.nodes {
        let list = |items: &[String]| list(items).unwrap_or_else(|| "-".into());
        rows.push([
            node.address.clone(),
            node.name.clone().unwrap_or_else(|| "-".into()),
            list(&node.addresses),
            list(&node.relays),
            duration(node.expires_in),
        ]);
    }
    let mut out = String::new();
    table(&mut out, &rows);
    out
}

/// A relay's registrations and connections.
pub fn relay(relay: &RelayStatus) -> String {
    if !relay.relay {
        return "not a relay (am_relay = false)\n".into();
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "forwarded {} datagrams, dropped {}",
        relay.forwarded, relay.dropped
    );
    if relay.registered.is_empty() {
        out.push_str("\nno nodes are registered\n");
    } else {
        let mut rows = vec![["REGISTERED", "NAME", "LAST REGISTRATION"].map(String::from)];
        for node in &relay.registered {
            rows.push([
                node.address.clone(),
                node.name.clone().unwrap_or_else(|| "-".into()),
                ago(node.registered_ago),
            ]);
        }
        out.push('\n');
        table(&mut out, &rows);
    }
    if !relay.connections.is_empty() {
        let mut rows = vec![["FROM", "TO", "IDLE"].map(String::from)];
        for c in &relay.connections {
            rows.push([c.from.clone(), c.to.clone(), duration(c.idle)]);
        }
        out.push('\n');
        table(&mut out, &rows);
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

/// Bytes in decimal units, three significant digits.
fn bytes(n: u64) -> String {
    if n < 1000 {
        return format!("{n} B");
    }
    scaled(n as f64, &["kB", "MB", "GB", "TB", "PB", "EB"])
}

/// Bits per second, in decimal units.
fn rate(bits: f64) -> String {
    if bits < 999.5 {
        return format!("{bits:.0} bit/s");
    }
    scaled(bits, &["kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"])
}

/// At least 1000, with three significant digits in the largest of
/// `units` (from 1000 up) that keeps it at least 1.
fn scaled(n: f64, units: &[&str]) -> String {
    let mut value = n / 1000.0;
    let mut unit = 0;
    while value >= 999.5 && unit + 1 < units.len() {
        value /= 1000.0;
        unit += 1;
    }
    let digits = if value < 9.995 {
        2
    } else if value < 99.95 {
        1
    } else {
        0
    };
    format!("{value:.digits$} {}", units[unit])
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
fn table<R: AsRef<[String]>>(out: &mut String, rows: &[R]) {
    let columns = rows.iter().map(|r| r.as_ref().len()).max().unwrap_or(0);
    let mut widths = vec![0; columns];
    for row in rows {
        for (w, cell) in widths.iter_mut().zip(row.as_ref()) {
            *w = (*w).max(cell.chars().count());
        }
    }
    for row in rows {
        let row = row.as_ref();
        let mut line = String::new();
        for (i, (cell, &w)) in row.iter().zip(&widths).enumerate() {
            if i + 1 == row.len() {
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
    use crate::{
        controlplane::status::{
            Counters, FirewallStatus, GatewayStatus, HandshakeCounters, NodeInfo, RuleStatus,
            Traffic,
        },
        dataplane::{rx::RxStats, tx::TxStats},
    };

    fn status() -> Status {
        Status {
            routes: Vec::new(),
            dns: None,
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
            traffic: Traffic {
                received_bytes: 1_234_567,
                sent_bytes: 999,
                ..Traffic::default()
            },
            counters: Counters {
                receive: RxStats {
                    delivered: 1000,
                    firewall: 3,
                    rejected: 1,
                    auth_failed: 1,
                    ..RxStats::default()
                },
                send: TxStats {
                    sent: 3,
                    not_unicast: 5,
                    ..TxStats::default()
                },
                udp_errors: 2,
                handshakes: HandshakeCounters {
                    started: 2,
                    failed: [("no answer".to_string(), 1)].into(),
                    ..HandshakeCounters::default()
                },
                ..Counters::default()
            },
            firewall: FirewallStatus {
                since: 90,
                inbound: vec![RuleStatus {
                    rule: "icmp".into(),
                    counts: RuleCounts {
                        packets: 3,
                        bytes: 252,
                        reply_packets: 3,
                        reply_bytes: 252,
                    },
                }],
                open_outbound: true,
                implicit_outbound: RuleCounts {
                    packets: 10,
                    bytes: 15_000,
                    reply_packets: 8,
                    reply_bytes: 640,
                },
                ..FirewallStatus::default()
            },
            reloaded: None,
            reload_failed: None,
            enrollment: None,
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
                    traffic: Some(Traffic {
                        received_packets: 1000,
                        received_bytes: 1_234_567,
                        sent_packets: 3,
                        sent_bytes: 999,
                        ..Traffic::default()
                    }),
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
            super::overview(&status(), 86_400 * 9, None),
            "\
weft 1.0.0, up 2h 3m
node:        alice (fd00::1/64)
certificate: abababababababababababababababababababababababababababababababab
expires:     1970-01-11 00:00:00 UTC (in 1d 0h)
serves as:   lighthouse
traffic:     received 1.23 MB, sent 999 B
dropped:     4 received, 2 sent packets (see `weft status counters`)
handshakes:  1 failed (see `weft status counters`)

PEER     NAME       STATE  PATH              UP      RECEIVED  SENT
fd00::2  bob        up     203.0.113.5:4242  10m 0s  1.23 MB   999 B
fd00::9  - (relay)  down   -                 -       -         -
"
        );
    }

    #[test]
    fn psk() {
        let mut status = status();
        status.node.psk = Some("0123456789abcdef".into());
        // one peer used it, one didn't (e.g. an enrolled device), one is down
        status.peers[0].psk = Some(true);
        status.peers.push(PeerStatus {
            address: "fd00::3".into(),
            state: PeerState::Up,
            psk: Some(false),
            ..PeerStatus::default()
        });
        let text = super::overview(&status, 86_400 * 9, None);
        assert!(
            text.contains("psk:         0123456789abcdef (used with 1 of 2 peers)\n"),
            "{text}"
        );
        status.node.require_psk = true;
        status.peers.pop();
        let text = super::overview(&status, 86_400 * 9, None);
        assert!(
            text.contains("psk:         0123456789abcdef (required, used with 1 of 1 peer)\n"),
            "{text}"
        );
        // without a PSK, no line
        assert!(!super::overview(&self::status(), 86_400 * 9, None).contains("psk:"));
    }

    #[test]
    fn enrollment() {
        use crate::controlplane::status::{
            EnrollmentStatus, NoticeStatus, OfferedDestination, OfferedRoute, OfferedZone,
            RouteState,
        };
        let gateway = |address: &str, active, state| GatewayStatus {
            address: address.into(),
            active,
            state,
        };
        let status = Status {
            enrollment: Some(EnrollmentStatus {
                server: "https://enroll.example.com".into(),
                bundle_expires: 86_400 * 8,
                sign_in: true,
                machine: true,
                notices: vec![
                    NoticeStatus {
                        id: 1,
                        time: 86_400,
                        text: "New device phone joined\x1b[2J".into(),
                    },
                    NoticeStatus {
                        id: 2,
                        time: 86_400 * 2,
                        text: "Bye".into(),
                    },
                ],
                routes: vec![
                    OfferedRoute {
                        prefix: "10.77.0.0/16".into(),
                        via: "fd00::1".into(),
                        backups: Vec::new(),
                        state: RouteState::Undecided,
                        public: false,
                        reason: None,
                    },
                    OfferedRoute {
                        prefix: "8.8.8.0/24".into(),
                        via: "fd00::1".into(),
                        backups: vec!["fd00::2".into()],
                        state: RouteState::Accepted,
                        public: true,
                        reason: None,
                    },
                ],
                segments: [
                    ("friends", RouteState::Accepted),
                    ("tv 2", RouteState::Undecided),
                ]
                .map(|(segment, state)| OfferedDestination {
                    segment: segment.into(),
                    destination: "224.0.0.167:53317".into(),
                    state,
                    reason: None,
                })
                .into(),
                zones: vec![
                    OfferedZone {
                        zone: "internal".into(),
                        servers: vec!["fd00::1".into(), "fd00::2".into()],
                        state: RouteState::Undecided,
                        public: false,
                        reason: None,
                    },
                    OfferedZone {
                        zone: "example.org".into(),
                        servers: vec!["10.0.0.53".into()],
                        state: RouteState::LeftOut,
                        public: true,
                        reason: Some("the configuration has it itself".into()),
                    },
                ],
                ..Default::default()
            }),
            routes: vec![RouteStatus {
                prefix: "8.8.8.0/24".into(),
                gateways: vec![
                    gateway("fd00::1", false, GatewayState::Failed),
                    gateway("fd00::2", true, GatewayState::Up),
                ],
            }],
            peers: vec![],
            ..status()
        };
        let text = super::overview(&status, 86_400 * 9, None);
        assert!(text.contains(
            "\
enrollment:  https://enroll.example.com
             the network's configuration expired 1970-01-09 00:00:00 UTC: the server hasn't been reached for days
             wants you to sign in again to stay in the network: weft reauth
             a machine: that server manages its firewall, routes and DNS zones
notices:     1970-01-02 00:00:00 UTC  New device phone joined [2J
             1970-01-03 00:00:00 UTC  Bye
routes:      10.77.0.0/16 via fd00::1: not used until accepted: weft accept 10.77.0.0/16 (or weft reject)
             8.8.8.0/24 via fd00::1, then fd00::2, public addresses: used
segments:    friends, 224.0.0.167:53317: used
             tv 2, 224.0.0.167:53317: not used until accepted: weft accept 'tv 2=224.0.0.167:53317' (or weft reject)
dns zones:   internal via fd00::1, fd00::2: not used until accepted: weft accept internal (or weft reject)
             example.org via 10.0.0.53, public names: left out: the configuration has it itself
gateways:    8.8.8.0/24 via fd00::1 (not responding), fd00::2 (used)
"
        ), "{text}");
    }

    #[test]
    fn connections() {
        use crate::controlplane::status::Connection;
        let mut conntrack = ConntrackStatus {
            peer: "fd00::2".into(),
            connections: vec![
                Connection {
                    protocol: "tcp".into(),
                    local: "[fd00::1]:22".into(),
                    remote: "[fd00::2]:40000".into(),
                    id: None,
                    opened_by: "peer".into(),
                    state: "established".into(),
                    rule: "tcp port 22".into(),
                    idle: 5,
                    expires_in: 595,
                },
                Connection {
                    protocol: "icmpv6".into(),
                    local: "fd00::1".into(),
                    remote: "fd00::2".into(),
                    id: Some(7),
                    opened_by: "us".into(),
                    state: "answered".into(),
                    rule: "implicit".into(),
                    idle: 1,
                    expires_in: 29,
                },
            ],
        };
        assert_eq!(
            super::conntrack(&conntrack),
            "\
2 connections with fd00::2

PROTO   LOCAL           REMOTE           OPENED BY  STATE        IDLE  EXPIRES    RULE
tcp     [fd00::1]:22    [fd00::2]:40000  peer       established  5s    in 9m 55s  tcp port 22
icmpv6  fd00::1 (id 7)  fd00::2          us         answered     1s    in 29s     implicit
"
        );
        conntrack.connections.clear();
        assert_eq!(super::conntrack(&conntrack), "0 connections with fd00::2\n");
    }

    #[test]
    fn addresses_and_reports() {
        let mut status = status();
        status.node.listen = Some("[::]:4242".into());
        status.node.advertised = vec!["203.0.113.1:4242".into()];
        status.node.report_interval = Some(10);
        status.peers[0].lighthouse = true;
        status.peers[1].lighthouse = true;
        let text = |status: &Status| super::overview(status, 86_400 * 9, None);
        assert!(text(&status).contains(
            "\
listen:      [::]:4242
advertised:  203.0.113.1:4242
reports:     acknowledged by 0 of 2 lighthouses
"
        ));
        status.peers[0].report_acknowledged = Some(3);
        status.peers[0].seen_as = Some("198.51.100.7:4242".into());
        status.peers[1].report_acknowledged = Some(25);
        status.peers[1].seen_as = Some("198.51.100.7:61000".into());
        assert!(text(&status).contains(
            "reports:     acknowledged by 1 of 2 lighthouses, seen as 198.51.100.7:4242, \
             198.51.100.7:61000 (the NAT changes our port per destination)\n"
        ));
        let peer = super::peer(&status.peers[0], 0);
        assert!(
            peer.contains("report:    acknowledged 3s ago, seen as 198.51.100.7:4242\n"),
            "{peer}"
        );
        // without Reports, no line
        status.node.report_interval = None;
        assert!(!text(&status).contains("reports:"));
    }

    #[test]
    fn reloads() {
        let mut status = status();
        status.reloaded = Some(3600);
        status.reload_failed = Some(crate::controlplane::status::ReloadFailure {
            ago: 60,
            error: "TOML parse error at line 1\n  |\n1 | x\n".into(),
        });
        let text = super::overview(&status, 86_400 * 9, None);
        assert!(text.contains(
            "\
serves as:   lighthouse
reloaded:    1h 0m ago
reload:      failed 1m 0s ago: TOML parse error at line 1
               |
             1 | x
traffic:"
        ));
    }

    #[test]
    fn rates_while_watching() {
        let then = status();
        let mut now = then.clone();
        now.traffic.received_bytes += 1_000_000;
        now.peers[0].traffic.as_mut().unwrap().received_bytes += 250_000_000;
        let mut then = then;
        // The relay wasn't there before, so has no rates.
        then.peers.pop();
        let text = super::overview(
            &now,
            86_400 * 9,
            Some(&Earlier {
                status: &then,
                secs: 2.0,
            }),
        );
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            lines.contains(&"traffic:     received 2.23 MB (4.00 Mbit/s), sent 999 B (0 bit/s)")
        );
        assert_eq!(
            &lines[lines.len() - 3..],
            [
                "PEER     NAME       STATE  PATH              UP      RECEIVED  SENT   RX/S         TX/S",
                "fd00::2  bob        up     203.0.113.5:4242  10m 0s  251 MB    999 B  1.00 Gbit/s  0 bit/s",
                "fd00::9  - (relay)  down   -                 -       -         -      -            -",
            ]
        );
        assert_eq!(rate(999.4), "999 bit/s");
        assert_eq!(rate(999.6), "1.00 kbit/s");
        assert_eq!(rate(12_345_678.0), "12.3 Mbit/s");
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
received:  1.23 MB in 1000 packets, the last 1s ago
sent:      999 B in 3 packets, the last 0s ago
"
        );
        let mut dropping = bob.clone();
        dropping.traffic.as_mut().unwrap().firewall_dropped_received = 4;
        assert!(
            super::peer(&dropping, 0)
                .ends_with("firewall:  dropped 4 received, 0 outgoing packets\n")
        );
    }

    #[test]
    fn all_counters() {
        assert_eq!(
            counters(&status()),
            "\
receive:
  auth_failed  1
  delivered    1000
  firewall     3
  rejected     1
send:
  not_unicast  5
  sent         3
UDP:
  errors  2
handshakes:
  started  2
handshakes failed:
  no answer  1
(counters that are 0 are left out)
"
        );
    }

    #[test]
    fn dns_zones_and_counters() {
        use crate::controlplane::status::{DnsCounters, DnsStatus, ZoneServerStatus, ZoneStatus};
        let mut status = status();
        assert_eq!(dns(&status), "no DNS resolver ([dns] resolver is off)\n");
        let server = |address: &str, overlay| ZoneServerStatus {
            address: address.into(),
            overlay,
        };
        status.dns = Some(DnsStatus {
            zones: vec![
                ZoneStatus {
                    zones: vec!["corp.example".into(), "10.in-addr.arpa".into()],
                    servers: vec![server("fd42::53", true), server("192.0.2.53", false)],
                    fallback: false,
                },
                ZoneStatus {
                    zones: vec!["lab".into()],
                    servers: vec![server("10.0.0.53", true)],
                    fallback: true,
                },
            ],
            counters: DnsCounters {
                queries: 12,
                zone_answers: 4,
                upstream_answers: 7,
                fallbacks: 2,
                servfail: 1,
                ..DnsCounters::default()
            },
        });
        assert_eq!(
            dns(&status),
            "\
ZONES                          SERVERS                         FALLBACK
corp.example, 10.in-addr.arpa  fd42::53 (overlay), 192.0.2.53  no
lab                            10.0.0.53 (overlay)             yes

queries:
  fallbacks         2
  queries           12
  servfail          1
  upstream_answers  7
  zone_answers      4
"
        );
        assert!(
            super::overview(&status, 0, None)
                .contains("dns:         resolver, 3 zones (see `weft status dns`)")
        );
    }

    #[test]
    fn firewall_rules() {
        assert_eq!(
            firewall(&status()),
            "\
counted since the rules were loaded, 1m 30s ago; replies passed through conntrack

INBOUND                     PACKETS  BYTES  REPLIES  REPLY BYTES
icmp                        3        252 B  3        252 B
(no rule needed)            0        0 B    0        0 B
(opened before the reload)  0        0 B    0        0 B
not allowed: 3 packets dropped since the start, 1 of them answered (rejected)

OUTBOUND                             PACKETS  BYTES    REPLIES  REPLY BYTES
(no rule needed: no outbound rules)  10       15.0 kB  8        640 B
(opened before the reload)           0        0 B      0        0 B
not allowed: 0 packets dropped since the start
"
        );
    }

    #[test]
    fn hostmap_and_relay() {
        use crate::controlplane::status::{HostmapEntry, Registered, RelayConnection};
        assert_eq!(
            hostmap(&Hostmap::default()),
            "not a lighthouse (am_lighthouse = false)\n"
        );
        let map = Hostmap {
            lighthouse: true,
            nodes: vec![
                HostmapEntry {
                    address: "fd00::2".into(),
                    name: Some("bob".into()),
                    addresses: vec!["203.0.113.5:4242".into(), "10.0.0.2:4242".into()],
                    relays: vec!["fd00::9".into()],
                    expires_in: 25,
                },
                HostmapEntry {
                    address: "fd00::3".into(),
                    addresses: vec!["198.51.100.7:4242".into()],
                    expires_in: 3,
                    ..HostmapEntry::default()
                },
            ],
        };
        assert_eq!(
            hostmap(&map),
            "\
NODE     NAME  ADDRESSES                        RELAYS   EXPIRES IN
fd00::2  bob   203.0.113.5:4242, 10.0.0.2:4242  fd00::9  25s
fd00::3  -     198.51.100.7:4242                -        3s
"
        );
        let status = RelayStatus {
            relay: true,
            registered: vec![Registered {
                address: "fd00::3".into(),
                name: Some("carol".into()),
                registered_ago: 4,
            }],
            connections: vec![RelayConnection {
                from: "fd00::2".into(),
                to: "fd00::3".into(),
                idle: 0,
            }],
            forwarded: 1234,
            dropped: 2,
        };
        assert_eq!(
            relay(&status),
            "\
forwarded 1234 datagrams, dropped 2

REGISTERED  NAME   LAST REGISTRATION
fd00::3     carol  4s ago

FROM     TO       IDLE
fd00::2  fd00::3  0s
"
        );
    }

    #[test]
    fn byte_counts() {
        assert_eq!(bytes(0), "0 B");
        assert_eq!(bytes(999), "999 B");
        assert_eq!(bytes(1000), "1.00 kB");
        assert_eq!(bytes(12_345), "12.3 kB");
        assert_eq!(bytes(999_499), "999 kB");
        assert_eq!(bytes(999_500), "1.00 MB");
        assert_eq!(bytes(23_870_000_000), "23.9 GB");
        assert_eq!(bytes(u64::MAX), "18.4 EB");
    }

    #[test]
    fn durations() {
        assert_eq!(duration(0), "0s");
        assert_eq!(duration(61), "1m 1s");
        assert_eq!(duration(3 * 3600 + 120), "3h 2m");
        assert_eq!(duration(2 * 86_400 + 3600 * 5 + 7), "2d 5h");
    }

    /// Commands to copy only name what's valid: the text comes from the
    /// node, and ends up in a root shell.
    #[test]
    fn commands_only_with_valid_names() {
        use crate::controlplane::status::{
            OfferedDestination, OfferedRoute, OfferedZone, RouteState,
        };
        let line = |zone: &str| {
            zone_line(&OfferedZone {
                zone: zone.into(),
                servers: vec!["fd00::1".into()],
                state: RouteState::Undecided,
                public: false,
                reason: None,
            })
        };
        assert!(line("corp.example").contains(": weft accept corp.example (or"));
        assert!(!line("$(id)").contains("weft accept"));
        let line = |prefix: &str| {
            route_line(&OfferedRoute {
                prefix: prefix.into(),
                via: "fd00::1".into(),
                backups: Vec::new(),
                state: RouteState::Rejected,
                public: false,
                reason: None,
            })
        };
        assert!(line("10.0.0.0/8").contains("(weft accept 10.0.0.0/8 to use it)"));
        assert!(!line("10.0.0.0/8;id").contains("weft accept"));
        let line = |segment: &str| {
            segment_line(&OfferedDestination {
                segment: segment.into(),
                destination: "224.0.0.167:53317".into(),
                state: RouteState::Undecided,
                reason: None,
            })
        };
        assert!(line("my friends").contains(": weft accept 'my friends=224.0.0.167:53317' (or"));
        assert!(!line("a';id;'").contains("weft accept"));
    }
}
