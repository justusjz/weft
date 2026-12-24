//! Segments in the control thread (see "Segments" in docs/wire-format.md):
//! our segments' members as the lighthouses tell us, for the data plane;
//! and as a lighthouse, who is in which segment.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::Ipv6Addr,
    time::{Duration, Instant},
};

use crate::{
    controlplane::{cert::Tbs, message::Message},
    dataplane::multicast::{Configured, Forward, MAX_MEMBERS, MAX_NODES, Segment, Segments},
};

use super::{Control, REPORTS_UNTIL_EXPIRY};

/// A lighthouse warns about a segment with too many members at most this
/// often.
const OVERFLOW_WARNING_INTERVAL: Duration = Duration::from_secs(600);

/// One of our segments: what it forwards, and its other members with the
/// lighthouses that list them, and when each last did.
#[derive(Debug, Default)]
pub(super) struct OurSegment {
    forward: Vec<Forward>,
    open: bool,
    members: BTreeMap<Ipv6Addr, BTreeMap<Ipv6Addr, Instant>>,
}

impl OurSegment {
    /// How many of the members only `lighthouse`'s word (or other
    /// lighthouses') stands for: those it lists, without the ones in
    /// `confirmed`.
    fn share(&self, lighthouse: Ipv6Addr, confirmed: &BTreeSet<Ipv6Addr>) -> usize {
        let members = self.members.iter();
        let listed =
            members.filter(|(m, by)| by.contains_key(&lighthouse) && !confirmed.contains(m));
        listed.count()
    }
}

/// The segment state of the control thread.
#[derive(Debug, Default)]
pub(super) struct SegmentState {
    configured: Vec<Configured>,
    /// Those our certificate lists too.
    ours: BTreeMap<String, OurSegment>,
    /// As a lighthouse: who reported, by the segments their certificates
    /// list. Entries go stale when a node stops reporting, or renews its
    /// certificate with other segments; they're checked and dropped when
    /// a segment is queried.
    index: HashMap<String, HashSet<Ipv6Addr>>,
    /// As a lighthouse: when we last warned about a segment with too many
    /// members.
    warned: HashMap<String, Instant>,
}

impl Control<'_, '_> {
    /// The certificate a peer's tunnels have, the newest if they differ.
    pub(super) fn peer_tbs(&self, peer: Ipv6Addr) -> Option<&Tbs> {
        self.peers
            .get(&peer)?
            .tunnels
            .iter()
            .map(|t| t.peer_certificate.tbs())
            .max_by_key(|tbs| tbs.issued_at)
    }

    /// Take the configured segments (at startup and on reloads, also when
    /// our certificate changed): those our certificate lists are ours.
    /// Members we know stay, for the segments that do.
    pub(super) fn configure_segments(&mut self, configured: Vec<Configured>) {
        let tbs = self.identity.certificate.tbs();
        let mut ours = BTreeMap::new();
        for Configured {
            name,
            forward,
            open,
        } in &configured
        {
            if !tbs.segments.contains(name) {
                log::warn!(
                    segment = name.as_str();
                    "configured segment isn't in our certificate: ignored"
                );
                continue;
            }
            let addressing = &self.shared.addressing;
            let (forward, unicast): (Vec<Forward>, Vec<Forward>) =
                forward.iter().partition(|f| !addressing.is_unicast(f.addr));
            for f in unicast {
                log::warn!(
                    segment = name.as_str(), forward:% = f;
                    "neither a multicast address nor a broadcast address of our networks: ignored"
                );
            }
            let members = self
                .segments
                .ours
                .remove(name)
                .map(|s| s.members)
                .unwrap_or_default();
            ours.insert(
                name.clone(),
                OurSegment {
                    forward,
                    open: *open,
                    members,
                },
            );
        }
        if !ours.is_empty() && !self.reports_to_lighthouses() {
            log::warn!(
                "segments need lighthouses we report to (report_interval): \
                 they list the segments' members"
            );
        }
        self.segments.configured = configured;
        self.segments.ours = ours;
        self.publish_segments();
    }

    /// Tell the data plane our segments and their members, if they changed.
    fn publish_segments(&self) {
        let segments = Segments(
            self.segments
                .ours
                .iter()
                .map(|(name, s)| Segment {
                    name: name.as_str().into(),
                    forward: s.forward.clone(),
                    open: s.open,
                    members: s.members.keys().copied().collect(),
                })
                .collect(),
        );
        if **self.shared.addressing.segments() != segments {
            self.shared.addressing.set_segments(segments);
        }
    }

    /// Ask `lighthouse` for our segments' members: with every Report.
    pub(super) fn query_segments(&mut self, lighthouse: Ipv6Addr, now: Instant) {
        let names: Vec<String> = self.segments.ours.keys().cloned().collect();
        for segment in names {
            self.send_message(lighthouse, &Message::SegmentQuery { segment }, now);
        }
    }

    /// The answer of `lighthouse`: members it knows are added. Without
    /// room, a new one replaces a member whose certificate (of a tunnel to
    /// it) doesn't list the segment, or else one of the lighthouse that
    /// lists the most members we have no certificate for, if those are at
    /// least two more than this lighthouse's (so that two lighthouses don't
    /// keep replacing each other's). Never a member whose certificate lists
    /// the segment: a lighthouse that makes members up can't keep out those
    /// the others list, and loses the places it took as tunnels to the real
    /// members come up.
    pub(super) fn segment_answer(
        &mut self,
        lighthouse: Ipv6Addr,
        segment: String,
        members: Vec<Ipv6Addr>,
        now: Instant,
    ) {
        let us = self.shared.our_overlay;
        let Some(ours) = self.segments.ours.get(&segment) else {
            return;
        };
        let has_segment = |member: &Ipv6Addr| {
            let tbs = self.peer_tbs(*member)?;
            Some(tbs.segments.contains(&segment))
        };
        let known = |listed: bool| -> BTreeSet<Ipv6Addr> {
            let members = ours.members.keys().copied();
            members.filter(|m| has_segment(m) == Some(listed)).collect()
        };
        let (confirmed, refuted) = (known(true), known(false));
        let Some(ours) = self.segments.ours.get_mut(&segment) else {
            return;
        };
        let mut changed = false;
        for member in members {
            if member == us {
                continue;
            }
            if let Some(by) = ours.members.get_mut(&member) {
                by.insert(lighthouse, now);
                continue;
            }
            if ours.members.len() >= MAX_MEMBERS {
                // a member counts for the lighthouse with the fewest
                // among those that list it: the one that has the least to
                // gain from making it up
                let share = ours.share(lighthouse, &confirmed);
                let weight = |by: &BTreeMap<Ipv6Addr, Instant>| {
                    let shares = by.keys().map(|&l| ours.share(l, &confirmed));
                    shares.min().unwrap_or(usize::MAX)
                };
                let others = ours
                    .members
                    .iter()
                    .filter(|&(m, by)| !confirmed.contains(m) && !by.contains_key(&lighthouse));
                let evict = others
                    .map(|(&m, by)| (refuted.contains(&m), weight(by), m))
                    .max()
                    .filter(|&(refuted, weight, _)| refuted || weight > share + 1);
                let Some((_, _, evicted)) = evict else {
                    continue;
                };
                ours.members.remove(&evicted);
            }
            ours.members
                .insert(member, BTreeMap::from([(lighthouse, now)]));
            changed = true;
        }
        if changed {
            self.publish_segments();
        }
    }

    /// Forget members no lighthouse listed for a few Reports.
    pub(super) fn expire_segment_members(&mut self, now: Instant) {
        let Some(interval) = self.lighthouse.report_interval else {
            return;
        };
        let lasts = interval * REPORTS_UNTIL_EXPIRY;
        let mut removed = false;
        for s in self.segments.ours.values_mut() {
            let before = s.members.len();
            s.members.retain(|_, by| {
                by.retain(|_, &mut seen| now < seen + lasts);
                !by.is_empty()
            });
            removed |= s.members.len() != before;
        }
        if removed {
            self.publish_segments();
        }
    }

    /// As a lighthouse: `node` reported, so it's in the segments its
    /// certificate lists.
    pub(super) fn index_segments(&mut self, node: Ipv6Addr) {
        let Some(tbs) = self.peer_tbs(node) else {
            return;
        };
        let names = tbs.segments.clone();
        for name in names {
            self.segments.index.entry(name).or_default().insert(node);
        }
    }

    /// As a lighthouse: answer `from`'s query for `segment`. The members are
    /// the nodes that report to us and whose certificates list it, `from`
    /// included; if there are more than `MAX_NODES`, the newest
    /// certificates (`issued_at`, then the lower address) win, which every
    /// lighthouse decides the same way. A node that doesn't make it in gets
    /// an empty list.
    pub(super) fn answer_segment_query(&mut self, from: Ipv6Addr, segment: String, now: Instant) {
        let Some(asker) = self.peer_tbs(from) else {
            return;
        };
        if !asker.segments.contains(&segment) {
            return;
        }
        let asker_issued = asker.issued_at;
        let mut candidates: Vec<(u64, Ipv6Addr)> = Vec::new();
        if let Some(nodes) = self.segments.index.get(&segment) {
            let mut current = HashSet::new();
            for &node in nodes {
                if node == from || !self.records.contains_key(&node) {
                    continue;
                }
                if let Some(tbs) = self.peer_tbs(node)
                    && tbs.segments.contains(&segment)
                {
                    current.insert(node);
                    candidates.push((tbs.issued_at, node));
                }
            }
            if current.len() != nodes.len() {
                current.extend(nodes.get(&from));
                if current.is_empty() {
                    self.segments.index.remove(&segment);
                } else {
                    self.segments.index.insert(segment.clone(), current);
                }
            }
        }
        candidates.push((asker_issued, from));
        let count = candidates.len();
        let nodes = rank(candidates);
        if count > MAX_NODES {
            let last = self.segments.warned.get(&segment);
            if last.is_none_or(|&t| now >= t + OVERFLOW_WARNING_INTERVAL) {
                log::warn!(
                    segment = segment.as_str(), nodes = count, max = MAX_NODES;
                    "segment has more nodes than it can take: those with the oldest \
                     certificates are left out"
                );
                self.segments.warned.insert(segment.clone(), now);
            }
        }
        let members = if nodes.contains(&from) {
            nodes.into_iter().filter(|&node| node != from).collect()
        } else {
            Vec::new()
        };
        self.send_message(from, &Message::SegmentAnswer { segment, members }, now);
    }
}

/// The nodes that are in a segment, of those whose certificates list it
/// (by `issued_at`): at most `MAX_NODES`, the newest certificates first, and
/// of those issued in the same second, the lower addresses. Every
/// lighthouse that sees the same nodes picks the same ones.
fn rank(mut candidates: Vec<(u64, Ipv6Addr)>) -> Vec<Ipv6Addr> {
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    candidates.truncate(MAX_NODES);
    candidates.into_iter().map(|(_, node)| node).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newest_certificates_win() {
        let node = |i: u16| Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, i);
        // 40 nodes, node i's certificate issued at 1000 + i, except two in
        // the same second as node 39
        let mut candidates: Vec<(u64, Ipv6Addr)> =
            (1..=40).map(|i| (1000 + u64::from(i), node(i))).collect();
        candidates[0].0 = 1039;
        candidates[1].0 = 1039;
        candidates.reverse();
        let nodes = rank(candidates.clone());
        assert_eq!(nodes.len(), MAX_NODES);
        assert_eq!(nodes[..4], [node(40), node(1), node(2), node(39)]);
        // the oldest are left out: 3 to 10
        assert!((3..=10).all(|i| !nodes.contains(&node(i))));
        assert!((11..=40).all(|i| nodes.contains(&node(i))));
        // whatever order they come in
        candidates.sort_by_key(|&(_, n)| n);
        assert_eq!(rank(candidates), nodes);
    }
}
