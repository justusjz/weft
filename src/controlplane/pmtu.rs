//! Path MTU discovery for one path of a tunnel (see "Path MTU" in
//! docs/wire-format.md), as a pure state machine without any I/O, like
//! `transport`: the control thread feeds it acknowledgements, Packet Too
//! Big hints and the time, sends the Probes it asks for, and hands the
//! limit it found to the data plane.
//!
//! All sizes are payload sizes: what a data packet carries, padding
//! included, i.e. the largest IP packet that fits. The path's datagrams
//! are larger by the data packet's overhead, and through a relay by the
//! relay's, too.
//!
//! Probing happens in rounds: a few Probes of different sizes at once, each
//! with its own sequence number, plus a small one that tells a path that's
//! down (or a peer that doesn't answer with ProbeAcks) from one that only
//! drops large packets. After a round, every size that was acknowledged
//! works, and every size that wasn't is taken to be too large; the next
//! round searches between the largest that worked and the smallest that
//! didn't, until they are close. Only then the data plane gets the new
//! limit, so the operating system isn't told one smaller size after
//! another (it keeps each for minutes).
//!
//! A new path starts optimistically at the largest size, which a single
//! round confirms on most paths. A Packet Too Big from the network (once the
//! control thread checked that it quotes one of our packets) lowers the
//! limit right away, and a round confirms it. While a tunnel carries data,
//! its path is checked again every few minutes, which also finds a larger
//! limit if the path changed.

use std::time::{Duration, Instant};

/// The smallest limit: below it, paths are taken to be broken rather than
/// small. IPv4 hosts must take 576-byte packets (UDP payload 548), minus
/// our data packet overhead.
pub const MIN_PAYLOAD: usize = 512;
/// Probes per round, besides the small one.
const PROBES_PER_ROUND: usize = 6;
/// The search stops once the largest size that worked and the smallest
/// that didn't are at most this far apart.
const GRANULARITY: usize = 16;

#[derive(Clone, Debug)]
pub struct Config {
    /// How long after a path is new its first round starts: a new tunnel
    /// is installed on both sides by then.
    pub first_round: Duration,
    /// How long a round waits for acknowledgements before there's a round
    /// trip time, and at most.
    pub round_timeout: Duration,
    /// How long a round waits at least, once there is one: three round
    /// trips, but not less than this.
    pub min_round_timeout: Duration,
    /// How often a path that carries data is checked again, and how long
    /// a Packet Too Big counts without probing.
    pub recheck: Duration,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            first_round: Duration::from_millis(200),
            round_timeout: Duration::from_secs(1),
            min_round_timeout: Duration::from_millis(100),
            recheck: Duration::from_secs(10 * 60),
        }
    }
}

/// A Probe to send: its sequence number, and the payload size to pad it
/// to (0: not padded).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    pub seq: u32,
    pub size: usize,
}

/// How a round ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoundResult {
    /// At least the small Probe was acknowledged.
    Answered,
    /// Nothing was acknowledged: the path or the peer is down, or the peer
    /// doesn't send ProbeAcks.
    Unanswered,
}

struct Round {
    /// The Probes, and whether each was acknowledged.
    probes: Vec<(Probe, bool)>,
    started: Instant,
    deadline: Instant,
}

impl Round {
    fn done(&self) -> bool {
        self.probes.iter().all(|&(_, acked)| acked)
    }
}

pub struct PathMtu {
    config: Config,
    /// The largest size worth trying: what we send at all on this path.
    max: usize,
    /// The largest size known to get through (0: none).
    lo: usize,
    /// The smallest size known not to (`max + 1`: none).
    hi: usize,
    /// What the data plane uses; `None` is optimistic: `max`.
    limit: Option<usize>,
    round: Option<Round>,
    /// When the next round is due, if one is.
    next_round: Option<Instant>,
    /// Whether the next round is a search, which runs even if the tunnel
    /// carries no data, rather than a periodic check.
    searching: bool,
    /// Whether the next round confirms the limit a Packet Too Big set.
    confirming: bool,
    /// Whether a periodic check is due, but waits for the tunnel to carry
    /// data (`poll` is called regularly anyway).
    idle: bool,
    /// Rounds that weren't answered in a row: the next one waits longer.
    backoff: Duration,
    /// Without probing: when a limit from a Packet Too Big stops counting.
    hint_until: Option<Instant>,
    /// The smoothed round trip time of the small Probes, once measured.
    rtt: Option<Duration>,
}

impl PathMtu {
    /// A new path. Its first round is due shortly (see
    /// `Config::first_round`).
    pub fn new(config: Config, max: usize, now: Instant) -> PathMtu {
        let backoff = config.round_timeout;
        let first = now + config.first_round;
        PathMtu {
            config,
            max,
            lo: 0,
            hi: max + 1,
            limit: None,
            round: None,
            next_round: Some(first),
            searching: true,
            confirming: false,
            idle: false,
            backoff,
            hint_until: None,
            rtt: None,
        }
    }

    /// How long a round waits: three round trips, within the limits.
    fn round_timeout(&self) -> Duration {
        match self.rtt {
            Some(rtt) => (rtt * 3)
                .max(self.config.min_round_timeout)
                .min(self.config.round_timeout),
            None => self.config.round_timeout,
        }
    }

    /// The limit for the data plane, if it isn't `max`.
    pub fn limit(&self) -> Option<usize> {
        self.limit.filter(|&l| l < self.max)
    }

    /// The largest size worth trying changed, e.g. a relay's own path did.
    pub fn set_max(&mut self, max: usize) {
        if max == self.max {
            return;
        }
        self.max = max;
        self.lo = self.lo.min(max);
        self.hi = self.hi.min(max + 1);
        if max > self.lo + GRANULARITY {
            // there may be more room now
            self.hi = max + 1;
        }
        self.limit = self.limit.map(|l| l.min(max));
    }

    /// When `poll` or `timeout` must be called next.
    pub fn deadline(&self) -> Option<Instant> {
        match &self.round {
            Some(round) => Some(round.deadline),
            None => self
                .next_round
                .filter(|_| !self.idle)
                .into_iter()
                .chain(self.hint_until)
                .min(),
        }
    }

    /// Start a round if one is due, with sequence numbers from `seq`.
    /// `probing` says whether the peer answers Probes at all (as far as we
    /// know), `active` whether the tunnel carried data recently: periodic
    /// checks only run then. Returns the Probes to send.
    pub fn poll(&mut self, now: Instant, probing: bool, active: bool, seq: &mut u32) -> Vec<Probe> {
        if self.hint_until.is_some_and(|t| now >= t) {
            self.hint_until = None;
            if !probing {
                // without probing, a Packet Too Big counts for a while,
                // like in the kernel's path MTU cache
                self.limit = None;
                self.lo = 0;
                self.hi = self.max + 1;
            }
        }
        if !probing {
            self.round = None;
            self.next_round = None;
            return Vec::new();
        }
        if self.round.is_some() || self.next_round.is_none_or(|t| now < t) {
            return Vec::new();
        }
        // an idle tunnel isn't checked until it carries data again
        self.idle = !self.searching && !active;
        if self.idle {
            return Vec::new();
        }
        let sizes = self.sizes();
        let mut next = || {
            let s = *seq;
            *seq = seq.wrapping_add(1);
            s
        };
        let probes: Vec<(Probe, bool)> = std::iter::once(0)
            .chain(sizes)
            .map(|size| (Probe { seq: next(), size }, false))
            .collect();
        let sent = probes.iter().map(|&(p, _)| p).collect();
        self.round = Some(Round {
            probes,
            started: now,
            deadline: now + self.round_timeout(),
        });
        self.next_round = None;
        sent
    }

    /// The sizes to probe in the next round (besides the small one).
    fn sizes(&mut self) -> Vec<usize> {
        if self.confirming {
            self.confirming = false;
            if let Some(limit) = self.limit {
                return vec![limit];
            }
        }
        if !self.searching {
            // a periodic check: start over, from the current limit and
            // the largest size
            let current = self.limit.unwrap_or(self.max);
            self.lo = 0;
            self.hi = self.max + 1;
            let mut sizes = vec![current];
            if current < self.max {
                sizes.push(self.max);
            }
            return sizes;
        }
        if self.hi > self.max {
            // nothing failed yet: try the largest
            let mut sizes = vec![self.max];
            if let Some(limit) = self.limit.filter(|&l| l < self.max) {
                sizes.insert(0, limit);
            }
            return sizes;
        }
        // between the largest that worked and the smallest that didn't
        let low = self.lo.max(MIN_PAYLOAD - 1);
        let high = self.hi;
        if high <= low + 1 {
            return Vec::new();
        }
        let gap = high - low;
        let mut sizes: Vec<usize> = (1..=PROBES_PER_ROUND)
            .map(|i| low + gap * i / (PROBES_PER_ROUND + 1))
            .filter(|&s| s > low && s < high)
            .collect();
        sizes.dedup();
        sizes
    }

    /// A ProbeAck with `seq` arrived at `now`. Returns whether the Probe was
    /// this path's; then call `round_done` to see whether the round is
    /// complete.
    pub fn ack(&mut self, seq: u32, now: Instant) -> bool {
        let Some(round) = &mut self.round else {
            return false;
        };
        let Some((probe, acked)) = round.probes.iter_mut().find(|(p, _)| p.seq == seq) else {
            return false;
        };
        let sample =
            (probe.size == 0 && !*acked).then(|| now.saturating_duration_since(round.started));
        *acked = true;
        if let Some(sample) = sample {
            // a round trip sample, from the small Probe (sent first): the
            // round needn't wait longer than any other from now on
            self.rtt = Some(match self.rtt {
                Some(rtt) => (rtt * 7 + sample) / 8,
                None => sample,
            });
            let timeout = self.round_timeout();
            if let Some(round) = &mut self.round {
                round.deadline = round.deadline.min(round.started + timeout);
            }
        }
        true
    }

    /// Whether the current round can be finished: all its Probes were
    /// acknowledged, or its time is up.
    pub fn round_done(&self, now: Instant) -> bool {
        self.round
            .as_ref()
            .is_some_and(|r| r.done() || now >= r.deadline)
    }

    /// Finish the current round (see `round_done`). Returns how it ended,
    /// and whether the limit changed.
    pub fn finish_round(&mut self, now: Instant) -> Option<(RoundResult, bool)> {
        let round = self.round.take()?;
        let answered = round.probes.iter().any(|&(_, acked)| acked);
        if !answered {
            // no conclusions; try again later, and later each time
            self.next_round = Some(now + self.backoff);
            self.backoff = (self.backoff * 2).min(self.config.recheck);
            return Some((RoundResult::Unanswered, false));
        }
        self.backoff = self.config.round_timeout;
        for &(probe, acked) in &round.probes {
            if probe.size == 0 {
                continue;
            }
            if acked {
                self.lo = self.lo.max(probe.size);
            } else if probe.size > self.lo {
                self.hi = self.hi.min(probe.size);
            }
        }
        if self.lo >= self.hi {
            // something that failed before works now
            self.hi = self.max + 1;
        }
        let before = self.limit();
        if self.confirming {
            // a Packet Too Big came during the round: confirm its limit
            // before concluding anything
            self.searching = true;
            self.next_round = Some(now);
            return Some((RoundResult::Answered, false));
        }
        // nothing below the minimum is searched (or used)
        let low = self.lo.max(MIN_PAYLOAD - 1);
        if self.lo >= self.max || self.hi <= low + GRANULARITY {
            // found it
            self.limit = Some(self.lo.max(MIN_PAYLOAD).min(self.max));
            self.searching = false;
            // probing replaced what a Packet Too Big said
            self.hint_until = None;
            self.next_round = Some(now + self.config.recheck);
        } else {
            self.searching = true;
            self.next_round = Some(now);
        }
        Some((RoundResult::Answered, self.limit() != before))
    }

    /// A Packet Too Big says the path takes payloads of at most `limit`.
    /// It counts right away if it's below the current limit, and a round
    /// confirms it; without probing, it counts until `recheck` is over.
    /// Returns whether the limit changed.
    pub fn hint(&mut self, limit: usize, now: Instant) -> bool {
        let limit = limit.max(MIN_PAYLOAD);
        let current = self.limit.unwrap_or(self.max);
        if limit >= current {
            return false;
        }
        self.limit = Some(limit);
        // anything larger is too large; whether the limit itself gets
        // through, the next round tells (and if not, a search below)
        self.hi = limit + 1;
        self.lo = 0;
        self.hint_until = Some(now + self.config.recheck);
        // the next round confirms it, even if one is under way (which
        // started before the hint, and may not have probed it)
        self.searching = true;
        self.confirming = true;
        if self.round.is_none() {
            self.next_round = Some(now);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: usize = 1420;

    fn now() -> Instant {
        Instant::now() + Duration::from_secs(1)
    }

    /// A path whose first round is due at `t`.
    fn fresh(t: Instant) -> PathMtu {
        PathMtu::new(Config::default(), MAX, t - Duration::from_secs(1))
    }

    #[test]
    fn the_first_round_waits_for_the_tunnel_to_be_installed() {
        let t = now();
        let mut p = PathMtu::new(Config::default(), MAX, t);
        let mut seq = 0;
        assert!(p.poll(t, true, true, &mut seq).is_empty());
        let first = t + Duration::from_millis(200);
        assert_eq!(p.deadline(), Some(first));
        assert_eq!(p.poll(first, true, false, &mut seq).len(), 2);
    }

    #[test]
    fn rounds_wait_three_round_trips_once_measured() {
        let t = now();
        let mut p = fresh(t);
        let mut seq = 0;
        let probes = p.poll(t, true, true, &mut seq);
        assert_eq!(p.deadline(), Some(t + Duration::from_secs(1)));
        // only the small one comes back, after 50 ms: the round ends after
        // three round trips
        let back = t + Duration::from_millis(50);
        p.ack(probes[0].seq, back);
        assert!(!p.round_done(back));
        assert_eq!(p.deadline(), Some(t + Duration::from_millis(150)));
        let end = t + Duration::from_secs(1);
        p.finish_round(end);
        p.poll(end, true, true, &mut seq);
        assert_eq!(p.deadline(), Some(end + Duration::from_millis(150)));
        // not shorter than the minimum
        let mut q = fresh(t);
        let probes = q.poll(t, true, true, &mut seq);
        q.ack(probes[0].seq, t + Duration::from_millis(1));
        q.finish_round(end);
        q.poll(end, true, true, &mut seq);
        assert_eq!(q.deadline(), Some(end + Duration::from_millis(100)));
    }

    #[test]
    fn packet_too_big_during_a_round_is_confirmed_after_it() {
        let t = now();
        let mut p = fresh(t);
        let mut seq = 0;
        let probes = p.poll(t, true, true, &mut seq);
        assert!(p.hint(1320, t));
        // the round's large Probe was too large, the small one came back
        p.ack(probes[0].seq, t);
        let t = t + Duration::from_secs(1);
        p.finish_round(t);
        assert_eq!(p.limit(), Some(1320));
        let probes = p.poll(t, true, true, &mut seq);
        assert_eq!(probes.iter().map(|p| p.size).collect::<Vec<_>>(), [0, 1320]);
        for probe in probes {
            p.ack(probe.seq, t);
        }
        p.finish_round(t);
        assert_eq!(p.limit(), Some(1320));
        assert_eq!(p.deadline(), Some(t + Duration::from_secs(600)));
    }

    /// Run rounds on a path that takes payloads up to `path`, until the
    /// search settles. Returns the number of rounds.
    fn settle(p: &mut PathMtu, path: usize, mut t: Instant, seq: &mut u32) -> (usize, Instant) {
        let mut rounds = 0;
        loop {
            let probes = p.poll(t, true, true, seq);
            if probes.is_empty() {
                return (rounds, t);
            }
            rounds += 1;
            for probe in probes {
                if probe.size <= path {
                    p.ack(probe.seq, t);
                }
            }
            if !p.round_done(t) {
                t += Duration::from_secs(1);
            }
            assert!(p.round_done(t));
            p.finish_round(t).unwrap();
            assert!(rounds < 10, "doesn't settle");
        }
    }

    #[test]
    fn a_path_that_takes_everything_is_confirmed_in_one_round() {
        let t = now();
        let mut p = fresh(t);
        let mut seq = 0;
        let probes = p.poll(t, true, false, &mut seq);
        assert_eq!(
            probes,
            vec![Probe { seq: 0, size: 0 }, Probe { seq: 1, size: MAX }]
        );
        assert!(p.ack(0, t) && p.ack(1, t));
        assert!(!p.ack(1000, t));
        assert!(p.round_done(t));
        assert_eq!(p.finish_round(t), Some((RoundResult::Answered, false)));
        assert_eq!(p.limit(), None);
        // nothing until the periodic check, which needs data
        assert_eq!(p.deadline(), Some(t + Duration::from_secs(600)));
        let later = t + Duration::from_secs(600);
        assert!(p.poll(later, true, false, &mut seq).is_empty());
        let check = p.poll(later, true, true, &mut seq);
        assert_eq!(check.iter().map(|p| p.size).collect::<Vec<_>>(), [0, MAX]);
    }

    #[test]
    fn finds_a_smaller_path_quickly() {
        for path in [1360, 1300, 1281, 1100, 700, MIN_PAYLOAD] {
            let t = now();
            let mut p = fresh(t);
            let mut seq = 0;
            let (rounds, _) = settle(&mut p, path, t, &mut seq);
            let limit = p.limit().unwrap();
            assert!(
                limit <= path && limit + GRANULARITY >= path,
                "path {path}: limit {limit}"
            );
            assert!(rounds <= 4, "path {path}: {rounds} rounds");
        }
    }

    #[test]
    fn the_limit_only_changes_once_the_search_settled() {
        let t = now();
        let mut p = fresh(t);
        let mut seq = 0;
        let probes = p.poll(t, true, true, &mut seq);
        p.ack(probes[0].seq, t);
        let t = t + Duration::from_secs(1);
        assert_eq!(p.finish_round(t), Some((RoundResult::Answered, false)));
        // searching, still optimistic
        assert_eq!(p.limit(), None);
        assert_eq!(p.deadline(), Some(t));
        let probes = p.poll(t, true, true, &mut seq);
        assert_eq!(probes.len(), 1 + PROBES_PER_ROUND);
        assert!(
            probes[1..]
                .iter()
                .all(|p| p.size >= MIN_PAYLOAD && p.size < MAX)
        );
    }

    #[test]
    fn unanswered_rounds_back_off() {
        let t = now();
        let mut p = fresh(t);
        let mut seq = 0;
        let mut at = t;
        for wait in [1, 2, 4, 8] {
            assert_eq!(p.poll(at, true, true, &mut seq).len(), 2);
            at += Duration::from_secs(1);
            assert_eq!(p.finish_round(at), Some((RoundResult::Unanswered, false)));
            assert_eq!(p.deadline(), Some(at + Duration::from_secs(wait)));
            at += Duration::from_secs(wait);
        }
        assert_eq!(p.limit(), None);
    }

    #[test]
    fn packet_too_big_counts_right_away_and_is_confirmed() {
        let t = now();
        let mut p = fresh(t);
        let mut seq = 0;
        let (_, t) = settle(&mut p, MAX, t, &mut seq);
        assert!(p.hint(1360, t));
        assert_eq!(p.limit(), Some(1360));
        // not above the current limit
        assert!(!p.hint(1400, t));
        // confirmed by a round
        let probes = p.poll(t, true, false, &mut seq);
        assert_eq!(probes.iter().map(|p| p.size).collect::<Vec<_>>(), [0, 1360]);
        for probe in probes {
            p.ack(probe.seq, t);
        }
        assert_eq!(p.finish_round(t), Some((RoundResult::Answered, false)));
        assert_eq!(p.limit(), Some(1360));
    }

    #[test]
    fn a_wrong_packet_too_big_is_searched_down_from() {
        let t = now();
        let mut p = fresh(t);
        let mut seq = 0;
        let (_, t) = settle(&mut p, 1000, t, &mut seq);
        assert!(p.limit().unwrap() <= 1000);
        // the path got smaller still, and the hint is too large as well
        assert!(p.hint(900, t));
        settle(&mut p, 800, t, &mut seq);
        let limit = p.limit().unwrap();
        assert!(limit <= 800 && limit + GRANULARITY >= 800, "{limit}");
    }

    #[test]
    fn periodic_checks_find_more_room_and_black_holes() {
        let t = now();
        let mut p = fresh(t);
        let mut seq = 0;
        let (_, t) = settle(&mut p, 1300, t, &mut seq);
        assert!(p.limit().unwrap() <= 1300);
        // the path grew
        let t = t + Duration::from_secs(600);
        settle(&mut p, MAX, t, &mut seq);
        assert_eq!(p.limit(), None);
        // and shrank, without any Packet Too Big
        let t = t + Duration::from_secs(1200);
        settle(&mut p, 1200, t, &mut seq);
        let limit = p.limit().unwrap();
        assert!(limit <= 1200 && limit + GRANULARITY >= 1200, "{limit}");
    }

    #[test]
    fn without_probing_packet_too_big_expires() {
        let t = now();
        let mut p = fresh(t);
        let mut seq = 0;
        assert!(p.poll(t, false, true, &mut seq).is_empty());
        assert!(p.hint(1360, t));
        assert_eq!(p.limit(), Some(1360));
        let later = t + Duration::from_secs(599);
        assert!(p.poll(later, false, true, &mut seq).is_empty());
        assert_eq!(p.limit(), Some(1360));
        let later = t + Duration::from_secs(600);
        assert_eq!(p.deadline(), Some(later).min(p.deadline()));
        p.poll(later, false, true, &mut seq);
        assert_eq!(p.limit(), None);
    }

    #[test]
    fn a_lost_probe_below_one_that_got_through_is_ignored() {
        let t = now();
        let mut p = fresh(t);
        let mut seq = 0;
        let probes = p.poll(t, true, true, &mut seq);
        p.ack(probes[0].seq, t);
        let t = t + Duration::from_secs(1);
        p.finish_round(t);
        let probes = p.poll(t, true, true, &mut seq);
        // all but the smallest sized one arrive
        for probe in probes.iter().filter(|p| p.size != probes[1].size) {
            p.ack(probe.seq, t);
        }
        p.finish_round(t + Duration::from_secs(1));
        assert!(p.lo > probes[1].size);
    }

    #[test]
    fn a_smaller_maximum_lowers_everything() {
        let t = now();
        let mut p = fresh(t);
        let mut seq = 0;
        settle(&mut p, 1300, t, &mut seq);
        p.set_max(1200);
        assert_eq!(p.limit(), None);
        p.set_max(MAX);
        assert!(p.limit().unwrap() <= 1300);
    }
}
