//! Rate limiting for log messages that others can trigger (e.g. failed
//! handshakes, which anyone can send): each call site of [`limited!`] logs
//! at most [`MAX_PER_WINDOW`] messages per [`WINDOW`], and then says how
//! many it suppressed.

use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

pub const WINDOW: Duration = Duration::from_secs(60);
pub const MAX_PER_WINDOW: u32 = 5;

/// One call site's state.
#[derive(Default)]
pub struct Limit(Mutex<Option<State>>);

struct State {
    start: Instant,
    logged: u32,
    suppressed: u64,
}

impl Limit {
    pub const fn new() -> Limit {
        Limit(Mutex::new(None))
    }

    /// Whether to log a message at `now`, and how many were suppressed
    /// since the last one that was logged (if any).
    pub fn check(&self, now: Instant) -> Option<u64> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let state = state.get_or_insert(State {
            start: now,
            logged: 0,
            suppressed: 0,
        });
        if now >= state.start + WINDOW {
            state.start = now;
            state.logged = 0;
        }
        // the fuzz harness's simulated time doesn't match `now`; its traces
        // need every message
        if state.logged >= MAX_PER_WINDOW && !cfg!(fuzzing) {
            state.suppressed += 1;
            return None;
        }
        state.logged += 1;
        Some(std::mem::take(&mut state.suppressed))
    }
}

/// Like `log::log!`, but rate limited per call site (see the module). For
/// modules at the crate's top: it names this one as `super::log_limit`,
/// since the crate is also a module of Weft's (see Weft's src/lib.rs).
macro_rules! limited {
    ($level:expr, $($arg:tt)+) => {{
        static LIMIT: super::log_limit::Limit = super::log_limit::Limit::new();
        if log::log_enabled!($level)
            && let Some(suppressed) = LIMIT.check(std::time::Instant::now())
        {
            if suppressed > 0 {
                log::log!($level, count = suppressed; "suppressed similar messages");
            }
            log::log!($level, $($arg)+);
        }
    }};
}
pub(crate) use limited;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_per_window_and_counts_the_rest() {
        let limit = Limit::new();
        let t = Instant::now();
        for _ in 0..MAX_PER_WINDOW {
            assert_eq!(limit.check(t), Some(0));
        }
        assert_eq!(limit.check(t), None);
        assert_eq!(limit.check(t + WINDOW / 2), None);
        // a new window: the first message comes with the count
        assert_eq!(limit.check(t + WINDOW), Some(2));
        assert_eq!(limit.check(t + WINDOW), Some(0));
    }
}
