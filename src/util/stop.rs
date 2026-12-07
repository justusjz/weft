//! Stopping the node's threads.
//!
//! Threads that wait (for sockets, or the TUN device) also wait for the
//! stop event: stopping sets it, and it stays set. Threads that are busy
//! check the flag between batches, which costs one atomic load.

use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
};

use crate::sys::event::StopEvent;

pub struct Stop {
    flag: AtomicBool,
    event: StopEvent,
}

impl Stop {
    pub fn new() -> io::Result<Stop> {
        Ok(Stop {
            flag: AtomicBool::new(false),
            event: StopEvent::new()?,
        })
    }

    /// Tell every thread to stop. Never blocks.
    pub fn stop(&self) {
        self.flag.store(true, Ordering::Release);
        self.event.set();
    }

    pub fn is_stopped(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }

    /// Set once stopped, for waiting.
    pub fn event(&self) -> &StopEvent {
        &self.event
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::wait::wait;
    use std::time::Duration;

    #[test]
    fn stop_wakes_a_wait_and_stays_set() {
        let stop = Stop::new().unwrap();
        let stopped = |stop: &Stop| {
            wait(&[], stop.event(), Some(Duration::ZERO))
                .unwrap()
                .stopped
        };
        assert!(!stop.is_stopped());
        assert!(!stopped(&stop));
        std::thread::scope(|s| {
            s.spawn(|| {
                assert!(wait(&[], stop.event(), None).unwrap().stopped);
            });
            stop.stop();
        });
        assert!(stop.is_stopped());
        stop.stop();
        assert!(stopped(&stop));
    }
}
