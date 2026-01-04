// must be a multiple of 8
const REPLAY_WINDOW_SIZE: usize = 2048;

pub struct ReplayWindow {
    bitmap: [u8; REPLAY_WINDOW_SIZE / 8],
    oldest_nonce: u64,
}

impl ReplayWindow {
    pub fn new() -> ReplayWindow {
        ReplayWindow {
            bitmap: [0u8; REPLAY_WINDOW_SIZE / 8],
            oldest_nonce: 0,
        }
    }

    /// Checks whether the nonce is fresh, i.e. that no packet
    /// with this nonce has been received yet. This function does
    /// not mark the nonce, use `mark` for that. This function can
    /// be called for unauthenticated nonces, to quickly stop
    /// processing replayed packets.
    #[must_use]
    pub fn is_fresh(&self, nonce: u64) -> bool {
        if nonce < self.oldest_nonce {
            false
        } else if nonce < self.oldest_nonce + REPLAY_WINDOW_SIZE as u64 {
            let offset = nonce as usize % REPLAY_WINDOW_SIZE;
            let byte_offset = offset / 8;
            let bit_offset = offset % 8;
            self.bitmap[byte_offset] & (1 << bit_offset) == 0
        } else {
            true
        }
    }

    /// Marks the nonce as not fresh, after the corresponding
    /// packet was received. Ensure that you only call this
    /// function for authenticated nonces, otherwise the replay
    /// window can be compromised.
    pub fn mark(&mut self, nonce: u64) {
        if nonce < self.oldest_nonce {
            return;
        }
        if nonce >= self.oldest_nonce + REPLAY_WINDOW_SIZE as u64 {
            // shift bitmap
            let new_oldest_nonce = nonce - (REPLAY_WINDOW_SIZE - 1) as u64;
            let advance_by = new_oldest_nonce - self.oldest_nonce;
            if advance_by >= REPLAY_WINDOW_SIZE as u64 {
                // just clear everything
                self.bitmap = [0u8; REPLAY_WINDOW_SIZE / 8];
            } else {
                let mut i = 0;
                while i < advance_by {
                    let offset = ((self.oldest_nonce + i) % REPLAY_WINDOW_SIZE as u64) as usize;
                    let byte_offset = offset / 8;
                    let bit_offset = offset % 8;
                    self.bitmap[byte_offset] &= !(1 << bit_offset);
                    i += 1;
                }
            }
            self.oldest_nonce = new_oldest_nonce;
        }
        let offset = nonce as usize % REPLAY_WINDOW_SIZE;
        let byte_offset = offset / 8;
        let bit_offset = offset % 8;
        self.bitmap[byte_offset] |= 1 << bit_offset;
    }
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test() {
        let mut replay_window = ReplayWindow::new();

        assert!(replay_window.is_fresh(0));
        assert!(replay_window.is_fresh(77));
        assert!(replay_window.is_fresh(2047));
        assert!(replay_window.is_fresh(2048));
        assert!(replay_window.is_fresh(5000));

        replay_window.mark(0);

        assert!(!replay_window.is_fresh(0));
        assert!(replay_window.is_fresh(77));
        assert!(replay_window.is_fresh(2047));
        assert!(replay_window.is_fresh(2048));
        assert!(replay_window.is_fresh(5000));

        replay_window.mark(77);

        assert!(!replay_window.is_fresh(0));
        assert!(!replay_window.is_fresh(77));
        assert!(replay_window.is_fresh(2047));
        assert!(replay_window.is_fresh(2048));
        assert!(replay_window.is_fresh(5000));

        replay_window.mark(2047);

        assert!(!replay_window.is_fresh(0));
        assert!(!replay_window.is_fresh(77));
        assert!(!replay_window.is_fresh(2047));
        assert!(replay_window.is_fresh(2048));
        assert!(replay_window.is_fresh(5000));

        replay_window.mark(2048);

        assert!(!replay_window.is_fresh(0));
        assert!(!replay_window.is_fresh(77));
        assert!(!replay_window.is_fresh(2047));
        assert!(!replay_window.is_fresh(2048));
        assert!(replay_window.is_fresh(5000));

        replay_window.mark(5000);

        assert!(!replay_window.is_fresh(0));
        assert!(!replay_window.is_fresh(70));
        assert!(!replay_window.is_fresh(77));
        assert!(!replay_window.is_fresh(2047));
        assert!(!replay_window.is_fresh(2048));
        assert!(replay_window.is_fresh(4900));
        assert!(!replay_window.is_fresh(5000));

        replay_window.mark(2500);

        assert!(!replay_window.is_fresh(0));
        assert!(!replay_window.is_fresh(70));
        assert!(!replay_window.is_fresh(77));
        assert!(!replay_window.is_fresh(2047));
        assert!(!replay_window.is_fresh(2048));
        assert!(replay_window.is_fresh(4900));
        assert!(!replay_window.is_fresh(5000));
    }
}
