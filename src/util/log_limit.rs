//! Rate limiting for log messages that others can trigger (e.g. failed
//! handshakes, which anyone can send): see weft-enroll's `log_limit`.

pub use crate::weft_enroll::log_limit::Limit;

/// Like `log::log!`, but rate limited per call site (see the module).
#[macro_export]
macro_rules! limited {
    ($level:expr, $($arg:tt)+) => {{
        static LIMIT: $crate::util::log_limit::Limit = $crate::util::log_limit::Limit::new();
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
