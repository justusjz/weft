//! The node's log: one line per event on stderr, logfmt style:
//!
//! ```text
//! 2026-12-04T21:30:12.345Z INFO tunnel established peer=fd00::2 name=b addr=10.9.0.2:4242
//! ```
//!
//! Under systemd (`JOURNAL_STREAM` is set), lines have no timestamp (the
//! journal adds its own) and start with the syslog priority instead
//! (`<6>tunnel established ...`), which the journal turns into the
//! message's priority.
//!
//! Messages stay on one line: control characters in them are escaped, and
//! field values with spaces, quotes or `=` are quoted.

use std::{
    fmt::Write as _,
    io::{self, Write as _},
    time::{SystemTime, UNIX_EPOCH},
};

use log::{
    Level, LevelFilter, Log, Metadata, Record,
    kv::{self, Key, Value, VisitSource},
};

struct Logger {
    journal: bool,
}

/// Install the logger, at level info until the configuration says
/// otherwise (`set_level`).
pub fn init() {
    let journal = std::env::var_os("JOURNAL_STREAM").is_some();
    // only fails if a logger is installed already
    let _ = log::set_boxed_logger(Box::new(Logger { journal }));
    log::set_max_level(LevelFilter::Info);
}

pub fn set_level(level: LevelFilter) {
    log::set_max_level(level);
}

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let mut line = String::with_capacity(128);
        if self.journal {
            let priority = match record.level() {
                Level::Error => 3,
                Level::Warn => 4,
                Level::Info => 6,
                Level::Debug | Level::Trace => 7,
            };
            let _ = write!(line, "<{priority}>");
        } else {
            line.push_str(&timestamp(SystemTime::now()));
            line.push(' ');
            line.push_str(level_name(record.level()));
            line.push(' ');
        }
        line.push_str(&message(record));
        line.push('\n');
        // one write per line, so that lines from several threads don't mix
        let _ = io::stderr().lock().write_all(line.as_bytes());
    }

    fn flush(&self) {}
}

/// A record's message and fields, on one line: `tunnel established
/// peer=fd00::2 name=b`. For other loggers, e.g. Android's.
pub fn message(record: &Record) -> String {
    let mut line = String::with_capacity(128);
    escape_into(&mut line, &record.args().to_string());
    let _ = record.key_values().visit(&mut Fields(&mut line));
    line
}

fn level_name(level: Level) -> &'static str {
    match level {
        Level::Error => "ERROR",
        Level::Warn => "WARN",
        Level::Info => "INFO",
        Level::Debug => "DEBUG",
        Level::Trace => "TRACE",
    }
}

/// Appends ` key=value` for each field.
struct Fields<'a>(&'a mut String);

impl<'kvs> VisitSource<'kvs> for Fields<'_> {
    fn visit_pair(&mut self, key: Key<'kvs>, value: Value<'kvs>) -> Result<(), kv::Error> {
        self.0.push(' ');
        self.0.push_str(key.as_str());
        self.0.push('=');
        let value = value.to_string();
        // a backslash as well: unquoted, `\n` in a value would read like
        // an escaped newline
        let quote = value.is_empty()
            || value.chars().any(|c| {
                c == ' ' || c == '"' || c == '=' || c == '\\' || crate::util::text::escaped(c)
            });
        if quote {
            self.0.push('"');
            for c in value.chars() {
                match c {
                    '"' => self.0.push_str("\\\""),
                    '\\' => self.0.push_str("\\\\"),
                    c => escape_char(self.0, c),
                }
            }
            self.0.push('"');
        } else {
            self.0.push_str(&value);
        }
        Ok(())
    }
}

/// Append `text`, with control characters (e.g. newlines in error
/// messages) escaped, so that every event stays on one line.
/// Also invisible formatting characters (see `util::text`).
fn escape_into(out: &mut String, text: &str) {
    for c in text.chars() {
        escape_char(out, c);
    }
}

fn escape_char(out: &mut String, c: char) {
    match c {
        '\n' => out.push_str("\\n"),
        '\t' => out.push_str("\\t"),
        c if crate::util::text::escaped(c) => {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        }
        c => out.push(c),
    }
}

/// The longest line `relay` passes on in one piece; longer ones are split.
#[cfg(any(windows, test))]
const MAX_RELAYED_LINE: usize = 4096;

/// In the parent: pass the node's standard error (`from`, a pipe) on to
/// ours, line by line, with control characters escaped, until the node
/// closes it. The node doesn't get our console or terminal: it could read
/// what's typed there, or send escape sequences to the terminal.
#[cfg(windows)]
pub fn relay(from: impl io::Read) {
    // one write per line, as the logger does
    relay_into(from, |line| {
        let _ = io::stderr().lock().write_all(line);
    });
}

#[cfg(any(windows, test))]
fn relay_into(mut from: impl io::Read, mut write_line: impl FnMut(&[u8])) {
    let mut pending: Vec<u8> = Vec::with_capacity(MAX_RELAYED_LINE);
    let mut buffer = [0u8; 4096];
    let mut pass_on = |bytes: &[u8]| {
        let mut line = String::with_capacity(bytes.len() + 1);
        escape_into(&mut line, &String::from_utf8_lossy(bytes));
        line.push('\n');
        write_line(line.as_bytes());
    };
    loop {
        let n = match from.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        for &byte in &buffer[..n] {
            if byte == b'\n' {
                pass_on(&pending);
                pending.clear();
            } else {
                pending.push(byte);
                if pending.len() == MAX_RELAYED_LINE {
                    pass_on(&pending);
                    pending.clear();
                }
            }
        }
    }
    if !pending.is_empty() {
        pass_on(&pending);
    }
}

/// RFC 3339 in UTC, with milliseconds.
pub fn timestamp(t: SystemTime) -> String {
    let since = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = since.as_secs();
    let (days, rest) = (secs / 86_400, secs % 86_400);
    // civil date from days since 1970-01-01 (Howard Hinnant's algorithm)
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60,
        since.subsec_millis()
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn timestamps() {
        let at = |secs: u64, millis: u64| {
            timestamp(UNIX_EPOCH + Duration::from_secs(secs) + Duration::from_millis(millis))
        };
        assert_eq!(at(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(at(951_782_400, 5), "2000-02-29T00:00:00.005Z");
        assert_eq!(at(1_796_419_812, 345), "2026-12-04T21:30:12.345Z");
        assert_eq!(at(4_107_542_399, 999), "2100-02-28T23:59:59.999Z");
    }

    fn fields(f: impl FnOnce(&mut Fields)) -> String {
        let mut line = String::new();
        f(&mut Fields(&mut line));
        line
    }

    #[test]
    fn values_are_quoted_when_needed() {
        let line = fields(|f| {
            f.visit_pair(Key::from("peer"), Value::from("fd00::2"))
                .unwrap();
            f.visit_pair(Key::from("reason"), Value::from("no answer"))
                .unwrap();
            f.visit_pair(Key::from("empty"), Value::from("")).unwrap();
            f.visit_pair(Key::from("q"), Value::from("a \"b\"\nc"))
                .unwrap();
            f.visit_pair(Key::from("n"), Value::from(3)).unwrap();
            f.visit_pair(Key::from("path"), Value::from(r"C:\new"))
                .unwrap();
            f.visit_pair(Key::from("bidi"), Value::from("a\u{202e}b"))
                .unwrap();
        });
        assert_eq!(
            line,
            r#" peer=fd00::2 reason="no answer" empty="" q="a \"b\"\nc" n=3 path="C:\\new" bidi="a\u{202e}b""#
        );
    }

    fn relayed(input: &[u8]) -> String {
        let mut out = Vec::new();
        relay_into(input, |line| out.extend_from_slice(line));
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn relayed_lines_are_escaped() {
        assert_eq!(relayed(b"a line\nanother\n"), "a line\nanother\n");
        // escape sequences, a carriage return, a C1 control, bad UTF-8
        assert_eq!(
            relayed(b"\x1b]52;c;cHduZWQ=\x07 x\r\n\xc2\x9b2J \xff\n"),
            "\\u{1b}]52;c;cHduZWQ=\\u{7} x\\u{d}\n\\u{9b}2J \u{fffd}\n"
        );
        // the last line, without a newline
        assert_eq!(relayed(b"a\nlast"), "a\nlast\n");
        assert_eq!(relayed(b""), "");
    }

    #[test]
    fn long_relayed_lines_are_split() {
        let input = vec![b'x'; MAX_RELAYED_LINE * 2 + 1];
        let out = relayed(&input);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0].len(), MAX_RELAYED_LINE);
        assert_eq!(lines[2], "x");
    }

    #[test]
    fn messages_stay_on_one_line() {
        let mut line = String::new();
        escape_into(&mut line, "parse error\n  |\n1 | this\tis\x07");
        assert_eq!(line, r"parse error\n  |\n1 | this\tis\u{7}");
    }
}
