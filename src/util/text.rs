//! Text from elsewhere (peers' certificates, the node, an enrollment
//! server) on a terminal: control characters could move the cursor,
//! rewrite earlier lines or set the window title, and bidirectional
//! overrides could make text read differently than it is.

use std::borrow::Cow;

/// Whether `c` is escaped: control characters (`for_terminal` keeps
/// newline and tab), and invisible formatting characters (bidirectional controls,
/// zero-width characters, tags).
pub fn escaped(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
}

/// `text` with those characters written as `\uXXXX` (`\u{XXXXX}` beyond
/// the BMP): visible, and still valid inside JSON strings.
pub fn for_terminal(text: &str) -> Cow<'_, str> {
    let escaped = |c: char| escaped(c) && c != '\n' && c != '\t';
    if !text.chars().any(escaped) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        match c {
            c if !escaped(c) => out.push(c),
            c if u32::from(c) <= 0xffff => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push_str(&format!("\\u{{{:x}}}", u32::from(c))),
        }
    }
    Cow::Owned(out)
}

/// `println!`, through `for_terminal`.
macro_rules! safe_println {
    ($($arg:tt)*) => {
        println!("{}", $crate::util::text::for_terminal(&format!($($arg)*)))
    };
}

/// `print!`, through `for_terminal`.
macro_rules! safe_print {
    ($($arg:tt)*) => {
        print!("{}", $crate::util::text::for_terminal(&format!($($arg)*)))
    };
}

pub(crate) use {safe_print, safe_println};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_what_a_terminal_would_act_on() {
        assert!(matches!(for_terminal("peer a\n\tok"), Cow::Borrowed(_)));
        assert_eq!(
            for_terminal("a\x1b]0;title\x07b"),
            "a\\u001b]0;title\\u0007b"
        );
        assert_eq!(for_terminal("x\r\u{9b}2J"), "x\\u000d\\u009b2J");
        assert_eq!(for_terminal("evil\u{202e}gpj.exe"), "evil\\u202egpj.exe");
        assert_eq!(for_terminal("tag\u{e0041}"), "tag\\u{e0041}");
        // inside a JSON string, the escapes are JSON's
        let json = for_terminal("\"\u{202e}\"");
        assert_eq!(serde_json::from_str::<String>(&json).unwrap(), "\u{202e}");
    }
}
