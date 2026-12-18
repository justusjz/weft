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

/// A TOML error in `text` as "line L, column C: message", without the
/// excerpt of the file the error's own text shows: configuration files
/// may hold keys inline, and errors end up in logs.
pub fn toml_error(text: &str, error: &toml::de::Error) -> String {
    let message = error.message().trim_end();
    let Some(span) = error.span() else {
        return message.to_owned();
    };
    let before = text.get(..span.start).unwrap_or(text);
    let line = before.matches('\n').count() + 1;
    let column = before.len() - before.rfind('\n').map_or(0, |i| i + 1) + 1;
    format!("line {line}, column {column}: {message}")
}

/// `text` with those characters written as `\uXXXX` (a surrogate pair
/// beyond the BMP, as JSON has it): visible, and still valid inside JSON
/// strings.
pub fn for_terminal(text: &str) -> Cow<'_, str> {
    let escaped = |c: char| escaped(c) && c != '\n' && c != '\t';
    if !text.chars().any(escaped) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        match c {
            c if !escaped(c) => out.push(c),
            c => {
                let mut units = [0; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    Cow::Owned(out)
}

/// `println!`, through `for_terminal`.
// for the command line, which the Android library doesn't have
#[cfg(not(target_os = "android"))]
macro_rules! safe_println {
    ($($arg:tt)*) => {
        println!("{}", $crate::util::text::for_terminal(&format!($($arg)*)))
    };
}

/// `print!`, through `for_terminal`.
// for the command line, which the Android library doesn't have
#[cfg(not(target_os = "android"))]
macro_rules! safe_print {
    ($($arg:tt)*) => {
        print!("{}", $crate::util::text::for_terminal(&format!($($arg)*)))
    };
}

#[cfg(not(target_os = "android"))]
pub(crate) use {safe_print, safe_println};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_errors_dont_quote_the_file() {
        #[derive(serde::Deserialize, Debug)]
        #[allow(dead_code)]
        struct C {
            key: String,
            port: u16,
        }
        let text = "port = 1\nkey = [\"-----BEGIN SECRET-----abc\"]\n";
        let e = toml::from_str::<C>(text).unwrap_err();
        assert!(e.to_string().contains("SECRET"), "the excerpt we avoid");
        let ours = toml_error(text, &e);
        assert!(!ours.contains("SECRET"), "{ours}");
        assert!(ours.starts_with("line 2, column 7: "), "{ours}");
    }

    #[test]
    fn escapes_what_a_terminal_would_act_on() {
        assert!(matches!(for_terminal("peer a\n\tok"), Cow::Borrowed(_)));
        assert_eq!(
            for_terminal("a\x1b]0;title\x07b"),
            "a\\u001b]0;title\\u0007b"
        );
        assert_eq!(for_terminal("x\r\u{9b}2J"), "x\\u000d\\u009b2J");
        assert_eq!(for_terminal("evil\u{202e}gpj.exe"), "evil\\u202egpj.exe");
        assert_eq!(for_terminal("tag\u{e0041}"), "tag\\udb40\\udc41");
        let json = for_terminal("\"\u{e0041}\"");
        assert_eq!(serde_json::from_str::<String>(&json).unwrap(), "\u{e0041}");
        // inside a JSON string, the escapes are JSON's
        let json = for_terminal("\"\u{202e}\"");
        assert_eq!(serde_json::from_str::<String>(&json).unwrap(), "\u{202e}");
    }
}
