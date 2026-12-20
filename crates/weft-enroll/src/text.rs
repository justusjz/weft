//! Text from elsewhere (devices' names and platforms) in certificates,
//! logs and on terminals.

/// Whether `c` is escaped: control characters (`for_terminal` keeps
/// newline and tab), and invisible formatting characters (bidirectional controls,
/// zero-width characters, tags).
pub fn escaped(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
}
