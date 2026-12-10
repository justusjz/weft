//! Reading from the terminal without echoing, for passphrases.
//!
//! Each backend offers `HiddenInput::open(prompt)`: shows `prompt` on the
//! terminal and turns echoing off. Reading from it gives what is typed, as
//! UTF-8, up to and including the end of the line; dropping it turns
//! echoing back on and moves to the next line.
//!
//! `escape_codes()` makes standard output understand ANSI escape codes, if
//! it's a terminal: `false` if it isn't, or they can't be turned on.

pub use super::imp::terminal::{HiddenInput, escape_codes};
