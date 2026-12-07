//! Reading from the terminal without echoing, for passphrases.
//!
//! Each backend offers `HiddenInput::open(prompt)`: shows `prompt` on the
//! terminal and turns echoing off. Reading from it gives what is typed, as
//! UTF-8, up to and including the end of the line; dropping it turns
//! echoing back on and moves to the next line.

pub use super::imp::terminal::HiddenInput;
