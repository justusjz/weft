//! Weft's enrollment server (the feature `server`): the reference server of
//! the enrollment protocol, with its web interface and its own lighthouse.
//! The Weft client (`src/main.rs`) doesn't carry any of it.

#![deny(unsafe_code)]

fn main() {
    if let Err(err) = weft::run_server() {
        eprintln!("error: {}", weft::error_text(&err));
        std::process::exit(1);
    }
}
