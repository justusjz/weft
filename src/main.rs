#![deny(unsafe_code)]

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
fn main() {
    if let Err(err) = weft::run() {
        eprintln!("error: {}", weft::error_text(&err));
        std::process::exit(1);
    }
}

// Elsewhere (Android, iOS), Weft is a library only.
#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
)))]
fn main() {
    eprintln!("error: the weft command only runs on Linux, macOS, FreeBSD and Windows");
    std::process::exit(1);
}
