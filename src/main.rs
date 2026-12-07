#![deny(unsafe_code)]

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn main() {
    if let Err(err) = weft::run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

// Elsewhere (Android), Weft is a library only.
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn main() {
    eprintln!("error: the weft command only runs on Linux, macOS and Windows");
    std::process::exit(1);
}
