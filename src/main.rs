#![deny(unsafe_code)]

#[cfg(any(target_os = "linux", windows))]
fn main() {
    if let Err(err) = weft::run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

// Elsewhere (Android), Weft is a library only.
#[cfg(not(any(target_os = "linux", windows)))]
fn main() {
    eprintln!("error: the weft command only runs on Linux and Windows");
    std::process::exit(1);
}
