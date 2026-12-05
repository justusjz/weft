#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
fn main() {
    if let Err(err) = weft::run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

// Elsewhere (Android), Weft is a library only.
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("error: the weft command only runs on Linux");
    std::process::exit(1);
}
