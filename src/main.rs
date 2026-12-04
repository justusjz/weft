#![deny(unsafe_code)]

fn main() {
    if let Err(err) = weft::run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
