// Unsafe code is only allowed where it's encapsulated behind a safe API:
// the reorder ring (util::reorder) and the UDP system calls
// (dataplane::udp_sys).
#![deny(unsafe_code)]

mod controlplane;
mod dataplane;
mod node;
mod util;

#[cfg(feature = "insecure-test-mode")]
mod test_mode;

fn main() {
    if let Err(err) = node::cli::main() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
