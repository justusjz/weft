mod controlplane;
mod crypto;
mod dataplane;
mod proto;
mod util;

#[cfg(feature = "insecure-test-mode")]
mod test_mode;

#[cfg(feature = "insecure-test-mode")]
fn main() {
    if let Err(err) = test_mode::main() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

#[cfg(not(feature = "insecure-test-mode"))]
fn main() {
    eprintln!(
        "The control plane is not ported to the new data plane yet. \
         Build with --features insecure-test-mode for the static-key test mode."
    );
    std::process::exit(1);
}
