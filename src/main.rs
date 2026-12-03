mod controlplane;
mod crypto;
mod dataplane;
mod node;
mod proto;
mod util;

#[cfg(feature = "insecure-test-mode")]
mod test_mode;

fn main() {
    if let Err(err) = node::cli::main() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
