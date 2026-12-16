#!/bin/sh
# Runs the tests of the vendored C code (sntrup1277, HQC, eFrodoKEM: the
# code that parses peers' public keys and ciphertexts) and of the handshake
# with sanitizers: the C code built with clang's AddressSanitizer and
# UndefinedBehaviorSanitizer (WEFT_SANITIZE, see build.rs), the Rust code
# with AddressSanitizer (nightly's -Zsanitizer=address), in one runtime.
# The known-answer tests run every build (portable, AVX2, eFrodoKEM's
# AVX-512 where the CPU has it, each lower level in a child process).
# Needs a nightly toolchain (WEFT_NIGHTLY, default nightly) and clang. Run
# from the repository root.
set -eu

export WEFT_SANITIZE=1
export CC=clang
export RUSTFLAGS="-Zsanitizer=address -Cforce-frame-pointers=yes"
# no leak check: each node deliberately leaks its buffer pools (for their
# 'static lifetime), which a test then can't reach anymore
export ASAN_OPTIONS="detect_leaks=0:detect_stack_use_after_return=1:abort_on_error=1"
# a target directory of its own, so that normal builds aren't rebuilt
export CARGO_TARGET_DIR=target/sanitize
nightly=${WEFT_NIGHTLY:-nightly}
target=$(rustc "+$nightly" -vV | sed -n 's/^host: //p')
cargo "+$nightly" test --locked --release --target "$target" --lib \
    controlplane:: -- --test-threads=4
