#!/bin/sh
# Runs the tests of the modules with unsafe Rust code of their own under
# Miri, which checks every step for undefined behaviour (aliasing, data
# races, out-of-bounds or uninitialized accesses, leaks): the lock-free data
# structures of the data plane and the control messages' parsing. Miri
# interprets the code, so their stress tests run with fewer items there
# (cfg!(miri)); loom checks the interleavings (see the modules).
# Needs a nightly toolchain with miri and rust-src (WEFT_NIGHTLY, default
# nightly). Run from the repository root.
set -eu

nightly=${WEFT_NIGHTLY:-nightly}
# a target directory of its own, so that normal builds aren't rebuilt
export CARGO_TARGET_DIR=target/miri
for module in util::reorder util::spmc util::lifo util::ring_writers \
    util::work_queue sys::unix::cmsg; do
    cargo "+$nightly" miri test --locked --lib "$module" -- --test-threads=4
done
