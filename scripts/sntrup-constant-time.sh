#!/bin/sh
# Checks the vendored sntrup1277 code for secret-dependent branches and
# memory accesses, like libntruprime's own tests: builds Weft's tests with
# WEFT_VALGRIND=1 (randomness and keys are marked secret) and runs the
# sntrup constant-time test under valgrind's memcheck, which fails on any
# use of secret data in a branch or an address. Needs valgrind (with
# valgrind/memcheck.h). Run from the repository root.
set -eu

export WEFT_VALGRIND=1
# a target directory of its own, so that normal builds aren't rebuilt
export CARGO_TARGET_DIR=target/valgrind
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="valgrind --error-exitcode=1 --exit-on-first-error=yes --track-origins=yes"
cargo test --release --locked --lib controlplane::sntrup::tests::constant_time -- --exact --test-threads=1
