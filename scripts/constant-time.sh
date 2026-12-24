#!/bin/sh
# Checks the vendored sntrup1277, eFrodoKEM and HQC code for
# secret-dependent branches and memory accesses, like libntruprime's own
# tests: builds Weft's tests with WEFT_VALGRIND=1 (randomness and keys are
# marked secret) and runs their constant-time tests under valgrind's
# memcheck, which fails on any use of secret data in a branch or an address.
# eFrodoKEM runs with its portable and its AVX2 code (WEFT_FRODO_CPU;
# valgrind has no AVX-512), sntrup1277 and HQC with each of their builds in
# one test. Needs valgrind (with valgrind/memcheck.h). Run from the
# repository root.
set -eu

export WEFT_VALGRIND=1
# a target directory of its own, so that normal builds aren't rebuilt
export CARGO_TARGET_DIR=target/valgrind
# cargo's runner for this machine's target: CARGO_TARGET_<TRIPLE>_RUNNER
host=$(rustc -vV | sed -n 's/^host: //p' | tr 'a-z-' 'A-Z_')
export "CARGO_TARGET_${host}_RUNNER=valgrind --error-exitcode=1 --exit-on-first-error=yes --track-origins=yes"
check() {
    cargo test --release --locked --lib "$1" -- --exact --test-threads=1
}
check controlplane::sntrup::tests::constant_time
for level in 0 1; do
    WEFT_FRODO_CPU=$level check controlplane::frodo::tests::constant_time
done
check controlplane::hqc::tests::constant_time
