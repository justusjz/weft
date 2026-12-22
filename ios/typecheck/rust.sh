#!/bin/sh
# Check the Rust code (the bridge, and Weft with it) for iOS on Linux,
# without Apple's SDK: types and lints, no linking, and none of the C code.
#
#   ios/typecheck/rust.sh
#
# Needs the Rust target aarch64-apple-ios, and clang.
set -eu
here=$(realpath "$(dirname "$0")")
# cc asks xcrun for the SDK unless it knows where that is; it uses only
# one whose path fits the platform
sdk=$(mktemp -d)/iPhoneOS.platform/iPhoneOS.sdk
mkdir -p "$sdk"
trap 'rm -rf "${sdk%/*/*}"' EXIT
export SDKROOT="$sdk"
export CC_aarch64_apple_ios="$here/cc" CXX_aarch64_apple_ios="$here/cc" AR_aarch64_apple_ios=true
export IPHONEOS_DEPLOYMENT_TARGET=17.0
# the stub's objects don't get mixed up with real ones
export CARGO_TARGET_DIR="$here/../native/target/typecheck"
cd "${1:-$here/../native}"
cargo clippy --locked --lib --target aarch64-apple-ios -- -D warnings
