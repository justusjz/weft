#!/bin/sh
# Build Weft as a static library for the platform Xcode builds for, into
# ios/build/native/<platform>/: called by Xcode (project.yml, target
# "Native"), which gives PLATFORM_NAME and ARCHS. Always optimized: Weft's
# signatures are too slow otherwise.
#
# Needs the Rust targets aarch64-apple-ios, and for the Simulator
# aarch64-apple-ios-sim (or x86_64-apple-ios on an Intel Mac).
set -eu
cd "$(dirname "$0")"
OUT=../build/native/$PLATFORM_NAME
libraries=
for arch in $ARCHS; do
  case $PLATFORM_NAME-$arch in
    iphoneos-arm64) target=aarch64-apple-ios ;;
    iphonesimulator-arm64) target=aarch64-apple-ios-sim ;;
    iphonesimulator-x86_64) target=x86_64-apple-ios ;;
    *) echo "error: no Rust target for $PLATFORM_NAME $arch" >&2; exit 1 ;;
  esac
  # not Xcode's environment (SDKROOT and others): build scripts are for the Mac
  env -i HOME="$HOME" PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin" \
    ${DEVELOPER_DIR:+DEVELOPER_DIR="$DEVELOPER_DIR"} \
    IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}" \
    cargo build --locked --release --lib --target "$target"
  libraries="$libraries target/$target/release/libweft_ios.a"
done
mkdir -p "$OUT"
# shellcheck disable=SC2086
lipo -create $libraries -output "$OUT/libweft_ios.a"
