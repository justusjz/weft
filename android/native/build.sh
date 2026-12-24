#!/bin/sh
# Build the JNI bridge (libweft_android.so) for the app's ABIs with the
# NDK's clang, into OUT/<abi>/ (the app's jniLibs by default):
#
#   android/native/build.sh [OUT]
#
# Needs the NDK (ANDROID_NDK_HOME, or the newest under
# $ANDROID_HOME/ndk) and the Rust targets aarch64-linux-android and
# x86_64-linux-android. With AUDITABLE=1 (the release workflow), it builds
# with cargo-auditable, which embeds the dependency list in the library.
# Always with the lock file as it is (--locked): this is what the release
# signs.
set -eu
cd "$(dirname "$0")"
OUT=${1:-../app/src/main/jniLibs}
API=29
if [ -z "${ANDROID_NDK_HOME:-}" ]; then
  ANDROID_NDK_HOME=$(ls -d "${ANDROID_HOME:?set ANDROID_HOME or ANDROID_NDK_HOME}"/ndk/* | sort -V | tail -1)
fi
BIN=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin
if [ "${AUDITABLE:-}" = 1 ]; then build="auditable build"; else build=build; fi
export ANDROID_NDK_HOME
for pair in aarch64:arm64-v8a x86_64:x86_64; do
  arch=${pair%%:*}
  abi=${pair#*:}
  target=$arch-linux-android
  cc=$BIN/$target$API-clang
  # cc and cargo want these per target, with the triple in the name
  triple=$(echo "$target" | tr '-' '_')
  upper=$(echo "$triple" | tr '[:lower:]' '[:upper:]')
  env "CC_$triple=$cc" "AR_$triple=$BIN/llvm-ar" "CARGO_TARGET_${upper}_LINKER=$cc" \
    cargo $build --release --locked --target "$target"
  mkdir -p "$OUT/$abi"
  cp "target/$target/release/libweft_android.so" "$OUT/$abi/"
done
