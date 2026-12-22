#!/bin/sh
# Compile the app and its extension on Linux, in a container with Swift, and
# run their tests, the extension's with real nodes and a real server. Apple's
# frameworks are stubs (stubs/, only what the code uses, written from the
# documentation): this finds mistakes in our code, but not wrong ideas of
# theirs. Only Xcode's build (CI) and a device do.
#
#   ios/typecheck/swift.sh            # all; half a minute, as a certificate expires
#   ios/typecheck/swift.sh --quick    # without the enrollment
#
# Needs podman, and weft and weft-server in target/release (see
# ../native/test.sh) unless --quick.
set -eu
IOS=$(realpath "$(dirname "$0")/..")
ROOT=$IOS/..
P=$IOS/build/linux
# 6.2, pinned: updated by hand
IMAGE=docker.io/library/swift@sha256:0c3cb5ee1d26d362bed002529027e9eda5389bd67319a2bb0734ede78be6e122
(cd "$IOS/native" && cargo build --locked)

# what the package expects; its build directory stays
mkdir -p "$P/Sources" "$P/Tests"
rm -rf "$P/Sources" "$P/Tests"
mkdir -p "$P/Sources/Weft" "$P/Sources/WeftTunnel" "$P/Tests/WeftTests"
cp "$IOS/typecheck/Package.swift" "$P/"
for stub in "$IOS"/typecheck/stubs/*; do
  case $stub in */Darwin) ;; *) cp -r "$stub" "$P/Sources/" ;; esac
done
cp -r "$IOS/native/include" "$P/Sources/WeftNative"
DARWIN=$IOS/typecheck/stubs/Darwin/Darwin.swift
cp "$DARWIN" "$IOS"/Shared/*.swift "$IOS"/App/*.swift "$P/Sources/Weft/"
cp "$DARWIN" "$IOS"/Shared/*.swift "$IOS"/Tunnel/*.swift "$P/Sources/WeftTunnel/"
cp "$DARWIN" "$IOS"/Shared/*.swift "$IOS/Tunnel/TunnelSettings.swift" "$IOS"/Tests/*.swift "$P/Tests/WeftTests/"
cp -r "$IOS/Tests/Fixtures" "$P/Tests/WeftTests/"
cp -r "$IOS/typecheck/TunnelTests" "$P/Tests/"
sed -n '/^\/\/\/ An IPv4 UDP packet/,$p' "$IOS/Tests/WeftTests.swift" > "$P/Tests/TunnelTests/Packet.swift"
sed -i '1i import Foundation\n' "$P/Tests/TunnelTests/Packet.swift"
cp "$IOS/native/target/debug/libweft_ios.a" "$P/"

INVITE=
if [ "${1:-}" != --quick ]; then
  WORK=$(mktemp -d)
  SERVER=
  trap '[ -z "$SERVER" ] || kill "$SERVER"; rm -rf "$WORK"' EXIT
  . "$IOS/native/server.sh"
  INVITE=$(invite)
fi
podman run --rm --network=host --security-opt label=disable -v "$P:/work" -w /work \
  -e WEFT_TEST_INVITE="$INVITE" -e WEFT_TEST_FIXTURES=/work/Tests/WeftTests/Fixtures \
  "$IMAGE" sh -c '[ -n "$WEFT_TEST_INVITE" ] || unset WEFT_TEST_INVITE; swift test 2>&1'
