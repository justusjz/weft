#!/bin/bash
# On a Mac: build the app for devices (unsigned), and in the Simulator, run
# its tests and see that it starts. The extension doesn't run there: the
# Simulator has no packet tunnels.
#
#   ios/test.sh device
#   ios/test.sh simulator
#
# Needs Xcode, XcodeGen, and the Rust targets (see native/build.sh).
set -euo pipefail
cd "$(dirname "$0")"
xcodegen --quiet
build() {
    xcodebuild -project Weft.xcodeproj -scheme Weft -derivedDataPath build/xcode -quiet \
        -IDEBuildingContinueBuildingAfterErrors=YES \
        CODE_SIGNING_ALLOWED=NO "$@"
}
case ${1:-} in
device)
    build -configuration Release -destination "generic/platform=iOS" build
    ;;
simulator)
    # the newest iPhone there is
    device=$(xcrun simctl list devices available -j | python3 -c '
import json, sys
found = [(tuple(map(int, runtime.rsplit("iOS-", 1)[1].split("-"))), device["udid"])
         for runtime, devices in json.load(sys.stdin)["devices"].items() if "iOS-" in runtime
         for device in devices if device["name"].startswith("iPhone")]
print(max(found)[1])')
    build -destination "id=$device" test
    # a crash as it starts shows within seconds
    xcrun simctl bootstatus "$device" -b
    xcrun simctl install "$device" build/xcode/Build/Products/Debug-iphonesimulator/Weft.app
    id=$(plutil -extract CFBundleIdentifier raw build/xcode/Build/Products/Debug-iphonesimulator/Weft.app/Info.plist)
    pid=$(xcrun simctl launch "$device" "$id" | sed 's/.*: //')
    sleep 10
    xcrun simctl io "$device" screenshot build/screenshot.png
    # its processes are the Mac's
    kill -0 "$pid" || { echo "error: the app ended after it started" >&2; exit 1; }
    echo "the app runs"
    ;;
*)
    echo "usage: ios/test.sh device|simulator" >&2
    exit 2
    ;;
esac
