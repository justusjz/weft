#!/bin/sh
# Test the bridge on Linux: its own tests, and joining a network of a real
# server, over plain HTTP on loopback.
#
#   ios/native/test.sh
#
# Needs weft and weft-server in target/release (see server.sh).
set -eu
cd "$(dirname "$0")"
ROOT=$(realpath ../..)
cargo test --locked
WORK=$(mktemp -d)
SERVER=
trap '[ -z "$SERVER" ] || kill "$SERVER"; rm -rf "$WORK"' EXIT
. ./server.sh
WEFT_TEST_INVITE=$(invite) WEFT_TEST_MACHINE=$(machine_invite) \
  cargo test --locked --test bridge enrolls -- --ignored
