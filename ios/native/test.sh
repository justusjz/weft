#!/bin/sh
# Test the bridge on Linux: its own tests, and joining a network of a real
# server, over plain HTTP on loopback.
#
#   ios/native/test.sh
#
# Needs weft and weft-server in target/release (cargo build --release;
# cargo build --release --features server --bin weft-server).
set -eu
cd "$(dirname "$0")"
ROOT=$(realpath ../..)
W=$ROOT/target/release/weft
S=$ROOT/target/release/weft-server
cargo test --locked
WORK=$(mktemp -d)
SERVER=
trap '[ -z "$SERVER" ] || kill "$SERVER"; rm -rf "$WORK"' EXIT
(cd "$WORK" && "$W" ca --unencrypted --name "test CA" >/dev/null 2>&1)
PORT=${PORT:-47322}
cat > "$WORK/server.toml" <<CONF
url = "http://127.0.0.1:$PORT"
ca = "$WORK/ca.crt"
ca_key = "$WORK/ca.key"
networks = ["fd00::/64", "10.42.0.0/24"]
lighthouses = ["fd00::1"]
certificate_lifetime = "2m"
poll_interval = "1m"

[hosts]
"fd00::1" = ["192.0.2.1:4242"]
CONF
head -c 32 /dev/urandom | base64 > "$WORK/server.secret"
STORE="--state $WORK/server --secret-file $WORK/server.secret"
# shellcheck disable=SC2086
"$S" import --config "$WORK/server.toml" $STORE >/dev/null
# shellcheck disable=SC2086
"$S" run $STORE --listen "127.0.0.1:$PORT" --admin "$WORK/server.sock" 2>"$WORK/server.log" &
SERVER=$!
for _ in $(seq 50); do
  [ -S "$WORK/server.sock" ] && break
  sleep 0.1
done
WEFT_TEST_INVITE=$("$S" code --admin "$WORK/server.sock" --name phone --groups staff) \
  cargo test --locked --test bridge enrolls -- --ignored
