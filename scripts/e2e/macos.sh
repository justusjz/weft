#!/bin/sh
# One node on macOS with the sandbox, as root (CI's runners have
# passwordless sudo): it runs as two processes, the node as nobody in its
# Seatbelt profile; it reloads through the local API and on SIGHUP; and
# SIGTERM stops both. No tunnel: there is only one machine.
#
#   cargo build --release
#   sudo scripts/e2e/macos.sh target/release/weft
set -e
BIN=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
WORK=$(mktemp -d)
cd "$WORK"
fail() { echo "FAIL: $1"; echo "--- log"; cat a.log; exit 1; }
"$BIN" ca --unencrypted --name "e2e CA" >/dev/null 2>&1
"$BIN" keygen --out a >/dev/null 2>&1
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key a.pub --name a --addresses fd00::1/64 >/dev/null 2>&1
cat > a.toml <<CONF
listen = "[::]:4242"
certificate = "$WORK/a.crt"
key = "$WORK/a.key"
ca = ["$WORK/ca.crt"]
lock_memory = false
local_api = "$WORK/a.sock"
CONF
"$BIN" run --config a.toml 2>a.log &
P=$!
sleep 3
grep -q "started" a.log || fail "the node didn't start"
NODE=$(pgrep -P $P) || fail "no node process"
[ "$(ps -o user= -p "$NODE" | tr -d ' ')" = nobody ] || fail "the node isn't nobody"
[ "$(ps -o user= -p $P | tr -d ' ')" = root ] || fail "the parent isn't root"
"$BIN" reload --config a.toml || fail "weft reload failed"
kill -HUP $P
sleep 1
[ "$(grep -c "configuration reloaded" a.log)" -ge 2 ] || fail "the reloads didn't happen"
kill $P
wait $P || fail "the parent exited with an error"
sleep 0.5
! kill -0 "$NODE" 2>/dev/null || fail "the node is still running"
echo "--- log"; cat a.log
echo "ok"
