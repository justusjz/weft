#!/bin/sh
# End-to-end test of WebSocket paths: a lighthouse L, which is also a relay
# and accepts WebSocket connections (plain ws://, as behind a reverse
# proxy), in this shell's network namespace, and nodes A and B in child
# namespaces. A's firewall blocks all UDP, so A reaches L through its URL
# once UDP got no answer. A reaches B by asking it, through L, to connect
# (a reverse connect), which B does through L as A's relay. Then A's
# firewall opens, and A's tunnel to L moves to UDP. Needs no root, only
# user namespaces:
#
#   cargo build --release
#   unshare -Urn scripts/e2e/websocket.sh target/release/weft [LOG_LEVEL]
set -e
BIN=$(realpath "$1"); LOG_LEVEL=${2:-info}
WORK=$(mktemp -d)
cd "$WORK"
"$BIN" ca --unencrypted --name "e2e CA" >/dev/null
for n in l a b; do
  "$BIN" keygen --out $n >/dev/null
done
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key l.pub --name l --addresses fd00::1/64 --groups test >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key a.pub --name a --addresses fd00::2/64 --groups test >/dev/null
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key b.pub --name b --addresses fd00::3/64 --groups test >/dev/null
for n in l a b; do
  cat > $n.toml <<CONF
listen = "[::]:4242"
certificate = "$WORK/$n.crt"
key = "$WORK/$n.key"
ca = ["$WORK/ca.crt"]
# no CAP_IPC_LOCK in the user namespace, and too little memlock limit
lock_memory = false
local_api = "$WORK/$n.sock"
log_level = "$LOG_LEVEL"
CONF
done
cat >> l.toml <<CONF
am_lighthouse = true
am_relay = true
websocket_listen = "10.9.1.1:8080"
websocket_path = "/weft"
CONF
cat >> a.toml <<CONF
lighthouses = ["fd00::1"]
relays = ["fd00::1"]

[[inbound]]
proto = "icmp"

[hosts]
"fd00::1" = ["10.9.1.1:4242", "ws://10.9.1.1:8080/weft"]
CONF
cat >> b.toml <<CONF
lighthouses = ["fd00::1"]

[[inbound]]
proto = "icmp"

[hosts]
"fd00::1" = ["10.9.2.1:4242"]
CONF

unshare -n sleep 1000 &
APID=$!
unshare -n sleep 1000 &
BPID=$!
sleep 0.2
ina() { nsenter -t $APID -n -- "$@"; }
inb() { nsenter -t $BPID -n -- "$@"; }
ip link set lo up
ip link add la type veth peer name va
ip link set va netns $APID
ip link add lb type veth peer name vb
ip link set vb netns $BPID
ip addr add 10.9.1.1/24 dev la; ip link set la up
ip addr add 10.9.2.1/24 dev lb; ip link set lb up
ina ip addr add 10.9.1.2/24 dev va; ina ip link set va up; ina ip link set lo up
inb ip addr add 10.9.2.2/24 dev vb; inb ip link set vb up; inb ip link set lo up
# A's firewall: no UDP at all, TCP goes through
ina nft add table inet fw
ina nft add chain inet fw out '{ type filter hook output priority 0; }'
ina nft add rule inet fw out meta l4proto udp drop

fail() {
  echo "FAILED: $*"
  pkill -f "[w]eft run --config" || true
  kill $APID $BPID 2>/dev/null || true
  for n in l a b; do echo "--- $n.log"; cat $n.log; done
  exit 1
}

"$BIN" run --config l.toml 2>l.log &
L=$!
ina "$BIN" run --config a.toml 2>a.log &
A=$!
inb "$BIN" run --config b.toml 2>b.log &
B=$!

# A's handshake to L goes unanswered over UDP for 5 s, then through
# WebSocket
sleep 8
echo "--- weft status peer l (A)"; ina "$BIN" status --config a.toml peer l
ina "$BIN" status --config a.toml peer l | grep -q "path:.*websocket" ||
  fail "A's tunnel to L isn't on WebSocket"
# A reaches B: B connects to A through L, which relays over the connection
ina ping -6 -c 3 -i 0.3 -W 5 fd00::3 | tail -2 || fail "A can't reach B"
grep -q "connecting to a peer that asked for it" b.log ||
  grep -q 'peer=fd00::2 name=a addr="relay fd00::1" role=initiator' b.log ||
  fail "B didn't connect to A"
inb ping -6 -c 3 -i 0.3 -W 5 fd00::2 | tail -2 || fail "B can't reach A"
echo "--- weft status counters (L)"; "$BIN" status --config l.toml counters | sed -n '/WebSocket/,/^$/p'
echo "--- weft status counters (A)"; ina "$BIN" status --config a.toml counters
echo "--- weft status counters (B)"; inb "$BIN" status --config b.toml counters

# the firewall opens: A's next probing round (after 30 s) finds UDP
ina nft flush ruleset
sleep 35
echo "--- weft status peer l (A), with UDP"; ina "$BIN" status --config a.toml peer l
ina "$BIN" status --config a.toml peer l | grep -q "path:.*10.9.1.1:4242" ||
  fail "A's tunnel to L didn't move to UDP"

# the bracket keeps the pattern from matching the shell running it
kill $L $A $B 2>/dev/null || true
pkill -f "[w]eft run --config" || true
kill $APID $BPID 2>/dev/null || true
wait 2>/dev/null || true
for n in l a b; do echo "--- $n.log"; cat $n.log; done
echo "PASSED"
