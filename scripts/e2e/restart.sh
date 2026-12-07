#!/bin/sh
# End-to-end test of a clean shutdown, with two nodes like nodes.sh: B pings
# A, A restarts, and B must reach the new A within a few seconds. Without
# A telling B that its tunnels are closed, B would keep sending into its
# old tunnel until it went dead (15 s).
#
# Needs no root, only user namespaces:
#
#   cargo build --release
#   unshare -Urn scripts/e2e/restart.sh target/release/weft
set -e
BIN=$(realpath "$1")
WORK=$(mktemp -d)
cd "$WORK"
"$BIN" ca --unencrypted --name "e2e CA" >/dev/null 2>&1
for n in a b; do
  "$BIN" keygen --out $n >/dev/null 2>&1
done
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key a.pub --name a --addresses fd00::1/64 --groups test >/dev/null 2>&1
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key b.pub --name b --addresses fd00::2/64 --groups test >/dev/null 2>&1
for n in a b; do
  if [ $n = a ]; then peer=fd00::2; peer_ip=10.9.0.2; else peer=fd00::1; peer_ip=10.9.0.1; fi
  cat > $n.toml <<CONF
listen = "[::]:4242"
certificate = "$WORK/$n.crt"
key = "$WORK/$n.key"
ca = ["$WORK/ca.crt"]
lock_memory = false
local_api = "$WORK/$n.sock"

[hosts]
"$peer" = ["$peer_ip:4242"]

[[inbound]]
proto = "icmp"
CONF
done

unshare -n sleep 1000 &
BPID=$!
sleep 0.2
inb() { nsenter -t $BPID -n -- "$@"; }
ip link add va type veth peer name vb
ip link set vb netns $BPID
ip addr add 10.9.0.1/24 dev va; ip link set va up; ip link set lo up
inb ip addr add 10.9.0.2/24 dev vb; inb ip link set vb up; inb ip link set lo up
"$BIN" run --config a.toml 2>a.log &
A=$!
inb "$BIN" run --config b.toml 2>b.log &
B=$!
sleep 1

result=0
# B starts the tunnel, so it's B's tunnel that must be closed
inb ping -6 -c 3 -i 0.2 fd00::1 >/dev/null || { echo "FAIL: no tunnel"; result=1; }

kill $A; wait $A 2>/dev/null || true
"$BIN" run --config a.toml 2>>a.log &
A=$!
start=$(date +%s%N)
ok=
for _ in $(seq 40); do
  if inb ping -6 -c 1 -W 0.5 fd00::1 >/dev/null; then ok=1; break; fi
done
took=$(( ($(date +%s%N) - start) / 1000000 ))
if [ -n "$ok" ] && [ $took -lt 5000 ]; then
  echo "OK: B reached the restarted A after $took ms"
else
  echo "FAIL: B reached the restarted A only after $took ms (reached: ${ok:-no})"; result=1
fi

kill $A $B 2>/dev/null || true
pkill -f "[w]eft run --config" || true
kill $BPID 2>/dev/null || true
wait 2>/dev/null || true
echo "--- a.log"; cat a.log; echo "--- b.log"; cat b.log
exit $result
