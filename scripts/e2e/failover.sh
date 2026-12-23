#!/bin/sh
# End-to-end test of a route with two gateways: node A reaches a host H in
# 10.2.0.0/16 through gateway B, or else C, which both serve that network
# through Weft's own proxy (gateway_proxy), in their sandboxes. B is
# killed (nobody tells A), comes back (A returns to it after a minute), and
# is shut down (it tells A). Needs no root, only user namespaces:
#
#   cargo build --release
#   unshare -Urn scripts/e2e/failover.sh target/release/weft
#
# This shell's network namespace is A; B, C and H are child namespaces.
set -e
BIN=$(realpath "$1")
DIR=$(dirname "$(realpath "$0")")
WORK=$(mktemp -d)
cd "$WORK"
"$BIN" ca --unencrypted --name "e2e CA" >/dev/null 2>&1
i=0
for n in a b c; do
  i=$((i + 1))
  "$BIN" keygen --out $n >/dev/null 2>&1
  "$BIN" sign --ca-key ca.key --valid-for 1d --public-key $n.pub --name $n --addresses fd00::$i/64,10.42.0.$i/24 --groups test >/dev/null 2>&1
  cat > $n.toml <<CONF
listen = "[::]:4242"
certificate = "$WORK/$n.crt"
key = "$WORK/$n.key"
ca = ["$WORK/ca.crt"]
# no CAP_IPC_LOCK in the user namespace, and too little memlock limit
lock_memory = false
local_api = "$WORK/$n.sock"
CONF
done
cat >> a.toml <<CONF

[hosts]
"fd00::2" = ["10.9.0.2:4242"]
"fd00::3" = ["10.9.0.3:4242"]

[[routes]]
prefix = "10.2.0.0/16"
via = ["fd00::2", "fd00::3"]
CONF
for n in b c; do
  cat >> $n.toml <<CONF
gateway_proxy = true

[[inbound]]
proto = "any"
local_cidrs = ["10.2.0.0/16"]
CONF
done

child() { unshare -n sleep 1000 & }
child; BPID=$!
child; CPID=$!
child; HPID=$!
E= A= B= C=
# nsenter may run its command as a child: that goes first
stop() { for p in "$@"; do pkill -P $p 2>/dev/null; kill $p 2>/dev/null; done || true; }
cleanup() {
  stop $E $B $C $A
  kill $BPID $CPID $HPID 2>/dev/null || true
}
trap cleanup EXIT
fail() { echo "FAILED: $*"; echo "--- a.log"; cat a.log; echo "--- b.log"; cat b.log; echo "--- c.log"; cat c.log; exit 1; }
sleep 0.2
in_() { netns=$1; shift; nsenter -t $netns -n -- "$@"; }
ip link set lo up
# the underlay between the nodes, bridged in A, and the network of the
# gateways and H, bridged in H
ip link add under type bridge; ip addr add 10.9.0.1/24 dev under; ip link set under up
in_ $HPID ip link set lo up
in_ $HPID ip link add lan type bridge
in_ $HPID ip addr add 10.2.0.7/16 dev lan; in_ $HPID ip link set lan up
i=1
for pid in $BPID $CPID; do
  i=$((i + 1))
  ip link add under$i type veth peer name eth0
  ip link set eth0 netns $pid
  ip link set under$i master under; ip link set under$i up
  in_ $pid ip link set lo up
  in_ $pid ip addr add 10.9.0.$i/24 dev eth0; in_ $pid ip link set eth0 up
  in_ $pid ip link add eth1 type veth peer name lan$i
  in_ $pid ip link set lan$i netns $HPID
  in_ $HPID ip link set lan$i master lan; in_ $HPID ip link set lan$i up
  in_ $pid ip addr add 10.2.0.$i/16 dev eth1; in_ $pid ip link set eth1 up
done
in_ $HPID python3 -I "$DIR/echo.py" server 7 &
E=$!

node_b() { in_ $BPID "$BIN" run --config b.toml 2>>b.log & B=$!; }
"$BIN" run --config a.toml 2>a.log &
A=$!
node_b
in_ $CPID "$BIN" run --config c.toml 2>c.log &
C=$!
sleep 1

# connects to H until it answers, for up to $1 seconds; prints how long it
# took
reach() {
  python3 -I - "$1" <<'PY'
import socket, sys, time
start = time.monotonic()
while time.monotonic() - start < float(sys.argv[1]):
    try:
        with socket.create_connection(("10.2.0.7", 7), timeout=1) as s:
            s.sendall(b"hello")
            if s.recv(5) == b"hello":
                print(f"reached after {time.monotonic() - start:.1f} s")
                sys.exit(0)
    except OSError:
        time.sleep(0.1)
sys.exit("not reached")
PY
}
gateways() { "$BIN" status --config a.toml | grep '^gateways:'; }
uses() { gateways | grep -q "$1 (used)"; }

echo "--- through the first gateway"
reach 5 || fail "no answer"
gateways; uses fd00::2 || fail "not through B"
echo "--- it's killed: through the second one"
# all of it at once, or what's left would still tell A
all=$B; for p in $(pgrep -P $B); do all="$(pgrep -P $p) $p $all"; done
kill -KILL $all
reach 15 || fail "no answer without B"
gateways; uses fd00::3 || fail "not through C"
echo "--- it's back: through it again, once it has been for a minute"
node_b
start=$(date +%s)
t=0
while ! uses fd00::2; do
  [ $t -le 110 ] || fail "not back to B"
  sleep 1
  t=$(($(date +%s) - start))
done
echo "after about $t s"
[ $t -ge 55 ] || fail "back to B too soon"
reach 3 || fail "no answer through B again"
echo "--- it's shut down: through the second one at once"
stop $B
reach 3 || fail "no answer after the shutdown"
gateways; uses fd00::3 || fail "not through C"
kill -0 $A || fail "A died"
grep -i "panic" a.log b.log c.log && fail "a node panicked"
echo "all good"
