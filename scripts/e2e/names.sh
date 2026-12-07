#!/bin/sh
# End-to-end test of host names in [hosts]: like nodes.sh, but A knows B
# only by name, from a small DNS server (dnsd.py) next to A. The name first
# points to a wrong address; it's corrected while A runs, and the failed
# handshake makes A look it up again.
#
# Needs no root, only user namespaces:
#
#   cargo build --release
#   unshare -Urn scripts/e2e/names.sh target/release/weft
#
# This shell's network namespace is A; B is a child namespace.
set -e
BIN=$(realpath "$1")
DIR=$(dirname "$(realpath "$0")")
WORK=$(mktemp -d)
cd "$WORK"
"$BIN" ca --unencrypted --name "e2e CA" >/dev/null 2>&1
for n in a b; do
  "$BIN" keygen --out $n >/dev/null 2>&1
done
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key a.pub --name a --addresses fd00::1/64 --groups test >/dev/null 2>&1
"$BIN" sign --ca-key ca.key --valid-for 1d --public-key b.pub --name b --addresses fd00::2/64 --groups test >/dev/null 2>&1
for n in a b; do
  if [ $n = a ]; then peer=fd00::2; host=b.weft.test; else peer=fd00::1; host=10.9.0.1; fi
  cat > $n.toml <<CONF
listen = "[::]:4242"
certificate = "$WORK/$n.crt"
key = "$WORK/$n.key"
ca = ["$WORK/ca.crt"]
lock_memory = false
local_api = "$WORK/$n.sock"
dns_servers = ["127.0.0.1:5353"]

[hosts]
"$peer" = ["$host:4242"]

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

echo "10.9.0.99 b.weft.test" > hosts
python3 -I "$DIR/dnsd.py" 127.0.0.1 5353 "$WORK/hosts" &
D=$!
"$BIN" run --config a.toml 2>a.log &
A=$!
inb "$BIN" run --config b.toml 2>b.log &
B=$!
sleep 1

result=0
echo "--- wrong address: no answer"
if ping -6 -c 2 -W 1 fd00::2 >/dev/null; then
  echo "FAIL: B answered at the wrong address"; result=1
fi
echo "10.9.0.2 b.weft.test" > hosts
echo "--- corrected: A looks the name up again after the handshake fails"
ok=
for _ in $(seq 60); do
  if ping -6 -c 1 -W 1 fd00::2 >/dev/null; then ok=1; break; fi
done
if [ -n "$ok" ]; then
  echo "OK: B reached by name"
else
  echo "FAIL: B not reached"; result=1
fi

kill $A $B $D 2>/dev/null || true
pkill -f "[w]eft run --config" || true
kill $BPID 2>/dev/null || true
wait 2>/dev/null || true
echo "--- a.log"; cat a.log; echo "--- b.log"; cat b.log
exit $result
